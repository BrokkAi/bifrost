//! The `resolution_paths` and `resolution_identities` recipe rows: how a
//! partial path is encoded on the way in and decoded on the way out.
//!
//! Milestone 6's checkpoint (lane PK) ports one reader question,
//! `hydrate_candidate_paths`, from the in-heap interior to keyed rows, and
//! `lookup_semantic_recipes` beside it. This module is the one place that
//! knows the body encoding of milestone 5's draft section 4, so the writer in
//! `store/resolution.rs` and the reader in `store/resolution_lexical.rs` speak
//! the same encoding.
//!
//! The body is a positional JSONB array and is decoded by exactly one Rust
//! decoder; no SQL reads inside it. Its positions are
//!
//! ```text
//! [start_symbols, start_symbol_tail, start_scopes, start_scope_tail,
//!  end_symbols, end_symbol_tail, end_scopes, end_scope_tail,
//!  precedence, witness, completion]
//! ```
//!
//! A symbol is a signed semantic (`>= 0` a blob-local semantic key, `< 0`
//! minus a `resolution_identities.id`), or `[semantic, scopes, scope_tail]`
//! when it is scoped. A tail is a stack variable number local to the path, or
//! null. A node key is a blob-local node key, or `-1` for the universal root.
//!
//! ## Interning happens at write time, so the body is built in two steps
//!
//! A shared name's integer id is a store fact: it exists only inside the
//! writer's transaction, and the per-blob producer that encodes a path cannot
//! know it. So the encoder emits [`PathBodyToken`]s, with every shared name a
//! slot in [`PreparedPathRows::shared`], and the writer renders the tokens to
//! JSON text once it has interned that slot list. Rendering is a walk over the
//! tokens; nothing parses or rewrites text.

use std::fmt::Write as _;

use super::variable_number;

use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ALL_RESOLUTION_CALLABLE_RECEIVER_ORIGINS, ALL_RESOLUTION_NAMESPACES,
    ResolutionCallableReceiverOrigin, ResolutionNamespace,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    ALL_BOUNDARY_STATUSES, ALL_PRECEDENCE_TIERS, ALL_REJECTION_REASONS,
    ALL_RESOLUTION_COMPLETION_REASON_KINDS, ALL_RESOLUTION_GAP_ORIGIN_KINDS, BoundaryStatus,
    CandidateOutcome, PrecedenceTier,
};

use crate::analyzer::resolution::{
    BindingFragmentId, BindingNodeId, EndpointSignature, LexicalChoiceRecord,
    LoweredCandidateDirection, LoweredCoverageGap, LoweredSemanticSite, LoweringCoverageFrontier,
    LoweringGapOrigin, PartialPath, PartialPathId, PartialScopedSymbol, PrecedenceStep,
    ResolutionCompletion, ResolutionIdentityCatalog, ResolutionIdentityDomain,
    ResolutionIncompleteReason, ResolutionLookupSemanticRecipe, SemanticId, SharedNameId,
    StackPattern, StackVariableId, WitnessStep,
};
use crate::analyzer::store::StoreError;
use crate::hash::HashMap;

use super::ResolutionLocalKeys;

// ---------------------------------------------------------------------------
// The two statements this checkpoint adds
// ---------------------------------------------------------------------------

/// Question 19, `hydrate_candidate_paths`: the bodies of one blob's paths, by
/// key, in one statement for the whole call's share of that blob.
///
/// A primary-key seek over `resolution_paths(blob_id, path)`, so it needs no
/// `INDEXED BY` and no index of its own. The keys arrive as one JSON array
/// because the caller already holds every one of them (milestone 6's rule).
pub(crate) const RESOLUTION_PATHS_BY_KEY_SQL: &str = "SELECT path.path, path.start_node, path.end_node, site.role, site.site_kind, json(path.body), path.activation_ordinal FROM resolution_paths path \
     LEFT JOIN resolution_sites site ON site.blob_id=path.blob_id AND site.site=path.start_node \
     WHERE path.blob_id = ?1 AND path.path IN (SELECT value FROM json_each(?2))";

// Questions #11 to #14, the forward candidate match, and #15 to #18, the
// reverse one. The two statements differ only in which end's columns they
// seek by and which index they name.
//
// One statement per blob per call, whatever the batch holds, because the
// three request shapes the in-memory candidate index distinguishes are the
// three arms of this `UNION ALL` and each arm takes its own JSON array of
// requests:
//
// * `?2` the requests that fix a first cell: they seek their own lead bucket,
//   `(node, lead identity or lead local, scoped)`;
// * `?3` the same requests again: they also take the open bucket, the paths
//   whose indexed endpoint fixes no symbol at all, which `CandidateNodeIndex`
//   makes every keyed request walk;
// * `?4` the requests that fix nothing: their fixed prefix is empty, so they
//   share a decidable cell with no stored endpoint and take the whole
//   `(blob_id, node)` prefix, which is `extend_all_buckets`.
//
// Each element is the positional array `[request ordinal, node, lead
// identity, lead local, lead scoped]`; the third arm reads only the first two
// positions.
//
// The body travels with the key because the lead cell is not the whole
// admission test: `endpoint_admits_candidate` decides every cell of the
// shared fixed prefix and the two tail counts, and the index can key only the
// first cell. Returning the key alone would emit a superset of the interior's
// matches, which is sound but changes how much work every later stage does.
// The match returns the endpoint admission decides on, not the whole path
// body. `endpoint_admits_candidate` reads one endpoint and rejects almost
// every row a bucket offers: on tract's reverse root bucket it admits about
// one row of every hundred and seventy. Returning the body made every rejected
// row pay a JSONB-to-text conversion of the precedence, witness and completion
// positions as well, and a `serde_json` parse of all eleven. The four cells of
// one endpoint are what the test needs; the admitted rows are hydrated by key
// through `RESOLUTION_PATHS_BY_KEY_SQL`, which is one seek each.

/// The forward arm: `start_node` and the `start_lead_*` columns, over
/// `resolution_paths_forward`.
pub(crate) const RESOLUTION_FORWARD_CANDIDATE_MATCH_SQL: &str = "\
SELECT r.value ->> 0, p.path, p.start_node, p.end_node, json_extract(p.body, '$[0]', '$[1]', '$[2]', '$[3]') \
FROM json_each(?2) AS r \
CROSS JOIN resolution_paths AS p INDEXED BY resolution_paths_forward \
  ON p.blob_id = ?1 \
 AND p.start_node = r.value ->> 1 \
 AND p.start_lead_identity IS r.value ->> 2 \
 AND p.start_lead_local IS r.value ->> 3 \
 AND p.start_lead_scoped = r.value ->> 4 \
UNION ALL \
SELECT r.value ->> 0, p.path, p.start_node, p.end_node, json_extract(p.body, '$[0]', '$[1]', '$[2]', '$[3]') \
FROM json_each(?3) AS r \
CROSS JOIN resolution_paths AS p INDEXED BY resolution_paths_forward \
  ON p.blob_id = ?1 \
 AND p.start_node = r.value ->> 1 \
 AND p.start_lead_identity IS NULL \
 AND p.start_lead_local IS NULL \
UNION ALL \
SELECT r.value ->> 0, p.path, p.start_node, p.end_node, json_extract(p.body, '$[0]', '$[1]', '$[2]', '$[3]') \
FROM json_each(?4) AS r \
CROSS JOIN resolution_paths AS p INDEXED BY resolution_paths_forward \
  ON p.blob_id = ?1 \
 AND p.start_node = r.value ->> 1";

/// One reverse batch: non-root lead buckets, root-prefix seeks, and explicit
/// root-terminal targets.
///
/// Bind 5 carries [ordinal, canonical key, requested tail, fully representable,
/// proper-prefix byte offsets]. Canonical cells are ASCII, so SQLite character
/// offsets equal byte offsets. Each shorter key is transient inside its seek;
/// Rust never materializes the quadratic collection of proper-prefix strings.
/// Bind 6 carries exact `[ordinal, root_terminal, imports_only]` targets for
/// callers that know their structured root demands. Import-only targets filter
/// qualified-reference paths before they are returned to Rust.
pub(crate) const RESOLUTION_REVERSE_CANDIDATE_MATCH_SQL: &str = "\
SELECT r.value ->> 0, p.path, p.start_node, p.end_node, json_extract(p.body, '$[4]', '$[5]', '$[6]', '$[7]') \
FROM json_each(?2) AS r \
CROSS JOIN resolution_paths AS p INDEXED BY resolution_paths_reverse \
  ON p.blob_id = ?1 \
 AND p.end_node = r.value ->> 1 \
 AND p.end_lead_identity IS r.value ->> 2 \
 AND p.end_lead_local IS r.value ->> 3 \
 AND p.end_lead_scoped = r.value ->> 4 \
UNION ALL \
SELECT r.value ->> 0, p.path, p.start_node, p.end_node, json_extract(p.body, '$[4]', '$[5]', '$[6]', '$[7]') \
FROM json_each(?3) AS r \
CROSS JOIN resolution_paths AS p INDEXED BY resolution_paths_reverse \
  ON p.blob_id = ?1 \
 AND p.end_node = r.value ->> 1 \
 AND p.end_lead_identity IS NULL \
 AND p.end_lead_local IS NULL \
UNION ALL \
SELECT r.value ->> 0, p.path, p.start_node, p.end_node, json_extract(p.body, '$[4]', '$[5]', '$[6]', '$[7]') \
FROM json_each(?4) AS r \
CROSS JOIN resolution_paths AS p INDEXED BY resolution_paths_reverse \
  ON p.blob_id = ?1 \
 AND p.end_node = r.value ->> 1 \
UNION ALL \
SELECT r.value ->> 0, p.path, p.start_node, p.end_node, json_extract(p.body, '$[4]', '$[5]', '$[6]', '$[7]') \
FROM json_each(?5) AS r \
CROSS JOIN resolution_paths AS p INDEXED BY resolution_paths_reverse_root_prefix \
  ON p.blob_id = ?1 AND p.end_node = -1 \
 AND p.end_fixed_key = r.value ->> 1 COLLATE BINARY \
WHERE r.value ->> 2 = 0 AND r.value ->> 3 = 1 \
UNION ALL \
SELECT r.value ->> 0, p.path, p.start_node, p.end_node, json_extract(p.body, '$[4]', '$[5]', '$[6]', '$[7]') \
FROM json_each(?5) AS r \
CROSS JOIN json_each(r.value -> 4) AS boundary \
CROSS JOIN resolution_paths AS p INDEXED BY resolution_paths_reverse_root_prefix \
  ON p.blob_id = ?1 AND p.end_node = -1 \
 AND p.end_fixed_key = substr(r.value ->> 1, 1, boundary.value) || ']' COLLATE BINARY \
 AND p.end_open_tail = 1 \
UNION ALL \
SELECT r.value ->> 0, p.path, p.start_node, p.end_node, json_extract(p.body, '$[4]', '$[5]', '$[6]', '$[7]') \
FROM json_each(?5) AS r \
CROSS JOIN resolution_paths AS p INDEXED BY resolution_paths_reverse_root_prefix \
  ON p.blob_id = ?1 AND p.end_node = -1 \
 AND p.end_fixed_key >= substr(r.value ->> 1, 1, length(r.value ->> 1) - 1) COLLATE BINARY \
 AND p.end_fixed_key < CASE WHEN length(r.value ->> 1) = 2 THEN char(92) \
     ELSE substr(r.value ->> 1, 1, length(r.value ->> 1) - 2) || '^' END COLLATE BINARY \
WHERE r.value ->> 2 = 1 AND r.value ->> 3 = 1 \
UNION ALL \
SELECT r.value ->> 0, p.path, p.start_node, p.end_node, json_extract(p.body, '$[4]', '$[5]', '$[6]', '$[7]') \
FROM json_each(?6) AS r \
CROSS JOIN resolution_paths AS p INDEXED BY resolution_paths_root_terminal \
  ON p.blob_id = ?1 AND p.end_node = -1 \
 AND p.root_terminal = r.value ->> 1 \
WHERE r.value ->> 2 = 0 OR (json_extract(p.body, '$[8][0][0]') = 0 \
 AND json_extract(p.body, '$[8][0][1]') = 0)";

/// Question #67, `root_terminal_paths`: the universal-root-terminated paths of
/// one blob that end in one shared name.
///
/// The planner is not given statistics on a cache that has not been
/// `ANALYZE`d, so the partial index is named (lane LD's finding, which the
/// gap-header reads already act on).
pub(crate) const RESOLUTION_ROOT_TERMINAL_PATHS_SQL: &str = "SELECT path FROM resolution_paths INDEXED BY resolution_paths_root_terminal \
     WHERE blob_id = ?1 AND root_terminal = ?2 ORDER BY path";

/// Questions #5, #6 and #10: one blob's site rows, by key, in one statement
/// for the whole call.
///
/// A primary-key seek over `resolution_sites(blob_id, site)`, so it needs no
/// `INDEXED BY` and no index of its own. Site, semantic and node are one
/// number (lane NB), so this one statement answers "is this node a reference
/// or a definition" and "which node does this definition own" alike.
pub(crate) const RESOLUTION_SITES_BY_KEY_SQL: &str = "SELECT site, role, namespace, site_kind, \
     start_byte, end_byte, unqualified, owner, receiver_origin, go_spelling_namespace, go_definition_namespaces, go_package_qualifier, prefix \
     FROM resolution_sites \
     WHERE blob_id = ?1 AND site IN (SELECT value FROM json_each(?2))";

/// Question 66, `lookup_recipe`: the recipe columns of a batch of shared
/// names, keyed by the id a shared `SemanticId` carries.
pub(crate) const RESOLUTION_IDENTITY_RECIPES_SQL: &str = "SELECT id, semantic_language, namespace, spelling, identity_digest \
     FROM resolution_identities \
     WHERE id IN (SELECT value FROM json_each(?1))";

// Only durable resolution_identities rows are memoized. Staged recipes remain
// in the lexical reader, which still observes the current staging generation.
// This raw-row layer records no ledger keys; caller attribution stays outside it.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(crate) fn read_stored_lookup_recipes(
    selection: &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_>,
    names: &[i64],
    cancellation: &crate::CancellationToken,
) -> crate::analyzer::store::Result<Option<HashMap<i64, ResolutionLookupSemanticRecipe>>> {
    let mut missing = Vec::new();
    let mut result = HashMap::default();
    {
        let memo = selection.identity_recipe_memo.borrow();
        for name in names {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            match memo.get(name) {
                Some(recipe) => {
                    result.insert(*name, recipe.clone());
                }
                None => missing.push(*name),
            }
        }
    }
    missing.sort_unstable();
    missing.dedup();
    if !missing.is_empty() {
        let ids = super::super::resolution::json_array(missing.iter().copied());
        let mut statement = selection
            .connection()
            .prepare_cached(RESOLUTION_IDENTITY_RECIPES_SQL)?;
        let mut rows = statement.query([ids])?;
        let mut found = HashMap::default();
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let id: i64 = row.get(0)?;
            let recipe = match row.get::<_, Option<i64>>(1)? {
                Some(language) => Some(decode_stored_lookup_recipe(
                    language,
                    row.get(2)?,
                    &row.get::<_, String>(3)?,
                    row.get(4)?,
                )?),
                None => None,
            };
            found.insert(id, recipe);
        }
        let mut memo = selection.identity_recipe_memo.borrow_mut();
        for name in missing {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            // A missing or NULL recipe is not kept: an in-request publication
            // (a Rust macro capsule) can fill a NULL recipe through the
            // resolution_identities UPSERT, so the next read asks SQL again.
            if let Some(recipe) = found.remove(&name).flatten() {
                assert!(memo.insert(name, recipe.clone()).is_none());
                result.insert(name, recipe);
            }
        }
    }
    Ok(Some(result))
}

pub(crate) const fn import_route_kind_label(
    kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionImportRouteKind,
) -> &'static str {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionImportRouteKind::*;
    match kind {
        SingleType => "single_type",
        TypeOnDemand => "type_on_demand",
        SingleStatic => "single_static",
        StaticOnDemand => "static_on_demand",
        Named => "named",
        Star => "star",
    }
}

// ---------------------------------------------------------------------------
// Vocabulary codes
// ---------------------------------------------------------------------------

pub(crate) use crate::analyzer::resolution::vocabulary_codes::site_kind_code;
#[doc(hidden)]
pub use crate::analyzer::resolution::vocabulary_codes::{code, semantic_role_code};

pub(crate) fn from_code<T: Copy>(
    all: &[T],
    value: i64,
    vocabulary: &str,
) -> crate::analyzer::store::Result<T> {
    let Ok(index) = usize::try_from(value) else {
        return Err(StoreError::corrupt(format!(
            "a stored {vocabulary} code cannot be negative: {value}"
        )));
    };
    all.get(index).copied().ok_or_else(|| {
        StoreError::corrupt(format!(
            "stored {vocabulary} code {value} is outside its vocabulary"
        ))
    })
}

pub(crate) fn language_code(language: Language) -> i64 {
    code(&Language::ALL, language)
}

fn language_from_code(value: i64) -> crate::analyzer::store::Result<Language> {
    from_code(&Language::ALL, value, "language")
}

const JVM_IDENTITY_DOMAIN_CODE: i64 = -1;

pub(crate) fn identity_domain_code(domain: ResolutionIdentityDomain) -> i64 {
    match domain {
        ResolutionIdentityDomain::Jvm => JVM_IDENTITY_DOMAIN_CODE,
        ResolutionIdentityDomain::Language(language) => language_code(language),
    }
}

fn identity_domain_from_code(
    value: i64,
) -> crate::analyzer::store::Result<ResolutionIdentityDomain> {
    if value == JVM_IDENTITY_DOMAIN_CODE {
        return Ok(ResolutionIdentityDomain::Jvm);
    }
    let language = language_from_code(value)?;
    if language == Language::None {
        return Err(StoreError::corrupt(
            "a persisted lookup recipe needs an analyzable identity domain",
        ));
    }
    Ok(ResolutionIdentityDomain::Language(language))
}

#[doc(hidden)]
pub fn namespace_code(namespace: ResolutionNamespace) -> i64 {
    code(ALL_RESOLUTION_NAMESPACES, namespace)
}

#[doc(hidden)]
pub fn namespace_from_code(value: i64) -> crate::analyzer::store::Result<ResolutionNamespace> {
    from_code(ALL_RESOLUTION_NAMESPACES, value, "resolution namespace")
}

pub(crate) fn receiver_origin_code(origin: ResolutionCallableReceiverOrigin) -> i64 {
    code(ALL_RESOLUTION_CALLABLE_RECEIVER_ORIGINS, origin)
}

/// `0` selected, otherwise one more than the rejection reason's code.
pub(crate) fn candidate_outcome_code(outcome: CandidateOutcome) -> i64 {
    match outcome {
        CandidateOutcome::Selected => 0,
        CandidateOutcome::Rejected(reason) => 1 + code(ALL_REJECTION_REASONS, reason),
    }
}

fn candidate_outcome_from_code(value: i64) -> crate::analyzer::store::Result<CandidateOutcome> {
    match value {
        0 => Ok(CandidateOutcome::Selected),
        other => Ok(CandidateOutcome::Rejected(from_code(
            ALL_REJECTION_REASONS,
            other.checked_sub(1).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "a stored candidate outcome code cannot be negative: {other}"
                ))
            })?,
            "candidate rejection reason",
        )?)),
    }
}

/// The universal root is not a node of any blob.
pub(super) fn node_key(keys: &ResolutionLocalKeys, node: BindingNodeId) -> i64 {
    if node == BindingNodeId::universal_root() {
        -1
    } else {
        keys.node(node)
    }
}

// ---------------------------------------------------------------------------
// What the writer carries from preparation into its transaction
// ---------------------------------------------------------------------------

/// One element of an encoded path body.
///
/// `Shared` is a position in [`PreparedPathRows::shared`] rather than an id,
/// because the id does not exist until the writer interns the digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PathBodyToken {
    Open,
    Close,
    Null,
    Int(i64),
    Shared(u32),
    Text(Box<str>),
}

/// One `resolution_paths` row, with every shared name still a slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedPathRow {
    pub(crate) path: i64,
    pub(crate) start_node: i64,
    pub(crate) start_lead_local: Option<i64>,
    pub(crate) start_lead_shared: Option<u32>,
    pub(crate) start_lead_scoped: bool,
    pub(crate) end_node: i64,
    pub(crate) end_lead_local: Option<i64>,
    pub(crate) end_lead_shared: Option<u32>,
    pub(crate) end_lead_scoped: bool,
    pub(crate) root_terminal: Option<u32>,
    pub(crate) root_endpoint: Option<PreparedRootEndpoint>,
    pub(crate) body: Vec<PathBodyToken>,
    pub(crate) root_import_activation: Option<u32>,
}

/// A root endpoint still names shared identities by the writer's intern slots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedRootEndpoint {
    pub(crate) symbols: Vec<(PathBodyToken, bool)>,
    pub(crate) open_tail: bool,
}

/// Canonical SQL-readable cells and their boundaries, built in one linear pass.
///
/// Boundary 1 denotes the empty prefix. After each cell, its boundary excludes
/// the outer closing bracket. The reader drops the final boundary only when
/// the complete request is representable, keeping equal and shorter seeks
/// disjoint. A foreign or context-local cutoff retains that final boundary.
pub(crate) struct RootKeyBuilder {
    text: String,
    boundaries: Vec<usize>,
}

impl Default for RootKeyBuilder {
    fn default() -> Self {
        Self {
            text: String::from("["),
            boundaries: vec![1],
        }
    }
}

impl RootKeyBuilder {
    pub(crate) fn push(&mut self, local: Option<i64>, shared: Option<i64>, scoped: bool) {
        if self.boundaries.len() > 1 {
            self.text.push(',');
        }
        match (local, shared) {
            (Some(local), None) => {
                assert!(local >= 0, "a root key's local identity is nonnegative");
                write!(self.text, "[{local},null,{}]", i64::from(scoped))
                    .expect("writing canonical cells to a String is infallible");
            }
            (None, Some(shared)) => {
                assert!(shared > 0, "a root key's shared identity is positive");
                write!(self.text, "[null,{shared},{}]", i64::from(scoped))
                    .expect("writing canonical cells to a String is infallible");
            }
            _ => panic!("a root key cell has exactly one identity: {local:?}, {shared:?}"),
        }
        self.boundaries.push(self.text.len());
    }

    pub(crate) fn finish(mut self) -> (String, Vec<usize>) {
        self.text.push(']');
        (self.text, self.boundaries)
    }
}

/// One `resolution_sites` row (milestone 5 draft section 3, port block 2).
///
/// Site, semantic and node are one number (lane NB), so `site` is the whole
/// key. Everything after `namespace` is the reference site metadata, which a
/// definition row does not carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedSiteRow {
    pub(crate) site: i64,
    pub(crate) role: i64,
    pub(crate) namespace: i64,
    pub(crate) site_kind: Option<i64>,
    pub(crate) start_byte: Option<i64>,
    pub(crate) end_byte: Option<i64>,
    pub(crate) unqualified: Option<i64>,
    pub(crate) owner: Option<i64>,
    pub(crate) prefix: Option<i64>,
    pub(crate) receiver_origin: Option<i64>,
    pub(crate) go_spelling_namespace: Option<i64>,
    pub(crate) go_definition_namespaces: Option<u8>,
    pub(crate) go_package_qualifier: bool,
}

/// One `resolution_identities` recipe row.
///
/// Every lookup recipe is a shared identity (`local_identity.rs`, `finish`),
/// so the recipe belongs on the store-wide name and not on the blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedLookupRecipeRow {
    pub(crate) identity_digest: [u8; 32],
    pub(crate) semantic_language: i64,
    pub(crate) namespace: i64,
    pub(crate) spelling: String,
}

/// A blob's path rows and the shared names they name, in first-use order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PreparedPathRows {
    pub(crate) shared: Vec<[u8; 32]>,
    pub(crate) rows: Vec<PreparedPathRow>,
}

/// The shared names one blob's rows mention, as slots.
///
/// Shared with `typed_rows`, which interns the same way for the same reason:
/// a name's id is a store fact that the per-blob producer cannot know.
#[derive(Default)]
pub(super) struct SharedNames {
    digests: Vec<[u8; 32]>,
    slots: HashMap<[u8; 32], u32>,
}

impl SharedNames {
    pub(super) fn into_digests(self) -> Vec<[u8; 32]> {
        self.digests
    }

    pub(super) fn slot(&mut self, digest: [u8; 32]) -> u32 {
        if let Some(&slot) = self.slots.get(&digest) {
            return slot;
        }
        let slot = u32::try_from(self.digests.len()).expect("a blob's shared names fit u32");
        self.digests.push(digest);
        self.slots.insert(digest, slot);
        slot
    }
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// Every path of one blob, encoded.
pub(super) fn prepare_path_rows(
    keys: &ResolutionLocalKeys,
    identities: &ResolutionIdentityCatalog,
    language: Language,
    paths: &[(PartialPathId, PartialPath)],
) -> PreparedPathRows {
    let mut shared = SharedNames::default();
    let mut rows = Vec::with_capacity(paths.len());
    for (path_id, path) in paths {
        let path_key = keys.path(*path_id);
        assert_eq!(
            PartialPathId::local(
                identities.fragment().ordinal(),
                u32::try_from(path_key).expect("a catalog position fits u32"),
            ),
            *path_id,
            "a persisted path's key must be the one its mounted id carries"
        );
        let mut variables: Vec<(StackVariableId, i64)> = Vec::new();
        let body = path_body(
            &mut shared,
            keys,
            identities,
            language,
            path,
            &mut variables,
        );
        let start = endpoint_lead(&mut shared, keys, identities, path.start());
        let end = endpoint_lead(&mut shared, keys, identities, path.end());
        let root_terminal = root_terminal_identity(&mut shared, identities, path);
        let root_endpoint =
            (path.end().node() == BindingNodeId::universal_root()).then(|| PreparedRootEndpoint {
                symbols: path
                    .end()
                    .symbols()
                    .fixed()
                    .iter()
                    .map(|symbol| {
                        (
                            signed_semantic(&mut shared, keys, identities, symbol.symbol()),
                            symbol.scopes().is_some(),
                        )
                    })
                    .collect(),
                open_tail: path.end().symbols().tail().is_some(),
            });
        rows.push(PreparedPathRow {
            path: path_key,
            start_node: node_key(keys, path.start().node()),
            start_lead_local: start.0,
            start_lead_shared: start.1,
            start_lead_scoped: start.2,
            end_node: node_key(keys, path.end().node()),
            end_lead_local: end.0,
            end_lead_shared: end.1,
            end_lead_scoped: end.2,
            root_terminal,
            root_endpoint,
            body,
            root_import_activation: path.root_import_activation(),
        });
    }
    PreparedPathRows {
        shared: shared.digests,
        rows,
    }
}

// ---------------------------------------------------------------------------
// Coverage gaps (milestone 6, port block 3)
// ---------------------------------------------------------------------------

/// One `resolution_gaps` row, with the lookup name still a slot.
///
/// The three key columns after `blob_id` are the question a reader asks:
/// `covers` says which frontier the gap qualifies, `subject` names the
/// reference, endpoint node or type frontier it is about, and `lookup` names
/// the shared lookup a candidate branch is keyed on. `gap` is the gap's own
/// local semantic key: it is unique within the blob, so it orders the group,
/// and it is also the identity a reverse gap-exclusion plan names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedGapRow {
    pub(crate) covers: i64,
    pub(crate) subject: i64,
    /// A slot in [`PreparedGapRows::shared`]; `None` is the stored 0, "every
    /// lookup".
    pub(crate) lookup: Option<u32>,
    pub(crate) gap: i64,
    pub(crate) reason: i64,
}

/// One `resolution_gap_reasons` row: where a reason came from (question 60).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedGapReasonRow {
    pub(crate) reason: i64,
    pub(crate) site: i64,
    pub(crate) origin: i64,
}

/// A blob's gap rows, the one provenance row per distinct reason, and the
/// shared lookup names the candidate rows name, in first-use order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PreparedGapRows {
    pub(crate) shared: Vec<[u8; 32]>,
    pub(crate) rows: Vec<PreparedGapRow>,
    pub(crate) reasons: Vec<PreparedGapReasonRow>,
}

/// `covers`, as the DDL comment lists it.
pub(crate) const COVERS_FRAGMENT: i64 = 0;
pub(crate) const COVERS_ENUMERATION: i64 = 1;
pub(crate) const COVERS_FORWARD_INVENTORY: i64 = 2;
pub(crate) const COVERS_REVERSE_INVENTORY: i64 = 3;
#[doc(hidden)]
pub const COVERS_REFERENCE: i64 = 4;
pub(crate) const COVERS_FORWARD_ENDPOINT: i64 = 5;
pub(crate) const COVERS_REVERSE_ENDPOINT: i64 = 6;
#[doc(hidden)]
pub const COVERS_TYPE_FRONTIER: i64 = 7;

/// One candidate direction's endpoint `covers` code.
pub(crate) const fn covers_candidate_endpoint(direction: LoweredCandidateDirection) -> i64 {
    match direction {
        LoweredCandidateDirection::Forward => COVERS_FORWARD_ENDPOINT,
        LoweredCandidateDirection::Reverse => COVERS_REVERSE_ENDPOINT,
    }
}

/// One candidate direction's fragment-wide inventory `covers` code.
pub(crate) const fn covers_candidate_inventory(direction: LoweredCandidateDirection) -> i64 {
    match direction {
        LoweredCandidateDirection::Forward => COVERS_FORWARD_INVENTORY,
        LoweredCandidateDirection::Reverse => COVERS_REVERSE_INVENTORY,
    }
}

/// A gap origin is its `ResolutionGapOriginKind`, which is in bijection with
/// `LoweringGapOrigin` (`kind` and `from_kind` are total and mutually
/// inverse), so the stored code is a position in an existing vocabulary and
/// this invents no numbering of its own.
#[doc(hidden)]
pub fn gap_origin_code(origin: LoweringGapOrigin) -> i64 {
    code(ALL_RESOLUTION_GAP_ORIGIN_KINDS, origin.kind())
}

pub(crate) fn gap_origin_from_code(
    value: i64,
) -> crate::analyzer::store::Result<LoweringGapOrigin> {
    Ok(LoweringGapOrigin::from_kind(from_code(
        ALL_RESOLUTION_GAP_ORIGIN_KINDS,
        value,
        "resolution gap origin kind",
    )?))
}

/// Every coverage gap of one blob, encoded.
///
/// One row per gap, plus one provenance row per minted reason. A reason can
/// carry several gaps (853,835 gap rows name 312,129 distinct reasons on
/// tract) and its provenance is a function of the reason, which the interior
/// holds the same way and this asserts here.
///
/// A gap is not a catalog semantic (#3737). Its `gap` key is its position in
/// the fragment's digest-ordered gap list, dense from zero and below the
/// `1 << 31` floor the selected stage allocates its own gap keys from, so a
/// blob cannot repeat one and no catalog row exists per gap.
pub(super) fn prepare_gap_rows(
    keys: &ResolutionLocalKeys,
    identities: &ResolutionIdentityCatalog,
    gaps: &[LoweredCoverageGap],
) -> PreparedGapRows {
    assert!(
        gaps.len() <= 1 << 31,
        "a blob's gap ordinals stay below the stage allocation floor: {}",
        gaps.len()
    );
    let mut shared = SharedNames::default();
    let mut rows = Vec::with_capacity(gaps.len());
    let mut provenance: HashMap<i64, PreparedGapReasonRow> = HashMap::default();
    let mut reasons = Vec::with_capacity(identities.gap_reasons.len());
    for (&reason, &(site, origin)) in &identities.gap_reasons {
        let row = PreparedGapReasonRow {
            reason: keys.semantic(reason),
            site: i64::from(site.get()),
            origin: gap_origin_code(origin),
        };
        assert!(provenance.insert(row.reason, row).is_none());
        reasons.push(row);
    }
    reasons.sort_unstable_by_key(|row| row.reason);
    // This is the per-blob write boundary. Keep this check always on: a
    // dangling completion reason persists successfully but cannot authenticate
    // when a selected reader later transports the answer to another worker.
    // Checking all catalog reasons also covers every path and answer completion.
    let dangling = identities
        .semantics()
        .iter()
        .filter(|&&(reason, identity)| {
            matches!(
                identity,
                crate::analyzer::resolution::ResolutionSemanticIdentity::GapReason(_)
            ) && !provenance.contains_key(&keys.semantic(reason))
        })
        .map(|&(reason, _)| (reason, identities.gap_reasons.get(&reason).copied()))
        .collect::<Vec<_>>();
    assert!(
        dangling.is_empty(),
        "prepared GapReason identities must have provenance rows (reason, site and origin): {dangling:?}"
    );
    for (gap_key, gap) in gaps.iter().enumerate() {
        let (covers, subject, lookup) = match gap.frontier() {
            LoweringCoverageFrontier::Fragment => (COVERS_FRAGMENT, 0, None),
            LoweringCoverageFrontier::Enumeration => (COVERS_ENUMERATION, 0, None),
            LoweringCoverageFrontier::CandidateInventory { direction } => {
                (covers_candidate_inventory(direction), 0, None)
            }
            LoweringCoverageFrontier::Reference { semantic, .. } => {
                (COVERS_REFERENCE, keys.semantic(semantic), None)
            }
            LoweringCoverageFrontier::Candidate {
                direction,
                endpoint,
                lookup,
            } => (
                covers_candidate_endpoint(direction),
                node_key(keys, endpoint),
                lookup.map(|semantic| shared.slot(shared_lookup_digest(identities, semantic))),
            ),
            LoweringCoverageFrontier::Type { frontier } => {
                (COVERS_TYPE_FRONTIER, keys.semantic(frontier), None)
            }
        };
        let reason = keys.semantic(gap.reason_semantic());
        rows.push(PreparedGapRow {
            covers,
            subject,
            lookup,
            gap: i64::try_from(gap_key).expect("a gap ordinal fits i64"),
            reason,
        });
        let row = PreparedGapReasonRow {
            reason,
            site: i64::from(gap.site().get()),
            origin: gap_origin_code(gap.origin()),
        };
        assert_eq!(
            provenance.get(&reason),
            Some(&row),
            "one gap reason retains one exact lowering provenance"
        );
    }
    PreparedGapRows {
        shared: shared.digests,
        rows,
        reasons,
    }
}

/// A candidate-endpoint gap's lookup is always a shared lookup recipe: both
/// production constructions bind it from `lookup_semantic`, and the catalog's
/// `finish` asserts every lookup recipe is `Shared` (lane ID, confirmed). The
/// invariant is stated where it is established, so no local-lookup value can
/// reach a row and no reader needs a branch for one.
fn shared_lookup_digest(identities: &ResolutionIdentityCatalog, semantic: SemanticId) -> [u8; 32] {
    let identity = identities
        .semantic_identity(semantic)
        .expect("a candidate gap lookup is registered in the identity catalog");
    let name = identity
        .shared_name()
        .expect("a candidate-endpoint gap lookup is always a shared lookup recipe");
    identities.shared_name_digest(name)
}

/// Every lookup recipe of one blob's catalog, as store-wide rows.
pub(super) fn prepare_lookup_recipe_rows(
    identities: &ResolutionIdentityCatalog,
) -> Vec<PreparedLookupRecipeRow> {
    identities
        .lookup_recipes()
        .iter()
        .map(|(semantic, recipe)| {
            let identity = identities
                .semantic_identity(*semantic)
                .expect("a catalog recipe's semantic is in its own catalog");
            let name = identity
                .shared_name()
                .expect("every lookup recipe is a shared identity");
            PreparedLookupRecipeRow {
                identity_digest: identities.shared_name_digest(name),
                semantic_language: identity_domain_code(recipe.identity_domain()),
                namespace: namespace_code(recipe.namespace()),
                spelling: recipe.spelling().to_owned(),
            }
        })
        .collect()
}

/// Every reference and definition site of one blob, encoded.
///
/// `keys` is the same dense numbering every other family uses, and
/// `prepare_lexical_rows` has already asserted that a site's number is its
/// semantic's key and its node's key, so nothing is re-derived here.
pub(super) fn prepare_site_rows(
    keys: &ResolutionLocalKeys,
    sites: &[LoweredSemanticSite],
) -> Vec<PreparedSiteRow> {
    sites
        .iter()
        .map(|site| {
            let metadata = site.published_site_metadata();
            let owner = site
                .reference_owner()
                .map(|owner| owner.map_or(-1, |semantic| keys.semantic(semantic)));
            let prefix = site
                .prefix_reference()
                .map(|prefix| prefix.map_or(-1, |semantic| keys.semantic(semantic)));
            PreparedSiteRow {
                site: i64::from(site.site().get()),
                role: semantic_role_code(site.role()),
                namespace: namespace_code(site.namespace()),
                site_kind: metadata.map(|metadata| site_kind_code(metadata.site_kind())),
                start_byte: metadata.map(|metadata| {
                    i64::try_from(metadata.start_byte()).expect("a source offset fits an integer")
                }),
                end_byte: metadata.map(|metadata| {
                    i64::try_from(metadata.end_byte()).expect("a source offset fits an integer")
                }),
                unqualified: metadata.map(|metadata| i64::from(metadata.unqualified())),
                owner,
                prefix,
                receiver_origin: site.receiver_origin().map(receiver_origin_code),
                go_spelling_namespace: metadata
                    .and_then(|row| row.go_spelling_namespace())
                    .map(namespace_code),
                go_definition_namespaces: site.go_definition_namespaces().map(|set| set.bits()),
                go_package_qualifier: metadata.is_some_and(|row| row.go_package_qualifier()),
            }
        })
        .collect()
}

use super::signed_semantic;

/// `(lead_local, lead_shared, lead_scoped)` for one endpoint.
fn endpoint_lead(
    shared: &mut SharedNames,
    keys: &ResolutionLocalKeys,
    identities: &ResolutionIdentityCatalog,
    endpoint: &EndpointSignature,
) -> (Option<i64>, Option<u32>, bool) {
    let Some(symbol) = endpoint.first_fixed_symbol() else {
        return (None, None, false);
    };
    let scoped = symbol.scopes().is_some();
    match signed_semantic(shared, keys, identities, symbol.symbol()) {
        PathBodyToken::Int(local) => (Some(local), None, scoped),
        PathBodyToken::Shared(slot) => (None, Some(slot), scoped),
        other => unreachable!("a signed semantic is one of two tokens, not {other:?}"),
    }
}

/// The shared name a reverse path terminating at the universal root with three
/// or more fixed symbols ends in.
fn root_terminal_identity(
    shared: &mut SharedNames,
    identities: &ResolutionIdentityCatalog,
    path: &PartialPath,
) -> Option<u32> {
    if path.end().node() != BindingNodeId::universal_root() {
        return None;
    }
    let fixed = path.end().symbols().fixed();
    if fixed.len() < 3 {
        return None;
    }
    let terminal = fixed
        .last()
        .expect("a three-symbol stack has a last symbol");
    let identity = identities
        .semantic_identity(terminal.symbol())
        .expect("a terminal symbol is in the catalog");
    identity
        .shared_name()
        .map(|name| shared.slot(identities.shared_name_digest(name)))
}

/// The per-path number of one stack variable, in order of first appearance in
/// the body's serialization order.
fn push_option(out: &mut Vec<PathBodyToken>, value: Option<i64>) {
    out.push(value.map_or(PathBodyToken::Null, PathBodyToken::Int));
}

/// `[start_symbols, start_symbol_tail, start_scopes, start_scope_tail,
/// end_symbols, end_symbol_tail, end_scopes, end_scope_tail, precedence,
/// witness, completion, owner_continued]`.
fn path_body(
    shared: &mut SharedNames,
    keys: &ResolutionLocalKeys,
    identities: &ResolutionIdentityCatalog,
    language: Language,
    path: &PartialPath,
    variables: &mut Vec<(StackVariableId, i64)>,
) -> Vec<PathBodyToken> {
    let mut out = Vec::new();
    out.push(PathBodyToken::Open);
    for endpoint in [path.start(), path.end()] {
        out.push(PathBodyToken::Open);
        for symbol in endpoint.symbols().fixed() {
            let signed = signed_semantic(shared, keys, identities, symbol.symbol());
            match symbol.scopes() {
                None => out.push(signed),
                Some(scopes) => {
                    out.push(PathBodyToken::Open);
                    out.push(signed);
                    out.push(PathBodyToken::Open);
                    for scope in scopes.fixed() {
                        out.push(PathBodyToken::Int(node_key(keys, *scope)));
                    }
                    out.push(PathBodyToken::Close);
                    push_option(
                        &mut out,
                        scopes
                            .tail()
                            .map(|variable| variable_number(variables, variable)),
                    );
                    out.push(PathBodyToken::Close);
                }
            }
        }
        out.push(PathBodyToken::Close);
        push_option(
            &mut out,
            endpoint
                .symbols()
                .tail()
                .map(|variable| variable_number(variables, variable)),
        );
        out.push(PathBodyToken::Open);
        for scope in endpoint.scopes().fixed() {
            out.push(PathBodyToken::Int(node_key(keys, *scope)));
        }
        out.push(PathBodyToken::Close);
        push_option(
            &mut out,
            endpoint
                .scopes()
                .tail()
                .map(|variable| variable_number(variables, variable)),
        );
    }
    out.push(PathBodyToken::Open);
    for step in path.precedence() {
        let signed = signed_semantic(shared, keys, identities, step.semantic);
        out.push(PathBodyToken::Open);
        out.push(PathBodyToken::Int(code(ALL_PRECEDENCE_TIERS, step.tier)));
        out.push(PathBodyToken::Int(i64::from(step.ordinal)));
        out.push(signed);
        out.push(PathBodyToken::Close);
    }
    out.push(PathBodyToken::Close);
    out.push(PathBodyToken::Open);
    for step in path.witness() {
        match step {
            WitnessStep::Node(node) => out.push(PathBodyToken::Int(node_key(keys, *node))),
            WitnessStep::Candidate { semantic, outcome } => {
                let signed = signed_semantic(shared, keys, identities, *semantic);
                out.push(PathBodyToken::Open);
                out.push(PathBodyToken::Int(1));
                out.push(signed);
                out.push(PathBodyToken::Int(candidate_outcome_code(*outcome)));
                out.push(PathBodyToken::Close);
            }
            WitnessStep::Boundary { semantic, status } => {
                let signed = signed_semantic(shared, keys, identities, *semantic);
                out.push(PathBodyToken::Open);
                out.push(PathBodyToken::Int(2));
                out.push(signed);
                out.push(PathBodyToken::Int(code(ALL_BOUNDARY_STATUSES, *status)));
                out.push(PathBodyToken::Close);
            }
        }
    }
    out.push(PathBodyToken::Close);
    write_completion(&mut out, keys, path.completion());
    out.push(PathBodyToken::Int(i64::from(path.owner_continued())));
    if language == Language::Rust {
        out.push(PathBodyToken::Int(
            path.rust_lexical_shadowability()
                .map(i64::from)
                .unwrap_or(-1),
        ));
    }
    if crate::analyzer::resolution::fact_source::language_has_jvm_semantics(language) {
        out.push(PathBodyToken::Open);
        out.push(PathBodyToken::Open);
        for record in path.lexical_choices() {
            assert_eq!(record.source_fragment, identities.fragment());
            out.push(PathBodyToken::Open);
            out.push(PathBodyToken::Int(keys.path(record.source_path)));
            out.push(PathBodyToken::Int(node_key(keys, record.owner)));
            out.push(PathBodyToken::Int(i64::from(record.segment_position)));
            out.push(PathBodyToken::Open);
            for step in record.precedence.iter() {
                out.push(PathBodyToken::Open);
                out.push(PathBodyToken::Int(code(ALL_PRECEDENCE_TIERS, step.tier)));
                out.push(PathBodyToken::Int(i64::from(step.ordinal)));
                out.push(signed_semantic(shared, keys, identities, step.semantic));
                out.push(PathBodyToken::Close);
            }
            out.push(PathBodyToken::Close);
            write_completion(
                &mut out,
                keys,
                &ResolutionCompletion::incomplete([record.reason]),
            );
            out.push(PathBodyToken::Close);
        }
        out.push(PathBodyToken::Close);
        push_option(
            &mut out,
            path.addressed_lexical_choice()
                .map(|index| i64::try_from(index).expect("an occurrence index fits i64")),
        );
        out.push(PathBodyToken::Int(i64::from(path.segment_count())));
        out.push(PathBodyToken::Close);
    }
    out.push(PathBodyToken::Close);
    out
}

fn write_completion(
    out: &mut Vec<PathBodyToken>,
    keys: &ResolutionLocalKeys,
    completion: &ResolutionCompletion,
) {
    out.push(PathBodyToken::Open);
    if let ResolutionCompletion::Incomplete(reasons) = completion {
        for reason in reasons.iter() {
            out.push(PathBodyToken::Open);
            out.push(PathBodyToken::Int(code(
                ALL_RESOLUTION_COMPLETION_REASON_KINDS,
                reason.kind(),
            )));
            match reason {
                ResolutionIncompleteReason::CyclicExpansion(path) => {
                    out.push(PathBodyToken::Int(keys.path(*path)));
                }
                ResolutionIncompleteReason::InconsistentPrecedence(semantic)
                | ResolutionIncompleteReason::UnsupportedSemantic(semantic) => {
                    out.push(PathBodyToken::Int(keys.semantic(*semantic)));
                }
                ResolutionIncompleteReason::OpenBoundary {
                    semantic, status, ..
                } => {
                    out.push(PathBodyToken::Int(keys.semantic(*semantic)));
                    out.push(PathBodyToken::Int(code(ALL_BOUNDARY_STATUSES, *status)));
                }
                other => panic!("a lowered completion cannot carry {other:?}"),
            }
            out.push(PathBodyToken::Close);
        }
    }
    out.push(PathBodyToken::Close);
}

/// Render an encoded body to the JSON text the writer wraps in `jsonb(...)`,
/// with each shared slot replaced by minus the id the writer interned for it.
pub(crate) fn render_path_body(body: &[PathBodyToken], shared_ids: &[i64]) -> String {
    let mut out = String::with_capacity(body.len() * 3);
    for token in body {
        if !out.is_empty() && !out.ends_with('[') && !matches!(token, PathBodyToken::Close) {
            out.push(',');
        }
        match token {
            PathBodyToken::Open => out.push('['),
            PathBodyToken::Close => out.push(']'),
            PathBodyToken::Null => out.push_str("null"),
            PathBodyToken::Int(value) => out.push_str(&value.to_string()),
            PathBodyToken::Shared(slot) => {
                let id = shared_ids[usize::try_from(*slot).expect("a slot fits usize")];
                assert!(id > 0, "an interned identity id is positive: {id}");
                out.push('-');
                out.push_str(&id.to_string());
            }
            PathBodyToken::Text(value) => {
                out.push_str(&serde_json::to_string(value).expect("body text serializes as JSON"))
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// What a body's integers mean in one blob, for the reader that turns rows
/// back into the engine's own `PartialPath`.
///
/// Everything here is a property of one blob and lives for one hydration call.
/// The catalog is the interior's own `Catalog` page, which every measured
/// route already opens. A shared name needs nothing here at all any more: the
/// body's `-id` **is** the identity, so the decoder builds the `SemanticId`
/// from it and the second statement that used to fetch those names' digests is
/// gone. `node`, `path` and `variable` below lose their catalog the same way
/// when milestone 4's stage 1b shrinks the other four identities.
pub(crate) struct PathBodyContext {
    pub(crate) fragment: BindingFragmentId,
}

impl PathBodyContext {
    fn checked_semantic(&self, signed: i64) -> crate::analyzer::store::Result<SemanticId> {
        if signed < 0 {
            let id = signed
                .checked_neg()
                .filter(|id| *id < i64::from(SharedNameId::PER_REQUEST_BASE))
                .ok_or_else(|| {
                    StoreError::corrupt(format!("invalid stored shared identity: {signed}"))
                })?;
            Ok(SemanticId::shared_name(SharedNameId::interned(id)))
        } else {
            Ok(SemanticId::local(
                self.fragment.ordinal(),
                checked_u32(signed, "semantic")?,
            ))
        }
    }
    fn checked_node(&self, key: i64) -> crate::analyzer::store::Result<BindingNodeId> {
        if key == -1 {
            Ok(BindingNodeId::universal_root())
        } else {
            Ok(BindingNodeId::local(
                self.fragment.ordinal(),
                checked_u32(key, "node")?,
            ))
        }
    }
    fn checked_variable(&self, number: i64) -> crate::analyzer::store::Result<StackVariableId> {
        Ok(StackVariableId::local(
            self.fragment.ordinal(),
            checked_u32(number, "variable")?,
        ))
    }
    fn checked_path(&self, key: i64) -> crate::analyzer::store::Result<PartialPathId> {
        Ok(PartialPathId::local(
            self.fragment.ordinal(),
            checked_u32(key, "path")?,
        ))
    }
}

/// One JSON element of a body, as `serde_json` hands it over.
type Element = serde_json::Value;

fn checked_u32(value: i64, what: &str) -> crate::analyzer::store::Result<u32> {
    u32::try_from(value)
        .map_err(|_| StoreError::corrupt(format!("stored {what} does not fit u32: {value}")))
}
fn checked_integer(value: &Element, what: &str) -> crate::analyzer::store::Result<i64> {
    super::stored_integer(value, what)
}
fn checked_array<'a>(
    value: &'a Element,
    what: &str,
) -> crate::analyzer::store::Result<&'a [Element]> {
    super::require_array(value, |value| {
        format!("stored {what} is not an array: {value}")
    })
}
fn checked_arity<'a>(
    value: &'a Element,
    what: &str,
    len: usize,
) -> crate::analyzer::store::Result<&'a [Element]> {
    let cells = checked_array(value, what)?;
    if cells.len() != len {
        return Err(StoreError::corrupt(format!(
            "stored {what} has invalid arity: {}",
            cells.len()
        )));
    }
    Ok(cells)
}
/// One stored path body, parsed once.
pub(crate) struct ParsedPathBody(Vec<Element>);

impl ParsedPathBody {
    // Iterative walk: nested arrays may be arbitrarily deep. Include allocated
    // capacities, and conservatively charge object entries for tree overhead.
    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        let mut bytes = self.0.capacity() * std::mem::size_of::<Element>();
        let mut pending: Vec<_> = self.0.iter().collect();
        while let Some(value) = pending.pop() {
            match value {
                Element::Array(values) => {
                    bytes += values.capacity() * std::mem::size_of::<Element>();
                    pending.extend(values);
                }
                Element::String(value) => bytes += value.capacity(),
                Element::Object(values) => {
                    bytes += values.len() * (std::mem::size_of::<Element>() + 128);
                    for (key, value) in values {
                        bytes += key.capacity();
                        pending.push(value);
                    }
                }
                _ => {}
            }
        }
        bytes
    }
}

pub(crate) fn parse_path_body(body: &str) -> crate::analyzer::store::Result<ParsedPathBody> {
    let document: Element = serde_json::from_str(body).map_err(|error| {
        StoreError::corrupt(format!("stored path body is invalid JSON: {error}"))
    })?;
    let cells = document
        .as_array()
        .ok_or_else(|| StoreError::corrupt("stored path body must be an array"))?;
    if !matches!(cells.len(), 11..=13) {
        return Err(StoreError::corrupt(format!(
            "stored path body has invalid arity: {}",
            cells.len()
        )));
    }
    Ok(ParsedPathBody(cells.to_vec()))
}

/// Rebuild one path row's `PartialPath`.
///
/// The two endpoint nodes are the row's own key columns: they are what
/// stitching seeks by, so they are columns and not body positions.
pub(crate) fn decode_path_row(
    context: &PathBodyContext,
    language: Language,
    start_node: i64,
    end_node: i64,
    body: &ParsedPathBody,
    root_import_activation: Option<u32>,
) -> crate::analyzer::store::Result<PartialPath> {
    let cells = &body.0;
    let start = decode_endpoint(context, context.checked_node(start_node)?, &cells[0..4])?;
    let end = decode_endpoint(context, context.checked_node(end_node)?, &cells[4..8])?;
    let precedence = decode_precedence(context, &cells[8])?;
    let witness = checked_array(&cells[9], "witness")?
        .iter()
        .map(|step| decode_witness_step(context, step))
        .collect::<crate::analyzer::store::Result<Vec<_>>>()?;
    let owner_continued = match cells
        .get(11)
        .map(|cell| checked_integer(cell, "owner continuation"))
        .transpose()?
    {
        None | Some(0) => false,
        Some(1) => true,
        Some(value) => {
            return Err(StoreError::corrupt(format!(
                "invalid owner continuation: {value}"
            )));
        }
    };
    let mut path = PartialPath::new(
        start,
        end,
        precedence,
        witness,
        decode_completion(context, &cells[10])?,
    )
    .with_root_import_activation(root_import_activation);
    if language == Language::Rust {
        let shadowable = match cells
            .get(12)
            .map(|v| checked_integer(v, "Rust lexical shadowability"))
            .transpose()?
        {
            None | Some(-1) => None,
            Some(0) => Some(false),
            Some(1) => Some(true),
            Some(value) => {
                return Err(StoreError::corrupt(format!(
                    "invalid Rust lexical shadowability: {value}"
                )));
            }
        };
        path = path.with_rust_lexical_shadowability(shadowable);
    }
    if crate::analyzer::resolution::fact_source::language_has_jvm_semantics(language) {
        let metadata = checked_arity(
            cells
                .get(12)
                .ok_or_else(|| StoreError::corrupt("missing JVM lexical metadata"))?,
            "lexical metadata",
            3,
        )?;
        let records = checked_array(&metadata[0], "lexical records")?
            .iter()
            .map(|cell| {
                let cell = checked_arity(cell, "lexical record", 5)?;
                Ok(LexicalChoiceRecord {
                    source_fragment: context.fragment,
                    source_path: context
                        .checked_path(checked_integer(&cell[0], "lexical source path")?)?,
                    owner: context.checked_node(checked_integer(&cell[1], "lexical owner")?)?,
                    segment_position: checked_u32(
                        checked_integer(&cell[2], "lexical position")?,
                        "lexical position",
                    )?,
                    precedence: decode_precedence(context, &cell[3])?.into_boxed_slice(),
                    reason: lexical_choice_reason(&cell[4], |cell| {
                        decode_completion(context, cell)
                    })?,
                })
            })
            .collect::<crate::analyzer::store::Result<Vec<_>>>()?
            .into_boxed_slice();
        let addressed = if metadata[1].is_null() {
            None
        } else {
            let value = checked_integer(&metadata[1], "addressed occurrence")?;
            Some(usize::try_from(value).map_err(|_| {
                StoreError::corrupt(format!("invalid addressed occurrence: {value}"))
            })?)
        };
        let count = checked_u32(
            checked_integer(&metadata[2], "segment count")?,
            "segment count",
        )?;
        if count == 0 || addressed.is_some_and(|index| index >= records.len()) {
            return Err(StoreError::corrupt(
                "invalid lexical metadata address or segment count",
            ));
        }
        path = path.with_lexical_metadata(records, addressed, count);
    }
    Ok(if owner_continued {
        path.with_owner_continued()
    } else {
        path
    })
}

fn decode_precedence(
    context: &PathBodyContext,
    cell: &Element,
) -> crate::analyzer::store::Result<Vec<PrecedenceStep>> {
    checked_array(cell, "precedence")?
        .iter()
        .map(|step| {
            let step = checked_arity(step, "precedence step", 3)?;
            Ok(PrecedenceStep {
                tier: from_code::<PrecedenceTier>(
                    ALL_PRECEDENCE_TIERS,
                    checked_integer(&step[0], "precedence tier")?,
                    "precedence tier",
                )?,
                ordinal: checked_u32(
                    checked_integer(&step[1], "precedence ordinal")?,
                    "precedence ordinal",
                )?,
                semantic: context
                    .checked_semantic(checked_integer(&step[2], "precedence semantic")?)?,
            })
        })
        .collect()
}

/// The four positions of one endpoint, as the candidate match selects them.
///
/// The match decides admission on one endpoint and rejects almost every row a
/// bucket offers, so it reads those four positions and never the rest of the
/// path. The whole body is read only where a path is needed, by
/// `hydrate_candidate_paths`.
#[derive(Clone)]
pub(crate) struct ParsedEndpointCells(Vec<Element>);

impl ParsedEndpointCells {
    /// Conservative heap-byte estimate for exact-read memo byte accounting.
    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        fn element_heap_bytes(element: &Element) -> usize {
            match element {
                Element::Null | Element::Bool(_) | Element::Number(_) => 0,
                Element::String(text) => text.capacity(),
                Element::Array(items) => items
                    .capacity()
                    .saturating_mul(std::mem::size_of::<Element>())
                    .saturating_add(items.iter().map(element_heap_bytes).sum::<usize>()),
                Element::Object(map) => map
                    .iter()
                    .map(|(key, value)| {
                        key.capacity()
                            .saturating_add(std::mem::size_of::<(String, Element)>())
                            .saturating_add(element_heap_bytes(value))
                    })
                    .sum(),
            }
        }
        self.0
            .capacity()
            .saturating_mul(std::mem::size_of::<Element>())
            .saturating_add(self.0.iter().map(element_heap_bytes).sum::<usize>())
    }
}

pub(crate) fn parse_endpoint_cells(
    cells: &str,
) -> crate::analyzer::store::Result<ParsedEndpointCells> {
    let document: Element = serde_json::from_str(cells).map_err(|error| {
        StoreError::corrupt(format!("stored endpoint is invalid JSON: {error}"))
    })?;
    let cells = document
        .as_array()
        .ok_or_else(|| StoreError::corrupt("stored endpoint must be an array"))?;
    if cells.len() != 4 {
        return Err(StoreError::corrupt(format!(
            "stored endpoint has invalid arity: {}",
            cells.len()
        )));
    }
    Ok(ParsedEndpointCells(cells.to_vec()))
}

/// One endpoint, for a candidate match's admission test.
pub(crate) fn decode_selected_endpoint(
    context: &PathBodyContext,
    node: i64,
    cells: &ParsedEndpointCells,
) -> crate::analyzer::store::Result<EndpointSignature> {
    decode_endpoint(context, context.checked_node(node)?, &cells.0)
}

fn decode_witness_step(
    context: &PathBodyContext,
    step: &Element,
) -> crate::analyzer::store::Result<WitnessStep> {
    if let Some(node) = step.as_i64() {
        return Ok(WitnessStep::Node(context.checked_node(node)?));
    }
    let step = checked_arity(step, "witness step", 3)?;
    let semantic = context.checked_semantic(checked_integer(&step[1], "witness semantic")?)?;
    let payload = checked_integer(&step[2], "witness payload")?;
    match checked_integer(&step[0], "witness kind")? {
        1 => Ok(WitnessStep::Candidate {
            semantic,
            outcome: candidate_outcome_from_code(payload)?,
        }),
        2 => Ok(WitnessStep::Boundary {
            semantic,
            status: from_code::<BoundaryStatus>(ALL_BOUNDARY_STATUSES, payload, "boundary status")?,
        }),
        other => Err(StoreError::corrupt(format!(
            "invalid witness kind: {other}"
        ))),
    }
}

fn decode_endpoint(
    context: &PathBodyContext,
    node: BindingNodeId,
    cells: &[Element],
) -> crate::analyzer::store::Result<EndpointSignature> {
    if cells.len() != 4 {
        return Err(StoreError::corrupt("stored endpoint must have four cells"));
    }
    let symbols = checked_array(&cells[0], "symbol stack")?
        .iter()
        .map(|symbol| decode_symbol(context, symbol))
        .collect::<crate::analyzer::store::Result<Vec<_>>>()?;
    let tail = |cell: &Element| -> crate::analyzer::store::Result<Option<StackVariableId>> {
        if cell.is_null() {
            Ok(None)
        } else {
            Ok(Some(
                context.checked_variable(checked_integer(cell, "stack tail")?)?,
            ))
        }
    };
    let scopes = checked_array(&cells[2], "scope stack")?
        .iter()
        .map(|scope| context.checked_node(checked_integer(scope, "scope")?))
        .collect::<crate::analyzer::store::Result<Vec<_>>>()?;
    Ok(EndpointSignature::new_scoped(
        node,
        StackPattern::new(symbols, tail(&cells[1])?),
        StackPattern::new(scopes, tail(&cells[3])?),
    ))
}

fn decode_symbol(
    context: &PathBodyContext,
    symbol: &Element,
) -> crate::analyzer::store::Result<PartialScopedSymbol> {
    if let Some(signed) = symbol.as_i64() {
        return Ok(PartialScopedSymbol::unscoped(
            context.checked_semantic(signed)?,
        ));
    }
    let cells = checked_arity(symbol, "scoped symbol", 3)?;
    let scopes = checked_array(&cells[1], "symbol scope stack")?
        .iter()
        .map(|scope| context.checked_node(checked_integer(scope, "symbol scope")?))
        .collect::<crate::analyzer::store::Result<Vec<_>>>()?;
    let tail = if cells[2].is_null() {
        None
    } else {
        Some(context.checked_variable(checked_integer(&cells[2], "symbol scope tail")?)?)
    };
    Ok(PartialScopedSymbol::scoped(
        context.checked_semantic(checked_integer(&cells[0], "scoped symbol semantic")?)?,
        StackPattern::new(scopes, tail),
    ))
}

pub(in crate::analyzer::store) fn lexical_choice_reason(
    cell: &Element,
    decode: impl FnOnce(&Element) -> crate::analyzer::store::Result<ResolutionCompletion>,
) -> crate::analyzer::store::Result<ResolutionIncompleteReason> {
    // Check before decoding: an empty incomplete bucket is invalid, and
    // completion canonicalization would hide duplicate persisted reasons.
    if !cell.as_array().is_some_and(|reasons| reasons.len() == 1) {
        return Err(StoreError::corrupt(format!(
            "a lexical choice completion has exactly one reason: {cell}"
        )));
    }
    let completion = decode(cell)?;
    if let ResolutionCompletion::Incomplete(reasons) = &completion {
        let mut reasons = reasons.iter().copied();
        if let Some(reason) = reasons.next()
            && reasons.next().is_none()
        {
            return Ok(reason);
        }
    }
    Err(StoreError::corrupt(format!(
        "a lexical choice record has exactly one incomplete reason: {completion:?}"
    )))
}

fn decode_completion(
    context: &PathBodyContext,
    cells: &Element,
) -> crate::analyzer::store::Result<ResolutionCompletion> {
    use brokk_bifrost_core::analyzer::structural::resolution::ResolutionCompletionReasonKind as Kind;
    let reasons = checked_array(cells, "completion")?;
    if reasons.is_empty() {
        return Ok(ResolutionCompletion::Complete);
    }
    let mut decoded = Vec::new();
    for reason in reasons {
        let reason = checked_array(reason, "completion reason")?;
        let tag = reason
            .first()
            .ok_or_else(|| StoreError::corrupt("missing completion tag"))?;
        let kind = from_code(
            ALL_RESOLUTION_COMPLETION_REASON_KINDS,
            checked_integer(tag, "completion kind")?,
            "completion kind",
        )?;
        let expected = if matches!(kind, Kind::OpenBoundary) {
            3
        } else {
            2
        };
        if reason.len() != expected {
            return Err(StoreError::corrupt(format!(
                "invalid completion arity: {}",
                reason.len()
            )));
        }
        let payload = checked_integer(&reason[1], "completion payload")?;
        decoded.push(match kind {
            Kind::CyclicExpansion => {
                ResolutionIncompleteReason::CyclicExpansion(context.checked_path(payload)?)
            }
            Kind::InconsistentPrecedence => ResolutionIncompleteReason::InconsistentPrecedence(
                context.checked_semantic(payload)?,
            ),
            Kind::UnsupportedSemantic => {
                ResolutionIncompleteReason::UnsupportedSemantic(context.checked_semantic(payload)?)
            }
            Kind::OpenBoundary => ResolutionIncompleteReason::OpenBoundary {
                semantic: context.checked_semantic(payload)?,
                status: from_code(
                    ALL_BOUNDARY_STATUSES,
                    checked_integer(&reason[2], "boundary status")?,
                    "boundary status",
                )?,
                provenance: None,
            },
        });
    }
    Ok(ResolutionCompletion::incomplete(decoded))
}

/// One recipe row, decoded into the value the engine holds.
pub(crate) fn decode_lookup_recipe(
    semantic_language: i64,
    namespace: i64,
    spelling: &str,
) -> crate::analyzer::store::Result<ResolutionLookupSemanticRecipe> {
    Ok(ResolutionLookupSemanticRecipe::new_in_domain(
        identity_domain_from_code(semantic_language)?,
        namespace_from_code(namespace)?,
        spelling,
    ))
}

/// A persisted recipe already carries the canonical digest used to intern it.
pub(crate) fn decode_stored_lookup_recipe(
    semantic_language: i64,
    namespace: i64,
    spelling: &str,
    name_digest: [u8; 32],
) -> crate::analyzer::store::Result<ResolutionLookupSemanticRecipe> {
    Ok(ResolutionLookupSemanticRecipe::from_name_digest(
        identity_domain_from_code(semantic_language)?,
        namespace_from_code(namespace)?,
        spelling,
        name_digest,
    ))
}

#[cfg(test)]
mod identity_domain_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15702: persisted lexical choice completion cardinality panicked path decoding"
    )]
    fn corrupt_lexical_choice_completion_cardinality_fails_closed() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        let body = serde_json::json!([
            [],
            null,
            [],
            null,
            [],
            null,
            [],
            null,
            [],
            [],
            [],
            0,
            [[[0, 0, 0, [], [[3, 0]]]], null, 1]
        ]);
        conn.execute("INSERT INTO resolution_paths(blob_id,path,start_node,end_node,start_lead_scoped,end_lead_scoped,body) VALUES(1,0,0,0,0,0,jsonb(?1))", [body.to_string()]).unwrap();
        let context = PathBodyContext {
            fragment: BindingFragmentId::at_ordinal(0),
        };
        let read = || {
            let body: String = conn
                .query_row("SELECT json(body) FROM resolution_paths", [], |row| {
                    row.get(0)
                })
                .unwrap();
            decode_path_row(
                &context,
                Language::Java,
                0,
                0,
                &parse_path_body(&body).unwrap(),
                None,
            )
        };
        assert_eq!(read().unwrap().lexical_choices().len(), 1);
        for completion in [serde_json::json!([]), serde_json::json!([[3, 0], [3, 0]])] {
            conn.execute(
                "UPDATE resolution_paths SET body=jsonb_set(body,'$[12][0][0][4]',jsonb(?1))",
                [completion.to_string()],
            )
            .unwrap();
            let error = read().unwrap_err();
            assert!(error.is_corrupt(), "{completion}: {error:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: a persisted vocabulary code outside its vocabulary panicked the reader"
    )]
    fn out_of_vocabulary_codes_fail_closed_as_corrupt_rows() {
        let negative = from_code(&[1_u8, 2], -1, "test vocabulary").unwrap_err();
        let past_end = from_code(&[1_u8, 2], 2, "test vocabulary").unwrap_err();
        assert_eq!(from_code(&[1_u8, 2], 1, "test vocabulary").unwrap(), 2);
        for error in [&negative, &past_end] {
            assert!(error.is_corrupt(), "{error:?}");
            assert!(error.to_string().contains("test vocabulary"), "{error}");
        }
        let language_count = i64::try_from(Language::ALL.len()).unwrap();
        for error in [
            language_from_code(language_count).unwrap_err(),
            language_from_code(-2).unwrap_err(),
            // `Language::None` is a language code, but no analyzable domain.
            identity_domain_from_code(language_code(Language::None)).unwrap_err(),
            identity_domain_from_code(language_count).unwrap_err(),
            namespace_from_code(-1).unwrap_err(),
            namespace_from_code(i64::try_from(ALL_RESOLUTION_NAMESPACES.len()).unwrap())
                .unwrap_err(),
            gap_origin_from_code(-1).unwrap_err(),
            gap_origin_from_code(i64::try_from(ALL_RESOLUTION_GAP_ORIGIN_KINDS.len()).unwrap())
                .unwrap_err(),
            candidate_outcome_from_code(i64::MIN).unwrap_err(),
            candidate_outcome_from_code(-1).unwrap_err(),
            candidate_outcome_from_code(i64::MAX).unwrap_err(),
        ] {
            assert!(error.is_corrupt(), "{error:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12450: typed gap provenance must preserve persisted origin codes"
    )]
    fn gap_origin_codes_round_trip_after_core_relocation() {
        use brokk_bifrost_core::analyzer::structural::resolution::{
            ResolutionGapOrigin, ResolutionGapOriginKind, gap_origin_is_deterministic,
        };
        for (index, &kind) in ALL_RESOLUTION_GAP_ORIGIN_KINDS.iter().enumerate() {
            let origin = ResolutionGapOrigin::from_kind(kind);
            assert_eq!(origin.kind(), kind);
            assert_eq!(gap_origin_code(origin), index as i64);
            assert_eq!(
                gap_origin_from_code(index as i64).expect("in-vocabulary gap origin code"),
                origin
            );
            assert_eq!(
                gap_origin_is_deterministic(&origin),
                matches!(
                    kind,
                    ResolutionGapOriginKind::UnsupportedLiteralReceiver
                        | ResolutionGapOriginKind::UnknownMacroMeaning
                        | ResolutionGapOriginKind::UnsuffixedIntegerLiteral
                        | ResolutionGapOriginKind::UnsuffixedFloatLiteral
                )
            );
        }
    }

    #[test]
    fn lookup_identity_domain_storage_codes_round_trip_without_changing_non_jvm_codes() {
        let rust = ResolutionIdentityDomain::Language(Language::Rust);
        let go = ResolutionIdentityDomain::Language(Language::Go);

        assert_eq!(identity_domain_code(ResolutionIdentityDomain::Jvm), -1);
        assert_eq!(
            identity_domain_from_code(identity_domain_code(ResolutionIdentityDomain::Jvm))
                .expect("in-vocabulary identity domain code"),
            ResolutionIdentityDomain::Jvm
        );
        for domain in [rust, go] {
            let code = identity_domain_code(domain);
            let language = match domain {
                ResolutionIdentityDomain::Language(language) => language,
                ResolutionIdentityDomain::Jvm => unreachable!(),
            };
            assert_eq!(code, language_code(language));
            assert_eq!(
                identity_domain_from_code(code).expect("in-vocabulary identity domain code"),
                domain
            );
        }
    }
}
