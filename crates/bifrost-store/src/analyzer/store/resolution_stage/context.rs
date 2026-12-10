//! Immutable request-owned path contexts, addressed only by an explicit token.

use super::{SelectedResolutionStage, codec, lexical};
use crate::CancellationToken;
use crate::analyzer::resolution::{CandidatePathIdentity, PartialPath, SelectedContextPathToken};
use crate::analyzer::store::resolution::with_resolution_read_progress_handler;
use crate::analyzer::store::resolution_selection::{
    SelectedResolutionMountInventory, SelectedResolutionTempTransaction,
};
use crate::analyzer::store::{Result, StoreError};
use rusqlite::{Connection, OptionalExtension, params};
use std::sync::OnceLock;

// Every writer of the context tables is a plain INSERT under the
// publication's freshly minted token (`publish_context_paths`). The context
// publication audit (`connection_authorizer.rs`) relies on this: SQLite's
// authorizer reports no action for the row a conflict clause (`OR REPLACE`,
// `ON CONFLICT`) deletes, so such a writer could replace an earlier, immutable
// publication unseen. `context_writers_have_no_conflict_clause` lists every
// writer; add new ones there.

/// Registers one context token; the Rust forward builder classifies it.
pub(in crate::analyzer::store) const INSERT_CONTEXT_SQL: &str =
    "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)";

#[doc(hidden)]
pub const REUSED_CONTEXT_CELL_COPY: &str = "INSERT INTO temp.selected_resolution_context_paths(context_id,host_ordinal,path,start_node,end_node,start_lead_key,start_lead_shared,end_lead_key,end_lead_shared,body,start_fixed_key,start_open_tail,end_fixed_key,end_open_tail) SELECT ?2,source.host_ordinal,source.path,source.start_node,source.end_node,source.start_lead_key,source.start_lead_shared,source.end_lead_key,source.end_lead_shared,source.body,source.start_fixed_key,source.start_open_tail,source.end_fixed_key,source.end_open_tail FROM json_each(?1) input CROSS JOIN temp.selected_resolution_context_paths source ON source.context_id=input.value->>0 AND source.host_ordinal=input.value->>1 AND source.path=input.value->>2 WHERE NOT EXISTS (SELECT 1 FROM temp.selected_resolution_context_paths target WHERE target.context_id=?2 AND target.host_ordinal=source.host_ordinal AND target.path=source.path)";

#[doc(hidden)]
pub const REUSED_CONTEXT_CELL_MEMBERSHIP: &str = "SELECT count(source.path),coalesce(sum(target.path IS NOT NULL AND NOT (source.start_node=target.start_node AND source.end_node=target.end_node AND source.start_lead_key IS target.start_lead_key AND source.start_lead_shared IS target.start_lead_shared AND source.end_lead_key IS target.end_lead_key AND source.end_lead_shared IS target.end_lead_shared AND source.body IS target.body)),0) FROM json_each(?1) input LEFT JOIN temp.selected_resolution_context_paths source ON source.context_id=input.value->>0 AND source.host_ordinal=input.value->>1 AND source.path=input.value->>2 LEFT JOIN temp.selected_resolution_context_paths target ON target.context_id=?2 AND target.host_ordinal=source.host_ordinal AND target.path=source.path";

const INSERT_CONTEXT_PATH_PREFIX: &str = "INSERT INTO temp.selected_resolution_context_paths(context_id,host_ordinal,path,start_node,end_node,start_lead_key,start_lead_shared,end_lead_key,end_lead_shared,body,start_fixed_key,start_open_tail,end_fixed_key,end_open_tail) VALUES";
const INSERT_CONTEXT_PATH_ROW_SQL: &str = "(?, ?, ?, ?, ?, ?, ?, ?, ?, jsonb(?), ?, ?, ?, ?)";
const INSERT_CONTEXT_PATH_SQL: &str = "INSERT INTO temp.selected_resolution_context_paths(context_id,host_ordinal,path,start_node,end_node,start_lead_key,start_lead_shared,end_lead_key,end_lead_shared,body,start_fixed_key,start_open_tail,end_fixed_key,end_open_tail) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,jsonb(?10),?11,?12,?13,?14)";
/// Host existence for a whole batch of context paths.
const CONTEXT_PATH_MISSING_HOST_SQL: &str = "SELECT requested.value FROM json_each(?1) requested LEFT JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=requested.value WHERE mount.mount_ordinal IS NULL";
/// Keys already present in the target context.
const CONTEXT_PATH_EXISTING_KEYS_SQL: &str = "SELECT p.host_ordinal, p.path FROM json_each(?1) requested CROSS JOIN temp.selected_resolution_context_paths p ON p.context_id=?2 AND p.host_ordinal=requested.value->>0 AND p.path=requested.value->>1";
/// The original per-candidate state check, kept for rows whose key already exists.
const CONTEXT_PATH_ROW_STATE_SQL: &str = "SELECT CASE WHEN p.path IS NULL THEN NULL ELSE p.start_node=?4 AND p.end_node=?5 AND p.start_lead_key IS ?6 AND p.start_lead_shared IS ?7 AND p.end_lead_key IS ?8 AND p.end_lead_shared IS ?9 AND p.body IS jsonb(?10) END FROM temp.selected_resolution_mounts m LEFT JOIN temp.selected_resolution_context_paths p ON p.context_id=?1 AND p.host_ordinal=m.mount_ordinal AND p.path=?3 WHERE m.mount_ordinal=?2";

const CONTEXT_DELTA_COPY: &str = "INSERT INTO temp.selected_resolution_context_paths(context_id,host_ordinal,path,start_node,end_node,start_lead_key,start_lead_shared,end_lead_key,end_lead_shared,body,start_fixed_key,start_open_tail,end_fixed_key,end_open_tail) SELECT ?1,p.host_ordinal,p.path,p.start_node,p.end_node,p.start_lead_key,p.start_lead_shared,p.end_lead_key,p.end_lead_shared,p.body,p.start_fixed_key,p.start_open_tail,p.end_fixed_key,p.end_open_tail FROM temp.selected_resolution_context_paths p WHERE p.context_id=?2 AND NOT EXISTS (SELECT 1 FROM temp.selected_resolution_context_paths b WHERE b.context_id=?3 AND b.host_ordinal=p.host_ordinal AND b.path=p.path)";

pub(super) fn schema_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| format!(r#"
CREATE TEMP TABLE IF NOT EXISTS selected_resolution_contexts(
 context_id INTEGER PRIMARY KEY CHECK(context_id>0)
) STRICT;
CREATE TEMP TABLE IF NOT EXISTS selected_resolution_context_paths(
 context_id INTEGER NOT NULL REFERENCES selected_resolution_contexts(context_id) ON DELETE CASCADE,
 host_ordinal INTEGER NOT NULL CHECK(host_ordinal>=0),
 path INTEGER NOT NULL CHECK(path>=0),
 start_node INTEGER NOT NULL CHECK(start_node>=0),
 end_node INTEGER NOT NULL CHECK(end_node>=0),
 start_lead_key INTEGER CHECK(start_lead_key IS NULL OR start_lead_key>=0),
 start_lead_shared INTEGER CHECK(start_lead_shared IS NULL OR start_lead_shared>0),
 end_lead_key INTEGER CHECK(end_lead_key IS NULL OR end_lead_key>=0),
 end_lead_shared INTEGER CHECK(end_lead_shared IS NULL OR end_lead_shared>0),
 body BLOB NOT NULL CHECK(json_valid(body,8)),
 start_fixed_key TEXT, start_open_tail INTEGER CHECK(start_open_tail IN (0,1)),
 end_fixed_key TEXT, end_open_tail INTEGER CHECK(end_open_tail IN (0,1)),
 CHECK(start_lead_key IS NULL OR start_lead_shared IS NULL),
 CHECK(end_lead_key IS NULL OR end_lead_shared IS NULL),
 CHECK((start_node={root} AND start_fixed_key IS NOT NULL AND start_open_tail IS NOT NULL)
    OR (start_node<>{root} AND start_fixed_key IS NULL AND start_open_tail IS NULL)),
 CHECK((end_node={root} AND end_fixed_key IS NOT NULL AND end_open_tail IS NOT NULL)
    OR (end_node<>{root} AND end_fixed_key IS NULL AND end_open_tail IS NULL)),
 PRIMARY KEY(context_id,host_ordinal,path)
) WITHOUT ROWID, STRICT;
CREATE INDEX IF NOT EXISTS temp.selected_resolution_context_paths_forward
 ON selected_resolution_context_paths(context_id,start_node,start_lead_shared,start_lead_key,host_ordinal,path);
CREATE INDEX IF NOT EXISTS temp.selected_resolution_context_paths_reverse
 ON selected_resolution_context_paths(context_id,end_node,end_lead_shared,end_lead_key,host_ordinal,path);
CREATE INDEX IF NOT EXISTS temp.selected_resolution_context_paths_forward_root_prefix
 ON selected_resolution_context_paths(context_id,start_fixed_key COLLATE BINARY,start_open_tail,host_ordinal,path) WHERE start_node={root};
CREATE INDEX IF NOT EXISTS temp.selected_resolution_context_paths_reverse_root_prefix
 ON selected_resolution_context_paths(context_id,end_fixed_key COLLATE BINARY,end_open_tail,host_ordinal,path) WHERE end_node={root};
"#, root=codec::encode_node(crate::analyzer::resolution::BindingNodeId::universal_root())))
}

/// Check a token minted by this inventory's committed context publication.
#[doc(hidden)]
pub fn require_context(
    selection: &SelectedResolutionMountInventory<'_>,
    context: SelectedContextPathToken,
) -> Result<()> {
    if !selection.has_published_context(context) {
        return Err(StoreError::new(format!(
            "selected context token has no request-owned rows: {context:?}"
        )));
    }
    Ok(())
}

/// One candidate path's values, before the batch decides whether it is
/// already published unchanged, needs an insert, or conflicts.
struct PendingContextPath<'p> {
    identity: CandidatePathIdentity,
    path: &'p PartialPath,
    host_ordinal: i64,
    path_id: i64,
    start_node: i64,
    end_node: i64,
    start_lead_key: Option<i64>,
    start_lead_shared: Option<i64>,
    end_lead_key: Option<i64>,
    end_lead_shared: Option<i64>,
    body: String,
}

impl PendingContextPath<'_> {
    fn matches(&self, other: &Self) -> bool {
        self.host_ordinal == other.host_ordinal
            && self.path_id == other.path_id
            && self.start_node == other.start_node
            && self.end_node == other.end_node
            && self.start_lead_key == other.start_lead_key
            && self.start_lead_shared == other.start_lead_shared
            && self.end_lead_key == other.end_lead_key
            && self.end_lead_shared == other.end_lead_shared
            && self.body == other.body
    }
}

/// Paths per statement. The shared typed-row helper writes 64 rows per
/// statement, and a publication can be much larger, so the compiler and this
/// writer feed it in chunks: peak memory is one chunk's encoded bodies, not the
/// whole publication's.
pub(in crate::analyzer::store) const CONTEXT_PATH_CHUNK: usize =
    super::super::row_batch::ROWS_PER_STATEMENT[0];

#[cfg(test)]
type ContextPathChunkHook = Box<dyn FnMut(usize)>;

#[cfg(test)]
thread_local! {
    static CONTEXT_PATH_CHUNK_HOOK: std::cell::RefCell<Option<ContextPathChunkHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn context_path_chunk_hook(index: usize) {
    CONTEXT_PATH_CHUNK_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(index);
        }
    });
}

#[cfg(not(test))]
fn context_path_chunk_hook(_index: usize) {}

/// One transaction's borrowed writer, with no retained path collection.
#[doc(hidden)]
pub struct SelectedContextPathWriter<'a> {
    connection: &'a Connection,
    context: SelectedContextPathToken,
    cancellation: &'a CancellationToken,
    reused: std::collections::HashMap<CandidatePathIdentity, SelectedContextPathToken>,
}

impl SelectedContextPathWriter<'_> {
    /// Include one already-published complete cell. A repeated candidate must
    /// agree even when its authority comes from another immutable context.
    #[doc(hidden)]
    pub fn reuse(
        &mut self,
        source: SelectedContextPathToken,
        identity: CandidatePathIdentity,
    ) -> Result<bool> {
        if self.cancellation.is_cancelled() {
            return Ok(false);
        }
        if let Some(previous) = self.reused.insert(identity, source)
            && previous != source
        {
            let same = self.connection.prepare_cached(
                "SELECT l.start_node=r.start_node AND l.end_node=r.end_node AND l.start_lead_key IS r.start_lead_key AND l.start_lead_shared IS r.start_lead_shared AND l.end_lead_key IS r.end_lead_key AND l.end_lead_shared IS r.end_lead_shared AND l.body IS r.body FROM temp.selected_resolution_context_paths l JOIN temp.selected_resolution_context_paths r ON r.context_id=?2 AND r.host_ordinal=l.host_ordinal AND r.path=l.path WHERE l.context_id=?1 AND l.host_ordinal=?3 AND l.path=?4"
            )?.query_row(params![previous.get(),source.get(),identity.fragment().ordinal(),codec::encode_path_id(identity.path())], |row| row.get::<_,bool>(0)).optional()?;
            if same != Some(true) {
                return Err(StoreError::new(format!(
                    "selected context candidate changed its complete path: {identity:?}"
                )));
            }
            debug_assert_eq!(same, Some(true), "reused complete cells agree");
        }
        Ok(true)
    }

    fn flush_reused(&mut self) -> Result<bool> {
        // Generic publication has no reuse work and must retain its original
        // cancellation observation order.
        if self.reused.is_empty() {
            return Ok(true);
        }
        if self.cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut cells = self
            .reused
            .iter()
            .map(|(identity, source)| {
                (
                    source.get(),
                    identity.fragment().ordinal(),
                    codec::encode_path_id(identity.path()),
                )
            })
            .collect::<Vec<_>>();
        cells.sort_unstable();
        let json = serde_json::to_string(&cells).expect("scalar context coordinates serialize");
        let (found, conflicts): (usize, usize) = self
            .connection
            .prepare_cached(REUSED_CONTEXT_CELL_MEMBERSHIP)?
            .query_row(params![&json, self.context.get()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
        if found != cells.len() {
            return Err(StoreError::new(format!(
                "selected context reuse lacks published source cells: {cells:?}"
            )));
        }
        if conflicts != 0 {
            return Err(StoreError::new(format!(
                "selected context candidate changed its complete path during reuse: {cells:?}"
            )));
        }
        debug_assert_eq!(
            conflicts, 0,
            "identical-cell reuse agrees on target and completion"
        );
        self.connection
            .prepare_cached(REUSED_CONTEXT_CELL_COPY)?
            .execute(params![&json, self.context.get()])?;
        Ok(!self.cancellation.is_cancelled())
    }

    #[doc(hidden)]
    pub fn insert(&mut self, identity: CandidatePathIdentity, path: &PartialPath) -> Result<bool> {
        self.insert_single(identity, path)
    }

    /// The original one-candidate compare and insert, unchanged. A singleton
    /// chunk keeps its two statements (or one when the row already exists)
    /// instead of paying the batch's host and key probes.
    fn insert_single(
        &mut self,
        identity: CandidatePathIdentity,
        path: &PartialPath,
    ) -> Result<bool> {
        if self.cancellation.is_cancelled() {
            return Ok(false);
        }
        let start = path
            .start()
            .symbols()
            .fixed()
            .first()
            .map(|symbol| lexical::semantic_cells(symbol.symbol()))
            .unwrap_or((None, None));
        let end = path
            .end()
            .symbols()
            .fixed()
            .first()
            .map(|symbol| lexical::semantic_cells(symbol.symbol()))
            .unwrap_or((None, None));
        let start_node = codec::encode_node(path.start().node());
        let end_node = codec::encode_node(path.end().node());
        let body = codec::encode_path(path)?;
        let values = params![
            self.context.get(),
            identity.fragment().ordinal(),
            codec::encode_path_id(identity.path()),
            start_node,
            end_node,
            start.0,
            start.1,
            end.0,
            end.1,
            body
        ];
        let previous = self
            .connection
            .prepare_cached(CONTEXT_PATH_ROW_STATE_SQL)?
            .query_row(values, |row| row.get::<_, Option<bool>>(0))
            .optional()?;
        let Some(previous) = previous else {
            return Err(StoreError::new(format!(
                "selected context candidate has no selected host: {identity:?}"
            )));
        };
        match previous {
            Some(true) => {}
            Some(false) => {
                return Err(StoreError::new(format!(
                    "selected context candidate changed its complete path: {identity:?}"
                )));
            }
            None => {
                let Some(start) = lexical::root_endpoint_key(path.start(), self.cancellation)
                else {
                    return Ok(false);
                };
                let Some(end) = lexical::root_endpoint_key(path.end(), self.cancellation) else {
                    return Ok(false);
                };
                let (start_fixed, start_tail) = start.unzip();
                let (end_fixed, end_tail) = end.unzip();
                let keys: [&dyn rusqlite::ToSql; 4] =
                    [&start_fixed, &start_tail, &end_fixed, &end_tail];
                self.connection
                    .prepare_cached(INSERT_CONTEXT_PATH_SQL)?
                    .execute(rusqlite::params_from_iter(
                        values.iter().copied().chain(keys),
                    ))?;
            }
        }
        Ok(!self.cancellation.is_cancelled())
    }

    /// Insert one publication's candidate paths with one host check, one
    /// existing-key probe and typed-row inserts instead of a compare and an
    /// INSERT per path.
    ///
    /// The single-row `insert` keeps its exact semantics: a missing selected
    /// host is an error, an existing equal row is skipped, and an existing
    /// different row is the "changed its complete path" error. A duplicate
    /// key inside the batch follows the same rule.
    #[doc(hidden)]
    pub fn insert_batch(&mut self, paths: &[(CandidatePathIdentity, PartialPath)]) -> Result<bool> {
        if self.cancellation.is_cancelled() {
            return Ok(false);
        }
        for (chunk_index, chunk) in paths.chunks(CONTEXT_PATH_CHUNK).enumerate() {
            if self.cancellation.is_cancelled() {
                return Ok(false);
            }
            let inserted = match chunk {
                [(identity, path)] => self.insert_single(*identity, path)?,
                _ => self.insert_chunk(chunk)?,
            };
            if !inserted {
                return Ok(false);
            }
            context_path_chunk_hook(chunk_index);
        }
        Ok(!self.cancellation.is_cancelled())
    }

    /// Check and insert one bounded chunk. The caller loops over chunks inside
    /// the publication transaction, so encoded bodies and insert bindings are
    /// dropped before the next chunk is encoded.
    fn insert_chunk(&mut self, paths: &[(CandidatePathIdentity, PartialPath)]) -> Result<bool> {
        if self.cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut pending: Vec<PendingContextPath<'_>> = Vec::with_capacity(paths.len());
        let mut seen: std::collections::HashMap<(i64, i64), usize> =
            std::collections::HashMap::default();
        for (identity, path) in paths {
            if self.cancellation.is_cancelled() {
                return Ok(false);
            }
            let start = path
                .start()
                .symbols()
                .fixed()
                .first()
                .map(|symbol| lexical::semantic_cells(symbol.symbol()))
                .unwrap_or((None, None));
            let end = path
                .end()
                .symbols()
                .fixed()
                .first()
                .map(|symbol| lexical::semantic_cells(symbol.symbol()))
                .unwrap_or((None, None));
            let row = PendingContextPath {
                identity: *identity,
                path,
                host_ordinal: i64::from(identity.fragment().ordinal()),
                path_id: codec::encode_path_id(identity.path()),
                start_node: codec::encode_node(path.start().node()),
                end_node: codec::encode_node(path.end().node()),
                start_lead_key: start.0,
                start_lead_shared: start.1,
                end_lead_key: end.0,
                end_lead_shared: end.1,
                body: codec::encode_path(path)?,
            };
            if let Some(previous) = seen.get(&(row.host_ordinal, row.path_id)) {
                if !pending[*previous].matches(&row) {
                    return Err(StoreError::new(format!(
                        "selected context candidate changed its complete path: {identity:?}"
                    )));
                }
                continue;
            }
            seen.insert((row.host_ordinal, row.path_id), pending.len());
            pending.push(row);
        }
        if pending.is_empty() {
            return Ok(!self.cancellation.is_cancelled());
        }

        let hosts: Vec<i64> = pending.iter().map(|row| row.host_ordinal).collect();
        let hosts = serde_json::to_string(&hosts).expect("context host ordinals serialize");
        let mut missing_hosts: std::collections::HashSet<i64> =
            std::collections::HashSet::default();
        {
            let mut statement = self
                .connection
                .prepare_cached(CONTEXT_PATH_MISSING_HOST_SQL)?;
            let mut rows = statement.query([hosts])?;
            while let Some(row) = rows.next()? {
                if self.cancellation.is_cancelled() {
                    return Ok(false);
                }
                missing_hosts.insert(row.get(0)?);
            }
        }
        if !missing_hosts.is_empty() {
            let identity = pending
                .iter()
                .find(|row| missing_hosts.contains(&row.host_ordinal))
                .expect("a missing host belongs to a pending row")
                .identity;
            return Err(StoreError::new(format!(
                "selected context candidate has no selected host: {identity:?}"
            )));
        }

        let keys: Vec<(i64, i64)> = pending
            .iter()
            .map(|row| (row.host_ordinal, row.path_id))
            .collect();
        let keys = serde_json::to_string(&keys).expect("context path keys serialize");
        let mut existing: std::collections::HashSet<(i64, i64)> =
            std::collections::HashSet::default();
        {
            let mut statement = self
                .connection
                .prepare_cached(CONTEXT_PATH_EXISTING_KEYS_SQL)?;
            let mut rows = statement.query(params![keys, self.context.get()])?;
            while let Some(row) = rows.next()? {
                if self.cancellation.is_cancelled() {
                    return Ok(false);
                }
                existing.insert((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?));
            }
        }

        type ContextPathRow<'a> = (
            i64,
            i64,
            i64,
            i64,
            i64,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            &'a str,
            Option<String>,
            Option<bool>,
            Option<String>,
            Option<bool>,
        );
        let mut rows: Vec<ContextPathRow<'_>> = Vec::new();
        for row in &pending {
            if self.cancellation.is_cancelled() {
                return Ok(false);
            }
            if existing.contains(&(row.host_ordinal, row.path_id)) {
                let previous: Option<Option<bool>> = self
                    .connection
                    .prepare_cached(CONTEXT_PATH_ROW_STATE_SQL)?
                    .query_row(
                        params![
                            self.context.get(),
                            row.host_ordinal,
                            row.path_id,
                            row.start_node,
                            row.end_node,
                            row.start_lead_key,
                            row.start_lead_shared,
                            row.end_lead_key,
                            row.end_lead_shared,
                            row.body
                        ],
                        |row| row.get(0),
                    )
                    .optional()?;
                match previous {
                    Some(Some(true)) => continue,
                    Some(Some(false)) => {
                        return Err(StoreError::new(format!(
                            "selected context candidate changed its complete path: {:?}",
                            row.identity
                        )));
                    }
                    Some(None) => {}
                    None => {
                        return Err(StoreError::new(format!(
                            "selected context candidate has no selected host: {:?}",
                            row.identity
                        )));
                    }
                }
            }
            let Some(start) = lexical::root_endpoint_key(row.path.start(), self.cancellation)
            else {
                return Ok(false);
            };
            let Some(end) = lexical::root_endpoint_key(row.path.end(), self.cancellation) else {
                return Ok(false);
            };
            let (start_fixed, start_tail) = start.unzip();
            let (end_fixed, end_tail) = end.unzip();
            rows.push((
                self.context.get(),
                row.host_ordinal,
                row.path_id,
                row.start_node,
                row.end_node,
                row.start_lead_key,
                row.start_lead_shared,
                row.end_lead_key,
                row.end_lead_shared,
                row.body.as_str(),
                start_fixed,
                start_tail,
                end_fixed,
                end_tail,
            ));
        }
        if rows.is_empty() {
            return Ok(!self.cancellation.is_cancelled());
        }
        let inserted = super::super::row_batch::insert_typed_rows(
            self.connection,
            INSERT_CONTEXT_PATH_PREFIX,
            INSERT_CONTEXT_PATH_ROW_SQL,
            &rows,
            self.cancellation,
        )?;
        Ok(inserted && !self.cancellation.is_cancelled())
    }
}

impl SelectedResolutionStage<'_, '_> {
    /// Copy only cells absent from the immutable base. Membership uses the
    /// (context_id, host_ordinal, path) primary key before candidate charging.
    /// The caller verifies overlapping complete cells before requesting a delta.
    #[doc(hidden)]
    pub fn publish_context_delta(
        &self,
        source: SelectedContextPathToken,
        base: SelectedContextPathToken,
        cancellation: &CancellationToken,
    ) -> Result<Option<SelectedContextPathToken>> {
        require_context(self.selection, source)?;
        require_context(self.selection, base)?;
        self.publish_context_paths(cancellation, |writer| {
            writer
                .connection
                .prepare_cached(CONTEXT_DELTA_COPY)?
                .execute(params![writer.context.get(), source.get(), base.get()])?;
            Ok(!cancellation.is_cancelled())
        })
    }

    /// Publish one immutable context atomically. The callback compiles one
    /// descriptor at a time; only committed rows yield a request authority token.
    #[doc(hidden)]
    pub fn publish_context_paths(
        &self,
        cancellation: &CancellationToken,
        publish: impl FnOnce(&mut SelectedContextPathWriter<'_>) -> Result<bool>,
    ) -> Result<Option<SelectedContextPathToken>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let context = self.selection.mint_context_token();
        self.selection.mark_stage_used();
        let published = self
            .selection
            .with_context_publication_transaction(|connection| {
                let result =
                    with_resolution_read_progress_handler(connection, cancellation, |connection| {
                        connection
                            .prepare_cached(INSERT_CONTEXT_SQL)?
                            .execute([context.get()])?;
                        let mut writer = SelectedContextPathWriter {
                            connection,
                            context,
                            cancellation,
                            reused: std::collections::HashMap::new(),
                        };
                        Ok(
                            if !publish(&mut writer)?
                                || !writer.flush_reused()?
                                || cancellation.is_cancelled()
                            {
                                SelectedResolutionTempTransaction::Rollback(None)
                            } else {
                                SelectedResolutionTempTransaction::Commit(Some(context))
                            },
                        )
                    });
                match result {
                    Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                        Ok(SelectedResolutionTempTransaction::Rollback(None))
                    }
                    outcome => outcome,
                }
            })?;
        if let Some(context) = published {
            self.selection.record_published_context(context);
        }
        Ok(published)
    }
}

#[cfg(test)]
pub(super) fn insert_test_paths(connection: &Connection, paths: &[PartialPath]) {
    let cancellation = CancellationToken::new();
    let mut writer = SelectedContextPathWriter {
        connection,
        context: SelectedContextPathToken::new(1),
        cancellation: &cancellation,
        reused: std::collections::HashMap::new(),
    };
    for (index, path) in paths.iter().enumerate() {
        assert!(
            writer
                .insert(
                    CandidatePathIdentity::new(
                        crate::analyzer::resolution::BindingFragmentId::at_ordinal(0),
                        crate::analyzer::resolution::PartialPathId::context_local(index as u64),
                    ),
                    path
                )
                .unwrap()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::resolution::{
        BindingFragmentId, BindingNodeId, EndpointSignature, PartialPathId, ResolutionCompletion,
        SemanticId, StackPattern, StackVariableId,
    };

    #[test]
    fn context_writers_have_no_conflict_clause() {
        // The context publication audit cannot see rows that a conflict
        // clause deletes or skips, so the context tables must be written only
        // by plain INSERTs and declared without a table-level conflict clause.
        // Words are compared after collapsing whitespace, so a clause split
        // across lines is still found; comments are rejected outright, so
        // none can hide a clause between its keywords.
        let words = |sql: &str| -> Vec<String> {
            sql.split(|c: char| c.is_ascii_whitespace() || c == '(' || c == ',')
                .filter(|word| !word.is_empty())
                .map(str::to_ascii_uppercase)
                .collect()
        };
        let has_conflict_clause = |words: &[String]| {
            words.iter().any(|word| word == "REPLACE")
                || words
                    .windows(2)
                    .any(|pair| pair[0] == "ON" && pair[1] == "CONFLICT")
        };
        for sql in [
            INSERT_CONTEXT_SQL,
            INSERT_CONTEXT_PATH_PREFIX,
            INSERT_CONTEXT_PATH_SQL,
            REUSED_CONTEXT_CELL_COPY,
            CONTEXT_DELTA_COPY,
            schema_sql(),
        ] {
            assert!(
                !sql.contains("--") && !sql.contains("/*"),
                "context writer or schema contains an SQL comment: {sql}"
            );
        }
        for sql in [
            INSERT_CONTEXT_SQL,
            INSERT_CONTEXT_PATH_PREFIX,
            INSERT_CONTEXT_PATH_SQL,
            REUSED_CONTEXT_CELL_COPY,
            CONTEXT_DELTA_COPY,
        ] {
            let words = words(sql);
            assert!(
                words.len() > 2 && words[0] == "INSERT" && words[1] == "INTO",
                "context writer is not a plain INSERT INTO: {sql}"
            );
            assert!(
                !has_conflict_clause(&words),
                "context writer has a conflict clause: {sql}"
            );
        }
        assert!(
            !has_conflict_clause(&words(schema_sql())),
            "context schema has a conflict clause"
        );
    }

    #[test]
    fn copied_context_root_keys_match_their_bodies() {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(schema_sql()).unwrap();
        connection.execute_batch("CREATE TEMP TABLE selected_resolution_mounts(mount_ordinal INTEGER PRIMARY KEY); INSERT INTO temp.selected_resolution_mounts VALUES(0); INSERT INTO temp.selected_resolution_contexts VALUES(1),(2),(3),(4)").unwrap();
        let cancellation = CancellationToken::new();
        let root = BindingNodeId::universal_root();
        let local = BindingNodeId::local(0, 7);
        let endpoint = |node, symbols, tail| {
            EndpointSignature::new(
                node,
                StackPattern::new(symbols, tail),
                StackPattern::closed(vec![]),
            )
        };
        let paths = [
            PartialPath::new(
                endpoint(
                    root,
                    vec![SemanticId::local(0, 3)],
                    Some(StackVariableId::context_local(0)),
                ),
                endpoint(local, vec![], None),
                vec![],
                vec![],
                ResolutionCompletion::Complete,
            ),
            PartialPath::new(
                endpoint(local, vec![], None),
                endpoint(root, vec![SemanticId::context_local(5)], None),
                vec![],
                vec![],
                ResolutionCompletion::Complete,
            ),
            PartialPath::new(
                endpoint(root, vec![], None),
                endpoint(root, vec![], Some(StackVariableId::context_local(1))),
                vec![],
                vec![],
                ResolutionCompletion::Complete,
            ),
        ];
        let writer = |context| SelectedContextPathWriter {
            connection: &connection,
            context: SelectedContextPathToken::new(context),
            cancellation: &cancellation,
            reused: std::collections::HashMap::new(),
        };
        let mut source = writer(1);
        let mut copied = writer(2);
        for (ordinal, path) in paths.iter().enumerate() {
            let identity = CandidatePathIdentity::new(
                BindingFragmentId::at_ordinal(0),
                PartialPathId::context_local(ordinal as u64),
            );
            assert!(source.insert(identity, path).unwrap());
            assert!(copied.reuse(source.context, identity).unwrap());
        }
        assert!(copied.flush_reused().unwrap());
        assert_eq!(
            connection
                .execute(CONTEXT_DELTA_COPY, params![4, 1, 3])
                .unwrap(),
            paths.len()
        );
        for context in [2, 4] {
            let mut statement = connection.prepare("SELECT start_node,end_node,json(body),start_fixed_key,start_open_tail,end_fixed_key,end_open_tail FROM temp.selected_resolution_context_paths WHERE context_id=?1 ORDER BY path").unwrap();
            let mut rows = statement.query([context]).unwrap();
            let mut seen = 0;
            while let Some(row) = rows.next().unwrap() {
                let path = codec::decode_path(
                    row.get(0).unwrap(),
                    row.get(1).unwrap(),
                    &row.get::<_, String>(2).unwrap(),
                )
                .unwrap();
                let start = lexical::root_endpoint_key(path.start(), &cancellation)
                    .unwrap()
                    .unzip();
                let end = lexical::root_endpoint_key(path.end(), &cancellation)
                    .unwrap()
                    .unzip();
                assert_eq!(
                    (
                        row.get::<_, Option<String>>(3).unwrap(),
                        row.get::<_, Option<bool>>(4).unwrap()
                    ),
                    start
                );
                assert_eq!(
                    (
                        row.get::<_, Option<String>>(5).unwrap(),
                        row.get::<_, Option<bool>>(6).unwrap()
                    ),
                    end
                );
                seen += 1;
            }
            assert_eq!(seen, paths.len(), "copy paths must publish every cell");
        }
    }

    fn batch_writer<'a>(
        connection: &'a Connection,
        cancellation: &'a CancellationToken,
    ) -> SelectedContextPathWriter<'a> {
        SelectedContextPathWriter {
            connection,
            context: SelectedContextPathToken::new(1),
            cancellation,
            reused: std::collections::HashMap::new(),
        }
    }

    fn batch_connection() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(schema_sql()).unwrap();
        connection
            .execute_batch(
                "CREATE TEMP TABLE selected_resolution_mounts(mount_ordinal INTEGER PRIMARY KEY);\
                 INSERT INTO temp.selected_resolution_mounts VALUES(0),(1);\
                 INSERT INTO temp.selected_resolution_contexts VALUES(1)",
            )
            .unwrap();
        connection
    }

    fn batch_path(node: BindingNodeId) -> PartialPath {
        let endpoint = |node| {
            EndpointSignature::new(
                node,
                StackPattern::new(vec![], None),
                StackPattern::closed(vec![]),
            )
        };
        PartialPath::new(
            endpoint(node),
            endpoint(node),
            vec![],
            vec![],
            ResolutionCompletion::Complete,
        )
    }

    fn batch_identity() -> CandidatePathIdentity {
        CandidatePathIdentity::new(
            BindingFragmentId::at_ordinal(0),
            PartialPathId::context_local(0),
        )
    }

    fn batch_rows(connection: &Connection) -> i64 {
        connection
            .query_row(
                "SELECT count(*) FROM temp.selected_resolution_context_paths WHERE context_id=1",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    fn batch_insert_rejects_a_conflicting_row_inside_the_batch() {
        let connection = batch_connection();
        let cancellation = CancellationToken::new();
        let mut writer = batch_writer(&connection, &cancellation);
        let identity = batch_identity();
        let first = batch_path(BindingNodeId::local(0, 7));
        let changed = batch_path(BindingNodeId::local(0, 8));
        let error = writer
            .insert_batch(&[(identity, first), (identity, changed)])
            .expect_err("a conflicting duplicate key is rejected");
        assert!(
            format!("{error}").contains("changed its complete path"),
            "{error}"
        );
        assert_eq!(batch_rows(&connection), 0, "the publication rolled back");
    }

    #[test]
    fn batch_insert_rejects_a_conflicting_existing_row() {
        let connection = batch_connection();
        let cancellation = CancellationToken::new();
        let identity = batch_identity();
        let first = batch_path(BindingNodeId::local(0, 7));
        let changed = batch_path(BindingNodeId::local(0, 8));
        assert!(
            batch_writer(&connection, &cancellation)
                .insert_batch(&[(identity, first)])
                .unwrap()
        );
        let error = batch_writer(&connection, &cancellation)
            .insert_batch(&[(identity, changed)])
            .expect_err("a changed path for a published key is rejected");
        assert!(
            format!("{error}").contains("changed its complete path"),
            "{error}"
        );
        assert_eq!(batch_rows(&connection), 1, "the first row is unchanged");
    }

    #[test]
    fn batch_insert_deduplicates_an_equal_row() {
        let connection = batch_connection();
        let cancellation = CancellationToken::new();
        let identity = batch_identity();
        let path = batch_path(BindingNodeId::local(0, 7));
        assert!(
            batch_writer(&connection, &cancellation)
                .insert_batch(&[(identity, path.clone()), (identity, path)])
                .unwrap()
        );
        assert_eq!(
            batch_rows(&connection),
            1,
            "one equal row is published once"
        );
        assert!(
            batch_writer(&connection, &cancellation)
                .insert_batch(&[(identity, batch_path(BindingNodeId::local(0, 7)))])
                .unwrap()
        );
        assert_eq!(
            batch_rows(&connection),
            1,
            "an equal existing row is skipped"
        );
    }

    #[test]
    fn batch_insert_rejects_a_missing_selected_host() {
        let connection = batch_connection();
        let cancellation = CancellationToken::new();
        let identity = CandidatePathIdentity::new(
            BindingFragmentId::at_ordinal(9),
            PartialPathId::context_local(0),
        );
        let error = batch_writer(&connection, &cancellation)
            .insert_batch(&[(identity, batch_path(BindingNodeId::local(0, 7)))])
            .expect_err("a missing mount is rejected");
        assert!(format!("{error}").contains("no selected host"), "{error}");
        assert_eq!(batch_rows(&connection), 0);
    }

    fn statement_counter(
        connection: &Connection,
    ) -> (
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        brokk_bifrost_core::cache_db::sql_profile::ListenerGuard,
    ) {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_statement_listener};
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&count);
        let guard = attach_statement_listener(
            connection,
            std::sync::Arc::new(move |event| {
                if matches!(event, ListenerEvent::Statement { .. }) {
                    counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }),
        );
        (count, guard)
    }

    fn set_context_path_chunk_hook(hook: Option<Box<dyn FnMut(usize)>>) {
        CONTEXT_PATH_CHUNK_HOOK.with(|slot| *slot.borrow_mut() = hook);
    }

    struct ChunkHookGuard;
    impl Drop for ChunkHookGuard {
        fn drop(&mut self) {
            set_context_path_chunk_hook(None);
        }
    }

    fn chunked_rows(total: usize) -> Vec<(CandidatePathIdentity, PartialPath)> {
        (0..total)
            .map(|index| {
                (
                    CandidatePathIdentity::new(
                        BindingFragmentId::at_ordinal(0),
                        PartialPathId::context_local(index as u64),
                    ),
                    batch_path(BindingNodeId::local(0, index as u32 + 7)),
                )
            })
            .collect()
    }

    #[test]
    fn batch_insert_rejects_a_conflict_in_a_later_chunk() {
        let mut connection = batch_connection();
        let cancellation = CancellationToken::new();
        let mut rows = chunked_rows(CONTEXT_PATH_CHUNK + 6);
        // The same key as the first row, with a different path. The first
        // chunk inserts the first row; the second chunk must see it and raise
        // the same changed-path error.
        rows[CONTEXT_PATH_CHUNK] = (rows[0].0, batch_path(BindingNodeId::local(0, 9_000)));
        let error = {
            let tx = connection.transaction().unwrap();
            let mut writer = batch_writer(&tx, &cancellation);
            writer
                .insert_batch(&rows)
                .expect_err("the second chunk conflicts")
        };
        assert!(
            format!("{error}").contains("changed its complete path"),
            "{error}"
        );
        assert_eq!(batch_rows(&connection), 0, "the publication rolled back");
    }

    #[test]
    fn batch_insert_cancels_between_chunks() {
        let mut connection = batch_connection();
        let cancellation = CancellationToken::new();
        let rows = chunked_rows(CONTEXT_PATH_CHUNK + 6);
        let cancel = cancellation.clone();
        set_context_path_chunk_hook(Some(Box::new(move |index| {
            if index == 0 {
                cancel.cancel();
            }
        })));
        let _guard = ChunkHookGuard;
        let published = {
            let tx = connection.transaction().unwrap();
            let mut writer = batch_writer(&tx, &cancellation);
            writer.insert_batch(&rows).unwrap()
        };
        assert!(!published, "the second chunk observes cancellation");
        assert_eq!(batch_rows(&connection), 0, "the publication rolled back");
    }

    #[test]
    fn singleton_batch_uses_the_original_statement_count() {
        let connection = batch_connection();
        let (statements, _listener) = statement_counter(&connection);
        let cancellation = CancellationToken::new();
        let identity = batch_identity();
        let path = batch_path(BindingNodeId::local(0, 7));

        statements.store(0, std::sync::atomic::Ordering::Relaxed);
        assert!(
            batch_writer(&connection, &cancellation)
                .insert_batch(&[(identity, path.clone())])
                .unwrap()
        );
        assert_eq!(
            statements.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "a new singleton keeps the original compare plus insert"
        );

        statements.store(0, std::sync::atomic::Ordering::Relaxed);
        assert!(
            batch_writer(&connection, &cancellation)
                .insert_batch(&[(identity, path.clone())])
                .unwrap()
        );
        assert_eq!(
            statements.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "an existing singleton keeps the original compare only"
        );

        statements.store(0, std::sync::atomic::Ordering::Relaxed);
        assert!(
            batch_writer(&connection, &cancellation)
                .insert(identity, &path)
                .unwrap()
        );
        assert_eq!(
            statements.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the single-row insert keeps the original compare only"
        );
    }

    #[test]
    fn batch_insert_checks_cancellation_before_writing() {
        let connection = batch_connection();
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let identity = batch_identity();
        assert!(
            !batch_writer(&connection, &cancellation)
                .insert_batch(&[(identity, batch_path(BindingNodeId::local(0, 7)))])
                .unwrap()
        );
        assert_eq!(
            batch_rows(&connection),
            0,
            "a cancelled batch writes nothing"
        );
    }
}
