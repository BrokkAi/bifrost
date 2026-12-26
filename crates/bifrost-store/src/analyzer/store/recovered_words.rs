//! The words a malformed or not-proven-complete JVM file persists for the name
//! tools (#21856).
//!
//! A blob's rows live and die with its source-fact manifest, like the recovered
//! regions they accompany: `source_structural_recovered_words` cascades from
//! `source_fact_manifests`, so a repaired file (a different blob) leaves no
//! stale words and the lever that re-derives structural facts re-derives them.

use super::resolution::with_resolution_read_progress_handler;
use super::source_facts::insert_rows;
use super::{
    AnalyzerStore, BlobKey, GenerationId, Result, ensure_store_not_cancelled,
    require_generation_map,
};
use crate::CancellationToken;
use crate::hash::{HashMap, HashSet};
use brokk_bifrost_store_api::snapshot::WorkspaceSnapshots;
use git2::Oid;
use rusqlite::{Connection, Transaction};
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::Ordering;

/// Insert one `(blob_id, word)` row for each distinct word of the blob.
pub(super) fn insert_recovered_words(
    tx: &Transaction<'_>,
    blob_id: i64,
    words: &[Box<str>],
    cancellation: &CancellationToken,
) -> Result<()> {
    if words.is_empty() {
        return Ok(());
    }
    // Blob after file: the versions that already select this blob become
    // candidates in the transaction that stores its words.
    tx.prepare_cached(MARK_FILE_VERSIONS_SQL)?
        .execute([blob_id])?;
    let rows: Vec<(i64, &str)> = words.iter().map(|word| (blob_id, &**word)).collect();
    insert_rows(
        tx,
        "INSERT INTO source_structural_recovered_words(blob_id, word) VALUES",
        "(?, ?)",
        &rows,
        cancellation,
    )
}

/// The storage languages that publish recovered words: a JVM structural
/// language. No other language pays for the candidate bit.
pub(super) const RECOVERED_WORD_LANGUAGES: [&str; 3] = ["java", "kotlin", "scala"];

/// Whether file versions of storage language `lang` can carry the candidate bit.
pub(super) fn stores_recovered_words(lang: &str) -> bool {
    RECOVERED_WORD_LANGUAGES.contains(&lang)
}

/// The `recovered_words_candidate` value of a file version being inserted for
/// the blob `?{oid}` of storage language `?{lang}`, generation `?{generation}`
/// and kind `?{kind}`, with parse variant `?{decision}`: 1 when the blob's words
/// are already stored (file after blob), else NULL. It is a keyed `EXISTS` folded
/// into the insert. The caller adds it only for a language that
/// [`stores_recovered_words`], so no other language's insert changes.
pub(super) fn candidate_for_inserted_file_sql(
    oid: usize,
    lang: usize,
    generation: usize,
    kind: usize,
    decision: usize,
) -> String {
    format!(
        "CASE WHEN ?{kind} = 'source' AND EXISTS (
           SELECT 1 FROM main.blobs AS blobs
           CROSS JOIN main.source_structural_recovered_words AS words
             ON words.blob_id = blobs.id
           WHERE blobs.blob_oid = ?{oid} AND blobs.lang = ?{lang}
             AND blobs.generation = ?{generation}
             AND blobs.parse_variant = COALESCE(?{decision}, x'')) THEN 1 END"
    )
}

/// Marks every file version that selects the blob `blob_id` as possibly holding
/// recovered words (blob after file), in the transaction that wrote the words.
/// A version is matched on the blob's keyed identity: content oid, language,
/// generation and parse variant, whatever its revision or path, so the
/// historical versions a pinned older revision still selects are marked too.
const MARK_FILE_VERSIONS_SQL: &str = "UPDATE main.workspace_file_versions AS files
     SET recovered_words_candidate = 1
     FROM main.blobs AS blobs
     WHERE blobs.id = ?1
       AND files.blob_oid = blobs.blob_oid AND files.lang = blobs.lang
       AND files.generation = blobs.generation AND files.input_kind = 'source'
       AND blobs.parse_variant = COALESCE(files.decision_digest, x'')
       AND files.recovered_words_candidate IS NOT 1";

/// The candidate blobs of the selected workspace: the file versions that carry
/// the candidate bit and cover the selected revision, as a seek of the partial
/// index `idx_workspace_file_versions_recovered_words` by workspace, language
/// and generation, once for the open versions and once for the closed ones a
/// pinned revision still selects. The cost follows the malformed versions of
/// the selected workspace, never its live file count and never the malformed
/// blobs other workspaces or superseded revisions left in the shared cache.
///
/// The bit is a MONOTONE candidate: it is set whenever the blob's words are
/// known (`insert_recovered_words`, `candidate_for_inserted_file_sql`, the seed
/// copy) and never cleared, so a stale positive costs one probe and a missing
/// positive would be a missed gap. Every read therefore rechecks the blob
/// (complete, declaration visibility ready, the version's parse variant, the
/// language epoch's generation) and the words themselves. The tuples are
/// deduplicated (`UNION`) before any blob or word is read: a blob mounted at many
/// paths is one candidate, so its words are decoded once, not once per path.
fn candidates_cte(langs: usize) -> String {
    let arm = |until: &str| {
        format!(
            "SELECT files.blob_oid, files.lang, files.generation,
                    COALESCE(files.decision_digest, x'') AS variant
             FROM selected_workspace_revisions AS selected
             CROSS JOIN main.workspace_file_versions AS files
                  INDEXED BY idx_workspace_file_versions_recovered_words
               ON files.workspace_id = selected.workspace_id
              AND files.lang = selected.lang
              AND files.generation = selected.generation
              AND {until}
              AND files.valid_from <= selected.revision
             LEFT JOIN main.analysis_epochs AS epochs ON epochs.lang = files.lang
             WHERE files.input_kind = 'source'
               AND files.recovered_words_candidate = 1
               AND selected.lang IN (SELECT value FROM json_each(?{langs}))
               AND files.generation = COALESCE(epochs.generation, 0)"
        )
    };
    format!(
        "WITH candidates(blob_oid, lang, generation, variant) AS (
           {}
           UNION
           {}
         )",
        arm("files.valid_until IS NULL"),
        arm("files.valid_until > selected.revision")
    )
}

/// The blob of each candidate, kept only when complete with declaration
/// visibility ready, and the statement's `WHERE`.
const CANDIDATE_BLOB_JOINS: &str = "CROSS JOIN main.blobs AS blobs
       ON blobs.blob_oid = candidates.blob_oid AND blobs.lang = candidates.lang
      AND blobs.parse_variant = candidates.variant
     CROSS JOIN main.blob_meta AS meta ON meta.blob_id = blobs.id
     CROSS JOIN main.source_declaration_visibility_readiness AS readiness
       ON readiness.blob_id = blobs.id";

const CANDIDATE_BLOB_CONDITION: &str = "meta.is_complete = 1 AND readiness.available = 1
     AND blobs.generation = candidates.generation";

/// The one statement behind [`AnalyzerStore::malformed_blobs_with_words`]: the
/// candidates of the selection, each checked for one of the requested words by a
/// `(blob_id, word)` primary-key seek.
pub(super) fn malformed_blobs_with_words_sql() -> String {
    format!(
        "{} SELECT blobs.blob_oid, blobs.lang, blobs.parse_variant
         FROM candidates
         {CANDIDATE_BLOB_JOINS}
         WHERE {CANDIDATE_BLOB_CONDITION}
           AND EXISTS (SELECT 1 FROM json_each(?1) AS wanted
                       CROSS JOIN source_structural_recovered_words AS words
                         ON words.blob_id = blobs.id AND words.word = wanted.value)",
        candidates_cte(2)
    )
}

/// Every candidate blob of the requested languages that stores a word: a blob
/// without one declares no name, so it is no witness.
pub(super) fn malformed_blobs_sql() -> String {
    format!(
        "{} SELECT blobs.blob_oid, blobs.lang, blobs.parse_variant
         FROM candidates
         {CANDIDATE_BLOB_JOINS}
         WHERE {CANDIDATE_BLOB_CONDITION}
           AND EXISTS (SELECT 1 FROM source_structural_recovered_words AS words
                       WHERE words.blob_id = blobs.id)",
        candidates_cte(1)
    )
}

/// Every stored word of every candidate blob. The words table comes last, so
/// the words of a blob that is not live are never read or decoded. The rows
/// arrive without an `ORDER BY`; the reader groups them by blob.
pub(super) fn malformed_vocabulary_sql() -> String {
    format!(
        "{} SELECT blobs.blob_oid, blobs.lang, blobs.parse_variant, words.word
         FROM candidates
         {CANDIDATE_BLOB_JOINS}
         CROSS JOIN source_structural_recovered_words AS words
           ON words.blob_id = blobs.id
         WHERE {CANDIDATE_BLOB_CONDITION}",
        candidates_cte(1)
    )
}

fn blob_key_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BlobKey> {
    let oid: String = row.get(0)?;
    Ok(BlobKey {
        oid: Oid::from_str(&oid).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        lang: row.get(1)?,
        variant: row.get(2)?,
    })
}

impl AnalyzerStore {
    /// The one place the three malformed-name reads open a connection: a
    /// generation-checked read transaction over the selected workspace, with
    /// SQLite interrupted when `cancellation` fires.
    ///
    /// This is a reviewed #12820 freeze entry, not a migration to
    /// `SelectedRead`. The answer is recorded by the language scope key that
    /// `malformed_name_witness_of` pushes (the words of other files decide it),
    /// and `SelectedRead` needs a resolution mount inventory that a name-tool
    /// lookup, which runs no resolution operation, does not have.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn read_malformed_names<T>(
        &self,
        snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
        job: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        ensure_store_not_cancelled(cancellation, "malformed name read cancelled")?;
        #[cfg(any(test, feature = "test-support"))]
        self.recovered_word_reads.fetch_add(1, Ordering::SeqCst);
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        let tx = conn.transaction()?;
        require_generation_map(&tx, generations, langs.iter().map(String::as_str))?;
        let answer = with_resolution_read_progress_handler(&tx, cancellation, job)?;
        tx.commit()?;
        Ok(answer)
    }

    /// Live blobs of `langs` that store one of `words` (#21856): each may hold
    /// a declaration with that name. The caller binds them to live paths.
    #[doc(hidden)]
    pub fn malformed_blobs_with_words(
        &self,
        snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        words: &[&str],
        cancellation: &CancellationToken,
    ) -> Result<Vec<BlobKey>> {
        self.read_malformed_names(snapshots, langs, generations, cancellation, |conn| {
            if words.is_empty() {
                return Ok(Vec::new());
            }
            query_blob_keys(
                conn,
                &malformed_blobs_with_words_sql(),
                &[&json_array(words), &json_array(langs)],
            )
        })
    }

    /// Every malformed blob of `langs`: the witnesses of a name that no word
    /// can rule out (a synthesized name, or a terminal without a word run).
    #[doc(hidden)]
    pub fn malformed_blobs(
        &self,
        snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<BlobKey>> {
        self.read_malformed_names(snapshots, langs, generations, cancellation, |conn| {
            query_blob_keys(conn, &malformed_blobs_sql(), &[&json_array(langs)])
        })
    }

    /// The same blobs with their whole word sets, for a pattern query whose
    /// match depends on every word of a file. A blob is one row per word
    /// however many live paths mount it (`live_blob_joins`), so the words need
    /// no deduplication.
    #[doc(hidden)]
    pub fn malformed_blob_vocabulary(
        &self,
        snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<(BlobKey, Vec<Box<str>>)>> {
        self.read_malformed_names(snapshots, langs, generations, cancellation, |conn| {
            let mut statement = conn.prepare_cached(&malformed_vocabulary_sql())?;
            let mut rows = statement.query([json_array(langs)])?;
            let mut slots: HashMap<BlobKey, usize> = HashMap::default();
            let mut vocabulary: Vec<(BlobKey, Vec<Box<str>>)> = Vec::new();
            while let Some(row) = rows.next()? {
                #[cfg(any(test, feature = "test-support"))]
                self.recovered_word_vocabulary_rows
                    .fetch_add(1, Ordering::SeqCst);
                let key = blob_key_from_row(row)?;
                let word: String = row.get(3)?;
                let slot = *slots.entry(key.clone()).or_insert_with(|| {
                    vocabulary.push((key, Vec::new()));
                    vocabulary.len() - 1
                });
                vocabulary[slot].1.push(word.into());
            }
            Ok(vocabulary)
        })
    }

    /// How many stored words the vocabulary reads decoded since the last call.
    #[cfg(any(test, feature = "test-support"))]
    pub fn take_recovered_word_vocabulary_rows_for_test(&self) -> usize {
        self.recovered_word_vocabulary_rows
            .swap(0, Ordering::SeqCst)
    }

    /// Withdraw every stored word, leaving the blobs: the state a deferred
    /// write leaves before its retry publishes (#21856). Returns the withdrawn
    /// `(blob id, word)` rows; [`Self::publish_recovered_words_for_test`] stores
    /// them again, as the retry's publication does.
    #[cfg(any(test, feature = "test-support"))]
    pub fn withdraw_recovered_words_for_test(&self) -> Vec<(i64, String)> {
        let conn = self.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        let words = conn
            .prepare("SELECT blob_id, word FROM main.source_structural_recovered_words")
            .expect("prepare")
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("read words")
            .map(|row| row.expect("word row"))
            .collect();
        conn.execute("DELETE FROM main.source_structural_recovered_words", [])
            .expect("withdraw words");
        words
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn publish_recovered_words_for_test(&self, words: &[(i64, String)]) {
        let conn = self.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        let mut insert = conn
            .prepare(
                "INSERT INTO main.source_structural_recovered_words(blob_id, word) VALUES(?1, ?2)",
            )
            .expect("prepare");
        for (blob_id, word) in words {
            insert.execute((blob_id, word)).expect("publish word");
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn take_recovered_word_reads_for_test(&self) -> usize {
        self.recovered_word_reads.swap(0, Ordering::SeqCst)
    }
}

fn json_array<T: serde::Serialize>(items: &[T]) -> String {
    serde_json::to_string(items).expect("a list of strings serializes")
}

/// The distinct blob keys the statement returns, in first-seen order.
fn query_blob_keys(
    conn: &Connection,
    sql: &str,
    parameters: &[&dyn rusqlite::ToSql],
) -> Result<Vec<BlobKey>> {
    let mut statement = conn.prepare_cached(sql)?;
    let rows = statement.query_map(rusqlite::params_from_iter(parameters.iter()), |row| {
        blob_key_from_row(row)
    })?;
    let mut seen: HashSet<BlobKey> = HashSet::default();
    let mut keys = Vec::new();
    for key in rows {
        let key = key?;
        if seen.insert(key.clone()) {
            keys.push(key);
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::super::AnalyzerStore;
    use super::super::planner_statistics::pinned_plans::{explain_pin, pinned};
    use super::*;
    use crate::analyzer::store::{WorkspaceFileRow, WorkspaceId, test_blob_oid};
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_store_api::snapshot::{SeedWorkspaceEpochs, SeedWorkspaceOutcome};
    use rusqlite::StatementStatus;
    use std::collections::BTreeSet;

    const READS: [&str; 3] = [
        "malformed_blobs_with_words",
        "malformed_blobs",
        "malformed_vocabulary",
    ];

    /// The workspace `sync_workspace_snapshot` writes.
    fn own_workspace() -> WorkspaceId {
        WorkspaceId("a".repeat(64))
    }

    /// The name tools read only the selected workspace's malformed versions, and
    /// neither a healthy store nor a cache full of other workspaces' broken files
    /// costs them anything (#21856). Each read starts from the candidate bit's
    /// partial index (`idx_workspace_file_versions_recovered_words`) by
    /// workspace, language and generation, once for the open versions and once
    /// for the closed ones, then probes `blobs` by its unique key and the words
    /// by `(blob_id, word)`. It scans no stored table (the selected revisions
    /// are a few temp rows) and builds no transient index. The one `TEMP B-TREE`
    /// is the `UNION` that deduplicates candidates before any blob or word is
    /// read (each arm sorts its rows once, before the candidates are scanned);
    /// it holds the selected workspace's malformed versions only.
    #[test]
    fn malformed_word_reads_start_from_the_candidate_index_of_the_selection() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().expect("store mutex");
            state.install(&conn);
            for name in READS {
                let plan = explain_pin(&conn, &pinned(name));
                for relation in [
                    "source_structural_recovered_words",
                    "words",
                    "blobs",
                    "meta",
                    "readiness",
                    "files",
                    "epochs",
                    "workspace_file_versions",
                    "live_workspace_files",
                ] {
                    assert!(
                        plan.iter()
                            .all(|detail| !detail.starts_with(&format!("SCAN {relation}"))),
                        "{name} must not scan {relation} {state}: {plan:#?}"
                    );
                }
                for until in ["valid_until=?", "valid_until>?"] {
                    assert!(
                        plan.iter().any(|detail| detail.starts_with("SEARCH files")
                            && detail.contains("idx_workspace_file_versions_recovered_words")
                            && detail.contains("workspace_id=? AND lang=? AND generation=?")
                            && detail.contains(until)),
                        "{name} must seek the candidate index ({until}) {state}: {plan:#?}"
                    );
                }
                assert!(
                    plan.iter().all(|detail| !detail
                        .contains("idx_workspace_file_versions_snapshot_blob")
                        && !detail.contains("AUTOMATIC")),
                    "{name} must not walk the live file versions or build an index {state}: {plan:#?}"
                );
                let scan = plan
                    .iter()
                    .position(|detail| detail == "SCAN candidates")
                    .expect("the candidates are scanned");
                assert!(
                    plan.iter()
                        .enumerate()
                        .filter(|(_, detail)| detail.contains("TEMP B-TREE"))
                        .all(|(position, _)| position < scan),
                    "{name} may sort only inside the candidate deduplication {state}: {plan:#?}"
                );
                assert!(
                    plan.iter()
                        .any(|detail| detail.starts_with("SEARCH blobs USING")
                            && detail.contains("blob_oid=?")),
                    "{name} must probe the blob by its key {state}: {plan:#?}"
                );
            }
            // The words are read last, by primary key, so a blob that is not a
            // candidate decodes none.
            let plan = explain_pin(&conn, &pinned("malformed_vocabulary"));
            assert_eq!(
                plan.last().map(String::as_str),
                Some("SEARCH words USING PRIMARY KEY (blob_id=?)"),
                "the vocabulary must read the words of a candidate blob last {state}: {plan:#?}"
            );
            let plan = explain_pin(&conn, &pinned("malformed_blobs_with_words"));
            assert!(
                plan.iter().any(|detail| detail
                    .contains("SEARCH words USING PRIMARY KEY (blob_id=? AND word=?)")),
                "the word read must check each requested word by key {state}: {plan:#?}"
            );
        }
    }

    /// Adds the complete blob `name` of `lang` and `generation`, and stores
    /// `words` for it through the production writer, which marks the file
    /// versions that already select it. Returns the blob oid.
    fn add_blob(
        store: &AnalyzerStore,
        name: &str,
        lang: &str,
        generation: GenerationId,
        words: &[&str],
    ) -> git2::Oid {
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        let oid = test_blob_oid(name);
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, ?2, ?3)",
            rusqlite::params![oid.to_string(), lang, generation.0],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO blob_meta(
               blob_id, lang, contains_tests, content_package, stored_unit_count,
               range_count, signature_count, signature_metadata_count,
               supertype_count, child_count, import_statement_count,
               type_identifier_count, is_complete, source_facts_version
             ) VALUES(?1, ?2, 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1, NULL)",
            rusqlite::params![blob_id, lang],
        )
        .unwrap();
        if !words.is_empty() {
            store_words(&conn, blob_id, words);
        }
        oid
    }

    /// The words of an existing blob, written the way publication writes them.
    fn store_words(conn: &Connection, blob_id: i64, words: &[&str]) {
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        let words: Vec<Box<str>> = words.iter().map(|word| (*word).into()).collect();
        insert_recovered_words(&tx, blob_id, &words, &CancellationToken::default()).unwrap();
        tx.commit().unwrap();
    }

    fn store_words_of(store: &AnalyzerStore, oid: git2::Oid, words: &[&str]) {
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        let blob_id: i64 = conn
            .query_row(
                "SELECT id FROM blobs WHERE blob_oid = ?1",
                [oid.to_string()],
                |row| row.get(0),
            )
            .unwrap();
        store_words(&conn, blob_id, words);
    }

    fn sync_lang(
        store: &AnalyzerStore,
        lang: &str,
        generation: GenerationId,
        rows: &[WorkspaceFileRow],
    ) -> brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId {
        store
            .sync_workspace_snapshot_for_workspace(
                &own_workspace(),
                lang,
                generation,
                rows,
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap()
    }

    fn sync_scala(store: &AnalyzerStore, rows: &[WorkspaceFileRow]) -> WorkspaceSnapshots {
        let mut snapshots = WorkspaceSnapshots::default();
        snapshots.insert(
            "scala".to_string(),
            sync_lang(store, "scala", GenerationId::BOOTSTRAP, rows),
        );
        snapshots
    }

    fn row(path: &str, oid: git2::Oid) -> WorkspaceFileRow {
        WorkspaceFileRow {
            decision: None,
            rel_path: path.to_owned(),
            blob_oid: oid,
        }
    }

    fn mounts(oid: git2::Oid, paths: usize) -> Vec<WorkspaceFileRow> {
        (0..paths)
            .map(|index| row(&format!("src/Copy{index}.scala"), oid))
            .collect()
    }

    type Vocabulary = Vec<(BlobKey, Vec<Box<str>>)>;

    const WORDS: [&str; 5] = ["alpha", "beta", "gamma", "delta", "epsilon"];

    fn generations_of(langs: &[&str]) -> HashMap<String, GenerationId> {
        langs
            .iter()
            .map(|lang| ((*lang).to_string(), GenerationId::BOOTSTRAP))
            .collect()
    }

    fn generations_in(
        snapshots: &WorkspaceSnapshots,
        langs: &[&str],
    ) -> HashMap<String, GenerationId> {
        langs
            .iter()
            .map(|lang| ((*lang).to_string(), snapshots[*lang].generation))
            .collect()
    }

    fn vocabulary_of(store: &AnalyzerStore, snapshots: &WorkspaceSnapshots) -> (Vocabulary, usize) {
        store.take_recovered_word_vocabulary_rows_for_test();
        let vocabulary = store
            .malformed_blob_vocabulary(
                snapshots,
                &["scala".to_string()],
                &generations_of(&["scala"]),
                &CancellationToken::default(),
            )
            .unwrap();
        (
            vocabulary,
            store.take_recovered_word_vocabulary_rows_for_test(),
        )
    }

    /// VM steps of the three reads on the reader of `snapshots`, and how many
    /// rows each answered.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn read_steps(
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        state: PlannerStatisticsState,
    ) -> Vec<(usize, i32)> {
        // Statistics are written through the store's connection; the reader
        // loads them when it opens.
        state.install(&store.conn.lock().expect("store mutex"));
        let conn = store.read_conn_for_workspace(snapshots).unwrap();
        READS
            .iter()
            .map(|name| {
                let query = pinned(name);
                let mut statement = conn.prepare(&query.sql).unwrap();
                let mut rows = statement
                    .query(rusqlite::params_from_iter(query.params.iter()))
                    .unwrap();
                let mut answered = 0;
                while rows.next().unwrap().is_some() {
                    answered += 1;
                }
                drop(rows);
                (answered, statement.get_status(StatementStatus::VmStep))
            })
            .collect()
    }

    /// With no malformed file, a read costs the same number of VM steps
    /// whether the workspace holds 100 or 1,000 live JVM files.
    #[test]
    fn a_healthy_store_pays_nothing_for_its_live_files() {
        let steps = |state: PlannerStatisticsState, files: usize, malformed: bool| {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let rows: Vec<WorkspaceFileRow> = (0..files)
                .map(|index| {
                    let rel_path = format!("src/File{index}.scala");
                    let oid = add_blob(
                        &store,
                        &rel_path,
                        "scala",
                        GenerationId::BOOTSTRAP,
                        // One malformed blob, as the publication of its words leaves it.
                        if malformed && index == 0 {
                            &["apply"]
                        } else {
                            &[]
                        },
                    );
                    row(&rel_path, oid)
                })
                .collect();
            let snapshots = sync_scala(&store, &rows);
            let steps = read_steps(&store, &snapshots, state);
            for (name, (answered, _)) in READS.iter().zip(&steps) {
                assert!(
                    (*answered > 0) == malformed,
                    "{name} answers exactly when a malformed blob is live {state}"
                );
            }
            steps
        };
        for state in PlannerStatisticsState::BOTH {
            let small = steps(state, 100, false);
            let large = steps(state, 1000, false);
            assert_eq!(
                small, large,
                "VM steps of {READS:?} must not follow the live file count {state}"
            );
            // A malformed blob costs its own probe, not a walk of the live files.
            let small = steps(state, 100, true);
            let large = steps(state, 1000, true);
            assert_eq!(
                small, large,
                "VM steps of {READS:?} must follow the malformed blobs, not the live files {state}"
            );
        }
    }

    /// Malformed blobs that this selection does not mount cost it nothing:
    /// those another workspace mounts and those a superseded revision mounted,
    /// all storing the word that is asked for. The shared cache holds every
    /// worktree's and every revision's broken files, and a clean checkout must
    /// not pay for them.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21856: name-coverage reads walked every malformed blob in the shared cache"
    )]
    fn malformed_blobs_of_other_workspaces_and_old_revisions_cost_nothing() {
        let steps = |state: PlannerStatisticsState, foreign: usize| {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let live = add_blob(
                &store,
                "live",
                "scala",
                GenerationId::BOOTSTRAP,
                &["get", "apply"],
            );
            let healthy: Vec<_> = (0..50)
                .map(|index| {
                    let path = format!("src/Healthy{index}.scala");
                    row(
                        &path,
                        add_blob(&store, &path, "scala", GenerationId::BOOTSTRAP, &[]),
                    )
                })
                .collect();
            let mut rows = healthy.clone();
            rows.push(row("src/Live.scala", live));
            // Revision 1 mounts the live malformed blob, revision 2 drops it and
            // revision 3 mounts it at two paths again.
            sync_scala(&store, &rows);
            sync_scala(&store, &healthy);
            let mut again = rows.clone();
            again.push(row("src/Again.scala", live));
            let snapshots = sync_scala(&store, &again);
            if foreign > 0 {
                let conn = store.conn.lock().expect("store mutex");
                let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
                conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                // `foreign` malformed blobs, all storing `get`, each mounted by
                // another workspace and by a superseded revision of this one.
                conn.execute(
                    "WITH RECURSIVE ids(id) AS (
                       VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < ?1)
                     INSERT INTO blobs(blob_oid, lang, generation)
                     SELECT printf('%040x', id + 1000000), 'scala', 0 FROM ids",
                    [foreign as i64],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO blob_meta(
                       blob_id, lang, contains_tests, content_package, stored_unit_count,
                       range_count, signature_count, signature_metadata_count,
                       supertype_count, child_count, import_statement_count,
                       type_identifier_count, is_complete, source_facts_version)
                     SELECT id, 'scala', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1, NULL
                     FROM blobs WHERE blob_oid BETWEEN printf('%040x', 1000001) AND printf('%040x', 2000000)",
                    [],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO source_structural_recovered_words(blob_id, word)
                     SELECT id, 'get' FROM blobs
                     WHERE blob_oid BETWEEN printf('%040x', 1000001) AND printf('%040x', 2000000)",
                    [],
                )
                .unwrap();
                let other = format!("{:064x}", 7);
                conn.execute(
                    "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
                     VALUES(?1, 'scala', 0, 1)",
                    [&other],
                )
                .unwrap();
                for (workspace, valid_until) in
                    [(other.clone(), None), (own_workspace().0, Some(2_i64))]
                {
                    conn.execute(
                        "INSERT INTO workspace_file_versions(
                           workspace_id, lang, generation, rel_path, blob_oid, projection_digest,
                           valid_from, valid_until, recovered_words_candidate)
                         SELECT ?1, 'scala', 0, 'src/' || blob_oid || '.scala', blob_oid,
                                printf('%064x', 1), 1, ?2, 1
                         FROM blobs
                         WHERE blob_oid BETWEEN printf('%040x', 1000001) AND printf('%040x', 2000000)",
                        rusqlite::params![workspace, valid_until],
                    )
                    .unwrap();
                }
            }
            let steps = read_steps(&store, &snapshots, state);
            for (name, (answered, _)) in READS.iter().zip(&steps) {
                // The live blob is mounted at two paths; every read names it
                // once (the vocabulary names each of its two words once).
                assert_eq!(
                    *answered,
                    if *name == "malformed_vocabulary" {
                        2
                    } else {
                        1
                    },
                    "{name} must answer for the live malformed blob only, whatever the \
                     cache holds {state}"
                );
            }
            steps
        };
        for state in PlannerStatisticsState::BOTH {
            let none = steps(state, 0);
            let many = steps(state, 10_000);
            // The cache grew by 10,000 blobs. A few more steps may come from a
            // deeper index page; a read that touched even one of the blobs would
            // add hundreds.
            for (name, (none, many)) in READS.iter().zip(none.iter().zip(&many)) {
                assert_eq!(none.0, many.0, "{name} {state}");
                assert!(
                    many.1 <= none.1 + 8,
                    "VM steps of {name} must not follow the malformed blobs of other \
                     workspaces and old revisions: {} -> {} {state}",
                    none.1,
                    many.1
                );
            }
        }
    }

    /// Identical content mounted at many live paths is one live blob: its words
    /// are decoded once, not once per mount, and the words of a blob that only a
    /// superseded revision mounts are never decoded.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21856: the file-version join repeated every vocabulary word once per live mount"
    )]
    fn a_blob_mounted_at_many_paths_decodes_each_word_once() {
        for state in PlannerStatisticsState::BOTH {
            for paths in [1, 100] {
                let store = AnalyzerStore::open_ephemeral().unwrap();
                let oid = add_blob(&store, "shared", "scala", GenerationId::BOOTSTRAP, &WORDS);
                let snapshots = sync_scala(&store, &mounts(oid, paths));
                state.install(&store.conn.lock().expect("store mutex"));
                let (vocabulary, decoded) = vocabulary_of(&store, &snapshots);
                assert_eq!(vocabulary.len(), 1, "{paths} mounts {state}");
                assert_eq!(vocabulary[0].1.len(), WORDS.len(), "{paths} mounts {state}");
                assert_eq!(decoded, WORDS.len(), "{paths} mounts {state}");
            }
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let old = add_blob(&store, "old", "scala", GenerationId::BOOTSTRAP, &WORDS);
            let new = add_blob(&store, "new", "scala", GenerationId::BOOTSTRAP, &[]);
            sync_scala(&store, &mounts(old, 100));
            let snapshots = sync_scala(&store, &mounts(new, 100));
            state.install(&store.conn.lock().expect("store mutex"));
            let (vocabulary, decoded) = vocabulary_of(&store, &snapshots);
            assert!(
                vocabulary.is_empty(),
                "superseded mounts are not live {state}"
            );
            assert_eq!(decoded, 0, "superseded mounts decode no words {state}");
        }
    }

    /// The reference answer: every blob a live file of the requested languages
    /// mounts that stores a word, by a join over the live view. The candidate
    /// bit must not change what the reads return, only what they cost.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn exhaustive_malformed_blobs(
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        langs: &[&str],
    ) -> BTreeSet<String> {
        let conn = store.read_conn_for_workspace(snapshots).unwrap();
        let mut statement = conn
            .prepare(
                "SELECT DISTINCT blobs.blob_oid || '/' || blobs.lang
                 FROM live_workspace_files AS live
                 JOIN main.blobs AS blobs ON blobs.id = live.blob_id
                 WHERE live.lang IN (SELECT value FROM json_each(?1))
                   AND EXISTS (SELECT 1 FROM source_structural_recovered_words AS words
                               WHERE words.blob_id = live.blob_id)",
            )
            .unwrap();
        statement
            .query_map([json_array(langs)], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|row| row.unwrap())
            .collect()
    }

    fn selected_malformed_blobs(
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        langs: &[&str],
    ) -> BTreeSet<String> {
        let langs_owned: Vec<String> = langs.iter().map(|lang| (*lang).to_owned()).collect();
        let keys = store
            .malformed_blobs(
                snapshots,
                &langs_owned,
                &generations_in(snapshots, langs),
                &CancellationToken::default(),
            )
            .unwrap();
        // The word read agrees with the plain read for a word every fixture shares.
        let worded = store
            .malformed_blobs_with_words(
                snapshots,
                &langs_owned,
                &generations_in(snapshots, langs),
                &["common"],
                &CancellationToken::default(),
            )
            .unwrap();
        let worded: BTreeSet<_> = worded
            .iter()
            .map(|key| format!("{}/{}", key.oid, key.lang))
            .collect();
        let all: BTreeSet<_> = keys
            .iter()
            .map(|key| format!("{}/{}", key.oid, key.lang))
            .collect();
        assert!(worded.is_subset(&all), "{worded:?} within {all:?}");
        all
    }

    /// The candidate-bit read returns exactly the blobs an exhaustive join over
    /// the live view finds, across every way a malformed blob and a file version
    /// can meet: words stored before the file is mounted and after it, a path
    /// deleted and mounted again under another file version, a blob of another
    /// language with the same content, a workspace seeded from another, an older
    /// revision and a blob with words but no recovered region (a file not proven
    /// complete).
    #[test]
    fn the_candidate_bit_selects_what_an_exhaustive_live_join_finds() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generations = store
            .initialize_candidate_build_epochs(
                &[
                    ("scala".to_owned(), "fixture".to_owned()),
                    ("kotlin".to_owned(), "fixture".to_owned()),
                ],
                "fixture-resolution",
                None,
            )
            .unwrap();
        let scala = generations["scala"];
        let kotlin = generations["kotlin"];
        // Words stored first, then the file mounted (file after blob).
        let before = add_blob(&store, "before", "scala", scala, &["common", "x"]);
        // File mounted first, then the words stored (blob after file).
        let after = add_blob(&store, "after", "scala", scala, &[]);
        // Words only, no region: not proven complete.
        let partial = add_blob(&store, "partial", "scala", scala, &["common"]);
        let healthy = add_blob(&store, "healthy", "scala", scala, &[]);
        // The same content in another language.
        let other_language = add_blob(&store, "before", "kotlin", kotlin, &["common"]);
        let both = |rows: &[WorkspaceFileRow]| {
            let mut snapshots = WorkspaceSnapshots::default();
            snapshots.insert("scala".to_owned(), sync_lang(&store, "scala", scala, rows));
            snapshots.insert(
                "kotlin".to_owned(),
                sync_lang(
                    &store,
                    "kotlin",
                    kotlin,
                    &[row("src/Other.kt", other_language)],
                ),
            );
            snapshots
        };
        let mut rows = vec![
            row("src/Before.scala", before),
            row("src/After.scala", after),
            row("src/Partial.scala", partial),
            row("src/Healthy.scala", healthy),
        ];
        both(&rows);
        store_words_of(&store, after, &["common", "y"]);
        // A path deleted, then mounted again: a second file version for the blob.
        let without: Vec<_> = rows
            .iter()
            .filter(|row| row.rel_path != "src/Before.scala")
            .cloned()
            .collect();
        both(&without);
        rows.push(row("src/BeforeAgain.scala", before));
        let snapshots = both(&rows);
        let langs: [&[&str]; 3] = [&["scala"], &["kotlin"], &["scala", "kotlin"]];
        for langs in langs {
            assert_eq!(
                selected_malformed_blobs(&store, &snapshots, langs),
                exhaustive_malformed_blobs(&store, &snapshots, langs),
                "published through the writers, languages {langs:?}"
            );
        }
        assert_eq!(
            selected_malformed_blobs(&store, &snapshots, &["scala"]).len(),
            3,
            "before, after and partial; the healthy blob and the other language are out"
        );

        // A workspace seeded from this one carries the bit with its file versions.
        let destination = WorkspaceId("b".repeat(64));
        let epochs: Vec<SeedWorkspaceEpochs> = ["scala", "kotlin"]
            .iter()
            .map(|lang| SeedWorkspaceEpochs {
                lang: (*lang).to_owned(),
                analysis: "fixture".into(),
                resolution: "fixture-resolution".into(),
                semantic_ir: None,
            })
            .collect();
        let SeedWorkspaceOutcome::Seeded {
            snapshots: seeded, ..
        } = store
            .seed_workspace(&snapshots, &destination, &epochs)
            .unwrap()
        else {
            panic!("the seed was refused");
        };
        for langs in langs {
            assert_eq!(
                selected_malformed_blobs(&store, &seeded, langs),
                exhaustive_malformed_blobs(&store, &seeded, langs),
                "seeded workspace, languages {langs:?}"
            );
        }
        assert_eq!(
            selected_malformed_blobs(&store, &seeded, &["scala"]),
            selected_malformed_blobs(&store, &snapshots, &["scala"]),
        );

        // An older revision still selects the blob it mounted: read it pinned.
        let mut old = WorkspaceSnapshots::default();
        old.insert(
            "scala".to_owned(),
            brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId {
                revision: 1,
                ..snapshots["scala"].clone()
            },
        );
        assert_eq!(
            selected_malformed_blobs(&store, &old, &["scala"]),
            exhaustive_malformed_blobs(&store, &old, &["scala"]),
            "an older revision"
        );
    }
}
