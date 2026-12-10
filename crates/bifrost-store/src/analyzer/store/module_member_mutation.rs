//! Demand-filled per-blob module-member mutation documents.
use super::derived_publication::SourcePublicationWitnessSql;
use super::{AnalyzerStore, BlobKey, Result, SourcePublicationWitness, StoreError};
use crate::CancellationToken;
use brokk_bifrost_core::analyzer::model::LanguageDialect;
use brokk_bifrost_resolution::store_api::ModuleMutationKey;
use rusqlite::{params, params_from_iter};

#[cfg(any(test, feature = "test-support"))]
static PRESENCE_QUERIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(any(test, feature = "test-support"))]
static PUBLICATION_BATCHES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(any(test, feature = "test-support"))]
pub fn mutation_publication_batch_count_for_test() -> usize {
    PUBLICATION_BATCHES.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(any(test, feature = "test-support"))]
pub fn mutation_presence_query_count_for_test() -> usize {
    PRESENCE_QUERIES.load(std::sync::atomic::Ordering::Relaxed)
}

fn read_dialect(label: String) -> Result<LanguageDialect> {
    match label.as_str() {
        "javascript" => Ok(LanguageDialect::Standard(
            brokk_bifrost_core::analyzer::Language::JavaScript,
        )),
        "javascript-jsx" => Ok(LanguageDialect::JavaScriptJsx),
        "typescript" => Ok(LanguageDialect::Standard(
            brokk_bifrost_core::analyzer::Language::TypeScript,
        )),
        "typescript-tsx" => Ok(LanguageDialect::TypeScriptTsx),
        _ => Err(StoreError::corrupt(format!(
            "invalid mutation dialect: {label}"
        ))),
    }
}

impl AnalyzerStore {
    /// A bounded number of indexed SELECTs, independent of the owners queried.
    // The satellite is content-addressed; the caller records selection and file reads.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820 / #18394: content-addressed (blob_id, producer_epoch) satellite read with no selection state; selection is recorded by SelectedLanguageFileInventory + per-file fact receipts"
    )]
    pub fn module_member_mutation_facts(
        &self,
        keys: &[ModuleMutationKey],
    ) -> Result<(usize, Vec<(ModuleMutationKey, String)>)> {
        assert!(keys.len() <= 400);
        if keys.is_empty() {
            return Ok((0, Vec::new()));
        }
        let conn = self.read_conn()?;
        let values = std::iter::repeat_n("(?, ?, ?, ?, ?)", keys.len())
            .collect::<Vec<_>>()
            .join(", ");
        // Sort only the small requested keys. Sorting after the join would make
        // SQLite materialize every JSON document before the byte limit can stop it.
        let sql = format!(
            "WITH requested(ord,oid,lang,variant,dialect) AS (VALUES {values}),
             ordered AS MATERIALIZED (SELECT * FROM requested ORDER BY ord)
             SELECT ordered.ord, ordered.oid, ordered.lang, ordered.variant, ordered.dialect, json(facts.facts)
             FROM ordered
             LEFT JOIN blobs AS blob ON blob.blob_oid=ordered.oid AND blob.lang=ordered.lang
               AND blob.parse_variant=ordered.variant
               AND blob.generation=COALESCE((SELECT generation FROM analysis_epochs WHERE lang=blob.lang),0)
             LEFT JOIN blob_meta AS meta ON meta.blob_id=blob.id AND meta.is_complete=1
             LEFT JOIN source_fact_readiness AS readiness ON readiness.blob_id=meta.blob_id AND readiness.available=1
             LEFT JOIN module_member_mutation_facts AS facts ON facts.blob_id=readiness.blob_id
               AND facts.dialect=ordered.dialect AND facts.producer_epoch=?"
        );
        let mut values = Vec::<rusqlite::types::Value>::with_capacity(keys.len() * 5 + 1);
        for (ordinal, (key, dialect)) in keys.iter().enumerate() {
            values.push((ordinal as i64).into());
            values.push(key.oid.to_string().into());
            values.push(key.lang.clone().into());
            values.push(key.variant.as_bytes().to_vec().into());
            values.push(dialect.stable_label().to_owned().into());
        }
        values.push(
            super::epoch::module_member_mutation_producer_epoch()
                .to_owned()
                .into(),
        );
        let mut statement = conn.prepare(&sql)?;
        let mut rows = statement.query(params_from_iter(values))?;
        let mut result = Vec::new();
        let mut consumed = 0;
        let mut bytes = 0usize;
        while let Some(row) = rows.next()? {
            let ordinal: i64 = row.get(0)?;
            if ordinal != consumed as i64 {
                return Err(StoreError::new(
                    "mutation fact reader returned keys out of order",
                ));
            }
            consumed += 1;
            if let Some(json) = row.get::<_, Option<String>>(5)? {
                let oid: String = row.get(1)?;
                bytes = bytes.saturating_add(json.len());
                result.push((
                    (
                        BlobKey {
                            oid: oid.parse().map_err(|error| {
                                StoreError::corrupt(format!("invalid blob oid: {error}"))
                            })?,
                            lang: row.get(2)?,
                            variant: row.get(3)?,
                        },
                        read_dialect(row.get(4)?)?,
                    ),
                    json,
                ));
                if bytes >= brokk_bifrost_resolution::store_api::MODULE_MUTATION_BATCH_BYTES {
                    break;
                }
            }
        }
        Ok((consumed, result))
    }

    /// Current keys only, without materializing or decoding the JSONB documents.
    // The satellite is content-addressed; the caller records selection and file reads.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820 / #18394: build-phase content-addressed presence probe; selection comes from the indexed generation snapshot"
    )]
    pub fn module_member_mutation_fact_keys(
        &self,
        keys: &[ModuleMutationKey],
    ) -> Result<Vec<ModuleMutationKey>> {
        let conn = self.read_conn()?;
        let mut result = Vec::new();
        for chunk in keys.chunks(400) {
            #[cfg(any(test, feature = "test-support"))]
            PRESENCE_QUERIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let values = std::iter::repeat_n("(?, ?, ?, ?)", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "WITH requested(oid,lang,variant,dialect) AS (VALUES {values})
                 SELECT requested.oid, requested.lang, requested.variant, requested.dialect
                 FROM requested CROSS JOIN blobs AS blob
                   ON blob.blob_oid=requested.oid AND blob.lang=requested.lang
                    AND blob.parse_variant=requested.variant
                 JOIN blob_meta AS meta ON meta.blob_id=blob.id AND meta.is_complete=1
                 JOIN source_fact_readiness AS readiness ON readiness.blob_id=blob.id AND readiness.available=1
                 JOIN module_member_mutation_facts AS facts ON facts.blob_id=blob.id AND facts.dialect=requested.dialect
                 WHERE facts.producer_epoch=? AND blob.generation=COALESCE(
                   (SELECT generation FROM analysis_epochs WHERE lang=blob.lang),0)"
            );
            let mut values = Vec::<rusqlite::types::Value>::with_capacity(chunk.len() * 4 + 1);
            for (key, dialect) in chunk {
                values.push(key.oid.to_string().into());
                values.push(key.lang.clone().into());
                values.push(key.variant.as_bytes().to_vec().into());
                values.push(dialect.stable_label().to_owned().into());
            }
            values.push(
                super::epoch::module_member_mutation_producer_epoch()
                    .to_owned()
                    .into(),
            );
            let mut statement = conn.prepare(&sql)?;
            let mut rows = statement.query(params_from_iter(values))?;
            while let Some(row) = rows.next()? {
                let oid: String = row.get(0)?;
                result.push((
                    BlobKey {
                        oid: oid.parse().map_err(|error| {
                            StoreError::corrupt(format!("invalid blob oid: {error}"))
                        })?,
                        lang: row.get(1)?,
                        variant: row.get(2)?,
                    },
                    read_dialect(row.get(3)?)?,
                ));
            }
        }
        Ok(result)
    }

    /// Atomic publication revalidates canonical source identity inside the transaction.
    pub fn publish_module_member_mutation_facts(
        &self,
        facts: Vec<(SourcePublicationWitness, LanguageDialect, String)>,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let _lock = match self.db_path() {
            Some(path) => Some(
                brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire_cancellable(
                    path,
                    "publishing module-member mutation facts",
                    cancellation,
                )
                .map_err(|error| {
                    if cancellation.is_cancelled() {
                        StoreError::cancelled("module-member mutation publication cancelled")
                    } else {
                        StoreError::new(format!("acquiring mutation fact lock: {error}"))
                    }
                })?,
            ),
            None => None,
        };
        let cancellation = cancellation.clone();
        self.conn.execute(move |conn| {
            if super::candidate_isolation::writer_has_unowned_active_candidate(conn) {
                return Err(StoreError::new("candidate build owns the writer"));
            }
            let tx = conn.transaction()?;
            // Read prior row metadata in bounded batches, including stale epochs.
            // Keep the map current as the transaction handles duplicate keys.
            let mut existing = std::collections::HashMap::new();
            for chunk in facts.chunks(400) {
                let placeholders = std::iter::repeat_n("?", chunk.len()).collect::<Vec<_>>().join(", ");
                let sql = format!("SELECT blob_id,dialect,producer_epoch,payload_bytes FROM module_member_mutation_facts WHERE blob_id IN ({placeholders})");
                let mut statement = tx.prepare(&sql)?;
                let mut rows = statement.query(params_from_iter(chunk.iter().map(|(source, _, _)| source.blob_id())))?;
                while let Some(row) = rows.next()? {
                    let id: i64 = row.get(0)?;
                    existing.insert((id, read_dialect(row.get(1)?)?), (row.get::<_, String>(2)?, row.get::<_, i64>(3)?));
                }
            }
            let mut written = 0u64;
            for (source, dialect, document) in facts {
                let fact_key = (source.blob_id(), dialect);
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("module-member mutation publication cancelled"));
                }
                source.validate(&tx)?;
                let epoch = super::epoch::module_member_mutation_producer_epoch();
                if existing.get(&fact_key).is_some_and(|(prior_epoch, _)| prior_epoch == epoch) {
                    continue;
                }
                let old = existing.get(&fact_key).map_or(0, |(_, bytes)| *bytes);
                let new: i64 = tx.query_row(
                    "INSERT INTO module_member_mutation_facts(blob_id,dialect,producer_epoch,facts,payload_bytes)
                     VALUES(?1,?2,?3,jsonb(?4),length(jsonb(?4))+length(CAST(?3 AS BLOB))+length(CAST(?2 AS BLOB)))
                     ON CONFLICT(blob_id,dialect) DO UPDATE SET producer_epoch=excluded.producer_epoch,
                       facts=excluded.facts,payload_bytes=excluded.payload_bytes
                     RETURNING payload_bytes",
                    params![source.blob_id(), dialect.stable_label(), epoch, document], |row| row.get(0),
                )?;
                written += 1;
                existing.insert(fact_key, (epoch.to_owned(), new));
                let updated = tx.execute(
                    "UPDATE blob_payload_costs SET payload_bytes=payload_bytes-?2+?3 WHERE blob_id=?1",
                    params![source.blob_id(), old, new],
                )?;
                if updated == 0 {
                    let cost: i64 = tx.query_row(
                        super::persisted_blob_payload_cost_by_id_sql(),
                        [source.blob_id()], |row| row.get(0),
                    )?;
                    tx.execute(
                        "INSERT INTO blob_payload_costs(blob_id,payload_bytes) VALUES(?1,?2)",
                        params![source.blob_id(), cost],
                    )?;
                }
                tx.execute("UPDATE blobs SET cascade_logical_rows=NULL,cascade_payload_bytes=NULL WHERE id=?1", [source.blob_id()])?;
            }
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("module-member mutation publication cancelled"));
            }
            tx.commit()?;
            #[cfg(any(test, feature = "test-support"))]
            PUBLICATION_BATCHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if brokk_bifrost_core::profiling::counters_enabled() {
                brokk_bifrost_core::profile_count!("js_ts.module_mutation_facts.ensure_rows", written);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::PersistBatchTargets;
    use super::*;
    use crate::analyzer::Language;
    use std::sync::Arc;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: mutation document reads must not retain an unbounded batch"
    )]
    fn mutation_document_reader_splits_large_json_and_admits_one_oversized_row() {
        use brokk_bifrost_core::analyzer::Language::{JavaScript, TypeScript};
        use brokk_bifrost_resolution::store_api::MODULE_MUTATION_BATCH_BYTES as LIMIT;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut blob = super::super::tests::empty_publication(git2::Oid::zero(), "java");
        Arc::get_mut(&mut blob.state).unwrap().source_facts =
            Some(super::super::structural_format_isolation_tests::empty_facts(0));
        blob.source_facts_version = Some(
            brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                Language::Java,
            )
            .facts_version,
        );
        let key = blob.key.clone();
        let (written, _) =
            store.persist_prepared_blob_rows(vec![blob], PersistBatchTargets::PRODUCTION);
        assert!(written[0].error.is_none());
        let witness = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let dialects = [
            LanguageDialect::Standard(JavaScript),
            LanguageDialect::JavaScriptJsx,
            LanguageDialect::Standard(TypeScript),
            LanguageDialect::TypeScriptTsx,
        ];
        let docs = [LIMIT / 2, LIMIT / 2, LIMIT + 1, 12]
            .map(|n| format!("{{\"value\":\"{}\"}}", "x".repeat(n)));
        let token = CancellationToken::default();
        for (dialect, doc) in dialects.iter().zip(&docs) {
            store
                .publish_module_member_mutation_facts(
                    vec![(witness.clone(), *dialect, doc.clone())],
                    &token,
                )
                .unwrap();
        }
        let mut keys: Vec<_> = dialects
            .iter()
            .map(|dialect| (key.clone(), *dialect))
            .collect();
        let mut missing = keys[0].clone();
        missing.0.oid = git2::Oid::from_bytes(&[1; 20]).unwrap();
        keys.insert(1, missing);
        let expected = [Some(0), None, Some(1), Some(2), Some(3)];
        let mut offset = 0;
        let mut batches = Vec::new();
        while offset < keys.len() {
            let (consumed, rows) = store.module_member_mutation_facts(&keys[offset..]).unwrap();
            assert!(consumed > 0);
            let mut rows = rows.into_iter();
            for index in offset..offset + consumed {
                if let Some(doc_index) = expected[index] {
                    let (returned, json) = rows.next().expect("present requested row");
                    assert_eq!(returned, keys[index]);
                    assert_eq!(json, docs[doc_index]);
                }
            }
            assert!(rows.next().is_none());
            batches.push(consumed);
            offset += consumed;
        }
        assert_eq!(batches, [3, 1, 1]);
    }

    #[test]
    fn demand_fill_replaces_stale_epoch_and_preserves_cost() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut blob = super::super::tests::empty_publication(git2::Oid::zero(), "java");
        Arc::get_mut(&mut blob.state).unwrap().source_facts =
            Some(super::super::structural_format_isolation_tests::empty_facts(0));
        blob.source_facts_version = Some(
            brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                Language::Java,
            )
            .facts_version,
        );
        let key = blob.key.clone();
        let dialect = LanguageDialect::Standard(brokk_bifrost_core::analyzer::Language::JavaScript);
        let mutation_key = (key.clone(), dialect);
        let (written, _) =
            store.persist_prepared_blob_rows(vec![blob], PersistBatchTargets::PRODUCTION);
        assert!(written[0].error.is_none(), "{:?}", written[0].error);
        let source = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let before: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT payload_bytes FROM blob_payload_costs WHERE blob_id=?1",
                [source.blob_id()],
                |r| r.get(0),
            )
            .unwrap();
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        assert!(
            store
                .publish_module_member_mutation_facts(
                    vec![(
                        source.clone(),
                        dialect,
                        r#"{"events":[],"version":1}"#.into()
                    )],
                    &cancelled,
                )
                .unwrap_err()
                .is_cancelled()
        );
        assert!(
            store
                .module_member_mutation_facts(std::slice::from_ref(&mutation_key))
                .unwrap()
                .1
                .is_empty()
        );
        let cancellation = CancellationToken::default();
        store
            .publish_module_member_mutation_facts(
                vec![(
                    source.clone(),
                    dialect,
                    r#"{"events":[],"version":1}"#.into(),
                )],
                &cancellation,
            )
            .unwrap();
        assert_eq!(
            store
                .module_member_mutation_facts(std::slice::from_ref(&mutation_key))
                .unwrap()
                .1
                .len(),
            1
        );
        store
            .publish_module_member_mutation_facts(
                vec![(
                    source.clone(),
                    dialect,
                    r#"{"version":1,"events":[]}"#.into(),
                )],
                &cancellation,
            )
            .unwrap();
        // An existing current-epoch row is immutable even if a caller supplies
        // different contents. The trigger proves no insert or update occurred.
        store.conn.lock().unwrap().execute_batch(
            "CREATE TEMP TRIGGER reject_mutation_insert BEFORE INSERT ON module_member_mutation_facts BEGIN SELECT RAISE(ABORT, 'unexpected insert'); END;
             CREATE TEMP TRIGGER reject_mutation_update BEFORE UPDATE ON module_member_mutation_facts BEGIN SELECT RAISE(ABORT, 'unexpected update'); END;"
        ).unwrap();
        store
            .publish_module_member_mutation_facts(
                vec![(source.clone(), dialect, r#"{"events":[1]}"#.into())],
                &cancellation,
            )
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "DROP TRIGGER reject_mutation_insert; DROP TRIGGER reject_mutation_update;",
            )
            .unwrap();
        assert_eq!(
            store
                .module_member_mutation_facts(std::slice::from_ref(&mutation_key))
                .unwrap()
                .1[0]
                .1,
            r#"{"events":[],"version":1}"#
        );
        let (stored, cost): (i64, i64) = store.conn.lock().unwrap().query_row(
            "SELECT facts.payload_bytes,cost.payload_bytes FROM module_member_mutation_facts facts JOIN blob_payload_costs cost USING(blob_id) WHERE facts.blob_id=?1",
            [source.blob_id()], |r| Ok((r.get(0)?,r.get(1)?)),
        ).unwrap();
        assert_eq!(cost, before + stored);
        let prior_epoch = brokk_bifrost_core::lever_tokens::lever_label_before_last_token(
            "module-member-mutation",
            brokk_bifrost_core::lever_file!("module-member-mutation.tokens"),
        );
        assert_ne!(
            prior_epoch,
            super::super::epoch::module_member_mutation_producer_epoch()
        );
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE module_member_mutation_facts SET producer_epoch=?2 WHERE blob_id=?1",
                params![source.blob_id(), prior_epoch],
            )
            .unwrap();
        assert!(
            store
                .module_member_mutation_facts(std::slice::from_ref(&mutation_key))
                .unwrap()
                .1
                .is_empty()
        );
        assert_eq!(
            store
                .source_publications(std::slice::from_ref(&key))
                .unwrap()[0]
                .1,
            source,
            "a mutation producer change does not republish source facts",
        );
        // The first occurrence replaces the stale row; a duplicate in the same
        // transaction observes the new epoch and is skipped.
        store
            .publish_module_member_mutation_facts(
                vec![
                    (source.clone(), dialect, r#"{"events":[1]}"#.into()),
                    (source.clone(), dialect, r#"{"events":[2,3,4]}"#.into()),
                ],
                &cancellation,
            )
            .unwrap();
        let facts = store
            .module_member_mutation_facts(&[mutation_key])
            .unwrap()
            .1;
        assert_eq!(facts[0].1, r#"{"events":[1]}"#);
        let (replaced, cost): (i64, i64) = store.conn.lock().unwrap().query_row(
            "SELECT facts.payload_bytes,cost.payload_bytes FROM module_member_mutation_facts facts JOIN blob_payload_costs cost USING(blob_id) WHERE facts.blob_id=?1",
            [source.blob_id()], |r| Ok((r.get(0)?,r.get(1)?)),
        ).unwrap();
        assert_eq!(cost, before + replaced);
        assert_ne!(stored, replaced);
    }
}
