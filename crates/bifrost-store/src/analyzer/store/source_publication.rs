//! Writer-owned source replacement capabilities and publication planning.
//! Ordinary callers can publish products; only explicit repair or a transaction
//! proving missing/unavailable canonical source can reach the replacement writer.

use super::derived_publication::{DerivedProducts, DerivedReplacement};
use super::*;

/// The publication an exact decoder observed, without claiming its rows intact.
/// A delayed integrity failure may withdraw this nonce only.
pub(super) struct SourceReadPublication {
    key: BlobKey,
    generation: GenerationId,
    blob_id: i64,
    witness: Option<i64>,
}

impl SourceReadPublication {
    pub(super) fn capture(
        conn: &Connection,
        key: &BlobKey,
        generation: GenerationId,
    ) -> Result<Option<Self>> {
        Ok(conn
            .prepare_cached(
                "SELECT blob.id, meta.publication_witness FROM blobs AS blob
             JOIN blob_meta AS meta ON meta.blob_id = blob.id
             WHERE blob.blob_oid = ?1 AND blob.lang = ?2 AND blob.parse_variant = ?3
               AND blob.generation = ?4 AND meta.is_complete = 1",
            )?
            .query_row(
                params![key.oid.to_string(), key.lang, key.variant, generation.get()],
                |row| {
                    Ok(Self {
                        key: key.clone(),
                        generation,
                        blob_id: row.get(0)?,
                        witness: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    pub(super) fn withdraw(self, store: &AnalyzerStore) -> Result<()> {
        let key = self.key;
        let withdrawal_epoch = store.conn.withdrawal_epoch();
        let rust_epochs = (key.lang == "rust").then(|| store.conn.rust_resolution_epoch());
        store.conn.execute(move |conn| {
            // Mark the entire transaction, including commit, as in flight.
            let _withdrawal = super::writer::WriteEpoch::begin(&withdrawal_epoch);
            let mut _rust_write = None;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if let Some(epochs) = &rust_epochs {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM blob_meta WHERE blob_id=?1 AND publication_witness IS ?2 AND is_complete=1 AND EXISTS(SELECT 1 FROM blobs WHERE id=?1 AND blob_oid=?3 AND lang=?4 AND parse_variant=?5 AND generation=?6))",
                    params![self.blob_id, self.witness, key.oid.to_string(), key.lang, key.variant, self.generation.get()], |row| row.get(0),
                )?;
                if exists { _rust_write = Some(super::writer::enter_rust_blob_write_guard(&tx, epochs, &[key.oid.to_string()], None, super::writer::UnreferencedRustBlobGuard::Global)?); }
            }
            let withdrawn = tx.execute(
                "UPDATE blob_meta SET is_complete = 0
                 WHERE blob_id = ?1 AND publication_witness IS ?2 AND is_complete = 1
                   AND EXISTS (SELECT 1 FROM blobs WHERE id = ?1
                     AND blob_oid = ?3 AND lang = ?4 AND parse_variant = ?5 AND generation = ?6)",
                params![
                    self.blob_id,
                    self.witness,
                    key.oid.to_string(),
                    key.lang,
                    key.variant,
                    self.generation.get()
                ],
            )?;
            tx.commit()?;
            if withdrawn > 0 {
                // A withdrawn publication is no longer selectable: memos built
                // from it on a live analyzer must retire (#14817). A repaired or
                // already-withdrawn witness changes nothing.
                brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();
            }
            Ok(())
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct StoredBlobReplacementCost {
    pub(super) cascade: StoredCascadeCost,
    pub(super) restored_roots: PersistedMutationCost,
    pub(super) generation: Option<GenerationId>,
}

/// Private construction distinguishes an explicit repair from ordinary work.
struct ExplicitRepair {
    prepared: PreparedParsedBlobRows,
}

#[derive(Clone, Copy)]
pub(super) struct ExplicitRepairRef<'a> {
    prepared: &'a PreparedParsedBlobRows,
}

impl<'a> ExplicitRepairRef<'a> {
    pub(super) fn prepared(self) -> &'a PreparedParsedBlobRows {
        self.prepared
    }
}

impl PreparedPersistenceEnvelope for ExplicitRepair {
    fn fragment_count(&self) -> usize {
        self.prepared.fragment_count()
    }
    fn fragment_at(&self, ordinal: usize) -> PreparedPublicationRef<'_> {
        PreparedPublicationRef::Repair(ExplicitRepairRef {
            prepared: self.prepared.fragment_at(ordinal),
        })
    }
    fn publication_fragments(&self) -> Vec<PreparedPublicationRef<'_>> {
        let mut fragments = Vec::with_capacity(self.prepared.fragment_count());
        self.prepared.append_fragments(&mut fragments);
        fragments
            .into_iter()
            .map(|prepared| PreparedPublicationRef::Repair(ExplicitRepairRef { prepared }))
            .collect()
    }
}

/// The connection-taking explicit repair entry used by both writer backends.
/// Its private envelope is the only way to request replacement of healthy source.
pub(super) fn repair_prepared_blobs_on_connection(
    conn: &mut Connection,
    prepared: Vec<PreparedParsedBlobRows>,
    counters: PreparedWriteCounters,
    cancellation: CancellationToken,
    limits: PersistBatchTargets,
) -> (Vec<PersistBlobRowsOutcome>, PersistBatchStats) {
    let repairs = prepared
        .into_iter()
        .map(|prepared| ExplicitRepair { prepared })
        .collect();
    let (outcomes, stats) = PreparedPersistenceWriter::new(conn, counters, cancellation)
        .persist_prepared_blob_rows(repairs, limits);
    (
        outcomes
            .into_iter()
            .map(|outcome| PersistBlobRowsOutcome {
                prepared: outcome.prepared.prepared,
                error: outcome.error,
            })
            .collect(),
        stats,
    )
}

/// Bound to the writer transaction that proved source replacement admissible.
/// Neither its fields nor its constructor are available to other store modules.
struct SourceReplacement<'a, 'conn> {
    tx: &'a Transaction<'conn>,
    prepared: &'a PreparedParsedBlobRows,
    replaces_existing: bool,
}

enum PublicationWrite<'a, 'conn> {
    Source(SourceReplacement<'a, 'conn>),
    PinnedDerived {
        products: DerivedProducts<'a>,
        replacement: DerivedReplacement,
    },
    AdoptedDerived {
        prepared: &'a PreparedParsedBlobRows,
        source: SourcePublicationWitness,
        replacement: DerivedReplacement,
    },
}

pub(super) struct PublicationPlan<'a, 'conn> {
    tx: &'a Transaction<'conn>,
    write: PublicationWrite<'a, 'conn>,
    cost: PersistedMutationCost,
    known_damaged: bool,
}

impl PublicationPlan<'_, '_> {
    pub(super) fn cost(&self) -> PersistedMutationCost {
        self.cost
    }

    pub(super) fn known_damaged(&self) -> bool {
        self.known_damaged
    }

    pub(super) fn rust_source_oid(&self) -> Option<String> {
        let key = match &self.write {
            PublicationWrite::Source(source) => &source.prepared.key,
            PublicationWrite::PinnedDerived {
                products,
                replacement,
            } if replacement.writes_resolution() => products.source().key(),
            PublicationWrite::AdoptedDerived {
                source,
                replacement,
                ..
            } if replacement.writes_resolution() => source.key(),
            _ => return None,
        };
        (key.lang == "rust").then(|| key.oid.to_string())
    }

    pub(super) fn publish(
        self,
        surfaces: &mut surface_relations::SurfaceBatch,
        interner: &mut resolution::IdentityInterner,
        cancellation: &CancellationToken,
    ) -> Result<(i64, PersistedMutationCost)> {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("source publication was cancelled"));
        }
        match self.write {
            PublicationWrite::Source(source) => source.publish(surfaces, interner, cancellation),
            PublicationWrite::PinnedDerived {
                products,
                replacement,
            } => {
                let id = products.source().blob_id();
                Ok((
                    id,
                    products.publish(self.tx, replacement, surfaces, interner, cancellation)?,
                ))
            }
            PublicationWrite::AdoptedDerived {
                prepared,
                source,
                replacement,
            } => {
                let products = DerivedProducts::from_parsed(&source, prepared);
                Ok((
                    source.blob_id(),
                    products.publish(self.tx, replacement, surfaces, interner, cancellation)?,
                ))
            }
        }
    }
}

fn require_prepared_publication_authorities(
    tx: &Transaction<'_>,
    fragments: &[PreparedPublicationRef<'_>],
    counters: &PreparedWriteCounters,
) -> Result<()> {
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = counters;
    let mut generations = HashMap::default();
    let mut producer_epochs = HashMap::default();
    for blob in fragments {
        if let Some(existing) = generations.insert(blob.lang(), blob.generation())
            && existing != blob.generation()
        {
            return Err(StoreError::stale_generation(format!(
                "conflicting prepared generations for language {}",
                blob.lang()
            )));
        }
        let Some(resolution) = blob.resolution() else {
            continue;
        };
        let expected = resolution.producer_epoch();
        if let Some(existing) = producer_epochs.insert(blob.lang(), expected)
            && existing != expected
        {
            return Err(StoreError::stale_resolution(format!(
                "conflicting prepared resolution epochs for language {}",
                blob.lang()
            )));
        }
    }
    for (lang, generation) in generations {
        #[cfg(any(test, feature = "test-support"))]
        counters.generation_lookups.fetch_add(1, Ordering::SeqCst);
        require_current_generation(tx, lang, generation)?;
    }
    for (lang, epoch) in producer_epochs {
        resolution::require_active_resolution_epoch(tx, lang, epoch)?;
    }
    Ok(())
}

/// The batched lookup is the source of replacement authority. New blobs need
/// no additional source-readiness query; existing ordinary sources are adopted
/// when they have become healthy, including a missing-to-healthy scheduling race.
pub(super) fn prepare_publication_plans<'a, 'conn>(
    tx: &'a Transaction<'conn>,
    fragments: &[PreparedPublicationRef<'a>],
    counters: &PreparedWriteCounters,
) -> Result<Vec<PublicationPlan<'a, 'conn>>> {
    require_prepared_publication_authorities(tx, fragments, counters)?;
    let sources = fragments
        .iter()
        .filter_map(|fragment| match fragment {
            PreparedPublicationRef::Source(blob) => Some(*blob),
            PreparedPublicationRef::Repair(repair) => Some(repair.prepared()),
            PreparedPublicationRef::Derived(_) => None,
        })
        .collect::<Vec<_>>();
    let mut costs = stored_blob_cascade_costs_conn(tx, &sources, || {
        #[cfg(any(test, feature = "test-support"))]
        counters.replacement_lookups.fetch_add(1, Ordering::SeqCst);
    })?
    .into_iter();
    let mut plans = Vec::with_capacity(fragments.len());
    for &fragment in fragments {
        let mut known_damaged = false;
        let (write, cost) = match fragment {
            PreparedPublicationRef::Derived(blob) => {
                let products = blob.products();
                let replacement = products.replacement(tx)?;
                let cost = replacement.cost(&products);
                (
                    PublicationWrite::PinnedDerived {
                        products,
                        replacement,
                    },
                    cost,
                )
            }
            PreparedPublicationRef::Source(blob) => {
                let mut stored = costs.next().expect("one source cost per source fragment");
                let healthy = match stored.cascade {
                    StoredCascadeCost::Missing => None,
                    StoredCascadeCost::Known(_) | StoredCascadeCost::Legacy => {
                        match SourcePublicationWitness::read(tx, &blob.key) {
                            Ok(source) => source,
                            Err(error) if error.is_corrupt() => {
                                known_damaged = true;
                                None
                            }
                            Err(error) => return Err(error),
                        }
                    }
                };
                let healthy = match healthy {
                    Some(source) if blob.resolution.is_none() => {
                        if super::derived_publication::source_format_matches_tx(
                            tx,
                            source.blob_id(),
                            blob.semantic_language,
                        )? {
                            Some(source)
                        } else {
                            None
                        }
                    }
                    other => other,
                };
                if let Some(source) = healthy {
                    let products = DerivedProducts::from_parsed(&source, blob);
                    let replacement = products.replacement(tx)?;
                    let cost = replacement.cost(&products);
                    (
                        PublicationWrite::AdoptedDerived {
                            prepared: blob,
                            source,
                            replacement,
                        },
                        cost,
                    )
                } else {
                    // New publications insert their metadata only when complete;
                    // the insert trigger mints its witness. A withdrawn sealed
                    // source keeps that witness when is_complete becomes zero.
                    if stored.generation == Some(blob.generation) && !known_damaged {
                        known_damaged = known_withdrawn_source(tx, &blob.key, blob.generation)?;
                    }
                    // A damaged publication's cached cost is no longer proof.
                    if stored.generation == Some(blob.generation) {
                        stored.cascade = StoredCascadeCost::Legacy;
                    }
                    let cost = replacement_cost(tx, blob, stored, counters)?;
                    (
                        PublicationWrite::Source(SourceReplacement {
                            tx,
                            prepared: blob,
                            replaces_existing: !matches!(
                                stored.cascade,
                                StoredCascadeCost::Missing
                            ),
                        }),
                        cost,
                    )
                }
            }
            PreparedPublicationRef::Repair(repair) => {
                let blob = repair.prepared();
                let stored = costs
                    .next()
                    .expect("one source cost per explicit repair fragment");
                if stored.generation == Some(blob.generation) {
                    known_damaged = known_withdrawn_source(tx, &blob.key, blob.generation)?;
                }
                let cost = replacement_cost(tx, blob, stored, counters)?;
                (
                    PublicationWrite::Source(SourceReplacement {
                        tx,
                        prepared: blob,
                        replaces_existing: !matches!(stored.cascade, StoredCascadeCost::Missing),
                    }),
                    cost,
                )
            }
        };
        plans.push(PublicationPlan {
            tx,
            write,
            cost,
            known_damaged,
        });
    }
    assert!(costs.next().is_none());
    Ok(plans)
}

fn known_withdrawn_source(
    conn: &Connection,
    key: &BlobKey,
    generation: GenerationId,
) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM blobs AS blob JOIN blob_meta AS meta ON meta.blob_id=blob.id WHERE blob.blob_oid=?1 AND blob.lang=?2 AND blob.parse_variant=?3 AND blob.generation=?4 AND meta.is_complete=0 AND meta.publication_witness IS NOT NULL)",
        params![key.oid.to_string(), key.lang, key.variant, generation.0], |row| row.get(0),
    )?)
}

/// Check every attached schema before clearing SQLite's deferred-FK counters.
pub(super) fn finish_damaged_repair(
    tx: &Transaction<'_>,
    cancellation: &CancellationToken,
) -> Result<()> {
    let schemas = tx
        .prepare("PRAGMA database_list")?
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for schema in schemas {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("source repair was cancelled"));
        }
        let quoted = schema.replace('"', "\"\"");
        let sql = format!("PRAGMA \"{quoted}\".foreign_key_check");
        let mut statement = tx.prepare(&sql)?;
        let mut rows = statement.query([])?;
        if let Some(row) = rows.next()? {
            let table: String = row.get(0)?;
            let rowid: Option<i64> = row.get(1)?;
            let parent: String = row.get(2)?;
            let foreign_key: i64 = row.get(3)?;
            return Err(StoreError::corrupt(format!(
                "foreign key violation in schema {schema:?}, table {table:?}, row {rowid:?}, parent {parent:?}, foreign key {foreign_key}"
            )));
        }
    }
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("source repair was cancelled"));
    }
    // libsqlite3-sys 0.38.2 sqlite3.c:145829-145833 resets both deferred
    // counters here. Every schema was checked before discarding those counters.
    tx.execute_batch("PRAGMA defer_foreign_keys=OFF")?;
    Ok(())
}

fn replacement_cost(
    tx: &Transaction<'_>,
    blob: &PreparedParsedBlobRows,
    stored: StoredBlobReplacementCost,
    counters: &PreparedWriteCounters,
) -> Result<PersistedMutationCost> {
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = counters;
    let replaced = match stored.cascade {
        StoredCascadeCost::Missing => PersistedMutationCost::default(),
        StoredCascadeCost::Known(cost) => cost,
        StoredCascadeCost::Legacy => {
            #[cfg(any(test, feature = "test-support"))]
            counters
                .replacement_fallbacks
                .fetch_add(1, Ordering::SeqCst);
            #[cfg(any(test, feature = "test-support"))]
            let _audit = super::test_support::enter_existing_blob_cost_audit_scope();
            let mut statement = tx.prepare_cached(persisted_blob_mutation_cost_fallback_sql())?;
            persisted_blob_mutation_cost_fallback_statement(&mut statement, &blob.key)?
        }
    };
    Ok(PersistedMutationCost {
        logical_rows: blob
            .logical_rows()
            .saturating_add(replaced.logical_rows)
            .saturating_add(stored.restored_roots.logical_rows),
        payload_bytes: blob
            .payload_bytes()
            .saturating_add(replaced.payload_bytes)
            .saturating_add(stored.restored_roots.payload_bytes),
    })
}

impl SourceReplacement<'_, '_> {
    fn publish(
        self,
        surfaces: &mut surface_relations::SurfaceBatch,
        interner: &mut resolution::IdentityInterner,
        cancellation: &CancellationToken,
    ) -> Result<(i64, PersistedMutationCost)> {
        let tx = self.tx;
        let blob = self.prepared;
        let blob_id = write_prepared_blob_rows_tx(self, interner, cancellation)?;
        let surface_cost = if let Some(resolution) = &blob.resolution {
            super::native_rows::publish_native_resolution_rows(
                resolution.semantic_language(),
                tx,
                blob_id,
                &blob.state.resolution_facts,
                cancellation,
            )?;
            let (_, cost) = surfaces.ensure_tx(tx, blob_id, &blob.key, blob.generation)?;
            csharp_compilation::extent::content_available(tx, &blob.key.lang, blob_id)?;
            cost
        } else {
            PersistedMutationCost::default()
        };
        brokk_bifrost_core::definition_inventory::reconcile_definition_inventory_for_blob_tx(
            tx,
            &blob.key.oid.to_string(),
            &blob.key.lang,
            blob.generation.0,
        )?;
        Ok((blob_id, surface_cost))
    }
}

pub(super) fn guard_rust_publication_plans(
    tx: &Transaction<'_>,
    plans: &[PublicationPlan<'_, '_>],
    epochs: Option<&super::writer::RustResolutionEpochs>,
    owner_workspace: Option<&super::WorkspaceId>,
) -> Result<Option<super::writer::RustResolutionWriteGuard>> {
    let Some(epochs) = epochs else {
        return Ok(None);
    };
    let mut fresh = std::collections::HashSet::new();
    let mut existing = std::collections::HashSet::new();
    for plan in plans {
        match &plan.write {
            PublicationWrite::Source(source) if source.prepared.key.lang == "rust" => {
                if plan.known_damaged() || source.replaces_existing {
                    return Ok(Some(epochs.enter_global()));
                }
                fresh.insert(source.prepared.key.oid.to_string());
            }
            PublicationWrite::PinnedDerived {
                products,
                replacement,
            } if products.source().key().lang == "rust" => {
                if plan.known_damaged() {
                    return Ok(Some(epochs.enter_global()));
                }
                if replacement.writes_resolution()
                    || (products.has_resolution()
                        && !surface_relations::surface_set_current(
                            tx,
                            products.source().blob_id(),
                            "rust",
                        )?)
                {
                    existing.insert(products.source().key().oid.to_string());
                }
            }
            PublicationWrite::AdoptedDerived {
                prepared,
                source,
                replacement,
            } if source.key().lang == "rust" => {
                if plan.known_damaged() {
                    return Ok(Some(epochs.enter_global()));
                }
                if replacement.writes_resolution()
                    || (prepared.resolution.is_some()
                        && !surface_relations::surface_set_current(tx, source.blob_id(), "rust")?)
                {
                    existing.insert(source.key().oid.to_string());
                }
            }
            _ => {}
        }
    }
    if fresh.is_empty() && existing.is_empty() {
        return Ok(None);
    }
    let mut ids = owner_workspace.cloned().into_iter().collect::<Vec<_>>();
    for oid in fresh.union(&existing) {
        if super::writer::rust_blob_has_carried_consumers(tx, oid)? {
            return Ok(Some(epochs.enter_global()));
        }
    }
    for oid in &existing {
        let mounted = super::writer::rust_blob_mounted_workspaces(tx, oid)?;
        if mounted.is_empty() && owner_workspace.is_none() {
            return Ok(Some(epochs.enter_global()));
        }
        ids.extend(mounted);
    }
    for oid in &fresh {
        ids.extend(super::writer::rust_blob_mounted_workspaces(tx, oid)?);
    }
    if ids.is_empty() {
        Ok(Some(super::writer::enter_rust_blob_write_guard(
            tx,
            epochs,
            &[],
            None,
            super::writer::UnreferencedRustBlobGuard::AnyOnly,
        )?))
    } else {
        Ok(Some(epochs.enter_workspaces(&ids)))
    }
}

/// Selected content admission uses the same planner as ordinary persistence.
/// Owner validation and the transaction belong to resolution_publication.
pub(super) fn publish_selected_source_tx(
    tx: &Transaction<'_>,
    prepared: &PreparedParsedBlobRows,
    cancellation: &CancellationToken,
    owner_workspace: &super::WorkspaceId,
    epochs: Option<&super::writer::RustResolutionEpochs>,
    rust_write: &mut Vec<super::writer::RustResolutionWriteGuard>,
) -> Result<(i64, bool)> {
    let fragments = prepared.publication_fragments();
    // Unlike the ordinary batch, this envelope is already one source plus
    // at most one prepared projection for each of its other languages.
    assert!(fragments.iter().enumerate().all(|(index, fragment)| {
        !fragments[..index]
            .iter()
            .any(|prior| prior.key() == fragment.key())
    }));
    let plans = prepare_publication_plans(tx, &fragments, &PreparedWriteCounters::default())?;
    let known_damaged = plans.iter().any(PublicationPlan::known_damaged);
    if let Some(guard) = guard_rust_publication_plans(tx, &plans, epochs, Some(owner_workspace))? {
        rust_write.push(guard);
    }
    let rust_oids = plans
        .iter()
        .filter_map(PublicationPlan::rust_source_oid)
        .collect::<Vec<_>>();
    invalidate_rust_head_attempts(tx, &rust_oids)?;
    let mut primary = None;
    let mut surfaces = surface_relations::SurfaceBatch::default();
    let mut interner = resolution::IdentityInterner::default();
    for (fragment, plan) in fragments.into_iter().zip(plans) {
        let (id, _) = plan.publish(&mut surfaces, &mut interner, cancellation)?;
        if fragment.key() == &prepared.key {
            primary = Some(id);
        }
    }
    Ok((
        primary.expect("one primary source in the publication envelope"),
        known_damaged,
    ))
}

// Each written blob invalidates all current heads selecting it. Deduplicate
// before updating the reconciliation primary key, once per transaction.
pub(super) const INVALIDATE_RUST_HEAD_ATTEMPTS_SQL: &str = "
    UPDATE rust_crate_reconciliations AS rec SET head_parsed_seq=rec.head_parsed_seq+1
    FROM (
      SELECT DISTINCT heads.workspace_id,heads.generation
      FROM json_each(?1) published
      CROSS JOIN workspace_file_versions files INDEXED BY idx_workspace_file_versions_blob_root
        ON files.blob_oid=published.value AND files.lang='rust' AND files.input_kind='source'
      JOIN workspace_heads heads ON heads.workspace_id=files.workspace_id
        AND heads.lang=files.lang AND heads.generation=files.generation
      WHERE files.valid_from<=heads.revision
        AND (files.valid_until IS NULL OR heads.revision<files.valid_until)
    ) affected
    WHERE rec.workspace_id=affected.workspace_id AND rec.generation=affected.generation";

pub(super) fn invalidate_rust_head_attempts(tx: &Transaction<'_>, oids: &[String]) -> Result<()> {
    if !oids.is_empty() {
        let bump = || {
            tx.prepare_cached(INVALIDATE_RUST_HEAD_ATTEMPTS_SQL)?
                .execute([serde_json::to_string(oids).expect("blob keys serialize")])
        };
        #[cfg(any(test, feature = "test-support"))]
        super::test_support::with_rust_head_parsed_seq_bump_audit_scope(bump)?;
        #[cfg(not(any(test, feature = "test-support")))]
        bump()?;
    }
    Ok(())
}

/// Withdraw the dependents of the old blob before cascading its fact rows.
/// Rust repairs retain the old ID when crate rows reference that publication.
fn withdraw_replaced_source(
    tx: &Transaction<'_>,
    key: &BlobKey,
    oid: &str,
    generation: GenerationId,
    cancellation: &CancellationToken,
) -> Result<(Vec<WorkspaceSnapshotId>, Option<i64>)> {
    let lang = key.lang.as_str();
    if super::candidate_isolation::preparation_blocks_shared_repair(tx)?
        && tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM blobs WHERE blob_oid=?1 AND lang=?2 AND parse_variant=?3 AND generation=?4)",
            params![oid, lang, key.variant, generation.0],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Err(StoreError::new(
            "shared source repair requires exclusive workspace recovery",
        ));
    }
    let Some(previous_owners) =
        resolution_publication::repair_owners_tx(tx, key, generation, cancellation)?
    else {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    };
    let replacement_id = super::prepare_stale_blob_replacement(tx, key, generation)?;
    let previous_blob = if lang == "rust" {
        tx.prepare_cached(rust_crates::REPLACED_BLOB_ID_SQL)?
            .query_row(params![oid, lang, generation.0, key.variant], |row| {
                row.get::<_, i64>(0)
            })
            .optional()?
    } else {
        None
    };
    if previous_blob.is_some() {
        // Crate rows can retain the blob even when summary publication failed
        // before any summary or placement seal existed. Preserve its ID and
        // defer FK validation while the source facts are replaced.
        tx.execute_batch("PRAGMA defer_foreign_keys = ON")?;
    }
    // The delete below cascades away the old row's unit summary members, exports
    // and imports, so the summaries that listed it stop being live first.
    #[cfg(any(test, feature = "test-support"))]
    super::test_support::with_existing_blob_withdrawal_audit_scope(|| {
        unit_summaries::withdraw_versions_of_replaced_blob(tx, oid, lang, key.variant)
    })?;
    #[cfg(not(any(test, feature = "test-support")))]
    unit_summaries::withdraw_versions_of_replaced_blob(tx, oid, lang, key.variant)?;
    csharp_compilation::extent::before_blob_delete(tx, key)?;
    // Only C# blobs carry condition symbols (asserted at the insert below), so
    // other languages issue no statement here.
    if lang == "csharp" {
        tx.execute(
            "DELETE FROM csharp_source_condition_symbols WHERE blob_id IN (
               SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND parse_variant = ?3)",
            params![oid, lang, key.variant],
        )?;

        tx.execute(
            csharp_compilation::DELETE_REPLACED_CHAINS_SQL,
            params![oid, lang, key.variant],
        )?;
    }
    {
        let _cascade = sealed_families::CascadeDelete::new(tx);
        let delete_blob = || -> Result<Vec<i64>> {
            let mut delete = sealed_families::prepare_cached(
                tx,
                "DELETE FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND parse_variant = ?3\n             RETURNING generation",
            )?;
            let rows =
                delete.query_map(params![oid, lang, key.variant], |row| row.get::<_, i64>(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|error| {
                    if replacement_id.is_some()
                        && error.sqlite_error().is_some_and(|sqlite| {
                            sqlite.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY
                        })
                    {
                        StoreError::corrupt(format!(
                            "cannot replace stale Rust blob {oid}: an FK referrer remains: {error}"
                        ))
                    } else {
                        error.into()
                    }
                })
        };
        #[cfg(any(test, feature = "test-support"))]
        let removed = super::test_support::with_existing_blob_withdrawal_audit_scope(|| {
            super::test_support::with_blob_cascade_prepare_audit_scope(delete_blob)
        })?;
        #[cfg(not(any(test, feature = "test-support")))]
        let removed = delete_blob()?;
        // The delete cascaded away the name rows of every file version that
        // mounts the old row, whether or not this publication restores the blob.
        for removed_generation in removed {
            brokk_bifrost_core::definition_inventory::withdraw_definition_inventory_for_deleted_blob_tx(
                tx,
                oid,
                lang,
                removed_generation,
                key.variant,
            )?;
        }
    }
    Ok((previous_owners, previous_blob.or(replacement_id)))
}

fn write_prepared_blob_rows_tx(
    publication: SourceReplacement<'_, '_>,
    interner: &mut resolution::IdentityInterner,
    cancellation: &CancellationToken,
) -> Result<i64> {
    let tx = publication.tx;
    let blob = publication.prepared;
    let generation = blob.generation;
    let oid_text = blob.key.oid.to_string();
    let oid = oid_text.as_str();
    let lang = blob.key.lang.as_str();
    // The immediate transaction preflight probed this full key, and this
    // publication batch contains one plan per key.
    let (previous_owners, previous_blob) = if publication.replaces_existing {
        withdraw_replaced_source(tx, &blob.key, oid, generation, cancellation)?
    } else {
        (Vec::new(), None)
    };
    let insert_blob = || -> Result<()> {
        tx.prepare_cached(rust_crates::REINSERT_BLOB_SQL)?
            .execute(params![
                previous_blob,
                oid,
                lang,
                generation.0,
                blob.key.variant
            ])?;
        Ok(())
    };
    #[cfg(any(test, feature = "test-support"))]
    if publication.replaces_existing {
        super::test_support::with_existing_blob_withdrawal_audit_scope(|| {
            super::test_support::with_blob_cascade_prepare_audit_scope(insert_blob)
        })?;
    } else {
        super::test_support::execute_reinsert_blob_under_audit(
            tx,
            params![previous_blob, oid, lang, generation.0, blob.key.variant],
        )?;
    }
    #[cfg(not(any(test, feature = "test-support")))]
    insert_blob()?;
    let blob_id = tx.last_insert_rowid();
    // The BlobRows tables, and the source and resolution families below, are
    // written only for a blob whose publication is still being built. The
    // transaction minted this row and no blob_meta row (the completion
    // marker) exists for it yet.
    debug_assert!(
        !tx.prepare_cached("SELECT EXISTS(SELECT 1 FROM blob_meta WHERE blob_id = ?1)")?
            .query_row([blob_id], |row| row.get::<_, bool>(0))?,
        "blob {blob_id} is already complete"
    );
    assert!(
        lang == "csharp" || blob.csharp_condition_symbols.is_empty(),
        "only C# variants carry preprocessor symbols"
    );
    {
        let mut insert = tx.prepare_cached(
            "INSERT OR IGNORE INTO csharp_source_condition_symbols(blob_id, symbol) VALUES(?1, ?2)",
        )?;
        for symbol in &blob.csharp_condition_symbols {
            insert.execute(params![blob_id, symbol])?;
        }
    }
    assert!(lang == "csharp" || blob.csharp_undecided_scan.is_none());
    if lang == "csharp" && matches!(blob.key.variant, ParseVariant::Digest(_)) {
        let scan = blob
            .csharp_undecided_scan
            .as_ref()
            .expect("complete C# Digest publication requires a real undecided-chain scan");
        assert_eq!(scan.oid, blob.key.oid);
        assert_eq!(scan.variant, blob.key.variant);
    }
    let mut insert = tx.prepare_cached(csharp_compilation::INSERT_UNDECIDED_CHAIN_SQL)?;
    for row in blob
        .csharp_undecided_scan
        .iter()
        .flat_map(|scan| &scan.chains)
    {
        insert.execute(params![
            blob_id,
            row.chain,
            row.directive_start,
            row.directive_end,
            row.omitted_nonblank,
            row.invalid_condition,
            serde_json::to_vec(&row.unknown_symbols).expect("strings serialize"),
            serde_json::to_vec(&row.open_reasons).expect("strings serialize"),
            serde_json::to_vec(&row.disagreeing_owners).expect("strings serialize")
        ])?;
    }

    // The only production writer of the BlobRows tables. The scope ends before
    // the source facts and the resolution bundle, which open their own owner
    // scopes.
    let blob_rows = sealed_families::Scope::new(tx, sealed_families::Owner::BlobRows);
    {
        if !super::row_batch::insert_typed_rows_iter(
            tx,
            "INSERT OR IGNORE INTO code_units(
               blob_id, lang, unit_key, kind, short_name, identifier, content_qualifier,
               exact_fqn, normalized_fqn, simple_type_name, signature, synthetic,
               is_type_alias, top_level_ordinal, in_declarations, in_definition_lookup,
               in_test_region, fq_segment_count, fq_segment_bytes,
               fq_anchor_kind, fq_anchor_pop,
               fq_package_tail_segments, exact_fqn_tail, normalized_fqn_tail,
               exact_parent_fqn_tail, normalized_parent_fqn_tail, package_fqn_tail
             ) VALUES",
            "(
               ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
               ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
             )",
            blob.units.iter().map(|row| {
                (
                    blob_id,
                    lang,
                    &row.key,
                    &row.kind,
                    &row.short_name,
                    &row.identifier,
                    &row.content_qualifier,
                    &row.exact_fqn,
                    &row.normalized_fqn,
                    &row.simple_type_name,
                    &row.signature,
                    &row.synthetic,
                    &row.is_type_alias,
                    &row.top_level_ordinal,
                    &row.in_declarations,
                    &row.in_definition_lookup,
                    &row.in_test_region,
                    &row.fq_segment_count,
                    &row.fq_segment_bytes,
                    &row.fq_anchor_kind,
                    &row.fq_anchor_pop,
                    &row.fq_package_tail_segments,
                    &row.exact_fqn_tail,
                    &row.normalized_fqn_tail,
                    &row.exact_parent_fqn_tail,
                    &row.normalized_parent_fqn_tail,
                    &row.package_fqn_tail,
                )
            }),
            cancellation,
        )? {
            return Err(StoreError::cancelled(
                "prepared blob persistence was cancelled",
            ));
        }
    }
    {
        if !super::row_batch::insert_typed_rows_iter(
            tx,
            "INSERT INTO code_unit_fq_segments(blob_id, lang, unit_key, seg_ordinal, seg_kind, segment) VALUES",
            "(?, ?, ?, ?, ?, ?)",
            blob.units.iter().flat_map(|row| {
                row.relational_fq_segments
                    .iter()
                    .map(move |(ordinal, kind, segment)| {
                        (blob_id, lang, row.key, ordinal, kind, segment)
                    })
            }),
            cancellation,
        )? {
            return Err(StoreError::cancelled(
                "prepared blob persistence was cancelled",
            ));
        }
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT OR IGNORE INTO unit_ranges(blob_id, lang, unit_key, ordinal, start_byte, end_byte, start_line, end_line, body_normalized_token_count) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        blob.ranges.iter().map(|row| {
            (
                blob_id, lang, &row.0, &row.1, &row.2, &row.3, &row.4, &row.5, &row.6,
            )
        }),
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT OR IGNORE INTO unit_signatures(blob_id, lang, unit_key, ordinal, text) VALUES",
        "(?, ?, ?, ?, ?)",
        blob.signatures
            .iter()
            .map(|row| (blob_id, lang, &row.0, &row.1, &row.2)),
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    {
        let rows = blob
            .signature_metadata
            .iter()
            .map(|(unit_key, ordinal, metadata)| {
                metadata.bound_row(blob_id, lang, *unit_key, *ordinal)
            })
            .collect::<Vec<_>>();
        let (prefix, _) = signature_metadata_insert_sql()
            .split_once(" VALUES")
            .expect("signature metadata insert has a VALUES clause");
        let prefix = format!("{prefix} VALUES");
        let arity = 4 + SIGNATURE_METADATA_VALUE_COLUMNS.len();
        let row_sql = format!("({})", vec!["?"; arity].join(", "));
        if !super::row_batch::insert_typed_rows(tx, &prefix, &row_sql, &rows, cancellation)? {
            return Err(StoreError::cancelled(
                "prepared blob persistence was cancelled",
            ));
        }
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT OR IGNORE INTO unit_signature_metadata_signatures(
           blob_id, unit_key, metadata_ordinal, signature_ordinal
         ) VALUES",
        "(?, ?, ?, ?)",
        blob.signature_metadata_signature_ordinals
            .iter()
            .map(|row| (blob_id, &row.0, &row.1, &row.2)),
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT OR IGNORE INTO unit_supertypes(blob_id, lang, unit_key, ordinal, raw, lookup_path) VALUES",
        "(?, ?, ?, ?, ?, ?)",
        blob.supertypes
            .iter()
            .map(|row| (blob_id, lang, &row.0, &row.1, &row.2, &row.3)),
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT OR IGNORE INTO unit_children(blob_id, lang, parent_key, child_key, ordinal) VALUES",
        "(?, ?, ?, ?, ?)",
        blob.children
            .iter()
            .map(|row| (blob_id, lang, &row.0, &row.1, &row.2)),
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    insert_import_rows(tx, blob_id, lang, &blob.imports, cancellation)?;
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT OR IGNORE INTO scala_exports(blob_id, lang, owner_key, ordinal, info) VALUES",
        "(?, ?, ?, ?, ?)",
        blob.scala_exports
            .iter()
            .map(|row| (blob_id, lang, &row.0, &row.1, &row.2)),
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT OR IGNORE INTO reference_identifiers(blob_id, lang, identifier) VALUES",
        "(?, ?, ?)",
        blob.type_identifiers.iter().map(|row| (blob_id, lang, row)),
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT OR IGNORE INTO ruby_method_dispatch_modes(blob_id, lang, unit_key, mode) VALUES",
        "(?, ?, ?, ?)",
        blob.ruby_dispatch_modes
            .iter()
            .map(|row| (blob_id, lang, &row.0, &row.1)),
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT OR IGNORE INTO materialization_records(blob_id, lang, ordinal, unit_key, payload) VALUES",
        "(?, ?, ?, ?, ?)",
        blob.materialization_records
            .iter()
            .map(|row| (blob_id, lang, &row.0, &row.1, &row.2)),
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT OR IGNORE INTO scala_traits(blob_id, lang, unit_key) VALUES",
        "(?, ?, ?)",
        blob.scala_traits.iter().map(|row| (blob_id, lang, row)),
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    insert_rust_fact_rows(tx, blob_id, lang, &blob.rust_facts, cancellation)?;
    blob.cpp_templates.insert(tx, blob_id, cancellation)?;
    tx.prepare_cached("INSERT OR IGNORE INTO reference_fact_epochs(lang, epoch) VALUES(?1, 1)")?
        .execute([lang])?;
    tx.prepare_cached(
        "INSERT INTO blob_reference_fact_manifests(blob_id, lang, epoch, identifier_count)
         VALUES(?1, ?2, 1, ?3)
         ON CONFLICT(blob_id) DO UPDATE SET
           epoch = excluded.epoch,
           identifier_count = excluded.identifier_count",
    )?
    .execute(params![
        blob_id,
        lang,
        usize_to_i64(blob.type_identifiers.len())?
    ])?;
    source_facts::prepare_source_admission(tx,
        "INSERT OR IGNORE INTO blob_meta(
           blob_id, lang, contains_tests, content_package, stored_unit_count,
           range_count, signature_count, signature_metadata_count, supertype_count,
           child_count, import_statement_count, type_identifier_count, is_complete,
           declaration_visibility_version, java_type_constructor_version, go_source_version, java_source_version, scala_source_version, ruby_source_version, php_source_version, cpp_source_version, source_facts_version, metadata_bridges_required, js_ts_source_version, python_source_version, native_bridges_required, parse_completeness
         ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
    )?
    .execute(params![
        blob_id,
        lang,
        blob.contains_tests,
        blob.content_package,
        usize_to_i64(blob.units.len())?,
        usize_to_i64(blob.ranges.len())?,
        usize_to_i64(blob.signatures.len())?,
        usize_to_i64(blob.signature_metadata.len())?,
        usize_to_i64(blob.supertypes.len())?,
        usize_to_i64(blob.children.len())?,
        usize_to_i64(blob.imports.statements.len())?,
        usize_to_i64(blob.type_identifiers.len())?,
        blob.declaration_visibility_version,
        blob.java_type_constructor_version,
        blob.go_source_version,
        blob.java_source_version,
        blob.scala_source_version,
        blob.ruby_source_version,
        blob.php_source_version,
        blob.cpp_source_version,
        blob.source_facts_version,
        blob.metadata_bridges_required,
        blob.js_ts_source_version,
        blob.python_source_version,
        blob.source_facts_version.is_some(),
        blob.state.completeness.label(),
    ])?;
    insert_optional_fact_manifest(
        tx,
        blob_id,
        optional_fact_counts(
            blob.cpp_templates.header_count(),
            blob.ruby_dispatch_modes.len(),
            blob.scala_traits.len(),
            blob.scala_exports.len(),
            blob.materialization_records.len(),
            blob.signature_metadata_signature_ordinals.len(),
        ),
    )?;
    let integrity_condition = PARSED_BLOB_STRUCTURAL_INTEGRITY_CONDITION.as_str();
    let integrity_sql = format!(
        "SELECT 1 FROM blob_meta AS meta
         WHERE meta.blob_id = ?1
           AND {integrity_condition}"
    );
    let complete = tx
        .prepare_cached(&integrity_sql)?
        .query_row(params![blob_id], |_| Ok(()))
        .optional()?
        .is_some();
    if !complete {
        return Err(StoreError::new(format!(
            "prepared blob {oid}/{lang} failed post-write integrity validation"
        )));
    }
    blob_rows.end();
    if let Some(facts) = blob.state.source_facts.as_ref() {
        source_facts::insert_source_facts_tx(
            blob.source_writer,
            tx,
            blob_id,
            brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                blob.semantic_language,
            ),
            facts,
            source_facts::SourceDeclarationLinks {
                declaration_units: &blob.source_declaration_units,
                metadata_links: &blob.source_declaration_metadata,
            },
            cancellation,
        )?;
    }
    if let Some(resolution) = &blob.resolution
        && !resolution::insert_prepared_bundle_tx(
            tx,
            blob_id,
            lang,
            resolution,
            interner,
            cancellation,
        )?
    {
        return Err(StoreError::cancelled(
            "prepared blob persistence was cancelled",
        ));
    }
    let source_ready: bool = tx
        .prepare_cached("SELECT available FROM source_fact_readiness WHERE blob_id = ?1")?
        .query_row([blob_id], |row| row.get(0))?;
    if !source_ready {
        return Err(StoreError::new(format!(
            "prepared blob {oid}/{lang} has unavailable canonical source facts"
        )));
    }
    if let Some(version) = blob.cpp_source_version {
        let cpp_ready: bool = tx.query_row(
            "SELECT EXISTS(
               SELECT 1 FROM source_cpp_manifests AS marker
               JOIN source_fact_manifests AS source ON source.blob_id = marker.blob_id
               WHERE marker.blob_id = ?1 AND marker.facts_version = ?2
                 AND source.publication_state = 'complete'
             )",
            params![blob_id, version],
            |row| row.get(0),
        )?;
        if !cpp_ready {
            return Err(StoreError::new(format!(
                "prepared blob {oid}/{lang} has unavailable C++ source facts"
            )));
        }
    }
    let persisted_payload_bytes = if let Some(resolution) = &blob.resolution {
        let resolution_payload_bytes: usize = tx
            .prepare_cached(
                "SELECT payload_bytes FROM resolution_fragment_interiors WHERE blob_id = ?1",
            )?
            .query_row([blob_id], |row| row.get(0))?;
        blob.persisted_payload_bytes()
            .checked_sub(
                resolution
                    .payload_bytes()
                    .saturating_add(blob.key.lang.len()),
            )
            .expect("parsed publication includes its resolution estimate and storage language")
            .saturating_add(resolution_payload_bytes)
    } else {
        blob.canonical_payload_bytes()
    };
    insert_blob_payload_cost_tx(tx, blob_id, persisted_payload_bytes)?;
    for owner in &previous_owners {
        resolution_publication::root_content_tx(tx, owner, blob_id)?;
    }
    Ok(blob_id)
}

#[cfg(test)]
mod withdrawal_epoch_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#3737: withdrawing a sealed Rust source invalidates sibling placement epochs only once"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "inspect the exact source witness in a withdrawal regression"
    )]
    fn rust_sealed_source_withdrawal_invalidates_sibling_epochs_once() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let oid = git2::Oid::from_str(&"a".repeat(40)).unwrap();
        store.conn.execute_fixture(move |conn| conn.execute_batch(&format!(
            "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,'{oid}','rust',0);
             INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version) VALUES(1,'rust',0,'',0,0,0,0,0,0,0,0,1,1);
             INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');
             INSERT INTO rust_placement_root_route_seals VALUES(1,'src/a.rs',1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0);"
        )).unwrap());
        let key = BlobKey::unvaried(oid, "rust");
        let capture = || {
            let conn = store.read_conn().unwrap();
            SourceReadPublication::capture(&conn, &key, GenerationId::from_persisted(0))
                .unwrap()
                .unwrap()
        };
        let first = capture();
        let stale = capture();
        let a = WorkspaceId("a".repeat(64));
        let b = WorkspaceId("b".repeat(64));
        let a_before = store.rust_resolution_write_epoch_for_workspace(&a).unwrap();
        let b_before = store.rust_resolution_write_epoch_for_workspace(&b).unwrap();
        first.withdraw(&store).unwrap();
        let a_after = store.rust_resolution_write_epoch_for_workspace(&a).unwrap();
        let b_after = store.rust_resolution_write_epoch_for_workspace(&b).unwrap();
        assert_ne!(a_before, a_after);
        assert_ne!(b_before, b_after);
        stale.withdraw(&store).unwrap();
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&a),
            Some(a_after)
        );
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&b),
            Some(b_after)
        );
    }

    #[test]
    #[hardwon("#17647: source withdrawal must invalidate every handle of its backing store")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn source_withdrawal_epoch_shared_and_conditional() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.db");
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        let peer = AnalyzerStore::open_persistent(&path).unwrap();
        let other = AnalyzerStore::open_ephemeral().unwrap();
        let oid = git2::Oid::from_str(&"a".repeat(40)).unwrap();
        store.conn.execute_fixture(move |conn| {
            conn.execute("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,?1,'go',0)", [oid.to_string()]).unwrap();
            conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version,go_source_version) VALUES(1,'go',0,'pkg',0,0,0,0,0,0,0,0,1,1,1)", []).unwrap();
        });
        let key = BlobKey::unvaried(oid, "go");
        let generation = GenerationId::from_persisted(0);
        let before = peer.source_withdrawal_epoch();
        let other_before = other.source_withdrawal_epoch();
        // Retain two witnesses so the second withdrawal is a real no-op attempt.
        let stale = {
            let conn = store.read_conn().unwrap();
            SourceReadPublication::capture(&conn, &key, generation)
                .unwrap()
                .unwrap()
        };
        store.conn.execute_fixture(|conn| conn.execute_batch(
            "CREATE TRIGGER reject_fixture_withdrawal BEFORE UPDATE OF is_complete ON blob_meta BEGIN SELECT RAISE(ABORT, 'fixture'); END;"
        ).unwrap());
        assert!(
            store
                .read_blob_source_transaction::<()>(&key, generation, |_| Err(StoreError::corrupt(
                    "fixture"
                )))
                .is_err()
        );
        assert_eq!(peer.source_withdrawal_epoch(), before + 2);
        store.conn.execute_fixture(|conn| {
            conn.execute_batch("DROP TRIGGER reject_fixture_withdrawal")
                .unwrap()
        });
        assert!(
            store
                .read_blob_source_transaction::<()>(&key, generation, |_| Err(StoreError::corrupt(
                    "fixture"
                )))
                .is_err()
        );
        assert_eq!(peer.source_withdrawal_epoch(), before + 4);
        stale.withdraw(&store).unwrap();
        assert_eq!(peer.source_withdrawal_epoch(), before + 6);
        assert_eq!(store.source_withdrawal_epoch(), before + 6);
        assert_eq!(other.source_withdrawal_epoch(), other_before);
    }
}
