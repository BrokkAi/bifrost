//! Republish producer products without replacing a healthy canonical source.

use super::*;

pub use brokk_bifrost_resolution::store_api::SourcePublicationWitness;

pub(super) const UPDATE_RESOLUTION_PAYLOAD_COST_SQL: &str =
    "UPDATE blob_payload_costs SET payload_bytes = ?2 WHERE blob_id = ?1";

pub(super) const RETIRED_RESOLUTION_COST_SQL: &str =
    "SELECT logical_rows, payload_bytes FROM resolution_fragment_interiors WHERE blob_id = ?1";

const SOURCE_PUBLICATION_SQL: &str = "SELECT blob.id, blob.generation,
       meta.publication_witness, sequence.store_nonce
     FROM blobs AS blob
     JOIN blob_meta AS meta ON meta.blob_id = blob.id AND meta.is_complete = 1
     JOIN source_fact_readiness AS readiness
       ON readiness.blob_id = blob.id AND readiness.available = 1
     JOIN blob_publication_witness_sequence AS sequence ON sequence.id = 1
     WHERE blob.blob_oid = ?1 AND blob.lang = ?2 AND blob.parse_variant = ?3
       AND blob.generation = COALESCE(
         (SELECT generation FROM analysis_epochs WHERE lang = ?2), 0)
       AND meta.publication_witness IS NOT NULL";

pub(super) fn source_format_matches_tx(
    tx: &Transaction<'_>,
    blob_id: i64,
    language: Language,
) -> Result<bool> {
    let identity =
        brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(language);
    Ok(tx
        .prepare_cached(super::CURRENT_SOURCE_FORMAT_SQL)?
        .query_row(
            params![
                blob_id,
                identity.facts_version,
                identity.witness.as_ref().map(|witness| witness.as_slice())
            ],
            |row| row.get(0),
        )?)
}

pub(super) fn source_publications_conn(
    conn: &Connection,
    keys: &[BlobKey],
) -> Result<HashMap<BlobKey, SourcePublicationWitness>> {
    sync_requested_parsed_blobs(conn, keys)?;
    let mut statement = conn.prepare_cached(
        "SELECT requested.blob_oid, requested.lang, requested.parse_variant,
                blob.id, blob.generation, meta.publication_witness, sequence.store_nonce, manifest.source_bytes
         FROM temp.requested_parsed_blobs AS requested
         JOIN blobs AS blob ON blob.blob_oid = requested.blob_oid
           AND blob.lang = requested.lang AND blob.parse_variant = requested.parse_variant
           AND blob.generation = COALESCE(
             (SELECT generation FROM analysis_epochs WHERE lang = requested.lang), 0)
         JOIN blob_meta AS meta ON meta.blob_id = blob.id AND meta.is_complete = 1
         LEFT JOIN source_fact_manifests AS manifest ON manifest.blob_id = blob.id
         JOIN source_fact_readiness AS readiness
           ON readiness.blob_id = blob.id AND readiness.available = 1
         JOIN blob_publication_witness_sequence AS sequence ON sequence.id = 1
         WHERE meta.publication_witness IS NOT NULL",
    )?;
    let mut rows = statement.query([])?;
    let mut witnesses = HashMap::default();
    while let Some(row) = rows.next()? {
        let oid: String = row.get(0)?;
        let key = BlobKey {
            oid: Oid::from_str(&oid).map_err(|error| StoreError::corrupt(error.to_string()))?,
            lang: row.get(1)?,
            variant: row.get(2)?,
        };
        let witness = SourcePublicationWitness::new(
            key.clone(),
            GenerationId(row.get(4)?),
            row.get(3)?,
            row.get(5)?,
            row.get(6)?,
        )
        .with_source_bytes(
            row.get::<_, Option<i64>>(7)?
                .and_then(|v| u64::try_from(v).ok()),
        );
        witnesses.insert(key, witness);
    }
    Ok(witnesses)
}

pub(super) trait SourcePublicationWitnessSql: Sized {
    fn read(conn: &Connection, key: &BlobKey) -> Result<Option<Self>>;
    fn validate(&self, tx: &Transaction<'_>) -> Result<()>;
}

impl SourcePublicationWitnessSql for SourcePublicationWitness {
    fn read(conn: &Connection, key: &BlobKey) -> Result<Option<Self>> {
        Ok(conn
            .prepare_cached(SOURCE_PUBLICATION_SQL)?
            .query_row(params![key.oid.to_string(), key.lang, key.variant], |row| {
                Ok(Self::new(
                    key.clone(),
                    GenerationId(row.get(1)?),
                    row.get(0)?,
                    row.get(2)?,
                    row.get(3)?,
                ))
            })
            .optional()?)
    }

    fn validate(&self, tx: &Transaction<'_>) -> Result<()> {
        if Self::read(tx, self.key())?.as_ref() != Some(self) {
            return Err(StoreError::stale_resolution(format!(
                "canonical source publication moved before derived publication: {:?}",
                self.key()
            )));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct PreparedDerivedBlob {
    source: SourcePublicationWitness,
    state: Arc<FileState>,
    resolution: Option<PreparedResolutionBundle>,
    semantic_language: Language,
    canonical_payload_bytes: usize,
    retained_payload_bytes: usize,
}

#[derive(Debug)]
enum PreparedPublicationFragment {
    Source(Box<PreparedParsedBlobRows>),
    Derived(Box<PreparedDerivedBlob>),
}

/// An atomic source variant with independently classified storage projections.
/// Missing or damaged canonical source uses the ordinary full-source payload.
#[derive(Debug)]
#[doc(hidden)]
pub struct PreparedAnalysisPublicationRows {
    fragments: Vec<PreparedPublicationFragment>,
}

impl PreparedAnalysisPublicationRows {
    #[doc(hidden)]
    pub fn key(&self) -> &BlobKey {
        PreparedPersistenceEnvelope::key(self)
    }
    #[doc(hidden)]
    pub fn state(&self) -> &Arc<FileState> {
        match &self.fragments[0] {
            PreparedPublicationFragment::Source(blob) => &blob.state,
            PreparedPublicationFragment::Derived(blob) => &blob.state,
        }
    }
    #[doc(hidden)]
    pub fn logical_rows(&self) -> usize {
        saturating_sum(
            self.publication_fragments()
                .into_iter()
                .map(PreparedPublicationRef::logical_rows),
        )
    }
    #[doc(hidden)]
    pub fn payload_bytes(&self) -> usize {
        saturating_sum(
            self.publication_fragments()
                .into_iter()
                .map(PreparedPublicationRef::payload_bytes),
        )
    }
    #[doc(hidden)]
    pub fn mutation_payload_bytes(&self) -> usize {
        saturating_sum(self.fragments.iter().map(|fragment| match fragment {
            PreparedPublicationFragment::Source(blob) => blob.mutation_payload_bytes(),
            PreparedPublicationFragment::Derived(blob) => blob.retained_payload_bytes,
        }))
    }
}

impl PreparedParsedBlobRows {
    pub(super) fn canonical_payload_bytes(&self) -> usize {
        self.canonical_payload_bytes
    }

    #[doc(hidden)]
    pub fn preserve_source_publications(
        mut self,
        sources: &[SourcePublicationWitness],
    ) -> Result<PreparedAnalysisPublicationRows> {
        let additional = std::mem::take(&mut self.additional);
        assert!(
            additional
                .iter()
                .all(|fragment| fragment.source_variant() == self.source_variant())
        );
        assert!(
            additional
                .iter()
                .all(|fragment| fragment.additional.is_empty())
        );
        let fragments = std::iter::once(self)
            .chain(additional)
            .map(|blob| {
                let Some(source) = sources.iter().find(|source| source.key() == &blob.key) else {
                    return Ok(PreparedPublicationFragment::Source(Box::new(blob)));
                };
                if source.generation() != blob.generation {
                    return Err(StoreError::stale_resolution(format!(
                        "canonical source publication generation differs from prepared blob: {:?}: witness {:?}, prepared {:?}",
                        blob.key, source.generation(), blob.generation
                    )));
                }
                let canonical_payload_bytes = blob.canonical_payload_bytes();
                Ok(PreparedPublicationFragment::Derived(Box::new(PreparedDerivedBlob {
                    source: source.clone(),
                    state: blob.state,
                    resolution: blob.resolution,
                    semantic_language: blob.semantic_language,
                    canonical_payload_bytes,
                    retained_payload_bytes: blob.payload_bytes,
                })))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(PreparedAnalysisPublicationRows { fragments })
    }
}

#[derive(Clone, Copy)]
pub(super) enum PreparedPublicationRef<'a> {
    Source(&'a PreparedParsedBlobRows),
    Repair(super::source_publication::ExplicitRepairRef<'a>),
    Derived(&'a PreparedDerivedBlob),
}

impl<'a> PreparedPublicationRef<'a> {
    pub(super) fn key(self) -> &'a BlobKey {
        match self {
            Self::Source(blob) => &blob.key,
            Self::Repair(repair) => &repair.prepared().key,
            Self::Derived(blob) => blob.source.key(),
        }
    }
    pub(super) fn lang(self) -> &'a str {
        &self.key().lang
    }
    pub(super) fn generation(self) -> GenerationId {
        match self {
            Self::Source(blob) => blob.generation,
            Self::Repair(repair) => repair.prepared().generation,
            Self::Derived(blob) => blob.source.generation(),
        }
    }
    pub(super) fn resolution(self) -> Option<&'a PreparedResolutionBundle> {
        match self {
            Self::Source(blob) => blob.resolution.as_ref(),
            Self::Repair(repair) => repair.prepared().resolution.as_ref(),
            Self::Derived(blob) => blob.resolution.as_ref(),
        }
    }
    pub(super) fn logical_rows(self) -> usize {
        match self {
            Self::Source(blob) => blob.logical_rows(),
            Self::Repair(repair) => repair.prepared().logical_rows(),
            Self::Derived(blob) => blob.resolution.as_ref().map_or(0, |r| r.logical_rows()),
        }
    }
    pub(super) fn payload_bytes(self) -> usize {
        match self {
            Self::Source(blob) => blob.payload_bytes(),
            Self::Repair(repair) => repair.prepared().payload_bytes(),
            Self::Derived(blob) => blob.resolution.as_ref().map_or(0, |r| r.payload_bytes()),
        }
    }
    pub(super) fn grouping_cost(self) -> super::PersistedMutationCost {
        match self {
            Self::Source(blob) => blob.grouping_cost(),
            Self::Repair(repair) => repair.prepared().grouping_cost(),
            Self::Derived(_) => super::PersistedMutationCost {
                logical_rows: self.logical_rows(),
                payload_bytes: self.payload_bytes(),
            },
        }
    }
    pub(super) fn has_same_persisted_fragment(self, other: Self) -> bool {
        match (self, other) {
            (Self::Source(left), Self::Source(right)) => left.has_same_persisted_fragment(right),
            (Self::Repair(left), Self::Repair(right)) => left
                .prepared()
                .has_same_persisted_fragment(right.prepared()),
            (Self::Derived(left), Self::Derived(right)) => {
                left.source == right.source
                    && left.resolution == right.resolution
                    && left.semantic_language == right.semantic_language
                    && left.canonical_payload_bytes == right.canonical_payload_bytes
            }
            _ => false,
        }
    }
}

pub(super) trait PreparedPersistenceEnvelope: Send + 'static {
    fn fragment_count(&self) -> usize;
    fn fragment_at(&self, ordinal: usize) -> PreparedPublicationRef<'_>;
    fn publication_fragments(&self) -> Vec<PreparedPublicationRef<'_>> {
        (0..self.fragment_count())
            .map(|ordinal| self.fragment_at(ordinal))
            .collect()
    }
    fn key(&self) -> &BlobKey {
        self.fragment_at(0).key()
    }
    fn source_variant(&self) -> (Oid, ParseVariant) {
        (self.key().oid, self.key().variant)
    }
    fn oid(&self) -> Oid {
        self.key().oid
    }
    fn lang(&self) -> &str {
        &self.key().lang
    }
}

impl PreparedPersistenceEnvelope for PreparedParsedBlobRows {
    fn fragment_count(&self) -> usize {
        self.fragment_count()
    }
    fn fragment_at(&self, ordinal: usize) -> PreparedPublicationRef<'_> {
        PreparedPublicationRef::Source(self.fragment_at(ordinal))
    }
    fn publication_fragments(&self) -> Vec<PreparedPublicationRef<'_>> {
        let mut fragments = Vec::with_capacity(self.fragment_count());
        self.append_fragments(&mut fragments);
        fragments
            .into_iter()
            .map(PreparedPublicationRef::Source)
            .collect()
    }
}

impl PreparedPersistenceEnvelope for PreparedAnalysisPublicationRows {
    fn fragment_count(&self) -> usize {
        self.fragments.len()
    }
    fn fragment_at(&self, ordinal: usize) -> PreparedPublicationRef<'_> {
        match &self.fragments[ordinal] {
            PreparedPublicationFragment::Source(blob) => PreparedPublicationRef::Source(blob),
            PreparedPublicationFragment::Derived(blob) => PreparedPublicationRef::Derived(blob),
        }
    }
}

/// Each product is independently replaceable. `None` means an existing current
/// complete head needs no writes; a missing head has a zero previous cost.
pub(super) struct DerivedReplacement {
    resolution: Option<PersistedMutationCost>,
}

pub(super) struct DerivedProducts<'a> {
    source: &'a SourcePublicationWitness,
    state: &'a FileState,
    resolution: Option<&'a PreparedResolutionBundle>,
    semantic_language: Language,
    canonical_payload_bytes: usize,
}

impl PreparedDerivedBlob {
    pub(super) fn products(&self) -> DerivedProducts<'_> {
        DerivedProducts {
            source: &self.source,
            state: self.state.as_ref(),
            resolution: self.resolution.as_ref(),
            semantic_language: self.semantic_language,
            canonical_payload_bytes: self.canonical_payload_bytes,
        }
    }
}

impl<'a> DerivedProducts<'a> {
    pub(super) fn from_parsed(
        source: &'a SourcePublicationWitness,
        blob: &'a PreparedParsedBlobRows,
    ) -> Self {
        assert_eq!(source.key(), &blob.key);
        assert_eq!(source.generation(), blob.generation);
        Self {
            source,
            state: blob.state.as_ref(),
            resolution: blob.resolution.as_ref(),
            semantic_language: blob.semantic_language,
            canonical_payload_bytes: blob.canonical_payload_bytes(),
        }
    }
    pub(super) fn source(&self) -> &SourcePublicationWitness {
        self.source
    }
    pub(super) fn has_resolution(&self) -> bool {
        self.resolution.is_some()
    }

    pub(super) fn replacement(&self, tx: &Transaction<'_>) -> Result<DerivedReplacement> {
        self.source.validate(tx)?;
        self.replacement_validated(tx)
    }

    fn replacement_validated(&self, tx: &Transaction<'_>) -> Result<DerivedReplacement> {
        let Some(prepared_resolution) = self.resolution else {
            if !source_format_matches_tx(tx, self.source.blob_id(), self.semantic_language)? {
                return Err(StoreError::stale_resolution(
                    "canonical source format changed before adoption",
                ));
            }
            return Ok(DerivedReplacement { resolution: None });
        };
        let resolution = tx
            .prepare_cached(
                "SELECT producer_epoch, publication_state, logical_rows, payload_bytes
             FROM resolution_fragment_interiors WHERE blob_id = ?1",
            )?
            .query_row([self.source.blob_id()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    PersistedMutationCost {
                        logical_rows: row.get(2)?,
                        payload_bytes: row.get(3)?,
                    },
                ))
            })
            .optional()?;
        let native_current = super::native_rows::native_resolution_rows_current(
            prepared_resolution.semantic_language(),
            tx,
            self.source.blob_id(),
            &self.state.resolution_facts,
        )?;
        let resolution = match resolution {
            Some((epoch, state, _))
                if epoch == prepared_resolution.producer_epoch()
                    && state == "complete"
                    && native_current =>
            {
                None
            }
            old => Some(old.map_or(PersistedMutationCost::default(), |(_, _, cost)| cost)),
        };
        Ok(DerivedReplacement { resolution })
    }

    /// Total payload bytes of the Source plus its stored resolution and IR rows.
    ///
    /// The IR term is read from `semantic_ir_publications` rather than taken
    /// from a prepared payload because semantic IR is persisted on demand, not
    /// at parse time. Both callers below need it: adopting a healthy Source
    /// must not rewrite `blob_payload_costs` without already-ensured IR bytes,
    /// and a resolution-only replacement must not drop them either (#16114).
    fn expected_payload_bytes(&self, tx: &Transaction<'_>) -> Result<i64> {
        let blob_id = self.source.blob_id();
        let resolution_bytes = usize::try_from(
            brokk_bifrost_core::cache_gc::effective_resolution_payload_bytes_tx(tx, blob_id)?,
        )
        .map_err(|_| StoreError::corrupt("negative resolution payload"))?;
        let semantic_bytes: usize = tx.prepare_cached("SELECT COALESCE((SELECT payload_bytes FROM semantic_ir_publications WHERE blob_id = ?1), 0)")?.query_row(
            [blob_id], |row| row.get(0),
        )?;
        let mutation_bytes: usize = tx.prepare_cached("SELECT COALESCE((SELECT SUM(payload_bytes) FROM module_member_mutation_facts WHERE blob_id = ?1), 0)")?.query_row(
            [blob_id], |row| row.get(0),
        )?;
        usize_to_i64(
            self.canonical_payload_bytes
                .saturating_add(resolution_bytes)
                .saturating_add(semantic_bytes)
                .saturating_add(mutation_bytes),
        )
    }

    pub(super) fn publish(
        &self,
        tx: &Transaction<'_>,
        replacement: DerivedReplacement,
        surfaces: &mut surface_relations::SurfaceBatch,
        interner: &mut resolution::IdentityInterner,
        cancellation: &CancellationToken,
    ) -> Result<PersistedMutationCost> {
        if replacement.resolution.is_none() {
            // Adopting a healthy Source writes nothing; a missing or corrupt
            // cost row is repaired (with its cascade cache) only when it differs.
            let blob_id = self.source.blob_id();
            let expected = self.expected_payload_bytes(tx)?;
            let current: Option<i64> = tx
                .prepare_cached("SELECT payload_bytes FROM blob_payload_costs WHERE blob_id = ?1")?
                .query_row([blob_id], |row| row.get(0))
                .optional()?;
            if current != Some(expected) {
                tx.prepare_cached(
                    "INSERT INTO blob_payload_costs(blob_id, payload_bytes) VALUES(?1, ?2)
                     ON CONFLICT(blob_id) DO UPDATE SET payload_bytes = excluded.payload_bytes",
                )?
                .execute(params![blob_id, expected])?;
                tx.prepare_cached("UPDATE blobs SET cascade_logical_rows = NULL, cascade_payload_bytes = NULL WHERE id = ?1")?.execute([blob_id])?;
            }
            if self.resolution.is_none() {
                return Ok(PersistedMutationCost::default());
            }
            let (_, cost) =
                surfaces.ensure_tx(tx, blob_id, self.source.key(), self.source.generation())?;
            return Ok(cost);
        }
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("derived publication was cancelled"));
        }
        let blob_id = self.source.blob_id();
        let key = self.source.key();
        self.replace_resolution_rows(tx, interner, cancellation)?;
        let payload_bytes = self.expected_payload_bytes(tx)?;
        tx.prepare_cached(
            "INSERT INTO blob_payload_costs(blob_id, payload_bytes) VALUES(?1, ?2)
             ON CONFLICT(blob_id) DO UPDATE SET payload_bytes = excluded.payload_bytes",
        )?
        .execute(params![blob_id, payload_bytes])?;
        // Cached cascade costs cover the old derived products, so invalidate the
        // accounting cache without changing the source's publication witness.
        tx.prepare_cached("UPDATE blobs SET cascade_logical_rows = NULL, cascade_payload_bytes = NULL WHERE id = ?1")?.execute([blob_id])?;
        let (_, surface_cost) = surfaces.ensure_tx(tx, blob_id, key, self.source.generation())?;
        csharp_compilation::extent::content_available(tx, &key.lang, blob_id)?;
        Ok(surface_cost)
    }
    fn replace_resolution_rows(
        &self,
        tx: &Transaction<'_>,
        interner: &mut resolution::IdentityInterner,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let blob_id = self.source.blob_id();
        let key = self.source.key();
        let prepared_resolution = self.resolution.expect("replacement has a resolution");
        unit_summaries::withdraw_versions_of_replaced_blob(
            tx,
            &key.oid.to_string(),
            &key.lang,
            key.variant,
        )?;
        {
            let _cascade = sealed_families::CascadeDelete::new(tx);
            super::native_rows::retire_native_resolution_rows(
                prepared_resolution.semantic_language(),
                tx,
                blob_id,
            )?;
        }
        csharp_compilation::extent::before_blob_delete(tx, key)?;
        {
            let _cascade = sealed_families::CascadeDelete::new(tx);
            sealed_families::prepare_cached(
                tx,
                "DELETE FROM resolution_fragment_interiors WHERE blob_id = ?1",
            )?
            .execute([blob_id])?;
        }
        if !resolution::insert_prepared_bundle_tx(
            tx,
            blob_id,
            &key.lang,
            prepared_resolution,
            interner,
            cancellation,
        )? {
            return Err(StoreError::cancelled(
                "derived resolution publication was cancelled",
            ));
        }
        super::native_rows::publish_native_resolution_rows(
            prepared_resolution.semantic_language(),
            tx,
            blob_id,
            &self.state.resolution_facts,
            cancellation,
        )?;
        Ok(())
    }
}

impl DerivedReplacement {
    pub(super) fn writes_resolution(&self) -> bool {
        self.resolution.is_some()
    }

    pub(super) fn cost(&self, blob: &DerivedProducts<'_>) -> PersistedMutationCost {
        let mut cost = PersistedMutationCost::default();
        if let Some(old) = self.resolution {
            cost.logical_rows = old.logical_rows.saturating_add(
                blob.resolution
                    .expect("replacement has resolution")
                    .logical_rows(),
            );
            cost.payload_bytes = old.payload_bytes.saturating_add(
                blob.resolution
                    .expect("replacement has resolution")
                    .payload_bytes(),
            );
            cost.logical_rows = cost.logical_rows.saturating_add(2);
        }
        cost
    }
}

impl AnalyzerStore {
    /// The exact canonical source publication witnesses for `keys`, in input
    /// order. A key without a healthy current publication is omitted.
    #[doc(hidden)]
    pub fn source_publications(
        &self,
        keys: &[super::BlobKey],
    ) -> Result<Vec<(super::BlobKey, SourcePublicationWitness)>> {
        let keys = keys.to_vec();
        self.conn.execute(move |conn| {
            let witnesses = source_publications_conn(conn, &keys)?;
            Ok(keys
                .into_iter()
                .filter_map(|key| witnesses.get(&key).cloned().map(|witness| (key, witness)))
                .collect())
        })
    }

    #[doc(hidden)]
    pub fn persist_prepared_analysis_publication_rows_with_cancellation(
        &self,
        prepared: Vec<PreparedAnalysisPublicationRows>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> (
        Vec<PersistPreparedOutcome<PreparedAnalysisPublicationRows>>,
        PersistBatchStats,
    ) {
        let counters = self.prepared_write_counters();
        let cancellation = cancellation.clone();
        self.conn.execute(move |conn| {
            PreparedPersistenceWriter::new(conn, counters, cancellation)
                .persist_prepared_blob_rows(prepared, limits)
        })
    }
}

fn resolution_grouping_cost(new: (usize, usize), old: (usize, usize)) -> (usize, usize) {
    (
        new.0
            .saturating_add(old.0)
            .saturating_add(if old.0 > 0 { 2 } else { 0 }),
        new.1.saturating_add(old.1),
    )
}

fn prepared_resolution_grouping_cost(
    lang: &str,
    item: &brokk_bifrost_resolution::store_api::PreparedResolutionRows,
    old: (usize, usize),
) -> (usize, usize) {
    let surface = item
        .inner_ref()
        .downcast_ref::<super::prepared_blob::PreparedResolutionPayload>()
        .map_or_else(PersistedMutationCost::default, |(resolution, state, _)| {
            surface_relations::prepared_surface_cost_for_bundle(lang, resolution, state)
        });
    resolution_grouping_cost(
        (
            item.logical_rows().saturating_add(surface.logical_rows),
            item.payload_bytes().saturating_add(surface.payload_bytes),
        ),
        old,
    )
}

fn resolution_batch_accepts(
    limits: PersistBatchTargets,
    count: usize,
    cost: (usize, usize),
    next: (usize, usize),
) -> bool {
    count < limits.max_blobs
        && cost.0.saturating_add(next.0) <= limits.max_rows
        && cost.1.saturating_add(next.1) <= limits.max_payload_bytes
}

impl AnalyzerStore {
    #[doc(hidden)]
    pub fn publish_prepared_resolutions(
        &self,
        prepared: Vec<(
            SourcePublicationWitness,
            brokk_bifrost_resolution::store_api::PreparedResolutionRows,
        )>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<Vec<brokk_bifrost_resolution::store_api::ResolutionPublicationOutcome>> {
        use brokk_bifrost_resolution::store_api::ResolutionPublicationOutcome as Outcome;
        if cancellation.is_cancelled() {
            return Ok(vec![Outcome::Cancelled; prepared.len()]);
        }
        let limits = limits.normalized();
        let costs = {
            let conn = self.active_read_conn()?;
            let mut stmt = conn.prepare_cached(RETIRED_RESOLUTION_COST_SQL)?;
            let mut costs = HashMap::default();
            for (source, _) in &prepared {
                if cancellation.is_cancelled() {
                    return Ok(vec![Outcome::Cancelled; prepared.len()]);
                }
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    costs.entry(source.blob_id())
                {
                    let cost: Option<(usize, usize)> = stmt
                        .query_row([source.blob_id()], |row| Ok((row.get(0)?, row.get(1)?)))
                        .optional()?;
                    entry.insert(cost.unwrap_or_default());
                }
            }
            costs
        };
        let mut remaining = prepared
            .into_iter()
            .map(|(source, item)| {
                let (old_rows, old_bytes) = costs[&source.blob_id()];
                let cost = prepared_resolution_grouping_cost(
                    &source.key().lang,
                    &item,
                    (old_rows, old_bytes),
                );
                ((source, item), cost)
            })
            .peekable();
        let mut outcomes = Vec::new();
        while let Some(item) = remaining.next() {
            if cancellation.is_cancelled() {
                outcomes.push(Outcome::Cancelled);
                outcomes.extend(std::iter::repeat_n(Outcome::Cancelled, remaining.count()));
                break;
            }
            let (item, (mut rows, mut bytes)) = item;
            let mut batch = vec![item];
            while let Some((_, (next_rows, next_bytes))) = remaining.peek() {
                if !resolution_batch_accepts(
                    limits,
                    batch.len(),
                    (rows, bytes),
                    (*next_rows, *next_bytes),
                ) {
                    break;
                }
                let (next, (next_rows, next_bytes)) = remaining.next().expect("peeked item");
                rows = rows.saturating_add(next_rows);
                bytes = bytes.saturating_add(next_bytes);
                batch.push(next);
            }
            let _lock = match self.db_path() {
                Some(path) => {
                    match brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire_cancellable(
                        path,
                        "publishing resolutions",
                        cancellation,
                    ) {
                        Ok(lock) => Some(lock),
                        Err(_) if cancellation.is_cancelled() => {
                            outcomes.extend(std::iter::repeat_n(
                                Outcome::Cancelled,
                                batch.len() + remaining.count(),
                            ));
                            break;
                        }
                        Err(error) => {
                            return Err(StoreError::new(format!("acquiring build lock: {error}")));
                        }
                    }
                }
                None => None,
            };
            let cancellation = cancellation.clone();
            let result = self
                .conn
                .execute(move |conn| publish_resolution_batch_conn(conn, batch, &cancellation))?;
            let cancelled = result.contains(&Outcome::Cancelled);
            outcomes.extend(result);
            if cancelled {
                outcomes.extend(std::iter::repeat_n(Outcome::Cancelled, remaining.count()));
                break;
            }
        }
        Ok(outcomes)
    }
}

fn restore_blob_payload_cost(tx: &Transaction<'_>, blob_id: i64) -> Result<()> {
    let cost: i64 = tx
        .prepare_cached(persisted_blob_payload_cost_by_id_sql())?
        .query_row([blob_id], |row| row.get(0))?;
    tx.prepare_cached("INSERT INTO blob_payload_costs(blob_id, payload_bytes) VALUES(?1, ?2) ON CONFLICT(blob_id) DO UPDATE SET payload_bytes = excluded.payload_bytes")?.execute( params![blob_id, cost])?;
    Ok(())
}

fn publish_resolution_batch_conn(
    conn: &mut Connection,
    batch: Vec<(
        SourcePublicationWitness,
        brokk_bifrost_resolution::store_api::PreparedResolutionRows,
    )>,
    cancellation: &CancellationToken,
) -> Result<Vec<brokk_bifrost_resolution::store_api::ResolutionPublicationOutcome>> {
    use brokk_bifrost_resolution::store_api::ResolutionPublicationOutcome as Outcome;
    let total = batch.len();
    if super::candidate_isolation::writer_has_unowned_active_candidate(conn) {
        return Ok(vec![Outcome::CandidateBuildActive; total]);
    }
    if cancellation.is_cancelled() {
        return Ok(vec![Outcome::Cancelled; total]);
    }
    let epochs = super::writer::rust_resolution_epoch_for_connection(conn);
    let result = resolution::with_resolution_progress_handler(conn, cancellation, |conn| {
        let mut _rust_write = Vec::new();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut interner = resolution::IdentityInterner::default();
        let mut surfaces = surface_relations::SurfaceBatch::default();
        let mut outcomes = Vec::with_capacity(total);
        let mut rust_oids = Vec::new();
        for (source, prepared) in batch {
            if cancellation.is_cancelled() {
                return Ok(vec![Outcome::Cancelled; total]);
            }
            if prepared.key() != source.key() {
                return Err(StoreError::corrupt(
                    "resolution key does not match source witness",
                ));
            }
            let payload = prepared
                .into_inner()
                .downcast::<super::prepared_blob::PreparedResolutionPayload>()
                .map_err(|_| StoreError::corrupt("resolution rows came from another store"))?;
            let (resolution, state, unit_identities_digest) = *payload;
            match source.validate(&tx) {
                Ok(()) => {}
                Err(error) if error.is_stale_resolution() => {
                    outcomes.push(Outcome::StaleSource);
                    continue;
                }
                Err(error) => return Err(error),
            }
            if !source_format_matches_tx(&tx, source.blob_id(), resolution.semantic_language())? {
                outcomes.push(Outcome::StaleSource);
                continue;
            }
            let mut hasher = super::prepared_blob::PreparedUnitIdentityHasher::new();
            let mut statement = tx.prepare_cached("SELECT unit_key, kind, short_name, identifier, content_qualifier, exact_fqn, signature, synthetic, fq_anchor_kind, fq_anchor_pop, fq_segment_count, fq_package_tail_segments, in_declarations FROM code_units WHERE blob_id = ?1 ORDER BY unit_key")?;
            let mut segments = tx.prepare_cached("SELECT unit_key, seg_ordinal, seg_kind, segment FROM code_unit_fq_segments WHERE blob_id = ?1 ORDER BY unit_key, seg_ordinal")?;
            let mut rows = statement.query([source.blob_id()])?;
            let mut segment_rows = segments.query([source.blob_id()])?;
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(vec![Outcome::Cancelled; total]);
                }
                let value = |column| -> Result<&str> {
                    row.get_ref(column)?.as_str().map_err(|error| {
                        StoreError::corrupt(format!("invalid code unit identity text: {error}"))
                    })
                };
                let optional = |column| -> Result<Option<&str>> {
                    match row.get_ref(column)? {
                        rusqlite::types::ValueRef::Null => Ok(None),
                        _ => Ok(Some(value(column)?)),
                    }
                };
                let key: i64 = row.get(0)?;
                let count: i64 = row.get(10)?;
                if count < 0 {
                    return Err(StoreError::corrupt("negative unit segment count"));
                }
                hasher.push(super::prepared_blob::PreparedUnitIdentity {
                    key,
                    kind: row.get(1)?,
                    short_name: value(2)?,
                    identifier: value(3)?,
                    content_qualifier: value(4)?,
                    exact_fqn: optional(5)?,
                    signature: optional(6)?,
                    synthetic: row.get(7)?,
                    anchor_kind: optional(8)?,
                    anchor_pop: row.get(9)?,
                    package_tail_segments: row.get(11)?,
                    in_declarations: row.get(12)?,
                    segment_count: count,
                });
                for _ in 0..count {
                    let segment = segment_rows
                        .next()?
                        .ok_or_else(|| StoreError::corrupt("missing code unit FQ segment"))?;
                    if segment.get::<_, i64>(0)? != key {
                        return Err(StoreError::corrupt("misaligned code unit FQ segment"));
                    }
                    let kind = segment
                        .get_ref(2)?
                        .as_str()
                        .map_err(|e| StoreError::corrupt(e.to_string()))?;
                    let text = segment
                        .get_ref(3)?
                        .as_str()
                        .map_err(|e| StoreError::corrupt(e.to_string()))?;
                    hasher.segment(segment.get(1)?, kind, text);
                }
            }
            if segment_rows.next()?.is_some() {
                return Err(StoreError::corrupt("unexpected code unit FQ segment"));
            }
            drop(segment_rows);
            drop(segments);
            drop(rows);
            drop(statement);
            if hasher.finish() != unit_identities_digest {
                return Err(StoreError::corrupt(
                    "prepared resolution unit identities differ from persisted code units",
                ));
            }
            let active: Option<String> = tx
                .prepare_cached(
                    "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang = ?1",
                )?
                .query_row([&source.key().lang], |r| r.get(0))
                .optional()?;
            if active.as_deref() != Some(resolution.producer_epoch()) {
                outcomes.push(Outcome::StaleEpoch);
                continue;
            }
            let current: Option<i64> = tx
                .prepare_cached("SELECT payload_bytes FROM blob_payload_costs WHERE blob_id = ?1")?
                .query_row([source.blob_id()], |row| row.get(0))
                .optional()?;
            let old_effective =
                brokk_bifrost_core::cache_gc::effective_resolution_payload_bytes_tx(
                    &tx,
                    source.blob_id(),
                )?;
            let products = DerivedProducts {
                source: &source,
                state: &state,
                resolution: Some(&resolution),
                semantic_language: resolution.semantic_language(),
                canonical_payload_bytes: 0,
            };
            let replacement = products.replacement_validated(&tx)?;
            if replacement.resolution.is_none() {
                let missing_surface = !surface_relations::surface_set_current(
                    &tx,
                    source.blob_id(),
                    &source.key().lang,
                )?;
                if source.key().lang == "rust"
                    && (missing_surface || current.is_none())
                    && let Some(epochs) = &epochs
                {
                    _rust_write.push(super::writer::enter_rust_blob_write_guard(
                        &tx,
                        epochs,
                        &[source.key().oid.to_string()],
                        None,
                        super::writer::UnreferencedRustBlobGuard::Global,
                    )?);
                }
                let repaired_surface = if missing_surface {
                    let (digest, cost) = surfaces.ensure_tx(
                        &tx,
                        source.blob_id(),
                        source.key(),
                        source.generation(),
                    )?;
                    digest.is_some() || cost.logical_rows > 0
                } else {
                    false
                };
                let repaired_cost = current.is_none();
                if repaired_cost {
                    restore_blob_payload_cost(&tx, source.blob_id())?;
                }
                if repaired_surface || repaired_cost {
                    tx.prepare_cached("UPDATE blobs SET cascade_logical_rows = NULL, cascade_payload_bytes = NULL WHERE id = ?1")?.execute([source.blob_id()])?;
                }
                let repaired_extent = csharp_compilation::extent::content_available(
                    &tx,
                    &source.key().lang,
                    source.blob_id(),
                )?;
                if (repaired_surface || repaired_extent || repaired_cost)
                    && source.key().lang == "rust"
                {
                    rust_oids.push(source.key().oid.to_string());
                }
                outcomes.push(if repaired_surface || repaired_extent || repaired_cost {
                    Outcome::Published
                } else {
                    Outcome::UnchangedComplete
                });
                continue;
            }
            if source.key().lang == "rust"
                && let Some(epochs) = &epochs
            {
                _rust_write.push(super::writer::enter_rust_blob_write_guard(
                    &tx,
                    epochs,
                    &[source.key().oid.to_string()],
                    None,
                    super::writer::UnreferencedRustBlobGuard::Global,
                )?);
            }
            match products.replace_resolution_rows(&tx, &mut interner, cancellation) {
                Ok(()) => {}
                Err(error) if error.is_cancelled() => return Ok(vec![Outcome::Cancelled; total]),
                Err(error) => return Err(error),
            }
            let new_effective =
                brokk_bifrost_core::cache_gc::effective_resolution_payload_bytes_tx(
                    &tx,
                    source.blob_id(),
                )?;
            if let Some(current) = current {
                let updated = current
                    .saturating_sub(old_effective)
                    .saturating_add(new_effective)
                    .max(0);
                tx.prepare_cached(UPDATE_RESOLUTION_PAYLOAD_COST_SQL)?
                    .execute(params![source.blob_id(), updated])?;
                #[cfg(debug_assertions)]
                {
                    let stored: i64 = tx
                        .prepare_cached(
                            "SELECT payload_bytes FROM blob_payload_costs WHERE blob_id = ?1",
                        )?
                        .query_row([source.blob_id()], |row| row.get(0))?;
                    assert_eq!(stored, updated, "resolution publication byte delta");
                }
            } else {
                restore_blob_payload_cost(&tx, source.blob_id())?;
            }
            tx.prepare_cached("UPDATE blobs SET cascade_logical_rows = NULL, cascade_payload_bytes = NULL WHERE id = ?1")?.execute([source.blob_id()])?;
            surfaces.ensure_tx(&tx, source.blob_id(), source.key(), source.generation())?;
            csharp_compilation::extent::content_available(
                &tx,
                &source.key().lang,
                source.blob_id(),
            )?;
            if source.key().lang == "rust" {
                rust_oids.push(source.key().oid.to_string());
            }
            outcomes.push(Outcome::Published);
        }
        if cancellation.is_cancelled() {
            return Ok(vec![Outcome::Cancelled; total]);
        }
        super::source_publication::invalidate_rust_head_attempts(&tx, &rust_oids)?;
        if cancellation.is_cancelled() {
            return Ok(vec![Outcome::Cancelled; total]);
        }
        tx.commit()?;
        Ok(outcomes)
    });
    match result {
        Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
            Ok(vec![Outcome::Cancelled; total])
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_resolution::store_api::{
        PreparedResolutionRows, ResolutionPublicationOutcome,
    };

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: replacement batches must account for retired resolution rows"
    )]
    fn retired_resolution_cost_splits_batches_by_rows_and_bytes() {
        let cost = resolution_grouping_cost((1, 1), (10, 100));
        assert_eq!(cost, (13, 101));
        let limits = PersistBatchTargets {
            max_blobs: 10,
            max_rows: 25,
            max_payload_bytes: 1000,
        };
        assert!(!resolution_batch_accepts(limits, 1, cost, cost));
        let limits = PersistBatchTargets {
            max_blobs: 10,
            max_rows: 100,
            max_payload_bytes: 201,
        };
        assert!(!resolution_batch_accepts(limits, 1, cost, cost));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: batched resolution omitted surface publication costs"
    )]
    fn surface_cost_splits_resolution_batches() {
        let blob = super::super::tests::empty_publication(Oid::zero(), "python");
        let surface = surface_relations::prepared_surface_cost_for_bundle(
            "python",
            blob.resolution.as_ref().unwrap(),
            &blob.state,
        );
        assert!(surface.logical_rows > 0 && surface.payload_bytes > 0);
        let rows = PreparedResolutionRows::new(
            blob.key.clone(),
            (
                blob.resolution.unwrap(),
                blob.state,
                super::super::prepared_blob::PreparedUnitIdentityHasher::new().finish(),
            ),
            1,
            1,
        );
        let cost = prepared_resolution_grouping_cost("python", &rows, (0, 0));
        assert_eq!(cost, (1 + surface.logical_rows, 1 + surface.payload_bytes));
        let limits = PersistBatchTargets {
            max_blobs: 10,
            max_rows: cost.0 * 2 - 1,
            max_payload_bytes: usize::MAX,
        };
        assert!(!resolution_batch_accepts(limits, 1, cost, cost));
        let limits = PersistBatchTargets {
            max_blobs: 10,
            max_rows: usize::MAX,
            max_payload_bytes: cost.1 * 2 - 1,
        };
        assert!(!resolution_batch_accepts(limits, 1, cost, cost));
    }
    #[test]
    fn resolution_rejects_mismatched_prepared_unit_keys() {
        for mode in 0..6 {
            let same_key = mode != 0;
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let mut blob = super::super::tests::empty_publication(Oid::zero(), "java");
            Arc::get_mut(&mut blob.state).unwrap().source_facts =
                Some(super::super::structural_format_isolation_tests::empty_facts(0));
            blob.source_facts_version = Some(
                brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                    Language::Java,
                )
                .facts_version,
            );
            let resolution = blob.resolution.take().unwrap();
            blob.logical_rows -= resolution.logical_rows();
            blob.payload_bytes -= resolution.payload_bytes();
            blob.mutation_logical_rows = blob.logical_rows;
            blob.mutation_payload_bytes = blob.payload_bytes;
            let key = blob.key.clone();
            let state = Arc::clone(&blob.state);
            store
                .ensure_resolution_producer_epoch_value(
                    "java",
                    Language::Java,
                    resolution.producer_epoch(),
                )
                .unwrap();
            let (written, _) =
                store.persist_prepared_blob_rows(vec![blob], PersistBatchTargets::PRODUCTION);
            assert!(written[0].error.is_none());
            let witness = store
                .source_publications(std::slice::from_ref(&key))
                .unwrap()
                .pop()
                .unwrap()
                .1;
            if same_key {
                store.conn.execute(move |conn| {
                let _fixture = super::super::sealed_families::Fixture::new(conn);
                let inserted = conn.execute("INSERT INTO code_units(blob_id,lang,unit_key,kind,short_name,identifier,content_qualifier,synthetic,is_type_alias,in_declarations,in_definition_lookup) SELECT id,'java',0,0,'persisted','persisted','',0,0,1,1 FROM blobs WHERE lang='java'", []).unwrap();
                assert_eq!(inserted, 1);
                let keys = conn.prepare("SELECT unit_key FROM code_units ORDER BY unit_key").unwrap().query_map([], |row| row.get::<_, i64>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                assert_eq!(keys, vec![0]);
                if mode == 4 { conn.execute("UPDATE code_units SET fq_package_tail_segments=0 WHERE unit_key=0", []).unwrap(); }
                if mode == 2 {
                    conn.execute("UPDATE code_units SET fq_segment_count=1 WHERE unit_key=0", []).unwrap();
                    conn.execute("INSERT INTO code_unit_fq_segments(blob_id,lang,unit_key,seg_ordinal,seg_kind,segment) SELECT blob_id,lang,unit_key,0,'type','actual' FROM code_units WHERE unit_key=0", []).unwrap();
                }
            });
            }
            let mut hasher = super::super::prepared_blob::PreparedUnitIdentityHasher::new();
            hasher.push(super::super::prepared_blob::PreparedUnitIdentity {
                key: if same_key { 0 } else { 999 },
                kind: 0,
                short_name: if mode >= 2 { "persisted" } else { "different" },
                identifier: if mode >= 2 { "persisted" } else { "different" },
                content_qualifier: "",
                signature: None,
                synthetic: 0,
                exact_fqn: None,
                anchor_kind: if mode == 3 { Some("package") } else { None },
                anchor_pop: if mode == 3 { Some(0) } else { None },
                package_tail_segments: if mode == 4 { Some(1) } else { None },
                in_declarations: if mode == 5 { 0 } else { 1 },
                segment_count: if mode == 2 { 1 } else { 0 },
            });
            if mode == 2 {
                hasher.segment(0, "type", "different");
            }
            let prepared =
                PreparedResolutionRows::new(key, (resolution, state, hasher.finish()), 0, 0);
            let error = store
                .publish_prepared_resolutions(
                    vec![(witness, prepared)],
                    &CancellationToken::default(),
                    PersistBatchTargets::PRODUCTION,
                )
                .unwrap_err();
            assert!(error.is_corrupt(), "{error:?}");
            store.conn.execute(|conn| {
                let count: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM resolution_fragment_interiors",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(count, 0);
                for table in [
                    "resolution_semantic_sites",
                    "resolution_definition_unit_crosswalks",
                ] {
                    let count: i64 = conn
                        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                            row.get(0)
                        })
                        .unwrap();
                    assert_eq!(count, 0, "{table}");
                }
            });
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: a seeded carried summary must invalidate its sibling epoch when the original member is republished"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "inspect seeded fixture mounts and placement revocation"
    )]
    fn seeded_carried_summary_derived_repair_advances_sibling_epoch() {
        use brokk_bifrost_store_api::snapshot::{SeedWorkspaceEpochs, SeedWorkspaceOutcome};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "seed-carried")
            .unwrap();
        let resolution = resolution::PreparedResolutionBundle::new(
            Language::Rust,
            Default::default(),
            Default::default(),
            Vec::new(),
            Default::default(),
            Vec::new(),
            Default::default(),
            Vec::new(),
            &CancellationToken::default(),
        )
        .unwrap();
        let producer = resolution.producer_epoch().to_owned();
        store
            .ensure_resolution_producer_epoch_value(
                "rust",
                Language::Rust,
                resolution.producer_epoch(),
            )
            .unwrap();
        let oid =
            super::super::rust_crates::tests::publish_member_with_source(&store, generation, "");
        let blob = super::super::tests::empty_publication(oid, "rust");
        let key = blob.key.clone();
        let state = Arc::clone(&blob.state);
        let witness = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let id = witness.blob_id();
        store.conn.execute_fixture(move |conn| {
            conn.execute("UPDATE resolution_fragment_interiors SET publication_state='building' WHERE blob_id=?1", [id]).unwrap();
        });
        let original = super::WorkspaceId("a".repeat(64));
        let sibling = super::WorkspaceId("b".repeat(64));
        let mounted = Oid::hash_object(git2::ObjectType::Blob, b"replacement").unwrap();
        let snapshot = store
            .sync_workspace_inputs_for_workspace(
                &original,
                "rust",
                generation,
                &[super::WorkspaceFileRow {
                    rel_path: "src/lib.rs".into(),
                    blob_oid: mounted,
                    decision: None,
                }],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap();
        let ws = original.as_str().to_owned();
        let rev = snapshot.revision;
        let generation_value = generation.0;
        store.conn.execute_fixture(move |conn| {
            conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');").unwrap();
            conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,?1,'src/lib.rs','declared')", [id]).unwrap();
            conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',?2,zeroblob(32),?3,1)", params![ws,generation_value,rev]).unwrap();
        });
        let sources = WorkspaceSnapshots::from_iter([("rust".to_owned(), snapshot)]);
        let epochs = [SeedWorkspaceEpochs {
            lang: "rust".into(),
            analysis: "seed-carried".into(),
            resolution: producer,
            semantic_ir: None,
        }];
        let SeedWorkspaceOutcome::Seeded {
            snapshots,
            pin: _pin,
        } = store.seed_workspace(&sources, &sibling, &epochs).unwrap()
        else {
            panic!("seed was refused");
        };
        let seeded = &snapshots["rust"];
        let sibling_id = sibling.as_str().to_owned();
        let seeded_gen = seeded.generation.0;
        let seeded_rev = seeded.revision;
        store.conn.execute_fixture(move |conn| {
            conn.execute("INSERT INTO rust_placement_root_route_publications VALUES(?1,'rust',?2,?3,0,zeroblob(32),zeroblob(32),1)", params![sibling_id, seeded_gen, seeded_rev]).unwrap();
        });
        assert!(store.read_conn().unwrap().query_row("SELECT NOT EXISTS(SELECT 1 FROM workspace_file_versions WHERE workspace_id=?1 AND blob_oid=?2)", params![sibling.as_str(), oid.to_string()], |row| row.get::<_, bool>(0)).unwrap());
        let before = store
            .rust_resolution_write_epoch_for_workspace(&sibling)
            .unwrap();
        let rows = PreparedResolutionRows::new(
            key,
            (
                resolution,
                state,
                super::super::prepared_blob::PreparedUnitIdentityHasher::new().finish(),
            ),
            0,
            0,
        );
        let result = store
            .publish_prepared_resolutions(
                vec![(witness, rows)],
                &CancellationToken::default(),
                PersistBatchTargets::PRODUCTION,
            )
            .unwrap();
        assert_eq!(result, vec![ResolutionPublicationOutcome::Published]);
        assert_ne!(
            store.rust_resolution_write_epoch_for_workspace(&sibling),
            Some(before)
        );
        assert!(!store.read_conn().unwrap().query_row("SELECT EXISTS(SELECT 1 FROM rust_placement_root_route_publications WHERE workspace_id=?1)", [sibling.as_str()], |row| row.get::<_, bool>(0)).unwrap());
    }

    #[test]
    fn source_only_blob_publishes_and_reuses_a_resolution() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut blob = super::super::tests::empty_publication(Oid::zero(), "java");
        Arc::get_mut(&mut blob.state).unwrap().source_facts =
            Some(super::super::structural_format_isolation_tests::empty_facts(123));
        blob.source_facts_version = Some(
            brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                Language::Java,
            )
            .facts_version,
        );
        let resolution = blob.resolution.take().unwrap();
        blob.logical_rows -= resolution.logical_rows();
        blob.payload_bytes -= resolution.payload_bytes();
        blob.mutation_logical_rows = blob.logical_rows;
        blob.mutation_payload_bytes = blob.payload_bytes;
        let key = blob.key.clone();
        let state = Arc::clone(&blob.state);
        store
            .ensure_resolution_producer_epoch_value(
                "java",
                Language::Java,
                resolution.producer_epoch(),
            )
            .unwrap();
        let (written, _) =
            store.persist_prepared_blob_rows(vec![blob], PersistBatchTargets::PRODUCTION);
        assert!(written[0].error.is_none(), "{:?}", written[0].error);
        let witness = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .unwrap()
            .1;
        assert_eq!(witness.source_bytes(), Some(123));
        assert_eq!(witness, witness.clone().with_source_bytes(None));
        let rows = resolution.logical_rows();
        let bytes = resolution.payload_bytes();
        let prepared = PreparedResolutionRows::new(
            key,
            (
                resolution,
                state,
                super::super::prepared_blob::PreparedUnitIdentityHasher::new().finish(),
            ),
            rows,
            bytes,
        );
        assert_eq!(
            store
                .publish_prepared_resolutions(
                    vec![(witness, prepared)],
                    &CancellationToken::default(),
                    PersistBatchTargets::PRODUCTION
                )
                .unwrap(),
            vec![ResolutionPublicationOutcome::Published]
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: C# preprocessor payload was absent from the legacy cost oracle"
    )]
    fn source_only_csharp_resolution_preserves_preprocessor_cost() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut blob = super::super::tests::empty_publication(Oid::zero(), "csharp");
        Arc::get_mut(&mut blob.state).unwrap().source_facts =
            Some(super::super::structural_format_isolation_tests::empty_facts(0));
        blob.source_facts_version = Some(
            brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                Language::CSharp,
            )
            .facts_version,
        );
        let old = blob.resolution.take().unwrap();
        blob.logical_rows -= old.logical_rows();
        blob.payload_bytes -= old.payload_bytes();
        blob.mutation_logical_rows = blob.logical_rows;
        blob.mutation_payload_bytes = blob.payload_bytes;
        blob.semantic_language = Language::CSharp;
        blob.key.variant = ParseVariant::Digest([1; 32]);
        let key = blob.key.clone();
        let state = Arc::clone(&blob.state);
        let blob = blob
            .with_condition_symbols(vec!["FEATURE".into()])
            .with_undecided_scan(CSharpUndecidedScan {
                oid: key.oid,
                variant: key.variant,
                chains: vec![UndecidedChainRow {
                    chain: 0,
                    directive_start: 0,
                    directive_end: 1,
                    omitted_nonblank: true,
                    invalid_condition: false,
                    unknown_symbols: vec!["FEATURE".into()],
                    open_reasons: vec!["unknown".into()],
                    disagreeing_owners: vec!["owner".into()],
                }],
            });
        let resolution = PreparedResolutionBundle::new(
            Language::CSharp,
            Default::default(),
            Default::default(),
            Vec::new(),
            Default::default(),
            Vec::new(),
            Default::default(),
            Vec::new(),
            &CancellationToken::new(),
        )
        .unwrap();
        store
            .ensure_resolution_producer_epoch_value(
                "csharp",
                Language::CSharp,
                resolution.producer_epoch(),
            )
            .unwrap();
        let (written, _) =
            store.persist_prepared_blob_rows(vec![blob], PersistBatchTargets::PRODUCTION);
        assert!(written[0].error.is_none(), "{:?}", written[0].error);
        let witness = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let rows = resolution.logical_rows();
        let bytes = resolution.payload_bytes();
        let prepared = PreparedResolutionRows::new(
            key.clone(),
            (
                resolution,
                state,
                super::super::prepared_blob::PreparedUnitIdentityHasher::new().finish(),
            ),
            rows,
            bytes,
        );
        assert_eq!(
            store
                .publish_prepared_resolutions(
                    vec![(witness, prepared)],
                    &CancellationToken::default(),
                    PersistBatchTargets::PRODUCTION
                )
                .unwrap(),
            vec![ResolutionPublicationOutcome::Published]
        );
        let conn = store.conn.lock().unwrap();
        let oid = key.oid.to_string();
        let stored: usize = conn
            .query_row(
                &stored_blob_cascade_costs_sql(1),
                params![oid, key.lang, key.variant],
                |row| row.get(4),
            )
            .unwrap();
        let mut statement = conn
            .prepare_cached(persisted_blob_mutation_cost_fallback_sql())
            .unwrap();
        let physical = persisted_blob_mutation_cost_fallback_statement(&mut statement, &key)
            .unwrap()
            .payload_bytes;
        assert_eq!(stored, physical, "C# preprocessor physical cost");
    }
}
