//! Checked recovery of opaque, store-produced publication payloads.
use super::*;
use brokk_bifrost_resolution::prepared_publication::{
    PreparedParsedBlobBuilders, PreparedPublicationMetadata,
};

fn blob_metadata(rows: &PreparedParsedBlobRows) -> PreparedPublicationMetadata {
    PreparedPublicationMetadata {
        key: rows.key.clone(),
        generation: rows.generation,
        state: Arc::clone(&rows.state),
        logical_rows: rows.logical_rows(),
        payload_bytes: rows.payload_bytes(),
        mutation_logical_rows: rows.mutation_logical_rows(),
        mutation_payload_bytes: rows.mutation_payload_bytes(),
        fragment_count: rows.fragment_count(),
    }
}

fn publication_metadata(rows: &PreparedAnalysisPublicationRows) -> PreparedPublicationMetadata {
    PreparedPublicationMetadata {
        key: rows.key().clone(),
        generation: rows.fragment_at(0).generation(),
        state: Arc::clone(rows.state()),
        logical_rows: rows.logical_rows(),
        payload_bytes: rows.payload_bytes(),
        mutation_logical_rows: rows.logical_rows(),
        mutation_payload_bytes: rows.mutation_payload_bytes(),
        fragment_count: rows.fragment_count(),
    }
}

pub(super) fn seal(rows: PreparedParsedBlobRows) -> PreparedParsedBlob {
    let metadata = blob_metadata(&rows);
    PreparedParsedBlob::from_store_payload(Box::new(rows), metadata, &BUILDERS)
}

pub(super) fn seal_publication(
    rows: PreparedAnalysisPublicationRows,
) -> PreparedAnalysisPublication {
    let metadata = publication_metadata(&rows);
    PreparedAnalysisPublication::from_store_payload(Box::new(rows), metadata)
}

fn unseal_blob_ref(handle: &PreparedParsedBlob) -> Result<&PreparedParsedBlobRows> {
    let rows = handle.store_payload::<PreparedParsedBlobRows>()?;
    if !handle.metadata().matches_envelope(&blob_metadata(rows)) {
        return Err(StoreError::corrupt(
            "prepared publication metadata disagrees with payload",
        ));
    }
    Ok(rows)
}

fn unseal_blob(handle: PreparedParsedBlob) -> Result<PreparedParsedBlobRows> {
    unseal_blob_ref(&handle)?;
    handle.into_store_payload::<PreparedParsedBlobRows>()
}

fn unseal_publication(
    handle: PreparedAnalysisPublication,
) -> Result<PreparedAnalysisPublicationRows> {
    let rows = handle.store_payload::<PreparedAnalysisPublicationRows>()?;
    if !handle
        .metadata()
        .matches_envelope(&publication_metadata(rows))
    {
        return Err(StoreError::corrupt(
            "prepared publication metadata disagrees with payload",
        ));
    }
    handle.into_store_payload::<PreparedAnalysisPublicationRows>()
}

static BUILDERS: PreparedParsedBlobBuilders = PreparedParsedBlobBuilders {
    condition_symbols: |handle, symbols| {
        Ok(seal(unseal_blob(handle)?.with_condition_symbols(symbols)))
    },
    undecided_scan: |handle, scan| Ok(seal(unseal_blob(handle)?.with_undecided_scan(scan))),
    preserve_sources: |handle, sources| {
        Ok(seal_publication(
            unseal_blob(handle)?.preserve_source_publications(sources)?,
        ))
    },
};

pub fn prepare_parsed_blob_at_generations(
    syntax: &PreparedSyntaxTree,
    key: &BlobKey,
    generations: &HashMap<String, GenerationId>,
    adapter: &dyn StoreLanguageAdapter,
    state: Arc<FileState>,
    required_existing_additional_storage_languages: &[String],
    cancellation: &CancellationToken,
) -> Result<PreparedParsedBlobPreparation> {
    Ok(
        match super::prepared_blob::prepare_parsed_blob_rows_at_generations(
            syntax,
            key,
            generations,
            adapter,
            state,
            required_existing_additional_storage_languages,
            cancellation,
        )? {
            PreparedParsedBlobRowsPreparation::Prepared(rows) => {
                PreparedParsedBlobPreparation::Prepared(Box::new(seal(*rows)))
            }
            PreparedParsedBlobRowsPreparation::Cancelled => {
                PreparedParsedBlobPreparation::Cancelled
            }
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_canonical_source_blob_rows(
    syntax: &PreparedSyntaxTree,
    key: &BlobKey,
    generations: &HashMap<String, GenerationId>,
    adapter: &dyn StoreLanguageAdapter,
    state: Arc<FileState>,
    required_existing_additional_storage_languages: &[String],
    cancellation: &CancellationToken,
) -> Result<PreparedParsedBlobPreparation> {
    Ok(
        match super::prepared_blob::prepare_canonical_source_blob_rows_at_generations(
            syntax,
            key,
            generations,
            adapter,
            state,
            required_existing_additional_storage_languages,
            cancellation,
        )? {
            PreparedParsedBlobRowsPreparation::Prepared(rows) => {
                PreparedParsedBlobPreparation::Prepared(Box::new(seal(*rows)))
            }
            PreparedParsedBlobRowsPreparation::Cancelled => {
                PreparedParsedBlobPreparation::Cancelled
            }
        },
    )
}

impl AnalyzerStore {
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn prepare_canonical_source_blob_rows(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
        state: Arc<FileState>,
        required_existing_additional_storage_languages: &[String],
        cancellation: &CancellationToken,
    ) -> Result<PreparedParsedBlobPreparation> {
        prepare_canonical_source_blob_rows(
            syntax,
            key,
            generations,
            adapter,
            state,
            required_existing_additional_storage_languages,
            cancellation,
        )
    }

    pub fn persist_prepared_blobs(
        &self,
        prepared: Vec<PreparedParsedBlob>,
        limits: PersistBatchTargets,
    ) -> Result<(Vec<PersistBlobOutcome>, PersistBatchStats)> {
        let rows = prepared
            .into_iter()
            .map(unseal_blob)
            .collect::<Result<Vec<_>>>()?;
        let (outcomes, stats) = self.persist_prepared_blob_rows(rows, limits);
        Ok((
            outcomes
                .into_iter()
                .map(|outcome| PersistPreparedOutcome {
                    prepared: seal(outcome.prepared),
                    error: outcome.error,
                })
                .collect(),
            stats,
        ))
    }
    pub fn persist_prepared_blobs_with_cancellation(
        &self,
        prepared: Vec<PreparedParsedBlob>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<(Vec<PersistBlobOutcome>, PersistBatchStats)> {
        let rows = prepared
            .into_iter()
            .map(unseal_blob)
            .collect::<Result<Vec<_>>>()?;
        let (outcomes, stats) =
            self.persist_prepared_blob_rows_with_cancellation(rows, cancellation, limits);
        Ok((
            outcomes
                .into_iter()
                .map(|outcome| PersistPreparedOutcome {
                    prepared: seal(outcome.prepared),
                    error: outcome.error,
                })
                .collect(),
            stats,
        ))
    }
    pub fn ensure_prepared_resolution_epochs(&self, prepared: &[PreparedParsedBlob]) -> Result<()> {
        let rows = prepared
            .iter()
            .map(unseal_blob_ref)
            .collect::<Result<Vec<_>>>()?;
        self.ensure_prepared_resolution_row_epochs_iter(rows)
    }
    pub fn repair_prepared_blob(&self, prepared: PreparedParsedBlob) -> Result<()> {
        self.repair_prepared_blob_rows(unseal_blob(prepared)?)
    }
    pub fn persist_prepared_analysis_publications_with_cancellation(
        &self,
        prepared: Vec<PreparedAnalysisPublication>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<(
        Vec<PersistPreparedOutcome<PreparedAnalysisPublication>>,
        PersistBatchStats,
    )> {
        let rows = prepared
            .into_iter()
            .map(unseal_publication)
            .collect::<Result<Vec<_>>>()?;
        let (outcomes, stats) = self.persist_prepared_analysis_publication_rows_with_cancellation(
            rows,
            cancellation,
            limits,
        );
        Ok((
            outcomes
                .into_iter()
                .map(|outcome| PersistPreparedOutcome {
                    prepared: seal_publication(outcome.prepared),
                    error: outcome.error,
                })
                .collect(),
            stats,
        ))
    }
    pub fn publish_selected_parsed_content(
        &self,
        owner: &WorkspaceSnapshotId,
        path: &str,
        prepared: PreparedParsedBlob,
        cancellation: &CancellationToken,
    ) -> Result<resolution_publication::ResolutionContentPublicationOutcome> {
        self.publish_selected_parsed_content_rows(owner, path, unseal_blob(prepared)?, cancellation)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn inject_invalid_prepared_range_for_test(
    handle: PreparedParsedBlob,
) -> Result<PreparedParsedBlob> {
    mutate_prepared_blob_for_test(
        handle,
        PreparedParsedBlobRows::inject_invalid_range_for_test,
    )
}

#[cfg(any(test, feature = "test-support"))]
pub fn mutate_prepared_blob_for_test(
    handle: PreparedParsedBlob,
    mutate: impl FnOnce(&mut PreparedParsedBlobRows),
) -> Result<PreparedParsedBlob> {
    let mut rows = unseal_blob(handle)?;
    mutate(&mut rows);
    Ok(seal(rows))
}

#[cfg(any(test, feature = "test-support"))]
pub fn set_prepared_variant_for_test(
    handle: PreparedParsedBlob,
    variant: ParseVariant,
) -> Result<PreparedParsedBlob> {
    let mut rows = unseal_blob(handle)?;
    rows.key.variant = variant;
    Ok(seal(rows))
}

#[cfg(any(test, feature = "test-support"))]
pub fn measured_prepared_payload_bytes_for_test(
    conn: &Connection,
    prepared: &PreparedParsedBlob,
) -> Result<usize> {
    Ok(super::tests::measured_persisted_payload_bytes(
        conn,
        unseal_blob_ref(prepared)?,
    ))
}
#[cfg(any(test, feature = "test-support"))]
impl AnalyzerStore {
    pub fn stored_blob_cascade_costs(
        &self,
        conn: &Connection,
        prepared: &[PreparedParsedBlob],
    ) -> Result<Vec<StoredCascadeCost>> {
        let rows = prepared
            .iter()
            .map(unseal_blob_ref)
            .collect::<Result<Vec<_>>>()?;
        stored_blob_cascade_costs_conn(conn, &rows, || {
            self.replacement_cost_lookup_queries
                .fetch_add(1, Ordering::SeqCst);
        })
        .map(|costs| costs.into_iter().map(|cost| cost.cascade).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn metadata() -> PreparedPublicationMetadata {
        PreparedPublicationMetadata {
            key: BlobKey::unvaried(Oid::zero(), "rust"),
            generation: GenerationId::BOOTSTRAP,
            state: Arc::new(super::super::roundtrip_unit_properties::empty_state()),
            logical_rows: 0,
            payload_bytes: 0,
            mutation_logical_rows: 0,
            mutation_payload_bytes: 0,
            fragment_count: 1,
        }
    }
    fn foreign() -> PreparedParsedBlob {
        PreparedParsedBlob::from_store_payload(Box::new(()), metadata(), &BUILDERS)
    }

    #[test]
    #[hardwon(
        "#15556: opaque handles can originate in another implementation and must fail closed without panicking"
    )]
    fn prepared_foreign_handles_return_corrupt_at_every_recovery_boundary() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let limits = PersistBatchTargets::PRODUCTION;
        let cancellation = CancellationToken::default();
        assert!(
            store
                .persist_prepared_blobs(vec![foreign()], limits)
                .unwrap_err()
                .is_corrupt()
        );
        assert!(
            store
                .persist_prepared_blobs_with_cancellation(vec![foreign()], &cancellation, limits)
                .unwrap_err()
                .is_corrupt()
        );
        assert!(
            store
                .ensure_prepared_resolution_epochs(&[foreign()])
                .unwrap_err()
                .is_corrupt()
        );
        assert!(
            store
                .repair_prepared_blob(foreign())
                .unwrap_err()
                .is_corrupt()
        );
        let owner = WorkspaceSnapshotId {
            workspace_id: WorkspaceId::for_session(),
            lang: "rust".into(),
            generation: GenerationId::BOOTSTRAP,
            revision: 0,
        };
        assert!(
            store
                .publish_selected_parsed_content(&owner, "lib.rs", foreign(), &cancellation)
                .unwrap_err()
                .is_corrupt()
        );
        let publication =
            PreparedAnalysisPublication::from_store_payload(Box::new(foreign()), metadata());
        assert!(
            store
                .persist_prepared_analysis_publications_with_cancellation(
                    vec![publication],
                    &cancellation,
                    limits
                )
                .unwrap_err()
                .is_corrupt()
        );
        assert!(
            foreign()
                .with_condition_symbols(Vec::new())
                .unwrap_err()
                .is_corrupt()
        );
        let scan = CSharpUndecidedScan {
            oid: Oid::zero(),
            variant: ParseVariant::Empty,
            chains: Vec::new(),
        };
        assert!(
            foreign()
                .with_undecided_scan(scan)
                .unwrap_err()
                .is_corrupt()
        );
        assert!(
            foreign()
                .preserve_source_publications(&[])
                .unwrap_err()
                .is_corrupt()
        );
    }

    #[test]
    #[hardwon(
        "#15556: a public source witness with a stale generation must not panic before writer validation"
    )]
    fn prepared_source_witness_generation_mismatch_is_stale() {
        for language in ["java", "kotlin"] {
            let mut rows = super::super::tests::empty_publication(Oid::zero(), "java");
            rows.additional.push(super::super::tests::empty_publication(
                Oid::zero(),
                "kotlin",
            ));
            let witness = SourcePublicationWitness::new(
                BlobKey::unvaried(Oid::zero(), language),
                GenerationId(GenerationId::BOOTSTRAP.0 + 1),
                1,
                1,
                Vec::new(),
            );
            let error = seal(rows)
                .preserve_source_publications(&[witness])
                .unwrap_err();
            assert!(error.is_stale_resolution(), "{language}: {error:?}");
        }
    }

    #[test]
    #[hardwon(
        "#15556: mutable opaque recovery left cached key and row accounting behind the payload"
    )]
    fn prepared_test_mutations_reseal_key_rows_and_fragment_metadata() {
        let handle = seal(super::super::tests::empty_publication(Oid::zero(), "java"));
        let original_rows = handle.logical_rows();
        let handle = inject_invalid_prepared_range_for_test(handle).unwrap();
        assert_eq!(handle.logical_rows(), original_rows + 1);
        assert_eq!(
            handle.logical_rows(),
            handle
                .store_payload::<PreparedParsedBlobRows>()
                .unwrap()
                .logical_rows()
        );
        let new_oid = Oid::from_bytes(&[1; 20]).unwrap();
        let handle = mutate_prepared_blob_for_test(handle, |rows| {
            rows.key.oid = new_oid;
            rows.logical_rows += 2;
            rows.additional
                .push(super::super::tests::empty_publication(new_oid, "kotlin"));
        })
        .unwrap();
        assert_eq!(handle.key(), &BlobKey::unvaried(new_oid, "java"));
        assert_eq!(handle.logical_rows(), original_rows + 3);
        assert_eq!(handle.fragment_count(), 2);
        let rows = handle.store_payload::<PreparedParsedBlobRows>().unwrap();
        assert_eq!(handle.key(), &rows.key);
        assert_eq!(handle.logical_rows(), rows.logical_rows());
        assert_eq!(handle.fragment_count(), rows.fragment_count());
        assert!(
            inject_invalid_prepared_range_for_test(foreign())
                .unwrap_err()
                .is_corrupt()
        );
    }

    #[test]
    #[hardwon(
        "#15556: independently supplied metadata could corrupt accounting and outcome correlation despite a valid payload type"
    )]
    fn prepared_tampered_metadata_is_corrupt_at_recovery_boundaries() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let cancellation = CancellationToken::default();
        let limits = PersistBatchTargets::PRODUCTION;
        let owner = WorkspaceSnapshotId {
            workspace_id: WorkspaceId::for_session(),
            lang: "java".into(),
            generation: GenerationId::BOOTSTRAP,
            revision: 0,
        };
        let rows = super::super::tests::empty_publication(Oid::zero(), "java");
        unseal_blob(seal(rows)).unwrap();
        let publication = super::super::tests::empty_publication(Oid::zero(), "java")
            .preserve_source_publications(&[])
            .unwrap();
        unseal_publication(seal_publication(publication)).unwrap();

        let mutations: [fn(&mut PreparedPublicationMetadata); 2] = [
            |metadata| metadata.key.oid = Oid::from_bytes(&[1; 20]).unwrap(),
            |metadata| metadata.payload_bytes += 1,
        ];
        for tamper in mutations {
            let blob = |language| {
                let rows = super::super::tests::empty_publication(Oid::zero(), language);
                let mut metadata = blob_metadata(&rows);
                tamper(&mut metadata);
                PreparedParsedBlob::from_store_payload(Box::new(rows), metadata, &BUILDERS)
            };
            let publication = || {
                let rows = super::super::tests::empty_publication(Oid::zero(), "java")
                    .preserve_source_publications(&[])
                    .unwrap();
                let mut metadata = publication_metadata(&rows);
                tamper(&mut metadata);
                PreparedAnalysisPublication::from_store_payload(Box::new(rows), metadata)
            };
            assert!(
                store
                    .persist_prepared_blobs(vec![blob("java")], limits)
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                store
                    .persist_prepared_blobs_with_cancellation(
                        vec![blob("java")],
                        &cancellation,
                        limits
                    )
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                store
                    .ensure_prepared_resolution_epochs(&[blob("java")])
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                store
                    .repair_prepared_blob(blob("java"))
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                store
                    .publish_selected_parsed_content(
                        &owner,
                        "Example.java",
                        blob("java"),
                        &cancellation
                    )
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                store
                    .persist_prepared_analysis_publications_with_cancellation(
                        vec![publication()],
                        &cancellation,
                        limits
                    )
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                blob("csharp")
                    .with_condition_symbols(Vec::new())
                    .unwrap_err()
                    .is_corrupt()
            );
            let scan = CSharpUndecidedScan {
                oid: Oid::zero(),
                variant: ParseVariant::Empty,
                chains: Vec::new(),
            };
            assert!(
                blob("csharp")
                    .with_undecided_scan(scan)
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                blob("java")
                    .preserve_source_publications(&[])
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                inject_invalid_prepared_range_for_test(blob("java"))
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                mutate_prepared_blob_for_test(blob("java"), |_| {})
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                set_prepared_variant_for_test(blob("java"), ParseVariant::Empty)
                    .unwrap_err()
                    .is_corrupt()
            );
        }
    }
}
