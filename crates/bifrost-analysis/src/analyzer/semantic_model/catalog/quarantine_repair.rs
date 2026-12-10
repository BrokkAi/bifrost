use super::*;
use crate::analyzer::semantic_model::artifact::CompiledShardArtifact;

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineRepairStatus {
    Restorable,
    Restored,
    ContentDefect,
    Unresolved,
}

#[derive(Debug, serde::Serialize)]
pub struct QuarantineRepairOutcome {
    pub manifest_digest: String,
    pub status: QuarantineRepairStatus,
    pub detail: String,
}

// An epoch witnesses all catalog metadata, including object links and producer
// provenance. The audit id also protects against a new quarantine verdict.
struct QuarantinedPublication {
    manifest_digest: String,
    object_digest: String,
    audit_id: Option<i64>,
    mutation_epoch: u64,
}

struct ValidatedQuarantinedPublication {
    pack: ValidatedPack,
    objects: Vec<RepairObjectWitness>,
}

struct RepairObjectWitness {
    relative_path: String,
    digest: String,
    identity: brokk_bifrost_core::content_digest::FileIdentity,
}

impl SemanticPackCatalog {
    /// Fully validate quarantines without changing catalog state or certificates.
    /// Hosts should open the catalog ReadOnly for this operation.
    pub fn inspect_quarantine(&self) -> Result<Vec<QuarantineRepairOutcome>, CatalogError> {
        self.quarantined_digests()?
            .into_iter()
            .map(|digest| {
                let result = (|| {
                    let witness = self.quarantined_publication(&digest)?;
                    self.inspect_quarantined_publication(&witness)
                })();
                Ok(repair_outcome(
                    digest,
                    result,
                    QuarantineRepairStatus::Restorable,
                ))
            })
            .collect()
    }

    fn inspect_quarantined_publication(
        &self,
        witness: &QuarantinedPublication,
    ) -> Result<(), CatalogError> {
        let result = self.validate_quarantined_publication(witness);
        self.finish_quarantined_validation(witness, result)
            .map(|_| ())
    }

    fn finish_quarantined_validation(
        &self,
        witness: &QuarantinedPublication,
        result: Result<ValidatedQuarantinedPublication, CatalogError>,
    ) -> Result<ValidatedQuarantinedPublication, CatalogError> {
        // Failed byte validation can outlive its publication too. Never report
        // an old content verdict against an already replaced quarantine.
        let connection = self.connection.lock().expect("catalog mutex poisoned");
        require_unchanged_publication_on(&connection, witness)?;
        if let Ok(publication) = &result {
            self.require_unchanged_repair_objects(publication)?;
        }
        result
    }

    fn require_unchanged_repair_objects(
        &self,
        publication: &ValidatedQuarantinedPublication,
    ) -> Result<(), CatalogError> {
        for object in &publication.objects {
            let path =
                storage::validate_object_path(&self.root, &object.relative_path, &object.digest)?;
            let current = brokk_bifrost_core::content_digest::artifact_change_identity(&path)
                .map_err(|error| CatalogError::io("recheck verified repair object", error))?;
            if current.as_ref() != Some(&object.identity) {
                return Err(CatalogError::Integrity(
                    "repair object changed after validation; retry full validation".into(),
                ));
            }
        }
        Ok(())
    }

    /// Repair only exact publications that pass current, complete validation.
    /// Each pack commits independently; retrying preserves historical audit rows.
    pub fn repair_quarantine(&self) -> Result<Vec<QuarantineRepairOutcome>, CatalogError> {
        self.require_writable()?;
        self.quarantined_digests()?
            .into_iter()
            .map(|digest| {
                let result = (|| {
                    let witness = self.quarantined_publication(&digest)?;
                    let result = self.validate_quarantined_publication(&witness);
                    let validated = self.finish_quarantined_validation(&witness, result)?;
                    self.restore_quarantined_publication(&witness, &validated)
                })();
                Ok(repair_outcome(
                    digest,
                    result,
                    QuarantineRepairStatus::Restored,
                ))
            })
            .collect()
    }

    fn quarantined_digests(&self) -> Result<Vec<String>, CatalogError> {
        let connection = self.connection.lock().expect("catalog mutex poisoned");
        let mut statement = connection.prepare(
            "SELECT manifest_digest FROM catalog_packs WHERE state='quarantined' ORDER BY manifest_digest"
        ).map_err(|error| CatalogError::sqlite("prepare quarantined pack inspection", error))?;
        statement
            .query_map([], |row| row.get(0))
            .map_err(|error| CatalogError::sqlite("query quarantined packs", error))?
            .map(|row| row.map_err(|error| CatalogError::sqlite("read quarantined pack", error)))
            .collect()
    }

    fn quarantined_publication(
        &self,
        digest: &str,
    ) -> Result<QuarantinedPublication, CatalogError> {
        let connection = self.connection.lock().expect("catalog mutex poisoned");
        connection.query_row(
            "SELECT manifest_object_digest,
                    (SELECT max(id) FROM catalog_quarantine WHERE manifest_digest=p.manifest_digest),
                    (SELECT mutation_epoch FROM catalog_semantic_state WHERE singleton=1)
             FROM catalog_packs p WHERE manifest_digest=?1 AND state='quarantined'",
            [digest], |row| Ok(QuarantinedPublication {
                manifest_digest: digest.to_owned(), object_digest: row.get(0)?,
                audit_id: row.get(1)?, mutation_epoch: row.get(2)?,
            }),
        ).optional().map_err(|error| CatalogError::sqlite("capture quarantined publication", error))?
            .ok_or(CatalogError::Unavailable)
    }

    fn validate_quarantined_publication(
        &self,
        witness: &QuarantinedPublication,
    ) -> Result<ValidatedQuarantinedPublication, CatalogError> {
        if recorded_pack_origin_on(&self.connection.lock().expect("catalog mutex poisoned"), &witness.manifest_digest)? ==
            brokk_bifrost_semantic_model::analyzer::semantic_model::model::SemanticPackOrigin::Generated {
            return Err(CatalogError::Integrity(
                "generated quarantine requires regeneration with current producer input evidence; not restorable".into()));
        }
        let mut objects = Vec::new();
        let pack =
            self.read_publication_objects(&witness.manifest_digest, |path, digest, size| {
                let (bytes, identity) = storage::read_for_repair(&self.root, path, digest, size)?;
                objects.push(RepairObjectWitness {
                    relative_path: path.to_owned(),
                    digest: digest.to_owned(),
                    identity,
                });
                Ok(bytes)
            })?;
        let validated = ValidatedQuarantinedPublication { pack, objects };
        let connection = self.connection.lock().expect("catalog mutex poisoned");
        for shard in &validated.pack.shards {
            check_catalog_shard_origin(
                brokk_bifrost_semantic_model::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
                &shard.decoded,
            )?;
            require_usable_semantic_marker_on(
                &connection,
                &validated.pack.manifest,
                &shard.decoded,
            )?;
        }
        Ok(validated)
    }

    /// Read every linked object and validate complete bytes without memo or
    /// certificate reuse. Both repair and a marked generated load need proof
    /// of the whole publication, rather than a single lazily selected shard.
    pub(super) fn read_validated_publication(
        &self,
        digest: &str,
    ) -> Result<ValidatedPack, CatalogError> {
        self.read_publication_objects(digest, |path, stored_digest, size| {
            storage::read(&self.root, path, stored_digest, size)
        })
    }

    fn read_publication_objects(
        &self,
        digest: &str,
        mut read: impl FnMut(&str, &str, u64) -> Result<Vec<u8>, CatalogError>,
    ) -> Result<ValidatedPack, CatalogError> {
        let mut connection = self.connection.lock().expect("catalog mutex poisoned");
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|error| CatalogError::sqlite("begin full publication verification", error))?;
        self.object_reads.fetch_add(1, Ordering::Relaxed);
        let (path, stored_digest, size) = bounded_publication_manifest_object_on(
            &transaction,
            digest,
            &self.options.decode_limits,
        )?;
        let manifest_bytes = read(&path, &stored_digest, size).map_err(|error| match error {
            // A corrupt file may belong to an entirely different object named
            // by a damaged link. Preserve its cause, but not proof authority
            // against this requested publication before logical binding.
            CatalogError::ContentDefect(defect) => CatalogError::Decode(defect.into_source()),
            other => other,
        })?;
        // Object hashing alone does not bind this object to the requested
        // publication: a damaged catalog link may name a raw shard or another
        // manifest. Until complete decode establishes the expected identity,
        // decode/schema failures are operational, never content verdicts.
        let manifest = decode_manifest(&manifest_bytes, &self.options.decode_limits)
            .map_err(CatalogError::Decode)?;
        if manifest.content_sha256 != digest {
            return Err(CatalogError::Integrity(
                "stored manifest key differs from verified content".into(),
            ));
        }
        check_stored_publication_budget(&manifest, &self.options.decode_limits)?;
        require_exact_shard_publication_on(&transaction, &manifest)?;
        let mut shards = Vec::new();
        for descriptor in &manifest.shards {
            let (path, size) = transaction
                .query_row(
                    "SELECT relative_path,stored_size FROM catalog_objects WHERE stored_digest=?1",
                    [&descriptor.stored_sha256],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?)),
                )
                .map_err(|error| CatalogError::sqlite("read full publication object", error))?;
            if size != descriptor.stored_size {
                return Err(CatalogError::Integrity(
                    "stored shard size differs from its manifest".into(),
                ));
            }
            self.object_reads.fetch_add(1, Ordering::Relaxed);
            let bytes = read(&path, &descriptor.stored_sha256, size)?;
            shards.push(CompiledShardArtifact {
                descriptor: descriptor.clone(),
                bytes,
            });
        }
        transaction
            .commit()
            .map_err(|error| CatalogError::sqlite("release full publication snapshot", error))?;
        drop(connection);
        // validate_pack retains one additional stored-byte copy. Both copies
        // are bounded by the same cumulative pack cap above.
        validate_pack(
            &CompiledSemanticModelPack {
                manifest,
                manifest_bytes,
                shards,
            },
            &self.options.decode_limits,
        )
    }

    fn restore_quarantined_publication(
        &self,
        witness: &QuarantinedPublication,
        publication: &ValidatedQuarantinedPublication,
    ) -> Result<(), CatalogError> {
        let validated = &publication.pack;
        let mut rejected = self
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned");
        let mut connection = self.connection.lock().expect("catalog mutex poisoned");
        self.begin_publication_mutation(&connection)?;
        let transaction = self.begin_content_write(
            &mut connection,
            "begin quarantine repair",
            CatalogError::sqlite,
        )?;
        require_unchanged_publication_on(&transaction, witness)?;
        self.require_unchanged_repair_objects(publication)?;
        // Active runtime readers retain these integer identities. A different
        // shard set cannot be repaired in place, even if its bytes validate.
        require_exact_shard_publication_on(&transaction, &validated.manifest)?;
        let hidden_ids = pack_hidden_ids(validated);
        for shard in &validated.shards {
            require_usable_semantic_marker_on(&transaction, &validated.manifest, &shard.decoded)?;
            let certificate = shard_certificate(
                &transaction,
                &validated.manifest,
                &shard.descriptor.shard_id,
            )?;
            let correct_certificate = certificate.is_some_and(|(text, depth)| {
                usize::try_from(text).ok() == Some(shard.census.max_text_bytes)
                    && usize::try_from(depth).ok() == Some(shard.census.max_depth)
            });
            if !correct_certificate {
                transaction.execute("DELETE FROM catalog_shard_validations WHERE manifest_digest=?1 AND shard_id=?2 AND validation_version=?3",
                    params![witness.manifest_digest, shard.descriptor.shard_id, SHARD_VALIDATION_VERSION])
                    .map_err(|error| CatalogError::sqlite("replace repaired shard certificate", error))?;
                record_shard_validation(
                    &transaction,
                    &witness.manifest_digest,
                    &shard.descriptor.shard_id,
                    shard.census,
                )?;
            }
            // The shared publisher preserves a current marker/key and only
            // creates semantic rows when the marker is absent.
            rows::publish_semantic_rows_with_hidden_ids(
                &transaction,
                &validated.manifest,
                &shard.decoded,
                &hidden_ids,
            )?;
            if !selectors_match_on(
                &transaction,
                &witness.manifest_digest,
                &shard.descriptor.shard_id,
                &shard.selectors,
            )? {
                insert_selectors(
                    &transaction,
                    &witness.manifest_digest,
                    &shard.descriptor.shard_id,
                    &shard.selectors,
                )?;
            }
            let mut expected = shard.descriptor.routing_keys.clone();
            expected.sort();
            let mut statement = transaction.prepare("SELECT routing_key FROM catalog_routing_keys WHERE manifest_digest=?1 AND shard_id=?2 ORDER BY routing_key")
                .map_err(|error| CatalogError::sqlite("inspect repaired routing keys", error))?;
            let actual = statement
                .query_map(
                    params![witness.manifest_digest, shard.descriptor.shard_id],
                    |row| row.get::<_, String>(0),
                )
                .map_err(|error| CatalogError::sqlite("query repaired routing keys", error))?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|error| CatalogError::sqlite("read repaired routing keys", error))?;
            if actual != expected {
                insert_routing_keys(
                    &transaction,
                    &witness.manifest_digest,
                    &shard.descriptor.shard_id,
                    &shard.descriptor.routing_keys,
                )?;
            }
        }
        let now = crate::cache_db::now_unix_seconds();
        insert_manifest(
            &transaction,
            &validated.manifest,
            &witness.object_digest,
            now,
        )?;
        transaction.execute(
            "INSERT INTO catalog_quarantine(manifest_digest,reason,detail,detected_at) VALUES(?1,'content_reverified','Full current validation restored verified state',?2)",
            params![witness.manifest_digest, now],
        ).map_err(|error| CatalogError::sqlite("audit quarantine recovery", error))?;
        transaction.commit("commit quarantine repair")?;
        rejected.remove(&witness.manifest_digest);
        self.record_mutation();
        Ok(())
    }
}

pub(super) fn require_exact_shard_publication_on(
    connection: &Connection,
    manifest: &CompiledPackManifest,
) -> Result<(), CatalogError> {
    let count: usize = connection
        .query_row(
            "SELECT count(*) FROM catalog_pack_shards WHERE manifest_digest=?1",
            [&manifest.content_sha256],
            |row| row.get(0),
        )
        .map_err(|error| CatalogError::sqlite("count repair publication shards", error))?;
    if count != manifest.shards.len() {
        return Err(CatalogError::Integrity(
            "repair requires the exact existing shard set; integer identities cannot be replaced"
                .into(),
        ));
    }
    for (ordinal, descriptor) in manifest.shards.iter().enumerate() {
        let descriptor_json = serde_json::to_vec(descriptor)
            .map_err(|error| CatalogError::Integrity(error.to_string()))?;
        let path = storage::relative_object_path(&descriptor.stored_sha256);
        let matches: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM catalog_pack_shards s JOIN catalog_objects o ON o.stored_digest=s.stored_digest
             WHERE s.manifest_digest=?1 AND s.shard_id=?2 AND s.ordinal=?3 AND s.payload_kind=?4
               AND s.stored_digest=?5 AND s.content_digest=?6 AND s.semantic_digest=?7 AND s.record_count=?8
               AND s.descriptor_json=?9 AND o.relative_path=?10 AND o.stored_size=?11 AND o.raw_size=?12 AND o.encoding=?13)",
            params![manifest.content_sha256, descriptor.shard_id, ordinal, payload_kind_name(descriptor.payload_kind),
                descriptor.stored_sha256, descriptor.content_sha256, descriptor.semantic_sha256, descriptor.record_count,
                descriptor_json, path.to_string_lossy(), descriptor.stored_size, descriptor.raw_size, encoding_name(descriptor.encoding)],
            |row| row.get(0),
        ).map_err(|error| CatalogError::sqlite("compare repair publication identities", error))?;
        if !matches {
            return Err(CatalogError::Integrity(format!(
                "repair shard {:?} differs from its existing publication; refusing to replace its identity",
                descriptor.shard_id
            )));
        }
    }
    Ok(())
}

fn require_usable_semantic_marker_on(
    connection: &Connection,
    manifest: &CompiledPackManifest,
    shard: &crate::analyzer::semantic_model::artifact::CompiledShard,
) -> Result<(), CatalogError> {
    let marker: Option<(i64, i64)> = connection.query_row(
        "SELECT shard_key,index_version FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1 AND shard_id=?2",
        params![manifest.content_sha256, shard.shard_id()], |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(|error| CatalogError::sqlite("inspect repair semantic marker", error))?;
    let Some((key, version)) = marker else {
        return Ok(());
    };
    let mut statement = connection.prepare("SELECT family FROM catalog_semantic_payload_families WHERE shard_key=?1 ORDER BY family")
        .map_err(|error| CatalogError::sqlite("inspect repair semantic families", error))?;
    let actual = statement
        .query_map([key], |row| row.get::<_, String>(0))
        .map_err(|error| CatalogError::sqlite("query repair semantic families", error))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|error| CatalogError::sqlite("read repair semantic families", error))?;
    let mut expected = rows::SemanticPayloadFamily::ALL
        .into_iter()
        .filter(|family| family.is_present(shard))
        .map(|family| family.as_str().to_owned())
        .collect::<Vec<_>>();
    expected.sort();
    if version != 4 || actual != expected {
        // No safe key-preserving rewrite exists for a damaged ready semantic
        // publication. An active reader may still hold this exact integer key.
        return Err(CatalogError::Integrity(format!(
            "repair cannot replace semantic marker {key}: version={version}, families={actual:?}, expected={expected:?}"
        )));
    }
    Ok(())
}

fn selectors_match_on(
    connection: &Connection,
    digest: &str,
    shard: &str,
    selectors: &[ActivationSelector],
) -> Result<bool, CatalogError> {
    let count: usize = connection
        .query_row(
            "SELECT count(*) FROM catalog_selectors WHERE manifest_digest=?1 AND shard_id=?2",
            params![digest, shard],
            |row| row.get(0),
        )
        .map_err(|error| CatalogError::sqlite("count repair selectors", error))?;
    if count != selectors.len() {
        return Ok(false);
    }
    for (ordinal, selector) in selectors.iter().enumerate() {
        let json = serde_json::to_vec(selector)
            .map_err(|error| CatalogError::Integrity(error.to_string()))?;
        let matches: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM catalog_selectors WHERE manifest_digest=?1 AND shard_id=?2 AND selector_ordinal=?3
             AND package_name IS ?4 AND package_version IS ?5 AND module_name IS ?6 AND module_version IS ?7
             AND toolchain_name IS ?8 AND toolchain_version IS ?9 AND artifact_sha256 IS ?10
             AND production_input_digest IS ?11 AND selector_json=?12)",
            params![digest, shard, ordinal, selector.package.as_ref().map(|v| v.name.as_str()), selector.package.as_ref().and_then(|v| v.version.as_deref()),
                selector.module.as_ref().map(|v| v.name.as_str()), selector.module.as_ref().and_then(|v| v.version.as_deref()),
                selector.toolchain.as_ref().map(|v| v.name.as_str()), selector.toolchain.as_ref().and_then(|v| v.version.as_deref()),
                selector.artifact_sha256, selector.production_input_digest, json], |row| row.get(0),
        ).map_err(|error| CatalogError::sqlite("compare repair selector", error))?;
        if !matches {
            return Ok(false);
        }
        for (table, column, values) in [
            ("catalog_selector_targets", "target", &selector.targets),
            (
                "catalog_selector_configurations",
                "configuration",
                &selector.configurations,
            ),
        ] {
            let mut statement = connection.prepare(&format!("SELECT {column} FROM {table} WHERE manifest_digest=?1 AND shard_id=?2 AND selector_ordinal=?3 ORDER BY {column}"))
                .map_err(|error| CatalogError::sqlite("inspect repair selector dimensions", error))?;
            let actual = statement
                .query_map(params![digest, shard, ordinal], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(|error| CatalogError::sqlite("query repair selector dimensions", error))?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|error| CatalogError::sqlite("read repair selector dimensions", error))?;
            let mut expected = values.clone();
            expected.sort();
            if actual != expected {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn require_unchanged_publication_on(
    connection: &Connection,
    witness: &QuarantinedPublication,
) -> Result<(), CatalogError> {
    let unchanged: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM catalog_packs p
             WHERE manifest_digest=?1 AND state='quarantined' AND manifest_object_digest=?2
               AND (SELECT max(id) FROM catalog_quarantine WHERE manifest_digest=?1) IS ?3
               AND (SELECT mutation_epoch FROM catalog_semantic_state WHERE singleton=1)=?4)",
            params![
                witness.manifest_digest,
                witness.object_digest,
                witness.audit_id,
                witness.mutation_epoch
            ],
            |row| row.get(0),
        )
        .map_err(|error| CatalogError::sqlite("compare quarantined publication", error))?;
    if !unchanged {
        return Err(CatalogError::Integrity(
            "quarantined publication changed during validation; retry".into(),
        ));
    }
    Ok(())
}

fn repair_outcome(
    manifest_digest: String,
    result: Result<(), CatalogError>,
    success: QuarantineRepairStatus,
) -> QuarantineRepairOutcome {
    let (status, detail) = match result {
        Ok(()) => (success, "Full current validation succeeded".to_owned()),
        Err(CatalogError::ContentDefect(defect)) => (
            QuarantineRepairStatus::ContentDefect,
            format!("{defect}\n{QUARANTINE_RECOVERY_HINT}"),
        ),
        Err(error) => (QuarantineRepairStatus::Unresolved, error.to_string()),
    };
    QuarantineRepairOutcome {
        manifest_digest,
        status,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#14415: repair initialized an empty database or recreated a removed catalog")]
    fn repair_open_requires_an_initialized_existing_database() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("catalog");
        let catalog =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        drop(catalog);
        let database = root.join("catalog.db");
        let initialized = std::fs::read(&database).unwrap();
        std::fs::write(&database, []).unwrap();
        assert!(SemanticPackCatalog::open_for_repair(&root, CatalogOptions::default()).is_err());
        assert_eq!(
            std::fs::read(&database).unwrap(),
            Vec::<u8>::new(),
            "empty DB must not be initialized"
        );
        std::fs::write(&database, initialized).unwrap();
        let checked_metadata = std::fs::metadata(&database).unwrap();
        assert!(checked_metadata.is_file());
        std::fs::remove_file(&database).unwrap();
        assert!(SemanticPackCatalog::open_for_repair(&root, CatalogOptions::default()).is_err());
        assert!(
            !database.exists(),
            "a removed DB must not be recreated after preflight"
        );
        assert!(!root.join("catalog.db-wal").exists());
    }

    #[test]
    #[hardwon("#14415: manifest links to raw shards were falsely reported as content defects")]
    fn repair_manifest_misbinding_is_unresolved_until_identity_is_established() {
        use crate::analyzer::semantic_model::artifact::{
            ArtifactEncoding, canonical_json, content_digest, decode_shard,
            manifest_content_digest, manifest_semantic_digest,
        };
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let mut pack = super::super::native_compatibility_catalog_tests::compiled_pack(8);
        let shard = &mut pack.shards[0];
        let decoded =
            decode_shard(&shard.descriptor, &shard.bytes, &DecodeLimits::default()).unwrap();
        shard.bytes = canonical_json(&decoded).unwrap();
        shard.descriptor.encoding = ArtifactEncoding::Raw;
        shard.descriptor.stored_size = shard.bytes.len() as u64;
        shard.descriptor.stored_sha256 = content_digest(&shard.bytes);
        pack.manifest.shards[0] = shard.descriptor.clone();
        pack.manifest.semantic_sha256 = manifest_semantic_digest(&pack.manifest).unwrap();
        pack.manifest.content_sha256 = manifest_content_digest(&pack.manifest).unwrap();
        pack.manifest_bytes = canonical_json(&pack.manifest).unwrap();
        let other = super::super::native_compatibility_catalog_tests::compiled_pack(9);
        let source = DurablePackSource {
            kind: DurablePackSourceKind::Installed,
            source_id: "manifest-binding".into(),
        };
        catalog.install(&pack, &source).unwrap();
        catalog.install(&other, &source).unwrap();
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE catalog_packs SET state='quarantined' WHERE manifest_digest=?1",
                [&pack.manifest.content_sha256],
            )
            .unwrap();
        for wrong_link in [
            &pack.shards[0].descriptor.stored_sha256,
            &content_digest(&other.manifest_bytes),
        ] {
            catalog
                .connection
                .lock()
                .unwrap()
                .execute(
                    "UPDATE catalog_packs SET manifest_object_digest=?2 WHERE manifest_digest=?1",
                    params![pack.manifest.content_sha256, wrong_link],
                )
                .unwrap();
            for outcome in [
                catalog.inspect_quarantine().unwrap(),
                catalog.repair_quarantine().unwrap(),
            ] {
                assert_eq!(outcome.len(), 1);
                assert!(
                    matches!(outcome[0].status, QuarantineRepairStatus::Unresolved),
                    "{outcome:?}"
                );
            }
            let wrong_path = catalog
                .root()
                .join(storage::relative_object_path(wrong_link));
            let original = std::fs::read(&wrong_path).unwrap();
            let mut corrupted = original.clone();
            corrupted[0] ^= 1;
            std::fs::write(&wrong_path, corrupted).unwrap();
            assert!(matches!(
                catalog.read_validated_publication(&pack.manifest.content_sha256),
                Err(CatalogError::Decode(
                    crate::analyzer::semantic_model::artifact::ArtifactError::DigestMismatch(_)
                ))
            ));
            for outcome in [
                catalog.inspect_quarantine().unwrap(),
                catalog.repair_quarantine().unwrap(),
            ] {
                assert!(
                    matches!(outcome[0].status, QuarantineRepairStatus::Unresolved),
                    "{outcome:?}"
                );
                assert!(outcome[0].detail.contains("digest mismatch"), "{outcome:?}");
            }
            std::fs::write(&wrong_path, original).unwrap();
            let state: String = catalog
                .connection
                .lock()
                .unwrap()
                .query_row(
                    "SELECT state FROM catalog_packs WHERE manifest_digest=?1",
                    [&pack.manifest.content_sha256],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(state, "quarantined");
        }
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE catalog_packs SET manifest_object_digest=?2 WHERE manifest_digest=?1",
                params![
                    pack.manifest.content_sha256,
                    content_digest(&pack.manifest_bytes)
                ],
            )
            .unwrap();
        let outcome = catalog.repair_quarantine().unwrap();
        assert!(
            matches!(outcome[0].status, QuarantineRepairStatus::Restored),
            "{outcome:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14415: quarantine repair replaced integer shard identities held by active runtime readers"
    )]
    fn repair_preserves_active_shard_keys_and_refuses_different_publications() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let pack = super::super::native_compatibility_catalog_tests::compiled_pack(8);
        let source = DurablePackSource {
            kind: DurablePackSourceKind::Installed,
            source_id: "active-repair".into(),
        };
        catalog.install(&pack, &source).unwrap();
        let (runtime, identities) = catalog
            .runtime_source_reader_with_shard_keys(std::iter::once((
                pack.manifest.content_sha256.as_str(),
                pack.shards[0].descriptor.shard_id.as_str(),
                CatalogPackSourceKind::Installed,
            )))
            .unwrap();
        let key = identities[0].shard_key;
        let before: i64 = runtime
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM active_catalog_declaration_types",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(before > 0);
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE catalog_packs SET state='quarantined' WHERE manifest_digest=?1",
                [&pack.manifest.content_sha256],
            )
            .unwrap();
        let other = super::super::native_compatibility_catalog_tests::compiled_pack(9);
        catalog.install(&other, &source).unwrap();
        let outcome = catalog.repair_quarantine().unwrap();
        assert!(matches!(
            outcome[0].status,
            QuarantineRepairStatus::Restored
        ));
        let after_key: i64 = catalog.connection.lock().unwrap().query_row("SELECT shard_key FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1 AND shard_id=?2", params![pack.manifest.content_sha256, pack.shards[0].descriptor.shard_id], |row| row.get(0)).unwrap();
        assert_eq!(key, after_key);
        let after: i64 = runtime
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM active_catalog_declaration_types",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(after, before);
        for damage in ["shard-set", "semantic-marker"] {
            {
                let connection = catalog.connection.lock().unwrap();
                connection
                    .execute(
                        "UPDATE catalog_packs SET state='quarantined' WHERE manifest_digest=?1",
                        [&pack.manifest.content_sha256],
                    )
                    .unwrap();
                connection
                    .execute(
                        "UPDATE catalog_pack_shards SET content_digest=?2 WHERE manifest_digest=?1",
                        params![
                            pack.manifest.content_sha256,
                            if damage == "shard-set" {
                                "0".repeat(64)
                            } else {
                                pack.shards[0].descriptor.content_sha256.clone()
                            }
                        ],
                    )
                    .unwrap();
                if damage == "semantic-marker" {
                    connection.execute("INSERT INTO catalog_semantic_payload_families(shard_key,family) VALUES(?1,'callable_values')", [key]).unwrap();
                }
            }
            let epoch = semantic_mutation_epoch(&catalog.connection.lock().unwrap()).unwrap();
            let outcomes = catalog.repair_quarantine().unwrap();
            assert!(
                matches!(outcomes[0].status, QuarantineRepairStatus::Unresolved),
                "{outcomes:?}"
            );
            assert_eq!(
                semantic_mutation_epoch(&catalog.connection.lock().unwrap()).unwrap(),
                epoch
            );
            let current: i64 = catalog.connection.lock().unwrap().query_row("SELECT shard_key FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1", [&pack.manifest.content_sha256], |row| row.get(0)).unwrap();
            assert_eq!(current, key);
        }
    }

    #[test]
    #[hardwon("#14415: valid packs wrongly quarantined by operational errors had no recovery")]
    fn quarantine_repair_revalidates_content_and_dry_run_writes_nothing() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let packs =
            [8, 9, 10, 11].map(super::super::native_compatibility_catalog_tests::compiled_pack);
        for pack in &packs {
            catalog
                .install(
                    pack,
                    &DurablePackSource {
                        kind: DurablePackSourceKind::Installed,
                        source_id: "quarantine-repair-fixture".into(),
                    },
                )
                .unwrap();
        }
        {
            let connection = catalog.connection.lock().unwrap();
            // Historical detail deliberately gives no machine-classifiable
            // reason. Recovery must judge the bytes for every quarantine.
            connection.execute_batch("UPDATE catalog_packs SET state='quarantined';
                INSERT INTO catalog_quarantine(manifest_digest,reason,detail,detected_at)
                SELECT manifest_digest,'legacy unknown','opaque historical failure',1 FROM catalog_packs").unwrap();
        }
        let corrupt = &packs[1];
        let missing = &packs[2];
        let corrupt_path = catalog.root.join(storage::relative_object_path(
            &corrupt.shards[0].descriptor.stored_sha256,
        ));
        let missing_path = catalog.root.join(storage::relative_object_path(
            &missing.shards[0].descriptor.stored_sha256,
        ));
        let mut bytes = std::fs::read(&corrupt_path).unwrap();
        bytes[0] ^= 1;
        std::fs::write(&corrupt_path, bytes).unwrap();
        std::fs::remove_file(&missing_path).unwrap();
        let oversized = &packs[3];
        let oversized_path = catalog.root.join(storage::relative_object_path(
            &oversized.shards[0].descriptor.stored_sha256,
        ));
        std::fs::OpenOptions::new()
            .write(true)
            .open(oversized_path)
            .unwrap()
            .set_len(oversized.shards[0].descriptor.stored_size + 1)
            .unwrap();
        let before_epoch = semantic_mutation_epoch(&catalog.connection.lock().unwrap()).unwrap();
        let readonly = SemanticPackCatalog::open(
            catalog.root(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        let dry_run = readonly.inspect_quarantine().unwrap();
        assert_eq!(dry_run.len(), 4);
        for (pack, expected) in [
            (&packs[0], "restorable"),
            (&packs[1], "content_defect"),
            (&packs[2], "unresolved"),
            (&packs[3], "unresolved"),
        ] {
            let outcome = dry_run
                .iter()
                .find(|outcome| outcome.manifest_digest == pack.manifest.content_sha256)
                .unwrap();
            assert_eq!(serde_json::to_value(&outcome.status).unwrap(), expected);
        }
        assert!(matches!(
            readonly.repair_quarantine(),
            Err(CatalogError::ReadOnly)
        ));
        drop(readonly);
        assert_eq!(
            semantic_mutation_epoch(&catalog.connection.lock().unwrap()).unwrap(),
            before_epoch
        );
        let outcomes = catalog.repair_quarantine().unwrap();
        let success = outcomes
            .iter()
            .find(|outcome| outcome.manifest_digest == packs[0].manifest.content_sha256)
            .unwrap();
        assert!(matches!(success.status, QuarantineRepairStatus::Restored));
        let connection = catalog.connection.lock().unwrap();
        for (pack, state, audits) in [
            (&packs[0], "verified", 2),
            (&packs[1], "quarantined", 1),
            (&packs[2], "quarantined", 1),
            (&packs[3], "quarantined", 1),
        ] {
            let actual: (String, i64) = connection.query_row(
                "SELECT state,(SELECT count(*) FROM catalog_quarantine WHERE manifest_digest=?1) FROM catalog_packs WHERE manifest_digest=?1",
                [&pack.manifest.content_sha256], |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            assert_eq!(actual, (state.to_owned(), audits));
        }
        let activations: i64 = connection
            .query_row("SELECT count(*) FROM catalog_activations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(activations, 0);
        assert!(semantic_mutation_epoch(&connection).unwrap() > before_epoch);
        drop(connection);
        let candidate = CatalogCandidate {
            manifest_digest: packs[0].manifest.content_sha256.clone(),
            shard_id: packs[0].manifest.shards[0].shard_id.clone(),
            descriptor: packs[0].manifest.shards[0].clone(),
            completeness: packs[0].manifest.completeness,
            source_kind: CatalogPackSourceKind::Installed,
            source_id: "quarantine-repair-fixture".into(),
            location: CatalogCandidateLocation::Durable,
            origin: brokk_bifrost_semantic_model::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
        };
        catalog.load(&candidate).unwrap();
        let reopened = SemanticPackCatalog::open(
            catalog.root(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        reopened.load(&candidate).unwrap();
        drop(reopened);
        assert_eq!(catalog.repair_quarantine().unwrap().len(), 3);
        // Validated reinstall remains a recovery path even for bad stored bytes.
        catalog
            .install(
                corrupt,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "quarantine-repair-fixture".into(),
                },
            )
            .unwrap();
    }

    #[test]
    #[hardwon("#14415: dry-run inspection called a superseded quarantined publication restorable")]
    fn quarantine_inspection_and_repair_refuse_a_newer_publication() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let pack = super::super::native_compatibility_catalog_tests::compiled_pack(8);
        let source = DurablePackSource {
            kind: DurablePackSourceKind::Installed,
            source_id: "repair-cas-fixture".into(),
        };
        catalog.install(&pack, &source).unwrap();
        catalog
            .connection
            .lock()
            .unwrap()
            .execute("UPDATE catalog_packs SET state='quarantined'", [])
            .unwrap();
        let witness = catalog
            .quarantined_publication(&pack.manifest.content_sha256)
            .unwrap();
        let validated = catalog.validate_quarantined_publication(&witness).unwrap();
        catalog.install(&pack, &source).unwrap();
        // A later quarantine must survive a reader's delayed successful check.
        catalog
            .connection
            .lock()
            .unwrap()
            .execute_batch(
                "UPDATE catalog_packs SET state='quarantined';
            INSERT INTO catalog_quarantine(manifest_digest,reason,detail,detected_at)
            SELECT manifest_digest,'new verdict','later failure',2 FROM catalog_packs",
            )
            .unwrap();
        let inspection = repair_outcome(
            witness.manifest_digest.clone(),
            catalog.inspect_quarantined_publication(&witness),
            QuarantineRepairStatus::Restorable,
        );
        assert!(matches!(
            inspection.status,
            QuarantineRepairStatus::Unresolved
        ));
        catalog
            .restore_quarantined_publication(&witness, &validated)
            .unwrap_err();
        let state: String = catalog
            .connection
            .lock()
            .unwrap()
            .query_row("SELECT state FROM catalog_packs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(state, "quarantined");
    }
    #[test]
    #[hardwon("#14415: a delayed shard defect was reported against a reinstalled publication")]
    fn failed_repair_verdict_rechecks_the_publication_witness() {
        let root = tempfile::tempdir().unwrap();
        let catalog = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let pack = super::super::native_compatibility_catalog_tests::compiled_pack(8);
        let source = DurablePackSource {
            kind: DurablePackSourceKind::Installed,
            source_id: "failed-verdict-cas".into(),
        };
        catalog.install(&pack, &source).unwrap();
        let other = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        for success in [
            QuarantineRepairStatus::Restorable,
            QuarantineRepairStatus::Restored,
        ] {
            catalog
                .connection
                .lock()
                .unwrap()
                .execute("UPDATE catalog_packs SET state='quarantined'", [])
                .unwrap();
            let witness = catalog
                .quarantined_publication(&pack.manifest.content_sha256)
                .unwrap();
            let shard = &pack.shards[0];
            let path = catalog.root().join(storage::relative_object_path(
                &shard.descriptor.stored_sha256,
            ));
            let mut bytes = shard.bytes.clone();
            bytes[0] ^= 1;
            std::fs::write(&path, bytes).unwrap();
            let failed = catalog.validate_quarantined_publication(&witness);
            assert!(
                matches!(&failed, Err(CatalogError::ContentDefect(_))),
                "{:?}",
                failed.as_ref().err()
            );
            other.install(&pack, &source).unwrap();
            let outcome = repair_outcome(
                witness.manifest_digest.clone(),
                catalog
                    .finish_quarantined_validation(&witness, failed)
                    .map(|_| ()),
                success,
            );
            assert!(
                matches!(outcome.status, QuarantineRepairStatus::Unresolved),
                "{outcome:?}"
            );
            assert_eq!(catalog.accounting().unwrap().quarantined_pack_count, 0);
        }
    }
    #[test]
    #[hardwon("#14415: fixed schema effect caps were misclassified as caller budget refusals")]
    fn fixed_schema_caps_keep_content_defect_authority() {
        use crate::analyzer::semantic_model::artifact::{
            ArtifactError, CompiledPayload, canonical_json, content_digest, decode_shard,
        };
        let pack = crate::analyzer::semantic_model::compiler::compile_source(
            crate::analyzer::semantic_model::source::SourceFormat::Json,
            include_bytes!("../../../../testdata/semantic-model-packs/procedure-summaries-v1.json"),
            &Default::default(),
        )
        .unwrap();
        let original = &pack.shards[0];
        let mut decoded = decode_shard(
            &original.descriptor,
            &original.bytes,
            &DecodeLimits::default(),
        )
        .unwrap();
        let CompiledPayload::ProcedureSummaries { summaries } = &mut decoded.payload else {
            panic!("summary fixture")
        };
        std::sync::Arc::make_mut(&mut summaries[0]).declared_effects = (0..65).map(|index|
            serde_json::from_value(serde_json::json!({"id": format!("fixture.effect{index}"), "timing": "immediate", "certainty": "definite"})).unwrap()
        ).collect();
        let bytes = canonical_json(&decoded).unwrap();
        let mut descriptor = original.descriptor.clone();
        descriptor.encoding = crate::analyzer::semantic_model::artifact::ArtifactEncoding::Raw;
        descriptor.raw_size = bytes.len() as u64;
        descriptor.stored_size = bytes.len() as u64;
        descriptor.content_sha256 = content_digest(&bytes);
        descriptor.stored_sha256 = descriptor.content_sha256.clone();
        let limits = DecodeLimits {
            max_text_bytes: 1024 * 1024,
            max_depth: 1024,
            ..DecodeLimits::default()
        };
        let error = decode_shard(&descriptor, &bytes, &limits).unwrap_err();
        assert!(
            matches!(&error, ArtifactError::SemanticValidation(diagnostics) if diagnostics.iter().any(|diagnostic| diagnostic.code == "limit.summary_declared_effects")),
            "{error:?}"
        );
        assert!(matches!(
            CatalogError::artifact(error),
            CatalogError::ContentDefect(_)
        ));
        let limits = DecodeLimits {
            max_records_per_shard: 0,
            ..DecodeLimits::default()
        };
        let error = decode_shard(&original.descriptor, &original.bytes, &limits).unwrap_err();
        assert!(matches!(
            CatalogError::artifact(error),
            CatalogError::Decode(_)
        ));
    }

    #[test]
    #[hardwon(
        "#14415: repair restored a publication after a verified object was replaced or removed"
    )]
    fn repair_rechecks_immutable_objects_before_preview_and_restore() {
        for manifest_object in [false, true] {
            for missing in [false, true] {
                for preview in [false, true] {
                    let catalog =
                        SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
                    let pack = super::super::native_compatibility_catalog_tests::compiled_pack(8);
                    catalog
                        .install(
                            &pack,
                            &DurablePackSource {
                                kind: DurablePackSourceKind::Installed,
                                source_id: "object-witness".into(),
                            },
                        )
                        .unwrap();
                    catalog
                        .connection
                        .lock()
                        .unwrap()
                        .execute("UPDATE catalog_packs SET state='quarantined'", [])
                        .unwrap();
                    let witness = catalog
                        .quarantined_publication(&pack.manifest.content_sha256)
                        .unwrap();
                    let validated = catalog.validate_quarantined_publication(&witness).unwrap();
                    let digest = if manifest_object {
                        crate::analyzer::semantic_model::artifact::content_digest(
                            &pack.manifest_bytes,
                        )
                    } else {
                        pack.shards[0].descriptor.stored_sha256.clone()
                    };
                    let path = catalog.root().join(storage::relative_object_path(&digest));
                    let bytes = std::fs::read(&path).unwrap();
                    let previous = path.with_extension("previous");
                    std::fs::rename(&path, &previous).unwrap();
                    if !missing {
                        std::fs::write(&path, &bytes).unwrap();
                    }
                    let outcome = repair_outcome(
                        witness.manifest_digest.clone(),
                        if preview {
                            catalog
                                .finish_quarantined_validation(&witness, Ok(validated))
                                .map(|_| ())
                        } else {
                            catalog.restore_quarantined_publication(&witness, &validated)
                        },
                        if preview {
                            QuarantineRepairStatus::Restorable
                        } else {
                            QuarantineRepairStatus::Restored
                        },
                    );
                    assert!(
                        matches!(outcome.status, QuarantineRepairStatus::Unresolved),
                        "{outcome:?}"
                    );
                    assert_eq!(catalog.accounting().unwrap().quarantined_pack_count, 1);
                    let audits: i64 = catalog
                    .connection
                    .lock()
                    .unwrap()
                    .query_row(
                        "SELECT count(*) FROM catalog_quarantine WHERE reason='content_reverified'",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                    assert_eq!(audits, 0);
                    if missing {
                        std::fs::write(&path, bytes).unwrap();
                    }
                    assert!(matches!(
                        catalog.repair_quarantine().unwrap()[0].status,
                        QuarantineRepairStatus::Restored
                    ));
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#14415: writable repair could not recreate a copied catalog's transient lock directory"
    )]
    fn repair_recreates_missing_transient_directories() {
        for legacy in [false, true] {
            let temporary = tempfile::tempdir().unwrap();
            let root = temporary.path().join("source");
            let catalog = SemanticPackCatalog::open(
                &root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let pack = super::super::native_compatibility_catalog_tests::compiled_pack(8);
            catalog
                .install(
                    &pack,
                    &DurablePackSource {
                        kind: DurablePackSourceKind::Installed,
                        source_id: "copied-catalog".into(),
                    },
                )
                .unwrap();
            catalog
                .connection
                .lock()
                .unwrap()
                .execute("UPDATE catalog_packs SET state='quarantined'", [])
                .unwrap();
            if legacy {
                brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::db::restore_version_26_fixture(&catalog.connection.lock().unwrap());
            }
            drop(catalog);
            let copied = temporary.path().join("copied");
            std::fs::rename(root, &copied).unwrap();
            std::fs::remove_dir_all(copied.join("locks")).unwrap();
            if legacy {
                std::fs::remove_dir_all(copied.join("staging")).unwrap();
            } else {
                let readonly = SemanticPackCatalog::open(
                    &copied,
                    CatalogOpenMode::ReadOnly,
                    CatalogOptions::default(),
                )
                .unwrap();
                assert!(matches!(
                    readonly.inspect_quarantine().unwrap()[0].status,
                    QuarantineRepairStatus::Restorable
                ));
                drop(readonly);
            }
            assert!(!copied.join("locks").exists());
            let repair =
                SemanticPackCatalog::open_for_repair(&copied, CatalogOptions::default()).unwrap();
            assert!(copied.join("locks/catalog-initialization.lock").is_file());
            assert!(copied.join("staging").is_dir());
            assert!(matches!(
                repair.repair_quarantine().unwrap()[0].status,
                QuarantineRepairStatus::Restored
            ));
        }
    }
}
