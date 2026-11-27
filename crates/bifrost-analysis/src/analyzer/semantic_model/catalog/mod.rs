use crate::CancellationToken;
use crate::analyzer::canonical_hash::{CanonicalHasher, is_lower_sha256, lower_hex_string};
use crate::analyzer::semantic_model::ActivationSelector;
use crate::analyzer::semantic_model::CompiledPackManifest;
use crate::analyzer::semantic_model::CompiledSemanticModelPack;
use crate::analyzer::semantic_model::CompiledShard;
use crate::analyzer::semantic_model::CompiledShardDescriptor;
use crate::analyzer::semantic_model::Completeness;
use crate::analyzer::semantic_model::DecodeLimits;
use crate::analyzer::semantic_model::ExactArtifact;
use crate::analyzer::semantic_model::GoPinnedPackage;
#[cfg(test)]
use crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION;
use crate::analyzer::semantic_model::decode_manifest;
use crate::analyzer::semantic_model::validate_manifest_inventory;
use crate::analyzer::store::{
    AnalyzerStore, SemanticPackActivationSourceKind, SemanticPackActiveReference,
    SemanticPackActiveSet,
};
use brokk_bifrost_semantic::analyzer::semantic_model::catalog::rows;
pub use brokk_bifrost_semantic::analyzer::semantic_model::catalog::*;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use std::collections::{BTreeMap, HashMap, HashSet};

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use std::time::Instant;
use tempfile::TempDir;
use uuid::Uuid;
mod default_upgrade;
mod pinned_reader;
mod quarantine_repair;
pub use quarantine_repair::{QuarantineRepairOutcome, QuarantineRepairStatus};
// Full recovery and transfer retain stored bytes until validation completes.
// Bound that aggregate by the existing pack budget as well as inflated bytes.
fn check_stored_publication_budget(
    manifest: &CompiledPackManifest,
    limits: &DecodeLimits,
) -> Result<(), CatalogError> {
    manifest
        .shards
        .iter()
        .try_fold(0_u64, |total, descriptor| {
            total.checked_add(descriptor.stored_size)
        })
        .filter(|total| *total <= limits.max_total_raw_bytes)
        .ok_or_else(|| {
            CatalogError::artifact(
                crate::analyzer::semantic_model::artifact::ArtifactError::LimitExceeded(
                    "total stored byte limit",
                ),
            )
        })?;
    Ok(())
}

fn bounded_publication_manifest_object_on(
    connection: &Connection,
    digest: &str,
    limits: &DecodeLimits,
) -> Result<(String, String, u64), CatalogError> {
    let (path, stored_digest, size): (String, String, u64) = connection
        .query_row(
            "SELECT o.relative_path, o.stored_digest, o.stored_size
             FROM catalog_packs p JOIN catalog_objects o
             ON o.stored_digest=p.manifest_object_digest WHERE p.manifest_digest=?1",
            [digest],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|error| CatalogError::sqlite("check recovery manifest budget", error))?
        .ok_or(CatalogError::Unavailable)?;
    if size > limits.max_manifest_bytes as u64 {
        return Err(CatalogError::artifact(
            crate::analyzer::semantic_model::artifact::ArtifactError::LimitExceeded(
                "manifest byte limit",
            ),
        ));
    }
    Ok((path, stored_digest, size))
}

fn read_bounded_publication_manifest_on(
    root: &Path,
    connection: &Connection,
    digest: &str,
    limits: &DecodeLimits,
) -> Result<Vec<u8>, CatalogError> {
    let (path, stored_digest, size) =
        bounded_publication_manifest_object_on(connection, digest, limits)?;
    storage::read(root, &path, &stored_digest, size)
}

const GENERATED_SOURCE_IDENTITY_LOOKUP: &str = "SELECT gp.production_digest, gp.input_digest
                 FROM catalog_generated_source_identities AS ident
                 JOIN catalog_generated_productions AS gp
                   ON gp.production_digest = ident.production_digest
                 WHERE ident.source_identity = ?1
                   AND ident.producer_name = ?2
                   AND ident.producer_version = ?3
                   AND ident.schema_version = ?4
                   AND ident.generated_cache_version = ?5
                   AND gp.producer_name = ident.producer_name
                   AND gp.producer_version = ident.producer_version
                   AND gp.schema_version = ident.schema_version";
pub use pinned_reader::{
    ExpectedCatalogEntry, PinnedCatalogReader, PinnedCatalogRow, PinnedCatalogStatus,
    PinnedReaderError,
};
// Both GC phases must protect every installed pack file.
const OBJECT_LINKED: &str = "EXISTS(SELECT 1 FROM catalog_pack_shards AS shards
    WHERE shards.stored_digest = objects.stored_digest
    UNION ALL SELECT 1 FROM catalog_packs AS packs
    WHERE packs.manifest_object_digest = objects.stored_digest)";
/// Open the generated default catalog after applying the shared cache
/// directory's creation and Git-ignore contract.
pub fn open_default_semantic_pack_catalog(
    workspace_root: &Path,
    options: CatalogOptions,
) -> Result<SemanticPackCatalog, CatalogError> {
    let catalog_root = default_semantic_pack_catalog_root(workspace_root);
    let cache_dir = crate::cache_db::prepare_cache_dir(
        catalog_root
            .parent()
            .expect("the default semantic-pack catalog has a cache parent"),
    );
    let cache_dir = match cache_dir {
        Ok(root) => root,
        Err(error) => {
            return default_upgrade::deferred_catalog(
                options,
                "default cache root",
                CatalogError::Integrity(error),
                Vec::new(),
            );
        }
    };
    let directory_name = catalog_root
        .file_name()
        .expect("the default semantic-pack catalog has a directory name");
    let mut catalog = default_upgrade::open(
        &cache_dir.join(directory_name),
        CATALOG_SCHEMA_VERSION,
        options,
    )?;
    // The local catalog owns workspace sources and activation state. Only
    // exact generated productions may cross into the host cache.
    if std::env::var_os(SEMANTIC_PACK_CACHE_ROOT_ENV).is_none_or(|value| value.is_empty()) {
        catalog.shared_generated_root = crate::gitblob::machine_cache_dir().map(|root| {
            root.join(format!(
                "generated-semantic-packs.v{CATALOG_SCHEMA_VERSION}"
            ))
        });
    }
    Ok(catalog)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurablePackSource {
    pub kind: DurablePackSourceKind,
    pub source_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogCandidate {
    manifest_digest: String,
    shard_id: String,
    descriptor: CompiledShardDescriptor,
    completeness: Completeness,
    source_kind: CatalogPackSourceKind,
    source_id: String,
    location: CatalogCandidateLocation,
    origin: brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin,
}

impl CatalogCandidate {
    pub fn origin(
        &self,
    ) -> brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin {
        self.origin
    }

    pub fn manifest_digest(&self) -> &str {
        &self.manifest_digest
    }

    pub fn shard_id(&self) -> &str {
        &self.shard_id
    }

    pub fn descriptor(&self) -> &CompiledShardDescriptor {
        &self.descriptor
    }

    pub fn completeness(&self) -> Completeness {
        self.completeness
    }

    pub fn source_kind(&self) -> CatalogPackSourceKind {
        self.source_kind
    }

    pub fn source_id(&self) -> &str {
        &self.source_id
    }
}

#[derive(Debug)]
pub struct LoadedCatalogShard {
    /// Shared with the catalog's decoded-manifest memo and with every other
    /// shard of the same pack (#3101).
    pub manifest: Arc<CompiledPackManifest>,
    pub descriptor: CompiledShardDescriptor,
    pub selectors: Vec<ActivationSelector>,
    pub shard: Option<CompiledShard>,
    pub has_callable_values: bool,
    pub origin: brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin,
    pub source_kind: CatalogPackSourceKind,
    pub source_id: String,
}

impl LoadedCatalogShard {
    pub fn decoded(&self) -> &CompiledShard {
        self.shard
            .as_ref()
            .expect("catalog shard payload is decoded")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcquisitionReceiptSource {
    release_digest: String,
    manifest_digest: String,
    source: DurablePackSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogAccounting {
    pub installed_stored_bytes: u64,
    pub active_stored_bytes: u64,
    pub object_count: u64,
    pub logical_shard_count: u64,
    pub active_shard_count: u64,
    pub source_count: u64,
    pub lookup_hits: u64,
    pub lookup_misses: u64,
    pub quarantined_pack_count: u64,
    pub activations: Vec<ActivationSourceCount>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationSourceCount {
    pub source_kind: CatalogPackSourceKind,
    pub source_id: String,
    pub pack_count: u64,
}

pub struct CatalogLease<'a> {
    catalog: &'a SemanticPackCatalog,
    lease_id: String,
    released: bool,
}

/// An owned lease identity. The catalog that issued it releases it after
/// activation publishes; expiry protects abandoned tokens after a crash.
pub struct CatalogLeaseToken {
    lease_id: String,
    manifest_digest: String,
}

/// Neutral release metadata already checked against the release index by the caller.
pub struct ExpectedReleaseInstall<'a> {
    pub manifest: &'a CompiledPackManifest,
    pub manifest_bytes: &'a [u8],
    pub manifest_object_digest: &'a str,
    pub shard_digests: &'a [String],
}

pub enum ReuseDecision<'a> {
    Reusable {
        lease: CatalogLease<'a>,
    },
    Repaired {
        lease: CatalogLease<'a>,
        decoded: usize,
        reconciled: usize,
    },
    Install,
    StaleOrUnavailable,
}

type VerificationCensus =
    brokk_bifrost_semantic::analyzer::semantic_model::validate::ValidationCensus;

enum ShardVerificationSource<'a> {
    Durable {
        location: (String, u64),
        certificate: Option<(i64, i64)>,
    },
    Session {
        bytes: &'a [u8],
    },
}

/// Where the verified bytes live. Durable objects sit in the catalog root's
/// content-addressed object store (`objects/sha256/<stored digest>`, see
/// bifrost-semantic catalog/storage.rs), so one durable verification covers every
/// durable source of the same descriptor in this open; session bytes are held
/// in memory. A verification of one storage never certifies the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShardStorage {
    Durable,
    Session,
}

struct ShardVerificationInput<'a> {
    root: &'a Path,
    stored_in: ShardStorage,
    object_reads: Option<&'a AtomicU64>,
    manifest: &'a CompiledPackManifest,
    descriptor: &'a CompiledShardDescriptor,
    limits: &'a DecodeLimits,
    instance: u64,
}

// Issued only after the exact verifier binding has succeeded in this call.
struct VerifiedShard {
    _binding: [u8; 32],
    manifest_digest: String,
    descriptor: CompiledShardDescriptor,
}

struct ShardVerifier(
    brokk_bifrost_core::content_digest::ContentDigestCache,
    #[cfg(test)] AtomicU64,
);

fn validate_stored_python_profile_pack(
    root: &Path,
    connection: Option<&Connection>,
    session_pack: Option<&SessionPack>,
    manifest: &CompiledPackManifest,
    limits: &DecodeLimits,
    counters: Option<(&AtomicU64, &AtomicU64, &AtomicU64)>,
) -> Result<(), CatalogError> {
    if manifest.language != "python"
        || !manifest.shards.iter().any(|descriptor| {
            descriptor
                .routing_keys
                .iter()
                .any(|key| key.starts_with("package:pkg:pypi/"))
        })
    {
        return Ok(());
    }
    let mut decoded = Vec::with_capacity(manifest.shards.len());
    for descriptor in &manifest.shards {
        if let Some((_, _, validations)) = counters {
            validations.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(pack) = session_pack {
            let shard = pack
                .shards
                .iter()
                .find(|shard| &shard.descriptor == descriptor)
                .ok_or(CatalogError::Unavailable)?;
            decoded.push(
                crate::analyzer::semantic_model::artifact::decode_shard_for_manifest(
                    manifest,
                    descriptor,
                    &shard.bytes,
                    limits,
                )
                .map_err(CatalogError::artifact)?,
            );
            continue;
        }
        let connection = connection.expect("durable profile validation has a connection");
        if let Some((sql, _, _)) = counters {
            sql.fetch_add(1, Ordering::Relaxed);
        }
        let (relative_path, stored_size) = connection
            .query_row(
                "SELECT o.relative_path, o.stored_size
                     FROM catalog_packs AS p
                     JOIN catalog_pack_shards AS ps
                       ON ps.manifest_digest = p.manifest_digest
                     JOIN catalog_objects AS o
                       ON o.stored_digest = ps.stored_digest
                     WHERE p.state = 'verified'
                       AND p.manifest_digest = ?1
                       AND ps.shard_id = ?2
                       AND ps.stored_digest = ?3",
                params![
                    &manifest.content_sha256,
                    &descriptor.shard_id,
                    &descriptor.stored_sha256
                ],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?)),
            )
            .optional()
            .map_err(|error| CatalogError::sqlite("load Python profile shard", error))?
            .ok_or(CatalogError::Unavailable)?;
        if let Some((_, reads, _)) = counters {
            reads.fetch_add(1, Ordering::Relaxed);
        }
        let bytes = storage::read(root, &relative_path, &descriptor.stored_sha256, stored_size)?;
        decoded.push(
            crate::analyzer::semantic_model::artifact::decode_shard_for_manifest(
                manifest, descriptor, &bytes, limits,
            )
            .map_err(CatalogError::artifact)?,
        );
    }
    let authored = crate::analyzer::semantic_model::artifact::authored_pack_from_decoded_shards(
        manifest, &decoded,
    );
    let diagnostics =
        crate::analyzer::semantic_model::validate::validate_csmi_profile_evidence(&authored);
    if !diagnostics.is_empty() {
        return Err(CatalogError::artifact(
            crate::analyzer::semantic_model::artifact::ArtifactError::SemanticValidation(
                diagnostics,
            ),
        ));
    }
    Ok(())
}

impl ShardVerifier {
    fn new(cache: brokk_bifrost_core::content_digest::ContentDigestCache) -> Self {
        Self(
            cache,
            #[cfg(test)]
            AtomicU64::new(0),
        )
    }
}

impl ShardVerifier {
    /// The Python full-pack profile check belongs to every shard's validity
    /// decision, but it reads every shard of the pack. Run it once per pack,
    /// storage and catalog open, under the same rules as the shard memo, so N
    /// shard misses do not reread the pack N times.
    fn ensure_profile_pack(
        &self,
        instance: u64,
        stored_in: ShardStorage,
        manifest: &CompiledPackManifest,
        limits: &DecodeLimits,
        check: impl FnOnce() -> Result<(), CatalogError>,
    ) -> Result<(), CatalogError> {
        let mut binding = CanonicalHasher::new(b"catalog-python-profile-pack-v1");
        binding.value(&instance.to_be_bytes());
        binding.value(match stored_in {
            ShardStorage::Durable => b"durable".as_slice(),
            ShardStorage::Session => b"session".as_slice(),
        });
        binding.value(manifest.content_sha256.as_bytes());
        binding.value(decode_limits_digest(limits).as_bytes());
        binding.value(&SHARD_VALIDATION_VERSION.to_be_bytes());
        self.0
            .verify_immutable_once(binding.finish(), check)
            .map(|_| ())
    }

    fn ensure_valid_shard<'a>(
        &self,
        input: ShardVerificationInput<'_>,
        source: impl FnOnce() -> Result<ShardVerificationSource<'a>, CatalogError>,
        mut attempted: impl FnMut(),
        mut decoded: impl FnMut(VerificationCensus) -> Result<(), CatalogError>,
    ) -> Result<(VerifiedShard, Option<CompiledShard>), CatalogError> {
        let ShardVerificationInput {
            root,
            stored_in,
            object_reads,
            manifest,
            descriptor,
            limits,
            instance,
        } = input;
        // One lookup by shard id, not a scan comparing whole descriptors.
        if manifest
            .shards
            .iter()
            .find(|shard| shard.shard_id == descriptor.shard_id)
            != Some(descriptor)
        {
            return Err(CatalogError::Integrity(
                "candidate descriptor differs from manifest".into(),
            ));
        }
        // This key is built on every request for every active shard, so it
        // hashes only short fixed fields. The manifest digest and the shard id
        // already determine the descriptor (checked above); the stored digest
        // and size name the bytes a miss reads.
        let mut binding = CanonicalHasher::new(b"catalog-shard-verification-v2");
        binding.value(&instance.to_be_bytes());
        binding.value(match stored_in {
            ShardStorage::Durable => b"durable".as_slice(),
            ShardStorage::Session => b"session".as_slice(),
        });
        binding.value(manifest.content_sha256.as_bytes());
        binding.value(descriptor.shard_id.as_bytes());
        binding.value(descriptor.stored_sha256.as_bytes());
        binding.value(&descriptor.stored_size.to_be_bytes());
        binding.value(decode_limits_digest(limits).as_bytes());
        binding.value(&SHARD_VALIDATION_VERSION.to_be_bytes());
        let mut verify = |bytes: &[u8], certificate: Option<(i64, i64)>| {
            validate_manifest_inventory(manifest).map_err(CatalogError::artifact)?;
            let certified = certificate.is_some_and(|(text, depth)| {
                usize::try_from(text).is_ok_and(|n| n <= limits.max_text_bytes)
                    && usize::try_from(depth).is_ok_and(|n| n <= limits.max_depth)
            });
            if certified {
                crate::analyzer::semantic_model::artifact::hydrate_certified_shard(
                    manifest, descriptor, bytes, limits,
                )
                .map_err(CatalogError::artifact)
            } else {
                attempted();
                let (shard, census) = brokk_bifrost_semantic::analyzer::semantic_model::artifact::decode_validated_shard_for_manifest_with_census(manifest, descriptor, bytes, limits)
                    .map_err(CatalogError::artifact)?;
                decoded(census)?;
                Ok(shard)
            }
        };
        let binding = binding.finish();
        // #9559 decision D: corruption after successful verification in this
        // catalog open is observed only at the next open. Both paths serve
        // answers from rows and read no object bytes after verification.
        self.0
            .verify_immutable_once(binding, || match source()? {
                ShardVerificationSource::Durable {
                    location,
                    certificate,
                } => {
                    assert_eq!(
                        stored_in,
                        ShardStorage::Durable,
                        "durable bytes under a session key"
                    );
                    storage::validate_object_path(root, &location.0, &descriptor.stored_sha256)?;
                    #[cfg(test)]
                    self.1.fetch_add(1, Ordering::Relaxed);
                    if let Some(counter) = object_reads {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    let bytes =
                        storage::read(root, &location.0, &descriptor.stored_sha256, location.1)?;
                    verify(&bytes, certificate)
                }
                ShardVerificationSource::Session { bytes } => {
                    assert_eq!(
                        stored_in,
                        ShardStorage::Session,
                        "session bytes under a durable key"
                    );
                    verify(bytes, None)
                }
            })
            .map(|shard| {
                (
                    VerifiedShard {
                        _binding: binding,
                        manifest_digest: manifest.content_sha256.clone(),
                        descriptor: descriptor.clone(),
                    },
                    shard,
                )
            })
    }
}

fn shard_certificate(
    connection: &Connection,
    manifest: &CompiledPackManifest,
    shard: &str,
) -> Result<Option<(i64, i64)>, CatalogError> {
    connection
        .query_row(
            CERTIFIED_SHARD_SQL,
            params![manifest.content_sha256, shard, SHARD_VALIDATION_VERSION],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| CatalogError::sqlite("lookup shard validation", e))
}

// Only typed evidence makes regeneration sticky. Generic metadata Integrity
// retains its diagnostic and retries after external repair.
fn generated_recovery_failure(error: &CatalogError) -> bool {
    matches!(
        error,
        CatalogError::ContentDefect(_)
            | CatalogError::StoredObjectSizeMismatch { .. }
            | CatalogError::IncompletePublication { .. }
            | CatalogError::Unavailable
    ) || matches!(error, CatalogError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GeneratedRecoveryState {
    // An ordinal witnesses only an object already implicated under a bound
    // memoized manifest. It grants no durable content-verdict authority.
    PendingVerification(Option<usize>),
    RegenerationRequired,
}

/// A single activation shares retryable full-publication refusals. Candidate
/// metadata errors are never pack-wide evidence. Drop this at request end.
#[derive(Default)]
pub(crate) struct CatalogActivationLoadContext {
    recovery_refusals: std::cell::RefCell<HashMap<String, CatalogMiss>>,
}

fn report_shared_generated_unavailable(root: &Path, error: &CatalogError) {
    eprintln!(
        "shared generated cache {root:?} is unavailable; using the workspace catalog: {error}"
    );
}

pub struct SemanticPackCatalog {
    // Field order is deliberate: all SQLite/session state must drop before an
    // owned ephemeral root is deleted, including on Windows.
    root: PathBuf,
    mode: CatalogOpenMode,
    options: CatalogOptions,
    verifier: Arc<ShardVerifier>,
    // Session packs and SQLite data-version counters belong to one opened
    // catalog. Equal counters in another catalog do not identify its content.
    instance_identity: u64,
    #[doc(hidden)]
    pub connection: Arc<Mutex<Connection>>,
    session_catalog: Arc<Mutex<Option<SessionSemanticCatalog>>>,
    session_packs: Arc<Mutex<Vec<SessionPack>>>,
    session_activations: Mutex<HashMap<String, SessionActivation>>,
    // Not monotonic: successful installation removes a digest. The request bind
    // uses two-way membership equality, which makes removal safe.
    rejected_manifests: Arc<Mutex<HashSet<String>>>,
    // One digest per generated pack with a missing or oversized linked object.
    // Bounded by generated packs in this catalog. A pending check can restore
    // reuse; a known failed check requires install or reopen. Install and GC
    // clear entries. This never changes durable state or local rejection.
    missing_generated_objects: Mutex<HashMap<String, GeneratedRecoveryState>>,
    decoded_manifests: Arc<Mutex<DecodedManifestMemo>>,
    verified_manifest_inventories: Mutex<HashSet<String>>,
    // Strong file-change identities last verified against SHA-256 for selected
    // release manifest/shard objects (#14481). Unchanged identities skip re-hashing
    // on warm reuse; any identity change (including same-size overwrites) re-verifies.
    verified_release_object_identities:
        Mutex<HashMap<String, brokk_bifrost_core::content_digest::FileIdentity>>,
    manifest_decodes: Arc<AtomicU64>,
    manifest_inventory_validations: AtomicU64,
    shard_validations: AtomicU64,
    lookup_hits: AtomicU64,
    lookup_misses: AtomicU64,
    sql_statements: AtomicU64,
    object_reads: AtomicU64,
    mutation_generation: AtomicU64,
    open_diagnostics: Vec<crate::analyzer::semantic_model::dependency::DependencyPackDiagnostic>,
    shared_generated_root: Option<PathBuf>,
    // The opened host catalog at `shared_generated_root`. A read-write open
    // reconciles every stored object, and each dependency lookup that missed
    // locally used to pay it: 433 opens and about 4 s per warm start of an npm
    // workspace (#3748). A failed open is not kept, so the next use retries.
    shared_generated: OnceLock<Box<SemanticPackCatalog>>,
    _ephemeral_root: Option<Arc<TempDir>>,
}

// One scalar receipt belongs to the synchronous activation on this thread.
// Other threads never inherit ownership: their mutations invalidate its stamp.
#[derive(Clone, Copy)]
struct ActivationPublication {
    initial: SemanticPackCatalogCacheIdentity,
    expected: Option<SemanticPackCatalogCacheIdentity>,
}
thread_local! {
    static ACTIVATION_PUBLICATION: std::cell::Cell<Option<ActivationPublication>> = const { std::cell::Cell::new(None) };
}
struct PublicationScope(Option<ActivationPublication>);
impl Drop for PublicationScope {
    fn drop(&mut self) {
        ACTIVATION_PUBLICATION.set(self.0);
    }
}

/// Read boundary shared by live acquisition and a pinned snapshot. Validation
/// returns corruption as data; only the acquisition wrapper applies writes.
trait CandidateValidationReads {
    fn durable_selector_rows(
        &self,
        query: &SemanticPackSelectorQuery,
        max_rows: usize,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<Vec<DurableSelectorRow>, CatalogError>;
    fn recorded_origin(
        &self,
        digest: &str,
    ) -> Result<
        brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin,
        CatalogError,
    >;
    fn session_packs(&self) -> std::sync::MutexGuard<'_, Vec<SessionPack>>;
    fn rejected_manifests(&self) -> std::sync::MutexGuard<'_, HashSet<String>>;
    fn stored_manifest(&self, digest: &str) -> Result<Arc<CompiledPackManifest>, CatalogError>;
}

impl CandidateValidationReads for SemanticPackCatalog {
    fn rejected_manifests(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.outside_capture()
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned")
    }

    fn durable_selector_rows(
        &self,
        query: &SemanticPackSelectorQuery,
        max_rows: usize,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<Vec<DurableSelectorRow>, CatalogError> {
        SemanticPackCatalog::durable_selector_rows_for_release(
            self,
            query,
            max_rows,
            release_selection,
        )
    }

    fn recorded_origin(
        &self,
        digest: &str,
    ) -> Result<
        brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin,
        CatalogError,
    > {
        let connection = self.connection.lock().expect("catalog mutex poisoned");
        self.sql_statements.fetch_add(1, Ordering::Relaxed);
        recorded_pack_origin_on(&connection, digest)
    }

    fn session_packs(&self) -> std::sync::MutexGuard<'_, Vec<SessionPack>> {
        self.outside_capture()
            .session_packs
            .lock()
            .expect("semantic-pack session mutex poisoned")
    }

    fn stored_manifest(&self, digest: &str) -> Result<Arc<CompiledPackManifest>, CatalogError> {
        SemanticPackCatalog::stored_manifest(self, digest)
    }
}

// Borrows the very connection whose main/session transactions the JVM reader
// pinned. No acquisition API, memo, or catalog write is involved.
impl CandidateValidationReads for (&PinnedCatalogSource, &Connection) {
    fn rejected_manifests(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.0
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned")
    }

    fn durable_selector_rows(
        &self,
        query: &SemanticPackSelectorQuery,
        max_rows: usize,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<Vec<DurableSelectorRow>, CatalogError> {
        durable_selector_rows_on_for_release(self.1, query, max_rows, release_selection)
    }

    fn recorded_origin(
        &self,
        digest: &str,
    ) -> Result<
        brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin,
        CatalogError,
    > {
        recorded_pack_origin_on(self.1, digest)
    }

    fn session_packs(&self) -> std::sync::MutexGuard<'_, Vec<SessionPack>> {
        self.0
            .session_packs
            .lock()
            .expect("semantic-pack session mutex poisoned")
    }

    fn stored_manifest(&self, digest: &str) -> Result<Arc<CompiledPackManifest>, CatalogError> {
        self.0.stored_manifest_on(self.1, digest)
    }
}

impl super::dependency::DependencyProviderReads for SemanticPackCatalog {
    fn provider_candidates(
        &self,
        query: &SemanticPackSelectorQuery,
    ) -> Result<super::dependency::CandidateSelection<CatalogCandidate>, CatalogError> {
        select_candidates(
            self,
            query,
            usize::MAX,
            true,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        )
    }
    fn provider_extraction(
        &self,
        digest: &str,
    ) -> Result<Option<PackExtractionAccounting>, CatalogError> {
        self.extraction_accounting(digest)
    }
}

impl super::dependency::DependencyProviderReads
    for (
        &SemanticPackCatalog,
        &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    )
{
    fn provider_candidates(
        &self,
        query: &SemanticPackSelectorQuery,
    ) -> Result<super::dependency::CandidateSelection<CatalogCandidate>, CatalogError> {
        select_candidates(self.0, query, usize::MAX, true, self.1)
    }
    fn provider_extraction(
        &self,
        digest: &str,
    ) -> Result<Option<PackExtractionAccounting>, CatalogError> {
        self.0.extraction_accounting(digest)
    }
}

/// The longest one catalog statement waits for a SQLite lock: the wait every
/// catalog connection had before #15051. The statement holds the catalog's
/// connection mutex while it waits, and other users of the catalog queue on that
/// mutex, so one wait stays this short. A request that still has time waits
/// longer by running the statement again with the mutex released between
/// attempts ([`SemanticPackCatalog::with_connection_within_request`]).
const BUSY_WAIT_PER_ATTEMPT: Duration = Duration::from_secs(5);
/// Sleep between lock attempts, in milliseconds, as SQLite's own busy timeout
/// escalates; the last step repeats. The steps stay coarse because each attempt
/// polls the request's cancellation.
const BUSY_WAIT_STEPS_MS: [u64; 8] = [1, 2, 5, 10, 25, 50, 100, 100];

thread_local! {
    /// When the current busy wait began. SQLite calls the handler on the
    /// thread that runs the statement and passes attempt 0 for a new wait.
    static BUSY_WAIT_STARTED: std::cell::Cell<Option<Instant>> =
        const { std::cell::Cell::new(None) };
}

/// Bound the main catalog connection's lock waits by the current request
/// (#15051): one wait ends at [`BUSY_WAIT_PER_ATTEMPT`], at the request's
/// deadline if that comes first, or when the request is cancelled. The request
/// comes from the one ambient owner,
/// [`crate::analyzer::i_analyzer::current_query_cancellation`]. A wait the
/// request cancels reads as `SQLITE_BUSY`; [`busy_or_cancelled`] maps it to
/// [`CatalogError::Cancelled`].
fn request_bounded_busy_wait(connection: Connection) -> Connection {
    connection
        .busy_handler(Some(catalog_busy_wait))
        .expect("installing a busy handler on an open connection cannot fail");
    connection
}

fn catalog_busy_wait(attempt: i32) -> bool {
    let now = Instant::now();
    let started = BUSY_WAIT_STARTED.with(|cell| {
        if attempt == 0 || cell.get().is_none() {
            cell.set(Some(now));
        }
        cell.get().expect("busy wait start recorded")
    });
    let request = crate::analyzer::i_analyzer::current_query_cancellation();
    if request
        .as_ref()
        .is_some_and(CancellationToken::is_cancelled)
    {
        return false;
    }
    let mut remaining = BUSY_WAIT_PER_ATTEMPT.saturating_sub(now.duration_since(started));
    if let Some(request) = request.as_ref().and_then(CancellationToken::remaining_time) {
        remaining = remaining.min(request);
    }
    if remaining.is_zero() {
        return false;
    }
    let step = BUSY_WAIT_STEPS_MS[usize::try_from(attempt)
        .unwrap_or(0)
        .min(BUSY_WAIT_STEPS_MS.len() - 1)];
    std::thread::sleep(Duration::from_millis(step).min(remaining));
    // The request may have ended during the sleep; a retry then could still
    // succeed and report work the request no longer owns.
    !request
        .as_ref()
        .is_some_and(CancellationToken::is_cancelled)
}

/// The error of a catalog statement that may have waited for a lock: a wait the
/// current request cancelled is [`CatalogError::Cancelled`], not a busy failure.
fn busy_or_cancelled(operation: &'static str, error: rusqlite::Error) -> CatalogError {
    if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)
        && crate::analyzer::i_analyzer::current_query_cancellation()
            .is_some_and(|request| request.is_cancelled())
    {
        return CatalogError::Cancelled;
    }
    CatalogError::sqlite(operation, error)
}

/// Whether `error` is a lock wait that ended while the current request still
/// has time, so the statement should run again with the connection mutex
/// released in between. Without a request deadline the single wait is the
/// whole bound, as before #15051.
fn retry_lock_wait_within_request(error: &CatalogError) -> bool {
    matches!(error, CatalogError::Sqlite { source, .. }
        if source.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy))
        && crate::analyzer::i_analyzer::current_query_cancellation().is_some_and(|request| {
            !request.is_cancelled()
                && request
                    .remaining_time()
                    .is_some_and(|remaining| !remaining.is_zero())
        })
}

impl super::dependency::DependencyProviderReads for (&PinnedCatalogSource, &Connection) {
    fn provider_candidates(
        &self,
        query: &SemanticPackSelectorQuery,
    ) -> Result<super::dependency::CandidateSelection<CatalogCandidate>, CatalogError> {
        select_candidates(self, query, usize::MAX, true, &self.0.release_selection)
    }
    fn provider_extraction(
        &self,
        digest: &str,
    ) -> Result<Option<PackExtractionAccounting>, CatalogError> {
        SemanticPackCatalog::extraction_accounting_on(self.1, digest)
    }
}

fn select_candidates(
    reads: &impl CandidateValidationReads,
    query: &SemanticPackSelectorQuery,
    max_rows: usize,
    require_exact_coordinate: bool,
    release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
) -> Result<super::dependency::CandidateSelection<CatalogCandidate>, CatalogError> {
    let durable_rows = reads.durable_selector_rows(query, max_rows, release_selection)?;
    let (mut candidates, mut corrupt) = {
        let rejected = reads.rejected_manifests();
        validate_durable_candidates(
            reads,
            durable_rows,
            &rejected,
            query,
            require_exact_coordinate,
            release_selection,
        )
    };
    if let Some(index) = corrupt
        .iter()
        .position(|(_, error)| matches!(error, CatalogError::SelectorOriginMismatch { .. }))
    {
        return Err(corrupt.swap_remove(index).1);
    }
    let allow_explicit_acquisition = query.package.is_some()
        || query.module.is_some()
        || query.toolchain.is_some()
        || query.production_input_digest.is_some();
    let session_packs = reads.session_packs();
    for (pack_ordinal, pack) in session_packs.iter().enumerate() {
        if candidates.len() >= max_rows {
            break;
        }
        if !release_selection.admits_source(
            &pack.manifest.pack_id,
            &pack.manifest.version,
            &pack.manifest.content_sha256,
            CatalogPackSourceKind::from(pack.source.kind).as_str(),
            &pack.source.source_id,
            allow_explicit_acquisition,
        ) {
            continue;
        }
        if pack.manifest.language != query.language
            || pack.manifest.ecosystem != query.ecosystem
            || !manifest_compatible(&pack.manifest, query)?
        {
            continue;
        }
        for (shard_ordinal, shard) in pack.shards.iter().enumerate() {
            if candidates.len() >= max_rows {
                break;
            }
            let origin = reads.recorded_origin(&pack.manifest.content_sha256)?;
            check_catalog_selector_origin(
                origin,
                pack.manifest.extraction.as_ref(),
                &shard.selectors,
            )?;
            // As in the durable selector SQL: a generated production answers
            // only a query carrying its pinned input digest (#14780).
            if origin == crate::analyzer::semantic_model::SemanticPackOrigin::Generated
                && query.production_input_digest.is_none()
            {
                continue;
            }
            let mut matches = false;
            for selector in &shard.selectors {
                if selector_matches(selector, query)?
                    && (!require_exact_coordinate
                        || selector_binds_exact_coordinate(selector, query))
                {
                    matches = true;
                    break;
                }
            }
            if !matches {
                continue;
            }
            candidates.push(CatalogCandidate {
                origin,
                manifest_digest: pack.manifest.content_sha256.clone(),
                shard_id: shard.descriptor.shard_id.clone(),
                descriptor: shard.descriptor.clone(),
                completeness: pack.manifest.completeness,
                source_kind: pack.source.kind.into(),
                source_id: pack.source.source_id.clone(),
                location: CatalogCandidateLocation::Session {
                    pack_ordinal,
                    shard_ordinal,
                },
            });
        }
    }
    candidates.sort_by(|left, right| {
        left.source_kind
            .precedence()
            .cmp(&right.source_kind.precedence())
            .then_with(|| left.manifest_digest.cmp(&right.manifest_digest))
            .then_with(|| left.shard_id.cmp(&right.shard_id))
            .then_with(|| left.source_id.cmp(&right.source_id))
    });
    candidates.dedup();
    Ok((candidates, corrupt))
}

fn selected_release_content_defect(
    findings: &[(String, CatalogError)],
    release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
) -> Option<String> {
    let entries = release_selection.entries()?;
    findings.iter().find_map(|(digest, error)| {
        let CatalogError::ContentDefect(defect) = error else {
            return None;
        };
        entries
            .iter()
            .any(|entry| entry.manifest_digest == *digest)
            .then(|| {
                format!(
                    "selected release manifest {digest} failed integrity verification: {defect}"
                )
            })
    })
}

fn decode_catalog_manifest(
    digest: &str,
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<Arc<CompiledPackManifest>, CatalogError> {
    let manifest = Arc::new(decode_manifest(bytes, limits).map_err(CatalogError::artifact)?);
    if manifest.content_sha256 != digest {
        return Err(CatalogError::Integrity(
            "catalog manifest key does not match decoded manifest".to_owned(),
        ));
    }
    Ok(manifest)
}

fn validate_durable_candidates(
    reads: &impl CandidateValidationReads,
    durable_rows: Vec<DurableSelectorRow>,
    rejected_manifests: &HashSet<String>,
    query: &SemanticPackSelectorQuery,
    require_exact_coordinate: bool,
    release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
) -> (Vec<CatalogCandidate>, Vec<(String, CatalogError)>) {
    let mut candidates = Vec::new();
    let mut corrupt = Vec::new();
    let mut corrupt_digests = HashSet::new();
    for row in durable_rows {
        let DurableSelectorRow {
            manifest_digest,
            shard_id,
            descriptor_json,
            selector_json,
            source_kind,
            source_id,
            origin,
        } = row;
        if rejected_manifests.contains(&manifest_digest)
            || corrupt_digests.contains(&manifest_digest)
        {
            continue;
        }
        let decoded = (|| -> Result<Option<CatalogCandidate>, CatalogError> {
            let parsed_source_kind: CatalogPackSourceKind =
                DurablePackSourceKind::parse(&source_kind)?.into();
            let manifest = reads.stored_manifest(&manifest_digest)?;
            let allow_explicit_acquisition = query.package.is_some()
                || query.module.is_some()
                || query.toolchain.is_some()
                || query.production_input_digest.is_some();
            if !release_selection.admits_source(
                &manifest.pack_id,
                &manifest.version,
                &manifest_digest,
                parsed_source_kind.as_str(),
                &source_id,
                allow_explicit_acquisition,
            ) {
                return Ok(None);
            }
            if !manifest_compatible(&manifest, query)? {
                return Ok(None);
            }
            let selector: ActivationSelector = serde_json::from_slice(&selector_json)
                .map_err(|error| CatalogError::Integrity(error.to_string()))?;
            if let Err(stale) = brokk_bifrost_semantic::analyzer::semantic_model::catalog::check_generated_producer_revision(origin, &manifest.producer) {
                // Old generated selectors used composite artifact pins. Their
                // revision can be refused only for an otherwise applicable
                // dependency, independently of the obsolete digest encoding.
                let mut unpinned = selector.clone();
                unpinned.artifact_sha256 = None;
                unpinned.production_input_digest = None;
                if !selector_matches(&unpinned, query)?
                    || (!selector.targets.is_empty() && query.target.is_none())
                    || (!selector.configurations.is_empty() && query.configuration.is_none())
                    || (require_exact_coordinate && !selector_binds_exact_coordinate(&selector, query))
                    || [
                        (selector.package.as_ref(), query.package.as_ref()),
                        (selector.module.as_ref(), query.module.as_ref()),
                        (selector.toolchain.as_ref(), query.toolchain.as_ref()),
                    ].iter().any(|(constraint, actual)| constraint.is_some() && actual.is_none())
                {
                    return Ok(None);
                }
                return Err(stale);
            }
            check_catalog_selector_origin(
                origin,
                manifest.extraction.as_ref(),
                std::slice::from_ref(&selector),
            )?;
            if !selector_matches(&selector, query)? {
                return Ok(None);
            }
            if require_exact_coordinate && !selector_binds_exact_coordinate(&selector, query) {
                return Ok(None);
            }
            let descriptor: CompiledShardDescriptor = serde_json::from_slice(&descriptor_json)
                .map_err(|error| CatalogError::Integrity(error.to_string()))?;
            if manifest
                .shards
                .iter()
                .find(|expected| expected.shard_id == shard_id)
                != Some(&descriptor)
            {
                return Err(CatalogError::Integrity(format!(
                    "catalog descriptor does not match manifest shard {shard_id}"
                )));
            }
            Ok(Some(CatalogCandidate {
                manifest_digest: manifest_digest.clone(),
                shard_id,
                descriptor,
                completeness: manifest.completeness,
                source_kind: parsed_source_kind,
                source_id,
                location: CatalogCandidateLocation::Durable,
                origin,
            }))
        })();
        match decoded {
            Ok(Some(candidate)) if !candidates.contains(&candidate) => {
                candidates.push(candidate);
            }
            Ok(_) => {}
            Err(error) => {
                corrupt_digests.insert(manifest_digest.clone());
                corrupt.push((manifest_digest, error));
            }
        }
    }
    candidates.retain(|candidate| !corrupt_digests.contains(&candidate.manifest_digest));
    (candidates, corrupt)
}

/// Owned source for request-scoped pinned JVM catalog reads. The catalog remains
/// writable for pack installation; later reads see the shared session inventory.
// The shared memo lock covers the entire fill, including integrity verification.
// Errors return before insertion and remain retryable.
fn cached_manifest(
    memo: &mut DecodedManifestMemo,
    digest: &str,
    decodes: &AtomicU64,
    read: impl FnOnce() -> Result<Vec<u8>, CatalogError>,
    limits: &DecodeLimits,
) -> Result<Arc<CompiledPackManifest>, CatalogError> {
    if let Some(manifest) = memo.entries.get(digest) {
        return Ok(Arc::clone(manifest));
    }
    let bytes = read()?;
    let manifest = decode_catalog_manifest(digest, &bytes, limits)?;
    decodes.fetch_add(1, Ordering::Relaxed);
    if memo.bytes.saturating_add(bytes.len()) > DECODED_MANIFEST_MEMO_BYTES {
        memo.entries.clear();
        memo.bytes = 0;
    }
    memo.bytes = memo.bytes.saturating_add(bytes.len());
    memo.entries
        .insert(digest.to_owned(), Arc::clone(&manifest));
    Ok(manifest)
}

impl PinnedCatalogSource {
    fn stored_manifest_on(
        &self,
        connection: &Connection,
        digest: &str,
    ) -> Result<Arc<CompiledPackManifest>, CatalogError> {
        let mut memo = self
            .decoded_manifests
            .lock()
            .expect("semantic-pack manifest memo mutex poisoned");
        cached_manifest(
            &mut memo,
            digest,
            &self.manifest_decodes,
            || read_manifest_on(&self.root, connection, digest)?.ok_or(CatalogError::Unavailable),
            &self.decode_limits,
        )
    }

    fn available_manifest_on(
        &self,
        connection: &Connection,
        digest: &str,
    ) -> Result<Option<Arc<CompiledPackManifest>>, CatalogError> {
        match self.stored_manifest_on(connection, digest) {
            Ok(manifest) => Ok(Some(manifest)),
            Err(
                CatalogError::Unavailable
                | CatalogError::Integrity(_)
                | CatalogError::Artifact(_)
                | CatalogError::ContentDefect(_)
                | CatalogError::StoredObjectSizeMismatch { .. }
                | CatalogError::Decode(_),
            ) => Ok(None),
            Err(CatalogError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

#[derive(Clone)]
pub struct PinnedCatalogSource {
    verifier: Arc<ShardVerifier>,
    pool: Option<Arc<pinned_reader::PinnedReaderPool>>,
    root: PathBuf,
    decode_limits: DecodeLimits,
    decoded_manifests: Arc<Mutex<DecodedManifestMemo>>,
    manifest_decodes: Arc<AtomicU64>,
    rejected_manifests: Arc<Mutex<HashSet<String>>>,
    session_catalog: Arc<Mutex<Option<SessionSemanticCatalog>>>,
    session_packs: Arc<Mutex<Vec<SessionPack>>>,
    instance_identity: u64,
    release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    // Drop SQLite/session state before deleting the owned ephemeral root.
    _ephemeral_root: Option<Arc<TempDir>>,
}

pub(crate) struct SessionActivation {
    active_set: SemanticPackActiveSet,
    owner: Weak<()>,
}

impl CatalogLease<'_> {
    pub fn into_token(mut self, manifest_digest: String) -> CatalogLeaseToken {
        self.released = true;
        CatalogLeaseToken {
            lease_id: std::mem::take(&mut self.lease_id),
            manifest_digest,
        }
    }
    pub fn renew(&mut self, ttl: Duration) -> Result<(), CatalogError> {
        let expires_at = lease_expiry(ttl)?;
        let connection = self
            .catalog
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let updated = connection
            .execute(
                "UPDATE catalog_leases SET expires_at = ?2 WHERE lease_id = ?1",
                params![&self.lease_id, expires_at],
            )
            .map_err(|error| CatalogError::sqlite("renew semantic-pack lease", error))?;
        if updated == 0 {
            return Err(CatalogError::Unavailable);
        }
        Ok(())
    }

    pub fn release(mut self) -> Result<(), CatalogError> {
        self.release_inner()
    }

    fn release_inner(&mut self) -> Result<(), CatalogError> {
        if self.released {
            return Ok(());
        }
        let connection = self
            .catalog
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.catalog.sql_statements.fetch_add(1, Ordering::Relaxed);
        connection
            .execute(
                "DELETE FROM catalog_leases WHERE lease_id = ?1",
                [&self.lease_id],
            )
            .map_err(|error| CatalogError::sqlite("release semantic-pack lease", error))?;
        self.released = true;
        Ok(())
    }
}

impl Drop for CatalogLease<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.release_inner() {
            eprintln!(
                "failed to release semantic-pack lease {}: {error}",
                self.lease_id
            );
        }
    }
}

impl PinnedCatalogSource {
    pub fn with_release_selection(
        mut self,
        release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Self {
        self.release_selection = release_selection;
        self
    }

    /// Choose dependency providers on the caller's already pinned connection.
    /// This never applies rejection or quarantine findings. The JVM reader must
    /// pass its own connection before locking the session inventory.
    pub fn selected_dependency_provider_on(
        &self,
        connection: &Connection,
        adapter: &dyn super::dependency::DependencyPackAdapter,
        dependency: &super::dependency::ResolvedDependency,
        limits: &super::dependency::DependencyPackLimits,
    ) -> Result<super::dependency::DependencyProviderChoice, CatalogError> {
        super::dependency::selected_dependency_provider(
            &(self, connection),
            adapter,
            dependency,
            limits,
        )
    }

    fn active_reader_connection(&self) -> Result<Connection, CatalogError> {
        debug_assert!(
            self.instance_identity > 0,
            "catalog instance identity is initialized"
        );
        crate::analyzer::store::model_catalog::open_active_reader_connection(
            &self.root,
            &self.session_catalog,
        )
    }
}

impl SemanticPackCatalog {
    // Catalog selection and decoding precede model publication. Queries read
    // the immutable published set and record its Models key instead.
    fn outside_capture(&self) -> &Self {
        let is_capturing = crate::analyzer::i_analyzer::has_read_attribution_ledgers();
        debug_assert!(
            !is_capturing,
            "catalog acquisition must precede captured semantic reads"
        );
        self
    }

    pub fn open(
        root: &Path,
        mode: CatalogOpenMode,
        options: CatalogOptions,
    ) -> Result<Self, CatalogError> {
        let root = Self::prepare_open_root(root, mode)?;
        let initialization_lock = Self::initialization_lock(&root, mode)?;
        let connection = db::open(&root, mode)?;
        let catalog = Self::from_initialized_connection(root, mode, options, connection);
        if mode == CatalogOpenMode::ReadWrite {
            let _scope = crate::profiling::scope("semantic_pack.catalog.reconcile_storage");
            let mut connection = catalog
                .connection
                .lock()
                .expect("semantic-pack catalog connection mutex poisoned");
            reconcile_storage(&catalog.root, &mut connection)?;
        }
        drop(initialization_lock);
        Ok(catalog)
    }

    /// Open an existing catalog ONLY for explicit quarantine repair.
    ///
    /// Shares normal initialization, schema migration and initialization locking,
    /// but skips catalog-wide object reconciliation so an unrelated unsafe object
    /// cannot prevent independent repairs. Repair must retain its per-object
    /// path/symlink checks, full validation and publication CAS.
    pub fn open_for_repair(root: &Path, options: CatalogOptions) -> Result<Self, CatalogError> {
        let root = Self::prepare_open_root(root, CatalogOpenMode::ReadOnly)?;
        let initialization_lock = Self::initialization_lock(&root, CatalogOpenMode::ReadWrite)?;
        let connection = db::open_for_repair(&root)?;
        let catalog = Self::from_initialized_connection(
            root,
            CatalogOpenMode::ReadWrite,
            options,
            connection,
        );
        drop(initialization_lock);
        Ok(catalog)
    }

    fn prepare_open_root(root: &Path, mode: CatalogOpenMode) -> Result<PathBuf, CatalogError> {
        if mode == CatalogOpenMode::ReadOnly && !root.exists() {
            return Err(CatalogError::Integrity(
                "read-only semantic-pack catalog root does not exist".to_owned(),
            ));
        }
        let _scope = crate::profiling::scope("semantic_pack.catalog.prepare_root");
        match mode {
            CatalogOpenMode::ReadWrite => storage::prepare_root(root),
            CatalogOpenMode::ReadOnly => storage::open_read_only_root(root),
        }
    }

    fn initialization_lock(
        root: &Path,
        mode: CatalogOpenMode,
    ) -> Result<Option<std::fs::File>, CatalogError> {
        // Serialize schema migration and normal writable reconciliation. Repair
        // uses the same lock, but existing-only DB opening and no global scan.
        let _scope = crate::profiling::scope("semantic_pack.catalog.initialization_lock");
        match mode {
            CatalogOpenMode::ReadWrite => storage::acquire_initialization_lock(root).map(Some),
            CatalogOpenMode::ReadOnly => Ok(None),
        }
    }

    fn from_initialized_connection(
        root: PathBuf,
        mode: CatalogOpenMode,
        options: CatalogOptions,
        connection: Connection,
    ) -> Self {
        static NEXT_CATALOG_INSTANCE: AtomicU64 = AtomicU64::new(1);
        let instance_identity = NEXT_CATALOG_INSTANCE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .expect("semantic-pack catalog instance identity space exhausted");
        // A verification success is tiny, but this is a total process
        // allowance: the shared required-memory account counts against it.
        // A fixed small allowance stops retaining once that account grows,
        // and then every request re-verifies and re-reads every shard
        // (#13578). Keep the catalog's own cache: unrelated store-cache
        // pressure must not evict these successes.
        let verifier_budget = brokk_bifrost_core::retention_budget::RetentionBudget::new(
            crate::analyzer::config::AnalyzerConfig::default().retention_budget_bytes(),
        );
        Self {
            root,
            mode,
            options,
            verifier: Arc::new(ShardVerifier::new(
                brokk_bifrost_core::content_digest::ContentDigestCache::new(&verifier_budget),
            )),
            instance_identity,
            connection: Arc::new(Mutex::new(request_bounded_busy_wait(connection))),
            session_catalog: Arc::new(Mutex::new(None)),
            session_packs: Arc::new(Mutex::new(Vec::new())),
            session_activations: Mutex::new(HashMap::new()),
            rejected_manifests: Arc::new(Mutex::new(HashSet::new())),
            missing_generated_objects: Mutex::new(HashMap::new()),
            decoded_manifests: Arc::new(Mutex::new(DecodedManifestMemo {
                entries: HashMap::new(),
                bytes: 0,
            })),
            verified_manifest_inventories: Mutex::new(HashSet::new()),
            verified_release_object_identities: Mutex::new(HashMap::new()),
            manifest_decodes: Arc::new(AtomicU64::new(0)),
            manifest_inventory_validations: AtomicU64::new(0),
            shard_validations: AtomicU64::new(0),
            lookup_hits: AtomicU64::new(0),
            lookup_misses: AtomicU64::new(0),
            sql_statements: AtomicU64::new(0),
            object_reads: AtomicU64::new(0),
            mutation_generation: AtomicU64::new(0),
            open_diagnostics: Vec::new(),
            shared_generated_root: None,
            shared_generated: OnceLock::new(),
            _ephemeral_root: None,
        }
    }

    pub fn open_ephemeral(options: CatalogOptions) -> Result<Self, CatalogError> {
        let root = tempfile::Builder::new()
            .prefix("bifrost-semantic-pack-catalog-")
            .tempdir()
            .map_err(|error| CatalogError::io("create ephemeral catalog root", error))?;
        let mut catalog = Self::open(root.path(), CatalogOpenMode::ReadWrite, options)?;
        catalog._ephemeral_root = Some(Arc::new(root));
        Ok(catalog)
    }

    /// Reconcile missing row generations without activating or retaining packs.
    pub fn reindex(&self, cancellation: &CancellationToken) -> Result<usize, CatalogError> {
        self.require_writable()?;
        let mut published = 0;
        loop {
            if cancellation.is_cancelled() {
                return Err(CatalogError::Cancelled);
            }
            let row = {
                let connection = self
                    .connection
                    .lock()
                    .expect("semantic catalog mutex poisoned");
                connection
                    .query_row(
                        "SELECT p.manifest_digest,
                         s.descriptor_json, o.relative_path, o.stored_size FROM
                         catalog_pack_shards s JOIN catalog_packs p
                         USING(manifest_digest) JOIN catalog_objects o ON
                         o.stored_digest=s.stored_digest LEFT JOIN
                         catalog_semantic_rows_indexed_shards AS indexed ON
                         indexed.manifest_digest=s.manifest_digest AND
                         indexed.shard_id=s.shard_id AND indexed.index_version=4
                         WHERE p.state='verified' AND indexed.shard_key IS NULL
                         ORDER BY s.manifest_digest, s.ordinal LIMIT 1",
                        [],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, Vec<u8>>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, u64>(3)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|error| {
                        CatalogError::sqlite("select unindexed semantic shard", error)
                    })?
            };
            let Some((manifest_digest, descriptor_json, path, size)) = row else {
                break;
            };
            let manifest = self.stored_manifest(&manifest_digest)?;
            let descriptor: CompiledShardDescriptor = serde_json::from_slice(&descriptor_json)
                .map_err(|error| CatalogError::Integrity(error.to_string()))?;
            let lease = self.lease(
                &manifest.content_sha256,
                "semantic-reindex",
                Duration::from_secs(60),
            )?;
            let bytes = storage::read(&self.root, &path, &descriptor.stored_sha256, size)?;
            let shard = self.decode_stored_shard(&manifest, &descriptor, &bytes)?;
            let mut connection = self
                .connection
                .lock()
                .expect("semantic catalog mutex poisoned");
            self.begin_publication_mutation(&connection)?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| CatalogError::sqlite("begin semantic reindex", error))?;
            let indexed: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1
                         FROM catalog_semantic_rows_indexed_shards WHERE
                         manifest_digest=?1 AND shard_id=?2 AND index_version=4)",
                    params![manifest.content_sha256, descriptor.shard_id],
                    |row| row.get(0),
                )
                .map_err(|error| CatalogError::sqlite("recheck semantic index", error))?;
            if !indexed {
                rows::publish_semantic_rows(&transaction, &manifest, &shard)?;
                published += 1;
            }
            transaction
                .commit()
                .map_err(|error| CatalogError::sqlite("commit semantic reindex", error))?;
            if !indexed {
                self.record_mutation();
            }
            drop(connection);
            lease.release()?;
        }
        Ok(published)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn pinned_catalog_source(
        &self,
        budget: &crate::analyzer::store::cache_budget::StoreCacheBudget,
    ) -> PinnedCatalogSource {
        let mut source = self.unpooled_catalog_source();
        source.pool = Some(Arc::new(pinned_reader::PinnedReaderPool::new(budget)));
        source
    }

    fn unpooled_catalog_source(&self) -> PinnedCatalogSource {
        PinnedCatalogSource {
            verifier: Arc::clone(&self.verifier),
            pool: None,
            root: self.root.clone(),
            decode_limits: self.options.decode_limits,
            decoded_manifests: Arc::clone(&self.decoded_manifests),
            manifest_decodes: Arc::clone(&self.manifest_decodes),
            rejected_manifests: Arc::clone(&self.rejected_manifests),
            session_catalog: Arc::clone(&self.session_catalog),
            session_packs: Arc::clone(&self.session_packs),
            instance_identity: self.instance_identity,
            release_selection:
                crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
            _ephemeral_root: self._ephemeral_root.as_ref().map(Arc::clone),
        }
    }

    fn active_reader_connection(&self) -> Result<Connection, CatalogError> {
        self.outside_capture()
            .unpooled_catalog_source()
            .active_reader_connection()
    }

    /// A connection and TEMP membership table owned by exactly one active set.
    pub fn runtime_source_reader<'a>(
        &self,
        shards: impl IntoIterator<Item = (&'a str, &'a str, CatalogPackSourceKind)>,
    ) -> Result<CatalogRuntimeSourceReader, CatalogError> {
        self.runtime_source_reader_with_shard_keys(shards)
            .map(|(reader, _)| reader)
    }

    pub fn runtime_source_reader_with_shard_keys<'a>(
        &self,
        shards: impl IntoIterator<Item = (&'a str, &'a str, CatalogPackSourceKind)>,
    ) -> Result<
        (
            CatalogRuntimeSourceReader,
            Vec<crate::analyzer::store::active_models::CatalogShardRowIdentity>,
        ),
        CatalogError,
    > {
        use crate::analyzer::store::active_models::{
            CatalogShardDatabase, CatalogShardRowIdentity,
        };
        let connection = self.active_reader_connection()?;
        let mut identities = Vec::new();
        for (manifest, shard, kind) in shards {
            let source = match kind {
                CatalogPackSourceKind::Embedded | CatalogPackSourceKind::EphemeralWorkspace => {
                    "session"
                }
                _ => "durable",
            };
            let catalog_source = self.unpooled_catalog_source();
            let admitted = if source == "session" {
                let packs = self.session_packs.lock().expect("session mutex poisoned");
                packs
                    .iter()
                    .find(|p| p.manifest.content_sha256 == manifest)
                    .map(|p| Arc::clone(&p.manifest))
            } else {
                catalog_source.available_manifest_on(&connection, manifest)?
            };
            let admitted = admitted.ok_or(CatalogError::Unavailable)?;
            let descriptor = admitted
                .shards
                .iter()
                .find(|d| d.shard_id == shard)
                .ok_or(CatalogError::Unavailable)?;
            let packs = self.session_packs.lock().expect("session mutex poisoned");
            let verified = catalog_source.verify_on(
                &connection,
                &admitted,
                descriptor,
                if source == "session" {
                    packs
                        .iter()
                        .find(|p| p.manifest.content_sha256 == admitted.content_sha256)
                } else {
                    None
                },
            );
            drop(packs);
            verified?;
            let shard_key = rows::select_active_shard_source(&connection, manifest, shard, source)?
                .ok_or_else(|| CatalogError::IndexReconciliationRequired {
                    manifest_digest: manifest.to_owned(),
                    shard_id: shard.to_owned(),
                })?;
            identities.push(CatalogShardRowIdentity {
                shard_key,
                database: if source == "durable" {
                    CatalogShardDatabase::Durable
                } else {
                    CatalogShardDatabase::Session
                },
            });
        }
        Ok((
            CatalogRuntimeSourceReader {
                root: self.root.clone(),
                connection: Arc::new(Mutex::new(connection)),
                session_catalog: Arc::clone(&self.outside_capture().session_catalog),
                _ephemeral_root: self._ephemeral_root.as_ref().map(Arc::clone),
            },
            identities,
        ))
    }

    fn shared_generated_catalog(&self) -> Option<&Self> {
        let root = self.shared_generated_root.as_ref()?;
        if let Some(catalog) = self.outside_capture().shared_generated.get() {
            return Some(catalog);
        }
        match Self::open(root, CatalogOpenMode::ReadWrite, self.options.clone()) {
            // A concurrent first use may have stored its own open; keep that one.
            Ok(catalog) => Some(
                self.outside_capture()
                    .shared_generated
                    .get_or_init(|| Box::new(catalog)),
            ),
            Err(error) => {
                report_shared_generated_unavailable(root, &error);
                None
            }
        }
    }

    // Publication is optional: a verified local production remains usable if
    // the additional host copy cannot be written. Retry on the next local hit.
    fn retain_shared_generated(&self, production: &GeneratedProduction) {
        self.with_shared_generated_publication(production, |shared| {
            let local_provenance =
                self.shared_generated_provenance_sources(&production.manifest_digest)?;
            let shared_has_all_provenance =
                if shared.generated_production(&production.key)?.is_some() {
                    let shared_provenance =
                        shared.shared_generated_provenance_sources(&production.manifest_digest)?;
                    local_provenance
                        .iter()
                        .all(|source| shared_provenance.contains(source))
                } else {
                    false
                };
            if shared_has_all_provenance {
                let connection = shared
                    .connection
                    .lock()
                    .expect("semantic-pack catalog connection mutex poisoned");
                connection
                    .execute(
                        "UPDATE catalog_packs SET last_used_at = ?2
                     WHERE manifest_digest = ?1 AND COALESCE(last_used_at, 0) < ?2 - 60",
                        params![
                            production.manifest_digest,
                            crate::cache_db::now_unix_seconds()
                        ],
                    )
                    .map_err(|error| CatalogError::sqlite("touch shared production", error))?;
            } else {
                shared.copy_generated_from(self, production)?;
                // Only publication pays for bounded cleanup. Active imports
                // hold leases; recent host hits refresh the age above.
                shared.garbage_collect(&CatalogGcOptions::default())?;
            }
            Ok(())
        });
    }

    fn shared_generated_provenance_sources(
        &self,
        manifest_digest: &str,
    ) -> Result<Vec<DurablePackSource>, CatalogError> {
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let mut statement = connection
            .prepare(
                "SELECT source_kind, source_id
                 FROM catalog_sources
                 WHERE manifest_digest = ?1
                   AND (source_kind = 'pre_shipped'
                        OR (source_kind = 'generated'
                            AND substr(source_id, 1, 17) = 'local-production:'))
                 ORDER BY source_kind, source_id",
            )
            .map_err(|error| {
                CatalogError::sqlite("prepare generated provenance source query", error)
            })?;
        let rows = statement
            .query_map([manifest_digest], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| CatalogError::sqlite("query generated provenance sources", error))?;
        let mut sources = Vec::new();
        for row in rows {
            let (kind_str, source_id) = row
                .map_err(|error| CatalogError::sqlite("read generated provenance source", error))?;
            let kind = if kind_str == "pre_shipped" {
                DurablePackSourceKind::PreShipped
            } else {
                DurablePackSourceKind::Generated
            };
            sources.push(DurablePackSource { kind, source_id });
        }
        Ok(sources)
    }

    fn publish_shared_generated(&self, production: &GeneratedProduction) {
        self.with_shared_generated_publication(production, |shared| {
            // A local install may have regenerated damaged shared files whose
            // verified SQL rows still exist. Always republish these bytes.
            shared.copy_generated_from(self, production)?;
            shared.garbage_collect(&CatalogGcOptions::default())?;
            Ok(())
        });
    }

    fn with_shared_generated_publication(
        &self,
        production: &GeneratedProduction,
        publish: impl FnOnce(&Self) -> Result<(), CatalogError>,
    ) {
        let Some(shared) = self.shared_generated_catalog() else {
            return;
        };
        if let Err(error) = publish(shared) {
            eprintln!(
                "could not retain shared generated production {}; the workspace copy remains available and publication will be retried: {error}",
                production.key.production_digest()
            );
        }
    }

    #[cfg(test)]
    fn has_verified_generated_production(
        &self,
        key: &GeneratedProductionKey,
    ) -> Result<bool, CatalogError> {
        if self.generated_input_slots(key)?.is_none() {
            return Ok(false);
        }
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        connection
            .query_row(
                SHARED_PRODUCTION_PRESENT_SQL,
                [key.production_digest()],
                |row| row.get(0),
            )
            .map_err(|error| CatalogError::sqlite("check shared production publication", error))
    }

    fn import_shared_generated(
        &self,
        shared: &Self,
        lookup: impl FnOnce() -> Result<Option<GeneratedProduction>, CatalogError>,
    ) -> Result<Option<GeneratedProduction>, CatalogError> {
        let production = match lookup() {
            Ok(Some(production)) => production,
            Ok(None) => return Ok(None),
            Err(error) => {
                // Shared lookup is optional; local publication failures below
                // remain errors so a broken workspace is never hidden as a miss.
                report_shared_generated_unavailable(shared.root(), &error);
                return Ok(None);
            }
        };
        let imported = self
            .copy_generated_from(shared, &production)
            .map(|()| Some(production));
        match imported {
            Ok(production) => Ok(production),
            Err(
                error @ CatalogError::Decode(
                    crate::analyzer::semantic_model::artifact::ArtifactError::LimitExceeded(
                        "total stored byte limit",
                    ),
                ),
            ) => {
                report_shared_generated_unavailable(shared.root(), &error);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    // One exact production is the transfer unit. Installed/workspace sources,
    // activation history, pins and configuration never cross this boundary;
    // release-generated provenance (`pre_shipped`) is preserved so shared-cache
    // lookups and imports obey the caller's active release selection (#14481).
    fn copy_generated_from(
        &self,
        source: &Self,
        production: &GeneratedProduction,
    ) -> Result<(), CatalogError> {
        let _scope = crate::profiling::scope("semantic_pack.copy_generated");
        let lease = source.lease(
            &production.manifest_digest,
            "generated-transfer",
            Duration::from_secs(300),
        )?;
        let provenance_sources =
            source.shared_generated_provenance_sources(&production.manifest_digest)?;
        let source_is_purely_local = provenance_sources
            .iter()
            .all(|entry| entry.kind != DurablePackSourceKind::PreShipped);
        let manifest_bytes = {
            let connection = source
                .connection
                .lock()
                .expect("semantic-pack catalog connection mutex poisoned");
            read_bounded_publication_manifest_on(
                source.root(),
                &connection,
                &production.manifest_digest,
                &self.options.decode_limits,
            )?
        };
        let manifest = decode_catalog_manifest(
            &production.manifest_digest,
            &manifest_bytes,
            &self.options.decode_limits,
        )?;
        validate_generated_pack_identity(&production.key, &manifest)?;
        check_stored_publication_budget(&manifest, &self.options.decode_limits)?;
        let mut shards = Vec::with_capacity(manifest.shards.len());
        for descriptor in &manifest.shards {
            let relative = storage::relative_object_path(&descriptor.stored_sha256);
            let bytes = storage::read(
                source.root(),
                &relative.to_string_lossy(),
                &descriptor.stored_sha256,
                descriptor.stored_size,
            )?;
            shards.push(crate::analyzer::semantic_model::CompiledShardArtifact {
                descriptor: descriptor.clone(),
                bytes,
            });
        }
        let pack = CompiledSemanticModelPack {
            manifest: (*manifest).clone(),
            manifest_bytes,
            shards,
        };
        let slots = source
            .generated_input_slots(&production.key)?
            .ok_or(CatalogError::Unavailable)?;
        let extraction = source.extraction_accounting(&production.manifest_digest)?;
        if let Some(extraction) = &extraction {
            validate_extraction_accounting(extraction)?;
        }
        self.install_with(
            &pack,
            &DurablePackSource {
                kind: DurablePackSourceKind::Generated,
                source_id: production.key.source_id(),
            },
            extraction.as_ref(),
            |transaction, manifest, now| {
                insert_generated_production(transaction, &production.key, manifest, now)?;
                Self::insert_production_inputs(transaction, &production.key, &slots)?;
                if let Some(extraction) = &extraction {
                    insert_extraction_accounting(
                        transaction,
                        &manifest.content_sha256,
                        extraction,
                    )?;
                }
                for provenance in &provenance_sources {
                    insert_source(transaction, &manifest.content_sha256, provenance, now)?;
                }
                if source_is_purely_local {
                    let target_has_pre_shipped: bool = transaction
                        .query_row(
                            "SELECT EXISTS(
                               SELECT 1 FROM catalog_sources
                               WHERE manifest_digest = ?1
                                 AND source_kind = 'pre_shipped'
                             )",
                            [&manifest.content_sha256],
                            |row| row.get(0),
                        )
                        .map_err(|error| {
                            CatalogError::sqlite("check target pre_shipped overlap", error)
                        })?;
                    if target_has_pre_shipped {
                        insert_source(
                            transaction,
                            &manifest.content_sha256,
                            &DurablePackSource {
                                kind: DurablePackSourceKind::Generated,
                                source_id: format!("local-{}", production.key.source_id()),
                            },
                            now,
                        )?;
                    }
                }
                Ok(())
            },
        )?;
        source
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned")
            .execute(
                "UPDATE catalog_packs SET last_used_at = ?2 WHERE manifest_digest = ?1",
                params![
                    production.manifest_digest,
                    crate::cache_db::now_unix_seconds()
                ],
            )
            .map_err(|error| CatalogError::sqlite("touch imported production", error))?;
        lease.release()?;
        Ok(())
    }

    pub(crate) fn generated_production_lock(
        &self,
        key: &GeneratedProductionKey,
    ) -> Result<GeneratedProductionLock, CatalogError> {
        self.require_writable()?;
        let shared = self.shared_generated_catalog();
        let lock_root = shared.map_or(self.root(), Self::root);
        let file = storage::open_generated_production_lock(lock_root, key.production_digest())?;
        Ok(GeneratedProductionLock { file })
    }

    /// Return the number of production catalog SQL statements issued by this instance.
    ///
    /// Semantic-pack lifecycle measurement uses differences between two snapshots.
    /// In-memory matcher and overlay operations do not hold a catalog reference, so
    /// their expected difference is always zero.
    pub fn sql_statement_count(&self) -> u64 {
        self.sql_statements.load(Ordering::Relaxed)
    }

    /// Return the number of catalog object files this instance has read.
    ///
    /// A cached generated-pack lookup must not read shard objects (#2875).
    /// Tests pin that with the difference between two snapshots.
    /// Full semantic shard validations on cache reads, excluding hydration.
    pub fn shard_validation_count(&self) -> u64 {
        self.shard_validations.load(Ordering::Relaxed)
    }

    pub fn object_read_count(&self) -> u64 {
        self.object_reads.load(Ordering::Relaxed)
    }

    /// Return the number of stored-manifest decodes this instance performed.
    ///
    /// A memo hit is not a decode. Selection, near-miss attribution, and shard
    /// loading all read the same stored manifests, so this count is the pin
    /// that each distinct manifest is deserialized once per catalog (#3101).
    pub fn manifest_decode_count(&self) -> u64 {
        self.manifest_decodes.load(Ordering::Relaxed)
    }

    /// Return the number of whole-manifest inventory validations this instance
    /// performed.
    ///
    /// A memo hit is not a validation. Decoding one shard at a time used to
    /// revalidate every record id of the manifest per shard (#3101).
    pub fn manifest_inventory_validation_count(&self) -> u64 {
        self.manifest_inventory_validations.load(Ordering::Relaxed)
    }

    /// Validate one stored manifest's inventory at most once per catalog.
    fn validated_manifest_inventory(
        &self,
        manifest: &CompiledPackManifest,
    ) -> Result<(), CatalogError> {
        let digest = &manifest.content_sha256;
        if self
            .outside_capture()
            .verified_manifest_inventories
            .lock()
            .expect("semantic-pack inventory mutex poisoned")
            .contains(digest)
        {
            return Ok(());
        }
        validate_manifest_inventory(manifest).map_err(CatalogError::artifact)?;
        self.manifest_inventory_validations
            .fetch_add(1, Ordering::Relaxed);
        self.outside_capture()
            .verified_manifest_inventories
            .lock()
            .expect("semantic-pack inventory mutex poisoned")
            .insert(digest.clone());
        Ok(())
    }

    /// Decode one shard of a stored manifest after one inventory validation.
    fn decode_stored_shard(
        &self,
        manifest: &CompiledPackManifest,
        descriptor: &CompiledShardDescriptor,
        bytes: &[u8],
    ) -> Result<CompiledShard, CatalogError> {
        self.decode_stored_shard_with_census(manifest, descriptor, bytes)
            .map(|(shard, _)| shard)
    }

    fn decode_stored_shard_with_census(
        &self,
        manifest: &CompiledPackManifest,
        descriptor: &CompiledShardDescriptor,
        bytes: &[u8],
    ) -> Result<
        (
            CompiledShard,
            brokk_bifrost_semantic::analyzer::semantic_model::validate::ValidationCensus,
        ),
        CatalogError,
    > {
        self.validated_manifest_inventory(manifest)?;
        self.shard_validations.fetch_add(1, Ordering::Relaxed);
        brokk_bifrost_semantic::analyzer::semantic_model::artifact::decode_validated_shard_for_manifest_with_census(
            manifest,
            descriptor,
            bytes,
            &self.options.decode_limits,
        )
        .map_err(CatalogError::artifact)
    }

    /// Decode one stored manifest, reusing the decode of an equal digest.
    ///
    /// Callers read stored manifests by digest, so the memo is keyed by that
    /// digest and the decode re-proves it: a value the cache returns for a key
    /// is the value a miss would decode for the same key.
    fn decoded_manifest(
        &self,
        manifest_digest: &str,
        manifest_bytes: &[u8],
    ) -> Result<Arc<CompiledPackManifest>, CatalogError> {
        let mut memo = self
            .outside_capture()
            .decoded_manifests
            .lock()
            .expect("semantic-pack manifest memo mutex poisoned");
        cached_manifest(
            &mut memo,
            manifest_digest,
            &self.manifest_decodes,
            || Ok(manifest_bytes.to_vec()),
            &self.options.decode_limits,
        )
    }

    /// Decode one stored manifest, reading its bytes only on a memo miss.
    ///
    /// Candidate selection visits one row per (shard, selector), so a reader
    /// that pulled `manifest_bytes` per row moved the same multi-megabyte blob
    /// out of SQLite dozens of times per pack (#3101). The memo makes the read
    /// and the decode happen once per distinct digest.
    fn stored_manifest(
        &self,
        manifest_digest: &str,
    ) -> Result<Arc<CompiledPackManifest>, CatalogError> {
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.stored_manifest_on(&connection, manifest_digest)
    }

    fn stored_manifest_on(
        &self,
        connection: &Connection,
        manifest_digest: &str,
    ) -> Result<Arc<CompiledPackManifest>, CatalogError> {
        let mut memo = self
            .outside_capture()
            .decoded_manifests
            .lock()
            .expect("semantic-pack manifest memo mutex poisoned");
        cached_manifest(
            &mut memo,
            manifest_digest,
            &self.manifest_decodes,
            || {
                self.sql_statements.fetch_add(1, Ordering::Relaxed);
                read_manifest_on(&self.root, connection, manifest_digest)?
                    .ok_or(CatalogError::Unavailable)
            },
            &self.options.decode_limits,
        )
    }

    pub fn inventory_bounded(&self, max_packs: usize) -> Result<CatalogInventory, CatalogError> {
        let row_limit = max_packs.saturating_add(1);
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let mut pack_statement = connection
            .prepare(
                "SELECT manifest_digest, state
                 FROM catalog_packs
                 ORDER BY pack_id, pack_version, manifest_digest
                 LIMIT ?1",
            )
            .map_err(|error| CatalogError::sqlite("prepare catalog inventory", error))?;
        let pack_rows = pack_statement
            .query_map([i64::try_from(row_limit).unwrap_or(i64::MAX)], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| CatalogError::sqlite("query catalog inventory", error))?;
        let mut packs = BTreeMap::new();
        let mut complete = true;
        for row in pack_rows {
            let (manifest_digest, state) =
                row.map_err(|error| CatalogError::sqlite("read catalog inventory", error))?;
            let bytes =
                read_manifest_on(&self.root, &connection, &manifest_digest)?.ok_or_else(|| {
                    CatalogError::Integrity("inventory manifest disappeared".to_owned())
                })?;
            let manifest = self.decoded_manifest(&manifest_digest, &bytes)?;
            if packs.len() >= max_packs {
                complete = false;
                continue;
            }
            packs.insert(
                manifest.content_sha256.clone(),
                inventory_pack(&manifest, state),
            );
        }
        drop(pack_statement);

        let mut source_statement = connection
            .prepare(
                "SELECT manifest_digest, source_kind, source_id
                 FROM catalog_sources
                 ORDER BY manifest_digest, source_kind, source_id",
            )
            .map_err(|error| CatalogError::sqlite("prepare catalog inventory sources", error))?;
        let source_rows = source_statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|error| CatalogError::sqlite("query catalog inventory sources", error))?;
        for row in source_rows {
            let (manifest_digest, source_kind, source_id) =
                row.map_err(|error| CatalogError::sqlite("read catalog inventory source", error))?;
            if let Some(pack) = packs.get_mut(&manifest_digest) {
                let source_kind = DurablePackSourceKind::parse(&source_kind)?;
                pack.sources.push(CatalogPackInventorySource {
                    source_kind: CatalogPackSourceKind::from(source_kind).as_str().to_owned(),
                    source_id,
                });
            }
        }
        drop(source_statement);

        let mut activation_statement = connection
            .prepare(
                "SELECT scope_id, active_set_digest, manifest_digest, source_kind, source_id
                 FROM catalog_activations
                 ORDER BY manifest_digest, scope_id, source_kind, source_id",
            )
            .map_err(|error| {
                CatalogError::sqlite("prepare catalog inventory activations", error)
            })?;
        let activation_rows = activation_statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .map_err(|error| CatalogError::sqlite("query catalog inventory activations", error))?;
        for row in activation_rows {
            let (scope_id, active_set_digest, manifest_digest, source_kind, source_id) = row
                .map_err(|error| {
                    CatalogError::sqlite("read catalog inventory activation", error)
                })?;
            if let Some(pack) = packs.get_mut(&manifest_digest) {
                let source_kind = DurablePackSourceKind::parse(&source_kind)?;
                pack.catalog_activations
                    .push(CatalogPackInventoryActivation {
                        scope_id,
                        active_set_digest,
                        source_kind: CatalogPackSourceKind::from(source_kind).as_str().to_owned(),
                        source_id,
                    });
            }
        }
        drop(activation_statement);
        drop(connection);

        for (manifest_digest, pack) in &mut packs {
            pack.extraction = self.extraction_accounting(manifest_digest)?;
        }

        let session_packs = self
            .outside_capture()
            .session_packs
            .lock()
            .expect("semantic-pack session mutex poisoned");
        for session in session_packs.iter() {
            let digest = session.manifest.content_sha256.clone();
            if !packs.contains_key(&digest) && packs.len() >= max_packs {
                complete = false;
                continue;
            }
            let pack = packs
                .entry(digest)
                .or_insert_with(|| inventory_pack(&session.manifest, "session".to_owned()));
            let source = CatalogPackInventorySource {
                source_kind: CatalogPackSourceKind::from(session.source.kind)
                    .as_str()
                    .to_owned(),
                source_id: session.source.source_id.clone(),
            };
            if !pack.sources.contains(&source) {
                pack.sources.push(source);
            }
        }
        drop(session_packs);

        let mut session_activations = self
            .outside_capture()
            .session_activations
            .lock()
            .expect("semantic-pack session activation mutex poisoned");
        session_activations.retain(|_, activation| activation.owner.upgrade().is_some());
        for (scope_id, activation) in session_activations.iter() {
            for member in &activation.active_set.members {
                if let Some(pack) = packs.get_mut(&member.manifest_digest) {
                    pack.catalog_activations
                        .push(CatalogPackInventoryActivation {
                            scope_id: scope_id.clone(),
                            active_set_digest: activation.active_set.active_set_digest.clone(),
                            source_kind: activation_catalog_kind(member.source_kind)
                                .as_str()
                                .to_owned(),
                            source_id: member.source_id.clone(),
                        });
                }
            }
        }
        drop(session_activations);

        let mut packs = packs.into_values().collect::<Vec<_>>();
        for pack in &mut packs {
            pack.sources.sort_by(|left, right| {
                left.source_kind
                    .cmp(&right.source_kind)
                    .then_with(|| left.source_id.cmp(&right.source_id))
            });
            pack.catalog_activations.sort_by(|left, right| {
                left.scope_id
                    .cmp(&right.scope_id)
                    .then_with(|| left.source_kind.cmp(&right.source_kind))
                    .then_with(|| left.source_id.cmp(&right.source_id))
            });
        }
        packs.sort_by(|left, right| {
            left.pack_id
                .cmp(&right.pack_id)
                .then_with(|| left.pack_version.cmp(&right.pack_version))
                .then_with(|| {
                    left.manifest_content_sha256
                        .cmp(&right.manifest_content_sha256)
                })
        });
        Ok(CatalogInventory { complete, packs })
    }

    pub fn install(
        &self,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
    ) -> Result<InstallOutcome, CatalogError> {
        self.install_with(pack, source, None, |_, _, _| Ok(()))
    }

    pub fn install_release(
        &self,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
        extraction: &PackExtractionAccounting,
    ) -> Result<InstallOutcome, CatalogError> {
        validate_extraction_accounting(extraction)?;
        self.install_with(
            pack,
            source,
            Some(extraction),
            |transaction, manifest, _| {
                insert_extraction_accounting(transaction, &manifest.content_sha256, extraction)
            },
        )
    }

    /// Check the exact release install from stored objects.
    /// The caller has already verified index/manifest agreement and the
    /// consumed release assets. No distribution shard is read on success.
    pub fn exact_release_install_reusable<'a>(
        &'a self,
        expected: &ExpectedReleaseInstall<'_>,
        source: &DurablePackSource,
        extraction: &PackExtractionAccounting,
    ) -> Result<ReuseDecision<'a>, CatalogError> {
        let _scope = crate::profiling::scope("semantic_pack.release_bundle.exact_reuse");
        let manifest = expected.manifest;
        if expected.shard_digests.len() != manifest.shards.len()
            || crate::analyzer::semantic_model::csmi::sha256_hex(expected.manifest_bytes)
                != expected.manifest_object_digest
        {
            return Ok(ReuseDecision::Install);
        }
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.sql_statements.fetch_add(1, Ordering::Relaxed);
        let stored_manifest =
            read_available_manifest_on(&self.root, &connection, &manifest.content_sha256)?;
        if stored_manifest.as_deref() != Some(expected.manifest_bytes) {
            return Ok(ReuseDecision::Install);
        }
        self.sql_statements.fetch_add(1, Ordering::Relaxed);
        let mut statement = connection
            .prepare(
                "SELECT shard.shard_id, shard.descriptor_json, shard.stored_digest,
                    object.relative_path, object.stored_size
             FROM catalog_pack_shards AS shard
             JOIN catalog_objects AS object ON object.stored_digest = shard.stored_digest
             WHERE shard.manifest_digest = ?1 ORDER BY shard.ordinal",
            )
            .map_err(|error| CatalogError::sqlite("prepare stored release shards", error))?;
        let stored = statement
            .query_map([&manifest.content_sha256], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, u64>(4)?,
                ))
            })
            .map_err(|error| CatalogError::sqlite("query stored release shards", error))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| CatalogError::sqlite("read stored release shards", error))?;
        if stored.len() != manifest.shards.len() {
            return Ok(ReuseDecision::Install);
        }
        let mut certificates = Vec::with_capacity(stored.len());
        let mut markers = Vec::with_capacity(stored.len());
        for (descriptor, ((shard_id, descriptor_json, digest, _, _), expected_digest)) in manifest
            .shards
            .iter()
            .zip(stored.iter().zip(expected.shard_digests))
        {
            if shard_id != &descriptor.shard_id
                || digest != expected_digest
                || digest != &descriptor.stored_sha256
                || descriptor_json
                    != &serde_json::to_vec(descriptor)
                        .map_err(|error| CatalogError::Integrity(error.to_string()))?
            {
                return Ok(ReuseDecision::Install);
            }
            self.sql_statements.fetch_add(1, Ordering::Relaxed);
            let recorded: Option<(i64, i64)> = connection
                .query_row(
                    CERTIFIED_SHARD_SQL,
                    params![manifest.content_sha256, shard_id, SHARD_VALIDATION_VERSION],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|error| CatalogError::sqlite("release certificate", error))?;
            certificates.push(recorded.is_some_and(|(text, depth)| {
                usize::try_from(text)
                    .is_ok_and(|value| value <= self.options.decode_limits.max_text_bytes)
                    && usize::try_from(depth)
                        .is_ok_and(|value| value <= self.options.decode_limits.max_depth)
            }));
            self.sql_statements.fetch_add(1, Ordering::Relaxed);
            let indexed: bool = connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM catalog_semantic_rows_indexed_shards
                 WHERE manifest_digest=?1 AND shard_id=?2 AND index_version=4)",
                    params![manifest.content_sha256, shard_id],
                    |row| row.get(0),
                )
                .map_err(|error| CatalogError::sqlite("release publication marker", error))?;
            markers.push(indexed);
        }
        drop(statement);
        drop(connection);
        let mut shards = Vec::with_capacity(stored.len());
        let mut hydrated_count = 0u64;
        let mut hydrated_bytes = 0u64;
        let mut hydrated_ns = 0u128;
        let mut decoded_count = 0u64;
        let mut decoded_ns = 0u128;
        for (index, ((_, _, digest, relative_path, size), descriptor)) in
            stored.iter().zip(&manifest.shards).enumerate()
        {
            let _scope =
                crate::profiling::scope("semantic_pack.release_bundle.stored_hydrate_or_decode");
            self.object_reads.fetch_add(1, Ordering::Relaxed);
            let bytes = match storage::read(&self.root, relative_path, digest, *size) {
                Ok(bytes) => bytes,
                Err(
                    CatalogError::Integrity(_)
                    | CatalogError::ContentDefect(_)
                    | CatalogError::StoredObjectSizeMismatch { .. },
                ) => {
                    return Ok(ReuseDecision::Install);
                }
                Err(CatalogError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Ok(ReuseDecision::Install);
                }
                Err(error) => return Err(error),
            };
            let started = Instant::now();
            let (decoded, census) = if certificates[index] && markers[index] {
                let decoded = crate::analyzer::semantic_model::artifact::hydrate_certified_shard(
                    manifest,
                    descriptor,
                    &bytes,
                    &self.options.decode_limits,
                )
                .map_err(CatalogError::artifact)?;
                hydrated_count += 1;
                hydrated_bytes += bytes.len() as u64;
                hydrated_ns += started.elapsed().as_nanos();
                (decoded, Default::default())
            } else {
                let result = self.decode_stored_shard_with_census(manifest, descriptor, &bytes)?;
                decoded_count += 1;
                decoded_ns += started.elapsed().as_nanos();
                result
            };
            if !certificates[index] {
                let connection = self
                    .connection
                    .lock()
                    .expect("semantic-pack catalog connection mutex poisoned");
                record_shard_validation(
                    &connection,
                    &manifest.content_sha256,
                    &descriptor.shard_id,
                    census,
                )?;
            }
            shards.push(ValidatedShard {
                diagnostics: Vec::new(),
                descriptor: descriptor.clone(),
                bytes,
                selectors: decoded.activation().to_vec(),
                decoded,
                census,
            });
        }
        let validated = ValidatedPack {
            manifest: manifest.clone(),
            shards,
        };
        if manifest.language == "python" {
            let _scope =
                crate::profiling::scope("semantic_pack.release_bundle.python_profile_validation");
            let authored =
                crate::analyzer::semantic_model::artifact::authored_pack_from_decoded_shards(
                    manifest,
                    validated.shards.iter().map(|shard| &shard.decoded),
                );
            let diagnostics =
                crate::analyzer::semantic_model::validate::validate_csmi_profile_evidence(
                    &authored,
                );
            if !diagnostics.is_empty() {
                return Err(CatalogError::Integrity(format!(
                    "Python compiled pack has inconsistent full-pack evidence: {diagnostics:?}"
                )));
            }
        }
        if !self.unchanged_release_install(
            &validated,
            expected.manifest_bytes,
            source,
            extraction,
        )? {
            return Ok(ReuseDecision::Install);
        }
        if markers.iter().any(|indexed| !indexed) {
            let _scope = crate::profiling::scope("semantic_pack.release_bundle.reconcile");
            self.reconcile_installed_semantic_rows(&validated)?;
        }
        if std::env::var_os("BIFROST_TIMING").is_some() {
            eprintln!(
                "6397-m0 catalog pack={} stored_hashed_bytes={} hydrated_count={} hydrated_bytes={} hydrated_ns={} decoded_count={} decoded_ns={} reconciled_shards={}",
                manifest.pack_id,
                2 * (stored.iter().map(|row| row.4).sum::<u64>()
                    + expected.manifest_bytes.len() as u64),
                hydrated_count,
                hydrated_bytes,
                hydrated_ns,
                decoded_count,
                decoded_ns,
                markers.iter().filter(|indexed| !**indexed).count(),
            );
        }
        let reconciled = markers.iter().filter(|indexed| !**indexed).count();
        match self.lease(
            &manifest.content_sha256,
            "release-bootstrap",
            Duration::from_secs(300),
        ) {
            Ok(lease) if decoded_count > 0 || reconciled > 0 => Ok(ReuseDecision::Repaired {
                lease,
                decoded: decoded_count as usize,
                reconciled,
            }),
            Ok(lease) => Ok(ReuseDecision::Reusable { lease }),
            Err(CatalogError::Unavailable) => Ok(ReuseDecision::StaleOrUnavailable),
            Err(error) => Err(error),
        }
    }

    /// Install a release pack and return an opaque proof of the exact source
    /// row committed by the catalog. Callers cannot construct this proof from
    /// asserted release metadata.
    pub fn install_release_for_receipt(
        &self,
        release: &AcquisitionReceiptRelease,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
        extraction: &PackExtractionAccounting,
    ) -> Result<(InstallOutcome, AcquisitionReceiptSource), CatalogError> {
        let release_digest = release.digest()?;
        validate_extraction_accounting(extraction)?;
        let validated = validate_pack(pack, &self.options.decode_limits)?;
        let install = if self.unchanged_release_install(
            &validated,
            &pack.manifest_bytes,
            source,
            extraction,
        )? {
            self.reconcile_installed_semantic_rows(&validated)?;
            InstallOutcome {
                diagnostics: validated
                    .shards
                    .iter()
                    .flat_map(|shard| shard.diagnostics.iter().cloned())
                    .collect(),
                manifest_digest: validated.manifest.content_sha256,
                inserted_manifest: false,
                inserted_objects: 0,
            }
        } else {
            self.install_release(pack, source, extraction)?
        };
        let proof = AcquisitionReceiptSource {
            release_digest,
            manifest_digest: install.manifest_digest.clone(),
            source: source.clone(),
        };
        Ok((install, proof))
    }

    /// Install a release-provided production as an exact generated entry.
    ///
    /// The release source, extraction accounting, generated mapping, manifest,
    /// and shard rows are committed by one catalog transaction. A synthetic
    /// `generated` source row preserves the invariant used by
    /// [`Self::generated_production`], while `source` retains the release
    /// provenance for inventory and garbage-collection purposes.
    pub fn install_release_generated(
        &self,
        key: &GeneratedProductionKey,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
        extraction: &PackExtractionAccounting,
        slots: &[brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact],
    ) -> Result<GeneratedInstallOutcome, CatalogError> {
        if slots.is_empty() {
            return Err(CatalogError::Integrity(
                "generated release installation requires verified input slots".into(),
            ));
        }
        let generated_source = DurablePackSource {
            kind: DurablePackSourceKind::Generated,
            source_id: key.source_id(),
        };
        self.install_generated_with(
            key,
            pack,
            source,
            Some(extraction),
            || validate_extraction_accounting(extraction),
            |transaction, manifest, now| {
                insert_extraction_accounting(transaction, &manifest.content_sha256, extraction)?;
                insert_generated_production(transaction, key, manifest, now)?;
                Self::insert_production_inputs(transaction, key, slots)?;
                insert_source(
                    transaction,
                    &manifest.content_sha256,
                    &generated_source,
                    now,
                )
            },
        )
    }

    pub fn install_legacy_release_generated(
        &self,
        key: &GeneratedProductionKey,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
        extraction: &PackExtractionAccounting,
    ) -> Result<GeneratedInstallOutcome, CatalogError> {
        let generated_source = DurablePackSource {
            kind: DurablePackSourceKind::Generated,
            source_id: key.source_id(),
        };
        self.install_generated_with(
            key,
            pack,
            source,
            Some(extraction),
            || validate_extraction_accounting(extraction),
            |transaction, manifest, now| {
                insert_extraction_accounting(transaction, &manifest.content_sha256, extraction)?;
                insert_generated_production(transaction, key, manifest, now)?;
                insert_source(
                    transaction,
                    &manifest.content_sha256,
                    &generated_source,
                    now,
                )
            },
        )
    }

    /// Install a release-generated pack and return opaque proofs for both the
    /// release provenance and canonical generated-production source rows.
    pub fn install_release_generated_for_receipt(
        &self,
        release: &AcquisitionReceiptRelease,
        key: &GeneratedProductionKey,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
        extraction: &PackExtractionAccounting,
        slots: &[brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact],
    ) -> Result<(GeneratedInstallOutcome, Vec<AcquisitionReceiptSource>), CatalogError> {
        // Check the capture boundary before taking locks or writing.
        self.outside_capture();
        if slots.is_empty() {
            return Err(CatalogError::Integrity(
                "generated release installation requires verified input slots".into(),
            ));
        }
        let release_digest = release.digest()?;
        validate_generated_pack_identity(key, &pack.manifest)?;
        validate_extraction_accounting(extraction)?;
        let validated = validate_pack(pack, &self.options.decode_limits)?;
        let generated_source = DurablePackSource {
            kind: DurablePackSourceKind::Generated,
            source_id: key.source_id(),
        };
        let recovering = self
            .missing_generated_objects
            .lock()
            .expect("generated recovery mutex poisoned")
            .contains_key(&validated.manifest.content_sha256);
        let unchanged = !recovering
            && self.unchanged_release_install(
                &validated,
                &pack.manifest_bytes,
                source,
                extraction,
            )?
            && self.exact_verified_install_present(
                &validated,
                &pack.manifest_bytes,
                &generated_source,
            )?
            && self.generated_production(key)?.is_some_and(|production| {
                production.manifest_digest == validated.manifest.content_sha256
            });
        let installation = if unchanged {
            self.reconcile_installed_semantic_rows(&validated)?;
            GeneratedInstallOutcome {
                production: GeneratedProduction {
                    key: key.clone(),
                    manifest_digest: validated.manifest.content_sha256.clone(),
                    completeness: validated.manifest.completeness,
                },
                install: InstallOutcome {
                    diagnostics: validated
                        .shards
                        .iter()
                        .flat_map(|shard| shard.diagnostics.iter().cloned())
                        .collect(),
                    manifest_digest: validated.manifest.content_sha256,
                    inserted_manifest: false,
                    inserted_objects: 0,
                },
            }
        } else {
            self.install_release_generated(key, pack, source, extraction, slots)?
        };
        let manifest_digest = installation.install.manifest_digest.clone();
        Ok((
            installation,
            vec![
                AcquisitionReceiptSource {
                    release_digest: release_digest.clone(),
                    manifest_digest: manifest_digest.clone(),
                    source: source.clone(),
                },
                AcquisitionReceiptSource {
                    release_digest,
                    manifest_digest,
                    source: DurablePackSource {
                        kind: DurablePackSourceKind::Generated,
                        source_id: key.source_id(),
                    },
                },
            ],
        ))
    }

    pub fn install_legacy_release_generated_for_receipt(
        &self,
        release: &AcquisitionReceiptRelease,
        key: &GeneratedProductionKey,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
        extraction: &PackExtractionAccounting,
    ) -> Result<(GeneratedInstallOutcome, Vec<AcquisitionReceiptSource>), CatalogError> {
        // Check the capture boundary before taking locks or writing.
        self.outside_capture();
        let release_digest = release.digest()?;
        validate_generated_pack_identity(key, &pack.manifest)?;
        validate_extraction_accounting(extraction)?;
        let validated = validate_pack(pack, &self.options.decode_limits)?;
        let generated_source = DurablePackSource {
            kind: DurablePackSourceKind::Generated,
            source_id: key.source_id(),
        };
        let recovering = self
            .missing_generated_objects
            .lock()
            .expect("generated recovery mutex poisoned")
            .contains_key(&validated.manifest.content_sha256);
        let unchanged = !recovering
            && self.unchanged_release_install(
                &validated,
                &pack.manifest_bytes,
                source,
                extraction,
            )?
            && self.exact_verified_install_present(
                &validated,
                &pack.manifest_bytes,
                &generated_source,
            )?
            && self.generated_production(key)?.is_some_and(|production| {
                production.manifest_digest == validated.manifest.content_sha256
            });
        let installation = if unchanged {
            self.reconcile_installed_semantic_rows(&validated)?;
            GeneratedInstallOutcome {
                production: GeneratedProduction {
                    key: key.clone(),
                    manifest_digest: validated.manifest.content_sha256.clone(),
                    completeness: validated.manifest.completeness,
                },
                install: InstallOutcome {
                    diagnostics: validated
                        .shards
                        .iter()
                        .flat_map(|shard| shard.diagnostics.iter().cloned())
                        .collect(),
                    manifest_digest: validated.manifest.content_sha256,
                    inserted_manifest: false,
                    inserted_objects: 0,
                },
            }
        } else {
            self.install_legacy_release_generated(key, pack, source, extraction)?
        };
        let manifest_digest = installation.install.manifest_digest.clone();
        Ok((
            installation,
            vec![
                AcquisitionReceiptSource {
                    release_digest: release_digest.clone(),
                    manifest_digest: manifest_digest.clone(),
                    source: source.clone(),
                },
                AcquisitionReceiptSource {
                    release_digest,
                    manifest_digest,
                    source: DurablePackSource {
                        kind: DurablePackSourceKind::Generated,
                        source_id: key.source_id(),
                    },
                },
            ],
        ))
    }

    /// Whether a verified durable pack carries exactly this source identity.
    ///
    /// A source may identify several manifests in one release, so this query
    /// intentionally does not require a manifest digest. It is read-only and
    /// does not hydrate or validate shard bytes.
    pub fn durable_source_present(&self, source: &DurablePackSource) -> Result<bool, CatalogError> {
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        connection
            .query_row(
                "SELECT EXISTS(
                   SELECT 1
                   FROM catalog_sources AS sources
                   JOIN catalog_packs AS packs
                     ON packs.manifest_digest = sources.manifest_digest
                   WHERE sources.source_kind = ?1
                     AND sources.source_id = ?2
                     AND packs.state = 'verified'
                 )",
                params![source.kind.as_str(), &source.source_id],
                |row| row.get(0),
            )
            .map_err(|error| CatalogError::sqlite("check durable pack source", error))
    }

    pub fn extraction_accounting(
        &self,
        manifest_digest: &str,
    ) -> Result<Option<PackExtractionAccounting>, CatalogError> {
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        Self::extraction_accounting_on(&connection, manifest_digest)
    }

    fn extraction_accounting_on(
        connection: &Connection,
        manifest_digest: &str,
    ) -> Result<Option<PackExtractionAccounting>, CatalogError> {
        let counts = connection
            .query_row(
                "SELECT reject_count, suppressed_reject_count, error_reject_count
                 FROM catalog_pack_extraction_accounting
                 WHERE manifest_digest = ?1",
                [manifest_digest],
                |row| {
                    Ok((
                        row.get::<_, u64>(0)?,
                        row.get::<_, u64>(1)?,
                        row.get::<_, u64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| CatalogError::sqlite("read pack extraction accounting", error))?;
        let Some((reject_count, suppressed_reject_count, error_reject_count)) = counts else {
            return Ok(None);
        };
        let mut statement = connection
            .prepare(
                "SELECT declaration, reason
                 FROM catalog_pack_extraction_gaps
                 WHERE manifest_digest = ?1
                 ORDER BY ordinal",
            )
            .map_err(|error| CatalogError::sqlite("prepare pack extraction gaps", error))?;
        let rows = statement
            .query_map([manifest_digest], |row| {
                Ok(PackExtractionGap {
                    declaration: row.get(0)?,
                    reason: row.get(1)?,
                })
            })
            .map_err(|error| CatalogError::sqlite("query pack extraction gaps", error))?;
        let gaps = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| CatalogError::sqlite("read pack extraction gap", error))?;
        let mut statement = connection
            .prepare(
                "SELECT source_entry, reason
                 FROM catalog_pack_extraction_source_entries
                 WHERE manifest_digest = ?1
                 ORDER BY ordinal",
            )
            .map_err(|error| {
                CatalogError::sqlite("prepare pack extraction source entries", error)
            })?;
        let rows = statement
            .query_map([manifest_digest], |row| {
                Ok(PackExtractionSourceEntry {
                    source_entry: row.get(0)?,
                    reason: row.get(1)?,
                })
            })
            .map_err(|error| CatalogError::sqlite("query pack extraction source entries", error))?;
        let source_entries = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| CatalogError::sqlite("read pack extraction source entry", error))?;
        Ok(Some(PackExtractionAccounting {
            reject_count,
            suppressed_reject_count,
            error_reject_count,
            gaps,
            source_entries,
        }))
    }

    fn insert_production_inputs(
        transaction: &rusqlite::Transaction<'_>,
        key: &GeneratedProductionKey,
        slots: &[brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact],
    ) -> Result<(), CatalogError> {
        assert!(slots.windows(2).all(|pair| pair[0] < pair[1]));
        transaction
            .execute(
                "DELETE FROM catalog_production_inputs WHERE production_digest=?1",
                [key.production_digest()],
            )
            .map_err(|e| CatalogError::sqlite("replace production inputs", e))?;
        for (ordinal, slot) in slots.iter().enumerate() {
            let role = serde_json::to_value(slot.role)
                .map_err(|e| CatalogError::Integrity(e.to_string()))?;
            let kind = serde_json::to_value(slot.kind)
                .map_err(|e| CatalogError::Integrity(e.to_string()))?;
            transaction.execute("INSERT INTO catalog_production_inputs(production_digest,ordinal,slot_count,role,kind,module,sha256) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![key.production_digest(),ordinal,slots.len(),role.as_str().expect("role string"),kind.as_str().expect("kind string"),slot.module,slot.sha256.as_slice()])
                .map_err(|e| CatalogError::sqlite("insert production input", e))?;
        }
        Ok(())
    }

    /// Restore only a complete canonical set; a missing prefix or suffix is a miss.
    pub fn generated_input_slots(
        &self,
        key: &GeneratedProductionKey,
    ) -> Result<
        Option<Vec<brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact>>,
        CatalogError,
    > {
        let connection = self.connection.lock().expect("catalog mutex poisoned");
        Self::generated_input_slots_on(&connection, key)
    }

    fn generated_input_slots_on(
        connection: &Connection,
        key: &GeneratedProductionKey,
    ) -> Result<
        Option<Vec<brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact>>,
        CatalogError,
    > {
        use brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact;
        let mut statement = connection.prepare("SELECT ordinal,slot_count,role,kind,module,sha256 FROM catalog_production_inputs WHERE production_digest=?1 ORDER BY ordinal")
            .map_err(|e| CatalogError::sqlite("prepare production inputs",e))?;
        let rows = statement
            .query_map([key.production_digest()], |r| {
                Ok((
                    r.get::<_, usize>(0)?,
                    r.get::<_, usize>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                ))
            })
            .map_err(|e| CatalogError::sqlite("read production inputs", e))?;
        let mut slots = Vec::new();
        let mut count = None;
        for row in rows {
            let (ordinal, total, role, kind, module, sha) =
                row.map_err(|e| CatalogError::sqlite("decode production input", e))?;
            if ordinal != slots.len() || count.is_some_and(|n| n != total) {
                return Ok(None);
            }
            count = Some(total);
            let Ok(role) = serde_json::from_value(serde_json::Value::String(role)) else {
                return Ok(None);
            };
            let Ok(kind) = serde_json::from_value(serde_json::Value::String(kind)) else {
                return Ok(None);
            };
            let Ok(sha256) = sha.try_into() else {
                return Ok(None);
            };
            slots.push(VerifiedRawArtifact {
                role,
                kind,
                module,
                sha256,
            });
        }
        if count != Some(slots.len()) || slots.is_empty() || !slots.windows(2).all(|p| p[0] < p[1])
        {
            return Ok(None);
        }
        Ok(Some(slots))
    }

    pub fn install_generated(
        &self,
        key: &GeneratedProductionKey,
        pack: &CompiledSemanticModelPack,
        slots: &[brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact],
    ) -> Result<GeneratedInstallOutcome, CatalogError> {
        if slots.is_empty() {
            return Err(CatalogError::Integrity(
                "generated installation requires verified input slots".into(),
            ));
        }
        let source = DurablePackSource {
            kind: DurablePackSourceKind::Generated,
            source_id: key.source_id(),
        };
        self.install_generated_with(
            key,
            pack,
            &source,
            None,
            || Ok(()),
            |transaction, manifest, now| {
                insert_generated_production(transaction, key, manifest, now)?;
                Self::insert_production_inputs(transaction, key, slots)
            },
        )
    }

    pub fn install_generated_with_exact_go_source(
        &self,
        key: &GeneratedProductionKey,
        pack: &CompiledSemanticModelPack,
        artifact: &ExactArtifact,
        packages: &[GoPinnedPackage],
        slots: &[brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact],
    ) -> Result<GeneratedInstallOutcome, CatalogError> {
        if slots.is_empty() {
            return Err(CatalogError::Integrity(
                "generated installation requires verified input slots".into(),
            ));
        }
        let source = DurablePackSource {
            kind: DurablePackSourceKind::Generated,
            source_id: key.source_id(),
        };
        self.install_generated_with(
            key,
            pack,
            &source,
            None,
            || validate_exact_go_source(artifact, packages),
            |transaction, manifest, now| {
                insert_generated_production(transaction, key, manifest, now)?;
                Self::insert_production_inputs(transaction, key, slots)?;
                insert_exact_go_source_rows(
                    transaction,
                    &manifest.content_sha256,
                    artifact,
                    packages,
                )
            },
        )
    }

    fn install_generated_with(
        &self,
        key: &GeneratedProductionKey,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
        expected_extraction: Option<&PackExtractionAccounting>,
        validate_install: impl FnOnce() -> Result<(), CatalogError>,
        record_install: impl FnOnce(
            &Transaction<'_>,
            &CompiledPackManifest,
            i64,
        ) -> Result<(), CatalogError>,
    ) -> Result<GeneratedInstallOutcome, CatalogError> {
        validate_generated_pack_identity(key, &pack.manifest)?;
        validate_install()?;
        let was_purely_local_before = if source.kind == DurablePackSourceKind::PreShipped {
            let connection = self
                .connection
                .lock()
                .expect("semantic-pack catalog connection mutex poisoned");
            connection
                .query_row(
                    "SELECT EXISTS(
                       SELECT 1 FROM catalog_sources
                       WHERE manifest_digest = ?1
                         AND source_kind = 'generated'
                         AND source_id = ?2
                     ) AND NOT EXISTS(
                       SELECT 1 FROM catalog_sources
                       WHERE manifest_digest = ?1
                         AND source_kind = 'pre_shipped'
                     )",
                    params![&pack.manifest.content_sha256, key.source_id()],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(|error| {
                    CatalogError::sqlite("check prior local generated provenance", error)
                })?
        } else {
            false
        };
        let source_kind = source.kind;
        let install = self.install_with(
            pack,
            source,
            expected_extraction,
            |transaction, manifest, now| {
                record_install(transaction, manifest, now)?;
                let preserve_local_marker = if source_kind == DurablePackSourceKind::Generated {
                    transaction
                        .query_row(
                            "SELECT EXISTS(
                               SELECT 1 FROM catalog_sources
                               WHERE manifest_digest = ?1
                                 AND source_kind = 'pre_shipped'
                             )",
                            [&manifest.content_sha256],
                            |row| row.get::<_, bool>(0),
                        )
                        .map_err(|error| {
                            CatalogError::sqlite("check pre_shipped generated overlap", error)
                        })?
                } else {
                    was_purely_local_before
                };
                if preserve_local_marker {
                    insert_source(
                        transaction,
                        &manifest.content_sha256,
                        &DurablePackSource {
                            kind: DurablePackSourceKind::Generated,
                            source_id: format!("local-{}", key.source_id()),
                        },
                        now,
                    )?;
                }
                Ok(())
            },
        )?;
        let production = GeneratedProduction {
            key: key.clone(),
            manifest_digest: install.manifest_digest.clone(),
            completeness: pack.manifest.completeness,
        };
        self.publish_shared_generated(&production);
        Ok(GeneratedInstallOutcome {
            production,
            install,
        })
    }

    pub fn register_exact_go_source(
        &self,
        manifest_digest: &str,
        artifact: &ExactArtifact,
        packages: &[GoPinnedPackage],
    ) -> Result<(), CatalogError> {
        self.require_writable()?;
        validate_exact_go_source(artifact, packages)?;
        let mut connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.begin_publication_mutation(&connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| CatalogError::sqlite("begin exact Go source registration", error))?;
        let applicable: bool = transaction
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM catalog_packs
                   WHERE manifest_digest = ?1
                     AND state = 'verified'
                     AND language = 'go')",
                [manifest_digest],
                |row| row.get(0),
            )
            .map_err(|error| CatalogError::sqlite("check exact Go source publication", error))?;
        if !applicable {
            return Err(CatalogError::Unavailable);
        }
        insert_exact_go_source_rows(&transaction, manifest_digest, artifact, packages)?;
        transaction
            .commit()
            .map_err(|error| CatalogError::sqlite("commit exact Go source registration", error))?;
        self.record_mutation();
        Ok(())
    }

    /// Record that `key` can be found again from a read-free source identity.
    ///
    /// The identity is derived by the ecosystem adapter from cheap filesystem
    /// metadata rather than artifact bytes (see
    /// `dependency_source_identity`), so a later process can ask for this
    /// production before it reads anything. The recorded row only names the
    /// production; [`Self::generated_production_by_source_identity`] still
    /// resolves it through the fully verified key path, and the row disappears
    /// with the production it names.
    ///
    /// The row is keyed by the current `GENERATED_PRODUCTION_CACHE_VERSION`, so
    /// a catalog shared by binaries at different cache epochs keeps one mapping
    /// per epoch instead of letting the newest one hide the mapping a running
    /// binary learned.
    pub fn install_generated_source_identity(
        &self,
        source_identity: &str,
        key: &GeneratedProductionKey,
    ) -> Result<(), CatalogError> {
        self.require_writable()?;
        if !is_lower_sha256(source_identity) {
            return Err(CatalogError::Integrity(
                "generated source identity must be a lowercase SHA-256 digest".to_owned(),
            ));
        }
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let inserted = connection
            .execute(
                "INSERT OR REPLACE INTO catalog_generated_source_identities(
                   source_identity, producer_name, producer_version, schema_version,
                   generated_cache_version, production_digest, created_at
                 )
                 SELECT ?1, ?2, ?3, ?4, ?5, gp.production_digest, ?6
                 FROM catalog_generated_productions AS gp
                 WHERE gp.production_digest = ?7
                   AND gp.producer_name = ?2
                   AND gp.producer_version = ?3
                   AND gp.schema_version = ?4",
                params![
                    source_identity,
                    key.producer_name(),
                    key.producer_version(),
                    key.schema_version(),
                    GENERATED_PRODUCTION_CACHE_VERSION,
                    crate::cache_db::now_unix_seconds(),
                    key.production_digest(),
                ],
            )
            .map_err(|error| CatalogError::sqlite("install generated source identity", error))?;
        if inserted != 1 {
            return Err(CatalogError::Integrity(format!(
                "generated production {} is not installed, so its source identity cannot be recorded",
                key.production_digest()
            )));
        }
        drop(connection);
        if let Some(shared) = self.shared_generated_catalog() {
            // Failure of the optional host mapping does not invalidate the
            // local identity just committed. A later local hit retries it.
            if let Err(error) = shared.install_generated_source_identity(source_identity, key) {
                eprintln!(
                    "could not mirror generated source identity to the host cache; retaining the workspace identity: {error}"
                );
            }
        }
        Ok(())
    }

    /// Look up the generated production a read-free source identity was learned
    /// under, without reading or hashing the artifacts that identity describes.
    ///
    /// The row only names a candidate input digest. The returned production
    /// comes from [`Self::generated_production`], which re-validates the key,
    /// the manifest, and every shard row, so a partially deleted or quarantined
    /// production reads as a miss here. Callers treat that miss, and any error,
    /// as "read the artifacts and use the exact path instead".
    pub fn generated_production_by_source_identity(
        &self,
        source_identity: &str,
        producer: &crate::analyzer::semantic_model::Producer,
        schema_version: u32,
    ) -> Result<Option<GeneratedProduction>, CatalogError> {
        self.generated_production_by_source_identity_for_release(
            source_identity,
            producer,
            schema_version,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        )
    }

    pub fn generated_production_by_source_identity_for_release(
        &self,
        source_identity: &str,
        producer: &crate::analyzer::semantic_model::Producer,
        schema_version: u32,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<Option<GeneratedProduction>, CatalogError> {
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let row = connection
            .query_row(
                GENERATED_SOURCE_IDENTITY_LOOKUP,
                params![
                    source_identity,
                    &producer.name,
                    &producer.version,
                    schema_version,
                    GENERATED_PRODUCTION_CACHE_VERSION,
                ],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(|error| CatalogError::sqlite("lookup generated source identity", error))?;
        drop(connection);
        let Some((production_digest, input_digest)) = row else {
            let Some(shared) = self.shared_generated_catalog() else {
                return Ok(None);
            };
            let Some(production) = self.import_shared_generated(shared, || {
                shared.generated_production_by_source_identity_for_release(
                    source_identity,
                    producer,
                    schema_version,
                    release_selection,
                )
            })?
            else {
                return Ok(None);
            };
            self.install_generated_source_identity(source_identity, &production.key)?;
            return Ok(Some(production));
        };
        let key = GeneratedProductionKey::new(
            input_digest,
            &producer.name,
            &producer.version,
            schema_version,
        )?;
        debug_assert_eq!(
            key.production_digest(),
            production_digest,
            "a source-identity row must name the production its stored key derives"
        );
        self.generated_production_for_release(&key, release_selection)
    }

    /// Look up the cached generated pack for `key`.
    ///
    /// This lookup is metadata only. It decodes the manifest, checks the key
    /// and producer identity, and confirms in one query that the catalog still
    /// holds a shard row joined to an object row for every manifest
    /// descriptor. It does not read or decode shard bytes. The pack row's
    /// `state = 'verified'`, written inside the install transaction after
    /// `validate_pack` decoded every shard, is the validation record, and the
    /// query requires it. The stored bytes are verified again by
    /// `storage::read` when a shard is loaded, and `load` quarantines a
    /// corrupt object there. Healthy lookups do no object IO (#2875). A marked
    /// publication gets at most one full recovery check; a known negative then
    /// requires same-handle installation or reopening instead of repeated IO.
    pub fn generated_production(
        &self,
        key: &GeneratedProductionKey,
    ) -> Result<Option<GeneratedProduction>, CatalogError> {
        self.generated_production_for_release(
            key,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        )
    }

    pub fn generated_production_for_release(
        &self,
        key: &GeneratedProductionKey,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<Option<GeneratedProduction>, CatalogError> {
        // Check the capture boundary before taking locks or writing.
        self.outside_capture();
        let mut connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|error| CatalogError::sqlite("begin generated publication snapshot", error))?;
        let row = transaction
            .query_row(
                "SELECT v.input_digest, v.producer_name, v.producer_version,
                        v.schema_version, v.manifest_digest,
                        EXISTS(SELECT 1 FROM catalog_packs p JOIN catalog_objects o
                          ON o.stored_digest=p.manifest_object_digest
                          WHERE p.manifest_digest=v.manifest_digest)
                 FROM catalog_verified_generated_productions v
                 WHERE v.production_digest = ?1",
                [&key.production_digest],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, u32>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, bool>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| CatalogError::sqlite("lookup generated production", error))?;
        let Some((
            input_digest,
            producer_name,
            producer_version,
            schema_version,
            manifest_digest,
            manifest_object_present,
        )) = row
        else {
            transaction.commit().map_err(|error| {
                CatalogError::sqlite("release generated publication snapshot", error)
            })?;
            drop(connection);
            let Some(shared) = self.shared_generated_catalog() else {
                return Ok(None);
            };
            return self.import_shared_generated(shared, || {
                shared.generated_production_for_release(key, release_selection)
            });
        };
        let recovery = self
            .missing_generated_objects
            .lock()
            .expect("generated recovery mutex poisoned")
            .get(&manifest_digest)
            .copied();
        let marked = recovery.is_some();
        let validated = (|| -> Result<Option<GeneratedProduction>, CatalogError> {
            if recovery == Some(GeneratedRecoveryState::RegenerationRequired) {
                return Ok(None);
            }
            if !manifest_object_present {
                return Err(CatalogError::IncompletePublication {
                    missing_manifest_object: true,
                    missing_shards: Vec::new(),
                });
            }
            if Self::generated_input_slots_on(&transaction, key)?.is_none() {
                return Ok(None);
            }
            let stored_key = GeneratedProductionKey::new(
                input_digest,
                producer_name,
                producer_version,
                schema_version,
            )?;
            if stored_key != *key {
                return Err(CatalogError::Integrity(
                    "generated-production row does not match its canonical key".to_owned(),
                ));
            }
            let manifest = match self.stored_manifest_on(&transaction, &manifest_digest) {
                Ok(manifest) => manifest,
                // Install publishes objects before its atomic row transaction,
                // and GC protects every linked object. A missing object in an
                // otherwise verified generated publication needs regeneration
                // from the same inputs, never a content verdict (#14415).
                Err(CatalogError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Ok(None);
                }
                Err(CatalogError::StoredObjectSizeMismatch { .. }) => return Ok(None),
                Err(error) => return Err(error),
            };
            if !brokk_bifrost_semantic::analyzer::semantic_model::catalog::generated_production_admitted_for_release(
                &transaction,
                &manifest_digest,
                &manifest.pack_id,
                &manifest.version,
                &key.production_digest,
                release_selection,
            )? {
                return Ok(None);
            }
            validate_generated_pack_identity(key, &manifest)?;
            Self::validate_generated_shard_rows_on(&transaction, &manifest_digest, &manifest)?;
            Ok(Some(GeneratedProduction {
                key: stored_key,
                manifest_digest: manifest_digest.clone(),
                completeness: manifest.completeness,
            }))
        })();
        let released = transaction
            .commit()
            .map_err(|error| CatalogError::sqlite("release generated publication snapshot", error));
        drop(connection);
        let validated = match (validated, released) {
            (result, Ok(())) => result,
            (Ok(_), Err(error)) => return Err(error),
            (Err(load), Err(cleanup)) => {
                return Err(CatalogError::LoadAndCleanup {
                    load: Box::new(load),
                    cleanup: Box::new(cleanup),
                    operation: "release generated publication snapshot",
                });
            }
        };
        match validated {
            Ok(Some(production)) => {
                if marked {
                    // Only marked recovery lookups pay for complete object IO.
                    // An unrelated catalog write cannot certify these files.
                    if !self.verify_marked_generated_publication(key, &manifest_digest)? {
                        return Ok(None);
                    }
                }
                self.retain_shared_generated(&production);
                Ok(Some(production))
            }
            Ok(None) | Err(CatalogError::IncompletePublication { .. }) => Ok(None),
            Err(error) => {
                if marked
                    && matches!(
                        error,
                        CatalogError::ContentDefect(_)
                            | CatalogError::StoredObjectSizeMismatch { .. }
                    )
                {
                    return Ok(None);
                }
                let CatalogError::ContentDefect(ref defect) = error else {
                    return Err(error);
                };
                if self.mode == CatalogOpenMode::ReadWrite {
                    self.quarantine(&manifest_digest, defect)?;
                } else {
                    self.reject_manifest(&manifest_digest)?;
                }
                Ok(None)
            }
        }
    }

    fn verify_marked_generated_publication(
        &self,
        key: &GeneratedProductionKey,
        digest: &str,
    ) -> Result<bool, CatalogError> {
        let verified = self.check_generated_recovery(digest, || {
            let validated = self.read_validated_publication(digest)?;
            validate_generated_pack_identity(key, &validated.manifest)?;
            for shard in &validated.shards {
                check_catalog_shard_origin(
                    crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated,
                    &shard.decoded,
                )?;
            }
            Ok(())
        });
        match verified {
            Ok(()) => Ok(true),
            Err(error) if generated_recovery_failure(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn check_generated_recovery(
        &self,
        digest: &str,
        check: impl FnOnce() -> Result<(), CatalogError>,
    ) -> Result<(), CatalogError> {
        // Check the capture boundary before taking locks or writing.
        self.outside_capture();
        // Marked publications are rare. Keep install exclusion through this
        // full object IO and its verdict so a delayed failure cannot undo a
        // same-handle successful install. This deliberately makes unrelated
        // discovery/cache-identity reads wait during marked recovery and decode.
        // A per-publication gate needs an ABA-safe observation witness and a
        // separate protocol. Healthy lookups never take this recovery path.
        let _rejected = self
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned");
        let state = self
            .missing_generated_objects
            .lock()
            .expect("generated recovery mutex poisoned")
            .get(digest)
            .copied();
        match state {
            // Installation may have cleared a Pending marker after the caller
            // observed it. Its successful publication needs no recovery check.
            None => return Ok(()),
            Some(GeneratedRecoveryState::RegenerationRequired) => {
                return Err(CatalogError::Unavailable);
            }
            Some(GeneratedRecoveryState::PendingVerification(_)) => {}
        }
        let result = (|| {
            if let Some(GeneratedRecoveryState::PendingVerification(Some(ordinal))) = state {
                self.check_implicated_generated_object(digest, ordinal)?;
            }
            check()
        })();
        let desired = match &result {
            Ok(()) => None,
            Err(error) if generated_recovery_failure(error) => {
                Some(GeneratedRecoveryState::RegenerationRequired)
            }
            Err(_) => state,
        };
        let connection = self.connection.lock().expect("catalog mutex poisoned");
        let mutation = self.set_generated_recovery_on(&connection, digest, desired);
        match (result, mutation) {
            (result, Ok(())) => result,
            (Ok(()), Err(error)) => Err(error),
            (Err(load), Err(cleanup)) => Err(CatalogError::LoadAndCleanup {
                load: Box::new(load),
                cleanup: Box::new(cleanup),
                operation: "publish generated recovery state",
            }),
        }
    }

    // Recheck only the object whose failure created this warm marker. The
    // manifest memo already established its logical binding; a fresh, unbound
    // manifest failure must not hide confirmed loss of this linked shard.
    fn check_implicated_generated_object(
        &self,
        digest: &str,
        ordinal: usize,
    ) -> Result<(), CatalogError> {
        let connection = self.connection.lock().expect("catalog mutex poisoned");
        let manifest = self
            .outside_capture()
            .decoded_manifests
            .lock()
            .expect("semantic-pack manifest memo mutex poisoned")
            .entries
            .get(digest)
            .cloned();
        let Some(manifest) = manifest else {
            // Memo eviction removes the binding evidence. Full verification
            // below must establish it again before drawing any conclusion.
            return Ok(());
        };
        let key = connection.query_row(
            "SELECT input_digest,producer_name,producer_version,schema_version FROM catalog_generated_productions WHERE manifest_digest=?1",
            [digest], |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?,row.get::<_, String>(2)?,row.get::<_, u32>(3)?)),
        ).optional().map_err(|error| CatalogError::sqlite("check implicated generated identity", error))?
            .ok_or(CatalogError::Unavailable)?;
        let key = GeneratedProductionKey::new(key.0, key.1, key.2, key.3)?;
        validate_generated_pack_identity(&key, &manifest)?;
        Self::validate_generated_shard_rows_on(&connection, digest, &manifest)?;
        let descriptor = &manifest.shards[ordinal];
        let (path, size) = connection
            .query_row(
                "SELECT relative_path,stored_size FROM catalog_objects WHERE stored_digest=?1",
                [&descriptor.stored_sha256],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?)),
            )
            .map_err(|error| CatalogError::sqlite("check implicated generated object", error))?;
        if size != descriptor.stored_size {
            return Err(CatalogError::Integrity(
                "stored shard size differs from its manifest".into(),
            ));
        }
        storage::check_object_size(&self.root, &path, &descriptor.stored_sha256, size)
    }

    // Caller holds rejection exclusion, then the owning connection. Marker
    // changes invalidate process-local activation identities, never SQLite or
    // persisted cache identities. Unchanged states must not churn warm reuse.
    fn set_generated_recovery_on(
        &self,
        connection: &Connection,
        digest: &str,
        desired: Option<GeneratedRecoveryState>,
    ) -> Result<(), CatalogError> {
        let mut recovery = self
            .missing_generated_objects
            .lock()
            .expect("generated recovery mutex poisoned");
        if recovery.get(digest).copied() == desired {
            return Ok(());
        }
        self.begin_publication_mutation(connection)?;
        match desired {
            Some(state) => {
                recovery.insert(digest.to_owned(), state);
            }
            None => {
                recovery.remove(digest);
            }
        }
        self.record_mutation();
        Ok(())
    }

    fn observe_missing_generated_object(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<(), CatalogError> {
        // Check the capture boundary before taking locks or writing.
        self.outside_capture();
        let _rejected = self
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned");
        let connection = self.connection.lock().expect("catalog mutex poisoned");
        self.sql_statements.fetch_add(1, Ordering::Relaxed);
        let linked: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM catalog_generated_productions gp JOIN catalog_packs p USING(manifest_digest) JOIN catalog_pack_shards s USING(manifest_digest) JOIN catalog_objects o ON o.stored_digest=s.stored_digest WHERE gp.manifest_digest=?1 AND p.state='verified' AND s.shard_id=?2 AND s.stored_digest=?3)",
            params![candidate.manifest_digest, candidate.shard_id, candidate.descriptor.stored_sha256],
            |row| row.get(0),
        ).map_err(|source| CatalogError::sqlite("confirm missing generated object publication", source))?;
        let state = self
            .missing_generated_objects
            .lock()
            .expect("generated recovery mutex poisoned")
            .get(&candidate.manifest_digest)
            .copied();
        if linked && state.is_none() {
            let ordinal = self
                .outside_capture()
                .decoded_manifests
                .lock()
                .expect("semantic-pack manifest memo mutex poisoned")
                .entries
                .get(&candidate.manifest_digest)
                .and_then(|manifest| {
                    manifest
                        .shards
                        .iter()
                        .position(|descriptor| descriptor == &candidate.descriptor)
                });
            self.set_generated_recovery_on(
                &connection,
                &candidate.manifest_digest,
                Some(GeneratedRecoveryState::PendingVerification(ordinal)),
            )?;
        }
        Ok(())
    }

    /// Confirm that every manifest descriptor still has its shard row and
    /// object row, in one statement and without reading any object file.
    fn validate_generated_shard_rows_on(
        connection: &Connection,
        manifest_digest: &str,
        manifest: &CompiledPackManifest,
    ) -> Result<(), CatalogError> {
        let mut statement = connection
            .prepare(
                "SELECT ps.shard_id, ps.stored_digest, o.stored_digest IS NOT NULL
                 FROM catalog_pack_shards AS ps
                 LEFT JOIN catalog_objects AS o
                   ON o.stored_digest = ps.stored_digest
                 WHERE ps.manifest_digest = ?1",
            )
            .map_err(|error| CatalogError::sqlite("lookup generated production shards", error))?;
        let rows = statement
            .query_map([manifest_digest], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })
            .map_err(|error| CatalogError::sqlite("lookup generated production shards", error))?;
        let mut stored = HashMap::with_capacity(manifest.shards.len());
        for row in rows {
            let (shard_id, stored_digest, object_present) = row.map_err(|error| {
                CatalogError::sqlite("read generated production shard row", error)
            })?;
            if !object_present {
                if !manifest.shards.iter().any(|descriptor| {
                    descriptor.shard_id == shard_id && descriptor.stored_sha256 == stored_digest
                }) {
                    return Err(CatalogError::Integrity(format!(
                        "generated publication has inconsistent absent-object metadata for shard {shard_id:?}"
                    )));
                }
                // A publication cannot be partially committed in this snapshot.
                // Leave this entry absent so the validated manifest names the
                // exact missing shard object for normal regeneration.
                continue;
            }
            stored.insert(shard_id, stored_digest);
        }
        let missing = missing_manifest_shard_ids(manifest, &stored);
        if missing.iter().any(|id| stored.contains_key(*id)) {
            return Err(CatalogError::Integrity(format!(
                "generated publication has inconsistent shard metadata: {missing:?}"
            )));
        }
        if !missing.is_empty() {
            return Err(CatalogError::IncompletePublication {
                missing_manifest_object: false,
                missing_shards: missing.into_iter().map(str::to_owned).collect(),
            });
        }
        Ok(())
    }

    fn install_with(
        &self,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
        expected_extraction: Option<&PackExtractionAccounting>,
        record_install: impl FnOnce(
            &Transaction<'_>,
            &CompiledPackManifest,
            i64,
        ) -> Result<(), CatalogError>,
    ) -> Result<InstallOutcome, CatalogError> {
        // Check the capture boundary before taking locks or writing.
        self.outside_capture();
        self.require_writable()?;
        if source.source_id.is_empty() {
            return Err(CatalogError::Integrity(
                "catalog source id must not be empty".to_owned(),
            ));
        }
        let validated = validate_pack(pack, &self.options.decode_limits)?;
        let installation_id = Uuid::new_v4().to_string();
        let manifest_object_digest =
            crate::analyzer::semantic_model::csmi::sha256_hex(&pack.manifest_bytes);
        self.reserve_install_objects(&installation_id, &validated.shards, &manifest_object_digest)?;
        let mut published = Vec::with_capacity(validated.shards.len());
        let mut inserted_objects = 0;
        for shard in &validated.shards {
            let (path, inserted) =
                match storage::publish(&self.root, &shard.descriptor.stored_sha256, &shard.bytes) {
                    Ok(published) => published,
                    Err(error) => {
                        return Err(self.release_after_install_failure(&installation_id, error));
                    }
                };
            inserted_objects += usize::from(inserted);
            published.push(path);
        }
        let (manifest_path, inserted) =
            match storage::publish(&self.root, &manifest_object_digest, &pack.manifest_bytes) {
                Ok(published) => published,
                Err(error) => {
                    return Err(self.release_after_install_failure(&installation_id, error));
                }
            };
        inserted_objects += usize::from(inserted);

        let now = crate::cache_db::now_unix_seconds();
        let install_result = self.commit_install(
            pack,
            source,
            expected_extraction,
            &validated,
            &published,
            &manifest_path,
            &installation_id,
            now,
            record_install,
        );
        match install_result {
            Ok(inserted_manifest) => Ok(InstallOutcome {
                diagnostics: validated
                    .shards
                    .iter()
                    .flat_map(|shard| shard.diagnostics.iter().cloned())
                    .collect(),
                manifest_digest: validated.manifest.content_sha256,
                inserted_manifest,
                inserted_objects,
            }),
            Err(error) => Err(self.release_after_install_failure(&installation_id, error)),
        }
    }

    fn exact_verified_install_present(
        &self,
        validated: &ValidatedPack,
        manifest_bytes: &[u8],
        source: &DurablePackSource,
    ) -> Result<bool, CatalogError> {
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.exact_verified_install_present_on(&connection, validated, manifest_bytes, source)
    }

    fn exact_verified_install_present_on(
        &self,
        connection: &Connection,
        validated: &ValidatedPack,
        manifest_bytes: &[u8],
        source: &DurablePackSource,
    ) -> Result<bool, CatalogError> {
        let provenance_json = serde_json::to_vec(&validated.manifest.provenance)
            .map_err(|error| CatalogError::Integrity(error.to_string()))?;
        let pack = connection
            .query_row(
                "SELECT pack.semantic_digest, pack.manifest_object_digest, pack.schema_version,
                        pack.pack_id, pack.pack_version, pack.producer_name,
                        pack.producer_version, pack.language, pack.ecosystem,
                        pack.bifrost_compatibility, pack.provenance_json, pack.license,
                        pack.completeness
                 FROM catalog_packs AS pack
                 JOIN catalog_sources AS source
                   ON source.manifest_digest = pack.manifest_digest
                 WHERE pack.manifest_digest = ?1 AND pack.state = 'verified'
                   AND source.source_kind = ?2 AND source.source_id = ?3",
                params![
                    validated.manifest.content_sha256,
                    source.kind.as_str(),
                    source.source_id,
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, u32>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, Option<String>>(9)?,
                        row.get::<_, Vec<u8>>(10)?,
                        row.get::<_, String>(11)?,
                        row.get::<_, String>(12)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| CatalogError::sqlite("read exact verified manifest", error))?;
        let Some((
            semantic_digest,
            stored_object_digest,
            schema_version,
            pack_id,
            pack_version,
            producer_name,
            producer_version,
            language,
            ecosystem,
            bifrost_compatibility,
            stored_provenance_json,
            license,
            completeness,
        )) = pack
        else {
            return Ok(false);
        };
        if semantic_digest != validated.manifest.semantic_sha256
            || stored_object_digest
                != crate::analyzer::semantic_model::csmi::sha256_hex(manifest_bytes)
            || schema_version != validated.manifest.schema_version
            || pack_id != validated.manifest.pack_id
            || pack_version != validated.manifest.version
            || producer_name != validated.manifest.producer.name
            || producer_version != validated.manifest.producer.version
            || language != validated.manifest.language
            || ecosystem != validated.manifest.ecosystem
            || bifrost_compatibility.as_deref()
                != validated.manifest.compatibility.bifrost.as_deref()
            || stored_provenance_json != provenance_json
            || license != validated.manifest.license
            || completeness != validated.manifest.completeness.label()
        {
            return Ok(false);
        }

        if read_available_manifest_on(&self.root, connection, &validated.manifest.content_sha256)?
            .is_none()
        {
            return Ok(false);
        }

        let mut statement = connection
            .prepare(
                "SELECT shard.ordinal, shard.shard_id, shard.payload_kind,
                        shard.stored_digest, shard.content_digest, shard.semantic_digest,
                        shard.record_count, shard.descriptor_json,
                        object.relative_path, object.stored_size, object.raw_size,
                        object.encoding
                 FROM catalog_packs AS pack
                 JOIN catalog_sources AS source ON source.manifest_digest = pack.manifest_digest
                 JOIN catalog_pack_shards AS shard ON shard.manifest_digest = pack.manifest_digest
                 JOIN catalog_objects AS object ON object.stored_digest = shard.stored_digest
                 WHERE pack.manifest_digest = ?1 AND pack.state = 'verified'
                   AND source.source_kind = ?2 AND source.source_id = ?3
                 ORDER BY shard.ordinal",
            )
            .map_err(|error| {
                CatalogError::sqlite("prepare exact verified installation check", error)
            })?;
        let rows = statement
            .query_map(
                params![
                    validated.manifest.content_sha256,
                    source.kind.as_str(),
                    source.source_id,
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, u64>(6)?,
                        row.get::<_, Vec<u8>>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, u64>(9)?,
                        row.get::<_, u64>(10)?,
                        row.get::<_, String>(11)?,
                    ))
                },
            )
            .map_err(|error| CatalogError::sqlite("check exact verified installation", error))?;
        let mut stored_shards = Vec::with_capacity(validated.shards.len());
        for row in rows {
            stored_shards.push(row.map_err(|error| {
                CatalogError::sqlite("read exact verified installation", error)
            })?);
        }
        if stored_shards.len() != validated.shards.len() {
            return Ok(false);
        }
        for (ordinal, (shard, row)) in validated.shards.iter().zip(stored_shards).enumerate() {
            let (
                stored_ordinal,
                shard_id,
                payload_kind,
                stored_digest,
                content_digest,
                semantic_digest,
                record_count,
                descriptor_json,
                relative_path,
                stored_size,
                raw_size,
                encoding,
            ) = row;
            let expected_ordinal = i64::try_from(ordinal).map_err(|_| {
                CatalogError::Integrity("catalog shard ordinal exceeds i64".to_owned())
            })?;
            let expected_descriptor_json = serde_json::to_vec(&shard.descriptor)
                .map_err(|error| CatalogError::Integrity(error.to_string()))?;
            if stored_ordinal != expected_ordinal
                || shard_id != shard.descriptor.shard_id
                || payload_kind != payload_kind_name(shard.descriptor.payload_kind)
                || stored_digest != shard.descriptor.stored_sha256
                || content_digest != shard.descriptor.content_sha256
                || semantic_digest != shard.descriptor.semantic_sha256
                || record_count != shard.descriptor.record_count
                || descriptor_json != expected_descriptor_json
                || stored_size != shard.descriptor.stored_size
                || raw_size != shard.descriptor.raw_size
                || encoding != encoding_name(shard.descriptor.encoding)
            {
                return Ok(false);
            }
            if !receipt_object_is_valid(
                &self.root,
                Path::new(&relative_path),
                &stored_digest,
                stored_size,
            )? {
                return Ok(false);
            }
        }

        let mut expected_selectors = Vec::new();
        for shard in &validated.shards {
            for (ordinal, selector) in shard.selectors.iter().enumerate() {
                expected_selectors.push((
                    shard.descriptor.shard_id.clone(),
                    i64::try_from(ordinal).map_err(|_| {
                        CatalogError::Integrity("selector ordinal exceeds i64".to_owned())
                    })?,
                    selector.package.as_ref().map(|value| value.name.clone()),
                    selector
                        .package
                        .as_ref()
                        .and_then(|value| value.version.clone()),
                    selector.module.as_ref().map(|value| value.name.clone()),
                    selector
                        .module
                        .as_ref()
                        .and_then(|value| value.version.clone()),
                    selector.toolchain.as_ref().map(|value| value.name.clone()),
                    selector
                        .toolchain
                        .as_ref()
                        .and_then(|value| value.version.clone()),
                    selector.artifact_sha256.clone(),
                    serde_json::to_vec(selector)
                        .map_err(|error| CatalogError::Integrity(error.to_string()))?,
                ));
            }
        }
        expected_selectors.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
        let mut statement = connection
            .prepare(
                "SELECT shard_id, selector_ordinal, package_name, package_version,
                        module_name, module_version, toolchain_name, toolchain_version,
                        artifact_sha256, selector_json
                 FROM catalog_selectors
                 WHERE manifest_digest = ?1
                 ORDER BY shard_id, selector_ordinal",
            )
            .map_err(|error| CatalogError::sqlite("prepare exact selector check", error))?;
        let rows = statement
            .query_map([&validated.manifest.content_sha256], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Vec<u8>>(9)?,
                ))
            })
            .map_err(|error| CatalogError::sqlite("query exact selector check", error))?;
        let mut stored_selectors = Vec::with_capacity(expected_selectors.len());
        for row in rows {
            stored_selectors.push(
                row.map_err(|error| CatalogError::sqlite("read exact selector check", error))?,
            );
        }
        if stored_selectors != expected_selectors {
            return Ok(false);
        }

        let mut expected_targets = Vec::new();
        let mut expected_configurations = Vec::new();
        for shard in &validated.shards {
            for (ordinal, selector) in shard.selectors.iter().enumerate() {
                let ordinal = i64::try_from(ordinal).map_err(|_| {
                    CatalogError::Integrity("selector ordinal exceeds i64".to_owned())
                })?;
                expected_targets.extend(
                    selector
                        .targets
                        .iter()
                        .map(|target| (shard.descriptor.shard_id.clone(), ordinal, target.clone())),
                );
                expected_configurations.extend(selector.configurations.iter().map(
                    |configuration| {
                        (
                            shard.descriptor.shard_id.clone(),
                            ordinal,
                            configuration.clone(),
                        )
                    },
                ));
            }
        }
        expected_targets.sort();
        expected_configurations.sort();
        let mut statement = connection
            .prepare(
                "SELECT shard_id, selector_ordinal, target
                 FROM catalog_selector_targets
                 WHERE manifest_digest = ?1
                 ORDER BY shard_id, selector_ordinal, target",
            )
            .map_err(|error| CatalogError::sqlite("prepare exact selector target check", error))?;
        let rows = statement
            .query_map([&validated.manifest.content_sha256], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|error| CatalogError::sqlite("query exact selector target check", error))?;
        let stored_targets = rows
            .collect::<Result<Vec<(String, i64, String)>, _>>()
            .map_err(|error| CatalogError::sqlite("read exact selector target check", error))?;
        if stored_targets != expected_targets {
            return Ok(false);
        }
        let mut statement = connection
            .prepare(
                "SELECT shard_id, selector_ordinal, configuration
                 FROM catalog_selector_configurations
                 WHERE manifest_digest = ?1
                 ORDER BY shard_id, selector_ordinal, configuration",
            )
            .map_err(|error| {
                CatalogError::sqlite("prepare exact selector configuration check", error)
            })?;
        let rows = statement
            .query_map([&validated.manifest.content_sha256], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|error| {
                CatalogError::sqlite("query exact selector configuration check", error)
            })?;
        let stored_configurations = rows
            .collect::<Result<Vec<(String, i64, String)>, _>>()
            .map_err(|error| {
                CatalogError::sqlite("read exact selector configuration check", error)
            })?;
        if stored_configurations != expected_configurations {
            return Ok(false);
        }

        let mut expected_routing_keys = Vec::new();
        for shard in &validated.shards {
            expected_routing_keys.extend(
                shard
                    .descriptor
                    .routing_keys
                    .iter()
                    .map(|routing_key| (shard.descriptor.shard_id.clone(), routing_key.clone())),
            );
        }
        expected_routing_keys.sort();
        let mut statement = connection
            .prepare(
                "SELECT shard_id, routing_key
                 FROM catalog_routing_keys
                 WHERE manifest_digest = ?1
                 ORDER BY shard_id, routing_key",
            )
            .map_err(|error| CatalogError::sqlite("prepare exact routing-key check", error))?;
        let rows = statement
            .query_map([&validated.manifest.content_sha256], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(|error| CatalogError::sqlite("query exact routing-key check", error))?;
        let stored_routing_keys = rows
            .collect::<Result<Vec<(String, String)>, _>>()
            .map_err(|error| CatalogError::sqlite("read exact routing-key check", error))?;
        Ok(stored_routing_keys == expected_routing_keys)
    }

    fn unchanged_release_install(
        &self,
        validated: &ValidatedPack,
        manifest_bytes: &[u8],
        source: &DurablePackSource,
        extraction: &PackExtractionAccounting,
    ) -> Result<bool, CatalogError> {
        Ok(
            self.exact_verified_install_present(validated, manifest_bytes, source)?
                && self
                    .extraction_accounting(&validated.manifest.content_sha256)?
                    .as_ref()
                    == Some(extraction),
        )
    }

    fn unchanged_release_install_on(
        &self,
        connection: &Connection,
        validated: &ValidatedPack,
        manifest_bytes: &[u8],
        source: &DurablePackSource,
        extraction: &PackExtractionAccounting,
    ) -> Result<bool, CatalogError> {
        if !self.exact_verified_install_present_on(connection, validated, manifest_bytes, source)?
            || Self::extraction_accounting_on(connection, &validated.manifest.content_sha256)?
                .as_ref()
                != Some(extraction)
        {
            return Ok(false);
        }
        for shard in &validated.shards {
            let marker: bool = connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM catalog_semantic_rows_indexed_shards
                 WHERE manifest_digest=?1 AND shard_id=?2 AND index_version=4)",
                    params![validated.manifest.content_sha256, shard.descriptor.shard_id],
                    |row| row.get(0),
                )
                .map_err(|error| CatalogError::sqlite("check exact shard marker", error))?;
            if !marker {
                return Ok(false);
            }
            let certificate: Option<(i64, i64)> = connection
                .query_row(
                    CERTIFIED_SHARD_SQL,
                    params![
                        validated.manifest.content_sha256,
                        shard.descriptor.shard_id,
                        SHARD_VALIDATION_VERSION
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|error| CatalogError::sqlite("check exact shard certificate", error))?;
            if !certificate.is_some_and(|(text, depth)| {
                usize::try_from(text)
                    .is_ok_and(|value| value <= self.options.decode_limits.max_text_bytes)
                    && usize::try_from(depth)
                        .is_ok_and(|value| value <= self.options.decode_limits.max_depth)
            }) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn reconcile_installed_semantic_rows(
        &self,
        validated: &ValidatedPack,
    ) -> Result<(), CatalogError> {
        let mut connection = self
            .connection
            .lock()
            .expect("semantic catalog mutex poisoned");
        self.begin_publication_mutation(&connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| {
                CatalogError::sqlite("begin installed semantic row reconciliation", error)
            })?;
        let mut changed = false;
        for shard in &validated.shards {
            changed |=
                rows::publish_semantic_rows(&transaction, &validated.manifest, &shard.decoded)?;
        }
        transaction.commit().map_err(|error| {
            CatalogError::sqlite("commit installed semantic row reconciliation", error)
        })?;
        if changed {
            self.record_mutation();
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_install(
        &self,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
        expected_extraction: Option<&PackExtractionAccounting>,
        validated: &ValidatedPack,
        published: &[PathBuf],
        manifest_path: &Path,
        installation_id: &str,
        now: i64,
        record_install: impl FnOnce(
            &Transaction<'_>,
            &CompiledPackManifest,
            i64,
        ) -> Result<(), CatalogError>,
    ) -> Result<bool, CatalogError> {
        assert_eq!(published.len(), validated.shards.len());
        // Candidate readers take rejection state before the SQL connection.
        let mut rejected = self
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned");
        let mut connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.begin_publication_mutation(&connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| CatalogError::sqlite("begin pack install", error))?;
        if let Some(extraction) = expected_extraction
            && self.unchanged_release_install_on(
                &transaction,
                validated,
                &pack.manifest_bytes,
                source,
                extraction,
            )?
        {
            transaction
                .execute(
                    "DELETE FROM catalog_install_object_reservations WHERE installation_id=?1",
                    [installation_id],
                )
                .map_err(|error| {
                    CatalogError::sqlite("release losing install reservations", error)
                })?;
            self.check_install_origin(&transaction, validated)?;
            transaction
                .commit()
                .map_err(|error| CatalogError::sqlite("commit losing install", error))?;
            rejected.remove(&validated.manifest.content_sha256);
            self.missing_generated_objects
                .lock()
                .expect("generated recovery mutex poisoned")
                .remove(&validated.manifest.content_sha256);
            self.record_mutation();
            return Ok(false);
        }
        if self.exact_verified_install_present_on(
            &transaction,
            validated,
            &pack.manifest_bytes,
            source,
        )? {
            for shard in &validated.shards {
                let indexed: bool = transaction
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM catalog_semantic_rows_indexed_shards
                     WHERE manifest_digest=?1 AND shard_id=?2 AND index_version=4)",
                        params![validated.manifest.content_sha256, shard.descriptor.shard_id],
                        |row| row.get(0),
                    )
                    .map_err(|error| CatalogError::sqlite("check installed shard marker", error))?;
                if !indexed {
                    rows::publish_semantic_rows(&transaction, &validated.manifest, &shard.decoded)?;
                }
            }
            record_install(&transaction, &validated.manifest, now)?;
            self.check_install_origin(&transaction, validated)?;
            transaction
                .execute(
                    "DELETE FROM catalog_install_object_reservations WHERE installation_id=?1",
                    [installation_id],
                )
                .map_err(|error| {
                    CatalogError::sqlite("release reconciled install reservations", error)
                })?;
            transaction
                .commit()
                .map_err(|error| CatalogError::sqlite("commit reconciled install", error))?;
            rejected.remove(&validated.manifest.content_sha256);
            self.missing_generated_objects
                .lock()
                .expect("generated recovery mutex poisoned")
                .remove(&validated.manifest.content_sha256);
            self.record_mutation();
            return Ok(false);
        }
        for (shard, path) in validated.shards.iter().zip(published) {
            storage::verify_existing(
                &self.root,
                path,
                &shard.descriptor.stored_sha256,
                shard.descriptor.stored_size,
            )?;
        }
        let object_digest = crate::analyzer::semantic_model::csmi::sha256_hex(&pack.manifest_bytes);
        let size = pack.manifest_bytes.len() as u64;
        storage::verify_existing(&self.root, manifest_path, &object_digest, size)?;
        insert_object(
            &transaction,
            &object_digest,
            size,
            size,
            crate::analyzer::semantic_model::ArtifactEncoding::Raw,
            manifest_path,
            now,
        )?;
        let inserted_manifest =
            insert_manifest(&transaction, &validated.manifest, &object_digest, now)?;
        for (ordinal, ((shard, path), descriptor)) in validated
            .shards
            .iter()
            .zip(published)
            .zip(&validated.manifest.shards)
            .enumerate()
        {
            // #6397: INSERT OR REPLACE cascades through the shard and deletes
            // its selector, routing and semantic publication rows.
            type ExistingShardRow = (i64, Vec<u8>, String, String, String, String, u64);
            let existing: Option<ExistingShardRow> = transaction
                .query_row(
                    "SELECT ordinal, descriptor_json, stored_digest, payload_kind,
                            content_digest, semantic_digest, record_count FROM catalog_pack_shards
                 WHERE manifest_digest=?1 AND shard_id=?2",
                    params![validated.manifest.content_sha256, descriptor.shard_id],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                        ))
                    },
                )
                .optional()
                .map_err(|error| CatalogError::sqlite("check existing shard", error))?;
            if let Some((
                stored_ordinal,
                stored_descriptor,
                stored_digest,
                payload_kind,
                content_digest,
                semantic_digest,
                record_count,
            )) = existing
            {
                let expected_descriptor = serde_json::to_vec(descriptor)
                    .map_err(|error| CatalogError::Integrity(error.to_string()))?;
                if stored_ordinal != ordinal as i64
                    || stored_descriptor != expected_descriptor
                    || stored_digest != descriptor.stored_sha256
                    || payload_kind != payload_kind_name(descriptor.payload_kind)
                    || content_digest != descriptor.content_sha256
                    || semantic_digest != descriptor.semantic_sha256
                    || record_count != descriptor.record_count
                {
                    return Err(CatalogError::Integrity(format!(
                        "installed shard {} differs from release manifest",
                        descriptor.shard_id,
                    )));
                }
                // Preserve the parent shard row: replacing it would cascade
                // through selector, routing and semantic publication rows.
                insert_object(
                    &transaction,
                    &descriptor.stored_sha256,
                    descriptor.stored_size,
                    descriptor.raw_size,
                    descriptor.encoding,
                    path,
                    now,
                )?;
                record_shard_validation(
                    &transaction,
                    &validated.manifest.content_sha256,
                    &descriptor.shard_id,
                    shard.census,
                )?;
                rows::publish_semantic_rows(&transaction, &validated.manifest, &shard.decoded)?;
                insert_selectors(
                    &transaction,
                    &validated.manifest.content_sha256,
                    &descriptor.shard_id,
                    &shard.selectors,
                )?;
                insert_routing_keys(
                    &transaction,
                    &validated.manifest.content_sha256,
                    &descriptor.shard_id,
                    &descriptor.routing_keys,
                )?;
                continue;
            }
            insert_object(
                &transaction,
                &descriptor.stored_sha256,
                descriptor.stored_size,
                descriptor.raw_size,
                descriptor.encoding,
                path,
                now,
            )?;
            insert_shard(
                &transaction,
                &validated.manifest.content_sha256,
                ordinal,
                descriptor,
            )?;
            record_shard_validation(
                &transaction,
                &validated.manifest.content_sha256,
                &descriptor.shard_id,
                shard.census,
            )?;
            rows::publish_semantic_rows(&transaction, &validated.manifest, &shard.decoded)?;
            insert_selectors(
                &transaction,
                &validated.manifest.content_sha256,
                &descriptor.shard_id,
                &shard.selectors,
            )?;
            insert_routing_keys(
                &transaction,
                &validated.manifest.content_sha256,
                &descriptor.shard_id,
                &descriptor.routing_keys,
            )?;
        }
        insert_source(
            &transaction,
            &validated.manifest.content_sha256,
            source,
            now,
        )?;
        record_install(&transaction, &validated.manifest, now)?;
        self.check_install_origin(&transaction, validated)?;
        transaction
            .execute(
                "UPDATE catalog_packs
                 SET state = 'verified', verified_at = ?2
                 WHERE manifest_digest = ?1",
                params![&validated.manifest.content_sha256, now],
            )
            .map_err(|error| CatalogError::sqlite("verify installed pack", error))?;
        transaction
            .execute(
                "DELETE FROM catalog_install_object_reservations
                 WHERE installation_id = ?1",
                [installation_id],
            )
            .map_err(|error| CatalogError::sqlite("release install reservations", error))?;
        transaction
            .commit()
            .map_err(|error| CatalogError::sqlite("commit pack install", error))?;
        rejected.remove(&validated.manifest.content_sha256);
        self.missing_generated_objects
            .lock()
            .expect("generated recovery mutex poisoned")
            .remove(&validated.manifest.content_sha256);
        self.record_mutation();
        Ok(inserted_manifest)
    }

    fn reserve_install_objects(
        &self,
        installation_id: &str,
        shards: &[ValidatedShard],
        manifest_object_digest: &str,
    ) -> Result<(), CatalogError> {
        let now = crate::cache_db::now_unix_seconds();
        let expires_at = now.checked_add(300).ok_or_else(|| {
            CatalogError::Integrity("install reservation expiry overflowed".to_owned())
        })?;
        let mut connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| CatalogError::sqlite("begin object reservation", error))?;
        transaction
            .execute(
                "DELETE FROM catalog_install_object_reservations
                 WHERE expires_at <= ?1",
                [now],
            )
            .map_err(|error| CatalogError::sqlite("prune install reservations", error))?;
        for digest in shards
            .iter()
            .map(|shard| shard.descriptor.stored_sha256.as_str())
            .chain(std::iter::once(manifest_object_digest))
        {
            transaction
                .execute(
                    "INSERT OR IGNORE INTO catalog_install_object_reservations(
                       installation_id, stored_digest, expires_at
                     ) VALUES(?1, ?2, ?3)",
                    params![installation_id, digest, expires_at],
                )
                .map_err(|error| CatalogError::sqlite("reserve install object", error))?;
        }
        transaction
            .commit()
            .map_err(|error| CatalogError::sqlite("commit object reservation", error))
    }

    fn release_install_reservations(&self, installation_id: &str) -> Result<(), CatalogError> {
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        connection
            .execute(
                "DELETE FROM catalog_install_object_reservations
                 WHERE installation_id = ?1",
                [installation_id],
            )
            .map_err(|error| CatalogError::sqlite("release install reservations", error))?;
        Ok(())
    }

    fn release_after_install_failure(
        &self,
        installation_id: &str,
        error: CatalogError,
    ) -> CatalogError {
        match self.release_install_reservations(installation_id) {
            Ok(()) => error,
            Err(release_error) => CatalogError::Integrity(format!(
                "{error}; failed to release install reservations: {release_error}"
            )),
        }
    }

    pub fn register_session_pack(
        &self,
        pack: &CompiledSemanticModelPack,
        source: &SessionPackSource,
    ) -> Result<String, CatalogError> {
        self.register_session_pack_internal(pack, source, None)
    }

    pub fn register_compiled_pack(
        &self,
        pack: &CompiledSemanticModelPack,
        source: &SessionPackSource,
    ) -> Result<String, CatalogError> {
        self.register_session_pack(pack, source)
    }

    pub fn register_compiled_pack_with_exact_go_source(
        &self,
        pack: &CompiledSemanticModelPack,
        source: &SessionPackSource,
        artifact: &ExactArtifact,
        packages: &[GoPinnedPackage],
    ) -> Result<String, CatalogError> {
        self.register_session_pack_internal(pack, source, Some((artifact, packages)))
    }

    fn register_session_pack_internal(
        &self,
        pack: &CompiledSemanticModelPack,
        source: &SessionPackSource,
        exact_source: Option<(&ExactArtifact, &[GoPinnedPackage])>,
    ) -> Result<String, CatalogError> {
        if source.source_id.is_empty() {
            return Err(CatalogError::Integrity(
                "session pack source id must not be empty".to_owned(),
            ));
        }
        let validated = validate_pack(pack, &self.options.decode_limits)?;
        let origin = {
            let connection = self
                .connection
                .lock()
                .expect("semantic-pack catalog mutex poisoned");
            self.sql_statements.fetch_add(1, Ordering::Relaxed);
            recorded_pack_origin_on(&connection, &validated.manifest.content_sha256)?
        };
        for shard in &validated.shards {
            check_catalog_shard_origin(origin, &shard.decoded)?;
        }
        let digest = validated.manifest.content_sha256.clone();
        if let Some((artifact, packages)) = exact_source {
            if validated.manifest.language != "go" {
                return Err(CatalogError::Integrity(
                    "exact Go source can only accompany a Go compiled pack".to_owned(),
                ));
            }
            validate_exact_go_source(artifact, packages)?;
        }
        let identity_connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.begin_publication_mutation(&identity_connection)?;
        let mut session_packs = self
            .outside_capture()
            .session_packs
            .lock()
            .expect("semantic-pack session mutex poisoned");
        if !session_packs
            .iter()
            .any(|entry| entry.manifest.content_sha256 == digest && entry.source == *source)
        {
            {
                let mut session_catalog_guard = self
                    .outside_capture()
                    .session_catalog
                    .lock()
                    .expect("session callable-values connection mutex poisoned");
                if session_catalog_guard.is_none() {
                    *session_catalog_guard = Some(open_session_semantic_catalog()?);
                }
                let session_catalog = session_catalog_guard
                    .as_mut()
                    .expect("session callable-values catalog was just initialized");
                let transaction = session_catalog
                    .connection
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|error| {
                        CatalogError::sqlite("begin session callable-values publication", error)
                    })?;
                transaction
                    .execute(
                        "INSERT OR IGNORE INTO catalog_packs(manifest_digest, state)
                         VALUES(?1, 'verified')",
                        [&digest],
                    )
                    .map_err(|error| {
                        CatalogError::sqlite("publish session callable-values pack", error)
                    })?;
                for shard in &validated.shards {
                    transaction
                        .execute(
                            "INSERT OR IGNORE INTO catalog_pack_shards(manifest_digest, shard_id)
                             VALUES(?1, ?2)",
                            params![&digest, &shard.descriptor.shard_id],
                        )
                        .map_err(|error| {
                            CatalogError::sqlite("publish session callable-values shard", error)
                        })?;
                    insert_selectors(
                        &transaction,
                        &digest,
                        &shard.descriptor.shard_id,
                        &shard.selectors,
                    )?;
                    rows::publish_semantic_rows(&transaction, &validated.manifest, &shard.decoded)?;
                }
                if let Some((artifact, packages)) = exact_source {
                    insert_exact_go_source_rows(&transaction, &digest, artifact, packages)?;
                }
                transaction.commit().map_err(|error| {
                    CatalogError::sqlite("commit session callable-values publication", error)
                })?;
            }
            session_packs.push(SessionPack {
                manifest: Arc::new(validated.manifest),
                // Drop decoded facts after publication. The session registry
                // only needs compiled bytes and selectors for activation.
                shards: validated
                    .shards
                    .into_iter()
                    .map(|shard| SessionShard {
                        descriptor: shard.descriptor,
                        bytes: shard.bytes,
                        selectors: shard.selectors,
                    })
                    .collect(),
                source: source.clone(),
            });
            self.record_mutation();
        }
        Ok(digest)
    }

    pub fn lease(
        &self,
        manifest_digest: &str,
        owner: &str,
        ttl: Duration,
    ) -> Result<CatalogLease<'_>, CatalogError> {
        self.require_writable()?;
        if owner.is_empty() {
            return Err(CatalogError::Integrity(
                "semantic-pack lease owner must not be empty".to_owned(),
            ));
        }
        let lease_id = Uuid::new_v4().to_string();
        // Each attempt is one autocommit statement. A busy attempt leaves no
        // lease behind, and all attempts use the same primary key.
        let inserted = self.with_connection_within_request(|connection| {
            let expires_at = lease_expiry(ttl)?;
            self.sql_statements.fetch_add(1, Ordering::Relaxed);
            connection
                .execute(
                    "INSERT INTO catalog_leases(lease_id, manifest_digest, owner, expires_at)
                     SELECT ?1, manifest_digest, ?3, ?4
                     FROM catalog_packs
                     WHERE manifest_digest = ?2 AND state = 'verified'",
                    params![&lease_id, manifest_digest, owner, expires_at],
                )
                .map_err(|error| busy_or_cancelled("acquire semantic-pack lease", error))
        })?;
        if inserted == 0 {
            return Err(CatalogError::Unavailable);
        }
        Ok(CatalogLease {
            catalog: self,
            lease_id,
            released: false,
        })
    }

    /// Extend every lease in `tokens` to `ttl` from now. False when any lease
    /// no longer exists (it expired and GC deleted it), so its pack may be
    /// gone. Leases are bookkeeping, so this never moves the content epoch.
    pub(crate) fn renew_leases(
        &self,
        tokens: &[CatalogLeaseToken],
        ttl: Duration,
    ) -> Result<bool, CatalogError> {
        if tokens.is_empty() {
            return Ok(true);
        }
        let expires_at = lease_expiry(ttl)?;
        self.with_connection_within_request(|connection| {
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| busy_or_cancelled("begin lease renewal", error))?;
            let mut renewed = 0;
            for token in tokens {
                renewed += transaction
                    .execute(
                        "UPDATE catalog_leases SET expires_at = ?3 WHERE lease_id = ?1 AND manifest_digest = ?2",
                        params![token.lease_id, token.manifest_digest, expires_at],
                    )
                    .map_err(|error| busy_or_cancelled("renew semantic-pack lease", error))?;
            }
            transaction
                .commit()
                .map_err(|error| busy_or_cancelled("commit lease renewal", error))?;
            Ok(renewed == tokens.len())
        })
    }

    pub fn release_leases(&self, tokens: &[CatalogLeaseToken]) -> Result<(), CatalogError> {
        // A read-only handle issues no leases (`lease` requires a writable
        // catalog), so releasing nothing must not open a write transaction.
        if tokens.is_empty() {
            return Ok(());
        }
        let mut connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.begin_publication_mutation(&connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| CatalogError::sqlite("begin lease release", error))?;
        for token in tokens {
            transaction
                .execute(
                    "DELETE FROM catalog_leases WHERE lease_id=?1 AND manifest_digest=?2",
                    params![token.lease_id, token.manifest_digest],
                )
                .map_err(|error| CatalogError::sqlite("release semantic-pack lease", error))?;
        }
        transaction
            .commit()
            .map_err(|error| CatalogError::sqlite("commit lease release", error))
    }

    pub fn pin(&self, manifest_digest: &str, pin_id: &str) -> Result<(), CatalogError> {
        self.require_writable()?;
        if pin_id.is_empty() {
            return Err(CatalogError::Integrity(
                "semantic-pack pin id must not be empty".to_owned(),
            ));
        }
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let inserted = connection
            .execute(
                "INSERT OR IGNORE INTO catalog_pins(manifest_digest, pin_id, created_at)
                 SELECT manifest_digest, ?2, ?3
                 FROM catalog_packs
                 WHERE manifest_digest = ?1 AND state = 'verified'",
                params![manifest_digest, pin_id, crate::cache_db::now_unix_seconds()],
            )
            .map_err(|error| CatalogError::sqlite("pin semantic pack", error))?;
        if inserted == 0 {
            let exists: bool = connection
                .query_row(
                    "SELECT EXISTS(
                       SELECT 1 FROM catalog_pins
                       WHERE manifest_digest = ?1 AND pin_id = ?2
                     )",
                    params![manifest_digest, pin_id],
                    |row| row.get(0),
                )
                .map_err(|error| CatalogError::sqlite("check semantic-pack pin", error))?;
            if !exists {
                return Err(CatalogError::Unavailable);
            }
        }
        Ok(())
    }

    pub fn unpin(&self, manifest_digest: &str, pin_id: &str) -> Result<bool, CatalogError> {
        self.require_writable()?;
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        connection
            .execute(
                "DELETE FROM catalog_pins
                 WHERE manifest_digest = ?1 AND pin_id = ?2",
                params![manifest_digest, pin_id],
            )
            .map(|deleted| deleted != 0)
            .map_err(|error| CatalogError::sqlite("unpin semantic pack", error))
    }

    pub fn remove_source(&self, source: &DurablePackSource) -> Result<bool, CatalogError> {
        self.require_writable()?;
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.begin_publication_mutation(&connection)?;
        let removed = connection
            .execute(
                "DELETE FROM catalog_sources
                 WHERE source_kind = ?1 AND source_id = ?2",
                params![source.kind.as_str(), &source.source_id],
            )
            .map(|deleted| deleted != 0)
            .map_err(|error| CatalogError::sqlite("remove semantic-pack source", error))?;
        if removed {
            self.record_mutation();
        }
        Ok(removed)
    }

    pub fn replace_workspace_active_set(
        &self,
        scope_id: &str,
        store: &AnalyzerStore,
        members: &[SemanticPackActiveReference],
    ) -> Result<SemanticPackActiveSet, CatalogError> {
        if scope_id.is_empty() {
            return Err(CatalogError::Integrity(
                "semantic-pack activation scope must not be empty".to_owned(),
            ));
        }
        let desired = SemanticPackActiveSet::from_members(members)
            .map_err(|error| CatalogError::Integrity(error.to_string()))?;
        if store.is_ephemeral() {
            self.validate_ephemeral_active_members(&desired.members)?;
            let stored = store
                .replace_semantic_pack_active_set(&desired.members)
                .map_err(|error| CatalogError::Integrity(error.to_string()))?;
            self.replace_session_activations(scope_id, &stored, store);
            return Ok(stored);
        }
        self.validate_active_members(&desired.members, false, Some(scope_id))?;
        if desired
            .members
            .iter()
            .any(|member| durable_activation_kind(member.source_kind).is_none())
        {
            return Err(CatalogError::Integrity(
                "persistent workspaces cannot activate session-only semantic packs".to_owned(),
            ));
        }
        self.require_writable()?;
        let mut leases = self.activation_leases(scope_id, &desired.members)?;
        self.write_activation_rows(scope_id, &desired, false)?;
        let stored = store
            .replace_semantic_pack_active_set(&desired.members)
            .map_err(|error| CatalogError::Integrity(error.to_string()))?;
        self.write_activation_rows(scope_id, &stored, true)?;
        release_leases(&mut leases)?;
        Ok(stored)
    }

    pub fn reconcile_workspace_active_set(
        &self,
        scope_id: &str,
        store: &AnalyzerStore,
    ) -> Result<Option<SemanticPackActiveSet>, CatalogError> {
        if store.is_ephemeral() {
            let active_set = store
                .semantic_pack_active_set()
                .map_err(|error| CatalogError::Integrity(error.to_string()))?;
            let desired = match active_set {
                Some(active_set) => active_set,
                None => SemanticPackActiveSet::from_members(&[])
                    .map_err(|error| CatalogError::Integrity(error.to_string()))?,
            };
            self.validate_ephemeral_active_members(&desired.members)?;
            self.replace_session_activations(scope_id, &desired, store);
            return Ok((!desired.members.is_empty()).then_some(desired));
        }
        self.require_writable()?;
        let active_set = store
            .semantic_pack_active_set()
            .map_err(|error| CatalogError::Integrity(error.to_string()))?;
        let desired = match active_set {
            Some(active_set) => active_set,
            None => SemanticPackActiveSet::from_members(&[])
                .map_err(|error| CatalogError::Integrity(error.to_string()))?,
        };
        self.validate_active_members(&desired.members, false, Some(scope_id))?;
        let mut leases = self.activation_leases(scope_id, &desired.members)?;
        self.write_activation_rows(scope_id, &desired, true)?;
        release_leases(&mut leases)?;
        Ok((!desired.members.is_empty()).then_some(desired))
    }

    fn validate_ephemeral_active_members(
        &self,
        members: &[SemanticPackActiveReference],
    ) -> Result<(), CatalogError> {
        if members
            .iter()
            .any(|member| durable_activation_kind(member.source_kind).is_some())
        {
            return Err(CatalogError::Integrity(
                "ephemeral workspaces can activate only session semantic packs".to_owned(),
            ));
        }
        self.validate_active_members(members, true, None)
    }

    fn validate_active_members(
        &self,
        members: &[SemanticPackActiveReference],
        allow_session: bool,
        existing_scope: Option<&str>,
    ) -> Result<(), CatalogError> {
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let session_packs = self
            .outside_capture()
            .session_packs
            .lock()
            .expect("semantic-pack session mutex poisoned");
        for member in members {
            if let Some(source_kind) = durable_activation_kind(member.source_kind) {
                let exists: bool = connection
                    .query_row(
                        "SELECT EXISTS(
                           SELECT 1
                           FROM catalog_packs AS packs
                           JOIN catalog_sources AS sources
                             ON sources.manifest_digest = packs.manifest_digest
                           WHERE packs.manifest_digest = ?1
                             AND packs.state = 'verified'
                             AND sources.source_kind = ?2
                             AND sources.source_id = ?3
                           UNION ALL
                           SELECT 1
                           FROM catalog_activations AS activations
                           JOIN catalog_packs AS packs
                             ON packs.manifest_digest = activations.manifest_digest
                           WHERE activations.scope_id = ?4
                             AND activations.manifest_digest = ?1
                             AND activations.source_kind = ?2
                             AND activations.source_id = ?3
                             AND packs.state = 'verified'
                         )",
                        params![
                            &member.manifest_digest,
                            source_kind.as_str(),
                            &member.source_id,
                            existing_scope
                        ],
                        |row| row.get(0),
                    )
                    .map_err(|error| {
                        CatalogError::sqlite("validate durable pack activation", error)
                    })?;
                if !exists {
                    return Err(CatalogError::Unavailable);
                }
            } else {
                if !allow_session {
                    return Err(CatalogError::Integrity(
                        "persistent workspaces cannot activate session-only semantic packs"
                            .to_owned(),
                    ));
                }
                let expected_kind = session_activation_kind(member.source_kind)
                    .expect("non-durable activation kind must be session-scoped");
                if !session_packs.iter().any(|pack| {
                    pack.manifest.content_sha256 == member.manifest_digest
                        && pack.source.kind == expected_kind
                        && pack.source.source_id == member.source_id
                }) {
                    return Err(CatalogError::Unavailable);
                }
            }
        }
        Ok(())
    }

    fn replace_session_activations(
        &self,
        scope_id: &str,
        active_set: &SemanticPackActiveSet,
        store: &AnalyzerStore,
    ) {
        let session_members = active_set
            .members
            .iter()
            .filter(|member| durable_activation_kind(member.source_kind).is_none())
            .cloned()
            .collect::<Vec<_>>();
        let mut activations = self
            .outside_capture()
            .session_activations
            .lock()
            .expect("semantic-pack session activation mutex poisoned");
        if session_members.is_empty() {
            activations.remove(scope_id);
        } else {
            let session_set = SemanticPackActiveSet::from_members(&session_members)
                .expect("validated session activations form a valid active set");
            activations.insert(
                scope_id.to_owned(),
                SessionActivation {
                    active_set: session_set,
                    owner: store.lifetime(),
                },
            );
        }
    }

    fn activation_leases(
        &self,
        scope_id: &str,
        members: &[SemanticPackActiveReference],
    ) -> Result<Vec<CatalogLease<'_>>, CatalogError> {
        let mut leases = Vec::new();
        for member in members {
            if durable_activation_kind(member.source_kind).is_some() {
                leases.push(self.lease(
                    &member.manifest_digest,
                    &format!("activation:{scope_id}"),
                    Duration::from_secs(300),
                )?);
            }
        }
        Ok(leases)
    }

    fn write_activation_rows(
        &self,
        scope_id: &str,
        active_set: &SemanticPackActiveSet,
        replace: bool,
    ) -> Result<(), CatalogError> {
        let now = crate::cache_db::now_unix_seconds();
        let mut connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| busy_or_cancelled("begin activation update", error))?;
        for member in &active_set.members {
            let Some(source_kind) = durable_activation_kind(member.source_kind) else {
                continue;
            };
            let inserted = transaction
                .execute(
                    "INSERT INTO catalog_activations(
                       scope_id, active_set_digest, manifest_digest,
                       source_kind, source_id, activated_at
                     )
                     SELECT ?1, ?2, packs.manifest_digest, ?4, ?5, ?6
                     FROM catalog_packs AS packs
                     WHERE packs.manifest_digest = ?3
                       AND packs.state = 'verified'
                       AND (
                         EXISTS(
                           SELECT 1 FROM catalog_sources AS sources
                           WHERE sources.manifest_digest = packs.manifest_digest
                             AND sources.source_kind = ?4
                             AND sources.source_id = ?5
                         )
                         OR EXISTS(
                           SELECT 1 FROM catalog_activations AS active
                           WHERE active.scope_id = ?1
                             AND active.manifest_digest = packs.manifest_digest
                             AND active.source_kind = ?4
                             AND active.source_id = ?5
                         )
                       )
                     ON CONFLICT(scope_id, manifest_digest) DO UPDATE SET
                       active_set_digest = excluded.active_set_digest,
                       source_kind = excluded.source_kind,
                       source_id = excluded.source_id,
                       activated_at = excluded.activated_at",
                    params![
                        scope_id,
                        &active_set.active_set_digest,
                        &member.manifest_digest,
                        source_kind.as_str(),
                        &member.source_id,
                        now
                    ],
                )
                .map_err(|error| CatalogError::sqlite("publish activation", error))?;
            if inserted == 0 {
                return Err(CatalogError::Unavailable);
            }
        }
        if replace {
            transaction
                .execute(
                    "DELETE FROM catalog_activations
                     WHERE scope_id = ?1 AND active_set_digest <> ?2",
                    params![scope_id, &active_set.active_set_digest],
                )
                .map_err(|error| CatalogError::sqlite("replace activation scope", error))?;
        }
        transaction
            .commit()
            .map_err(|error| CatalogError::sqlite("commit activation update", error))
    }

    pub fn candidates(
        &self,
        query: &SemanticPackSelectorQuery,
    ) -> Result<Vec<CatalogCandidate>, CatalogError> {
        self.candidates_bounded_inner(
            query,
            usize::MAX,
            false,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        )
    }

    /// Select candidates that explicitly bind at least one exact dependency
    /// coordinate carried by `query`.
    ///
    /// An unconstrained selector is useful for intrinsic, explicitly enabled
    /// language models, but it does not prove that the pack models a specific
    /// discovered package, module, or toolchain version. Dependency
    /// preparation must keep those two activation routes separate.
    pub fn dependency_candidates(
        &self,
        query: &SemanticPackSelectorQuery,
    ) -> Result<Vec<CatalogCandidate>, CatalogError> {
        self.dependency_candidates_for_release(
            query,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        )
    }

    pub fn dependency_candidates_for_release(
        &self,
        query: &SemanticPackSelectorQuery,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<Vec<CatalogCandidate>, CatalogError> {
        debug_assert!(query_has_exact_coordinate(query));
        self.candidates_bounded_inner(query, usize::MAX, true, release_selection)
    }

    /// Check an exact acquisition under a transaction that gives a satisfying
    /// candidate precedence over an absence receipt.
    pub fn acquisition_receipt_lookup(
        &self,
        request: &AcquisitionReceiptRequest,
        release: &AcquisitionReceiptRelease,
    ) -> Result<AcquisitionReceiptLookup, CatalogError> {
        self.acquisition_receipt_lookup_for_release(
            request,
            release,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        )
    }

    pub fn acquisition_receipt_lookup_for_release(
        &self,
        request: &AcquisitionReceiptRequest,
        release: &AcquisitionReceiptRelease,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<AcquisitionReceiptLookup, CatalogError> {
        self.require_writable()?;
        validate_acquisition_receipt_request(request)?;
        let request_digest = request.digest();
        let release_digest = release.digest()?;
        let mut connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        // Write intent here excludes catalog collection while the lookup reads
        // manifest and shard files from disk, which a deferred row snapshot
        // would not protect.
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| CatalogError::sqlite("begin acquisition receipt lookup", error))?;
        if brokk_bifrost_semantic::analyzer::semantic_model::catalog::acquisition_request_satisfied_for_release(
            &self.root,
            &transaction,
            &self.options.decode_limits,
            request,
            release_selection,
        )? {
            transaction
                .commit()
                .map_err(|error| CatalogError::sqlite("commit satisfied receipt lookup", error))?;
            return Ok(AcquisitionReceiptLookup::Satisfied);
        }
        let mutation_epoch = semantic_mutation_epoch(&transaction)?;
        let receipt = transaction
            .query_row(
                "SELECT catalog_mutation_epoch, source_state_digest, source_count
                 FROM catalog_acquisition_absence_receipts
                 WHERE request_digest = ?1 AND release_digest = ?2
                   AND release_repository = ?3 AND release_tag = ?4
                   AND archive_name = ?5 AND archive_digest = ?6
                   AND bundle_schema_version = ?7
                   AND bundle_generator_name = ?8
                   AND bundle_generator_version = ?9
                   AND semantic_schema_version = ?10
                   AND generated_cache_version = ?11
                   AND client_epoch = ?12
                   AND catalog_schema_version = ?13",
                params![
                    request_digest,
                    release_digest,
                    release.repository,
                    release.tag,
                    release.archive_name,
                    release.archive_digest,
                    release.bundle_schema_version,
                    release.bundle_generator_name,
                    release.bundle_generator_version,
                    release.semantic_schema_version,
                    release.generated_cache_version,
                    release.client_epoch,
                    CATALOG_SCHEMA_VERSION,
                ],
                |row| {
                    Ok((
                        row.get::<_, u64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, u64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| CatalogError::sqlite("read acquisition absence receipt", error))?;
        let valid = if let Some((receipt_epoch, source_state_digest, source_count)) = receipt {
            receipt_epoch == mutation_epoch
                && receipt_source_state_digest(
                    &self.root,
                    &transaction,
                    &self.options.decode_limits,
                    &request_digest,
                    &release_digest,
                    source_count,
                )?
                .is_some_and(|digest| digest == source_state_digest)
        } else {
            false
        };
        transaction
            .commit()
            .map_err(|error| CatalogError::sqlite("commit acquisition receipt lookup", error))?;
        Ok(if valid {
            AcquisitionReceiptLookup::KnownVerifiedAbsence
        } else {
            AcquisitionReceiptLookup::ReceiptMiss
        })
    }

    /// Record verified absence only after the caller has completely verified
    /// and installed the selected release. Every source proof is revalidated
    /// against the same catalog transaction before persistence.
    pub fn record_acquisition_absence(
        &self,
        request: &AcquisitionReceiptRequest,
        release: &AcquisitionReceiptRelease,
        sources: &[AcquisitionReceiptSource],
    ) -> Result<AcquisitionReceiptLookup, CatalogError> {
        self.record_acquisition_absence_for_release(
            request,
            release,
            sources,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        )
    }

    pub fn record_acquisition_absence_for_release(
        &self,
        request: &AcquisitionReceiptRequest,
        release: &AcquisitionReceiptRelease,
        sources: &[AcquisitionReceiptSource],
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<AcquisitionReceiptLookup, CatalogError> {
        self.require_writable()?;
        validate_acquisition_receipt_request(request)?;
        if sources.is_empty() {
            return Err(CatalogError::Integrity(
                "acquisition absence requires at least one verified installed source".to_owned(),
            ));
        }
        let mut sources = sources.to_vec();
        sources.sort_by(|left, right| {
            left.release_digest
                .cmp(&right.release_digest)
                .then_with(|| left.manifest_digest.cmp(&right.manifest_digest))
                .then_with(|| left.source.kind.as_str().cmp(right.source.kind.as_str()))
                .then_with(|| left.source.source_id.cmp(&right.source.source_id))
        });
        sources.dedup();
        let request_digest = request.digest();
        let release_digest = release.digest()?;
        let mut connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| CatalogError::sqlite("begin acquisition absence record", error))?;
        if brokk_bifrost_semantic::analyzer::semantic_model::catalog::acquisition_request_satisfied_for_release(
            &self.root,
            &transaction,
            &self.options.decode_limits,
            request,
            release_selection,
        )? {
            transaction
                .commit()
                .map_err(|error| CatalogError::sqlite("commit satisfied absence record", error))?;
            return Ok(AcquisitionReceiptLookup::Satisfied);
        }
        for source in &sources {
            if source.release_digest != release_digest {
                return Err(CatalogError::Integrity(
                    "acquisition receipt source belongs to a different release".to_owned(),
                ));
            }
            let source_state = transaction
                .query_row(
                    "SELECT pack.state
                     FROM catalog_sources AS source
                     JOIN catalog_packs AS pack
                       ON pack.manifest_digest = source.manifest_digest
                     WHERE source.manifest_digest = ?1
                       AND source.source_kind = ?2
                       AND source.source_id = ?3",
                    params![
                        source.manifest_digest,
                        source.source.kind.as_str(),
                        source.source.source_id,
                    ],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|error| {
                    CatalogError::sqlite("verify acquisition receipt source", error)
                })?;
            let Some(state) = source_state else {
                return Err(CatalogError::Integrity(format!(
                    "acquisition receipt source is not verified: {:?}",
                    source
                )));
            };
            let manifest_bytes =
                read_manifest_on(&self.root, &transaction, &source.manifest_digest)?.ok_or_else(
                    || CatalogError::Integrity("receipt manifest disappeared".to_owned()),
                )?;
            let manifest = self.decoded_manifest(&source.manifest_digest, &manifest_bytes)?;
            if state != "verified"
                || !manifest_shard_rows_present(
                    &self.root,
                    &transaction,
                    &source.manifest_digest,
                    &manifest,
                )?
            {
                return Err(CatalogError::Integrity(format!(
                    "acquisition receipt source is not fully verified: {:?}",
                    source
                )));
            }
        }
        let mutation_epoch = semantic_mutation_epoch(&transaction)?;
        let source_state_digest = acquisition_source_state_digest(&sources);
        let now = crate::cache_db::now_unix_seconds();
        transaction
            .execute(
                "INSERT INTO catalog_acquisition_absence_receipts(
                   request_digest, release_digest, release_repository, release_tag,
                   archive_name, archive_digest, bundle_schema_version,
                   bundle_generator_name, bundle_generator_version,
                   semantic_schema_version, generated_cache_version, client_epoch,
                   catalog_schema_version, catalog_mutation_epoch, source_state_digest,
                   source_count, created_at
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                 ON CONFLICT(request_digest, release_digest) DO UPDATE SET
                   release_repository = excluded.release_repository,
                   release_tag = excluded.release_tag,
                   archive_name = excluded.archive_name,
                   archive_digest = excluded.archive_digest,
                   bundle_schema_version = excluded.bundle_schema_version,
                   bundle_generator_name = excluded.bundle_generator_name,
                   bundle_generator_version = excluded.bundle_generator_version,
                   semantic_schema_version = excluded.semantic_schema_version,
                   generated_cache_version = excluded.generated_cache_version,
                   client_epoch = excluded.client_epoch,
                   catalog_schema_version = excluded.catalog_schema_version,
                   catalog_mutation_epoch = excluded.catalog_mutation_epoch,
                   source_state_digest = excluded.source_state_digest,
                   source_count = excluded.source_count,
                   created_at = excluded.created_at",
                params![
                    request_digest,
                    release_digest,
                    release.repository,
                    release.tag,
                    release.archive_name,
                    release.archive_digest,
                    release.bundle_schema_version,
                    release.bundle_generator_name,
                    release.bundle_generator_version,
                    release.semantic_schema_version,
                    release.generated_cache_version,
                    release.client_epoch,
                    CATALOG_SCHEMA_VERSION,
                    mutation_epoch,
                    source_state_digest,
                    u64::try_from(sources.len()).unwrap_or(u64::MAX),
                    now,
                ],
            )
            .map_err(|error| CatalogError::sqlite("write acquisition absence receipt", error))?;
        transaction
            .execute(
                "DELETE FROM catalog_acquisition_absence_receipt_sources
                 WHERE request_digest = ?1 AND release_digest = ?2",
                params![request_digest, release_digest],
            )
            .map_err(|error| CatalogError::sqlite("replace acquisition receipt sources", error))?;
        for source in sources {
            transaction
                .execute(
                    "INSERT INTO catalog_acquisition_absence_receipt_sources(
                       request_digest, release_digest, manifest_digest, source_kind, source_id
                     ) VALUES(?1, ?2, ?3, ?4, ?5)",
                    params![
                        request_digest,
                        release_digest,
                        source.manifest_digest,
                        source.source.kind.as_str(),
                        source.source.source_id,
                    ],
                )
                .map_err(|error| CatalogError::sqlite("write acquisition receipt source", error))?;
        }
        transaction
            .commit()
            .map_err(|error| CatalogError::sqlite("commit acquisition absence receipt", error))?;
        Ok(AcquisitionReceiptLookup::KnownVerifiedAbsence)
    }

    /// Verify that every entry named by an explicit startup release selection is
    /// still present, verified, and unrejected in this catalog (#14481).
    ///
    /// Prevents a quarantined or deleted selected release manifest from
    /// silently disappearing on a subsequent read (or falling back to a stale
    /// sibling). Returns `Ok(())` for `Unscoped` or an explicit empty selection.
    pub(crate) fn verify_selected_release_entries_available(
        &self,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<(), CatalogError> {
        let Some(entries) = release_selection.entries() else {
            return Ok(());
        };
        if entries.is_empty() {
            return Ok(());
        }
        let rejected = self
            .outside_capture()
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned");
        for entry in entries {
            if rejected.contains(&entry.manifest_digest) {
                return Err(CatalogError::Integrity(format!(
                    "selected release pack {}@{} ({}) was rejected by catalog validation",
                    entry.pack_id, entry.pack_version, entry.manifest_digest
                )));
            }
        }
        drop(rejected);
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let mut statement = connection
            .prepare(
                "SELECT mo.stored_digest, mo.relative_path, mo.stored_size
                 FROM catalog_packs AS p
                 JOIN catalog_sources AS s ON s.manifest_digest = p.manifest_digest
                 JOIN catalog_objects AS mo ON mo.stored_digest = p.manifest_object_digest
                 WHERE p.manifest_digest = ?1
                   AND p.pack_id = ?2
                   AND p.pack_version = ?3
                   AND p.state = 'verified'
                   AND s.source_kind = ?4
                   AND s.source_id = ?5",
            )
            .map_err(|error| {
                CatalogError::sqlite("prepare selected release availability check", error)
            })?;
        let mut shard_statement = connection
            .prepare(
                "SELECT o.stored_digest, o.relative_path, o.stored_size
                 FROM catalog_pack_shards AS ps
                 JOIN catalog_objects AS o ON o.stored_digest = ps.stored_digest
                 WHERE ps.manifest_digest = ?1",
            )
            .map_err(|error| {
                CatalogError::sqlite("prepare selected release shard availability check", error)
            })?;
        let mut required_objects: Vec<(String, String, u64, &str, &str, &str)> = Vec::new();
        for entry in entries {
            self.sql_statements.fetch_add(1, Ordering::Relaxed);
            let manifest_object: Option<(String, String, u64)> = statement
                .query_row(
                    params![
                        &entry.manifest_digest,
                        &entry.pack_id,
                        &entry.pack_version,
                        &entry.source_kind,
                        &entry.source_id,
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(|error| {
                    CatalogError::sqlite("check selected release entry availability", error)
                })?;
            let Some((manifest_stored_digest, manifest_rel, manifest_size)) = manifest_object
            else {
                return Err(CatalogError::Integrity(format!(
                    "selected release pack {}@{} ({}, {}:{}) is missing or not verified in catalog",
                    entry.pack_id,
                    entry.pack_version,
                    entry.manifest_digest,
                    entry.source_kind,
                    entry.source_id,
                )));
            };
            required_objects.push((
                manifest_stored_digest,
                manifest_rel,
                manifest_size,
                entry.pack_id.as_str(),
                entry.pack_version.as_str(),
                entry.manifest_digest.as_str(),
            ));
            self.sql_statements.fetch_add(1, Ordering::Relaxed);
            let shard_rows = shard_statement
                .query_map([&entry.manifest_digest], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, u64>(2)?,
                    ))
                })
                .map_err(|error| {
                    CatalogError::sqlite("query selected release shard objects", error)
                })?;
            for shard_row in shard_rows {
                let (shard_stored_digest, shard_rel, shard_size) = shard_row.map_err(|error| {
                    CatalogError::sqlite("read selected release shard object", error)
                })?;
                required_objects.push((
                    shard_stored_digest,
                    shard_rel,
                    shard_size,
                    entry.pack_id.as_str(),
                    entry.pack_version.as_str(),
                    entry.manifest_digest.as_str(),
                ));
            }
        }
        drop(shard_statement);
        drop(statement);
        drop(connection);
        let active_digests: HashSet<String> = required_objects
            .iter()
            .map(|(stored_digest, ..)| stored_digest.clone())
            .collect();
        for (stored_digest, relative_path, expected_size, pack_id, pack_version, manifest_digest) in
            required_objects
        {
            let object_path = self.root.join(&relative_path);
            let before = brokk_bifrost_core::content_digest::artifact_change_identity(&object_path)
                .map_err(|error| {
                    self.outside_capture()
                        .verified_release_object_identities
                        .lock()
                        .expect("verified release object identity mutex poisoned")
                        .remove(&stored_digest);
                    CatalogError::Integrity(format!(
                        "selected release pack {pack_id}@{pack_version} ({manifest_digest}) object {relative_path} is unavailable: {error}"
                    ))
                })?;
            if let Some(identity) = &before
                && self
                    .outside_capture()
                    .verified_release_object_identities
                    .lock()
                    .expect("verified release object identity mutex poisoned")
                    .get(&stored_digest)
                    == Some(identity)
            {
                continue;
            }
            if let Err(error) = storage::verify_existing(
                &self.root,
                Path::new(&relative_path),
                &stored_digest,
                expected_size,
            ) {
                self.outside_capture()
                    .verified_release_object_identities
                    .lock()
                    .expect("verified release object identity mutex poisoned")
                    .remove(&stored_digest);
                return Err(error);
            }
            if let Some(identity) = before
                && brokk_bifrost_core::content_digest::artifact_change_identity(&object_path)
                    .ok()
                    .flatten()
                    .as_ref()
                    == Some(&identity)
            {
                self.outside_capture()
                    .verified_release_object_identities
                    .lock()
                    .expect("verified release object identity mutex poisoned")
                    .insert(stored_digest, identity);
            }
        }
        // Keep the verification memo strictly bounded to the currently active
        // release selection so release rotation never leaks old digests (#14481).
        self.outside_capture()
            .verified_release_object_identities
            .lock()
            .expect("verified release object identity mutex poisoned")
            .retain(|digest, _| active_digests.contains(digest));
        Ok(())
    }

    pub fn candidates_bounded(
        &self,
        query: &SemanticPackSelectorQuery,
        max_rows: usize,
    ) -> Result<Vec<CatalogCandidate>, CatalogError> {
        self.candidates_bounded_for_release(
            query,
            max_rows,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        )
    }

    pub(crate) fn candidates_bounded_for_release(
        &self,
        query: &SemanticPackSelectorQuery,
        max_rows: usize,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<Vec<CatalogCandidate>, CatalogError> {
        self.candidates_bounded_inner(query, max_rows, false, release_selection)
    }

    /// Activation reports obsolete generations without losing valid candidates.
    #[cfg(test)]
    pub(crate) fn activation_candidates_bounded(
        &self,
        query: &SemanticPackSelectorQuery,
        max_rows: usize,
    ) -> Result<super::dependency::CandidateSelection<CatalogCandidate>, CatalogError> {
        self.activation_candidates_bounded_for_release(
            query,
            max_rows,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        )
    }

    /// Activation reports obsolete generations without losing valid candidates,
    /// scoped to the host's startup release selection before SQL row limits.
    pub(crate) fn activation_candidates_bounded_for_release(
        &self,
        query: &SemanticPackSelectorQuery,
        max_rows: usize,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<super::dependency::CandidateSelection<CatalogCandidate>, CatalogError> {
        let (candidates, findings) =
            select_candidates(self, query, max_rows, false, release_selection)?;
        let selected_defect = selected_release_content_defect(&findings, release_selection);
        let refusals = findings
            .iter()
            .filter_map(|(digest, error)| match error {
                CatalogError::StaleGeneratedSelector { producer } => Some((
                    digest.clone(),
                    CatalogError::StaleGeneratedSelector {
                        producer: producer.clone(),
                    },
                )),
                _ => None,
            })
            .collect();
        self.apply_candidate_findings(findings)?;
        if let Some(message) = selected_defect {
            return Err(CatalogError::Integrity(message));
        }
        Ok((candidates, refusals))
    }

    fn reject_manifest(&self, manifest_digest: &str) -> Result<(), CatalogError> {
        let mut rejected = self
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned");
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.begin_publication_mutation(&connection)?;
        if rejected.insert(manifest_digest.to_owned()) {
            self.record_mutation();
        }
        Ok(())
    }

    pub(crate) fn apply_candidate_findings(
        &self,
        findings: Vec<(String, CatalogError)>,
    ) -> Result<(), CatalogError> {
        for (manifest_digest, error) in findings {
            // Retained obsolete productions must reproduce their refusal on
            // every lookup, including after a preliminary preparation probe.
            if matches!(error, CatalogError::StaleGeneratedSelector { .. }) {
                continue;
            }
            let CatalogError::ContentDefect(ref defect) = error else {
                return Err(error);
            };
            if self.mode == CatalogOpenMode::ReadWrite {
                self.quarantine(&manifest_digest, defect)?;
            } else {
                self.reject_manifest(&manifest_digest)?;
            }
        }
        Ok(())
    }

    fn candidates_bounded_inner(
        &self,
        query: &SemanticPackSelectorQuery,
        max_rows: usize,
        require_exact_coordinate: bool,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<Vec<CatalogCandidate>, CatalogError> {
        let (candidates, corrupt) = select_candidates(
            self,
            query,
            max_rows,
            require_exact_coordinate,
            release_selection,
        )?;
        let selected_defect = selected_release_content_defect(&corrupt, release_selection);
        self.apply_candidate_findings(corrupt)?;
        if let Some(message) = selected_defect {
            return Err(CatalogError::Integrity(message));
        }
        if candidates.is_empty() {
            self.lookup_misses.fetch_add(1, Ordering::Relaxed);
        }
        Ok(candidates)
    }

    /// Name every pack that `candidates` rejected for `query` only because an
    /// exact version requirement did not accept the queried version.
    ///
    /// Candidate selection deliberately drops such a pack in silence: a wrong
    /// version must never activate. Attribution needs the opposite: a
    /// workspace on JDK 17 with only a JDK 21 pack installed must hear "the
    /// pack requires =21.0.2, the workspace has 17.0.10", not a bare
    /// "no pack found". A pack rejected for a non-version reason (name,
    /// target, configuration, artifact digest, Bifrost compatibility) is not
    /// reported here.
    pub fn version_near_misses(
        &self,
        query: &SemanticPackSelectorQuery,
    ) -> Result<Vec<SemanticPackVersionNearMiss>, CatalogError> {
        self.version_near_misses_for_release(
            query,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        )
    }

    pub(crate) fn version_near_misses_for_release(
        &self,
        query: &SemanticPackSelectorQuery,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<Vec<SemanticPackVersionNearMiss>, CatalogError> {
        let rows = self.durable_selector_rows_for_release(query, usize::MAX, release_selection)?;
        let mut misses: Vec<SemanticPackVersionNearMiss> = Vec::new();
        {
            let rejected_manifests = self
                .outside_capture()
                .rejected_manifests
                .lock()
                .expect("semantic-pack rejection mutex poisoned");
            for row in rows {
                if rejected_manifests.contains(&row.manifest_digest)
                    || misses
                        .iter()
                        .any(|miss| miss.manifest_digest == row.manifest_digest)
                {
                    continue;
                }
                let parsed_source_kind: CatalogPackSourceKind =
                    DurablePackSourceKind::parse(&row.source_kind)?.into();
                let manifest = self.stored_manifest(&row.manifest_digest)?;
                let allow_explicit_acquisition = query.package.is_some()
                    || query.module.is_some()
                    || query.toolchain.is_some()
                    || query.production_input_digest.is_some();
                if !release_selection.admits_source(
                    &manifest.pack_id,
                    &manifest.version,
                    &row.manifest_digest,
                    parsed_source_kind.as_str(),
                    &row.source_id,
                    allow_explicit_acquisition,
                ) {
                    continue;
                }
                let selector: ActivationSelector = serde_json::from_slice(&row.selector_json)
                    .map_err(|error| CatalogError::Integrity(error.to_string()))?;
                if let Some(miss) =
                    version_near_miss(&manifest, std::slice::from_ref(&selector), query)?
                {
                    misses.push(miss);
                }
            }
        }
        let session_packs = self
            .outside_capture()
            .session_packs
            .lock()
            .expect("semantic-pack session mutex poisoned");
        let allow_explicit_acquisition = query.package.is_some()
            || query.module.is_some()
            || query.toolchain.is_some()
            || query.production_input_digest.is_some();
        for pack in session_packs.iter() {
            if !release_selection.admits_source(
                &pack.manifest.pack_id,
                &pack.manifest.version,
                &pack.manifest.content_sha256,
                CatalogPackSourceKind::from(pack.source.kind).as_str(),
                &pack.source.source_id,
                allow_explicit_acquisition,
            ) {
                continue;
            }
            if pack.manifest.language != query.language
                || pack.manifest.ecosystem != query.ecosystem
                || misses
                    .iter()
                    .any(|miss| miss.manifest_digest == pack.manifest.content_sha256)
            {
                continue;
            }
            let selectors = pack
                .shards
                .iter()
                .flat_map(|shard| shard.selectors.iter().cloned())
                .collect::<Vec<_>>();
            if let Some(miss) = version_near_miss(&pack.manifest, &selectors, query)? {
                misses.push(miss);
            }
        }
        drop(session_packs);
        misses.sort();
        Ok(misses)
    }

    fn durable_selector_rows_for_release(
        &self,
        query: &SemanticPackSelectorQuery,
        max_rows: usize,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> Result<Vec<DurableSelectorRow>, CatalogError> {
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.sql_statements.fetch_add(1, Ordering::Relaxed);
        durable_selector_rows_on_for_release(&connection, query, max_rows, release_selection)
    }

    pub fn load(&self, candidate: &CatalogCandidate) -> Result<LoadedCatalogShard, CatalogMiss> {
        self.load_for_activation(candidate, &CatalogActivationLoadContext::default())
    }

    pub(crate) fn load_for_activation(
        &self,
        candidate: &CatalogCandidate,
        context: &CatalogActivationLoadContext,
    ) -> Result<LoadedCatalogShard, CatalogMiss> {
        // A shared refusal hit stands in for the guarded recovery check, so it
        // meets the same capture boundary before it can return.
        if candidate.origin == crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated
            && matches!(candidate.location, CatalogCandidateLocation::Durable)
            && let Some(miss) = {
                self.outside_capture();
                context
                    .recovery_refusals
                    .borrow()
                    .get(&candidate.manifest_digest)
                    .cloned()
            }
        {
            self.lookup_misses.fetch_add(1, Ordering::Relaxed);
            return Err(miss);
        }
        let recovery = self.verify_candidate_recovery(candidate);
        // Capture provenance here, before the ordinary candidate load. Only a
        // refusal from this full-publication check may be shared pack-wide.
        let retryable_refusal = matches!(&recovery,
            Err(error) if !generated_recovery_failure(error));
        let result = self.load_and_record(candidate, || {
            recovery?;
            self.load_inner_selected(candidate)
        });
        if retryable_refusal {
            context.recovery_refusals.borrow_mut().insert(
                candidate.manifest_digest.clone(),
                result
                    .as_ref()
                    .expect_err("full-publication refusal propagates")
                    .clone(),
            );
        }
        result
    }

    fn load_and_record(
        &self,
        candidate: &CatalogCandidate,
        load: impl FnOnce() -> Result<LoadedCatalogShard, CatalogError>,
    ) -> Result<LoadedCatalogShard, CatalogMiss> {
        match load() {
            Ok(loaded) => {
                self.lookup_hits.fetch_add(1, Ordering::Relaxed);
                Ok(loaded)
            }
            Err(error) => {
                self.lookup_misses.fetch_add(1, Ordering::Relaxed);
                if let CatalogError::IndexReconciliationRequired {
                    manifest_digest,
                    shard_id,
                } = error
                {
                    return Err(CatalogMiss::IndexReconciliationRequired {
                        manifest_digest,
                        shard_id,
                    });
                }
                if let CatalogError::StaleGeneratedSelector { producer } = &error {
                    return Err(CatalogMiss::StaleGeneratedSelector {
                        producer: producer.clone(),
                        reason: error.to_string(),
                    });
                }
                if let CatalogError::SelectorOriginMismatch { origin, .. } = &error {
                    return Err(CatalogMiss::SelectorOriginMismatch {
                        origin: *origin,
                        reason: error.to_string(),
                    });
                }
                if matches!(error, CatalogError::Unavailable) {
                    return Err(CatalogMiss::NotFound);
                }
                if candidate.origin == brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin::Generated
                    && matches!(candidate.location, CatalogCandidateLocation::Durable)
                    && (matches!(&error, CatalogError::Io { operation: "open catalog object" | "stat catalog object" | "read catalog object", source } if source.kind() == std::io::ErrorKind::NotFound)
                        || matches!(&error, CatalogError::StoredObjectSizeMismatch { .. }))
                    && let Err(cleanup) = self.observe_missing_generated_object(candidate)
                {
                    return Err(CatalogMiss::RetryableLoad { source: Arc::new(CatalogError::LoadAndCleanup {
                        load: Box::new(error), cleanup: Box::new(cleanup), operation: "confirm generated recovery",
                    }) });
                }
                let CatalogError::ContentDefect(ref defect) = error else {
                    return Err(CatalogMiss::RetryableLoad {
                        source: Arc::new(error),
                    });
                };
                let reason = format!("{defect}\n{QUARANTINE_RECOVERY_HINT}");
                if matches!(candidate.location, CatalogCandidateLocation::Durable) {
                    if self.mode == CatalogOpenMode::ReadWrite {
                        if let Err(cleanup) = self.quarantine(&candidate.manifest_digest, defect) {
                            return Err(CatalogMiss::RetryableLoad {
                                source: Arc::new(CatalogError::LoadAndCleanup {
                                    load: Box::new(error),
                                    cleanup: Box::new(cleanup),
                                    operation: "failed to record quarantine",
                                }),
                            });
                        }
                    } else {
                        self.reject_manifest(&candidate.manifest_digest)
                            .map_err(|error| CatalogMiss::RetryableLoad {
                                source: Arc::new(error),
                            })?;
                    }
                }
                Err(CatalogMiss::Quarantined {
                    reason,
                    source: Arc::new(error),
                })
            }
        }
    }

    /// SQL-boundary fixture reader. Product callers must use their active set's
    /// reader; a catalog itself does not establish activation membership.
    #[cfg(any(test, feature = "test-support"))]
    pub fn query_callable_values(
        &self,
        query: &CatalogCallableValuesQuery<'_>,
        limits: CatalogCallableValuesQueryLimits,
        cancellation: &CancellationToken,
    ) -> Result<CatalogCallableValuesQueryResult, CatalogError> {
        let connection = self.active_reader_connection()?;
        if limits.max_records == 0 || cancellation.is_cancelled() {
            return crate::analyzer::store::model_catalog::query_callable_values_on_connection(
                &connection,
                query,
                limits,
                cancellation,
            );
        }
        // The fixture explicitly selects this one source shard for a low-level
        // row question; it is not an activation fallback in product code.
        if !rows::select_active_shard(&connection, query.manifest_digest, query.shard_id)? {
            return Ok(
                crate::analyzer::store::model_catalog::callable_values_index_missing_result(limits),
            );
        }
        crate::analyzer::store::model_catalog::query_callable_values_on_connection(
            &connection,
            query,
            limits,
            cancellation,
        )
    }

    #[doc(hidden)]
    pub fn query_callable_values_on_connection(
        connection: &Connection,
        query: &CatalogCallableValuesQuery<'_>,
        limits: CatalogCallableValuesQueryLimits,
        cancellation: &CancellationToken,
    ) -> Result<CatalogCallableValuesQueryResult, CatalogError> {
        crate::analyzer::store::model_catalog::query_callable_values_on_connection(
            connection,
            query,
            limits,
            cancellation,
        )
    }

    #[doc(hidden)]
    pub fn callable_values_publication_present(
        connection: &Connection,
        manifest_digest: &str,
        shard_id: &str,
    ) -> Result<bool, CatalogError> {
        crate::analyzer::store::model_catalog::callable_values_publication_present(
            connection,
            manifest_digest,
            shard_id,
        )
    }

    #[doc(hidden)]
    pub fn callable_values_index_missing_result(
        limits: CatalogCallableValuesQueryLimits,
    ) -> CatalogCallableValuesQueryResult {
        crate::analyzer::store::model_catalog::callable_values_index_missing_result(limits)
    }

    #[doc(hidden)]
    pub fn read_go_source_from_connection(
        connection: &Connection,
        request: &CatalogGoSourceRequest<'_>,
        limits: CatalogGoSourceReadLimits,
        cancellation: &CancellationToken,
    ) -> Result<Option<CatalogExactGoSourceSet>, CatalogError> {
        crate::analyzer::store::model_catalog::read_go_source_from_connection(
            connection,
            request,
            limits,
            cancellation,
        )
    }

    pub fn accounting(&self) -> Result<CatalogAccounting, CatalogError> {
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let installed_stored_bytes = connection
            .query_row(
                "SELECT COALESCE(SUM(stored_size), 0)
                 FROM catalog_objects
                 WHERE stored_digest IN (
                   SELECT DISTINCT stored_digest FROM catalog_pack_shards
                   UNION SELECT manifest_object_digest FROM catalog_packs
                 )",
                [],
                |row| row.get::<_, u64>(0),
            )
            .map_err(|error| CatalogError::sqlite("account installed bytes", error))?;
        let mut active_object_sizes = HashMap::new();
        let mut object_statement = connection
            .prepare(
                "SELECT DISTINCT objects.stored_digest, objects.stored_size
                 FROM catalog_objects AS objects
                 WHERE objects.stored_digest IN (
                   SELECT shards.stored_digest FROM catalog_pack_shards AS shards
                   JOIN catalog_activations AS active ON active.manifest_digest = shards.manifest_digest
                   UNION
                   SELECT packs.manifest_object_digest FROM catalog_packs AS packs
                   JOIN catalog_activations AS active ON active.manifest_digest = packs.manifest_digest
                 )",
            )
            .map_err(|error| CatalogError::sqlite("prepare active byte accounting", error))?;
        let object_rows = object_statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?))
            })
            .map_err(|error| CatalogError::sqlite("query active byte accounting", error))?;
        for row in object_rows {
            let (digest, stored_size) =
                row.map_err(|error| CatalogError::sqlite("read active byte accounting", error))?;
            active_object_sizes.insert(digest, stored_size);
        }
        let mut active_shards = HashSet::new();
        let mut shard_statement = connection
            .prepare(
                "SELECT DISTINCT shards.manifest_digest, shards.shard_id
                 FROM catalog_pack_shards AS shards
                 JOIN catalog_activations AS active
                   ON active.manifest_digest = shards.manifest_digest",
            )
            .map_err(|error| CatalogError::sqlite("prepare active shard accounting", error))?;
        let shard_rows = shard_statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| CatalogError::sqlite("query active shard accounting", error))?;
        for row in shard_rows {
            active_shards.insert(
                row.map_err(|error| CatalogError::sqlite("read active shard accounting", error))?,
            );
        }
        let mut activation_statement = connection
            .prepare(
                "SELECT source_kind, source_id, COUNT(*)
                 FROM catalog_activations
                 GROUP BY source_kind, source_id
                 ORDER BY source_kind, source_id",
            )
            .map_err(|error| CatalogError::sqlite("prepare activation accounting", error))?;
        let activation_rows = activation_statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, u64>(2)?,
                ))
            })
            .map_err(|error| CatalogError::sqlite("query activation accounting", error))?;
        let mut activation_counts = HashMap::new();
        for row in activation_rows {
            let (source_kind, source_id, pack_count) =
                row.map_err(|error| CatalogError::sqlite("read activation accounting", error))?;
            activation_counts.insert(
                (CatalogPackSourceKind::parse(&source_kind)?, source_id),
                pack_count,
            );
        }
        let mut session_activations = self
            .outside_capture()
            .session_activations
            .lock()
            .expect("semantic-pack session activation mutex poisoned");
        session_activations.retain(|_, activation| activation.owner.upgrade().is_some());
        let mut active_session_digests = HashSet::new();
        for activation in session_activations.values() {
            for member in &activation.active_set.members {
                let source_kind = activation_catalog_kind(member.source_kind);
                *activation_counts
                    .entry((source_kind, member.source_id.clone()))
                    .or_insert(0) += 1;
                active_session_digests.insert(member.manifest_digest.clone());
            }
        }
        let session_packs = self
            .outside_capture()
            .session_packs
            .lock()
            .expect("semantic-pack session mutex poisoned");
        for pack in session_packs.iter() {
            if !active_session_digests.contains(&pack.manifest.content_sha256) {
                continue;
            }
            for shard in &pack.shards {
                active_shards.insert((
                    pack.manifest.content_sha256.clone(),
                    shard.descriptor.shard_id.clone(),
                ));
                active_object_sizes
                    .entry(shard.descriptor.stored_sha256.clone())
                    .or_insert(shard.descriptor.stored_size);
            }
        }
        let active_stored_bytes =
            active_object_sizes
                .values()
                .try_fold(0_u64, |total, stored_size| {
                    total.checked_add(*stored_size).ok_or_else(|| {
                        CatalogError::Integrity("active byte accounting overflowed".to_owned())
                    })
                })?;
        let active_shard_count = u64::try_from(active_shards.len())
            .map_err(|_| CatalogError::Integrity("active shard count exceeds u64".to_owned()))?;
        let mut activations = activation_counts
            .into_iter()
            .map(
                |((source_kind, source_id), pack_count)| ActivationSourceCount {
                    source_kind,
                    source_id,
                    pack_count,
                },
            )
            .collect::<Vec<_>>();
        activations.sort_by(|left, right| {
            left.source_kind
                .precedence()
                .cmp(&right.source_kind.precedence())
                .then_with(|| left.source_id.cmp(&right.source_id))
        });
        Ok(CatalogAccounting {
            installed_stored_bytes,
            active_stored_bytes,
            object_count: count(&connection, "catalog_objects")?,
            logical_shard_count: count(&connection, "catalog_pack_shards")?,
            active_shard_count,
            source_count: count(&connection, "catalog_sources")?,
            lookup_hits: self.lookup_hits.load(Ordering::Relaxed),
            lookup_misses: self.lookup_misses.load(Ordering::Relaxed),
            quarantined_pack_count: connection
                .query_row(
                    "SELECT COUNT(*) FROM catalog_packs WHERE state = 'quarantined'",
                    [],
                    |row| row.get(0),
                )
                .map_err(|error| CatalogError::sqlite("account quarantined packs", error))?,
            activations,
        })
    }

    #[cfg(test)]
    fn load_inner(&self, candidate: &CatalogCandidate) -> Result<LoadedCatalogShard, CatalogError> {
        self.verify_candidate_recovery(candidate)?;
        self.load_inner_selected(candidate)
    }

    fn verify_candidate_recovery(&self, candidate: &CatalogCandidate) -> Result<(), CatalogError> {
        let recovery = if candidate.origin
            == crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated
            && matches!(candidate.location, CatalogCandidateLocation::Durable)
        {
            self.outside_capture()
                .missing_generated_objects
                .lock()
                .expect("generated recovery mutex poisoned")
                .get(&candidate.manifest_digest)
                .copied()
        } else {
            None
        };
        match recovery {
            Some(GeneratedRecoveryState::RegenerationRequired) => Err(CatalogError::Unavailable),
            Some(GeneratedRecoveryState::PendingVerification(_)) => {
                self.check_generated_recovery(&candidate.manifest_digest, || {
                    let validated = self.read_validated_publication(&candidate.manifest_digest)?;
                    check_generated_producer_revision(
                        candidate.origin,
                        &validated.manifest.producer,
                    )?;
                    for shard in &validated.shards {
                        check_catalog_shard_origin(candidate.origin, &shard.decoded)?;
                    }
                    Ok(())
                })
            }
            None => Ok(()),
        }
    }

    fn load_inner_selected(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<LoadedCatalogShard, CatalogError> {
        if crate::analyzer::Language::from_config_label(
            &self.candidate_manifest(candidate)?.language,
        )
        .and_then(brokk_bifrost_semantic::analyzer::semantic::languages::language_knowledge)
        .is_some_and(|knowledge| knowledge.models_compose_from_catalog_rows())
        {
            return self.load_row_metadata(candidate);
        }
        self.load_with_decoded_payload(candidate)
    }

    fn load_row_metadata(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<LoadedCatalogShard, CatalogError> {
        let loaded = match self
            .ensure_metadata_indexed(candidate)
            .and_then(|()| self.load_metadata_only(candidate))
        {
            Err(CatalogError::IndexReconciliationRequired { .. })
                if self.mode == CatalogOpenMode::ReadWrite =>
            {
                // Durable loads reconcile under their lease. Session sources
                // have no durable object and publish into their own database.
                let (decoded, verified) = self.load_verified_decoded(candidate)?;
                if matches!(candidate.location, CatalogCandidateLocation::Session { .. }) {
                    let identity_connection = self
                        .connection
                        .lock()
                        .expect("semantic-pack catalog connection mutex poisoned");
                    self.begin_publication_mutation(&identity_connection)?;
                    let mut session = self
                        .outside_capture()
                        .session_catalog
                        .lock()
                        .expect("session semantic catalog mutex poisoned");
                    let connection = &mut session
                        .as_mut()
                        .expect("registered session catalog exists")
                        .connection;
                    let transaction = connection
                        .transaction_with_behavior(TransactionBehavior::Immediate)
                        .map_err(|error| {
                            CatalogError::sqlite("begin row-backed session reconciliation", error)
                        })?;
                    rows::publish_semantic_rows(
                        &transaction,
                        &decoded.manifest,
                        decoded
                            .shard
                            .as_ref()
                            .expect("reconciliation decoded the shard"),
                    )?;
                    transaction.commit().map_err(|error| {
                        CatalogError::sqlite("commit row-backed session reconciliation", error)
                    })?;
                    self.record_mutation();
                }
                self.admit_verified_metadata(verified, candidate, decoded.manifest)?
            }
            result => result?,
        };
        if self.mode == CatalogOpenMode::ReadWrite
            && matches!(candidate.location, CatalogCandidateLocation::Durable)
        {
            self.touch_loaded_pack(&candidate.manifest_digest)?;
        }
        Ok(loaded)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn load_decoded_for_test(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<LoadedCatalogShard, CatalogMiss> {
        self.load_and_record(candidate, || self.load_with_decoded_payload(candidate))
    }

    fn load_with_decoded_payload(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<LoadedCatalogShard, CatalogError> {
        let mut loaded = self.load_decoded(candidate)?;
        loaded.selectors = match candidate.location {
            CatalogCandidateLocation::Durable => {
                let connection = self
                    .connection
                    .lock()
                    .expect("semantic-pack catalog connection mutex poisoned");
                self.sql_statements.fetch_add(1, Ordering::Relaxed);
                Self::shard_selectors(&connection, candidate)?
            }
            CatalogCandidateLocation::Session { .. } => {
                let session = self
                    .outside_capture()
                    .session_catalog
                    .lock()
                    .expect("session semantic catalog mutex poisoned");
                self.sql_statements.fetch_add(1, Ordering::Relaxed);
                Self::shard_selectors(
                    &session
                        .as_ref()
                        .expect("registered session catalog exists")
                        .connection,
                    candidate,
                )?
            }
        };
        Ok(loaded)
    }

    /// Exercise metadata-only activation for languages not yet switched in product loading.
    /// A current marker certifies that all of this shard's rows were published.
    #[cfg(any(test, feature = "test-support"))]
    pub fn load_metadata_only_for_test(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<LoadedCatalogShard, CatalogMiss> {
        self.load_and_record(candidate, || self.load_metadata_only(candidate))
    }

    fn candidate_manifest(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<Arc<CompiledPackManifest>, CatalogError> {
        match candidate.location {
            CatalogCandidateLocation::Durable => self.stored_manifest(&candidate.manifest_digest),
            CatalogCandidateLocation::Session {
                pack_ordinal,
                shard_ordinal,
            } => {
                let packs = self
                    .outside_capture()
                    .session_packs
                    .lock()
                    .expect("semantic-pack session mutex poisoned");
                let pack = packs.get(pack_ordinal).ok_or(CatalogError::Unavailable)?;
                let shard = pack
                    .shards
                    .get(shard_ordinal)
                    .ok_or(CatalogError::Unavailable)?;
                if pack.manifest.content_sha256 != candidate.manifest_digest
                    || shard.descriptor != candidate.descriptor
                {
                    return Err(CatalogError::Unavailable);
                }
                Ok(Arc::clone(&pack.manifest))
            }
        }
    }

    fn verify_candidate(
        &self,
        candidate: &CatalogCandidate,
        manifest: &Arc<CompiledPackManifest>,
    ) -> Result<(VerifiedShard, Option<CompiledShard>), CatalogError> {
        self.validated_manifest_inventory(manifest)?;
        let record = |census| {
            if self.mode == CatalogOpenMode::ReadWrite
                && matches!(candidate.location, CatalogCandidateLocation::Durable)
            {
                let connection = self.connection.lock().expect("catalog mutex poisoned");
                record_shard_validation(
                    &connection,
                    &manifest.content_sha256,
                    &candidate.shard_id,
                    census,
                )?;
            }
            Ok(())
        };
        match candidate.location {
            CatalogCandidateLocation::Durable => self.verifier.ensure_valid_shard(
                ShardVerificationInput {
                    root: &self.root,
                    stored_in: ShardStorage::Durable,
                    object_reads: Some(&self.object_reads),
                    manifest,
                    descriptor: &candidate.descriptor,
                    limits: &self.options.decode_limits,
                    instance: self.instance_identity,
                },
                || {
                    self.verifier.ensure_profile_pack(
                        self.instance_identity,
                        ShardStorage::Durable,
                        manifest,
                        &self.options.decode_limits,
                        || {
                            validate_stored_python_profile_pack(
                                &self.root,
                                Some(&self.connection.lock().expect("catalog mutex poisoned")),
                                None,
                                manifest,
                                &self.options.decode_limits,
                                Some((
                                    &self.sql_statements,
                                    &self.object_reads,
                                    &self.shard_validations,
                                )),
                            )
                        },
                    )?;
                    let location = self.valid_shard_location(candidate, manifest)?;
                    let certificate = shard_certificate(
                        &self.connection.lock().expect("catalog mutex poisoned"),
                        manifest,
                        &candidate.shard_id,
                    )?;
                    Ok(ShardVerificationSource::Durable {
                        location,
                        certificate,
                    })
                },
                || {
                    self.shard_validations.fetch_add(1, Ordering::Relaxed);
                },
                record,
            ),
            CatalogCandidateLocation::Session {
                pack_ordinal,
                shard_ordinal,
            } => {
                let packs = self.session_packs.lock().expect("session mutex poisoned");
                let pack = packs.get(pack_ordinal).ok_or(CatalogError::Unavailable)?;
                let shard = pack
                    .shards
                    .get(shard_ordinal)
                    .ok_or(CatalogError::Unavailable)?;
                if pack.manifest.content_sha256 != manifest.content_sha256
                    || shard.descriptor != candidate.descriptor
                {
                    return Err(CatalogError::Unavailable);
                }
                self.verifier.ensure_valid_shard(
                    ShardVerificationInput {
                        root: &self.root,
                        stored_in: ShardStorage::Session,
                        object_reads: Some(&self.object_reads),
                        manifest,
                        descriptor: &candidate.descriptor,
                        limits: &self.options.decode_limits,
                        instance: self.instance_identity,
                    },
                    || {
                        self.verifier.ensure_profile_pack(
                            self.instance_identity,
                            ShardStorage::Session,
                            manifest,
                            &self.options.decode_limits,
                            || {
                                validate_stored_python_profile_pack(
                                    &self.root,
                                    None,
                                    Some(pack),
                                    manifest,
                                    &self.options.decode_limits,
                                    Some((
                                        &self.sql_statements,
                                        &self.object_reads,
                                        &self.shard_validations,
                                    )),
                                )
                            },
                        )?;
                        Ok(ShardVerificationSource::Session {
                            bytes: &shard.bytes,
                        })
                    },
                    || {
                        self.shard_validations.fetch_add(1, Ordering::Relaxed);
                    },
                    record,
                )
            }
        }
    }

    fn recorded_origin(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<
        brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin,
        CatalogError,
    > {
        let connection = self.connection.lock().expect("catalog mutex poisoned");
        self.sql_statements.fetch_add(1, Ordering::Relaxed);
        recorded_pack_origin_on(&connection, &candidate.manifest_digest)
    }

    fn check_install_origin(
        &self,
        connection: &Connection,
        validated: &ValidatedPack,
    ) -> Result<(), CatalogError> {
        self.sql_statements.fetch_add(1, Ordering::Relaxed);
        let origin = recorded_pack_origin_on(connection, &validated.manifest.content_sha256)?;
        if origin == brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin::Generated
            && !validated.manifest.producer.has_current_dependency_revision() {
            // Legacy release data may be imported for exact regeneration. All
            // activation and defensive reads refuse its recorded revision first.
            return Ok(());
        }
        for shard in &validated.shards {
            check_catalog_shard_origin(origin, &shard.decoded)?;
        }
        Ok(())
    }

    fn load_metadata_only(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<LoadedCatalogShard, CatalogError> {
        let manifest = self.candidate_manifest(candidate)?;
        let (verified, _) = self.verify_candidate(candidate, &manifest)?;
        self.admit_verified_metadata(verified, candidate, manifest)
    }

    fn ensure_metadata_indexed(&self, candidate: &CatalogCandidate) -> Result<(), CatalogError> {
        match candidate.location {
            CatalogCandidateLocation::Durable => {
                let connection = self.connection.lock().expect("catalog mutex poisoned");
                self.metadata_only_presence(&connection, candidate)?;
            }
            CatalogCandidateLocation::Session { .. } => {
                let session = self
                    .outside_capture()
                    .session_catalog
                    .lock()
                    .expect("session catalog mutex poisoned");
                self.metadata_only_presence(
                    &session
                        .as_ref()
                        .expect("registered session catalog exists")
                        .connection,
                    candidate,
                )?;
            }
        }
        Ok(())
    }

    fn admit_verified_metadata(
        &self,
        verified: VerifiedShard,
        candidate: &CatalogCandidate,
        manifest: Arc<CompiledPackManifest>,
    ) -> Result<LoadedCatalogShard, CatalogError> {
        debug_assert_eq!(verified.manifest_digest, candidate.manifest_digest);
        debug_assert_eq!(verified.descriptor, candidate.descriptor);
        let (selectors, has_callable_values) = match candidate.location {
            CatalogCandidateLocation::Durable => {
                self.validated_manifest_inventory(&manifest)?;
                let connection = self
                    .connection
                    .lock()
                    .expect("semantic-pack catalog connection mutex poisoned");
                let selectors = Self::shard_selectors(&connection, candidate)?;
                let presence = self.metadata_only_presence(&connection, candidate)?;
                (selectors, presence)
            }
            CatalogCandidateLocation::Session { .. } => {
                let session = self
                    .outside_capture()
                    .session_catalog
                    .lock()
                    .expect("session semantic catalog mutex poisoned");
                let connection = &session
                    .as_ref()
                    .expect("registered session catalog exists")
                    .connection;
                let selectors = Self::shard_selectors(connection, candidate)?;
                let presence = self.metadata_only_presence(connection, candidate)?;
                (selectors, presence)
            }
        };
        let origin = self.recorded_origin(candidate)?;
        brokk_bifrost_semantic::analyzer::semantic_model::catalog::check_generated_producer_revision(origin, &manifest.producer)?;
        check_catalog_selector_origin(origin, manifest.extraction.as_ref(), &selectors)?;
        Ok(LoadedCatalogShard {
            origin,
            manifest,
            descriptor: candidate.descriptor.clone(),
            selectors,
            shard: None,
            has_callable_values,
            source_kind: candidate.source_kind,
            source_id: candidate.source_id.clone(),
        })
    }

    fn metadata_only_presence(
        &self,
        connection: &Connection,
        candidate: &CatalogCandidate,
    ) -> Result<bool, CatalogError> {
        self.sql_statements.fetch_add(2, Ordering::Relaxed);
        connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM catalog_semantic_payload_families AS family
                  WHERE family.shard_key=marker.shard_key AND family.family='callable_values')
             FROM catalog_semantic_rows_indexed_shards AS marker
             JOIN catalog_packs AS pack USING (manifest_digest)
             WHERE pack.state = 'verified' AND marker.manifest_digest = ?1
               AND marker.shard_id = ?2 AND marker.index_version = 4",
                params![candidate.manifest_digest, candidate.shard_id,],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| CatalogError::sqlite("load metadata-only shard marker", error))?
            .ok_or_else(|| CatalogError::IndexReconciliationRequired {
                manifest_digest: candidate.manifest_digest.clone(),
                shard_id: candidate.shard_id.clone(),
            })
    }

    fn shard_selectors(
        connection: &Connection,
        candidate: &CatalogCandidate,
    ) -> Result<Vec<ActivationSelector>, CatalogError> {
        let mut statement = connection
            .prepare_cached(
                "SELECT selector_json FROM catalog_selectors
             WHERE manifest_digest=?1 AND shard_id=?2 ORDER BY selector_ordinal",
            )
            .map_err(|error| CatalogError::sqlite("prepare full shard selectors", error))?;
        let rows = statement
            .query_map(
                params![candidate.manifest_digest, candidate.shard_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .map_err(|error| CatalogError::sqlite("query full shard selectors", error))?;
        rows.map(|row| {
            let json =
                row.map_err(|error| CatalogError::sqlite("read full shard selector", error))?;
            serde_json::from_slice(&json)
                .map_err(|error| CatalogError::Integrity(error.to_string()))
        })
        .collect()
    }

    fn load_decoded(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<LoadedCatalogShard, CatalogError> {
        self.load_verified_decoded(candidate)
            .map(|(loaded, _)| loaded)
    }

    fn load_verified_decoded(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<(LoadedCatalogShard, VerifiedShard), CatalogError> {
        match candidate.location {
            CatalogCandidateLocation::Durable if self.mode == CatalogOpenMode::ReadWrite => {
                let lease = self.lease(
                    &candidate.manifest_digest,
                    "verified-load",
                    Duration::from_secs(60),
                )?;
                let loaded = self.load_verified_durable(candidate);
                let released = lease.release();
                match (loaded, released) {
                    (Ok(loaded), Ok(())) => Ok(loaded),
                    (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
                    (Err(error), Err(release_error)) => Err(CatalogError::LoadAndCleanup {
                        load: Box::new(error),
                        cleanup: Box::new(release_error),
                        operation: "failed to release load lease",
                    }),
                }
            }
            CatalogCandidateLocation::Durable => self.load_verified_durable(candidate),
            CatalogCandidateLocation::Session {
                pack_ordinal,
                shard_ordinal,
            } => self.load_session(candidate, pack_ordinal, shard_ordinal),
        }
    }

    fn valid_shard_location(
        &self,
        candidate: &CatalogCandidate,
        manifest: &Arc<CompiledPackManifest>,
    ) -> Result<(String, u64), CatalogError> {
        if !manifest
            .shards
            .iter()
            .any(|descriptor| descriptor == &candidate.descriptor)
        {
            return Err(CatalogError::Integrity(
                "candidate descriptor differs from manifest".to_owned(),
            ));
        }
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.sql_statements.fetch_add(1, Ordering::Relaxed);
        let row = connection
            .query_row(
                "SELECT o.relative_path, o.stored_size
                 FROM catalog_packs AS p
                 JOIN catalog_pack_shards AS ps
                   ON ps.manifest_digest = p.manifest_digest
                 JOIN catalog_objects AS o
                   ON o.stored_digest = ps.stored_digest
                 WHERE p.state = 'verified'
                   AND p.manifest_digest = ?1
                   AND ps.shard_id = ?2
                   AND ps.stored_digest = ?3",
                params![
                    &candidate.manifest_digest,
                    &candidate.shard_id,
                    &candidate.descriptor.stored_sha256
                ],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?)),
            )
            .optional()
            .map_err(|error| CatalogError::sqlite("load candidate location", error))?
            .ok_or(CatalogError::Unavailable)?;
        if self.mode == CatalogOpenMode::ReadOnly {
            let indexed: bool = connection
                .query_row(
                    "SELECT EXISTS(SELECT 1
                         FROM catalog_semantic_rows_indexed_shards WHERE
                         manifest_digest=?1 AND shard_id=?2 AND index_version=4)",
                    params![candidate.manifest_digest, candidate.shard_id],
                    |row| row.get(0),
                )
                .map_err(|error| CatalogError::sqlite("check read-only semantic rows", error))?;
            if !indexed {
                return Err(CatalogError::IndexReconciliationRequired {
                    manifest_digest: candidate.manifest_digest.clone(),
                    shard_id: candidate.shard_id.clone(),
                });
            }
        }
        drop(connection);
        Ok(row)
    }

    #[cfg(test)]
    fn load_durable(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<LoadedCatalogShard, CatalogError> {
        self.load_verified_durable(candidate)
            .map(|(loaded, _)| loaded)
    }

    fn load_verified_durable(
        &self,
        candidate: &CatalogCandidate,
    ) -> Result<(LoadedCatalogShard, VerifiedShard), CatalogError> {
        let manifest = self.stored_manifest(&candidate.manifest_digest)?;
        let (verified, shard) = self.verify_candidate(candidate, &manifest)?;
        let shard = shard.map(Ok).unwrap_or_else(|| {
            let row = self.valid_shard_location(candidate, &manifest)?;
            self.object_reads.fetch_add(1, Ordering::Relaxed);
            let bytes = storage::read(
                &self.root,
                &row.0,
                &candidate.descriptor.stored_sha256,
                row.1,
            )?;
            crate::analyzer::semantic_model::artifact::hydrate_certified_shard(
                &manifest,
                &candidate.descriptor,
                &bytes,
                &self.options.decode_limits,
            )
            .map_err(CatalogError::artifact)
        })?;
        let origin = self.recorded_origin(candidate)?;
        check_catalog_shard_origin(origin, &shard)?;
        if self.mode == CatalogOpenMode::ReadWrite {
            let indexed = |connection: &Connection| -> Result<bool, CatalogError> {
                connection
                    .query_row(
                        "SELECT EXISTS( SELECT 1
                             FROM catalog_semantic_rows_indexed_shards WHERE
                             manifest_digest = ?1 AND shard_id = ?2 AND index_version =
                             4 )",
                        params![&candidate.manifest_digest, &candidate.shard_id],
                        |row| row.get(0),
                    )
                    .map_err(|error| busy_or_cancelled("check callable-value load index", error))
            };
            // An indexed shard, the usual case, needs no write: check it with a
            // plain read and take write intent only to reconcile a missing
            // index, re-checked under the write lock (#15051).
            self.with_connection_within_request(|connection| {
                self.begin_publication_mutation(connection)?;
                if indexed(connection)? {
                    return Ok(());
                }
                let transaction = connection
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|error| {
                        busy_or_cancelled("begin callable-value load reconciliation", error)
                    })?;
                let missing = !indexed(&transaction)?;
                if missing {
                    rows::publish_semantic_rows(&transaction, &manifest, &shard)?;
                }
                transaction.commit().map_err(|error| {
                    busy_or_cancelled("commit callable-value load reconciliation", error)
                })?;
                if missing {
                    // Advance the generation under the same mutex as the
                    // committed rows, so no reader captures the old identity.
                    self.record_mutation();
                }
                Ok(())
            })?;
            self.touch_loaded_pack(&candidate.manifest_digest)?;
        }
        Ok((
            LoadedCatalogShard {
                origin,
                manifest,
                descriptor: candidate.descriptor.clone(),
                selectors: Vec::new(),
                has_callable_values: shard.callable_values().is_some(),
                shard: Some(shard),
                source_kind: candidate.source_kind,
                source_id: candidate.source_id.clone(),
            },
            verified,
        ))
    }

    fn load_session(
        &self,
        candidate: &CatalogCandidate,
        pack_ordinal: usize,
        shard_ordinal: usize,
    ) -> Result<(LoadedCatalogShard, VerifiedShard), CatalogError> {
        let manifest = self.candidate_manifest(candidate)?;
        let (verified, decoded) = self.verify_candidate(candidate, &manifest)?;
        let session_packs = self
            .outside_capture()
            .session_packs
            .lock()
            .expect("semantic-pack session mutex poisoned");
        let pack = session_packs
            .get(pack_ordinal)
            .ok_or(CatalogError::Unavailable)?;
        let shard = pack
            .shards
            .get(shard_ordinal)
            .ok_or(CatalogError::Unavailable)?;
        if pack.manifest.content_sha256 != candidate.manifest_digest
            || shard.descriptor != candidate.descriptor
        {
            return Err(CatalogError::Unavailable);
        }
        let decoded = decoded.map(Ok).unwrap_or_else(|| {
            self.decode_stored_shard(&pack.manifest, &shard.descriptor, &shard.bytes)
        })?;
        let origin = self.recorded_origin(candidate)?;
        check_catalog_shard_origin(origin, &decoded)?;
        Ok((
            LoadedCatalogShard {
                origin,
                manifest: Arc::clone(&pack.manifest),
                descriptor: candidate.descriptor.clone(),
                selectors: Vec::new(),
                has_callable_values: decoded.callable_values().is_some(),
                shard: Some(decoded),
                source_kind: candidate.source_kind,
                source_id: candidate.source_id.clone(),
            },
            verified,
        ))
    }

    pub fn garbage_collect(
        &self,
        options: &CatalogGcOptions,
    ) -> Result<CatalogGcOutcome, CatalogError> {
        // Check the capture boundary before taking locks or writing.
        self.outside_capture();
        self.require_writable()?;
        let now = crate::cache_db::now_unix_seconds();
        let minimum_age = i64::try_from(options.minimum_age.as_secs()).map_err(|_| {
            CatalogError::Integrity("catalog GC minimum age exceeds i64".to_owned())
        })?;
        let cutoff = now
            .checked_sub(minimum_age)
            .ok_or_else(|| CatalogError::Integrity("catalog GC cutoff underflowed".to_owned()))?;
        let max_packs = i64::try_from(options.max_packs)
            .map_err(|_| CatalogError::Integrity("catalog GC limit exceeds i64".to_owned()))?;
        let max_objects = i64::try_from(options.max_objects).map_err(|_| {
            CatalogError::Integrity("catalog GC object limit exceeds i64".to_owned())
        })?;

        let (pack_digests, object_candidates, pruned_expired_leases) = {
            // GC can clear recovery markers too. Keep identity publication in
            // the same rejection -> connection -> marker order as writers.
            let _rejected = self
                .rejected_manifests
                .lock()
                .expect("semantic-pack rejection mutex poisoned");
            let mut connection = self
                .connection
                .lock()
                .expect("semantic-pack catalog connection mutex poisoned");
            self.begin_publication_mutation(&connection)?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| CatalogError::sqlite("begin catalog GC", error))?;
            let pruned_expired_leases = transaction
                .execute("DELETE FROM catalog_leases WHERE expires_at <= ?1", [now])
                .map_err(|error| CatalogError::sqlite("prune expired pack leases", error))?;
            transaction
                .execute(
                    "DELETE FROM catalog_install_object_reservations
                     WHERE expires_at <= ?1",
                    [now],
                )
                .map_err(|error| CatalogError::sqlite("prune install reservations", error))?;
            let pack_digests = {
                let mut statement = transaction
                    .prepare(
                        "SELECT packs.manifest_digest
                         FROM catalog_packs AS packs
                         WHERE COALESCE(packs.last_used_at, packs.installed_at) <= ?1
                           AND NOT EXISTS(
                             SELECT 1 FROM catalog_sources AS sources
                             WHERE sources.manifest_digest = packs.manifest_digest
                               AND sources.source_kind <> 'generated'
                           )
                           AND NOT EXISTS(
                             SELECT 1 FROM catalog_pins AS pins
                             WHERE pins.manifest_digest = packs.manifest_digest
                           )
                           AND NOT EXISTS(
                             SELECT 1 FROM catalog_activations AS active
                             WHERE active.manifest_digest = packs.manifest_digest
                           )
                           AND NOT EXISTS(
                             SELECT 1 FROM catalog_leases AS leases
                             WHERE leases.manifest_digest = packs.manifest_digest
                               AND leases.expires_at > ?2
                           )
                         ORDER BY COALESCE(packs.last_used_at, packs.installed_at),
                                  packs.manifest_digest
                         LIMIT ?3",
                    )
                    .map_err(|error| CatalogError::sqlite("prepare unreachable packs", error))?;
                let rows = statement
                    .query_map(params![cutoff, now, max_packs], |row| {
                        row.get::<_, String>(0)
                    })
                    .map_err(|error| CatalogError::sqlite("query unreachable packs", error))?;
                let mut digests = Vec::new();
                for row in rows {
                    digests.push(
                        row.map_err(|error| CatalogError::sqlite("read unreachable pack", error))?,
                    );
                }
                digests
            };
            for digest in &pack_digests {
                transaction
                    .execute(
                        "DELETE FROM catalog_packs WHERE manifest_digest = ?1",
                        [digest],
                    )
                    .map_err(|error| CatalogError::sqlite("delete unreachable pack", error))?;
            }
            let object_candidates = {
                let mut statement = transaction
                    .prepare(&format!(
                        "SELECT objects.stored_digest, objects.relative_path, objects.stored_size
                         FROM catalog_objects AS objects
                         WHERE objects.verified_at <= ?1
                           AND NOT {OBJECT_LINKED}
                           AND NOT EXISTS(
                             SELECT 1 FROM catalog_install_object_reservations AS reservations
                             WHERE reservations.stored_digest = objects.stored_digest
                               AND reservations.expires_at > ?2
                           )
                         ORDER BY objects.verified_at, objects.stored_digest
                         LIMIT ?3"
                    ))
                    .map_err(|error| CatalogError::sqlite("prepare orphan objects", error))?;
                let rows = statement
                    .query_map(params![cutoff, now, max_objects], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, u64>(2)?,
                        ))
                    })
                    .map_err(|error| CatalogError::sqlite("query orphan objects", error))?;
                let mut objects = Vec::new();
                for row in rows {
                    objects.push(
                        row.map_err(|error| CatalogError::sqlite("read orphan object", error))?,
                    );
                }
                objects
            };
            transaction
                .commit()
                .map_err(|error| CatalogError::sqlite("commit catalog GC metadata", error))?;
            if !pack_digests.is_empty() {
                let mut missing = self
                    .missing_generated_objects
                    .lock()
                    .expect("generated recovery mutex poisoned");
                for digest in &pack_digests {
                    missing.remove(digest);
                }
                self.record_mutation();
            }
            (pack_digests, object_candidates, pruned_expired_leases)
        };

        let mut pruned_objects = 0;
        let mut reclaimed_bytes = 0_u64;
        for (digest, relative_path, stored_size) in object_candidates {
            let mut connection = self
                .connection
                .lock()
                .expect("semantic-pack catalog connection mutex poisoned");
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| CatalogError::sqlite("begin object GC recheck", error))?;
            let protected: bool = transaction
                .query_row(
                    &format!(
                        "SELECT EXISTS(SELECT 1 FROM catalog_objects AS objects
                       WHERE objects.stored_digest = ?1 AND ({OBJECT_LINKED} OR EXISTS(
                         SELECT 1 FROM catalog_install_object_reservations
                         WHERE stored_digest = ?1 AND expires_at > ?2
                       )))"
                    ),
                    params![&digest, crate::cache_db::now_unix_seconds()],
                    |row| row.get(0),
                )
                .map_err(|error| CatalogError::sqlite("recheck object reachability", error))?;
            if protected {
                transaction.commit().map_err(|error| {
                    CatalogError::sqlite("finish protected object check", error)
                })?;
                continue;
            }
            let removed_file = storage::delete(&self.root, &relative_path, &digest)?;
            let deleted = transaction
                .execute(
                    &format!(
                        "DELETE FROM catalog_objects AS objects
                     WHERE stored_digest = ?1 AND NOT {OBJECT_LINKED}"
                    ),
                    [&digest],
                )
                .map_err(|error| CatalogError::sqlite("delete orphan object row", error))?;
            transaction
                .commit()
                .map_err(|error| CatalogError::sqlite("commit object GC", error))?;
            if deleted != 0 {
                pruned_objects += 1;
                if removed_file {
                    reclaimed_bytes =
                        reclaimed_bytes.checked_add(stored_size).ok_or_else(|| {
                            CatalogError::Integrity(
                                "catalog GC reclaimed bytes overflowed".to_owned(),
                            )
                        })?;
                }
            }
        }
        if pruned_objects != 0 || !pack_digests.is_empty() {
            self.outside_capture()
                .verified_release_object_identities
                .lock()
                .expect("verified release object identity mutex poisoned")
                .clear();
        }
        let outcome = CatalogGcOutcome {
            pruned_packs: pack_digests.len(),
            pruned_objects,
            reclaimed_bytes,
            pruned_expired_leases,
        };
        Ok(outcome)
    }

    fn quarantine(
        &self,
        manifest_digest: &str,
        defect: &ContentDefect,
    ) -> Result<(), CatalogError> {
        // Same lock order as installation and repair. Keep the local verdict
        // coupled to its durable commit so a later restore cannot be re-hidden.
        let mut rejected = self
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned");
        let mut connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        self.begin_publication_mutation(&connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|source| CatalogError::sqlite("begin pack quarantine", source))?;
        transaction
            .execute(
                "UPDATE catalog_packs SET state = 'quarantined' WHERE manifest_digest = ?1",
                [manifest_digest],
            )
            .map_err(|source| CatalogError::sqlite("quarantine pack", source))?;
        transaction
            .execute(
                "DELETE FROM catalog_activations WHERE manifest_digest = ?1",
                [manifest_digest],
            )
            .map_err(|source| CatalogError::sqlite("clear quarantined activations", source))?;
        transaction
            .execute(
                "INSERT INTO catalog_quarantine(
                   manifest_digest, reason, detail, detected_at
                 ) VALUES(?1, ?2, ?3, ?4)",
                params![
                    manifest_digest,
                    defect.reason(),
                    defect.to_string(),
                    crate::cache_db::now_unix_seconds()
                ],
            )
            .map_err(|source| CatalogError::sqlite("record quarantine", source))?;
        transaction
            .commit()
            .map_err(|source| CatalogError::sqlite("commit pack quarantine", source))?;
        rejected.insert(manifest_digest.to_owned());
        self.record_mutation();
        Ok(())
    }

    pub(crate) fn cache_identity(&self) -> Result<SemanticPackCatalogCacheIdentity, CatalogError> {
        self.with_cache_identity(|identity| identity)
    }

    /// Keep local writers excluded through the caller's identity-dependent write.
    pub(crate) fn with_cache_identity<T>(
        &self,
        apply: impl FnOnce(SemanticPackCatalogCacheIdentity) -> T,
    ) -> Result<T, CatalogError> {
        // Candidate readers take rejection state before the connection;
        // active-member validation takes the connection before session packs.
        let _rejected = self
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned");
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let _sessions = self
            .session_packs
            .lock()
            .expect("semantic-pack session mutex poisoned");
        let sqlite_data_version = connection
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .map_err(|error| CatalogError::sqlite("read catalog data version", error))?;
        // Reading identity never advances the local mutation generation.
        Ok(apply(SemanticPackCatalogCacheIdentity {
            instance_identity: self.instance_identity,
            mutation_generation: self.mutation_generation.load(Ordering::Relaxed),
            sqlite_data_version,
        }))
    }

    /// The catalog's content identity (#14705). It reads the generated-object
    /// recovery state first, in its own short critical section, then takes the
    /// same locks as [`Self::with_cache_identity`] in the same order, so it adds
    /// no lock order. A change between the two reads can only make the identity
    /// differ from a retained one, which is a miss. A catalog that has no id yet
    /// (only a read-only handle can see that) has no content identity.
    pub(crate) fn content_identity(
        &self,
    ) -> Result<SemanticPackCatalogContentIdentity, CatalogError> {
        let mut recovery = self
            .missing_generated_objects
            .lock()
            .expect("semantic-pack missing-object mutex poisoned")
            .iter()
            .map(|(digest, state)| format!("{digest}:{state:?}"))
            .collect::<Vec<_>>();
        recovery.sort_unstable();
        let rejected = self
            .rejected_manifests
            .lock()
            .expect("semantic-pack rejection mutex poisoned");
        let connection = self
            .connection
            .lock()
            .expect("semantic-pack catalog connection mutex poisoned");
        let sessions = self
            .session_packs
            .lock()
            .expect("semantic-pack session mutex poisoned");
        let (catalog_id, mutation_epoch): (Option<String>, i64) = connection
            .query_row(
                "SELECT catalog_id, mutation_epoch FROM catalog_semantic_state WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| busy_or_cancelled("read catalog content identity", error))?;
        let catalog_id = catalog_id.ok_or_else(|| {
            CatalogError::Integrity("semantic-pack catalog has no catalog id yet".to_owned())
        })?;
        let mut session_packs = sessions
            .iter()
            .map(|pack| {
                format!(
                    "{}:{:?}:{}",
                    pack.manifest.content_sha256, pack.source.kind, pack.source.source_id
                )
            })
            .collect::<Vec<_>>();
        session_packs.sort_unstable();
        let mut rejected = rejected.iter().cloned().collect::<Vec<_>>();
        rejected.sort_unstable();
        let handle_state = crate::analyzer::semantic_model::csmi::sha256_hex(
            format!("sessions={session_packs:?};rejected={rejected:?};recovery={recovery:?}")
                .as_bytes(),
        );
        Ok(SemanticPackCatalogContentIdentity {
            catalog_id,
            mutation_epoch: u64::try_from(mutation_epoch)
                .expect("mutation_epoch is CHECKed non-negative"),
            handle_state,
        })
    }

    pub(crate) fn with_activation_publication<T>(&self, run: impl FnOnce() -> T) -> T {
        let initial = self.cache_identity().ok();
        let _scope =
            PublicationScope(ACTIVATION_PUBLICATION.replace(Some(ActivationPublication {
                initial: initial.unwrap_or(SemanticPackCatalogCacheIdentity {
                    instance_identity: self.instance_identity,
                    mutation_generation: 0,
                    sqlite_data_version: 0,
                }),
                expected: initial,
            })));
        run()
    }

    pub(crate) fn activation_publication_identity(
        &self,
    ) -> Option<(
        SemanticPackCatalogCacheIdentity,
        Option<SemanticPackCatalogCacheIdentity>,
    )> {
        ACTIVATION_PUBLICATION
            .get()
            .filter(|receipt| receipt.initial.instance_identity == self.instance_identity)
            .map(|receipt| (receipt.initial, receipt.expected))
    }

    // Caller holds the writer lock until record_mutation. Identity reads do not
    // advance generation; only a successful mutation advances our receipt.
    /// Run `attempt` on the main connection, holding its mutex for one attempt
    /// only. A lock wait ends within [`BUSY_WAIT_PER_ATTEMPT`], so a concurrent
    /// user of this catalog never queues on the mutex longer than before
    /// #15051; while the current request still has time, a lock wait that
    /// ended runs `attempt` again, releasing the mutex in between so that
    /// queued users get their turn. `attempt` must be all-or-nothing: an
    /// attempt that fails leaves no partial write, as a dropped transaction
    /// rolls back.
    fn with_connection_within_request<T>(
        &self,
        mut attempt: impl FnMut(&mut Connection) -> Result<T, CatalogError>,
    ) -> Result<T, CatalogError> {
        let request_ended = || {
            crate::analyzer::i_analyzer::current_query_cancellation()
                .is_some_and(|request| request.is_cancelled())
        };
        loop {
            // A request that ended during the pause must not queue again.
            if request_ended() {
                return Err(CatalogError::Cancelled);
            }
            let mut connection = self
                .connection
                .lock()
                .expect("semantic-pack catalog connection mutex poisoned");
            // The request may have ended while it queued on the mutex; an
            // attempt that then needs no lock wait would report work the
            // request no longer owns.
            if request_ended() {
                return Err(CatalogError::Cancelled);
            }
            let result = attempt(&mut connection);
            drop(connection);
            match result {
                Err(error) if retry_lock_wait_within_request(&error) => {
                    // The mutex is not fair: pause so that a user queued on
                    // it takes it before this request tries again.
                    std::thread::sleep(Duration::from_millis(10));
                }
                result => return result,
            }
        }
    }

    /// Stamp a durable pack as used by a load. GC's minimum age protects every
    /// pack a request reads through this stamp (#14705), so the stamp is
    /// mandatory: a load whose stamp cannot take the write lock within its
    /// request's bound fails with a typed reason ([`busy_or_cancelled`]) and is
    /// never reported as loaded.
    fn touch_loaded_pack(&self, manifest_digest: &str) -> Result<(), CatalogError> {
        let stamped = self.with_connection_within_request(|connection| {
            connection
                .execute(
                    "UPDATE catalog_packs SET last_used_at = ?2
                     WHERE manifest_digest = ?1 AND state = 'verified'",
                    params![manifest_digest, crate::cache_db::now_unix_seconds()],
                )
                .map_err(|error| busy_or_cancelled("touch loaded pack", error))
        })?;
        // A pack that collection removed, or another request quarantined,
        // while the stamp waited is not loaded: the stamp touches only a pack
        // that is still verified.
        if stamped == 0 {
            return Err(CatalogError::Unavailable);
        }
        Ok(())
    }

    fn begin_publication_mutation(&self, connection: &Connection) -> Result<(), CatalogError> {
        if let Some((_, Some(expected))) = self.activation_publication_identity() {
            let current = SemanticPackCatalogCacheIdentity {
                instance_identity: self.instance_identity,
                mutation_generation: self.mutation_generation.load(Ordering::Relaxed),
                sqlite_data_version: connection
                    .query_row("PRAGMA data_version", [], |row| row.get(0))
                    .map_err(|error| CatalogError::sqlite("identify publication start", error))?,
            };
            if expected != current {
                ACTIVATION_PUBLICATION.update(|receipt| {
                    receipt.map(|mut receipt| {
                        receipt.expected = None;
                        receipt
                    })
                });
            }
        }
        Ok(())
    }

    fn record_mutation(&self) {
        let before = self.mutation_generation.fetch_add(1, Ordering::Relaxed);
        ACTIVATION_PUBLICATION.update(|receipt| {
            receipt.map(|mut receipt| {
                if receipt.initial.instance_identity == self.instance_identity {
                    receipt.expected = receipt.expected.and_then(|mut expected| {
                        if expected.mutation_generation != before {
                            return None;
                        }
                        expected.mutation_generation = before + 1;
                        Some(expected)
                    });
                }
                receipt
            })
        });
    }

    fn require_writable(&self) -> Result<(), CatalogError> {
        if self.mode == CatalogOpenMode::ReadWrite {
            Ok(())
        } else {
            Err(CatalogError::ReadOnly)
        }
    }

    /// Whether this catalog handle may write catalog rows.
    ///
    /// Optional accelerator work asks first, so a read-only catalog does not
    /// report a failure for work it was never able to do.
    pub fn is_writable(&self) -> bool {
        self.mode == CatalogOpenMode::ReadWrite
    }
}

pub(crate) fn acquisition_source_state_digest(sources: &[AcquisitionReceiptSource]) -> String {
    let mut hasher = CanonicalHasher::new(ACQUISITION_SOURCE_STATE_DOMAIN);
    hasher.sequence("sources", sources, |hasher, source| {
        hasher.field("release_digest", source.release_digest.as_bytes());
        hasher.field("manifest_digest", source.manifest_digest.as_bytes());
        hasher.field("source_kind", source.source.kind.as_str().as_bytes());
        hasher.field("source_id", source.source.source_id.as_bytes());
    });
    lower_hex_string(&hasher.finish())
}

pub(crate) fn receipt_source_state_digest(
    root: &Path,
    connection: &Connection,
    limits: &DecodeLimits,
    request_digest: &str,
    release_digest: &str,
    expected_count: u64,
) -> Result<Option<String>, CatalogError> {
    let mut statement = connection
        .prepare(
            "SELECT receipt.manifest_digest, receipt.source_kind, receipt.source_id,
                    pack.state
             FROM catalog_acquisition_absence_receipt_sources AS receipt
             LEFT JOIN catalog_sources AS source
               ON source.manifest_digest = receipt.manifest_digest
              AND source.source_kind = receipt.source_kind
              AND source.source_id = receipt.source_id
             LEFT JOIN catalog_packs AS pack ON pack.manifest_digest = source.manifest_digest
             WHERE receipt.request_digest = ?1 AND receipt.release_digest = ?2
             ORDER BY receipt.manifest_digest, receipt.source_kind, receipt.source_id",
        )
        .map_err(|error| CatalogError::sqlite("prepare acquisition receipt source proof", error))?;
    let rows = statement
        .query_map(params![request_digest, release_digest], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(|error| CatalogError::sqlite("query acquisition receipt source proof", error))?;
    let mut sources = Vec::new();
    for row in rows {
        let (manifest_digest, source_kind, source_id, state) = row.map_err(|error| {
            CatalogError::sqlite("read acquisition receipt source proof", error)
        })?;
        if state.as_deref() != Some("verified") {
            return Ok(None);
        }
        let Some(manifest_bytes) = read_available_manifest_on(root, connection, &manifest_digest)?
        else {
            return Ok(None);
        };
        let manifest = match decode_manifest(&manifest_bytes, limits) {
            Ok(manifest) => manifest,
            Err(_) => return Ok(None),
        };
        if manifest.content_sha256 != manifest_digest
            || !manifest_shard_rows_present(root, connection, &manifest_digest, &manifest)?
        {
            return Ok(None);
        }
        sources.push(AcquisitionReceiptSource {
            release_digest: release_digest.to_owned(),
            manifest_digest,
            source: DurablePackSource {
                kind: DurablePackSourceKind::parse(&source_kind)?,
                source_id,
            },
        });
    }
    if u64::try_from(sources.len()).unwrap_or(u64::MAX) != expected_count {
        return Ok(None);
    }
    Ok(Some(acquisition_source_state_digest(&sources)))
}

pub(crate) fn insert_source(
    transaction: &Transaction<'_>,
    manifest_digest: &str,
    source: &DurablePackSource,
    now: i64,
) -> Result<(), CatalogError> {
    transaction
        .execute(
            "INSERT OR IGNORE INTO catalog_sources(
               manifest_digest, source_kind, source_id, installed_at
             ) VALUES(?1, ?2, ?3, ?4)",
            params![
                manifest_digest,
                source.kind.as_str(),
                &source.source_id,
                now
            ],
        )
        .map_err(|error| CatalogError::sqlite("insert pack source", error))?;
    Ok(())
}

pub(crate) fn session_activation_kind(
    kind: SemanticPackActivationSourceKind,
) -> Option<SessionPackSourceKind> {
    match kind {
        SemanticPackActivationSourceKind::Embedded => Some(SessionPackSourceKind::Embedded),
        SemanticPackActivationSourceKind::EphemeralWorkspace => {
            Some(SessionPackSourceKind::EphemeralWorkspace)
        }
        SemanticPackActivationSourceKind::Installed
        | SemanticPackActivationSourceKind::Generated
        | SemanticPackActivationSourceKind::PreShipped
        | SemanticPackActivationSourceKind::WorkspaceProduced => None,
    }
}

pub(crate) fn release_leases(leases: &mut Vec<CatalogLease<'_>>) -> Result<(), CatalogError> {
    let mut first_error = None;
    while let Some(lease) = leases.pop() {
        if let Err(error) = lease.release()
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// SQL that undoes catalog migration 0032 on a current catalog, for fixtures
/// that rebuild an older catalog shape by hand.
#[cfg(test)]
pub(crate) fn undo_catalog_content_identity_sql() -> String {
    brokk_bifrost_semantic::analyzer::semantic_model::catalog::db::undo_catalog_content_identity_sql(
    )
}

#[cfg(test)]
pub(crate) mod python_profile_reopen_tests {
    use super::{ExpectedCatalogEntry, PinnedCatalogStatus};
    use crate::CancellationToken;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCandidate;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCandidateLocation;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOpenMode;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogPackSourceKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::DurablePackSource;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::DurablePackSourceKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::insert_manifest;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::insert_object;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::insert_shard;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::storage;

    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CSMI_PYTHON_PROFILE_ID;

    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CSMI_PYTHON_PROFILE_SCHEMA;

    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CSMI_PYTHON_PROFILE_VERSION;

    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::validate::CsmiVocabularySupport;

    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::import::import_logical_csmi_pack;

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::CompressionPolicy;

    use brokk_bifrost_analysis::analyzer::semantic_model::artifact::PayloadKind;
    use rusqlite::TransactionBehavior;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dd2e5da0f800: pinned verification bypassed Python full-pack profile evidence"
    )]
    fn old_verified_python_pack_revalidates_all_shards_before_first_load() {
        let source = include_bytes!("../csmi/fixtures/python-distribution-beautifulsoup4.json");
        let portable =
            brokk_bifrost_analysis::analyzer::semantic_model::csmi::tests::logical_pack_from_semantic(source);
        let support = CsmiVocabularySupport::support(
            CSMI_PYTHON_PROFILE_ID,
            CSMI_PYTHON_PROFILE_VERSION,
            CSMI_PYTHON_PROFILE_SCHEMA,
        );
        let imported =
            import_logical_csmi_pack(&portable, &support, &CompilerOptions::default()).unwrap();
        let mut old_pack = imported
            .compile(&CompilerOptions {
                compression: CompressionPolicy::AlwaysRaw,
                ..CompilerOptions::default()
            })
            .unwrap();
        let valid_pack = old_pack.clone();
        brokk_bifrost_analysis::analyzer::semantic_model::csmi::tests::rewrite_raw_declaration_shard(
            &mut old_pack,
            |types, _| {
                for fact in types {
                    if let brokk_bifrost_analysis::analyzer::semantic_model::Locator::Interchange {
                        profile_evidence,
                        ..
                    } = &mut fact.locator
                    {
                        *profile_evidence = None;
                    }
                }
            },
        );
        let root = tempfile::tempdir().unwrap();
        let catalog = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        catalog
            .install(
                &valid_pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "valid-python-distribution".to_owned(),
                },
            )
            .unwrap();
        assert!(
            catalog
                .install(
                    &old_pack,
                    &DurablePackSource {
                        kind: DurablePackSourceKind::Installed,
                        source_id: "rejected-by-current-admission".to_owned(),
                    },
                )
                .is_err()
        );
        // Recreate only the rows an older validator would have marked
        // verified. Every object and manifest digest is internally valid.
        let published = old_pack
            .shards
            .iter()
            .map(|shard| {
                storage::publish(root.path(), &shard.descriptor.stored_sha256, &shard.bytes)
                    .map(|(path, _)| path)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let now = brokk_bifrost_core::cache_db::now_unix_seconds();
        {
            let mut connection = catalog.connection.lock().unwrap();
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            let digest =
                crate::analyzer::semantic_model::csmi::sha256_hex(&old_pack.manifest_bytes);
            let (path, _) =
                storage::publish(root.path(), &digest, &old_pack.manifest_bytes).unwrap();
            let size = old_pack.manifest_bytes.len() as u64;
            insert_object(
                &transaction,
                &digest,
                size,
                size,
                crate::analyzer::semantic_model::ArtifactEncoding::Raw,
                &path,
                now,
            )
            .unwrap();
            insert_manifest(&transaction, &old_pack.manifest, &digest, now).unwrap();
            for (ordinal, (shard, path)) in old_pack.shards.iter().zip(&published).enumerate() {
                insert_object(
                    &transaction,
                    &shard.descriptor.stored_sha256,
                    shard.descriptor.stored_size,
                    shard.descriptor.raw_size,
                    shard.descriptor.encoding,
                    path,
                    now,
                )
                .unwrap();
                insert_shard(
                    &transaction,
                    &old_pack.manifest.content_sha256,
                    ordinal,
                    &shard.descriptor,
                )
                .unwrap();
                // Simulate readiness published by the older validator too;
                // without it pinned membership stops at Missing before verification.
                transaction.execute(
                    "INSERT INTO catalog_semantic_rows_indexed_shards(manifest_digest, shard_id, index_version) VALUES (?1, ?2, 4)",
                    rusqlite::params![old_pack.manifest.content_sha256, shard.descriptor.shard_id],
                ).unwrap();
            }
            transaction.commit().unwrap();
        }
        drop(catalog);
        let reopened = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        let valid_descriptor = valid_pack
            .manifest
            .shards
            .iter()
            .find(|descriptor| descriptor.payload_kind == PayloadKind::ProcedureSummaries)
            .unwrap()
            .clone();
        let valid_candidate = CatalogCandidate {
origin: brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: valid_pack.manifest.content_sha256.clone(),
            shard_id: valid_descriptor.shard_id.clone(),
            descriptor: valid_descriptor,
            completeness: valid_pack.manifest.completeness,
            source_kind: CatalogPackSourceKind::Installed,
            source_id: "valid-python-distribution".to_owned(),
            location: CatalogCandidateLocation::Durable,
        };
        let pinned = reopened
            .pinned_jvm_reader(
                &[ExpectedCatalogEntry::Shard {
                    kind: valid_candidate.source_kind,
                    manifest_digest: valid_candidate.manifest_digest.clone(),
                    shard_id: valid_candidate.shard_id.clone(),
                }],
                CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(pinned.membership[0].status, PinnedCatalogStatus::Present);
        pinned.close().unwrap();
        let shard_count = valid_pack.manifest.shards.len() as u64;
        assert!(shard_count > 1);
        for descriptor in &valid_pack.manifest.shards {
            let mut next = valid_candidate.clone();
            next.shard_id = descriptor.shard_id.clone();
            next.descriptor = descriptor.clone();
            reopened.load_metadata_only_for_test(&next).unwrap();
        }
        // Pinned-first checked the whole profile. Normal loads validate only
        // certified shards without repeating that pack check.
        assert_eq!(
            reopened
                .shard_validations
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        let fresh = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        for descriptor in &valid_pack.manifest.shards {
            let mut next = valid_candidate.clone();
            next.shard_id = descriptor.shard_id.clone();
            next.descriptor = descriptor.clone();
            fresh.load_metadata_only_for_test(&next).unwrap();
        }
        // One full-pack pass; installed shards already have validation certificates.
        assert_eq!(
            fresh
                .shard_validations
                .load(std::sync::atomic::Ordering::Relaxed),
            shard_count
        );
        let descriptor = old_pack
            .manifest
            .shards
            .iter()
            .find(|descriptor| descriptor.payload_kind == PayloadKind::ProcedureSummaries)
            .unwrap()
            .clone();
        let candidate = CatalogCandidate {
origin: brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: old_pack.manifest.content_sha256.clone(),
            shard_id: descriptor.shard_id.clone(),
            descriptor,
            completeness: old_pack.manifest.completeness,
            source_kind: CatalogPackSourceKind::Installed,
            source_id: "old-verified-row".to_owned(),
            location: CatalogCandidateLocation::Durable,
        };
        let pinned = reopened
            .pinned_jvm_reader(
                &[ExpectedCatalogEntry::Shard {
                    kind: candidate.source_kind,
                    manifest_digest: candidate.manifest_digest.clone(),
                    shard_id: candidate.shard_id.clone(),
                }],
                CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(
            pinned.membership[0].status,
            PinnedCatalogStatus::Quarantined
        );
        pinned.close().unwrap();
        for _ in 0..2 {
            let error = reopened.load_durable(&candidate).unwrap_err();
            assert!(format!("{error:?}").contains("python.profile_evidence_count"));
        }
    }
}

#[cfg(test)]
pub(crate) mod callable_value_catalog_tests {
    use crate::analyzer::semantic_model::catalog::go_extraction_support_22::*;
    use crate::analyzer::semantic_model::catalog::{CatalogError, CatalogMiss};
    use brokk_bifrost_test_macros::hardwon;

    use rusqlite::params;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCallableValuesQueryGap;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCallableValuesQueryLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCallableValuesQuestion;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCandidate;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCandidateLocation;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOpenMode;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogPackSourceKind;

    use std::sync::atomic::Ordering;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SessionPackSource;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SessionPackSourceKind;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCallableValuesArgument;

    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCallableValuesPayload;

    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCallableValuesShape;

    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCoverageStatus;

    #[test]
    fn sql_questions_preserve_alternatives_unknowns_scoped_coverage_and_exact_shape() {
        let (catalog, pack) = install_fixture();
        let cancellation = CancellationToken::new();
        let returned = catalog
            .query_callable_values(
                &query(
                    &pack,
                    CatalogCallableValuesQuestion::ReturnedCallable { result: 0 },
                ),
                CatalogCallableValuesQueryLimits { max_records: 4 },
                &cancellation,
            )
            .unwrap();
        assert_eq!(returned.facts.len(), 2, "alternatives are retained");
        assert_eq!(returned.coverage_claims.len(), 1);
        assert_eq!(returned.examined_records, 3);
        assert_eq!(returned.executable_coverage, CsmiCoverageStatus::Unknown);
        assert_eq!(
            returned.coverage_claims[0].coverage.status,
            CsmiCoverageStatus::Partial
        );

        let callback = callback_location(0);
        let callbacks = catalog
            .query_callable_values(
                &query(
                    &pack,
                    CatalogCallableValuesQuestion::CallbackInvocation {
                        callback: &callback,
                        shape: CsmiCallableValuesShape {
                            parameters: 1,
                            results: 1,
                        },
                    },
                ),
                CatalogCallableValuesQueryLimits { max_records: 2 },
                &cancellation,
            )
            .unwrap();
        assert_eq!(callbacks.facts.len(), 1);
        assert_eq!(callbacks.coverage_claims.len(), 1);
        let CsmiCallableValuesPayload::CallbackInvocation { arguments, .. } =
            &callbacks.facts[0].fact.payload
        else {
            panic!("callback question returned a non-callback fact");
        };
        assert!(matches!(
            arguments[0],
            CsmiCallableValuesArgument::Unknown { .. }
        ));
        assert_eq!(callbacks.executable_coverage, CsmiCoverageStatus::Unknown);

        let wrong_shape = catalog
            .query_callable_values(
                &query(
                    &pack,
                    CatalogCallableValuesQuestion::CallbackInvocation {
                        callback: &callback,
                        shape: CsmiCallableValuesShape {
                            parameters: 2,
                            results: 1,
                        },
                    },
                ),
                CatalogCallableValuesQueryLimits { max_records: 2 },
                &cancellation,
            )
            .unwrap();
        assert!(wrong_shape.facts.is_empty());
        assert_eq!(wrong_shape.coverage_claims.len(), 1);

        let wrong_location = callback_location(1);
        let near_miss = catalog
            .query_callable_values(
                &query(
                    &pack,
                    CatalogCallableValuesQuestion::CallbackInvocation {
                        callback: &wrong_location,
                        shape: CsmiCallableValuesShape {
                            parameters: 1,
                            results: 1,
                        },
                    },
                ),
                CatalogCallableValuesQueryLimits { max_records: 2 },
                &cancellation,
            )
            .unwrap();
        assert!(near_miss.facts.is_empty());
        assert_eq!(near_miss.coverage_claims.len(), 1);

        let bounded = catalog
            .query_callable_values(
                &query(
                    &pack,
                    CatalogCallableValuesQuestion::ReturnedCallable { result: 0 },
                ),
                CatalogCallableValuesQueryLimits { max_records: 1 },
                &cancellation,
            )
            .unwrap();
        assert_eq!(bounded.facts.len(), 1);
        assert_eq!(
            bounded.gap,
            Some(CatalogCallableValuesQueryGap::RecordBudgetExhausted { max_records: 1 })
        );

        let canceled = CancellationToken::new();
        canceled.cancel();
        let result = catalog
            .query_callable_values(
                &query(
                    &pack,
                    CatalogCallableValuesQuestion::ReturnedCallable { result: 0 },
                ),
                CatalogCallableValuesQueryLimits { max_records: 2 },
                &canceled,
            )
            .unwrap();
        assert_eq!(result.gap, Some(CatalogCallableValuesQueryGap::Cancelled));
        assert!(result.facts.is_empty());
    }

    #[test]
    fn session_sources_publish_queryable_sql_without_writing_read_only_main_catalog() {
        for (source_kind, source_id) in [
            (SessionPackSourceKind::Embedded, "embedded-session"),
            (
                SessionPackSourceKind::EphemeralWorkspace,
                "ephemeral-workspace-session",
            ),
        ] {
            let root = tempfile::tempdir().expect("session catalog root");
            drop(
                SemanticPackCatalog::open(
                    root.path(),
                    CatalogOpenMode::ReadWrite,
                    CatalogOptions::default(),
                )
                .expect("initialize main catalog"),
            );
            let catalog = SemanticPackCatalog::open(
                root.path(),
                CatalogOpenMode::ReadOnly,
                CatalogOptions::default(),
            )
            .expect("open read-only main catalog");
            let pack = callable_pack();
            catalog
                .register_session_pack(
                    &pack,
                    &SessionPackSource {
                        kind: source_kind,
                        source_id: source_id.to_owned(),
                    },
                )
                .expect("register validated session pack");
            catalog
                .register_session_pack(
                    &pack,
                    &SessionPackSource {
                        kind: source_kind,
                        source_id: format!("{source_id}-second"),
                    },
                )
                .expect("register the same populated publication under another source ID");

            let result = catalog
                .query_callable_values(
                    &query(
                        &pack,
                        CatalogCallableValuesQuestion::ReturnedCallable { result: 0 },
                    ),
                    CatalogCallableValuesQueryLimits { max_records: 4 },
                    &CancellationToken::new(),
                )
                .expect("query session SQL sidecar");
            assert_eq!(result.facts.len(), 2, "{source_kind:?}");
            assert_eq!(result.coverage_claims.len(), 1, "{source_kind:?}");
            assert_eq!(result.gap, None, "{source_kind:?}");
            assert_eq!(result.executable_coverage, CsmiCoverageStatus::Unknown);
            assert_eq!(
                catalog
                    .connection
                    .lock()
                    .unwrap()
                    .query_row("SELECT count(*) FROM catalog_packs", [], |row| {
                        row.get::<_, i64>(0)
                    })
                    .unwrap(),
                0,
                "session registration never installs into the read-only durable catalog"
            );
            let session_catalog = catalog.session_catalog.lock().unwrap();
            assert_eq!(
                session_catalog
                    .as_ref()
                    .unwrap()
                    .connection
                    .query_row(
                        "SELECT count(*) FROM catalog_semantic_rows_indexed_shards
                         WHERE manifest_digest = ?1 AND shard_id = ?2",
                        params![
                            &pack.manifest.content_sha256,
                            &pack.manifest.shards[0].shard_id
                        ],
                        |row| row.get::<_, i64>(0),
                    )
                    .unwrap(),
                1,
                "session SQL marker is committed with the facts"
            );
        }
    }

    #[test]
    fn rust_metadata_loading_reconciles_once_and_read_only_requires_reindex() {
        use crate::analyzer::semantic_model::SourceFormat;
        use crate::analyzer::semantic_model::artifact::thread_shard_wire_read_count;
        use crate::analyzer::semantic_model::catalog::{DurablePackSource, DurablePackSourceKind};
        use crate::analyzer::semantic_model::compiler::{CompilerOptions, compile_source};
        let mut source: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../../testdata/semantic-model-packs/declarations-v1.json"
        ))
        .unwrap();
        source["language"] = "rust".into();
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "rust-reconciliation".into(),
                },
            )
            .unwrap();
        let candidate = CatalogCandidate {
origin: brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: pack.manifest.content_sha256.clone(),
            shard_id: pack.manifest.shards[0].shard_id.clone(),
            descriptor: pack.manifest.shards[0].clone(),
            completeness: pack.manifest.completeness,
            source_kind: CatalogPackSourceKind::Installed,
            source_id: "rust-reconciliation".into(),
            location: CatalogCandidateLocation::Durable,
        };
        catalog
            .connection
            .lock()
            .unwrap()
            .execute("DELETE FROM catalog_semantic_rows_indexed_shards", [])
            .unwrap();
        let read_only = SemanticPackCatalog::open(
            catalog.root(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        let before = thread_shard_wire_read_count();
        let miss = read_only.load(&candidate).unwrap_err();
        assert!(matches!(
            miss,
            CatalogMiss::IndexReconciliationRequired { .. }
        ));
        assert!(
            brokk_bifrost_semantic::analyzer::semantic_model::runtime::catalog_miss_reason(&miss)
                .contains("bifrost-semantic-pack reindex CATALOG")
        );
        assert_eq!(thread_shard_wire_read_count(), before);
        let generation = catalog.mutation_generation.load(Ordering::Relaxed);
        for _ in 0..2 {
            let validations = catalog.verifier.1.load(Ordering::Relaxed);
            assert!(catalog.load(&candidate).unwrap().shard.is_none());
            assert!(catalog.verifier.1.load(Ordering::Relaxed) - validations <= 1);
            assert_eq!(
                catalog.mutation_generation.load(Ordering::Relaxed),
                generation + 1
            );
        }
        let validations = read_only.verifier.1.load(Ordering::Relaxed);
        assert!(read_only.load(&candidate).unwrap().shard.is_none());
        assert!(read_only.verifier.1.load(Ordering::Relaxed) - validations <= 1);
        assert_eq!(
            catalog.mutation_generation.load(Ordering::Relaxed),
            generation + 1
        );
        catalog
            .register_compiled_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::EphemeralWorkspace,
                    source_id: "rust-session".into(),
                },
            )
            .unwrap();
        let mut candidate = candidate;
        candidate.location = CatalogCandidateLocation::Session {
            pack_ordinal: 0,
            shard_ordinal: 0,
        };
        candidate.source_kind = CatalogPackSourceKind::EphemeralWorkspace;
        catalog
            .session_catalog
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .connection
            .execute("DELETE FROM catalog_semantic_rows_indexed_shards", [])
            .unwrap();
        let generation = catalog.mutation_generation.load(Ordering::Relaxed);
        for _ in 0..2 {
            let validations = catalog.verifier.1.load(Ordering::Relaxed);
            assert!(catalog.load(&candidate).unwrap().shard.is_none());
            assert!(catalog.verifier.1.load(Ordering::Relaxed) - validations <= 1);
            assert_eq!(
                catalog.mutation_generation.load(Ordering::Relaxed),
                generation + 1
            );
        }
    }

    #[test]
    fn reindex_restores_missing_semantic_rows_and_is_idempotent() {
        let (catalog, pack) = install_fixture();
        let count = |table: &str| {
            catalog
                .connection
                .lock()
                .unwrap()
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap()
        };
        assert!(count("catalog_declaration_members") > 0);
        catalog
            .connection
            .lock()
            .unwrap()
            .execute("DELETE FROM catalog_semantic_rows_indexed_shards", [])
            .unwrap();
        assert_eq!(count("catalog_declaration_members"), 0);
        assert_eq!(count("catalog_callable_value_facts"), 0);
        assert_eq!(
            catalog.reindex(&CancellationToken::new()).unwrap(),
            pack.manifest.shards.len()
        );
        assert!(count("catalog_declaration_members") > 0);
        assert!(count("catalog_callable_value_facts") > 0);
        assert_eq!(catalog.reindex(&CancellationToken::new()).unwrap(), 0);
    }

    #[test]
    #[hardwon("#14415: unknown metadata failure must not acquire permanent rejection authority")]
    fn read_only_metadata_failure_preserves_activation_identity() {
        let (catalog, pack) = install_fixture();
        let read_only = SemanticPackCatalog::open(
            catalog.root(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        let before = read_only.cache_identity().unwrap();
        read_only
            .apply_candidate_findings(vec![(
                pack.manifest.content_sha256.clone(),
                CatalogError::Integrity("corrupt candidate metadata".to_owned()),
            )])
            .unwrap_err();
        let after = read_only.cache_identity().unwrap();
        assert_eq!(before.sqlite_data_version, after.sqlite_data_version);
        assert_eq!(after.mutation_generation, before.mutation_generation);
        assert!(
            !read_only
                .rejected_manifests
                .lock()
                .unwrap()
                .contains(&pack.manifest.content_sha256)
        );
    }

    #[test]
    fn read_only_activation_requires_reindex_without_quarantining_or_decoding() {
        let (catalog, pack) = install_fixture();
        catalog
            .connection
            .lock()
            .unwrap()
            .execute("DELETE FROM catalog_semantic_rows_indexed_shards", [])
            .unwrap();
        let read_only = SemanticPackCatalog::open(
            catalog.root(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        let candidate = CatalogCandidate {
origin: brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: pack.manifest.content_sha256.clone(),
            shard_id: pack.manifest.shards[0].shard_id.clone(),
            descriptor: pack.manifest.shards[0].clone(),
            completeness: pack.manifest.completeness,
            source_kind: CatalogPackSourceKind::Installed,
            source_id: "callable-values-fixture".to_owned(),
            location: CatalogCandidateLocation::Durable,
        };
        let miss = read_only.load(&candidate).unwrap_err();
        assert!(matches!(&miss,
            CatalogMiss::IndexReconciliationRequired { manifest_digest, shard_id }
                if manifest_digest == &candidate.manifest_digest && shard_id == &candidate.shard_id
        ));
        assert!(
            brokk_bifrost_semantic::analyzer::semantic_model::runtime::catalog_miss_reason(&miss)
                .contains("bifrost-semantic-pack reindex CATALOG")
        );
        assert_eq!(read_only.object_reads.load(Ordering::Relaxed), 0);
        assert!(read_only.rejected_manifests.lock().unwrap().is_empty());
        assert!(matches!(
            read_only.runtime_source_reader(std::iter::once((
                candidate.manifest_digest.as_str(),
                candidate.shard_id.as_str(),
                candidate.source_kind
            ))),
            Err(CatalogError::IndexReconciliationRequired { .. })
        ));
        assert_eq!(
            catalog
                .connection
                .lock()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM catalog_packs WHERE state='quarantined'",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }

    #[test]
    fn legacy_missing_index_is_a_gap_until_bounded_normal_hydration_repairs_it() {
        let (catalog, pack) = install_fixture();
        let manifest = &pack.manifest.content_sha256;
        let shard = &pack.manifest.shards[0].shard_id;
        {
            let connection = catalog.connection.lock().unwrap();
            brokk_bifrost_semantic::analyzer::semantic_model::catalog::db::restore_version_26_fixture(&connection);
            // Recreate a populated v23 catalog without changing any retained
            // callable-value table or child table. Opening v25 must not decode.
            connection
                .execute_batch(
                    "PRAGMA foreign_keys=OFF;
                         DROP TRIGGER catalog_semantic_rows_delete_callable;",
                )
                .unwrap();
            let tables = connection
                .prepare("SELECT name FROM sqlite_schema WHERE type='table'")
                .unwrap()
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            for table in tables {
                if connection
                    .prepare(&format!("SELECT shard_key FROM {table} LIMIT 0"))
                    .is_ok()
                {
                    connection
                        .execute_batch(&format!("DROP TABLE {table}"))
                        .unwrap();
                }
            }
            connection
                .execute_batch(
                    "CREATE TABLE
                         catalog_callable_values_indexed_shards(manifest_digest
                         TEXT NOT NULL, shard_id TEXT NOT NULL, index_version
                         INTEGER NOT NULL, PRIMARY KEY(manifest_digest, shard_id),
                         FOREIGN KEY(manifest_digest, shard_id) REFERENCES
                         catalog_pack_shards(manifest_digest, shard_id) ON DELETE
                         CASCADE) STRICT; PRAGMA user_version=23; PRAGMA
                         foreign_keys=ON;",
                )
                .unwrap();
            assert!(
                connection
                    .query_row(
                        "SELECT count(*) FROM catalog_callable_value_facts",
                        [],
                        |row| row.get::<_, i64>(0)
                    )
                    .unwrap()
                    > 0
            );
        }
        let migrated = brokk_bifrost_semantic::analyzer::semantic_model::catalog::db::open(
            catalog.root(),
            CatalogOpenMode::ReadWrite,
        )
        .unwrap();
        assert_eq!(
            migrated
                .query_row(
                    "SELECT count(*) FROM catalog_semantic_rows_indexed_shards",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            migrated
                .query_row(
                    "SELECT count(*) FROM catalog_callable_value_facts",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0,
            "v25 invalidates derived publications so exact presence is recovered by reconciliation"
        );
        drop(migrated);
        let object_reads = catalog.object_reads.load(Ordering::Relaxed);
        let no_budget = catalog
            .query_callable_values(
                &query(
                    &pack,
                    CatalogCallableValuesQuestion::ReturnedCallable { result: 0 },
                ),
                CatalogCallableValuesQueryLimits { max_records: 0 },
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(
            no_budget.gap,
            Some(CatalogCallableValuesQueryGap::RecordBudgetExhausted { max_records: 0 })
        );
        let no_index = catalog
            .query_callable_values(
                &query(
                    &pack,
                    CatalogCallableValuesQuestion::ReturnedCallable { result: 0 },
                ),
                CatalogCallableValuesQueryLimits { max_records: 4 },
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(
            no_index.gap,
            Some(CatalogCallableValuesQueryGap::IndexReconciliationRequired)
        );
        assert_eq!(catalog.object_reads.load(Ordering::Relaxed), object_reads);
        assert_eq!(
            catalog
                .connection
                .lock()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM catalog_semantic_rows_indexed_shards
                     WHERE manifest_digest = ?1 AND shard_id = ?2",
                    params![manifest, shard],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            0,
            "query demand does not repair by decoding an uncharged shard"
        );

        let candidate = CatalogCandidate {
origin: brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: manifest.clone(),
            shard_id: shard.clone(),
            descriptor: pack.manifest.shards[0].clone(),
            completeness: pack.manifest.completeness,
            source_kind: CatalogPackSourceKind::Installed,
            source_id: "callable-values-fixture".to_owned(),
            location: CatalogCandidateLocation::Durable,
        };
        catalog
            .load(&candidate)
            .expect("normal shard load succeeds");
        let repaired = catalog
            .query_callable_values(
                &query(
                    &pack,
                    CatalogCallableValuesQuestion::ReturnedCallable { result: 0 },
                ),
                CatalogCallableValuesQueryLimits { max_records: 4 },
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(repaired.facts.len(), 2);
        assert_eq!(repaired.coverage_claims.len(), 1);
        assert_eq!(repaired.gap, None);
    }
}

#[cfg(test)]
pub(crate) fn generated_test_pack(
    pack: &CompiledSemanticModelPack,
    input: &str,
) -> CompiledSemanticModelPack {
    let validated = validate_pack(pack, &DecodeLimits::default()).unwrap();
    let mut authored = brokk_bifrost_semantic::analyzer::semantic_model::artifact::authored_pack_from_compiled_shard(&validated.shards[0].decoded);
    authored.shards = validated.shards.iter().flat_map(|shard| brokk_bifrost_semantic::analyzer::semantic_model::artifact::authored_pack_from_compiled_shard(&shard.decoded).shards).collect();
    if !authored.producer.has_current_dependency_revision() {
        authored.producer = authored.producer.with_dependency_revision();
    }
    authored.schema_version = SEMANTIC_MODEL_SCHEMA_VERSION;
    authored.compatibility.bifrost = None;
    authored.extraction = Some(
        brokk_bifrost_semantic::analyzer::semantic_model::ArtifactExtraction::from_verified_slots(
            brokk_bifrost_semantic::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar,
            &test_input_slots(),
        ),
    );
    for shard in &mut authored.shards {
        for selector in &mut shard.activation {
            selector.artifact_sha256 = None;
            selector.production_input_digest = Some(input.into());
        }
    }
    brokk_bifrost_semantic::analyzer::semantic_model::compiler::compile_generated_pack(
        &authored,
        &Default::default(),
    )
    .unwrap()
}

#[cfg(test)]
pub(crate) fn test_input_slots()
-> Vec<brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact> {
    vec![brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(
        brokk_bifrost_semantic::analyzer::semantic_model::dependency::DependencyArtifactRole::Binary,
        brokk_bifrost_semantic::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar,&"e".repeat(64))]
}

#[cfg(test)]
pub(crate) mod generated_production_cache_version_tests {
    use super::{
        CatalogError, DurablePackSource, DurablePackSourceKind, insert_generated_production,
        insert_source,
    };

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::generated_production_digest_for_cache_version;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::verify_recorded_generated_production_digest;
    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn migrated_catalog_preserves_old_epochs_and_reuses_the_new_production() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCoordinate;

        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOpenMode;

        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOptions;

        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::GeneratedProductionKey;

        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackSelectorQuery;

        use brokk_bifrost_analysis::analyzer::semantic_model::compiler::CompilerOptions;

        use brokk_bifrost_analysis::analyzer::semantic_model::source::SourceFormat;

        use brokk_bifrost_analysis::analyzer::semantic_model::compiler::compile_source;

        let source = serde_json::json!({
            "schema_version": 2,
            "pack_id": "fixture.generated",
            "version": "1.0.0",
            "producer": {"name": "fixture-producer", "version": "1.0.0"},
            "language": "java", "ecosystem": "jvm",
            "compatibility": {"bifrost": ">=0.8.0, <1.0.0", "toolchains": []},
            "provenance": {"source": "fixture"}, "license": "Apache-2.0",
            "completeness": "complete",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{
                "id": "declarations", "activation": [{"package": {"name": "fixture", "version": "=1.0.0"}}],
                "payload": {"kind": "declaration_facts", "types": [{
                    "id": "fixture.type", "name": "fixture.Type", "type_kind": "class", "visibility": "public",
                    "locator": {"kind": "artifact", "path": "fixture.jar", "symbol": "fixture/Type.class"}
                }], "members": [], "relations": []}
            }]
        });
        let old_pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let mut revised = source;
        revised["completeness"] = serde_json::json!("partial");
        let new_pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&revised).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let key =
            GeneratedProductionKey::new("a".repeat(64), "fixture-producer", "1.0.0", 2).unwrap();
        let mut old_key = key.clone();
        old_key.production_digest = generated_production_digest_for_cache_version(
            key.input_digest(),
            key.producer_name(),
            key.producer_version(),
            key.schema_version(),
            brokk_bifrost_analysis::analyzer::semantic_model::catalog::GENERATED_PRODUCTION_CACHE_VERSION - 1,
        );
        let root = tempfile::tempdir().unwrap();
        let catalog = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        catalog
            .install(
                &old_pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Generated,
                    source_id: old_key.source_id(),
                },
            )
            .unwrap();
        {
            let mut connection = catalog.connection.lock().unwrap();
            let transaction = connection.transaction().unwrap();
            insert_generated_production(&transaction, &old_key, &old_pack.manifest, 1).unwrap();
            transaction.commit().unwrap();
        }
        let retained_key =
            GeneratedProductionKey::new("b".repeat(64), "fixture-producer", "1.0.0", 2).unwrap();
        {
            let mut connection = catalog.connection.lock().unwrap();
            let transaction = connection.transaction().unwrap();
            insert_generated_production(&transaction, &retained_key, &old_pack.manifest, 1)
                .unwrap();
            insert_source(
                &transaction,
                &old_pack.manifest.content_sha256,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Generated,
                    source_id: retained_key.source_id(),
                },
                1,
            )
            .unwrap();
            transaction.commit().unwrap();
        }
        let source_rows = |catalog: &SemanticPackCatalog| {
            catalog
                .connection
                .lock()
                .unwrap()
                .prepare(
                    "SELECT manifest_digest, source_kind, source_id, installed_at
                     FROM catalog_sources
                     ORDER BY manifest_digest, source_kind, source_id",
                )
                .unwrap()
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let original_sources = source_rows(&catalog);
        assert_eq!(original_sources.len(), 2);
        brokk_bifrost_semantic::analyzer::semantic_model::catalog::db::restore_version_26_fixture(
            &catalog.connection.lock().unwrap(),
        );
        // Recreate schema 8, with both an old and a still-current digest.
        catalog
            .connection
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE UNIQUE INDEX
                         catalog_generated_productions_identity ON
                         catalog_generated_productions(input_digest, producer_name,
                         producer_version, schema_version); ALTER TABLE
                         catalog_generated_productions DROP COLUMN
                         generated_cache_version; DROP VIEW
                         catalog_verified_generated_productions; DROP TRIGGER
                         catalog_semantic_rows_delete_callable; DROP TABLE
                         catalog_declaration_names; DROP TABLE
                         catalog_member_aliases; DROP TABLE
                         catalog_runtime_exposures; DROP TABLE
                         catalog_runtime_behaviors; DROP TABLE
                         catalog_declaration_types; DROP TABLE
                         catalog_declaration_members; DROP TABLE
                         catalog_declaration_relations; DROP TABLE
                         catalog_generator_rules; DROP TABLE
                         catalog_procedure_summaries; DROP TABLE
                         catalog_collection_flows; DROP TABLE
                         catalog_conditional_type_refinements; DROP TABLE
                         catalog_deferred_yields; DROP TABLE
                         catalog_runtime_value_payloads; DROP TABLE
                         catalog_runtime_contract_payloads; DROP TABLE
                         catalog_shard_validations; DROP TABLE
                         catalog_anonymous_callable_signature_shapes; DROP TABLE
                         catalog_anonymous_callable_identity_anchors; DROP TABLE
                         catalog_anonymous_callable_identities; DROP TABLE
                         catalog_callable_value_coverage; DROP TABLE
                         catalog_callable_value_facts; DROP TABLE
                         catalog_semantic_payload_families; DROP TABLE
                         catalog_semantic_rows_indexed_shards; DROP TABLE
                         catalog_exact_go_package_files; DROP TABLE
                         catalog_exact_go_packages; DROP TABLE
                         catalog_exact_go_source_files; DROP TABLE
                         catalog_exact_go_source_sets; PRAGMA user_version = 8;",
            )
            .unwrap();
        drop(catalog);

        let catalog = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        assert_eq!(source_rows(&catalog), original_sources);
        let query = SemanticPackSelectorQuery {
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
            language: "java".to_owned(),
            ecosystem: "jvm".to_owned(),
            package: Some(CatalogCoordinate {
                name: "fixture".to_owned(),
                version: Some(semver::Version::new(1, 0, 0)),
            }),
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            artifact_sha256: None,
            bifrost_version: semver::Version::new(0, 12, 0),
        };
        assert!(
            catalog
                .generated_production(&retained_key)
                .unwrap()
                .is_none(),
            "historical productions have no verified inputs"
        );
        let (historical, refusals) = catalog.activation_candidates_bounded(&query, 1).unwrap();
        assert!(historical.is_empty());
        assert!(
            refusals
                .iter()
                .any(|(_, reason)| matches!(reason, CatalogError::StaleGeneratedSelector { .. }))
        );

        let new_pack = super::generated_test_pack(&new_pack, key.input_digest());
        let key = GeneratedProductionKey::new(
            key.input_digest(),
            &new_pack.manifest.producer.name,
            &new_pack.manifest.producer.version,
            new_pack.manifest.schema_version,
        )
        .unwrap();
        let installed = catalog
            .install_generated(&key, &new_pack, &super::test_input_slots())
            .expect("new epoch coexists after migration");
        assert_eq!(
            catalog.generated_production(&key).unwrap().unwrap(),
            installed.production
        );
        assert!(
            catalog
                .install_generated(
                    &key,
                    &old_pack,
                    &brokk_bifrost_analysis::test_support::generated_input_slots()
                )
                .is_err(),
            "one exact production key cannot change its output"
        );
        let historical_manifest: String = catalog.connection.lock().unwrap().query_row(
            "SELECT manifest_digest FROM catalog_generated_productions WHERE production_digest = ?1",
            [old_key.production_digest()], |row| row.get(0),
        ).unwrap();
        assert_eq!(historical_manifest, old_pack.manifest.content_sha256);
        drop(catalog);
        let reopened = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        assert_eq!(
            reopened.generated_production(&key).unwrap().unwrap(),
            installed.production
        );
    }

    #[test]
    #[hardwon("#3357: startup cache reuse rejected verified entries after an epoch change")]
    fn recorded_cache_version_verifies_identity_without_current_cache_epoch() {
        let input = "a".repeat(64);
        let recorded = generated_production_digest_for_cache_version(
            &input,
            "fixture-producer",
            "1.0.0",
            1,
            8,
        );
        assert!(
            verify_recorded_generated_production_digest(
                &recorded,
                &input,
                "fixture-producer",
                "1.0.0",
                1,
                8,
            )
            .unwrap()
        );
        assert!(
            !verify_recorded_generated_production_digest(
                &recorded,
                &input,
                "fixture-producer",
                "1.0.0",
                1,
                9,
            )
            .unwrap()
        );
    }

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CATALOG_SCHEMA_VERSION;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::default_semantic_pack_catalog_root_with_override;
    use std::ffi::OsString;
    use std::path::Path;

    #[test]
    #[hardwon("be576f7e556b: a generated production cache epoch change reused an old identity")]
    fn cache_version_separates_generated_production_identity() {
        let input = "a".repeat(64);
        let first = generated_production_digest_for_cache_version(
            &input,
            "fixture-producer",
            "1.0.0",
            1,
            1,
        );
        let second = generated_production_digest_for_cache_version(
            &input,
            "fixture-producer",
            "1.0.0",
            1,
            2,
        );

        assert_ne!(first, second);
    }

    #[test]
    fn explicit_cache_root_shares_generated_productions_across_workspaces() {
        let cache_root = OsString::from("shared-semantic-packs");
        let first = default_semantic_pack_catalog_root_with_override(
            Path::new("workspace-a"),
            Some(cache_root.clone()),
        );
        let second = default_semantic_pack_catalog_root_with_override(
            Path::new("workspace-b"),
            Some(cache_root),
        );

        assert_eq!(first, second);
        assert_eq!(
            first,
            Path::new("shared-semantic-packs")
                .join(format!("semantic-pack-catalog.v{CATALOG_SCHEMA_VERSION}"))
        );
    }
}

#[cfg(test)]
pub(crate) mod native_compatibility_catalog_tests {
    use brokk_bifrost_analysis::analyzer::semantic_model::DecodeLimits;
    use brokk_bifrost_semantic::analyzer::semantic_model::catalog::SHARD_VALIDATION_VERSION;
    use rusqlite::params;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCoordinate;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOpenMode;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::DurablePackSource;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::DurablePackSourceKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackSelectorQuery;

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::source::SourceFormat;

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::compile_source;
    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;
    use semver::Version;

    pub(super) fn compiled_pack(
        schema_version: u32,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::artifact::CompiledSemanticModelPack {
        let compatibility = if schema_version
            >= brokk_bifrost_analysis::analyzer::semantic_model::model::VERSION_INDEPENDENT_COMPATIBILITY_SCHEMA_VERSION
        {
            serde_json::json!({
                "toolchains": [{"name": "jdk", "requirement": ">=21.0.0, <22.0.0"}]
            })
        } else {
            serde_json::json!({
                "bifrost": ">=0.8.0, <1.0.0",
                "toolchains": [{"name": "jdk", "requirement": ">=21.0.0, <22.0.0"}]
            })
        };
        let source = serde_json::json!({
            "schema_version": schema_version,
            "pack_id": format!("fixture.schema-{schema_version}"),
            "version": "1.0.0",
            "producer": {"name": "fixture-producer", "version": "1.0.0"},
            "language": "java",
            "ecosystem": "jvm",
            "compatibility": compatibility,
            "provenance": {"source": "catalog-compatibility-test"},
            "license": "Apache-2.0",
            "completeness": "complete",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{
                "id": "declarations",
                "activation": [{"package": {"name": "fixture", "version": "=1.0.0"}}],
                "payload": {"kind": "declaration_facts", "types": [{
                    "id": "fixture.type",
                    "name": "fixture.Type",
                    "type_kind": "class",
                    "visibility": "public",
                    "locator": {"kind": "artifact", "path": "fixture.jar", "symbol": "fixture/Type.class"}
                }], "members": [], "relations": []}
            }]
        });
        compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap()
    }

    fn query(engine_version: &str, toolchain_version: &str) -> SemanticPackSelectorQuery {
        SemanticPackSelectorQuery {
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
            language: "java".to_owned(),
            ecosystem: "jvm".to_owned(),
            package: Some(CatalogCoordinate {
                name: "fixture".to_owned(),
                version: Some(Version::parse("1.0.0").unwrap()),
            }),
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: "jdk".to_owned(),
                version: Some(Version::parse(toolchain_version).unwrap()),
            }),
            target: None,
            configuration: None,
            artifact_sha256: None,
            bifrost_version: Version::parse(engine_version).unwrap(),
        }
    }

    #[test]
    #[hardwon("#14415: cross-process SQLite contention durably quarantined a valid installed pack")]
    fn cross_process_busy_load_preserves_verified_pack() {
        use std::path::{Path, PathBuf};
        use std::sync::Mutex;
        use std::time::{Duration, Instant};

        const CHILD_ROOT: &str = "BIFROST_TEST_14415_CATALOG_ROOT";
        const TEST: &str = "analyzer::semantic_model::catalog::native_compatibility_catalog_tests::cross_process_busy_load_preserves_verified_pack";
        static RELEASE: Mutex<Option<PathBuf>> = Mutex::new(None);

        fn wait_for(path: &Path) {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !path.exists() {
                assert!(Instant::now() < deadline, "timed out waiting for {path:?}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            let root = Path::new(&root);
            let connection = rusqlite::Connection::open(root.join("catalog.db")).unwrap();
            connection.execute_batch("BEGIN IMMEDIATE").unwrap();
            std::fs::write(root.join("writer-ready"), b"locked").unwrap();
            wait_for(&root.join("writer-release"));
            connection.execute_batch("ROLLBACK").unwrap();
            return;
        }

        let root = tempfile::tempdir().unwrap();
        let catalog = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let pack = compiled_pack(8);
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "busy-load-fixture".into(),
                },
            )
            .unwrap();
        let selection = query("9.0.0", "21.0.2");
        let candidate = catalog.candidates(&selection).unwrap().remove(0);
        catalog.load(&candidate).unwrap();
        *RELEASE.lock().unwrap() = Some(root.path().join("writer-release"));
        catalog
            .connection
            .lock()
            .unwrap()
            .busy_handler(Some(|attempt| {
                if let Some(release) = RELEASE.lock().unwrap().take() {
                    // Fail this real SQLite write attempt, then let the other
                    // process unlock so the old quarantine transaction can commit.
                    std::fs::write(release, b"busy observed").unwrap();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
                attempt < 500
            }))
            .unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env(CHILD_ROOT, root.path())
            .spawn()
            .unwrap();
        wait_for(&root.path().join("writer-ready"));
        let failed = catalog.load(&candidate).unwrap_err();
        eprintln!("cross-process busy load: {failed:?}");
        let super::CatalogMiss::RetryableLoad { source } = &failed else {
            panic!("{failed:?}");
        };
        let super::CatalogError::Sqlite { operation, source } = source.as_ref() else {
            panic!("{source:?}");
        };
        assert_eq!(*operation, "touch loaded pack");
        assert_eq!(
            source.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
        assert!(child.wait().unwrap().success());
        assert!(
            RELEASE.lock().unwrap().is_none(),
            "SQLite must have encountered the other process's lock"
        );
        let (state, audit): (String, i64) = catalog
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT state, (SELECT count(*) FROM catalog_quarantine WHERE manifest_digest=?1)
             FROM catalog_packs WHERE manifest_digest=?1",
                [&pack.manifest.content_sha256],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        eprintln!("after writer release: state={state}, quarantine audit rows={audit}");
        assert_eq!(
            state, "verified",
            "operational load failure must preserve pack eligibility"
        );
        assert_eq!(audit, 0);
        assert!(catalog.rejected_manifests.lock().unwrap().is_empty());
        catalog.load(&candidate).unwrap();
        drop(catalog);
        let reopened = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let candidate = reopened.candidates(&selection).unwrap().remove(0);
        reopened.load(&candidate).unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: oversized pinned manifests aborted the reader instead of reporting stale membership"
    )]
    fn oversized_pinned_manifest_is_stale() {
        use super::{CatalogPackSourceKind, ExpectedCatalogEntry, PinnedCatalogStatus};
        for object in ["manifest", "shard", "metadata"] {
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let pack = compiled_pack(8);
            catalog
                .install(
                    &pack,
                    &DurablePackSource {
                        kind: DurablePackSourceKind::Installed,
                        source_id: "oversized-pinned".into(),
                    },
                )
                .unwrap();
            let healthy = compiled_pack(9);
            catalog
                .install(
                    &healthy,
                    &DurablePackSource {
                        kind: DurablePackSourceKind::Installed,
                        source_id: "healthy-pinned".into(),
                    },
                )
                .unwrap();
            let digest = if object == "manifest" {
                crate::analyzer::semantic_model::csmi::sha256_hex(&pack.manifest_bytes)
            } else {
                pack.shards[0].descriptor.stored_sha256.clone()
            };
            let path = catalog
                .root()
                .join(super::storage::relative_object_path(&digest));
            if object == "metadata" {
                catalog.connection.lock().unwrap().execute("UPDATE catalog_objects SET relative_path='incorrect-object-path' WHERE stored_digest=?1", [&digest]).unwrap();
            } else {
                let mut bytes = std::fs::read(&path).unwrap();
                bytes.push(0);
                std::fs::write(path, bytes).unwrap();
            }
            let reader = catalog
                .pinned_jvm_reader(
                    &[
                        ExpectedCatalogEntry::Shard {
                            kind: CatalogPackSourceKind::Installed,
                            manifest_digest: pack.manifest.content_sha256.clone(),
                            shard_id: pack.shards[0].descriptor.shard_id.clone(),
                        },
                        ExpectedCatalogEntry::Shard {
                            kind: CatalogPackSourceKind::Installed,
                            manifest_digest: healthy.manifest.content_sha256.clone(),
                            shard_id: healthy.shards[0].descriptor.shard_id.clone(),
                        },
                    ],
                    crate::CancellationToken::new(),
                )
                .unwrap();
            assert_eq!(reader.membership[0].status, PinnedCatalogStatus::Stale);
            assert_eq!(reader.membership[1].status, PinnedCatalogStatus::Present);
            reader.close().unwrap();
            assert_eq!(catalog.accounting().unwrap().quarantined_pack_count, 0);
        }
    }

    #[test]
    #[hardwon(
        "#14415: pinned decode limits and unsupported manifest versions discarded healthy membership"
    )]
    fn pinned_manifest_refusals_preserve_healthy_membership() {
        use super::{CatalogPackSourceKind, ExpectedCatalogEntry, PinnedCatalogStatus};
        for refusal in ["limit", "version"] {
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let rejected = compiled_pack(7);
            let healthy = compiled_pack(8);
            for pack in [&rejected, &healthy] {
                catalog
                    .install(
                        pack,
                        &DurablePackSource {
                            kind: DurablePackSourceKind::Installed,
                            source_id: "pinned-refusal".into(),
                        },
                    )
                    .unwrap();
            }
            let mut options = CatalogOptions::default();
            if refusal == "limit" {
                assert!(rejected.manifest_bytes.len() > healthy.manifest_bytes.len());
                options.decode_limits.max_manifest_bytes = healthy.manifest_bytes.len();
            } else {
                let mut value: serde_json::Value =
                    serde_json::from_slice(&rejected.manifest_bytes).unwrap();
                value["schema_version"] = u32::MAX.into();
                value["future_field"] = true.into();
                let bytes = serde_json::to_vec(&value).unwrap();
                let digest = crate::analyzer::semantic_model::csmi::sha256_hex(&bytes);
                let (path, _) = super::storage::publish(catalog.root(), &digest, &bytes).unwrap();
                let mut connection = catalog.connection.lock().unwrap();
                let transaction = connection.transaction().unwrap();
                super::insert_object(
                    &transaction,
                    &digest,
                    bytes.len() as u64,
                    bytes.len() as u64,
                    crate::analyzer::semantic_model::artifact::ArtifactEncoding::Raw,
                    &path,
                    crate::cache_db::now_unix_seconds(),
                )
                .unwrap();
                transaction.execute("UPDATE catalog_packs SET manifest_object_digest=?2 WHERE manifest_digest=?1", rusqlite::params![rejected.manifest.content_sha256, digest]).unwrap();
                transaction.commit().unwrap();
            }
            let reader_catalog =
                SemanticPackCatalog::open(catalog.root(), CatalogOpenMode::ReadOnly, options)
                    .unwrap();
            let expected = [&rejected, &healthy].map(|pack| ExpectedCatalogEntry::Shard {
                kind: CatalogPackSourceKind::Installed,
                manifest_digest: pack.manifest.content_sha256.clone(),
                shard_id: pack.shards[0].descriptor.shard_id.clone(),
            });
            let reader = reader_catalog
                .pinned_jvm_reader(&expected, crate::CancellationToken::new())
                .unwrap();
            assert_eq!(reader.membership[0].status, PinnedCatalogStatus::Stale);
            assert_eq!(reader.membership[1].status, PinnedCatalogStatus::Present);
            reader.close().unwrap();
        }
    }

    #[test]
    #[hardwon(
        "#14415: operational IO, decode limits and unknown load failures poisoned pack eligibility"
    )]
    fn operational_load_failures_preserve_verified_pack() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let pack = compiled_pack(8);
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "retryable-fixture".into(),
                },
            )
            .unwrap();
        let candidate = catalog
            .candidates(&query("9.0.0", "21.0.2"))
            .unwrap()
            .remove(0);
        let path = catalog.root.join(super::storage::relative_object_path(
            &candidate.descriptor.stored_sha256,
        ));
        let offline = catalog.root.join("temporarily-offline");
        std::fs::rename(&path, &offline).unwrap();
        let failed = catalog.load(&candidate).unwrap_err();
        assert!(
            matches!(failed, super::CatalogMiss::RetryableLoad { ref source } if matches!(source.as_ref(), super::CatalogError::Io { .. })),
            "{failed:?}"
        );
        // A replacement larger than the verified object's declared size must
        // be refused before buffering and must not acquire quarantine authority.
        let oversized = std::fs::File::create(&path).unwrap();
        oversized.set_len(1024 * 1024).unwrap();
        drop(oversized);
        let failed = catalog.load(&candidate).unwrap_err();
        assert!(
            matches!(failed, super::CatalogMiss::RetryableLoad { ref source }
            if matches!(source.as_ref(), super::CatalogError::StoredObjectSizeMismatch { .. })),
            "{failed:?}"
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(offline, path).unwrap();
        catalog.load(&candidate).unwrap();
        let limited = SemanticPackCatalog::open(
            catalog.root(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions {
                decode_limits: DecodeLimits {
                    max_text_bytes: 0,
                    ..DecodeLimits::default()
                },
            },
        )
        .unwrap();
        let failed = limited.load(&candidate).unwrap_err();
        assert!(
            matches!(failed, super::CatalogMiss::RetryableLoad { ref source } if matches!(source.as_ref(), super::CatalogError::Decode(_))),
            "{failed:?}"
        );
        let mut stale = candidate.clone();
        stale.descriptor.raw_size += 1;
        let failed = catalog.load(&stale).unwrap_err();
        assert!(matches!(failed, super::CatalogMiss::RetryableLoad { .. }));
        assert!(catalog.rejected_manifests.lock().unwrap().is_empty());
        assert!(limited.rejected_manifests.lock().unwrap().is_empty());
        let connection = catalog.connection.lock().unwrap();
        let state: String = connection
            .query_row("SELECT state FROM catalog_packs", [], |row| row.get(0))
            .unwrap();
        let audit: i64 = connection
            .query_row("SELECT count(*) FROM catalog_quarantine", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(state, "verified");
        assert_eq!(audit, 0);
        drop(connection);
        catalog.load(&candidate).unwrap();
        // The shard validator also has resource refusals. They must retain
        // their construction-time cause instead of looking like schema defects.
        let nested = compile_source(
            SourceFormat::Json,
            include_bytes!("../../../../testdata/semantic-model-packs/declarations-v1.json"),
            &CompilerOptions::default(),
        )
        .unwrap();
        let depth_catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        depth_catalog
            .install(
                &nested,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "depth-limit-fixture".into(),
                },
            )
            .unwrap();
        let depth_candidate = super::CatalogCandidate {
            manifest_digest: nested.manifest.content_sha256.clone(),
            shard_id: nested.manifest.shards[0].shard_id.clone(),
            descriptor: nested.manifest.shards[0].clone(),
            completeness: nested.manifest.completeness,
            source_kind: super::CatalogPackSourceKind::Installed,
            source_id: "depth-limit-fixture".into(),
            location: super::CatalogCandidateLocation::Durable,
            origin: brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
        };
        let limited = SemanticPackCatalog::open(
            depth_catalog.root(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions {
                decode_limits: DecodeLimits {
                    max_depth: 0,
                    ..DecodeLimits::default()
                },
            },
        )
        .unwrap();
        let failed = limited.load(&depth_candidate).unwrap_err();
        assert!(
            matches!(failed, super::CatalogMiss::RetryableLoad { ref source } if matches!(source.as_ref(), super::CatalogError::Decode(
            brokk_bifrost_semantic::analyzer::semantic_model::artifact::ArtifactError::ValidationRefusal(_)))),
            "{failed:?}"
        );
        assert!(limited.rejected_manifests.lock().unwrap().is_empty());
        depth_catalog.load(&depth_candidate).unwrap();
    }

    #[test]
    fn catalog_record_controls_origin_and_defensive_decode() {
        use super::{CatalogMiss, GeneratedProductionKey, insert_generated_production};
        use brokk_bifrost_semantic::analyzer::semantic_model::model::SemanticPackOrigin;
        let pack = compiled_pack(22);
        let validated = super::validate_pack(&pack, &DecodeLimits::default()).unwrap();
        let mut authored = brokk_bifrost_semantic::analyzer::semantic_model::artifact::authored_pack_from_compiled_shard(&validated.shards[0].decoded);
        authored.producer = authored.producer.with_dependency_revision();
        let pack = brokk_bifrost_semantic::analyzer::semantic_model::compile_pack(
            &authored,
            &Default::default(),
        )
        .unwrap();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "test.recorded-origin".into(),
                },
            )
            .unwrap();
        let request = query(env!("CARGO_PKG_VERSION"), "21.0.8");
        let candidates = catalog.candidates(&request).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].origin(), SemanticPackOrigin::Authored);
        catalog.load(&candidates[0]).unwrap();
        // Seed an inconsistent recorded origin to exercise the external SQLite boundary.
        let key = GeneratedProductionKey::new(
            "a".repeat(64),
            pack.manifest.producer.name.clone(),
            pack.manifest.producer.version.clone(),
            pack.manifest.schema_version,
        )
        .unwrap();
        {
            let mut connection = catalog.connection.lock().unwrap();
            let transaction = connection.transaction().unwrap();
            insert_generated_production(&transaction, &key, &pack.manifest, 1).unwrap();
            transaction.commit().unwrap();
        }
        let rows = catalog
            .durable_selector_rows_for_release(
                &request,
                10,
                &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
            )
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].origin, SemanticPackOrigin::Generated);
        assert!(matches!(
            catalog.candidates(&request),
            Err(super::CatalogError::SelectorOriginMismatch {
                origin: SemanticPackOrigin::Generated,
                ..
            })
        ));
        assert!(matches!(
            catalog.load(&candidates[0]),
            Err(CatalogMiss::SelectorOriginMismatch {
                origin: SemanticPackOrigin::Generated,
                ..
            })
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: pinned binds repeatedly verified and decoded unchanged JVM manifests"
    )]
    fn dependency_provider_choice_live_and_pinned_skip_corruption_without_pinned_writes() {
        use crate::analyzer::semantic_model::dependency::*;
        use crate::analyzer::semantic_model::{Producer, runtime::SemanticModelActivationEvidence};
        struct Adapter;
        impl DependencyPackAdapter for Adapter {
            fn adapter_name(&self) -> &str {
                "fixture"
            }
            fn producer(&self) -> Producer {
                Producer {
                    name: "fixture".into(),
                    version: "1".into(),
                }
            }
            fn produce(
                &self,
                _: &ResolvedDependency,
                _: &[ExactDependencyArtifact],
                _: &crate::analyzer::semantic_model::producer::ArtifactProducerLimits,
                _: Option<&crate::CancellationToken>,
            ) -> DependencyPackProduction {
                unimplemented!()
            }
        }
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let packs = [compiled_pack(8), compiled_pack(9), compiled_pack(10)];
        for pack in &packs {
            catalog
                .install(
                    pack,
                    &DurablePackSource {
                        kind: DurablePackSourceKind::Installed,
                        source_id: "parity".into(),
                    },
                )
                .unwrap();
        }
        let corrupt = &packs[2].manifest.content_sha256;
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE catalog_selectors SET selector_json=?1 WHERE manifest_digest=?2",
                params![b"invalid JSON".as_slice(), corrupt],
            )
            .unwrap();
        let dependency = ResolvedDependency {
            id: "fixture".into(),
            evidence: SemanticModelActivationEvidence {
                language: "java".into(),
                ecosystem: "jvm".into(),
                package: query("9.0.0", "21.0.2").package,
                module: None,
                toolchain: query("9.0.0", "21.0.2").toolchain,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            },
            provenance: Vec::new(),
            artifacts: Vec::new(),
            scope: crate::analyzer::semantic::topology::DependencyScope::Unknown,
            declared_by: None,
        };
        let source = catalog.pinned_catalog_source(
            &crate::analyzer::store::cache_budget::StoreCacheBudget::new(
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            ),
        );
        let connection = source.active_reader_connection().unwrap();
        connection.execute_batch("BEGIN").unwrap();
        {
            let mut memo = catalog.decoded_manifests.lock().unwrap();
            memo.entries.clear();
            memo.bytes = 0;
        }
        let before = catalog.manifest_decode_count();
        let pinned = source
            .selected_dependency_provider_on(
                &connection,
                &Adapter,
                &dependency,
                &DependencyPackLimits::default(),
            )
            .unwrap();
        let after_first = catalog.manifest_decode_count();
        assert!(after_first > before);
        let again = source
            .selected_dependency_provider_on(
                &connection,
                &Adapter,
                &dependency,
                &DependencyPackLimits::default(),
            )
            .unwrap();
        assert_eq!(
            pinned.installed.as_ref().map(|p| &p.manifest_digests),
            again.installed.as_ref().map(|p| &p.manifest_digests)
        );
        assert_eq!(
            catalog.manifest_decode_count(),
            after_first,
            "an unchanged second bind must verify and decode no manifest bytes"
        );
        assert!(catalog.rejected_manifests.lock().unwrap().is_empty());
        let state: String = connection
            .query_row(
                "SELECT state FROM catalog_packs WHERE manifest_digest=?1",
                [corrupt],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "verified");
        let live = selected_dependency_provider(
            &catalog,
            &Adapter,
            &dependency,
            &DependencyPackLimits::default(),
        )
        .unwrap();
        let mut expected = packs[..2]
            .iter()
            .map(|pack| pack.manifest.content_sha256.clone())
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(
            pinned.installed.as_ref().unwrap().manifest_digests,
            expected
        );
        assert_eq!(live.installed.as_ref().unwrap().manifest_digests, expected);
        assert_eq!(pinned.settled, live.settled);
        assert!(pinned.production.is_none());
        assert_eq!(pinned.findings.len(), 1);
        assert_eq!(live.findings.len(), 1);
        drop(connection);
        catalog.apply_candidate_findings(live.findings).unwrap_err();
        assert!(!catalog.rejected_manifests.lock().unwrap().contains(corrupt));
        let state: String = catalog
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT state FROM catalog_packs WHERE manifest_digest=?1",
                [corrupt],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "verified");
    }

    #[test]
    fn candidate_validation_reports_corruption_without_applying_acquisition_writes() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let pack = compiled_pack(8);
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "validation-fixture".into(),
                },
            )
            .unwrap();
        let query = query("9.0.0", "21.0.2");
        // A corrupt later row withdraws even an earlier healthy shard of the
        // same manifest. The selector rule itself must not quarantine it.
        let mut rows = catalog
            .durable_selector_rows_for_release(
                &query,
                usize::MAX,
                &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
            )
            .unwrap();
        let mut corrupt_rows = catalog
            .durable_selector_rows_for_release(
                &query,
                usize::MAX,
                &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
            )
            .unwrap();
        corrupt_rows[0].selector_json = b"invalid JSON".to_vec();
        rows.extend(corrupt_rows);
        let (selected, findings) = super::validate_durable_candidates(
            &catalog,
            rows,
            &std::collections::HashSet::new(),
            &query,
            false,
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        );
        assert!(selected.is_empty());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].0, pack.manifest.content_sha256);
        assert!(catalog.rejected_manifests.lock().unwrap().is_empty());
        assert!(!catalog.candidates(&query).is_err());
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE catalog_selectors SET selector_json=?1 WHERE manifest_digest=?2",
                params![b"invalid JSON".as_slice(), &pack.manifest.content_sha256],
            )
            .unwrap();
        assert!(catalog.candidates(&query).is_err());
        assert!(
            !catalog
                .rejected_manifests
                .lock()
                .unwrap()
                .contains(&pack.manifest.content_sha256)
        );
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
        assert_eq!(state, "verified");
    }

    #[test]
    fn cached_manifest_content_does_not_authorize_a_quarantined_catalog_candidate() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let pack = compiled_pack(8);
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "memo-fixture".into(),
                },
            )
            .unwrap();
        let candidate = catalog
            .candidates(&query("9.0.0", "21.0.2"))
            .unwrap()
            .remove(0);
        let first = catalog
            .stored_manifest(candidate.manifest_digest())
            .unwrap();
        let decodes = catalog.manifest_decode_count();
        let second = catalog
            .stored_manifest(candidate.manifest_digest())
            .unwrap();
        assert!(
            std::sync::Arc::ptr_eq(&first, &second),
            "the second read must hit the immutable decode memo"
        );
        assert_eq!(second.content_sha256, candidate.manifest_digest());
        assert_eq!(catalog.manifest_decode_count(), decodes);
        // Lazy durable loads still consult current pack/shard admission after
        // obtaining the immutable manifest, even when its decode is retained.
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE catalog_packs SET state='quarantined' WHERE manifest_digest=?1",
                [candidate.manifest_digest()],
            )
            .unwrap();
        assert!(matches!(
            catalog.load_durable(&candidate),
            Err(super::CatalogError::Unavailable)
        ));
        assert!(
            catalog
                .candidates(&query("9.0.0", "21.0.2"))
                .unwrap()
                .is_empty()
        );
    }

    /// Shard validations are exempt from the content epoch (#14705). That is
    /// safe only if a validation row never changes what a load returns: it is
    /// a certificate that lets a later load skip the full decode of the same
    /// digest-bound shard bytes under the same limits. This pins that the
    /// content identity ignores the row, and that a load after the row is
    /// revoked returns exactly what the certified load returned.
    #[test]
    fn a_shard_validation_row_changes_neither_identity_nor_what_a_load_returns() {
        let pack = compile_source(
            SourceFormat::Json,
            include_bytes!("../../../../testdata/semantic-model-packs/procedure-summaries-v1.json"),
            &CompilerOptions::default(),
        )
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(directory.path()).unwrap();
        let catalog =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "validation-exemption-fixture".into(),
                },
            )
            .unwrap();
        let candidate = super::CatalogCandidate {
            origin:
                brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: pack.manifest.content_sha256.clone(),
            shard_id: pack.shards[0].descriptor.shard_id.clone(),
            descriptor: pack.shards[0].descriptor.clone(),
            completeness: pack.manifest.completeness,
            source_kind: super::CatalogPackSourceKind::Installed,
            source_id: "validation-exemption-fixture".into(),
            location: super::CatalogCandidateLocation::Durable,
        };
        let installed = catalog.content_identity().unwrap();
        let certified = catalog.load_decoded_for_test(&candidate).unwrap();
        assert_eq!(
            catalog.shard_validation_count(),
            0,
            "the install's certificate admits the shard without a full validation"
        );
        assert_eq!(
            catalog.content_identity().unwrap(),
            installed,
            "a certified load leaves the content identity unchanged"
        );

        // Revoke the certificate, then load through a fresh handle, so no
        // in-process verification memo can answer.
        catalog
            .connection
            .lock()
            .unwrap()
            .execute("DELETE FROM catalog_shard_validations", [])
            .unwrap();
        assert_eq!(
            catalog.content_identity().unwrap(),
            installed,
            "revoking a certificate leaves the content identity unchanged"
        );
        let certified_bytes = format!("{:?}", certified.decoded().payload());
        drop(certified);
        drop(catalog);
        let reopened =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        let revalidated = reopened.load_decoded_for_test(&candidate).unwrap();
        assert_eq!(
            reopened.shard_validation_count(),
            1,
            "without the certificate the shard is fully validated"
        );
        assert_eq!(
            format!("{:?}", revalidated.decoded().payload()),
            certified_bytes,
            "a full validation returns what the certified load returned"
        );
        assert_eq!(reopened.content_identity().unwrap(), installed);
    }

    #[test]
    fn catalog_content_identity_tracks_handles_catalogs_installs_sessions_and_leases() {
        let pack = compile_source(
            SourceFormat::Json,
            include_bytes!("../../../../testdata/semantic-model-packs/procedure-summaries-v1.json"),
            &CompilerOptions::default(),
        )
        .unwrap();
        let dir_a = tempfile::tempdir().unwrap();
        let root_a = std::fs::canonicalize(dir_a.path()).unwrap();
        let handle_a1 = SemanticPackCatalog::open(
            &root_a,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let handle_a2 = SemanticPackCatalog::open(
            &root_a,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();

        // (a) Two handles on one catalog give equal content identity.
        let initial_a1 = handle_a1.content_identity().unwrap();
        assert_eq!(handle_a2.content_identity().unwrap(), initial_a1);

        // (b) Two different catalogs give different content identity.
        let dir_b = tempfile::tempdir().unwrap();
        let root_b = std::fs::canonicalize(dir_b.path()).unwrap();
        let handle_b = SemanticPackCatalog::open(
            &root_b,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        assert_ne!(handle_b.content_identity().unwrap(), initial_a1);

        // (c) An install through another handle changes content identity.
        handle_a2
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "t4-install-fixture".into(),
                },
            )
            .unwrap();
        let after_install = handle_a1.content_identity().unwrap();
        assert_ne!(after_install, initial_a1);
        assert_eq!(handle_a2.content_identity().unwrap(), after_install);

        // (e) Lease writes (acquire, renew, release) leave content identity unchanged.
        let lease = handle_a1
            .lease(
                &pack.manifest.content_sha256,
                "t4-lease-owner",
                std::time::Duration::from_secs(60),
            )
            .unwrap();
        let token = lease.into_token(pack.manifest.content_sha256.clone());
        assert_eq!(handle_a1.content_identity().unwrap(), after_install);
        assert!(
            handle_a1
                .renew_leases(
                    std::slice::from_ref(&token),
                    std::time::Duration::from_secs(120)
                )
                .unwrap()
        );
        assert_eq!(handle_a1.content_identity().unwrap(), after_install);
        handle_a1
            .release_leases(std::slice::from_ref(&token))
            .unwrap();
        assert_eq!(handle_a1.content_identity().unwrap(), after_install);

        // (d) A session pack registered on one handle only changes that handle's identity.
        handle_a1
            .register_session_pack(
                &pack,
                &super::SessionPackSource {
                    kind: super::SessionPackSourceKind::EphemeralWorkspace,
                    source_id: "t4-session-fixture".into(),
                },
            )
            .unwrap();
        let after_session_a1 = handle_a1.content_identity().unwrap();
        assert_ne!(after_session_a1, after_install);
        assert_eq!(handle_a2.content_identity().unwrap(), after_install);
    }

    #[test]
    fn procedure_summaries_match_full_validation_after_certified_catalog_reopen() {
        use crate::analyzer::semantic_model::artifact::thread_shard_wire_read_count;

        let pack = compile_source(
            SourceFormat::Json,
            include_bytes!("../../../../testdata/semantic-model-packs/procedure-summaries-v1.json"),
            &CompilerOptions::default(),
        )
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(directory.path()).unwrap();
        let catalog =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "procedure-certificate-fixture".into(),
                },
            )
            .unwrap();
        let recorded: (i64, i64) = catalog
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT max_text_bytes, max_depth FROM catalog_shard_validations
             WHERE manifest_digest = ?1 AND shard_id = ?2 AND validation_version = ?3",
                params![
                    pack.manifest.content_sha256,
                    pack.shards[0].descriptor.shard_id,
                    SHARD_VALIDATION_VERSION
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let (_, observed) =
            brokk_bifrost_semantic::analyzer::semantic_model::artifact::decode_shard_with_census(
                &pack.shards[0].descriptor,
                &pack.shards[0].bytes,
                &DecodeLimits::default(),
            )
            .unwrap();
        assert_eq!(
            recorded,
            (observed.max_text_bytes as i64, observed.max_depth as i64)
        );
        assert_eq!(pack.shards.len(), 1);
        let candidate = super::CatalogCandidate {
origin: brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: pack.manifest.content_sha256.clone(),
            shard_id: pack.shards[0].descriptor.shard_id.clone(),
            descriptor: pack.shards[0].descriptor.clone(),
            completeness: pack.manifest.completeness,
            source_kind: super::CatalogPackSourceKind::Installed,
            source_id: "procedure-certificate-fixture".into(),
            location: super::CatalogCandidateLocation::Durable,
        };
        // Exercise ordinary catalog validation and let that read issue the
        // certificate consumed by a fresh catalog instance below.
        catalog
            .connection
            .lock()
            .unwrap()
            .execute("DELETE FROM catalog_shard_validations", [])
            .unwrap();
        let validated = catalog.load_decoded_for_test(&candidate).unwrap();
        assert_eq!(catalog.shard_validation_count(), 1);
        let fallback_recorded: (i64, i64) = catalog
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT max_text_bytes, max_depth FROM catalog_shard_validations
             WHERE manifest_digest = ?1 AND shard_id = ?2 AND validation_version = ?3",
                params![
                    pack.manifest.content_sha256,
                    pack.shards[0].descriptor.shard_id,
                    SHARD_VALIDATION_VERSION
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(fallback_recorded, recorded);
        let summaries = validated.decoded().payload().procedure_summaries().unwrap();
        assert!(!summaries.is_empty());
        let record_bytes = serde_json::to_vec(summaries).unwrap();
        drop(catalog);

        let (_, manifest_census) = brokk_bifrost_semantic::analyzer::semantic_model::artifact::decode_manifest_with_census(
            &pack.manifest_bytes,
            &DecodeLimits::default(),
        ).unwrap();
        let exact_options = CatalogOptions {
            decode_limits: DecodeLimits {
                max_text_bytes: usize::try_from(recorded.0)
                    .unwrap()
                    .max(manifest_census.max_text_bytes),
                max_depth: usize::try_from(recorded.1).unwrap(),
                ..DecodeLimits::default()
            },
        };
        let equal_reader =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadOnly, exact_options).unwrap();
        assert_eq!(
            equal_reader
                .load_decoded_for_test(&candidate)
                .unwrap()
                .decoded(),
            validated.decoded()
        );
        assert_eq!(equal_reader.shard_validation_count(), 0);
        drop(equal_reader);

        let reopened =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadOnly, CatalogOptions::default())
                .unwrap();
        let before = thread_shard_wire_read_count();
        let hydrated = reopened.load_decoded_for_test(&candidate).unwrap();
        assert_eq!(thread_shard_wire_read_count() - before, 1);
        assert_eq!(reopened.shard_validation_count(), 0);
        assert_eq!(hydrated.decoded(), validated.decoded());
        let hydrated_summaries = hydrated.decoded().payload().procedure_summaries().unwrap();
        assert_eq!(
            serde_json::to_vec(hydrated_summaries).unwrap(),
            record_bytes
        );
    }

    #[test]
    fn measured_shard_caps_admit_equal_and_refuse_tighter_read_only_requests() {
        use brokk_bifrost_semantic::analyzer::semantic_model::model::{
            AuthoredPayload, AuthoredSemanticModelPack,
        };
        let source =
            include_bytes!("../../../../testdata/semantic-model-packs/declarations-v1.json");
        let mut authored: AuthoredSemanticModelPack = serde_json::from_slice(source).unwrap();
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut authored.shards[0].payload
        else {
            panic!("fixture has declaration facts");
        };
        types[0]
            .aliases
            .push(format!("com.acme.{}", "VeryLongAlias".repeat(12)));
        let pack = brokk_bifrost_semantic::analyzer::semantic_model::compile_pack(
            &authored,
            &CompilerOptions::default(),
        )
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(directory.path()).unwrap();
        let catalog =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "measured-cap-fixture".into(),
                },
            )
            .unwrap();
        let (text, depth): (i64, i64) = catalog
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT max_text_bytes, max_depth FROM catalog_shard_validations
             WHERE manifest_digest = ?1 AND shard_id = ?2 AND validation_version = ?3",
                params![
                    pack.manifest.content_sha256,
                    pack.shards[0].descriptor.shard_id,
                    SHARD_VALIDATION_VERSION
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let (_, manifest_census) = brokk_bifrost_semantic::analyzer::semantic_model::artifact::decode_manifest_with_census(
            &pack.manifest_bytes, &DecodeLimits::default(),
        ).unwrap();
        assert!(text > i64::try_from(manifest_census.max_text_bytes).unwrap());
        assert!(depth > 0);
        let candidate = super::CatalogCandidate {
origin: brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: pack.manifest.content_sha256.clone(),
            shard_id: pack.shards[0].descriptor.shard_id.clone(),
            descriptor: pack.shards[0].descriptor.clone(),
            completeness: pack.manifest.completeness,
            source_kind: super::CatalogPackSourceKind::Installed,
            source_id: "measured-cap-fixture".into(),
            location: super::CatalogCandidateLocation::Durable,
        };
        let expected = brokk_bifrost_semantic::analyzer::semantic_model::decode_shard(
            &candidate.descriptor,
            &pack.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .unwrap();
        drop(catalog);
        let exact = DecodeLimits {
            max_text_bytes: usize::try_from(text).unwrap(),
            max_depth: usize::try_from(depth).unwrap(),
            ..DecodeLimits::default()
        };
        let reader = SemanticPackCatalog::open(
            &root,
            CatalogOpenMode::ReadOnly,
            CatalogOptions {
                decode_limits: exact,
            },
        )
        .unwrap();
        assert_eq!(
            reader.load_decoded_for_test(&candidate).unwrap().decoded(),
            &expected
        );
        assert_eq!(reader.shard_validation_count(), 0);
        drop(reader);
        for limits in [
            DecodeLimits {
                max_text_bytes: usize::try_from(text - 1).unwrap(),
                ..exact
            },
            DecodeLimits {
                max_depth: usize::try_from(depth - 1).unwrap(),
                ..exact
            },
        ] {
            let reader = SemanticPackCatalog::open(
                &root,
                CatalogOpenMode::ReadOnly,
                CatalogOptions {
                    decode_limits: limits,
                },
            )
            .unwrap();
            assert!(reader.load_decoded_for_test(&candidate).is_err());
            assert_eq!(reader.shard_validation_count(), 1);
        }
        let mut changed_content = candidate.clone();
        changed_content.descriptor.content_sha256 = "0".repeat(64);
        let reader =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadOnly, CatalogOptions::default())
                .unwrap();
        assert!(reader.load_decoded_for_test(&changed_content).is_err());
        assert_eq!(
            reader.shard_validation_count(),
            0,
            "certified hydration still verifies content"
        );
        drop(reader);

        let writer =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        {
            let connection = writer.connection.lock().unwrap();
            connection.execute("DELETE FROM catalog_shard_validations WHERE manifest_digest = ?1 AND shard_id = ?2",
                params![pack.manifest.content_sha256, candidate.shard_id]).unwrap();
            connection.execute("INSERT INTO catalog_shard_validations(manifest_digest, shard_id, validation_version, max_text_bytes, max_depth) VALUES (?1, ?2, ?3, 0, 0)",
                params![pack.manifest.content_sha256, candidate.shard_id, SHARD_VALIDATION_VERSION - 1]).unwrap();
        }
        drop(writer);
        let reader = SemanticPackCatalog::open(
            &root,
            CatalogOpenMode::ReadOnly,
            CatalogOptions {
                decode_limits: DecodeLimits {
                    max_text_bytes: usize::try_from(text - 1).unwrap(),
                    ..DecodeLimits::default()
                },
            },
        )
        .unwrap();
        assert!(reader.load_decoded_for_test(&candidate).is_err());
        assert_eq!(
            reader.shard_validation_count(),
            1,
            "wrong-version certificate must miss"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13500: a pack certified before the stricter locator path rule was reused without revalidation"
    )]
    fn version_13_certificate_is_not_reused_for_noncanonical_locator_path() {
        use brokk_bifrost_semantic::analyzer::semantic_model::artifact::{
            canonical_json, content_digest, manifest_content_digest, manifest_semantic_digest,
            semantic_digest,
        };
        use brokk_bifrost_semantic::analyzer::semantic_model::catalog::{
            ValidatedPack, ValidatedShard, validate_pack,
        };
        use brokk_bifrost_semantic::analyzer::semantic_model::model::Locator;
        use brokk_bifrost_semantic::analyzer::semantic_model::{
            CompiledPayload, CompiledSemanticModelPack, CompressionPolicy,
        };

        let source =
            include_bytes!("../../../../testdata/semantic-model-packs/declarations-v1.json");
        let base_options = CompilerOptions {
            compression: CompressionPolicy::AlwaysRaw,
            ..CompilerOptions::default()
        };
        let base_pack = compile_source(SourceFormat::Json, source, &base_options).unwrap();
        let base_validated = validate_pack(&base_pack, &DecodeLimits::default()).unwrap();
        let selectors = base_validated.shards[0].selectors.clone();

        let mut shard = brokk_bifrost_semantic::analyzer::semantic_model::decode_shard(
            &base_pack.shards[0].descriptor,
            &base_pack.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .unwrap();
        let CompiledPayload::DeclarationFacts { types, .. } = &mut shard.payload else {
            panic!("fixture has declaration facts");
        };
        std::sync::Arc::make_mut(&mut types[0]).locator = Locator::Artifact {
            path: "src/./a.rs".to_owned(),
            symbol: "com.acme.Widget".to_owned(),
        };

        let raw = canonical_json(&shard).unwrap();
        let mut descriptor = base_pack.shards[0].descriptor.clone();
        descriptor.raw_size = raw.len() as u64;
        descriptor.stored_size = raw.len() as u64;
        descriptor.semantic_sha256 = semantic_digest(&shard).unwrap();
        descriptor.content_sha256 = content_digest(&raw);
        descriptor.stored_sha256 = content_digest(&raw);

        let mut manifest = base_pack.manifest.clone();
        manifest.shards[0] = descriptor.clone();
        manifest.semantic_sha256 = manifest_semantic_digest(&manifest).unwrap();
        manifest.content_sha256 = manifest_content_digest(&manifest).unwrap();
        let manifest_bytes = canonical_json(&manifest).unwrap();

        let shard_census = base_validated.shards[0].census;
        let pack = CompiledSemanticModelPack {
            manifest: manifest.clone(),
            manifest_bytes: manifest_bytes.clone(),
            shards: vec![
                brokk_bifrost_semantic::analyzer::semantic_model::CompiledShardArtifact {
                    descriptor: descriptor.clone(),
                    bytes: raw.clone(),
                },
            ],
        };
        let validated = ValidatedPack {
            manifest: manifest.clone(),
            shards: vec![ValidatedShard {
                diagnostics: Vec::new(),
                descriptor: descriptor.clone(),
                bytes: raw.clone(),
                selectors,
                decoded: shard,
                census: shard_census,
            }],
        };

        let directory = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(directory.path()).unwrap();
        let catalog =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        let installation_id = uuid::Uuid::new_v4().to_string();
        let manifest_object_digest =
            crate::analyzer::semantic_model::csmi::sha256_hex(&manifest_bytes);
        catalog
            .reserve_install_objects(&installation_id, &validated.shards, &manifest_object_digest)
            .unwrap();
        let (shard_path, _) =
            super::storage::publish(&root, &descriptor.stored_sha256, &raw).unwrap();
        let (manifest_path, _) =
            super::storage::publish(&root, &manifest_object_digest, &manifest_bytes).unwrap();
        let source_meta = DurablePackSource {
            kind: DurablePackSourceKind::Installed,
            source_id: "version-13-noncanonical-locator".into(),
        };
        catalog
            .commit_install(
                &pack,
                &source_meta,
                None,
                &validated,
                &[shard_path],
                &manifest_path,
                &installation_id,
                crate::cache_db::now_unix_seconds(),
                |_, _, _| Ok(()),
            )
            .unwrap();

        {
            let connection = catalog.connection.lock().unwrap();
            connection
                .execute(
                    "DELETE FROM catalog_shard_validations WHERE manifest_digest = ?1 AND shard_id = ?2",
                    params![manifest.content_sha256, descriptor.shard_id],
                )
                .unwrap();
            // 13 was master's SHARD_VALIDATION_VERSION before #13500.
            connection
                .execute(
                    "INSERT INTO catalog_shard_validations(manifest_digest, shard_id, validation_version, max_text_bytes, max_depth) VALUES (?1, ?2, 13, ?3, ?4)",
                    params![
                        manifest.content_sha256,
                        descriptor.shard_id,
                        i64::try_from(shard_census.max_text_bytes).unwrap(),
                        i64::try_from(shard_census.max_depth).unwrap(),
                    ],
                )
                .unwrap();
        }
        drop(catalog);

        let candidate = super::CatalogCandidate {
            origin:
                brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: manifest.content_sha256.clone(),
            shard_id: descriptor.shard_id.clone(),
            descriptor,
            completeness: manifest.completeness,
            source_kind: super::CatalogPackSourceKind::Installed,
            source_id: "version-13-noncanonical-locator".into(),
            location: super::CatalogCandidateLocation::Durable,
        };
        let reader =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadOnly, CatalogOptions::default())
                .unwrap();
        let err = reader
            .load_decoded_for_test(&candidate)
            .expect_err("version-13 certificate must not be reused for non-canonical locator path");
        assert_eq!(
            reader.shard_validation_count(),
            1,
            "version-13 certificate must miss and trigger revalidation"
        );
        assert!(
            matches!(
                err,
                super::CatalogMiss::Quarantined { ref reason, .. }
                    if reason.contains("artifact failed semantic validation")
            ),
            "expected quarantined semantic-validation rejection, got {err:?}"
        );
    }

    #[test]
    fn version_15_certificate_is_not_reused_for_trait_owner_inherent_self_arguments() {
        use brokk_bifrost_semantic::analyzer::semantic_model::artifact::{
            canonical_json, content_digest, manifest_content_digest, manifest_semantic_digest,
            semantic_digest,
        };
        use brokk_bifrost_semantic::analyzer::semantic_model::catalog::{
            ValidatedPack, ValidatedShard, validate_pack,
        };
        use brokk_bifrost_semantic::analyzer::semantic_model::model::TypeRef;
        use brokk_bifrost_semantic::analyzer::semantic_model::{
            CompiledPayload, CompiledSemanticModelPack, CompressionPolicy,
        };

        let source = br#"{
          "schema_version": 22,
          "pack_id": "acme.rust-trait-member",
          "version": "1.0.0",
          "producer": { "name": "artifact-scanner", "version": "1.0.0" },
          "language": "rust",
          "ecosystem": "cargo",
          "compatibility": { "toolchains": [] },
          "provenance": { "source": "test-only #14450 v15 shard certificate check" },
          "license": "Apache-2.0",
          "completeness": "complete",
          "safety": { "generated_code_only": false, "review_required": false },
          "shards": [{
            "id": "declarations.trait",
            "activation": [{}],
            "payload": {
              "kind": "declaration_facts",
              "types": [{
                "id": "type.trait",
                "name": "acme.Marker",
                "type_kind": "trait",
                "visibility": "public",
                "type_parameters": ["T"],
                "locator": { "kind": "artifact", "path": "src/lib.rs", "symbol": "acme.Marker" }
              }],
              "members": [{
                "id": "member.trait.run",
                "owner": "type.trait",
                "name": "run",
                "member_kind": "method",
                "visibility": "public",
                "signature": { "parameters": [] },
                "locator": { "kind": "artifact", "path": "src/lib.rs", "symbol": "acme.Marker.run" }
              }],
              "relations": []
            }
          }]
        }"#;
        let base_options = CompilerOptions {
            compression: CompressionPolicy::AlwaysRaw,
            ..CompilerOptions::default()
        };
        let base_pack = compile_source(SourceFormat::Json, source, &base_options).unwrap();
        let base_validated = validate_pack(&base_pack, &DecodeLimits::default()).unwrap();
        let selectors = base_validated.shards[0].selectors.clone();

        let mut shard = brokk_bifrost_semantic::analyzer::semantic_model::decode_shard(
            &base_pack.shards[0].descriptor,
            &base_pack.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .unwrap();
        let CompiledPayload::DeclarationFacts { members, .. } = &mut shard.payload else {
            panic!("fixture has declaration facts");
        };
        std::sync::Arc::make_mut(&mut members[0]).inherent_impl_self_arguments =
            Some(vec![TypeRef::TypeParameter { name: "T".into() }]);

        let raw = canonical_json(&shard).unwrap();
        let mut descriptor = base_pack.shards[0].descriptor.clone();
        descriptor.raw_size = raw.len() as u64;
        descriptor.stored_size = raw.len() as u64;
        descriptor.semantic_sha256 = semantic_digest(&shard).unwrap();
        descriptor.content_sha256 = content_digest(&raw);
        descriptor.stored_sha256 = content_digest(&raw);

        let mut manifest = base_pack.manifest.clone();
        manifest.shards[0] = descriptor.clone();
        manifest.semantic_sha256 = manifest_semantic_digest(&manifest).unwrap();
        manifest.content_sha256 = manifest_content_digest(&manifest).unwrap();
        let manifest_bytes = canonical_json(&manifest).unwrap();

        let shard_census = base_validated.shards[0].census;
        let pack = CompiledSemanticModelPack {
            manifest: manifest.clone(),
            manifest_bytes: manifest_bytes.clone(),
            shards: vec![
                brokk_bifrost_semantic::analyzer::semantic_model::CompiledShardArtifact {
                    descriptor: descriptor.clone(),
                    bytes: raw.clone(),
                },
            ],
        };
        let validated = ValidatedPack {
            manifest: manifest.clone(),
            shards: vec![ValidatedShard {
                diagnostics: Vec::new(),
                descriptor: descriptor.clone(),
                bytes: raw.clone(),
                selectors,
                decoded: shard,
                census: shard_census,
            }],
        };

        let directory = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(directory.path()).unwrap();
        let catalog =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        let installation_id = uuid::Uuid::new_v4().to_string();
        let manifest_object_digest =
            crate::analyzer::semantic_model::csmi::sha256_hex(&manifest_bytes);
        catalog
            .reserve_install_objects(&installation_id, &validated.shards, &manifest_object_digest)
            .unwrap();
        let (shard_path, _) =
            super::storage::publish(&root, &descriptor.stored_sha256, &raw).unwrap();
        let (manifest_path, _) =
            super::storage::publish(&root, &manifest_object_digest, &manifest_bytes).unwrap();
        let source_meta = DurablePackSource {
            kind: DurablePackSourceKind::Installed,
            source_id: "version-15-trait-inherent-self-args".into(),
        };
        catalog
            .commit_install(
                &pack,
                &source_meta,
                None,
                &validated,
                &[shard_path],
                &manifest_path,
                &installation_id,
                crate::cache_db::now_unix_seconds(),
                |_, _, _| Ok(()),
            )
            .unwrap();

        {
            let connection = catalog.connection.lock().unwrap();
            connection
                .execute(
                    "DELETE FROM catalog_shard_validations WHERE manifest_digest = ?1 AND shard_id = ?2",
                    params![manifest.content_sha256, descriptor.shard_id],
                )
                .unwrap();
            // 15 was master's SHARD_VALIDATION_VERSION before #14450.
            connection
                .execute(
                    "INSERT INTO catalog_shard_validations(manifest_digest, shard_id, validation_version, max_text_bytes, max_depth) VALUES (?1, ?2, 15, ?3, ?4)",
                    params![
                        manifest.content_sha256,
                        descriptor.shard_id,
                        i64::try_from(shard_census.max_text_bytes).unwrap(),
                        i64::try_from(shard_census.max_depth).unwrap(),
                    ],
                )
                .unwrap();
        }
        drop(catalog);

        let candidate = super::CatalogCandidate {
            origin:
                brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: manifest.content_sha256.clone(),
            shard_id: descriptor.shard_id.clone(),
            descriptor,
            completeness: manifest.completeness,
            source_kind: super::CatalogPackSourceKind::Installed,
            source_id: "version-15-trait-inherent-self-args".into(),
            location: super::CatalogCandidateLocation::Durable,
        };
        let reader =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadOnly, CatalogOptions::default())
                .unwrap();
        let err = reader.load_decoded_for_test(&candidate).expect_err(
            "version-15 certificate must not be reused when inherent_impl_self_arguments sits on a trait owner",
        );
        assert_eq!(
            reader.shard_validation_count(),
            1,
            "version-15 certificate must miss and trigger revalidation"
        );
        assert!(
            matches!(
                err,
                super::CatalogMiss::Quarantined { ref reason, .. }
                    if reason.contains("artifact failed semantic validation")
            ),
            "expected quarantined semantic-validation rejection, got {err:?}"
        );
    }

    #[test]
    #[hardwon("#3815: native pack admission incorrectly inherited the legacy engine-version gate")]
    fn schema_eight_ignores_engine_version_while_legacy_range_still_filters() {
        let root = tempfile::tempdir().unwrap();
        let root_path = std::fs::canonicalize(root.path()).unwrap();
        let catalog = SemanticPackCatalog::open(
            &root_path,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let legacy = compiled_pack(7);
        let native = compiled_pack(8);
        let source = |source_id: &str| DurablePackSource {
            kind: DurablePackSourceKind::Installed,
            source_id: source_id.to_owned(),
        };
        catalog.install(&legacy, &source("legacy")).unwrap();
        catalog.install(&native, &source("native")).unwrap();
        let repeated = catalog.install(&native, &source("native")).unwrap();
        assert!(
            !repeated.inserted_manifest,
            "exact verified native install is reusable"
        );

        let candidates = catalog.candidates(&query("9.0.0", "21.0.2")).unwrap();
        assert_eq!(candidates.len(), 1, "{candidates:?}");
        assert_eq!(
            candidates[0].manifest_digest(),
            native.manifest.content_sha256.as_str()
        );
        assert!(
            catalog
                .version_near_misses(&query("9.0.0", "21.0.2"))
                .unwrap()
                .is_empty()
        );

        let engine_supported = catalog.candidates(&query("0.12.0", "21.0.2")).unwrap();
        assert_eq!(engine_supported.len(), 2, "{engine_supported:?}");
        let bad_toolchain_query = query("9.0.0", "17.0.10");
        assert!(catalog.candidates(&bad_toolchain_query).unwrap().is_empty());
        let near_misses = catalog.version_near_misses(&bad_toolchain_query).unwrap();
        assert_eq!(near_misses.len(), 1, "{near_misses:?}");
        assert_eq!(
            near_misses[0].manifest_digest,
            native.manifest.content_sha256
        );
        assert_eq!(near_misses[0].coordinate, "toolchain jdk");

        let persisted_shapes: Vec<(u32, Option<String>)> = {
            let connection = catalog.connection.lock().unwrap();
            let mut statement = connection
                .prepare(
                    "SELECT schema_version, bifrost_compatibility FROM catalog_packs
                     ORDER BY schema_version",
                )
                .unwrap();
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert_eq!(
            persisted_shapes,
            [(7, Some(">=0.8.0, <1.0.0".to_owned())), (8, None)]
        );
        drop(catalog);

        let reopened = SemanticPackCatalog::open(
            &root_path,
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        let reopened_candidates = reopened.candidates(&query("9.0.0", "21.0.2")).unwrap();
        assert_eq!(reopened_candidates.len(), 1, "{reopened_candidates:?}");
        assert_eq!(
            reopened_candidates[0].manifest_digest(),
            native.manifest.content_sha256.as_str()
        );
    }
}

#[cfg(test)]
pub(crate) mod generated_sharing_tests {
    use super::*;

    use rusqlite::params;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOpenMode;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::artifact::CompiledSemanticModelPack;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::DurablePackSource;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::DurablePackSourceKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::GeneratedProductionKey;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SHARD_VALIDATION_VERSION;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

    pub(crate) fn generated_fixture(
        version: &str,
    ) -> (CompiledSemanticModelPack, GeneratedProductionKey) {
        generated_fixture_with(version, version, "1.0.0", "complete", None)
    }

    /// A generated `cache.fixture` production at pack `version` whose input
    /// digest is the SHA-256 of `input`, made by `cache-test` at
    /// `producer_version`. Its selector names package `cache:fixture`, at
    /// `package_version` when one is given.
    pub(crate) fn generated_fixture_with(
        version: &str,
        input: &str,
        producer_version: &str,
        completeness: &str,
        package_version: Option<&str>,
    ) -> (CompiledSemanticModelPack, GeneratedProductionKey) {
        let mut package = serde_json::json!({"name": "cache:fixture"});
        if let Some(package_version) = package_version {
            package["version"] = package_version.into();
        }
        let source = serde_json::json!({
            "schema_version": SEMANTIC_MODEL_SCHEMA_VERSION,
            "pack_id": "cache.fixture", "version": version,
            "producer": {"name": "cache-test", "version": producer_version},
            "language": "java", "ecosystem": "maven",
            "compatibility": {"toolchains": []},
            "provenance": {"source": "cache-test"},
            "license": "Apache-2.0", "completeness": completeness,
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{
                "id": "types", "activation": [{"package": package}],
                "payload": {"kind": "declaration_facts", "types": [{
                    "id": "type.example", "name": "cache.Example",
                    "type_kind": "class", "visibility": "public",
                    "locator": {"kind": "artifact", "path": "cache/Example.class", "symbol": "cache.Example"}
                }]}
            }]
        });
        let pack = brokk_bifrost_analysis::analyzer::semantic_model::compiler::compile_source(
            brokk_bifrost_analysis::analyzer::semantic_model::source::SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &brokk_bifrost_analysis::analyzer::semantic_model::compiler::CompilerOptions::default(),
        )
        .unwrap();
        let validated = brokk_bifrost_semantic::analyzer::semantic_model::catalog::validate_pack(
            &pack,
            &DecodeLimits::default(),
        )
        .unwrap();
        let mut authored = brokk_bifrost_semantic::analyzer::semantic_model::artifact::authored_pack_from_compiled_shard(&validated.shards[0].decoded);
        authored.producer = authored.producer.with_dependency_revision();
        let key = GeneratedProductionKey::new(
            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                &brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(input.as_bytes()),
            ),
            &authored.producer.name,
            &authored.producer.version,
            pack.manifest.schema_version,
        )
        .unwrap();
        authored.extraction = Some(brokk_bifrost_semantic::analyzer::semantic_model::ArtifactExtraction::from_verified_slots(
            brokk_bifrost_semantic::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &input_slots()));
        for shard in &mut authored.shards {
            for selector in &mut shard.activation {
                selector.production_input_digest = Some(key.input_digest().to_owned());
            }
        }
        let pack =
            brokk_bifrost_semantic::analyzer::semantic_model::compiler::compile_generated_pack(
                &authored,
                &Default::default(),
            )
            .unwrap();
        (pack, key)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: verified shared SQL rows prevented regenerations from repairing damaged objects"
    )]
    fn local_regeneration_republishes_damaged_shared_productions() {
        for damage in ["manifest", "shard-row", "shard-file"] {
            let root = tempfile::tempdir().unwrap();
            let shared_root = root.path().join("host");
            let mut local = SemanticPackCatalog::open(
                &root.path().join("local"),
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            local.shared_generated_root = Some(shared_root.clone());
            let (pack, key) = generated_fixture("1.5.0");
            local
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            let shared = local.shared_generated_catalog().unwrap();
            if damage == "shard-row" {
                shared
                    .connection
                    .lock()
                    .unwrap()
                    .execute(
                        "DELETE FROM catalog_pack_shards WHERE manifest_digest=?1",
                        [&pack.manifest.content_sha256],
                    )
                    .unwrap();
            } else {
                let digest = if damage == "manifest" {
                    crate::analyzer::semantic_model::artifact::content_digest(&pack.manifest_bytes)
                } else {
                    pack.shards[0].descriptor.stored_sha256.clone()
                };
                std::fs::remove_file(shared.root().join(storage::relative_object_path(&digest)))
                    .unwrap();
            }
            if damage != "shard-file" {
                assert!(shared.generated_production(&key).unwrap().is_none());
                // Normal retention must use the same eligibility as lookup.
                assert!(local.generated_production(&key).unwrap().is_some());
                shared
                    .read_validated_publication(&pack.manifest.content_sha256)
                    .unwrap();
            }
            // A physical shard loss need not have been observed by shared lookup.
            // Explicit local installation must republish even with verified rows.
            local
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            let mut fresh = SemanticPackCatalog::open(
                &root.path().join("fresh"),
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            fresh.shared_generated_root = Some(shared_root);
            assert!(fresh.generated_production(&key).unwrap().is_some());
            fresh
                .read_validated_publication(&pack.manifest.content_sha256)
                .unwrap();
        }
    }

    fn generated_candidate(
        pack: &CompiledSemanticModelPack,
        key: &GeneratedProductionKey,
        ordinal: usize,
    ) -> CatalogCandidate {
        CatalogCandidate {
            manifest_digest: pack.manifest.content_sha256.clone(),
            shard_id: pack.shards[ordinal].descriptor.shard_id.clone(),
            descriptor: pack.shards[ordinal].descriptor.clone(),
            completeness: pack.manifest.completeness,
            source_kind: CatalogPackSourceKind::Generated,
            source_id: key.source_id(),
            location: CatalogCandidateLocation::Durable,
            origin: crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: optional shared lookup failure blocked local generation"
    )]
    fn shared_lookup_failure_is_a_miss_but_workspace_write_failure_is_not() {
        let source = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) = generated_fixture("1.9.2");
        source
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let identity = "e".repeat(64);
        source
            .install_generated_source_identity(&identity, &key)
            .unwrap();
        let mut target = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        target.shared_generated_root = Some(source.root().to_path_buf());
        target.shared_generated_catalog().unwrap();
        let path = source.root().join(storage::relative_object_path(
            &crate::analyzer::semantic_model::artifact::content_digest(&pack.manifest_bytes),
        ));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(target.generated_production(&key).unwrap().is_none());
        assert!(
            target
                .generated_production_by_source_identity(
                    &identity,
                    &pack.manifest.producer,
                    pack.manifest.schema_version
                )
                .unwrap()
                .is_none()
        );
        target
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        assert!(target.generated_production(&key).unwrap().is_some());
        target
            .read_validated_publication(&pack.manifest.content_sha256)
            .unwrap();
        assert_eq!(source.accounting().unwrap().quarantined_pack_count, 0);
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, &pack.manifest_bytes).unwrap();
        let empty = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let mut readonly = SemanticPackCatalog::open(
            empty.root(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        readonly.shared_generated_root = Some(source.root().to_path_buf());
        assert!(matches!(
            readonly.generated_production(&key),
            Err(CatalogError::ReadOnly)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: later manifest corruption hid confirmed warm generated shard loss from regeneration"
    )]
    fn warm_generated_loss_precedes_unbound_manifest_failure() {
        for oversized in [false, true] {
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let (pack, key) = generated_fixture("1.9.1");
            catalog
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            assert!(catalog.generated_production(&key).unwrap().is_some());
            let candidate = generated_candidate(&pack, &key, 0);
            let path = catalog.root().join(storage::relative_object_path(
                &candidate.descriptor.stored_sha256,
            ));
            if oversized {
                let mut bytes = pack.shards[0].bytes.clone();
                bytes.push(0);
                std::fs::write(&path, bytes).unwrap();
            } else {
                std::fs::remove_file(&path).unwrap();
            }
            assert!(matches!(
                catalog.load_decoded_for_test(&candidate),
                Err(CatalogMiss::RetryableLoad { .. })
            ));
            let manifest_path = catalog.root().join(storage::relative_object_path(
                &crate::analyzer::semantic_model::artifact::content_digest(&pack.manifest_bytes),
            ));
            let mut bytes = pack.manifest_bytes.clone();
            bytes[0] ^= 1;
            std::fs::write(&manifest_path, bytes).unwrap();
            let before = catalog.object_read_count();
            assert!(catalog.generated_production(&key).unwrap().is_none());
            assert_eq!(
                catalog.object_read_count(),
                before,
                "known loss is checked without reading an unbound manifest"
            );
            assert_eq!(catalog.accounting().unwrap().quarantined_pack_count, 0);
            assert_eq!(
                catalog
                    .missing_generated_objects
                    .lock()
                    .unwrap()
                    .get(&pack.manifest.content_sha256),
                Some(&GeneratedRecoveryState::RegenerationRequired)
            );
            catalog
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            assert!(catalog.generated_production(&key).unwrap().is_some());
            catalog
                .read_validated_publication(&pack.manifest.content_sha256)
                .unwrap();
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: marked generated lookup hid inconsistent shard metadata as a regeneration miss"
    )]
    fn marked_lookup_preserves_inconsistent_shard_metadata_error() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) = generated_fixture("1.9.0");
        catalog
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let candidate = generated_candidate(&pack, &key, 0);
        let shard = &pack.shards[0];
        let path = catalog.root().join(storage::relative_object_path(
            &shard.descriptor.stored_sha256,
        ));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            catalog.load(&candidate),
            Err(CatalogMiss::RetryableLoad { .. })
        ));
        std::fs::write(&path, &shard.bytes).unwrap();
        catalog.connection.lock().unwrap().execute(
            "UPDATE catalog_pack_shards SET stored_digest=(SELECT manifest_object_digest FROM catalog_packs WHERE manifest_digest=?1)
             WHERE manifest_digest=?1 AND shard_id=?2",
            params![pack.manifest.content_sha256, shard.descriptor.shard_id],
        ).unwrap();
        let error = catalog.generated_production(&key).unwrap_err();
        assert!(matches!(error, CatalogError::Integrity(_)), "{error:?}");
        assert_eq!(
            catalog
                .missing_generated_objects
                .lock()
                .unwrap()
                .get(&pack.manifest.content_sha256),
            Some(&GeneratedRecoveryState::PendingVerification(Some(0)))
        );
        catalog.connection.lock().unwrap().execute(
            "UPDATE catalog_pack_shards SET stored_digest=?3 WHERE manifest_digest=?1 AND shard_id=?2",
            params![pack.manifest.content_sha256, shard.descriptor.shard_id, shard.descriptor.stored_sha256],
        ).unwrap();
        assert!(catalog.generated_production(&key).unwrap().is_some());
        assert_eq!(catalog.accounting().unwrap().quarantined_pack_count, 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: unknown Integrity during recovery became a sticky regeneration verdict"
    )]
    fn unknown_recovery_integrity_retries_without_install_or_reopen() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) = generated_fixture("1.8.0");
        catalog
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let candidate = generated_candidate(&pack, &key, 0);
        let path = catalog.root().join(storage::relative_object_path(
            &pack.shards[0].descriptor.stored_sha256,
        ));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            catalog.load(&candidate),
            Err(CatalogMiss::RetryableLoad { .. })
        ));
        std::fs::create_dir(&path).unwrap();
        let error = catalog.generated_production(&key).unwrap_err();
        assert!(matches!(&error, CatalogError::Integrity(_)), "{error:?}");
        assert!(
            error.to_string().contains("not a regular file"),
            "{error:?}"
        );
        assert_eq!(
            catalog
                .missing_generated_objects
                .lock()
                .unwrap()
                .get(&pack.manifest.content_sha256),
            Some(&GeneratedRecoveryState::PendingVerification(Some(0)))
        );
        let context = CatalogActivationLoadContext::default();
        let before = catalog.object_read_count();
        for _ in 0..3 {
            assert!(matches!(catalog.load_for_activation(&candidate, &context),
                Err(CatalogMiss::RetryableLoad { source }) if matches!(&*source, CatalogError::Integrity(_))));
        }
        assert_eq!(
            catalog.object_read_count() - before,
            0,
            "implicated nonregular object refuses before full publication reads"
        );
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, &pack.shards[0].bytes).unwrap();
        assert!(catalog.generated_production(&key).unwrap().is_some());
        catalog.load(&candidate).unwrap();
        assert!(
            !catalog
                .missing_generated_objects
                .lock()
                .unwrap()
                .contains_key(&pack.manifest.content_sha256)
        );
        assert_eq!(catalog.accounting().unwrap().quarantined_pack_count, 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: candidate selector errors undid successful full-publication recovery"
    )]
    fn candidate_error_does_not_change_recovered_publication() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) = generated_fixture("1.7.0");
        catalog
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let candidate = generated_candidate(&pack, &key, 0);
        let path = catalog.root().join(storage::relative_object_path(
            &pack.shards[0].descriptor.stored_sha256,
        ));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            catalog.load(&candidate),
            Err(CatalogMiss::RetryableLoad { .. })
        ));
        std::fs::write(&path, &pack.shards[0].bytes).unwrap();
        let original: Vec<u8> = catalog
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT selector_json FROM catalog_selectors WHERE manifest_digest=?1 LIMIT 1",
                [&pack.manifest.content_sha256],
                |row| row.get(0),
            )
            .unwrap();
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE catalog_selectors SET selector_json=?1 WHERE manifest_digest=?2",
                params![b"invalid JSON".as_slice(), pack.manifest.content_sha256],
            )
            .unwrap();
        let context = CatalogActivationLoadContext::default();
        assert!(matches!(catalog.load_for_activation(&candidate, &context),
            Err(CatalogMiss::RetryableLoad { source }) if matches!(&*source, CatalogError::Integrity(_))));
        assert!(
            !catalog
                .missing_generated_objects
                .lock()
                .unwrap()
                .contains_key(&pack.manifest.content_sha256)
        );
        assert!(context.recovery_refusals.borrow().is_empty());
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE catalog_selectors SET selector_json=?1 WHERE manifest_digest=?2",
                params![original, pack.manifest.content_sha256],
            )
            .unwrap();
        catalog.load_for_activation(&candidate, &context).unwrap();
        assert!(catalog.generated_production(&key).unwrap().is_some());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: full recovery retained unbounded stored bytes and repeated retryable refusal prefixes"
    )]
    fn recovery_stored_budget_refusal_remains_retryable() {
        use crate::analyzer::semantic_model::artifact::{
            ArtifactEncoding, ArtifactError, canonical_json, content_digest, decode_shard,
            manifest_content_digest, manifest_semantic_digest,
        };
        use std::io::Write;
        let (base, key) = generated_fixture("1.6.0");
        let validated = validate_pack(&base, &DecodeLimits::default()).unwrap();
        let authored = crate::analyzer::semantic_model::artifact::authored_pack_from_compiled_shard(
            &validated.shards[0].decoded,
        );
        let mut value = serde_json::to_value(authored).unwrap();
        let template = value["shards"][0].clone();
        value["shards"] = serde_json::Value::Array(
            (0..3)
                .map(|ordinal| {
                    let mut shard = template.clone();
                    shard["id"] = format!("types-{ordinal}").into();
                    shard["payload"]["types"][0]["id"] = format!("type.example.{ordinal}").into();
                    shard["payload"]["types"][0]["name"] = format!("cache.Example{ordinal}").into();
                    shard["payload"]["types"][0]["locator"]["path"] =
                        format!("cache/Example{ordinal}.class").into();
                    shard
                })
                .collect(),
        );
        let mut authored: crate::analyzer::semantic_model::model::AuthoredSemanticModelPack =
            serde_json::from_value(value).unwrap();
        authored.extraction = base.manifest.extraction.clone();
        let mut pack = crate::analyzer::semantic_model::compiler::compile_generated_pack(
            &authored,
            &Default::default(),
        )
        .unwrap();
        let mut raw_total = 0;
        for (ordinal, shard) in pack.shards.iter_mut().enumerate() {
            let decoded =
                decode_shard(&shard.descriptor, &shard.bytes, &DecodeLimits::default()).unwrap();
            let raw = canonical_json(&decoded).unwrap();
            raw_total += raw.len() as u64;
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::none());
            encoder.write_all(&raw).unwrap();
            shard.bytes = encoder.finish().unwrap();
            shard.descriptor.encoding = ArtifactEncoding::Deflate;
            shard.descriptor.stored_size = shard.bytes.len() as u64;
            shard.descriptor.stored_sha256 = content_digest(&shard.bytes);
            assert!(shard.descriptor.stored_size > shard.descriptor.raw_size);
            pack.manifest.shards[ordinal] = shard.descriptor.clone();
        }
        pack.manifest.semantic_sha256 = manifest_semantic_digest(&pack.manifest).unwrap();
        pack.manifest.content_sha256 = manifest_content_digest(&pack.manifest).unwrap();
        pack.manifest_bytes = canonical_json(&pack.manifest).unwrap();
        let root = tempfile::tempdir().unwrap();
        let source = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        source
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let options = CatalogOptions {
            decode_limits: DecodeLimits {
                max_total_raw_bytes: raw_total,
                ..DecodeLimits::default()
            },
        };
        let limited =
            SemanticPackCatalog::open(root.path(), CatalogOpenMode::ReadWrite, options.clone())
                .unwrap();
        limited.missing_generated_objects.lock().unwrap().insert(
            pack.manifest.content_sha256.clone(),
            GeneratedRecoveryState::PendingVerification(None),
        );
        let before = limited.object_read_count();
        assert!(matches!(
            limited.generated_production(&key),
            Err(CatalogError::Decode(ArtifactError::LimitExceeded(
                "total stored byte limit"
            )))
        ));
        assert_eq!(
            limited.object_read_count() - before,
            1,
            "manifest alone proves the cumulative refusal before shard IO"
        );
        assert_eq!(
            limited
                .missing_generated_objects
                .lock()
                .unwrap()
                .get(&pack.manifest.content_sha256),
            Some(&GeneratedRecoveryState::PendingVerification(None))
        );
        assert_eq!(
            limited
                .connection
                .lock()
                .unwrap()
                .query_row(
                    "SELECT state FROM catalog_packs WHERE manifest_digest=?1",
                    [&pack.manifest.content_sha256],
                    |row| row.get::<_, String>(0),
                )
                .unwrap(),
            "verified"
        );
        let context = CatalogActivationLoadContext::default();
        let before = limited.object_read_count();
        for ordinal in 0..pack.shards.len() {
            assert!(
                matches!(limited.load_for_activation(&generated_candidate(&pack, &key, ordinal), &context),
                Err(CatalogMiss::RetryableLoad { source }) if matches!(&*source, CatalogError::Decode(ArtifactError::LimitExceeded("total stored byte limit"))))
            );
        }
        assert_eq!(
            limited.object_read_count() - before,
            1,
            "one manifest read per refused activation, no shard IO"
        );
        let before = limited.object_read_count();
        assert!(
            limited
                .load_for_activation(
                    &generated_candidate(&pack, &key, 0),
                    &CatalogActivationLoadContext::default()
                )
                .is_err()
        );
        assert_eq!(
            limited.object_read_count() - before,
            1,
            "next activation retries the manifest budget proof"
        );
        std::thread::scope(|scope| {
            let (observed_tx, observed_rx) = std::sync::mpsc::sync_channel(0);
            let (installed_tx, installed_rx) = std::sync::mpsc::sync_channel(0);
            let limited = &limited;
            let pack = &pack;
            let delayed = scope.spawn(move || {
                assert_eq!(
                    limited
                        .missing_generated_objects
                        .lock()
                        .unwrap()
                        .get(&pack.manifest.content_sha256),
                    Some(&GeneratedRecoveryState::PendingVerification(None))
                );
                observed_tx.send(()).unwrap();
                installed_rx.recv().unwrap();
                let before = limited.object_read_count();
                limited
                    .check_generated_recovery(&pack.manifest.content_sha256, || {
                        limited
                            .read_validated_publication(&pack.manifest.content_sha256)
                            .map(|_| ())
                    })
                    .unwrap();
                assert_eq!(
                    limited.object_read_count(),
                    before,
                    "installation's cleared marker skips delayed full recovery"
                );
            });
            observed_rx.recv().unwrap();
            limited
                .install_generated(&key, pack, &input_slots())
                .unwrap();
            installed_tx.send(()).unwrap();
            delayed.join().unwrap();
        });
        assert!(limited.generated_production(&key).unwrap().is_some());
        assert!(
            !limited
                .missing_generated_objects
                .lock()
                .unwrap()
                .contains_key(&pack.manifest.content_sha256)
        );
        let release_source = DurablePackSource {
            kind: DurablePackSourceKind::Installed,
            source_id: "verified-budget-release".into(),
        };
        let extraction = PackExtractionAccounting {
            reject_count: 0,
            suppressed_reject_count: 0,
            error_reject_count: 0,
            gaps: Vec::new(),
            source_entries: Vec::new(),
        };
        let release = AcquisitionReceiptRelease {
            repository: "test/recovery-release".into(),
            tag: "v1".into(),
            archive_name: "fixture.zip".into(),
            archive_digest: "d".repeat(64),
            bundle_schema_version: 1,
            bundle_generator_name: pack.manifest.producer.name.clone(),
            bundle_generator_version: pack.manifest.producer.version.clone(),
            semantic_schema_version: pack.manifest.schema_version,
            generated_cache_version: GENERATED_PRODUCTION_CACHE_VERSION,
            client_epoch: 1,
        };
        limited
            .install_release_generated(&key, &pack, &release_source, &extraction, &input_slots())
            .unwrap();
        for legacy in [false, true] {
            let path = limited.root().join(storage::relative_object_path(
                &pack.shards[0].descriptor.stored_sha256,
            ));
            std::fs::remove_file(&path).unwrap();
            assert!(
                limited
                    .load_decoded_for_test(&generated_candidate(&pack, &key, 0))
                    .is_err()
            );
            std::fs::write(&path, &pack.shards[0].bytes).unwrap();
            assert_eq!(
                limited
                    .missing_generated_objects
                    .lock()
                    .unwrap()
                    .get(&pack.manifest.content_sha256),
                Some(&GeneratedRecoveryState::PendingVerification(Some(0)))
            );
            let result = if legacy {
                limited.install_legacy_release_generated_for_receipt(
                    &release,
                    &key,
                    &pack,
                    &release_source,
                    &extraction,
                )
            } else {
                limited.install_release_generated_for_receipt(
                    &release,
                    &key,
                    &pack,
                    &release_source,
                    &extraction,
                    &input_slots(),
                )
            }
            .unwrap();
            assert_eq!(result.1.len(), 2);
            assert!(
                !limited
                    .missing_generated_objects
                    .lock()
                    .unwrap()
                    .contains_key(&pack.manifest.content_sha256)
            );
            assert!(
                limited.generated_production(&key).unwrap().is_some(),
                "verified release clears recovery despite stored>raw cap"
            );
        }
        let identity = "c".repeat(64);
        source
            .install_generated_source_identity(&identity, &key)
            .unwrap();
        let mut target = SemanticPackCatalog::open_ephemeral(options).unwrap();
        let production = source.generated_production(&key).unwrap().unwrap();
        assert!(matches!(
            target.copy_generated_from(&source, &production),
            Err(CatalogError::Decode(ArtifactError::LimitExceeded(
                "total stored byte limit"
            )))
        ));
        target.shared_generated_root = Some(source.root().to_path_buf());
        assert!(target.generated_production(&key).unwrap().is_none());
        assert!(
            target
                .generated_production_by_source_identity(
                    &identity,
                    &pack.manifest.producer,
                    pack.manifest.schema_version
                )
                .unwrap()
                .is_none()
        );
        // The same budget may be refused while checking a previously marked
        // shared publication, before the import reaches its byte transfer.
        target
            .shared_generated_catalog()
            .unwrap()
            .missing_generated_objects
            .lock()
            .unwrap()
            .insert(
                pack.manifest.content_sha256.clone(),
                GeneratedRecoveryState::PendingVerification(None),
            );
        assert!(target.generated_production(&key).unwrap().is_none());
        assert!(
            target
                .generated_production_by_source_identity(
                    &identity,
                    &pack.manifest.producer,
                    pack.manifest.schema_version
                )
                .unwrap()
                .is_none()
        );
        target
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        assert!(target.generated_production(&key).unwrap().is_some());
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            // Linux fsuid is per-thread. Temporarily drop root's file-access
            // identity so a real late PermissionDenied is effective in root
            // containers too; the guard restores it even on test panic.
            struct RestoreFsuid(libc::uid_t);
            impl Drop for RestoreFsuid {
                fn drop(&mut self) {
                    let previous = unsafe { libc::setfsuid(self.0) };
                    assert_eq!(
                        unsafe { libc::setfsuid(u32::MAX) } as libc::uid_t,
                        self.0,
                        "failed to restore filesystem uid from {previous}"
                    );
                }
            }
            std::fs::set_permissions(source.root(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            for shard in &pack.shards {
                let path = source.root().join(storage::relative_object_path(
                    &shard.descriptor.stored_sha256,
                ));
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            let manifest_path = source.root().join(storage::relative_object_path(
                &crate::analyzer::semantic_model::artifact::content_digest(&pack.manifest_bytes),
            ));
            std::fs::set_permissions(manifest_path, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            let last = &pack.shards[2];
            let path = source.root().join(storage::relative_object_path(
                &last.descriptor.stored_sha256,
            ));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let restore_fsuid = if unsafe { libc::geteuid() } == 0 {
                let original = unsafe { libc::setfsuid(u32::MAX) } as libc::uid_t;
                let guard = RestoreFsuid(original);
                assert_eq!(unsafe { libc::setfsuid(65534) } as libc::uid_t, original);
                assert_eq!(unsafe { libc::setfsuid(u32::MAX) }, 65534);
                Some(guard)
            } else {
                None
            };
            source.missing_generated_objects.lock().unwrap().insert(
                pack.manifest.content_sha256.clone(),
                GeneratedRecoveryState::PendingVerification(None),
            );
            let context = CatalogActivationLoadContext::default();
            let before = source.object_read_count();
            for ordinal in 0..pack.shards.len() {
                assert!(
                    matches!(source.load_for_activation(&generated_candidate(&pack, &key, ordinal), &context),
                    Err(CatalogMiss::RetryableLoad { source }) if matches!(&*source,
                        CatalogError::Io { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied))
                );
            }
            assert_eq!(
                source.object_read_count() - before,
                4,
                "one prefix ending at the late I/O refusal per activation"
            );
            assert_eq!(
                source
                    .missing_generated_objects
                    .lock()
                    .unwrap()
                    .get(&pack.manifest.content_sha256),
                Some(&GeneratedRecoveryState::PendingVerification(None))
            );
            let before = source.object_read_count();
            assert!(
                source
                    .load_for_activation(
                        &generated_candidate(&pack, &key, 0),
                        &CatalogActivationLoadContext::default()
                    )
                    .is_err()
            );
            assert_eq!(
                source.object_read_count() - before,
                4,
                "a new activation retries I/O"
            );
            drop(restore_fsuid);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            source
                .load_for_activation(
                    &generated_candidate(&pack, &key, 0),
                    &CatalogActivationLoadContext::default(),
                )
                .unwrap();
            assert_eq!(source.accounting().unwrap().quarantined_pack_count, 0);
        }
    }

    pub(crate) fn input_slots()
    -> Vec<brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact> {
        use brokk_bifrost_semantic::analyzer::semantic_model::{
            ExternalArtifactKind, dependency::DependencyArtifactRole, runtime::VerifiedRawArtifact,
        };
        vec![
            VerifiedRawArtifact::from_sha256(
                DependencyArtifactRole::Binary,
                ExternalArtifactKind::JavaClassJar,
                &"a".repeat(64),
            ),
            VerifiedRawArtifact::from_sha256(
                DependencyArtifactRole::Sources,
                ExternalArtifactKind::JavaSourceJar,
                &"b".repeat(64),
            ),
        ]
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: candidates for one damaged pack repeated a complete prefix read quadratically"
    )]
    fn marked_candidates_share_one_known_negative_full_check() {
        for damage in ["missing", "oversized"] {
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let (base, key) = generated_fixture("1.4.0");
            let validated = validate_pack(&base, &DecodeLimits::default()).unwrap();
            let authored =
                crate::analyzer::semantic_model::artifact::authored_pack_from_compiled_shard(
                    &validated.shards[0].decoded,
                );
            let mut value = serde_json::to_value(authored).unwrap();
            let template = value["shards"][0].clone();
            value["shards"] = serde_json::Value::Array(
                (0..8)
                    .map(|ordinal| {
                        let mut shard = template.clone();
                        shard["id"] = format!("types-{ordinal}").into();
                        shard["payload"]["types"][0]["id"] =
                            format!("type.example.{ordinal}").into();
                        shard["payload"]["types"][0]["name"] =
                            format!("cache.Example{ordinal}").into();
                        shard["payload"]["types"][0]["locator"]["path"] =
                            format!("cache/Example{ordinal}.class").into();
                        shard
                    })
                    .collect(),
            );
            let mut authored: crate::analyzer::semantic_model::model::AuthoredSemanticModelPack =
                serde_json::from_value(value).unwrap();
            authored.extraction = base.manifest.extraction.clone();
            let pack = crate::analyzer::semantic_model::compiler::compile_generated_pack(
                &authored,
                &Default::default(),
            )
            .unwrap();
            catalog
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            let candidates = pack
                .shards
                .iter()
                .map(|shard| CatalogCandidate {
                    manifest_digest: pack.manifest.content_sha256.clone(),
                    shard_id: shard.descriptor.shard_id.clone(),
                    descriptor: shard.descriptor.clone(),
                    completeness: pack.manifest.completeness,
                    source_kind: CatalogPackSourceKind::Generated,
                    source_id: key.source_id(),
                    location: CatalogCandidateLocation::Durable,
                    origin: crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated,
                })
                .collect::<Vec<_>>();
            let middle = candidates.len() / 2;
            let path = catalog.root().join(storage::relative_object_path(
                &candidates[middle].descriptor.stored_sha256,
            ));
            if damage == "missing" {
                std::fs::remove_file(&path).unwrap();
            } else {
                let mut bytes = std::fs::read(&path).unwrap();
                bytes.push(0);
                std::fs::write(&path, bytes).unwrap();
            }
            assert!(matches!(
                catalog.load_decoded_for_test(&candidates[middle]),
                Err(CatalogMiss::RetryableLoad { .. })
            ));
            let before = catalog.object_read_count();
            for candidate in &candidates {
                assert!(catalog.load(candidate).is_err());
            }
            assert!(
                catalog.object_read_count() - before <= 1 + middle as u64 + 1,
                "at most one manifest plus the prefix ending at the failed object"
            );
            let after = catalog.object_read_count();
            for _ in 0..candidates.len() {
                assert!(catalog.generated_production(&key).unwrap().is_none());
            }
            assert_eq!(catalog.object_read_count(), after);
            assert_eq!(
                catalog
                    .missing_generated_objects
                    .lock()
                    .unwrap()
                    .get(&pack.manifest.content_sha256),
                Some(&GeneratedRecoveryState::RegenerationRequired)
            );
            catalog
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            assert!(
                !catalog
                    .missing_generated_objects
                    .lock()
                    .unwrap()
                    .contains_key(&pack.manifest.content_sha256)
            );
            assert!(catalog.generated_production(&key).unwrap().is_some());
            assert_eq!(catalog.accounting().unwrap().quarantined_pack_count, 0);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: a delayed failed full check could re-mark a successful same-handle installation"
    )]
    fn failed_recovery_check_serializes_with_install_clear() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) = generated_fixture("1.4.0");
        catalog
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let digest = &pack.manifest.content_sha256;
        let path = catalog.root().join(storage::relative_object_path(
            &pack.shards[0].descriptor.stored_sha256,
        ));
        std::fs::remove_file(path).unwrap();
        catalog.missing_generated_objects.lock().unwrap().insert(
            digest.clone(),
            GeneratedRecoveryState::PendingVerification(None),
        );
        let observed = std::sync::Barrier::new(2);
        let release = std::sync::Barrier::new(2);
        let install_started = std::sync::Barrier::new(2);
        let excluded = std::thread::scope(|scope| {
            let probe = scope.spawn(|| {
                catalog.check_generated_recovery(digest, || {
                    let failed = catalog.read_validated_publication(digest);
                    assert!(failed.is_err());
                    observed.wait();
                    release.wait();
                    failed.map(|_| ())
                })
            });
            observed.wait();
            let excluded = matches!(
                catalog.rejected_manifests.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            );
            let install = scope.spawn(|| {
                install_started.wait();
                catalog.install_generated(&key, &pack, &input_slots())
            });
            install_started.wait();
            release.wait();
            assert!(probe.join().unwrap().is_err());
            install.join().unwrap().unwrap();
            excluded
        });
        assert!(
            excluded,
            "marked check must exclude install before publishing its state"
        );
        assert!(
            !catalog
                .missing_generated_objects
                .lock()
                .unwrap()
                .contains_key(digest)
        );
        assert!(catalog.generated_production(&key).unwrap().is_some());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: external file restoration could not release a process-local generated miss"
    )]
    fn complete_verified_load_releases_marker_but_memo_only_hit_does_not() {
        let writer = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) = generated_fixture("1.4.0");
        writer
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let reader = SemanticPackCatalog::open(
            writer.root(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        let candidate = CatalogCandidate {
            manifest_digest: pack.manifest.content_sha256.clone(),
            shard_id: pack.shards[0].descriptor.shard_id.clone(),
            descriptor: pack.shards[0].descriptor.clone(),
            completeness: pack.manifest.completeness,
            source_kind: CatalogPackSourceKind::Generated,
            source_id: key.source_id(),
            location: CatalogCandidateLocation::Durable,
            origin: crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated,
        };
        reader.load_metadata_only_for_test(&candidate).unwrap();
        let path = writer.root().join(storage::relative_object_path(
            &candidate.descriptor.stored_sha256,
        ));
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            reader.load_decoded_for_test(&candidate),
            Err(CatalogMiss::RetryableLoad { .. })
        ));
        let epoch = semantic_mutation_epoch(&reader.connection.lock().unwrap()).unwrap();
        assert_eq!(
            reader
                .missing_generated_objects
                .lock()
                .unwrap()
                .get(&candidate.manifest_digest),
            Some(&GeneratedRecoveryState::PendingVerification(Some(0)))
        );
        std::fs::write(&path, &bytes).unwrap();
        let reads = reader.object_read_count();
        reader.load_metadata_only_for_test(&candidate).unwrap();
        assert_eq!(reader.object_read_count(), reads);
        assert!(
            reader
                .missing_generated_objects
                .lock()
                .unwrap()
                .contains_key(&candidate.manifest_digest)
        );
        reader.load(&candidate).unwrap();
        assert!(reader.object_read_count() >= reads + 1 + pack.shards.len() as u64);
        assert!(reader.generated_production(&key).unwrap().is_some());
        assert_eq!(
            semantic_mutation_epoch(&reader.connection.lock().unwrap()).unwrap(),
            epoch
        );
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            reader.load_decoded_for_test(&candidate),
            Err(CatalogMiss::RetryableLoad { .. })
        ));
        let (other, other_key) = generated_fixture("2.0.0");
        writer
            .install_generated(&other_key, &other, &input_slots())
            .unwrap();
        assert!(
            reader.generated_production(&key).unwrap().is_none(),
            "an unrelated write cannot prove recovery"
        );
        assert!(
            reader
                .missing_generated_objects
                .lock()
                .unwrap()
                .contains_key(&candidate.manifest_digest)
        );
        let epoch_after_other =
            semantic_mutation_epoch(&reader.connection.lock().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        let reads = reader.object_read_count();
        assert!(reader.generated_production(&key).unwrap().is_none());
        assert_eq!(reader.object_read_count(), reads);
        assert_eq!(
            reader
                .missing_generated_objects
                .lock()
                .unwrap()
                .get(&candidate.manifest_digest),
            Some(&GeneratedRecoveryState::RegenerationRequired)
        );
        let reopened = SemanticPackCatalog::open(
            writer.root(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        assert!(reopened.generated_production(&key).unwrap().is_some());
        assert_eq!(
            semantic_mutation_epoch(&reader.connection.lock().unwrap()).unwrap(),
            epoch_after_other
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: exact retry after file repair and SQL rollback left another handle caching a generated miss"
    )]
    fn exact_retry_after_rolled_back_repair_is_reusable_after_reopen() {
        let writer = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) = generated_fixture("1.4.0");
        writer
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let reader = SemanticPackCatalog::open(
            writer.root(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        let candidate = CatalogCandidate {
            manifest_digest: pack.manifest.content_sha256.clone(),
            shard_id: pack.shards[0].descriptor.shard_id.clone(),
            descriptor: pack.shards[0].descriptor.clone(),
            completeness: pack.manifest.completeness,
            source_kind: CatalogPackSourceKind::Generated,
            source_id: key.source_id(),
            location: CatalogCandidateLocation::Durable,
            origin: crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated,
        };
        let path = writer.root().join(storage::relative_object_path(
            &candidate.descriptor.stored_sha256,
        ));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            reader.load(&candidate),
            Err(CatalogMiss::RetryableLoad { .. })
        ));
        assert!(reader.generated_production(&key).unwrap().is_none());
        let before = semantic_mutation_epoch(&reader.connection.lock().unwrap()).unwrap();
        writer.connection.lock().unwrap().execute_batch("CREATE TRIGGER fail_install_publication BEFORE DELETE ON catalog_install_object_reservations BEGIN SELECT RAISE(ABORT,'injected install rollback'); END;").unwrap();
        assert!(
            writer
                .install_generated(&key, &pack, &input_slots())
                .is_err()
        );
        assert!(
            path.is_file(),
            "physical repair precedes the failed SQL publication"
        );
        assert_eq!(
            semantic_mutation_epoch(&reader.connection.lock().unwrap()).unwrap(),
            before
        );
        assert!(
            reader
                .missing_generated_objects
                .lock()
                .unwrap()
                .contains_key(&candidate.manifest_digest)
        );
        writer
            .connection
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_install_publication")
            .unwrap();
        let retry = writer
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        assert_eq!(retry.install.inserted_objects, 0);
        assert!(reader.generated_production(&key).unwrap().is_none());
        let reopened = SemanticPackCatalog::open(
            writer.root(),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
        .unwrap();
        assert!(reopened.generated_production(&key).unwrap().is_some());
        reopened.load(&candidate).unwrap();
        assert_eq!(reader.accounting().unwrap().quarantined_pack_count, 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: delayed local rejection after quarantine hid a concurrent same-handle reinstall"
    )]
    fn quarantine_and_reinstall_publish_one_local_verdict() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let pack = super::native_compatibility_catalog_tests::compiled_pack(8);
        let source = DurablePackSource {
            kind: DurablePackSourceKind::Installed,
            source_id: "quarantine-race".into(),
        };
        catalog.install(&pack, &source).unwrap();
        let error = CatalogError::artifact(
            crate::analyzer::semantic_model::artifact::ArtifactError::DigestMismatch(
                "race fixture",
            ),
        );
        let CatalogError::ContentDefect(defect) = error else {
            unreachable!()
        };
        let connection = catalog.connection.lock().unwrap();
        let ready = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let quarantine = scope.spawn(|| {
                ready.wait();
                catalog.quarantine(&pack.manifest.content_sha256, &defect)
            });
            ready.wait();
            // Force quarantine to wait at its SQL boundary. It must already
            // own rejection exclusion, so reinstall cannot overtake the verdict.
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let held_rejection = loop {
                match catalog.rejected_manifests.try_lock() {
                    Err(std::sync::TryLockError::WouldBlock) => break true,
                    Err(error) => panic!("rejection lock poisoned: {error}"),
                    Ok(guard) => drop(guard),
                }
                if std::time::Instant::now() >= deadline {
                    break false;
                }
                std::thread::yield_now();
            };
            let reinstall = scope.spawn(|| catalog.install(&pack, &source));
            drop(connection);
            quarantine.join().unwrap().unwrap();
            reinstall.join().unwrap().unwrap();
            assert!(
                held_rejection,
                "quarantine must serialize local rejection before SQL commit"
            );
        });
        assert!(
            !catalog
                .rejected_manifests
                .lock()
                .unwrap()
                .contains(&pack.manifest.content_sha256)
        );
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
        assert_eq!(state, "verified");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14415: repair between object observation and marker publication poisoned read-only reuse"
    )]
    fn repair_during_failed_load_does_not_cache_a_post_repair_miss() {
        for damage in ["missing", "oversized"] {
            let writer = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let (pack, key) = generated_fixture("1.4.0");
            writer
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            let reader = SemanticPackCatalog::open(
                writer.root(),
                CatalogOpenMode::ReadOnly,
                CatalogOptions::default(),
            )
            .unwrap();
            assert!(reader.generated_production(&key).unwrap().is_some());
            let candidate = CatalogCandidate {
                manifest_digest: pack.manifest.content_sha256.clone(),
                shard_id: pack.shards[0].descriptor.shard_id.clone(),
                descriptor: pack.shards[0].descriptor.clone(),
                completeness: pack.manifest.completeness,
                source_kind: CatalogPackSourceKind::Generated,
                source_id: key.source_id(),
                location: CatalogCandidateLocation::Durable,
                origin: crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated,
            };
            let path = writer.root().join(storage::relative_object_path(
                &candidate.descriptor.stored_sha256,
            ));
            if damage == "missing" {
                std::fs::remove_file(&path).unwrap();
            } else {
                let mut bytes = std::fs::read(&path).unwrap();
                bytes.push(0);
                std::fs::write(&path, bytes).unwrap();
            }
            let failed = reader.load_and_record(&candidate, || {
                let failed = reader.load_inner(&candidate);
                assert!(matches!(&failed, Err(CatalogError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound) || matches!(&failed, Err(CatalogError::StoredObjectSizeMismatch { .. })));
                writer.install_generated(&key, &pack, &input_slots()).unwrap();
                failed
            });
            assert!(matches!(failed, Err(CatalogMiss::RetryableLoad { .. })));
            assert!(
                reader.generated_production(&key).unwrap().is_some(),
                "{damage}: repaired publication must remain reusable"
            );
            reader.load(&candidate).unwrap();
            assert_eq!(reader.accounting().unwrap().quarantined_pack_count, 0);
        }
    }

    #[test]
    fn version_30_productions_without_inputs_are_cache_misses_after_upgrade() {
        let root = tempfile::tempdir().unwrap();
        let (pack, key) = generated_fixture("1.4.0");
        {
            let catalog = SemanticPackCatalog::open(
                root.path(),
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            catalog
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            catalog.connection.lock().unwrap().execute_batch(&format!("{}DROP TABLE catalog_production_inputs; DROP INDEX catalog_selectors_production_input; ALTER TABLE catalog_selectors DROP COLUMN production_input_digest; PRAGMA user_version=30;", crate::analyzer::semantic_model::catalog::undo_catalog_content_identity_sql())).unwrap();
        }
        let catalog = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        assert!(catalog.generated_production(&key).unwrap().is_none());
        catalog
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        assert_eq!(
            catalog.generated_input_slots(&key).unwrap().unwrap(),
            input_slots()
        );
    }

    #[test]
    fn production_inputs_reopen_and_missing_tail_force_regeneration() {
        let root = tempfile::tempdir().unwrap();
        let (pack, key) = generated_fixture("1.3.0");
        {
            let catalog = SemanticPackCatalog::open(
                root.path(),
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            catalog
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            catalog
                .install_generated_source_identity(&"d".repeat(64), &key)
                .unwrap();
        }
        let catalog = SemanticPackCatalog::open(
            root.path(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        use crate::analyzer::semantic_model::dependency::{
            DependencySourceIdentity, ResolvedDependency,
            reusable_generated_pack_by_source_identity,
        };
        use brokk_bifrost_semantic::analyzer::semantic_model::runtime::SemanticModelActivationEvidence;
        let identity = DependencySourceIdentity::from_digest("d".repeat(64));
        let dependency = ResolvedDependency::undeclared_scope(
            "fixture".into(),
            SemanticModelActivationEvidence {
                language: "java".into(),
                ecosystem: "maven".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                verified_raw_artifacts: Vec::new(),
                production_input_digest: None,
            },
            Vec::new(),
            Vec::new(),
        );
        let prepared = reusable_generated_pack_by_source_identity(
            &catalog,
            &pack.manifest.producer,
            pack.manifest.schema_version,
            &identity,
            &dependency,
        )
        .unwrap()
        .unwrap();
        assert_eq!(prepared.evidence.verified_raw_artifacts, input_slots());
        assert_eq!(
            prepared.evidence.production_input_digest.as_deref(),
            Some(key.input_digest())
        );
        let restored = catalog.generated_input_slots(&key).unwrap().unwrap();
        assert_eq!(restored, input_slots());
        assert!(catalog.generated_production(&key).unwrap().is_some());
        let selector =
            serde_json::from_value(serde_json::json!({"artifact_sha256": "b".repeat(64)})).unwrap();
        assert!(brokk_bifrost_semantic::analyzer::semantic_model::runtime::selector_digest_constraints_match(&selector,&restored,Some(key.input_digest())));
        let validated = brokk_bifrost_semantic::analyzer::semantic_model::catalog::validate_pack(
            &pack,
            &DecodeLimits::default(),
        )
        .unwrap();
        let mut authored = brokk_bifrost_semantic::analyzer::semantic_model::artifact::authored_pack_from_compiled_shard(&validated.shards[0].decoded);
        authored.pack_id = "raw.fixture".into();
        for shard in &mut authored.shards {
            for activation in &mut shard.activation {
                activation.production_input_digest = None;
                activation.artifact_sha256 = Some("b".repeat(64));
            }
        }
        let authored = brokk_bifrost_semantic::analyzer::semantic_model::compiler::compile_pack(
            &authored,
            &Default::default(),
        )
        .unwrap();
        catalog
            .install(
                &authored,
                &DurablePackSource {
                    kind: DurablePackSourceKind::WorkspaceProduced,
                    source_id: "test-only-raw-pin".into(),
                },
            )
            .unwrap();
        let query = brokk_bifrost_semantic::analyzer::semantic_model::runtime::evidence_query(
            &prepared.evidence,
            semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        );
        assert!(
            catalog
                .candidates(&query)
                .unwrap()
                .iter()
                .any(|candidate| candidate.manifest_digest() == authored.manifest.content_sha256)
        );
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM catalog_production_inputs WHERE production_digest=?1 AND ordinal=1",
                [key.production_digest()],
            )
            .unwrap();
        assert!(catalog.generated_input_slots(&key).unwrap().is_none());
        assert!(catalog.generated_production(&key).unwrap().is_none());
        catalog
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        assert_eq!(
            catalog.generated_input_slots(&key).unwrap().unwrap(),
            input_slots()
        );
    }

    #[test]
    fn unavailable_host_preserves_local_install_identity_and_lock() {
        let root = tempfile::tempdir().unwrap();
        let unavailable = root.path().join("not-a-directory");
        std::fs::write(&unavailable, b"occupied").unwrap();
        let mut local = SemanticPackCatalog::open(
            &root.path().join("local"),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        local.shared_generated_root = Some(unavailable);
        let (pack, key) = generated_fixture("1.2.0");
        local
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let identity = "b".repeat(64);
        local
            .install_generated_source_identity(&identity, &key)
            .unwrap();
        assert_eq!(
            local
                .generated_production_by_source_identity(
                    &identity,
                    &pack.manifest.producer,
                    pack.manifest.schema_version,
                )
                .unwrap()
                .unwrap()
                .key,
            key
        );
        assert!(
            local
                .generated_production_lock(&key)
                .unwrap()
                .try_acquire()
                .unwrap()
        );
    }

    #[test]
    fn host_cleanup_keeps_recent_hits_and_local_copy_repairs_eviction() {
        let root = tempfile::tempdir().unwrap();
        let shared_root = root.path().join("host");
        let mut local = SemanticPackCatalog::open(
            &root.path().join("local"),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        local.shared_generated_root = Some(shared_root.clone());
        let (old, old_key) = generated_fixture("1.2.0");
        local
            .install_generated(&old_key, &old, &input_slots())
            .unwrap();
        let shared = SemanticPackCatalog::open(
            &shared_root,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let age_old = || {
            shared
                .connection
                .lock()
                .unwrap()
                .execute(
                    "UPDATE catalog_packs SET last_used_at = 0 WHERE manifest_digest = ?1",
                    [&old.manifest.content_sha256],
                )
                .unwrap();
        };
        age_old();
        assert!(local.generated_production(&old_key).unwrap().is_some());
        let (new, new_key) = generated_fixture("1.3.0");
        local
            .install_generated(&new_key, &new, &input_slots())
            .unwrap();
        assert!(shared.has_verified_generated_production(&old_key).unwrap());
        age_old();
        let (newest, newest_key) = generated_fixture("1.4.0");
        local
            .install_generated(&newest_key, &newest, &input_slots())
            .unwrap();
        assert!(!shared.has_verified_generated_production(&old_key).unwrap());
        assert!(local.generated_production(&old_key).unwrap().is_some());
        assert!(shared.has_verified_generated_production(&old_key).unwrap());
        shared
            .connection
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM catalog_sources WHERE source_id = ?1",
                [old_key.source_id()],
            )
            .unwrap();
        assert!(!shared.has_verified_generated_production(&old_key).unwrap());
        assert!(local.generated_production(&old_key).unwrap().is_some());
        assert!(shared.has_verified_generated_production(&old_key).unwrap());
    }

    #[test]
    fn host_reuse_copies_only_exact_generated_production_and_keeps_activation_local() {
        let root = tempfile::tempdir().unwrap();
        let shared_root = root.path().join("host");
        let mut first = SemanticPackCatalog::open(
            &root.path().join("first"),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        first.shared_generated_root = Some(shared_root.clone());
        let (pack, key) = generated_fixture("1.2.0");
        first
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        first
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::WorkspaceProduced,
                    source_id: "first-only".to_owned(),
                },
            )
            .unwrap();
        first
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let identity = "b".repeat(64);
        first
            .install_generated_source_identity(&identity, &key)
            .unwrap();
        let first_lock = first.generated_production_lock(&key).unwrap();
        assert!(first_lock.try_acquire().unwrap());
        let mut second = SemanticPackCatalog::open(
            &root.path().join("second"),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        second.shared_generated_root = Some(shared_root);
        let second_lock = second.generated_production_lock(&key).unwrap();
        assert!(!second_lock.try_acquire().unwrap());
        drop(first_lock);
        assert!(second_lock.try_acquire().unwrap());
        drop(second_lock);
        drop(first);
        let production = second
            .generated_production_by_source_identity(
                &identity,
                &pack.manifest.producer,
                pack.manifest.schema_version,
            )
            .unwrap()
            .unwrap();
        assert_eq!(production.key, key);
        assert_eq!(production.manifest_digest, pack.manifest.content_sha256);
        let connection = second.connection.lock().unwrap();
        let sources: Vec<(String, String)> = connection
            .prepare("SELECT source_kind, source_id FROM catalog_sources")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(sources, vec![("generated".to_owned(), key.source_id())]);
        drop(connection);
        let missing = GeneratedProductionKey::new(
            "c".repeat(64),
            &pack.manifest.producer.name,
            &pack.manifest.producer.version,
            pack.manifest.schema_version,
        )
        .unwrap();
        assert!(second.generated_production(&missing).unwrap().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14481: acquired-release-generated aliases obey selected pack ownership without a startup source, and shared generated cache preserves release provenance"
    )]
    fn issue_14481_acquired_generated_alias_ownership_and_shared_release_provenance() {
        use crate::analyzer::semantic_model::{
            ACQUIRED_RELEASE_GENERATED_SOURCE_PREFIX, PRE_SHIPPED_SOURCE_KIND,
            PackExtractionAccounting, SelectedReleasePackEntry, SemanticModelReleaseSelection,
            SemanticPackSelectorQuery,
        };

        let root = tempfile::tempdir().unwrap();
        let accounting = PackExtractionAccounting {
            reject_count: 0,
            suppressed_reject_count: 0,
            error_reject_count: 0,
            gaps: Vec::new(),
            source_entries: Vec::new(),
        };

        // 1. Acquired-release-generated pack with NO startup pre_shipped source:
        //    - When active release selects a different manifest for the same pack_id,
        //      BOTH generated_production_for_release and candidates_bounded_for_release
        //      must exclude the acquired generated alias!
        //    - When active release does NOT own pack_id (Selected([])), explicit
        //      dependency lookups admit it while broad scans exclude it!
        //    - A genuinely local install_generated production (zero pre_shipped rows)
        //      remains admitted even when active release owns its pack_id!
        {
            let catalog = SemanticPackCatalog::open(
                &root.path().join("acquired-gen"),
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let (acquired_pack, acquired_key) = generated_fixture("1.0.0");
            let (local_pack, local_key) = generated_fixture("2.0.0");

            let acquired_source = DurablePackSource {
                kind: DurablePackSourceKind::PreShipped,
                source_id: format!(
                    "{ACQUIRED_RELEASE_GENERATED_SOURCE_PREFIX}{}@{}:{}",
                    acquired_pack.manifest.pack_id,
                    acquired_pack.manifest.version,
                    acquired_key.production_digest()
                ),
            };
            catalog
                .install_release_generated(
                    &acquired_key,
                    &acquired_pack,
                    &acquired_source,
                    &accounting,
                    &input_slots(),
                )
                .unwrap();
            catalog
                .install_generated(&local_key, &local_pack, &input_slots())
                .unwrap();

            let sel_owns_pack_id =
                SemanticModelReleaseSelection::selected(vec![SelectedReleasePackEntry {
                    pack_id: acquired_pack.manifest.pack_id.clone(),
                    pack_version: acquired_pack.manifest.version.clone(),
                    manifest_digest: "f".repeat(64),
                    source_kind: PRE_SHIPPED_SOURCE_KIND.to_owned(),
                    source_id: "release-generated:different".to_owned(),
                    generated_production_digest: Some("e".repeat(64)),
                }]);
            let sel_empty = SemanticModelReleaseSelection::empty_selected();

            assert!(
                catalog
                    .generated_production_for_release(&acquired_key, &sel_owns_pack_id)
                    .unwrap()
                    .is_none(),
                "acquired-release-generated production must be excluded when active release owns its pack_id"
            );
            assert!(
                catalog
                    .generated_production_for_release(&acquired_key, &sel_empty)
                    .unwrap()
                    .is_some(),
                "acquired-release-generated production must stay admitted when active release does not own its pack_id"
            );
            assert!(
                catalog
                    .generated_production_for_release(&local_key, &sel_owns_pack_id)
                    .unwrap()
                    .is_some(),
                "genuinely local generated production (no pre_shipped sources) must stay admitted"
            );

            let explicit_query = SemanticPackSelectorQuery {
                bifrost_version: semver::Version::new(1, 0, 0),
                language: "java".to_owned(),
                ecosystem: "maven".to_owned(),
                package: Some(crate::analyzer::semantic_model::CatalogCoordinate {
                    name: "cache:fixture".to_owned(),
                    version: None,
                }),
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                artifact_sha256: None,
                production_input_digest: Some(acquired_key.input_digest().to_owned()),
                verified_raw_artifacts: Vec::new(),
            };
            let owned_candidates = catalog
                .candidates_bounded_for_release(&explicit_query, 32, &sel_owns_pack_id)
                .unwrap();
            assert!(
                owned_candidates
                    .iter()
                    .all(|candidate| candidate.manifest_digest
                        != acquired_pack.manifest.content_sha256),
                "selector SQL must exclude acquired-release-generated alias when active release owns pack_id: {owned_candidates:?}"
            );
            let empty_candidates = catalog
                .candidates_bounded_for_release(&explicit_query, 32, &sel_empty)
                .unwrap();
            assert!(
                empty_candidates
                    .iter()
                    .any(|candidate| candidate.manifest_digest
                        == acquired_pack.manifest.content_sha256),
                "selector SQL must admit acquired-release-generated pack when active release does not own pack_id"
            );

            let broad_query = SemanticPackSelectorQuery {
                package: None,
                production_input_digest: None,
                ..explicit_query
            };
            let broad_candidates = catalog
                .candidates_bounded_for_release(&broad_query, 32, &sel_empty)
                .unwrap();
            assert!(
                broad_candidates
                    .iter()
                    .all(|candidate| candidate.manifest_digest
                        != acquired_pack.manifest.content_sha256),
                "broad scan must exclude acquired-release-generated alias: {broad_candidates:?}"
            );
        }

        // 2. Shared generated cache preserves release provenance:
        //    A release-generated production published from workspace 1 to the
        //    shared host cache must NOT be importable by workspace 2 under
        //    Selected([]), and when workspace 3 selects it and imports it,
        //    workspace 3 also retains the pre_shipped provenance row.
        {
            let shared_root = root.path().join("shared-host");
            let mut ws1 = SemanticPackCatalog::open(
                &root.path().join("ws1"),
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            ws1.shared_generated_root = Some(shared_root.clone());

            let (rel_pack, rel_key) = generated_fixture("3.0.0");
            let rel_source = DurablePackSource {
                kind: DurablePackSourceKind::PreShipped,
                source_id: format!(
                    "release-generated:{}@{}:{}",
                    rel_pack.manifest.pack_id,
                    rel_pack.manifest.version,
                    rel_key.production_digest()
                ),
            };
            ws1.install_release_generated(
                &rel_key,
                &rel_pack,
                &rel_source,
                &accounting,
                &input_slots(),
            )
            .unwrap();

            let mut ws2 = SemanticPackCatalog::open(
                &root.path().join("ws2"),
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            ws2.shared_generated_root = Some(shared_root.clone());
            assert!(
                ws2.generated_production_for_release(
                    &rel_key,
                    &SemanticModelReleaseSelection::empty_selected(),
                )
                .unwrap()
                .is_none(),
                "omitted release-generated production must not leak from shared generated cache"
            );

            let mut ws3 = SemanticPackCatalog::open(
                &root.path().join("ws3"),
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            ws3.shared_generated_root = Some(shared_root);
            let sel_matching =
                SemanticModelReleaseSelection::selected(vec![SelectedReleasePackEntry {
                    pack_id: rel_pack.manifest.pack_id.clone(),
                    pack_version: rel_pack.manifest.version.clone(),
                    manifest_digest: rel_pack.manifest.content_sha256.clone(),
                    source_kind: PRE_SHIPPED_SOURCE_KIND.to_owned(),
                    source_id: rel_source.source_id.clone(),
                    generated_production_digest: Some(rel_key.production_digest().to_owned()),
                }]);
            assert!(
                ws3.generated_production_for_release(&rel_key, &sel_matching)
                    .unwrap()
                    .is_some(),
                "matching active release selection should import from shared generated cache"
            );
            assert!(
                ws3.generated_production_for_release(
                    &rel_key,
                    &SemanticModelReleaseSelection::empty_selected(),
                )
                .unwrap()
                .is_none(),
                "imported release-generated production must keep its pre_shipped provenance in workspace catalog"
            );

            // 3. Local regeneration producing byte-identical output on top of
            //    an omitted startup release-generated row must record local
            //    provenance so the production becomes admitted under Selected([])
            //    without emitting duplicate selector candidates!
            ws3.install_generated(&rel_key, &rel_pack, &input_slots())
                .unwrap();
            assert!(
                ws3.generated_production_for_release(
                    &rel_key,
                    &SemanticModelReleaseSelection::empty_selected(),
                )
                .unwrap()
                .is_some(),
                "local install_generated colliding with omitted release-generated bytes must stay admitted"
            );
            let local_overlap_query = SemanticPackSelectorQuery {
                bifrost_version: semver::Version::new(1, 0, 0),
                language: "java".to_owned(),
                ecosystem: "maven".to_owned(),
                package: Some(crate::analyzer::semantic_model::CatalogCoordinate {
                    name: "cache:fixture".to_owned(),
                    version: None,
                }),
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                artifact_sha256: None,
                production_input_digest: Some(rel_key.input_digest().to_owned()),
                verified_raw_artifacts: Vec::new(),
            };
            let local_candidates = ws3
                .candidates_bounded_for_release(
                    &local_overlap_query,
                    32,
                    &SemanticModelReleaseSelection::empty_selected(),
                )
                .unwrap();
            assert_eq!(
                local_candidates.len(),
                1,
                "local-production marker must admit the canonical generated candidate once without duplicates: {local_candidates:?}"
            );
            assert_eq!(local_candidates[0].source_id, rel_key.source_id());
        }
    }

    #[test]
    fn certificate_lookup_uses_its_primary_key_with_and_without_statistics() {
        for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let (pack, key) = generated_fixture("1.2.0");
            catalog
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            catalog
                .install(
                    &pack,
                    &DurablePackSource {
                        kind: DurablePackSourceKind::Installed,
                        source_id: "fixture".to_owned(),
                    },
                )
                .unwrap();
            catalog
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            let connection = catalog.connection.lock().unwrap();
            for version in (1..)
                .filter(|version| *version != SHARD_VALIDATION_VERSION)
                .take(256)
            {
                connection
                    .execute(
                        "INSERT INTO catalog_shard_validations VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![
                            pack.manifest.content_sha256,
                            pack.manifest.shards[0].shard_id,
                            version,
                            0_i64,
                            0_i64
                        ],
                    )
                    .unwrap();
            }
            state.install(&connection);
            let publication_plan = connection
                .prepare(&format!(
                    "EXPLAIN QUERY PLAN {SHARED_PRODUCTION_PRESENT_SQL}"
                ))
                .unwrap()
                .query_map([key.production_digest()], |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(
                publication_plan
                    .iter()
                    .any(|line| line.contains("SEARCH gp")),
                "{state}: {publication_plan:?}"
            );
            assert!(
                publication_plan
                    .iter()
                    .any(|line| line.contains("SEARCH p USING")),
                "{state}: {publication_plan:?}"
            );
            assert!(
                !publication_plan.iter().any(|line| line.contains("SCAN gp")
                    || line.contains("SCAN p ")
                    || line.contains("AUTOMATIC")),
                "{state}: {publication_plan:?}"
            );
            let details = connection
                .prepare(&format!("EXPLAIN QUERY PLAN {CERTIFIED_SHARD_SQL}"))
                .unwrap()
                .query_map(
                    params![
                        pack.manifest.content_sha256,
                        pack.manifest.shards[0].shard_id,
                        SHARD_VALIDATION_VERSION,
                    ],
                    |row| row.get::<_, String>(3),
                )
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(details.iter().any(|line| line.contains("SEARCH catalog_shard_validations USING PRIMARY KEY")), "{state}: {details:?}");
            assert!(
                !details
                    .iter()
                    .any(|line| line.contains("SCAN catalog_shard_validations")),
                "{state}: {details:?}"
            );
        }
    }

    /// Hold the catalog's write lock from another connection, as a concurrent
    /// writer process does, until the returned sender is signalled.
    fn hold_catalog_write_lock(
        root: &Path,
    ) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let database = root.join("catalog.db");
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let writer = std::thread::spawn(move || {
            let writer = Connection::open(database).unwrap();
            writer.execute_batch("BEGIN IMMEDIATE").unwrap();
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            writer.execute_batch("ROLLBACK").unwrap();
        });
        held_rx.recv().unwrap();
        (release_tx, writer)
    }

    fn installed_generated_candidate(root: &Path) -> (SemanticPackCatalog, CatalogCandidate) {
        let catalog =
            SemanticPackCatalog::open(root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        let (pack, key) = generated_fixture("2.4.0");
        catalog
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        (catalog, generated_candidate(&pack, &key, 0))
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15051: a catalog load failed after a fixed 5 s lock wait while its request still had time"
    )]
    fn load_waits_for_a_concurrent_writer_within_the_request_deadline() {
        let root = tempfile::tempdir().unwrap();
        let (catalog, candidate) = installed_generated_candidate(root.path());
        let (release, writer) = hold_catalog_write_lock(root.path());
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let request = CancellationToken::new().with_timeout(Duration::from_secs(120));
        let _scope = crate::analyzer::AnalyzerQueryScope::with_cancellation(&analyzer, &request);
        // The writer commits after the fixed wait that used to fail the load,
        // timed from just before the load starts.
        let started = Instant::now();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(6));
            release.send(()).unwrap();
        });
        let loaded = catalog.load(&candidate);
        let waited = started.elapsed();
        releaser.join().unwrap();
        writer.join().unwrap();
        assert!(loaded.is_ok(), "{loaded:?}");
        assert!(waited >= Duration::from_secs(5), "{waited:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15100: a decoded catalog load failed to acquire its lease after 5 s despite time left in the request"
    )]
    fn decoded_load_retries_lease_within_the_request_deadline() {
        let root = tempfile::tempdir().unwrap();
        let (catalog, candidate) = installed_generated_candidate(root.path());
        let (release, writer) = hold_catalog_write_lock(root.path());
        let analyzer = crate::analyzer::MultiAnalyzer::default();

        let short_request = CancellationToken::new().with_timeout(Duration::from_millis(300));
        let cancelled = {
            let _scope =
                crate::analyzer::AnalyzerQueryScope::with_cancellation(&analyzer, &short_request);
            catalog.load_decoded_for_test(&candidate)
        };

        let request = CancellationToken::new().with_timeout(Duration::from_secs(120));
        let _scope = crate::analyzer::AnalyzerQueryScope::with_cancellation(&analyzer, &request);
        let started = Instant::now();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(6));
            release.send(()).unwrap();
        });
        let loaded = catalog.load_decoded_for_test(&candidate);
        let waited = started.elapsed();
        releaser.join().unwrap();
        writer.join().unwrap();

        assert!(
            matches!(&cancelled, Err(CatalogMiss::RetryableLoad { source })
                if matches!(source.as_ref(), CatalogError::Cancelled)),
            "{cancelled:?}"
        );
        assert!(loaded.is_ok(), "{loaded:?}");
        assert!(waited >= BUSY_WAIT_PER_ATTEMPT, "{waited:?}");
        let connection = catalog.connection.lock().unwrap();
        let remaining_leases: u64 = connection
            .query_row("SELECT COUNT(*) FROM catalog_leases", [], |row| row.get(0))
            .unwrap();
        assert_eq!(remaining_leases, 0);
    }

    #[test]
    fn a_load_whose_request_ends_while_waiting_is_cancelled_not_loaded() {
        let root = tempfile::tempdir().unwrap();
        let (catalog, candidate) = installed_generated_candidate(root.path());
        let (release, writer) = hold_catalog_write_lock(root.path());
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let request = CancellationToken::new().with_timeout(Duration::from_millis(300));
        let started = Instant::now();
        let loaded = {
            let _scope =
                crate::analyzer::AnalyzerQueryScope::with_cancellation(&analyzer, &request);
            catalog.load(&candidate)
        };
        let waited = started.elapsed();
        release.send(()).unwrap();
        writer.join().unwrap();
        // The usage stamp is mandatory (#14705): a load that cannot stamp is
        // never reported as loaded, and the request's end is typed.
        let Err(CatalogMiss::RetryableLoad { source }) = &loaded else {
            panic!("a load cut off by its request is a typed miss: {loaded:?}");
        };
        assert!(
            matches!(source.as_ref(), CatalogError::Cancelled),
            "{source:?}"
        );
        assert!(waited < Duration::from_secs(5), "{waited:?}");
    }

    #[test]
    fn a_request_waiting_for_a_writer_does_not_hold_the_catalog_from_another() {
        let root = tempfile::tempdir().unwrap();
        let (catalog, candidate) = installed_generated_candidate(root.path());
        let (release, writer) = hold_catalog_write_lock(root.path());
        // Release the writer when the short request is done, or after a safety
        // timeout, so a regression fails instead of hanging.
        let (done, done_rx) = std::sync::mpsc::channel::<()>();
        let releaser = std::thread::spawn(move || {
            let _released_by = done_rx.recv_timeout(Duration::from_secs(30));
            release.send(()).unwrap();
        });
        let (short, waited) = std::thread::scope(|scope| {
            let long = scope.spawn(|| {
                let analyzer = crate::analyzer::MultiAnalyzer::default();
                let request = CancellationToken::new().with_timeout(Duration::from_secs(120));
                let _scope =
                    crate::analyzer::AnalyzerQueryScope::with_cancellation(&analyzer, &request);
                catalog.load(&candidate)
            });
            // Let the long request reach its lock wait first.
            std::thread::sleep(Duration::from_millis(300));
            let analyzer = crate::analyzer::MultiAnalyzer::default();
            let request = CancellationToken::new().with_timeout(Duration::from_millis(300));
            let started = Instant::now();
            let short = {
                let _scope =
                    crate::analyzer::AnalyzerQueryScope::with_cancellation(&analyzer, &request);
                catalog.load(&candidate)
            };
            let waited = started.elapsed();
            done.send(()).unwrap();
            let long = long.join().unwrap();
            assert!(
                long.is_ok(),
                "the long request loads once the writer is done: {long:?}"
            );
            (short, waited)
        });
        releaser.join().unwrap();
        writer.join().unwrap();
        let Err(CatalogMiss::RetryableLoad { source }) = &short else {
            panic!("the short request ends typed: {short:?}");
        };
        assert!(
            matches!(source.as_ref(), CatalogError::Cancelled),
            "{source:?}"
        );
        // It queues behind at most a few single waits of the long request,
        // never behind that request's whole deadline.
        assert!(waited < Duration::from_secs(20), "{waited:?}");
    }

    #[test]
    fn a_load_stamp_keeps_an_old_pack_from_garbage_collection() {
        for loaded in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let (catalog, candidate) = installed_generated_candidate(root.path());
            let old = crate::cache_db::now_unix_seconds() - 30 * 24 * 60 * 60;
            catalog
                .connection
                .lock()
                .unwrap()
                .execute(
                    "UPDATE catalog_packs SET installed_at = ?1, last_used_at = ?1",
                    [old],
                )
                .unwrap();
            if loaded {
                catalog.load(&candidate).unwrap();
            }
            catalog
                .garbage_collect(&CatalogGcOptions::default())
                .unwrap();
            let present: bool = catalog
                .connection
                .lock()
                .unwrap()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM catalog_packs WHERE manifest_digest = ?1)",
                    [&candidate.manifest_digest],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(present, loaded, "loaded={loaded}");
        }
    }

    /// Activate `cache.fixture` for one evidence row that carries
    /// `input_digest`, the way dependency preparation hands its row over.
    fn activate_generated_row(
        catalog: &SemanticPackCatalog,
        input_digest: &str,
    ) -> crate::analyzer::semantic_model::runtime::SemanticModelResolutionOutcome {
        activate_generated_row_with_slots(catalog, input_digest, input_slots())
    }

    fn activate_generated_row_with_slots(
        catalog: &SemanticPackCatalog,
        input_digest: &str,
        verified_raw_artifacts: Vec<
            brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact,
        >,
    ) -> crate::analyzer::semantic_model::runtime::SemanticModelResolutionOutcome {
        use brokk_bifrost_semantic::analyzer::semantic_model::runtime::{
            SemanticModelActivationEvidence, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits,
        };
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 1),
            approximate_standard_libraries: Vec::new(),
            evidence: vec![SemanticModelActivationEvidence {
                language: "java".into(),
                ecosystem: "maven".into(),
                package: Some(CatalogCoordinate {
                    name: "cache:fixture".into(),
                    version: None,
                }),
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                verified_raw_artifacts,
                production_input_digest: Some(input_digest.to_owned()),
            }],
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        crate::analyzer::semantic_model::runtime::resolve_active_semantic_models(
            catalog,
            &request,
            &CancellationToken::default(),
        )
    }

    fn last_used_at(catalog: &SemanticPackCatalog, manifest_digest: &str) -> Option<i64> {
        catalog
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT last_used_at FROM catalog_packs WHERE manifest_digest = ?1",
                [manifest_digest],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn release_generated_source(key: &GeneratedProductionKey) -> DurablePackSource {
        DurablePackSource {
            kind: DurablePackSourceKind::PreShipped,
            source_id: format!(
                "release-generated:bifrost.jdk@21.0.8:{}",
                key.production_digest()
            ),
        }
    }

    fn empty_extraction() -> PackExtractionAccounting {
        PackExtractionAccounting {
            reject_count: 0,
            suppressed_reject_count: 0,
            error_reject_count: 0,
            gaps: Vec::new(),
            source_entries: Vec::new(),
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14780: activation loaded and marked used every generated production of a pack id, including a bake-time production built for other inputs"
    )]
    fn activation_reads_only_the_generated_production_of_the_current_inputs() {
        // The hosted shape: the bake installs a partial release-generated
        // production (pre-shipped and generated sources on one manifest) and a
        // launch generates a complete production for its own inputs. Both are
        // one pack id at one version.
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (baked, baked_key) =
            generated_fixture_with("2.1.0", "bake-src-zip", "1.0.0", "partial", None);
        let (launched, launched_key) =
            generated_fixture_with("2.1.0", "launch-jmods", "1.0.0", "complete", None);
        assert_eq!(baked.manifest.pack_id, launched.manifest.pack_id);
        assert_eq!(baked.manifest.version, launched.manifest.version);
        assert_ne!(
            baked.manifest.content_sha256,
            launched.manifest.content_sha256
        );
        catalog
            .install_release_generated(
                &baked_key,
                &baked,
                &release_generated_source(&baked_key),
                &empty_extraction(),
                &input_slots(),
            )
            .unwrap();
        catalog
            .install_generated(&launched_key, &launched, &input_slots())
            .unwrap();

        for (selected, selected_key, other) in [
            (&launched, &launched_key, &baked),
            (&baked, &baked_key, &launched),
        ] {
            let before = last_used_at(&catalog, &other.manifest.content_sha256);
            let outcome = activate_generated_row(&catalog, selected_key.input_digest());
            let crate::analyzer::semantic_model::runtime::SemanticModelResolutionOutcome::Ready(
                resolved,
            ) = outcome
            else {
                panic!("one exact production activates: {outcome:?}");
            };
            let active = resolved
                .shards
                .iter()
                .map(|shard| shard.manifest.content_sha256.as_str())
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                active,
                std::collections::BTreeSet::from([selected.manifest.content_sha256.as_str()]),
                "{:#?}",
                resolved.report
            );
            assert!(
                resolved
                    .report
                    .explanations
                    .iter()
                    .all(|explanation| explanation.manifest_digest
                        != other.manifest.content_sha256),
                "the other production is never evaluated: {:#?}",
                resolved.report.explanations
            );
            assert!(last_used_at(&catalog, &selected.manifest.content_sha256).is_some());
            assert_eq!(
                last_used_at(&catalog, &other.manifest.content_sha256),
                before,
                "loading for activation marks only the selected production as used"
            );
        }

        // Inputs no installed production was built for (another JDK) select
        // neither production and report the missing exact production.
        let other_jdk = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
            &brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(b"other-jdk"),
        );
        assert_missing_exact_production(activate_generated_row(&catalog, &other_jdk), &other_jdk);
        // A row that names the launched production but carries other verified
        // raw inputs is not served by it either.
        assert_missing_exact_production(
            activate_generated_row_with_slots(&catalog, launched_key.input_digest(), Vec::new()),
            launched_key.input_digest(),
        );
    }

    fn assert_missing_exact_production(
        outcome: crate::analyzer::semantic_model::runtime::SemanticModelResolutionOutcome,
        input_digest: &str,
    ) {
        let crate::analyzer::semantic_model::runtime::SemanticModelResolutionOutcome::Incomplete {
            usable,
            report,
        } = outcome
        else {
            panic!("a missing exact production leaves activation incomplete: {outcome:?}");
        };
        assert!(
            usable
                .iter()
                .flat_map(|resolved| &resolved.shards)
                .all(|shard| shard.manifest.pack_id != "cache.fixture"),
            "{usable:#?}"
        );
        assert!(
            report.explanations.iter().any(|explanation| explanation
                .reason
                .contains(&format!("matches production input digest {input_digest}"))),
            "{report:#?}"
        );
    }

    #[test]
    fn obsolete_cache_release_generated_production_never_activates_through_its_pre_shipped_source()
    {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) = generated_fixture_with("2.1.0", "bake-src-zip", "1.0.0", "partial", None);
        catalog
            .install_release_generated(
                &key,
                &pack,
                &release_generated_source(&key),
                &empty_extraction(),
                &input_slots(),
            )
            .unwrap();
        // A bake made under an earlier generated-cache version: the producer,
        // schema and inputs, and so the pinned input digest, are unchanged.
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE catalog_generated_productions
                 SET generated_cache_version = generated_cache_version - 1
                 WHERE manifest_digest = ?1",
                [&pack.manifest.content_sha256],
            )
            .unwrap();
        assert_missing_exact_production(
            activate_generated_row(&catalog, key.input_digest()),
            key.input_digest(),
        );
    }

    #[test]
    fn corrupt_catalog_with_two_productions_for_one_row_refuses_both() {
        // Two producer versions record the same input digest: a state no
        // current producer can create, because the input digest folds the
        // adapter version and schema. Activation must neither merge nor pick.
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (first, first_key) =
            generated_fixture_with("2.1.0", "same-input", "1.0.0", "complete", None);
        let (second, second_key) =
            generated_fixture_with("2.1.0", "same-input", "1.0.1", "complete", None);
        assert_eq!(first_key.input_digest(), second_key.input_digest());
        assert_ne!(
            first.manifest.content_sha256,
            second.manifest.content_sha256
        );
        catalog
            .install_generated(&first_key, &first, &input_slots())
            .unwrap();
        catalog
            .install_generated(&second_key, &second, &input_slots())
            .unwrap();
        let outcome = activate_generated_row(&catalog, first_key.input_digest());
        let crate::analyzer::semantic_model::runtime::SemanticModelResolutionOutcome::Incomplete {
            usable,
            report,
        } = outcome
        else {
            panic!("a duplicate generation identity fails closed: {outcome:?}");
        };
        assert!(
            usable
                .iter()
                .flat_map(|resolved| &resolved.shards)
                .all(|shard| shard.manifest.pack_id != "cache.fixture"),
            "{usable:#?}"
        );
        let conflicts = report
            .explanations
            .iter()
            .filter(|explanation| {
                explanation.status
                    == brokk_bifrost_semantic::analyzer::semantic_model::runtime::SemanticModelActivationStatus::Conflict
            })
            .map(|explanation| explanation.manifest_digest.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            conflicts,
            std::collections::BTreeSet::from([
                first.manifest.content_sha256.as_str(),
                second.manifest.content_sha256.as_str(),
            ]),
            "{report:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14780: a coordinate-only dependency row selected a release-generated production as an installed pack through its pre-shipped source"
    )]
    fn coordinate_query_never_selects_a_release_generated_production() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) =
            generated_fixture_with("2.1.0", "bake-src-zip", "1.0.0", "partial", Some("=2.0.0"));
        catalog
            .install_release_generated(
                &key,
                &pack,
                &release_generated_source(&key),
                &empty_extraction(),
                &input_slots(),
            )
            .unwrap();
        // The query installed-pack preparation issues for a declared row: an
        // exact coordinate and no production identity.
        let mut query = SemanticPackSelectorQuery {
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
            language: "java".into(),
            ecosystem: "maven".into(),
            package: Some(CatalogCoordinate {
                name: "cache:fixture".into(),
                version: Some(semver::Version::new(2, 0, 0)),
            }),
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            artifact_sha256: None,
            bifrost_version: semver::Version::new(0, 15, 1),
        };
        assert_eq!(catalog.dependency_candidates(&query).unwrap(), Vec::new());
        // The same coordinate carrying the production's identity reaches it.
        query.production_input_digest = Some(key.input_digest().to_owned());
        query.verified_raw_artifacts = input_slots();
        let reached = catalog.dependency_candidates(&query).unwrap();
        assert!(!reached.is_empty());
        assert!(
            reached
                .iter()
                .all(|candidate| candidate.manifest_digest() == pack.manifest.content_sha256)
        );
    }

    #[test]
    fn single_matching_generated_production_activates() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) = generated_fixture("2.1.0");
        catalog
            .install_generated(&key, &pack, &input_slots())
            .unwrap();
        let outcome = activate_generated_row(&catalog, key.input_digest());
        let crate::analyzer::semantic_model::runtime::SemanticModelResolutionOutcome::Ready(
            resolved,
        ) = outcome
        else {
            panic!("the exact production activates: {outcome:?}");
        };
        assert_eq!(resolved.shards.len(), pack.shards.len());
        assert!(
            resolved
                .shards
                .iter()
                .all(|shard| shard.manifest.content_sha256 == pack.manifest.content_sha256)
        );
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod go_extraction_support_22 {

    use brokk_bifrost_analysis::analyzer::semantic_model::artifact::CompiledSemanticModelPack;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCallableValuesQuery;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCallableValuesQuestion;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::DurablePackSource;
    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::DurablePackSourceKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::CompilerOptions;
    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::compile_pack;
    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCallableValuesArgument;
    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCallableValuesLimitation;
    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCallableValuesModality;
    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCallableValuesPayload;
    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCallableValuesShape;
    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCallableValuesTiming;
    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCoverageStatus;
    use brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiInputLocation;

    use brokk_bifrost_analysis::analyzer::semantic_model::model::AuthoredSemanticModelPack;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::CallableValuesCoverage;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::CallableValuesFact;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::CallableValuesFamily;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::CallableValuesPayload;

    use serde_json::json;

    #[doc(hidden)]
    pub const DECLARATIONS: &[u8] =
        include_bytes!("../../../../testdata/semantic-model-packs/declarations-v1.json");
    #[doc(hidden)]
    pub const CALLABLE: &str = "member.widget.create";
    #[doc(hidden)]
    pub fn callback_location(position: u32) -> CsmiInputLocation {
        serde_json::from_value(json!({
            "root": {"phase": "input", "role": "parameter", "position": position}
        }))
        .expect("parameter location is valid")
    }
    pub(crate) fn callable_pack() -> CompiledSemanticModelPack {
        let mut authored: AuthoredSemanticModelPack =
            serde_json::from_slice(DECLARATIONS).expect("declaration fixture is valid");
        authored.schema_version = 10;
        authored.compatibility.bifrost = None;
        let callback = callback_location(0);
        authored.shards[0].callable_values = Some(CallableValuesPayload {
            facts: vec![
                CallableValuesFact {
                    payload: CsmiCallableValuesPayload::ReturnedCallable {
                        callable: CALLABLE.to_owned(),
                        result: 0,
                        target: CALLABLE.to_owned(),
                    },
                    provenance: vec!["factory-return-a".to_owned()],
                },
                CallableValuesFact {
                    payload: CsmiCallableValuesPayload::ReturnedCallable {
                        callable: CALLABLE.to_owned(),
                        result: 0,
                        target: CALLABLE.to_owned(),
                    },
                    provenance: vec!["factory-return-b".to_owned()],
                },
                CallableValuesFact {
                    payload: CsmiCallableValuesPayload::CallbackInvocation {
                        callable: CALLABLE.to_owned(),
                        callback: callback.clone(),
                        shape: CsmiCallableValuesShape {
                            parameters: 1,
                            results: 1,
                        },
                        arguments: vec![CsmiCallableValuesArgument::Unknown {
                            limitation: CsmiCallableValuesLimitation {
                                kind: "unmodeled-input".to_owned(),
                                diagnostic: None,
                            },
                        }],
                        timing: CsmiCallableValuesTiming::DuringCall,
                        modality: CsmiCallableValuesModality::May,
                    },
                    provenance: vec!["callback-edge".to_owned()],
                },
            ],
            coverage: vec![
                CallableValuesCoverage {
                    family: CallableValuesFamily::ReturnedCallables,
                    callable: CALLABLE.to_owned(),
                    status: CsmiCoverageStatus::Partial,
                    limitations: Vec::new(),
                    provenance: vec!["returned-scan".to_owned()],
                },
                CallableValuesCoverage {
                    family: CallableValuesFamily::CallbackInvocations,
                    callable: CALLABLE.to_owned(),
                    status: CsmiCoverageStatus::Unknown,
                    limitations: Vec::new(),
                    provenance: vec!["callback-scan".to_owned()],
                },
            ],
            anonymous_callables: Vec::new(),
        });
        compile_pack(&authored, &CompilerOptions::default()).expect("callable pack compiles")
    }
    #[doc(hidden)]
    pub fn install_fixture() -> (SemanticPackCatalog, CompiledSemanticModelPack) {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let pack = callable_pack();
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "callable-values-fixture".to_owned(),
                },
            )
            .unwrap();
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "callable-values-fixture-second".to_owned(),
                },
            )
            .expect("same populated publication supports multiple durable source IDs");
        (catalog, pack)
    }
    #[doc(hidden)]
    pub fn query<'a>(
        pack: &'a CompiledSemanticModelPack,
        question: CatalogCallableValuesQuestion<'a>,
    ) -> CatalogCallableValuesQuery<'a> {
        CatalogCallableValuesQuery {
            manifest_digest: &pack.manifest.content_sha256,
            shard_id: &pack.manifest.shards[0].shard_id,
            callable: CALLABLE,
            question,
        }
    }
}

pub use crate::analyzer::store::model_catalog::{
    CatalogPackSourceKind, CatalogRuntimeSourceReader, DurablePackSourceKind,
    activation_catalog_kind, durable_activation_kind, parse_semantic_pack_activation_source_kind,
};

#[cfg(test)]
mod connection_read_tests {
    use super::*;
    use crate::analyzer::{MultiAnalyzer, capture_query_reads};

    #[test]
    fn catalog_connection_reads_live_sql_state_across_captures() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let analyzer = MultiAnalyzer::default();
        let connection = catalog.connection.lock().unwrap();
        connection
            .execute_batch(
                "CREATE TEMP TABLE memo_probe(value INTEGER); INSERT INTO memo_probe VALUES (1)",
            )
            .unwrap();
        for value in [1, 2] {
            connection
                .execute("UPDATE memo_probe SET value = ?1", [value])
                .unwrap();
            let (actual, reads) = capture_query_reads(&analyzer, || {
                connection
                    .query_row("SELECT value FROM memo_probe", [], |row| {
                        row.get::<_, i32>(0)
                    })
                    .unwrap()
            });
            assert_eq!(actual, value);
            assert!(
                reads.keys().is_empty(),
                "a connection handle retains no query answer"
            );
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "catalog acquisition must precede captured semantic reads")]
    fn non_jvm_catalog_acquisition_still_refuses_capture() {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let analyzer = MultiAnalyzer::default();
        capture_query_reads(&analyzer, || {
            catalog.runtime_source_reader(std::iter::empty()).unwrap();
        });
    }
}

#[cfg(test)]
mod shard_admission_tests {
    use super::pinned_reader::{ExpectedCatalogEntry, PinnedCatalogStatus};
    use super::*;
    use std::fs;

    fn candidate(pack: &CompiledSemanticModelPack) -> CatalogCandidate {
        CatalogCandidate {
origin: brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
            manifest_digest: pack.manifest.content_sha256.clone(),
            shard_id: pack.manifest.shards[0].shard_id.clone(),
            descriptor: pack.manifest.shards[0].clone(),
            completeness: pack.manifest.completeness,
            source_kind: CatalogPackSourceKind::Installed,
            source_id: "callable-values-fixture".to_owned(),
            location: CatalogCandidateLocation::Durable,
        }
    }

    fn pinned(catalog: &SemanticPackCatalog, candidate: &CatalogCandidate, present: bool) {
        let reader = catalog
            .pinned_jvm_reader(
                &[ExpectedCatalogEntry::Shard {
                    kind: candidate.source_kind,
                    manifest_digest: candidate.manifest_digest.clone(),
                    shard_id: candidate.shard_id.clone(),
                }],
                CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(
            reader.membership[0].status == PinnedCatalogStatus::Present,
            present
        );
        assert_eq!(reader.membership[0].shard_key.is_some(), present);
        reader.close().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "aecfe70e503c: row metadata admitted a corrupt shard payload"
    )]
    fn intact_rows_reject_corrupt_shard_bytes() {
        for truncate in [false, true] {
            for mode in [CatalogOpenMode::ReadOnly, CatalogOpenMode::ReadWrite] {
                let (installed, pack) = super::go_extraction_support_22::install_fixture();
                let root_owner = tempfile::tempdir().unwrap();
                let root = root_owner.path().to_path_buf();
                let writer = SemanticPackCatalog::open(
                    &root,
                    CatalogOpenMode::ReadWrite,
                    CatalogOptions::default(),
                )
                .unwrap();
                writer
                    .install(
                        &pack,
                        &DurablePackSource {
                            kind: DurablePackSourceKind::Installed,
                            source_id: "callable-values-fixture".to_owned(),
                        },
                    )
                    .unwrap();
                drop(writer);
                drop(installed);
                let candidate = candidate(&pack);
                let rows = || {
                    let connection = Connection::open(root.join("catalog.db")).unwrap();
                    [
                        "catalog_semantic_rows_indexed_shards",
                        "catalog_declaration_members",
                    ]
                    .map(|table| {
                        connection
                            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                                row.get::<_, i64>(0)
                            })
                            .unwrap()
                    })
                };
                let before = rows();
                assert!(before.into_iter().all(|count| count > 0));
                let digest = &candidate.descriptor.stored_sha256;
                let path = root
                    .join("objects/sha256")
                    .join(&digest[..2])
                    .join(&digest[2..]);
                let catalog =
                    SemanticPackCatalog::open(&root, mode, CatalogOptions::default()).unwrap();
                drop(catalog);
                let mut bytes = fs::read(&path).unwrap();
                if truncate {
                    bytes.pop();
                } else {
                    bytes[0] ^= 1;
                }
                fs::write(&path, bytes).unwrap();
                assert_eq!(rows(), before);
                let catalog =
                    SemanticPackCatalog::open(&root, mode, CatalogOptions::default()).unwrap();
                pinned(&catalog, &candidate, false);
                let miss = catalog.load_metadata_only_for_test(&candidate).unwrap_err();
                let CatalogMiss::Quarantined { reason, .. } = miss else {
                    panic!("{miss:?}")
                };
                let expected = "digest mismatch";
                assert!(reason.contains(expected), "{reason}");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dd2e5da0f800: session shard verification could certify durable bytes"
    )]
    fn session_shard_verification_does_not_certify_durable_bytes() {
        let (installed, pack) = super::go_extraction_support_22::install_fixture();
        let catalog = SemanticPackCatalog::open(
            installed.root(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::EphemeralWorkspace,
                    source_id: "session-isolation".to_owned(),
                },
            )
            .unwrap();
        let durable = candidate(&pack);
        let mut session = durable.clone();
        session.source_kind = CatalogPackSourceKind::EphemeralWorkspace;
        session.source_id = "session-isolation".to_owned();
        session.location = CatalogCandidateLocation::Session {
            pack_ordinal: 0,
            shard_ordinal: 0,
        };
        catalog.load_metadata_only_for_test(&session).unwrap();
        let before = catalog.verifier.1.load(Ordering::Relaxed);
        let digest = &durable.descriptor.stored_sha256;
        let path = catalog
            .root()
            .join("objects/sha256")
            .join(&digest[..2])
            .join(&digest[2..]);
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 1;
        fs::write(path, bytes).unwrap();
        assert!(catalog.load_metadata_only_for_test(&durable).is_err());
        assert_eq!(catalog.verifier.1.load(Ordering::Relaxed), before + 1);
    }

    #[test]
    fn shard_verification_memo_tracks_replacement_and_repair() {
        let (catalog, pack) = super::go_extraction_support_22::install_fixture();
        let candidate = candidate(&pack);
        let before = catalog.verifier.1.load(Ordering::Relaxed);
        for _ in 0..3 {
            catalog.load_metadata_only_for_test(&candidate).unwrap();
            pinned(&catalog, &candidate, true);
            catalog.load_decoded_for_test(&candidate).unwrap();
        }
        assert_eq!(catalog.verifier.1.load(Ordering::Relaxed), before + 1);
        let reopened = SemanticPackCatalog::open(
            catalog.root(),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        for _ in 0..3 {
            reopened.load_metadata_only_for_test(&candidate).unwrap();
            pinned(&reopened, &candidate, true);
            reopened.load_decoded_for_test(&candidate).unwrap();
        }
        assert_eq!(reopened.verifier.1.load(Ordering::Relaxed), 1);
        let mut authored: crate::analyzer::semantic_model::model::AuthoredSemanticModelPack =
            serde_json::from_slice(super::go_extraction_support_22::DECLARATIONS).unwrap();
        authored.version = "1.3.0".to_owned();
        let replacement = crate::analyzer::semantic_model::compiler::compile_pack(
            &authored,
            &crate::analyzer::semantic_model::compiler::CompilerOptions::default(),
        )
        .unwrap();
        catalog
            .install(
                &replacement,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "replacement-fixture".to_owned(),
                },
            )
            .unwrap();
        let replacement_candidate = self::candidate(&replacement);
        let before = catalog.verifier.1.load(Ordering::Relaxed);
        for _ in 0..3 {
            catalog
                .load_metadata_only_for_test(&replacement_candidate)
                .unwrap();
            pinned(&catalog, &replacement_candidate, true);
            catalog
                .load_decoded_for_test(&replacement_candidate)
                .unwrap();
        }
        assert_eq!(catalog.verifier.1.load(Ordering::Relaxed), before + 1);
    }
}
