//! Durable logical foreign-read proofs. Capture rows and selected provider IDs
//! never survive an attempt. The hot regions front these exact scoped roots.
use std::collections::{BTreeMap, BTreeSet};

use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::canonical_hash::{
    CanonicalHasher, lower_hex_string, parse_lower_sha256,
};
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, BudgetedValue, RetainedBytes, RetentionBudget,
};
use rusqlite::{Connection, params};

use super::cache_budget::{RustContentFrontier, RustFrontierEvidence, StoreCacheBudget};
use super::rust_crates::derivation::foreign_capture::ForeignEvidenceArena;
use super::rust_crates::derivation::foreign_capture::{self, LookupKey, Reader, WitnessEvidence};
use super::rust_crates::derivation::{
    self, SelectedFrontier, SummaryDigest, TopologyAvailability, TopologyDigest, TopologyRead,
};
use super::unit_summaries::ReadKind;
use super::{Result, StoreError, WorkspaceSnapshotId};
use crate::CancellationToken;

// #15546 changes the persisted footprint rows and their digest; #15547
// moves the key arrays and footprint rows into shared reader sets.
// Every reader of rust_content_frontiers.derivation_identity binds this value.
pub(super) fn producer_identity() -> [u8; 32] {
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost-rust-frontier-evidence:v5",
    );
    hash.field(
        "summary-producer",
        &super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
    );
    hash.finish()
}

#[cfg(test)]
pub(super) fn legacy_v4_producer_identity() -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-rust-frontier-evidence:v4");
    hash.field(
        "summary-producer",
        &super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
    );
    hash.finish()
}

#[cfg(test)]
pub(super) fn legacy_v3_producer_identity() -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-rust-frontier-evidence:v3");
    hash.field(
        "summary-producer",
        &super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
    );
    hash.finish()
}

// Shared snapshot selection: derive reuses this row instead of doing its old
// post-verification topology lookup; reload folds it into the header SELECT.
pub(super) const CURRENT_TOPOLOGY_SQL: &str = concat!(
    "SELECT candidate.summary_id,context.export_surface_digest,publication.digest, candidate.summary_id
     FROM resolution_unit_summary_versions version
     JOIN rust_resolution_unit_summary_versions attachment
       USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
     JOIN resolution_unit_summaries candidate USING(summary_id)
     JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
     JOIN resolution_unit_summary_reads publication ON publication.summary_id=candidate.summary_id
       AND publication.kind='context_publication'
     WHERE version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
       AND version.unit_key=?3 AND version.profile_digest=zeroblob(32)
       AND version.valid_from<=?4 AND (version.valid_until IS NULL OR ?4<version.valid_until)
       AND candidate.unit_key=version.unit_key AND candidate.lang='rust'
       AND candidate.unit_kind='rust_crate' AND candidate.publication_state='complete'
       AND EXISTS(SELECT 1 FROM rust_unit_manifest_bindings binding
         WHERE binding.workspace_id=?1 AND binding.lang='rust' AND binding.generation=?2
           AND binding.unit_key=?3 AND binding.eligible=1 AND binding.valid_from<=?4
           AND (binding.valid_until IS NULL OR ?4<binding.valid_until))
       AND context.export_surface_digest IS NOT NULL
       AND candidate.producer_epoch=(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust')
       AND (SELECT count(*) FROM resolution_unit_summary_reads read
            WHERE read.summary_id=candidate.summary_id AND read.kind='context_publication')=1
       AND ", super::unit_summaries::summary_intact!()
);
// Member census of the durable frontier `frontier`, for readers that use the
// stored rows without loading them. It checks the header counts against the
// provider and reader rows, as the header load does. `changed` is an SQL
// predicate over `provider` naming the providers whose payload the durable
// loader would validate in the same pass: only their readers' key arrays are
// checked against key_count, and only their footprints are counted, at most
// the header's footprint_count and equal to it when every provider changed.
// So the cost follows the changed providers, and the census refuses the same
// payload damage the scoped loader refuses; an unchanged provider's payload is
// validated when that provider next needs verification. It never decodes a
// key: positional key decoding and the digest checks run only on load.
pub(super) fn frontier_member_census_sql(changed: &str) -> String {
    format!(
        "frontier.provider_count=(SELECT count(*)
      FROM rust_frontier_providers provider WHERE provider.frontier_id=frontier.frontier_id)
    AND frontier.reader_count=(SELECT count(reader.reader_id) FROM rust_frontier_providers provider
      JOIN rust_frontier_readers_v2 reader USING(provider_id) WHERE provider.frontier_id=frontier.frontier_id)
    AND frontier.key_count=(SELECT COALESCE(sum(reader_set.key_count),0) FROM rust_frontier_providers provider
      JOIN rust_frontier_readers_v2 reader USING(provider_id)
      JOIN rust_frontier_reader_sets reader_set ON reader_set.reader_set_id=reader.reader_set_id
      WHERE provider.frontier_id=frontier.frontier_id)
    AND (SELECT count(*) FROM rust_frontier_providers provider
      JOIN rust_frontier_readers_v2 reader USING(provider_id)
      JOIN rust_frontier_footprints_v3 footprint ON footprint.reader_set_id=reader.reader_set_id
      WHERE provider.frontier_id=frontier.frontier_id AND ({changed}))
     BETWEEN CASE WHEN EXISTS(SELECT 1 FROM rust_frontier_providers provider
        WHERE provider.frontier_id=frontier.frontier_id AND NOT ({changed}))
       THEN 0 ELSE frontier.footprint_count END
     AND frontier.footprint_count
    AND NOT EXISTS(SELECT 1 FROM rust_frontier_providers provider
      JOIN rust_frontier_readers_v2 reader USING(provider_id)
      JOIN rust_frontier_reader_sets reader_set ON reader_set.reader_set_id=reader.reader_set_id
      WHERE provider.frontier_id=frontier.frontier_id AND ({changed})
        AND (json_type(reader_set.keys)<>'array' OR json_array_length(reader_set.keys)<>reader_set.key_count))"
    )
}
static HEADER_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
    "WITH owner AS ({CURRENT_TOPOLOGY_SQL})
     SELECT f.frontier_id,f.raw_input,f.publication_context,f.provider_count,f.reader_count,f.key_count,f.footprint_count,
            p.provider_id,p.provider_unit,p.captured_publication_digest,p.availability,p.read_kind,
            r.reader_id,r.reader,r.expected_digest,s.key_count,s.footprint_complete,s.footprint_digest,r.reader_set_id,
            f.summary_id,owner.summary_id,f.captured_identities_digest
     FROM rust_content_frontiers f JOIN owner ON owner.digest=f.content_key AND owner.summary_id=f.summary_id
     LEFT JOIN rust_frontier_providers p USING(frontier_id)
     LEFT JOIN rust_frontier_readers_v2 r USING(provider_id)
     LEFT JOIN rust_frontier_reader_sets s ON s.reader_set_id=r.reader_set_id
     WHERE f.workspace_id=?1 AND f.generation=?2 AND f.consumer_unit=?3 AND f.content_key=?5
       AND f.attested=1 AND f.derivation_identity=?6 AND (?7 IS NULL OR f.raw_input=?7)
     ORDER BY p.provider_unit,r.reader"
)
});
// Global discovery has no selected workspace owner yet. The frontier and its
// summary are checked directly, then their members use the same decoder and
// integrity proof as a workspace-selected frontier.
const GLOBAL_HEADER_SQL: &str = concat!("SELECT f.frontier_id,f.raw_input,f.publication_context,f.provider_count,f.reader_count,f.key_count,f.footprint_count,
            p.provider_id,p.provider_unit,p.captured_publication_digest,p.availability,p.read_kind,
            r.reader_id,r.reader,r.expected_digest,s.key_count,s.footprint_complete,s.footprint_digest,r.reader_set_id,
            f.summary_id,f.summary_id,f.captured_identities_digest
     FROM rust_content_frontiers f
     JOIN resolution_unit_summaries candidate ON candidate.summary_id=f.summary_id
     JOIN rust_resolution_unit_summary_contexts context ON context.summary_id=candidate.summary_id
     JOIN resolution_unit_summary_reads publication ON publication.summary_id=candidate.summary_id
       AND publication.kind='context_publication'
     LEFT JOIN rust_frontier_providers p USING(frontier_id)
     LEFT JOIN rust_frontier_readers_v2 r USING(provider_id)
     LEFT JOIN rust_frontier_reader_sets s ON s.reader_set_id=r.reader_set_id
     WHERE f.frontier_id=?1 AND f.consumer_unit=?2 AND f.content_key=?3
       AND f.attested=1 AND f.derivation_identity=?4 AND f.raw_input=?5 AND f.generation=?6
       AND candidate.unit_key=f.consumer_unit AND candidate.lang='rust'
       AND candidate.unit_kind='rust_crate' AND candidate.publication_state='complete'
       AND candidate.producer_epoch=(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust')
       AND publication.digest=f.content_key AND f.publication_context IS NOT NULL
       AND (SELECT count(*) FROM resolution_unit_summary_reads read
            WHERE read.summary_id=candidate.summary_id AND read.kind='context_publication')=1
       AND ", super::unit_summaries::summary_intact!(), "
     ORDER BY p.provider_unit,r.reader");
// Equality is proved by cardinality plus every distinct expected primary key
// matching all its values. Return only corruption, never the footprint payload.
const VALIDATE_FOOTPRINTS_SQL: &str = "SELECT 1 WHERE
 (SELECT count(*) FROM json_each(?1) selected
  CROSS JOIN rust_frontier_readers_v2 r ON r.provider_id=selected.value
  CROSS JOIN rust_frontier_footprints_v3 x ON x.reader_set_id=r.reader_set_id)<>?3
 OR EXISTS(SELECT 1 FROM json_each(?2) expected
  WHERE NOT EXISTS(SELECT 1 FROM rust_frontier_footprints_v3 x
   WHERE x.reader_set_id=expected.value->>0 AND x.family=expected.value->>1
     AND x.module_any=expected.value->>2 AND x.module_path=expected.value->>3
     AND x.name_any=expected.value->>4 AND x.name=expected.value->>5))";
// A changed bucket meets a footprint that takes any module, one that takes
// any name in the bucket's module, any footprint in that module when the
// bucket names no name, or the footprint with the bucket's exact name. Each
// case is one seek of the (reader_set_id, family, module_any, module_path,
// name_any, name) index, so the cost follows the changed buckets.
pub(super) const CONFLICTING_FOOTPRINT_SQL: &str = "SELECT 1
 FROM json_each(?2,'$.buckets') changed
 WHERE EXISTS(SELECT 1 FROM rust_frontier_footprints_v3 x
    WHERE x.reader_set_id=?1 AND x.family=changed.value->>0 AND x.module_any=1)
  OR EXISTS(SELECT 1 FROM rust_frontier_footprints_v3 x
    WHERE x.reader_set_id=?1 AND x.family=changed.value->>0 AND x.module_any=0
      AND x.module_path=changed.value->>1 AND x.name_any=1)
  OR (changed.value->>2='' AND EXISTS(SELECT 1 FROM rust_frontier_footprints_v3 x
    WHERE x.reader_set_id=?1 AND x.family=changed.value->>0 AND x.module_any=0
      AND x.module_path=changed.value->>1))
  OR EXISTS(SELECT 1 FROM rust_frontier_footprints_v3 x
    WHERE x.reader_set_id=?1 AND x.family=changed.value->>0 AND x.module_any=0
      AND x.module_path=changed.value->>1 AND x.name_any=0 AND x.name=changed.value->>2)
 LIMIT 1";
const KEYS_SQL: &str = "SELECT r.reader_id,json(s.keys) FROM json_each(?1) selected
 CROSS JOIN rust_frontier_readers_v2 r ON r.provider_id=selected.value
 JOIN rust_frontier_reader_sets s ON s.reader_set_id=r.reader_set_id";
// Stream persisted footprints for only the changed readers' sets of excluded
// frontiers in primary-key order without
// touching `reader_set.keys` or unchanged providers' footprints. The LEFT JOIN
// emits one row with `f.family IS NULL` for 0-footprint sets so empty
// sets are authenticated against their explicit empty digest too.
const CHANGED_FOOTPRINTS_SQL: &str =
    "SELECT s.reader_set_id,f.family,f.module_any,f.module_path,f.name_any,f.name
 FROM rust_frontier_reader_sets s
 LEFT JOIN rust_frontier_footprints_v3 f ON f.reader_set_id=s.reader_set_id
 WHERE s.reader_set_id IN (SELECT value FROM json_each(?1))
 ORDER BY s.reader_set_id,f.family,f.module_any,f.module_path,f.name_any,f.name";

#[cfg(any(test, feature = "test-support"))]
pub(super) fn sql_pins() -> Vec<(&'static str, &'static str, usize)> {
    vec![
        ("rust_frontier_header", HEADER_SQL.as_str(), 7),
        ("rust_frontier_owning_topology", CURRENT_TOPOLOGY_SQL, 4),
        (
            "rust_frontier_validate_footprints",
            VALIDATE_FOOTPRINTS_SQL,
            3,
        ),
        (
            "rust_frontier_conflicting_footprint",
            CONFLICTING_FOOTPRINT_SQL,
            2,
        ),
        ("rust_frontier_keys", KEYS_SQL, 1),
        (
            "rust_frontier_changed_footprints",
            CHANGED_FOOTPRINTS_SQL,
            1,
        ),
    ]
}

pub(in crate::analyzer::store) type ReaderMember = ([u8; 32], Reader, [u8; 32]);
type Availability = ([u8; 32], TopologyAvailability, ReadKind);
pub(super) type ProviderIdentity = ([u8; 32], Option<SummaryDigest>);
type ReaderFootprintMetadata = ([u8; 32], Reader, bool, [u8; 32]);

#[cfg(any(test, feature = "test-support"))]
struct AcquisitionCount(std::sync::Arc<[std::sync::atomic::AtomicU64; 4]>);
#[cfg(any(test, feature = "test-support"))]
impl AcquisitionCount {
    fn new(budget: &StoreCacheBudget) -> Self {
        use std::sync::atomic::Ordering;
        let counts = budget.rust_frontier_counts.clone();
        let active = counts[2].fetch_add(1, Ordering::SeqCst) + 1;
        counts[3].fetch_max(active, Ordering::SeqCst);
        Self(counts)
    }
}
#[cfg(any(test, feature = "test-support"))]
impl Drop for AcquisitionCount {
    fn drop(&mut self) {
        let previous = self.0[2].fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        debug_assert!(previous > 0);
    }
}

pub(super) struct AcquiredFrontier {
    pub(super) consumer: [u8; 32],
    pub(super) frontier: BudgetedValue<RustContentFrontier>,
    pub(super) evidence: BudgetedValue<ForeignEvidenceArena>,
    // Required, request-owned proofs stay charged even when optional cache
    // admission refuses. Their backing dies with this acquisition.
    _charge: AllocationCharge,
    #[cfg(any(test, feature = "test-support"))]
    _count: AcquisitionCount,
}
impl AcquiredFrontier {
    pub(super) fn new(
        budget: &StoreCacheBudget,
        consumer: [u8; 32],
        frontier: BudgetedValue<RustContentFrontier>,
        evidence: BudgetedValue<ForeignEvidenceArena>,
    ) -> Self {
        fn request_bytes<T: RetainedBytes>(value: &BudgetedValue<T>) -> usize {
            match value {
                BudgetedValue::Retained(_) => 0,
                BudgetedValue::RequestOwned { value, .. } => {
                    brokk_bifrost_core::allocation_size::allocation_size(
                        std::mem::size_of::<T>() + 2 * std::mem::size_of::<usize>(),
                    ) + value.retained_bytes()
                        - std::mem::size_of::<T>()
                }
            }
        }
        let bytes = request_bytes(&frontier) + request_bytes(&evidence);
        let charge = AllocationCharge::acquire_required(&budget.owner, bytes);
        Self {
            consumer,
            frontier,
            evidence,
            _charge: charge,
            #[cfg(any(test, feature = "test-support"))]
            _count: AcquisitionCount::new(budget),
        }
    }
}

pub(super) struct FrontierMetadata<'a> {
    pub(super) raw_input: [u8; 32],
    pub(super) content_key: TopologyDigest,
    pub(super) publication_context: Option<[u8; 32]>,
    pub(super) availability: &'a [Availability],
    pub(super) identities: &'a [ProviderIdentity],
    pub(super) members: &'a [ReaderMember],
}

pub(super) enum FrontierCandidate {
    Hot(AcquiredFrontier),
    Durable(DurableFrontier),
}

impl FrontierCandidate {
    pub(super) fn consumer(&self) -> [u8; 32] {
        match self {
            Self::Hot(hot) => hot.consumer,
            Self::Durable(durable) => durable.consumer,
        }
    }

    pub(super) fn metadata(&self) -> FrontierMetadata<'_> {
        match self {
            Self::Hot(hot) => {
                let frontier = &hot.frontier;
                FrontierMetadata {
                    raw_input: frontier.raw_input,
                    content_key: frontier.content_key,
                    publication_context: frontier.publication_context,
                    availability: &frontier.availability,
                    identities: &frontier.identities,
                    members: &frontier.readers,
                }
            }
            Self::Durable(frontier) => FrontierMetadata {
                raw_input: frontier.raw_input,
                content_key: frontier.content_key,
                publication_context: frontier.publication_context,
                availability: &frontier.availability,
                identities: &frontier.identities,
                members: &frontier.members,
            },
        }
    }

    pub(super) fn advance_identities(
        &self,
        budget: &StoreCacheBudget,
        snapshot: &WorkspaceSnapshotId,
        identities: Vec<ProviderIdentity>,
    ) {
        // Only an acquisition of a complete, digest-bound hot arena can
        // advance cache identities. A scoped durable proof is request-local.
        if let Self::Hot(hot) = self {
            budget.advance_rust_frontier_identities(
                snapshot,
                hot.consumer,
                &hot.frontier,
                identities,
            );
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ReaderMetadata {
    provider_id: i64,
    reader_set_id: i64,
    member: ReaderMember,
    key_count: i64,
    footprint_complete: bool,
    footprint_digest: [u8; 32],
}

pub(super) struct DurableFrontier {
    pub(super) global: bool,
    consumer: [u8; 32],
    raw_input: [u8; 32],
    content_key: TopologyDigest,
    publication_context: Option<[u8; 32]>,
    availability: Vec<Availability>,
    identities: Vec<ProviderIdentity>,
    members: Vec<ReaderMember>,
    providers: Vec<(i64, [u8; 32])>,
    readers: BTreeMap<i64, ReaderMetadata>,
    footprint_count: i64,
    // Required charge for the member metadata above, held until the cold
    // proof drops, whichever way verification returns.
    _charge: AllocationCharge,
    #[cfg(any(test, feature = "test-support"))]
    _count: AcquisitionCount,
}

pub(super) struct ScopedEvidence {
    pub(super) arena: ForeignEvidenceArena,
    // SQLite IDs remain valid only in the acquisition's pinned snapshot.
    // The value is the member's reader_set_id and its footprint completeness.
    durable_readers: BTreeMap<ReaderMember, (i64, bool)>,
    _charge: AllocationCharge,
}
impl ScopedEvidence {
    pub(super) fn sql_disjoint(
        &self,
        conn: &Connection,
        budget: &StoreCacheBudget,
        member: ReaderMember,
        changes: &foreign_capture::SummaryChanges,
    ) -> Result<bool> {
        let &(id, complete) = self
            .durable_readers
            .get(&member)
            .expect("validated arena member has durable metadata");
        if !complete {
            return Ok(false);
        }
        let encoded = serde_json::to_string(changes).expect("string buckets serialize");
        let _charge = AllocationCharge::acquire_required(
            &budget.owner,
            brokk_bifrost_core::allocation_size::allocation_size(encoded.capacity()),
        );
        Ok(!conn
            .prepare_cached(CONFLICTING_FOOTPRINT_SQL)?
            .exists(params![id, encoded])?)
    }
}

const FRONTIER_INTEGRITY_PREFIX: &str = "Rust durable frontier evidence: ";
fn corrupt(detail: impl std::fmt::Display) -> StoreError {
    StoreError::corrupt(format!("{FRONTIER_INTEGRITY_PREFIX}{detail}"))
}

// Only errors created by the frontier decoder are optional-candidate
// failures. In particular, a SQLite database-corrupt error is not one.
pub(super) fn is_candidate_integrity_error(error: &StoreError) -> bool {
    error.is_corrupt() && error.to_string().starts_with(FRONTIER_INTEGRITY_PREFIX)
}

pub(super) fn is_candidate_column_error(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::IntegralValueOutOfRange(..)
            | rusqlite::Error::FromSqlConversionFailure(..)
    )
}

fn frontier_column<T: rusqlite::types::FromSql>(
    row: &rusqlite::Row<'_>,
    index: usize,
    global: bool,
) -> Result<T> {
    row.get(index).map_err(|error| {
        if global && is_candidate_column_error(&error) {
            corrupt(format!("invalid frontier column {index}: {error}"))
        } else {
            error.into()
        }
    })
}
fn digest(value: Vec<u8>) -> Result<[u8; 32]> {
    super::rust_crates::crate_key_from_row(value).map_err(corrupt)
}
/// Streaming canonical digest over one reader set's persisted `rust_frontier_footprints_v3`
/// rows in primary-key order. Produces an explicit empty digest
/// when a reader has zero footprint rows (incomplete or empty bucket set).
struct FootprintDigestHasher {
    hasher: CanonicalHasher,
    row_count: u64,
}

impl FootprintDigestHasher {
    fn new() -> Self {
        Self {
            hasher: CanonicalHasher::new(b"bifrost-rust-frontier-reader-footprint:v2"),
            row_count: 0,
        }
    }

    fn push_row(
        &mut self,
        family: &str,
        module_any: bool,
        module_path: &str,
        name_any: bool,
        name: &str,
    ) {
        self.hasher.field("family", family.as_bytes());
        self.hasher.field("module_any", &[u8::from(module_any)]);
        self.hasher.field("module_path", module_path.as_bytes());
        self.hasher.field("name_any", &[u8::from(name_any)]);
        self.hasher.field("name", name.as_bytes());
        self.row_count += 1;
    }

    fn finish(mut self) -> [u8; 32] {
        self.hasher
            .field("row_count", &self.row_count.to_le_bytes());
        self.hasher.finish()
    }
}

type FootprintRow<'a> = (&'static str, bool, &'a str, bool, &'a str);

/// Match SQLite's INTEGER and BINARY primary-key order: concrete fields
/// precede wildcards, regardless of the ordering of the source buckets.
fn canonical_footprint_rows<'a>(
    buckets: &'a [foreign_capture::Footprint],
    owner: &RetentionBudget,
) -> (Vec<FootprintRow<'a>>, AllocationCharge) {
    let mut rows: Vec<FootprintRow<'_>> =
        Vec::with_capacity(buckets.iter().map(|bucket| bucket.families.len()).sum());
    let charge = AllocationCharge::acquire_required(
        owner,
        brokk_bifrost_core::hash::allocated_vec_slot_bytes(&rows),
    );
    for bucket in buckets {
        for &family in bucket.families {
            rows.push((
                family,
                bucket.module.is_none(),
                bucket.module.as_deref().unwrap_or_default(),
                bucket.name.is_none(),
                bucket.name.as_deref().unwrap_or_default(),
            ));
        }
    }
    rows.sort_unstable_by_key(|&(family, module_any, module_path, name_any, name)| {
        (
            family,
            u8::from(module_any),
            module_path,
            u8::from(name_any),
            name,
        )
    });
    rows.dedup();
    (rows, charge)
}

fn reader_footprint_digest(rows: &[FootprintRow<'_>]) -> [u8; 32] {
    let mut hasher = FootprintDigestHasher::new();
    for &(family, module_any, module_path, name_any, name) in rows {
        hasher.push_row(family, module_any, module_path, name_any, name);
    }
    hasher.finish()
}

/// Durable v2 header integrity proof stored in
/// `rust_content_frontiers.captured_identities_digest`. Authenticates both the
/// captured provider publication identities and each reader's
/// `(footprint_complete, footprint_digest)` so tampering a footprint row and
/// its reader digest together cannot pass shortcut or header verification.
fn frontier_header_digest(
    identities: &[ProviderIdentity],
    reader_footprints: &[ReaderFootprintMetadata],
) -> [u8; 32] {
    let mut sorted_identities = identities.to_vec();
    sorted_identities.sort_unstable();
    let mut sorted_readers = reader_footprints.to_vec();
    sorted_readers.sort_unstable();
    let mut hasher = CanonicalHasher::new(b"bifrost-rust-frontier-header-integrity:v2");
    hasher.sequence(
        "providers",
        &sorted_identities,
        |hasher, (unit, publication)| {
            hasher.field("provider_unit", unit);
            match publication {
                Some(digest) => {
                    hasher.field("present", &[1]);
                    hasher.field("captured_publication_digest", digest.as_bytes());
                }
                None => {
                    hasher.field("present", &[0]);
                }
            }
        },
    );
    hasher.sequence(
        "reader_footprints",
        &sorted_readers,
        |hasher, (unit, reader, complete, footprint_digest)| {
            hasher.field("provider_unit", unit);
            hasher.field("reader", reader.as_str().as_bytes());
            hasher.field("footprint_complete", &[u8::from(*complete)]);
            hasher.field("footprint_digest", footprint_digest);
        },
    );
    hasher.finish()
}
fn availability(value: &str) -> Result<TopologyAvailability> {
    match value {
        "present" => Ok(TopologyAvailability::Present),
        "absent" => Ok(TopologyAvailability::Absent),
        "unavailable" => Ok(TopologyAvailability::Unavailable),
        _ => Err(corrupt(format!("invalid availability {value:?}"))),
    }
}
fn availability_label(value: TopologyAvailability) -> &'static str {
    match value {
        TopologyAvailability::Present => "present",
        TopologyAvailability::Absent => "absent",
        TopologyAvailability::Unavailable => "unavailable",
    }
}
fn read_kind(value: &str) -> Result<ReadKind> {
    match value {
        "reexport_hop" => Ok(ReadKind::ReexportHop),
        "module_hop" => Ok(ReadKind::ModuleHop),
        "endpoint" => Ok(ReadKind::Endpoint),
        "absence" => Ok(ReadKind::Absence),
        "closure_bindings" => Ok(ReadKind::ClosureBindings),
        "trait_endpoint" => Ok(ReadKind::TraitEndpoint),
        _ => Err(corrupt(format!("invalid read kind {value:?}"))),
    }
}
fn kind_label(value: ReadKind) -> &'static str {
    match value {
        ReadKind::ReexportHop => "reexport_hop",
        ReadKind::ModuleHop => "module_hop",
        ReadKind::Endpoint => "endpoint",
        ReadKind::Absence => "absence",
        ReadKind::ClosureBindings => "closure_bindings",
        ReadKind::TraitEndpoint => "trait_endpoint",
    }
}
fn reader(value: &str) -> Result<Reader> {
    Reader::ALL
        .iter()
        .copied()
        .find(|reader| reader.as_str() == value)
        .ok_or_else(|| corrupt(format!("unknown reader {value:?}")))
}

/// One persisted reader key, the inverse of `decode_keys`.
// A JSON encoder whose buffer is charged to `owner` as it grows, so a wide
// payload is accounted while it is written, and which stops writing once
// `cancellation` fires.
struct ChargedJson<'a> {
    owner: &'a brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &'a CancellationToken,
    bytes: Vec<u8>,
    charged: usize,
    charges: Vec<AllocationCharge>,
}
impl<'a> ChargedJson<'a> {
    fn new(
        owner: &'a brokk_bifrost_core::retention_budget::RetentionBudget,
        cancellation: &'a CancellationToken,
    ) -> Self {
        Self {
            owner,
            cancellation,
            bytes: Vec::new(),
            charged: 0,
            charges: Vec::new(),
        }
    }
    /// The store error for a failed write: the typed cancellation when the
    /// token stopped it.
    fn error(&self, error: serde_json::Error) -> StoreError {
        if self.cancellation.is_cancelled() {
            StoreError::cancelled("frontier evidence encoding cancelled")
        } else {
            corrupt(error)
        }
    }
}
impl std::io::Write for ChargedJson<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.cancellation.is_cancelled() {
            // Not Interrupted: write_all retries that kind forever.
            return Err(std::io::Error::other(
                "frontier evidence encoding cancelled",
            ));
        }
        self.bytes.extend_from_slice(data);
        let backing = allocation_size(self.bytes.capacity());
        if backing > self.charged {
            self.charges.push(AllocationCharge::acquire_required(
                self.owner,
                backing - self.charged,
            ));
            self.charged = backing;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
// One reader's persisted key array, serialized from the borrowed keys and
// digests without collecting them first.
struct PersistedKeys<'a>(&'a WitnessEvidence);
impl serde::Serialize for PersistedKeys<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(
            self.0
                .keys
                .iter()
                .zip(&self.0.key_digests)
                .map(|(key, digest)| PersistedKey(key, digest)),
        )
    }
}
struct PersistedKey<'a>(&'a LookupKey, &'a [u8; 32]);
impl serde::Serialize for PersistedKey<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let kind = self.0.kind();
        let mut seq = serializer.serialize_seq(Some(2 + kind.field_count()))?;
        seq.serialize_element(kind.as_str())?;
        seq.serialize_element(&lower_hex_string(self.1))?;
        for field in self.0.fields() {
            seq.serialize_element(field)?;
        }
        seq.end()
    }
}

pub(in crate::analyzer::store) fn decode_keys(
    unit_key: [u8; 32],
    reader: Reader,
    text: &str,
) -> Result<WitnessEvidence> {
    // A malformed positional array is never an empty read: each element is
    // [kind, canonical_digest_hex, field...] with the kind's exact field count
    // and types (`LookupKey::from_fields`).
    let rows: Vec<Vec<serde_json::Value>> = serde_json::from_str(text)
        .map_err(|error| corrupt(format!("{} keys: {error}", reader.as_str())))?;
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let mut row = row.into_iter();
        let (Some(serde_json::Value::String(kind)), Some(serde_json::Value::String(canonical))) =
            (row.next(), row.next())
        else {
            return Err(corrupt(format!(
                "{} key has no kind and digest",
                reader.as_str()
            )));
        };
        let key_kind = foreign_capture::KeyKind::from_label(&kind)
            .ok_or_else(|| corrupt(format!("invalid key kind {kind:?}")))?;
        let fields = row
            .map(|field| match field {
                serde_json::Value::String(text) => Ok(text),
                other => Err(corrupt(format!("invalid {kind} key field {other:?}"))),
            })
            .collect::<Result<Vec<_>>>()?;
        let key = LookupKey::from_fields(unit_key, key_kind, fields).map_err(corrupt)?;
        if !reader.valid_key_schema(&key) {
            return Err(corrupt(format!(
                "invalid or duplicate {} key {key:?}",
                reader.as_str()
            )));
        }
        let canonical =
            parse_lower_sha256(&canonical).ok_or_else(|| corrupt("invalid canonical digest"))?;
        keys.push((key, canonical));
    }
    keys.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    if keys.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(corrupt(format!("duplicate logical keys: {keys:?}")));
    }
    foreign_capture::evidence(reader, keys)
        .pop()
        .ok_or_else(|| corrupt("empty reader keys"))
}

/// The caller pins the SQLite snapshot through selection and evidence replay.
pub(super) fn acquire(
    conn: &Connection,
    budget: &StoreCacheBudget,
    snapshot: &WorkspaceSnapshotId,
    selected: SelectedFrontier,
    raw_input: Option<&[u8; 32]>,
    cancellation: &CancellationToken,
) -> Result<Option<FrontierCandidate>> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("frontier reload cancelled"));
    }
    let consumer = selected.unit_key;
    let content = selected.content_key;
    let acquired =
        if let Some(frontier) = budget.acquire_rust_frontier(snapshot, &consumer, &content) {
            raw_input
                .is_none_or(|raw| raw == &frontier.frontier.raw_input)
                .then_some(FrontierCandidate::Hot(frontier))
        } else {
            load_header(conn, budget, snapshot, consumer, content, raw_input, None)
                .map_err(|error| error.context(format!("reload Rust frontier {consumer:?}")))?
                .map(FrontierCandidate::Durable)
        };
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("frontier reload cancelled"));
    }
    Ok(acquired)
}

pub(super) enum GlobalFrontierAcquisition {
    Missing,
    Corrupt,
    Acquired(Box<FrontierCandidate>),
}

pub(super) enum GlobalFrontierCopy {
    Copied,
    Missing,
    Corrupt,
}

/// Acquire a bounded discovery candidate without importing its workspace's
/// hot cache. Provider selections are still verified in the caller's snapshot.
pub(super) fn acquire_global(
    conn: &Connection,
    budget: &StoreCacheBudget,
    snapshot: &WorkspaceSnapshotId,
    selected: SelectedFrontier,
    raw_input: &[u8; 32],
    frontier_id: i64,
    cancellation: &CancellationToken,
) -> Result<GlobalFrontierAcquisition> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("frontier reload cancelled"));
    }
    let candidate = match load_header(
        conn,
        budget,
        snapshot,
        selected.unit_key,
        selected.content_key,
        Some(raw_input),
        Some(frontier_id),
    ) {
        Ok(Some(candidate)) => {
            GlobalFrontierAcquisition::Acquired(Box::new(FrontierCandidate::Durable(candidate)))
        }
        Ok(None) => GlobalFrontierAcquisition::Missing,
        Err(error) if is_candidate_integrity_error(&error) => GlobalFrontierAcquisition::Corrupt,
        Err(error) => return Err(error),
    };
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("frontier reload cancelled"));
    }
    Ok(candidate)
}

/// Validate every reader set before it can be imported into another workspace.
/// Normal verification can skip unchanged providers; publication cannot carry
/// their unchecked payload across that boundary.
pub(super) fn validate_global_payload(
    conn: &Connection,
    budget: &StoreCacheBudget,
    candidate: &FrontierCandidate,
    cancellation: &CancellationToken,
) -> Result<bool> {
    let FrontierCandidate::Durable(frontier) = candidate else {
        unreachable!("global candidates are always durable")
    };
    let _provider_charge = AllocationCharge::acquire_required(
        &budget.owner,
        allocation_size(
            frontier.availability.len()
                * (std::mem::size_of::<[u8; 32]>() + std::mem::size_of::<usize>()),
        ),
    );
    let providers = frontier
        .availability
        .iter()
        .map(|(unit, _, _)| *unit)
        .collect();
    match frontier.load_evidence(conn, budget, &providers, cancellation) {
        Ok(scope) => Ok(if frontier.members.is_empty() {
            frontier.footprint_count == 0
        } else {
            scope.is_some()
        }),
        Err(error) if is_candidate_integrity_error(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Copy a previously verified global candidate into the destination while
/// SQLite's write lock excludes GC and concurrent publication. Reader sets are
/// immutable shared objects, as in workspace seeding. Keep the source's captured
/// provider identities: later verification must replay any changed providers.
#[allow(clippy::too_many_arguments)]
pub(super) fn copy_global_frontier(
    conn: &Connection,
    budget: &StoreCacheBudget,
    snapshot: &WorkspaceSnapshotId,
    selected: SelectedFrontier,
    raw_input: &[u8; 32],
    frontier_id: i64,
    original: &FrontierCandidate,
    summary: i64,
    context: &[u8; 32],
    attested: bool,
    cancellation: &CancellationToken,
) -> Result<GlobalFrontierCopy> {
    let current = match acquire_global(
        conn,
        budget,
        snapshot,
        selected,
        raw_input,
        frontier_id,
        cancellation,
    )? {
        GlobalFrontierAcquisition::Acquired(candidate) => match *candidate {
            FrontierCandidate::Durable(current) => current,
            FrontierCandidate::Hot(_) => unreachable!("global candidates are durable"),
        },
        GlobalFrontierAcquisition::Missing => return Ok(GlobalFrontierCopy::Missing),
        GlobalFrontierAcquisition::Corrupt => return Ok(GlobalFrontierCopy::Corrupt),
    };
    let FrontierCandidate::Durable(original) = original else {
        unreachable!("global candidates are always durable")
    };
    if current.consumer != original.consumer
        || current.raw_input != original.raw_input
        || current.content_key != original.content_key
        || current.availability != original.availability
        || current.identities != original.identities
        || current.members != original.members
        || current.providers != original.providers
        || current.readers != original.readers
        || current.footprint_count != original.footprint_count
    {
        return Ok(GlobalFrontierCopy::Missing);
    }
    let source_workspace: String = conn
        .prepare_cached("SELECT workspace_id FROM rust_content_frontiers WHERE frontier_id=?1")?
        .query_row([frontier_id], |row| row.get(0))?;
    if source_workspace == snapshot.workspace_id.as_str() {
        conn.prepare_cached("UPDATE rust_content_frontiers SET summary_id=?1,publication_context=?2,attested=?4 WHERE frontier_id=?3")?
            .execute(params![summary, context.as_slice(), frontier_id, attested])?;
        return Ok(GlobalFrontierCopy::Copied);
    }
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("frontier publication cancelled"));
    }
    conn.prepare_cached("DELETE FROM rust_content_frontiers WHERE workspace_id=?1 AND generation=?2 AND consumer_unit=?3 AND content_key=?4")?
        .execute(params![snapshot.workspace_id.as_str(), snapshot.generation.0,
            selected.unit_key.as_slice(), selected.content_key.as_slice()])?;
    conn.prepare_cached("INSERT INTO rust_content_frontiers(workspace_id,generation,consumer_unit,summary_id,attested,raw_input,content_key,derivation_identity,captured_identities_digest,publication_context,provider_count,reader_count,key_count,footprint_count)
        SELECT ?1,generation,consumer_unit,?3,?5,raw_input,content_key,derivation_identity,captured_identities_digest,?4,provider_count,reader_count,key_count,footprint_count
        FROM rust_content_frontiers WHERE frontier_id=?2")?
        .execute(params![snapshot.workspace_id.as_str(), frontier_id, summary, context.as_slice(), attested])?;
    let destination = conn.last_insert_rowid();
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("frontier publication cancelled"));
    }
    conn.prepare_cached("INSERT INTO rust_frontier_providers(frontier_id,provider_unit,captured_publication_digest,availability,read_kind)
        SELECT ?1,provider_unit,captured_publication_digest,availability,read_kind
        FROM rust_frontier_providers WHERE frontier_id=?2")?.execute(params![destination, frontier_id])?;
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("frontier publication cancelled"));
    }
    conn.prepare_cached("INSERT INTO rust_frontier_readers_v2(provider_id,reader,reader_set_id,expected_digest)
        SELECT dp.provider_id,r.reader,r.reader_set_id,r.expected_digest FROM rust_frontier_providers sp
        JOIN rust_frontier_providers dp ON dp.frontier_id=?1 AND dp.provider_unit=sp.provider_unit
        JOIN rust_frontier_readers_v2 r ON r.provider_id=sp.provider_id WHERE sp.frontier_id=?2")?
        .execute(params![destination, frontier_id])?;
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("frontier publication cancelled"));
    }
    Ok(GlobalFrontierCopy::Copied)
}

#[allow(clippy::too_many_arguments)]
fn load_header(
    conn: &Connection,
    budget: &StoreCacheBudget,
    snapshot: &WorkspaceSnapshotId,
    consumer: [u8; 32],
    content: TopologyDigest,
    raw_input: Option<&[u8; 32]>,
    global_frontier: Option<i64>,
) -> Result<Option<DurableFrontier>> {
    let _timing = crate::profiling::scope("rust_crates.frontier_reload.header_sql");
    // Header and member metadata, including an empty frontier's single root.
    let timing = crate::profiling::scope("rust_crates.frontier_reload.header_sql");
    let mut statement = conn.prepare_cached(if global_frontier.is_some() {
        GLOBAL_HEADER_SQL
    } else {
        HEADER_SQL.as_str()
    })?;
    let mut rows = if let Some(frontier_id) = global_frontier {
        statement.query(params![
            frontier_id,
            consumer.as_slice(),
            content.as_slice(),
            producer_identity().as_slice(),
            raw_input
                .expect("global discovery has a raw input")
                .as_slice(),
            snapshot.generation.0
        ])?
    } else {
        statement.query(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            consumer.as_slice(),
            snapshot.revision,
            content.as_slice(),
            producer_identity().as_slice(),
            raw_input.map(|raw| raw.as_slice())
        ])?
    };
    let Some(first) = rows.next()? else {
        return Ok(None);
    };
    let owning: i64 = frontier_column(first, 19, global_frontier.is_some())?;
    let selected_owner: i64 = frontier_column(first, 20, global_frontier.is_some())?;
    if owning != selected_owner {
        return Err(corrupt(format!(
            "owning summary {owning} differs from selected summary {selected_owner}"
        )));
    }
    let raw_input = digest(frontier_column(first, 1, global_frontier.is_some())?)?;
    let publication_context =
        frontier_column::<Option<Vec<u8>>>(first, 2, global_frontier.is_some())?
            .map(digest)
            .transpose()?;
    let counts: (i64, i64, i64, i64) = (
        frontier_column(first, 3, global_frontier.is_some())?,
        frontier_column(first, 4, global_frontier.is_some())?,
        frontier_column(first, 5, global_frontier.is_some())?,
        frontier_column(first, 6, global_frontier.is_some())?,
    );
    let stored_header_digest = digest(frontier_column(first, 21, global_frontier.is_some())?)?;
    let mut members = HeaderMembers::default();
    // The member maps and the vectors validate builds are charged as they
    // grow, until the returned frontier's own charge covers what it keeps.
    let mut building = ChunkedCharge::new(&budget.owner);
    let mut row = Some(first);
    while let Some(at) = row {
        members.push_row(at, global_frontier.is_some())?;
        building.cover(members.verification_bytes());
        row = rows.next()?;
    }
    drop(rows);
    drop(statement);
    drop(timing);
    let (reads, members, identities, providers, readers) =
        members.validate(&raw_input, content, counts, stored_header_digest)?;
    #[cfg(any(test, feature = "test-support"))]
    budget.rust_frontier_counts[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let availability: Vec<_> = reads
        .into_iter()
        .map(|read| (read.unit_key, read.availability, read.kind))
        .collect();
    let providers: Vec<_> = providers
        .into_iter()
        .map(|(id, (unit, _, _, _))| (id, unit))
        .collect();
    use brokk_bifrost_core::hash::{allocated_vec_slot_bytes, btree_map_slot_bytes};
    let charge = AllocationCharge::acquire_required(
        &budget.owner,
        allocated_vec_slot_bytes(&availability)
            + allocated_vec_slot_bytes(&identities)
            + allocated_vec_slot_bytes(&members)
            + allocated_vec_slot_bytes(&providers)
            + allocation_size(btree_map_slot_bytes(&readers))
            + if global_frontier.is_some() {
                allocation_size(std::mem::size_of::<FrontierCandidate>())
            } else {
                0
            },
    );
    drop(building);
    Ok(Some(DurableFrontier {
        global: global_frontier.is_some(),
        consumer,
        raw_input,
        content_key: content,
        publication_context,
        availability,
        identities,
        members,
        providers,
        readers,
        footprint_count: counts.3,
        _charge: charge,
        #[cfg(any(test, feature = "test-support"))]
        _count: AcquisitionCount::new(budget),
    }))
}

type ProviderMember = (
    [u8; 32],
    Option<SummaryDigest>,
    TopologyAvailability,
    ReadKind,
);
type ValidatedMembers = (
    Vec<TopologyRead>,
    Vec<ReaderMember>,
    Vec<ProviderIdentity>,
    BTreeMap<i64, ProviderMember>,
    BTreeMap<i64, ReaderMetadata>,
);

// Provider and reader metadata of one frontier header, read from columns 7-18
// of HEADER_SQL or HEADER_MEMBERS_SQL. Never reads reader keys.
#[derive(Default)]
struct HeaderMembers {
    providers: BTreeMap<i64, ProviderMember>,
    readers: BTreeMap<i64, ReaderMetadata>,
}

impl HeaderMembers {
    /// Bytes the member maps hold, plus the read, member (sorted copy and
    /// digest input), reader-footprint, and identity vectors that `validate`
    /// builds from them.
    fn verification_bytes(&self) -> usize {
        use brokk_bifrost_core::hash::btree_map_slot_bytes;
        btree_map_slot_bytes(&self.providers)
            + btree_map_slot_bytes(&self.readers)
            + self.providers.len()
                * (std::mem::size_of::<TopologyRead>() + std::mem::size_of::<ProviderIdentity>())
            + self.readers.len()
                * (2 * std::mem::size_of::<ReaderMember>()
                    + std::mem::size_of::<ReaderFootprintMetadata>())
    }

    fn push_row(&mut self, at: &rusqlite::Row<'_>, global: bool) -> Result<()> {
        let Some(provider) = frontier_column::<Option<i64>>(at, 7, global)? else {
            return Ok(());
        };
        let unit = digest(frontier_column(at, 8, global)?)?;
        let identity = frontier_column::<Option<SummaryDigest>>(at, 9, global)?;
        let available = availability(&frontier_column::<String>(at, 10, global)?)?;
        let kind = read_kind(&frontier_column::<String>(at, 11, global)?)?;
        self.providers
            .insert(provider, (unit, identity, available, kind));
        if let Some(reader_id) = frontier_column::<Option<i64>>(at, 12, global)? {
            let footprint_digest = match frontier_column::<Option<Vec<u8>>>(at, 17, global)? {
                Some(bytes) => digest(bytes)?,
                None => return Err(corrupt("missing reader footprint digest")),
            };
            let entry = ReaderMetadata {
                provider_id: provider,
                reader_set_id: frontier_column(at, 18, global)?,
                member: (
                    unit,
                    reader(&frontier_column::<String>(at, 13, global)?)?,
                    digest(frontier_column(at, 14, global)?)?,
                ),
                key_count: frontier_column(at, 15, global)?,
                footprint_complete: match frontier_column::<i64>(at, 16, global)? {
                    0 => false,
                    1 => true,
                    value => {
                        return Err(corrupt(format!("invalid footprint completeness {value}")));
                    }
                },
                footprint_digest,
            };
            if self.readers.insert(reader_id, entry).is_some() {
                return Err(corrupt("duplicate reader metadata"));
            }
        }
        Ok(())
    }

    /// The header-level proof: member counts, the root content digest over
    /// the reader-digest inventory, and the header integrity digest binding
    /// captured provider identities and reader footprint metadata.
    fn validate(
        self,
        raw_input: &[u8; 32],
        content: TopologyDigest,
        counts: (i64, i64, i64, i64),
        stored_header_digest: [u8; 32],
    ) -> Result<ValidatedMembers> {
        let HeaderMembers { providers, readers } = self;
        let key_count = readers.values().try_fold(0i64, |sum, reader| {
            if reader.key_count <= 0 {
                return Err(corrupt("nonpositive reader key count"));
            }
            sum.checked_add(reader.key_count)
                .ok_or_else(|| corrupt("reader key count overflow"))
        })?;
        if providers.len() as i64 != counts.0
            || readers.len() as i64 != counts.1
            || key_count != counts.2
            || counts.3 < 0
        {
            return Err(corrupt(format!(
                "partial members: expected={counts:?}, key_count={key_count}, providers={providers:?}, readers={readers:?}"
            )));
        }
        let mut reads: Vec<_> = providers
            .values()
            .map(|&(unit, _, availability, kind)| TopologyRead {
                unit_key: unit,
                selected: None,
                summary: None,
                availability,
                kind,
            })
            .collect();
        reads.sort_unstable_by_key(|read| read.unit_key);
        let mut members: Vec<_> = readers.values().map(|reader| reader.member).collect();
        members.sort_unstable();
        if reads
            .windows(2)
            .any(|pair| pair[0].unit_key == pair[1].unit_key)
            || members
                .windows(2)
                .any(|pair| (pair[0].0, pair[0].1) == (pair[1].0, pair[1].1))
        {
            return Err(corrupt("duplicate logical members"));
        }
        if derivation::topology_content_key_from_members(raw_input, &reads, members.clone())
            != content
        {
            return Err(corrupt("root content digest mismatch"));
        }
        let mut identities: Vec<_> = providers
            .values()
            .map(|&(unit, identity, _, _)| (unit, identity))
            .collect();
        identities.sort_unstable();
        let reader_footprints: Vec<ReaderFootprintMetadata> = readers
            .values()
            .map(|reader| {
                (
                    reader.member.0,
                    reader.member.1,
                    reader.footprint_complete,
                    reader.footprint_digest,
                )
            })
            .collect();
        if frontier_header_digest(&identities, &reader_footprints) != stored_header_digest {
            return Err(corrupt("frontier header integrity digest mismatch"));
        }
        Ok((reads, members, identities, providers, readers))
    }
}

// Header and member metadata of selected frontiers, in HEADER_SQL's column
// layout for the members, ordered so each frontier's rows are adjacent.
const HEADER_MEMBERS_SQL: &str = "SELECT f.frontier_id,f.raw_input,f.content_key,f.provider_count,f.reader_count,f.key_count,f.footprint_count,
            p.provider_id,p.provider_unit,p.captured_publication_digest,p.availability,p.read_kind,
            r.reader_id,r.reader,r.expected_digest,s.key_count,s.footprint_complete,s.footprint_digest,r.reader_set_id,
            f.captured_identities_digest
     FROM json_each(?1) selected JOIN rust_content_frontiers f ON f.frontier_id=selected.value
     LEFT JOIN rust_frontier_providers p USING(frontier_id)
     LEFT JOIN rust_frontier_readers_v2 r USING(provider_id)
     LEFT JOIN rust_frontier_reader_sets s ON s.reader_set_id=r.reader_set_id
     ORDER BY f.frontier_id,p.provider_unit,r.reader";

/// Run the header-level proof of `load_header` on every frontier in
/// `frontier_ids` (a JSON array of frontier ids) in one statement, for a
/// reader that uses the stored members without loading the proof. Damage
/// fails corrupt, as it does on load. Reader keys are never decoded.
/// Returns false when `cancellation` fires between frontiers.
/// Charges for header metadata while it is built, taken in chunks so a row
/// that adds one member does not take a charge of its own.
const HEADER_CHARGE_CHUNK: usize = 64 * 1024;

struct ChunkedCharge<'a> {
    owner: &'a RetentionBudget,
    charges: Vec<AllocationCharge>,
    charged: usize,
}
impl<'a> ChunkedCharge<'a> {
    fn new(owner: &'a RetentionBudget) -> Self {
        Self {
            owner,
            charges: Vec::new(),
            charged: 0,
        }
    }

    /// Hold charges for at least `live` bytes.
    fn cover(&mut self, live: usize) {
        if live > self.charged {
            let charge = (live - self.charged).div_ceil(HEADER_CHARGE_CHUNK) * HEADER_CHARGE_CHUNK;
            self.charges
                .push(AllocationCharge::acquire_required(self.owner, charge));
            self.charged += charge;
        }
    }

    fn clear(&mut self) {
        self.charges.clear();
        self.charged = 0;
    }
}

/// Which providers' readers inside excluded frontiers should have their
/// persisted `rust_frontier_footprints_v3` rows streamed and authenticated on the
/// family shortcut. Unchanged providers' footprints are never read.
pub(super) enum ShortcutFootprintScope<'a> {
    /// Authenticate footprints for only the named changed `(provider_unit,
    /// captured_publication_digest)` transitions.
    Providers(&'a BTreeSet<ProviderIdentity>),
    /// Authenticate footprints for every provider of the excluded frontiers
    /// (used by focused unit tests).
    #[cfg(test)]
    All,
}

impl ShortcutFootprintScope<'_> {
    fn includes(&self, identity: &ProviderIdentity) -> bool {
        match self {
            Self::Providers(changed) => changed.contains(identity),
            #[cfg(test)]
            Self::All => true,
        }
    }
}

/// `owner` is charged for each frontier's member maps, the vectors its proof
/// builds while that frontier is being verified, and the changed-reader digest
/// map streamed through `CHANGED_FOOTPRINTS_SQL`.
pub(super) fn verify_member_headers(
    conn: &Connection,
    frontier_ids: &str,
    scope: ShortcutFootprintScope<'_>,
    cancellation: &CancellationToken,
    owner: &RetentionBudget,
) -> Result<bool> {
    struct Header {
        frontier: i64,
        raw_input: [u8; 32],
        content: TopologyDigest,
        counts: (i64, i64, i64, i64),
        header_digest: [u8; 32],
        members: HeaderMembers,
    }
    fn finish(
        header: Option<Header>,
        scope: &ShortcutFootprintScope<'_>,
        changed_sets: &mut BTreeMap<i64, [u8; 32]>,
    ) -> Result<()> {
        let Some(header) = header else {
            return Ok(());
        };
        let (_, _, _, providers, readers) = header
            .members
            .validate(
                &header.raw_input,
                header.content,
                header.counts,
                header.header_digest,
            )
            .map_err(|error| {
                StoreError::corrupt(format!("frontier {}: {error}", header.frontier))
            })?;
        // Readers that share a set share its footprint digest, so each set is
        // authenticated once.
        for reader in readers.into_values() {
            let &(unit, identity, _, _) = &providers[&reader.provider_id];
            if scope.includes(&(unit, identity)) {
                changed_sets.insert(reader.reader_set_id, reader.footprint_digest);
            }
        }
        Ok(())
    }
    let mut statement = conn.prepare_cached(HEADER_MEMBERS_SQL)?;
    let mut rows = statement.query([frontier_ids])?;
    let mut current: Option<Header> = None;
    let mut changed_sets: BTreeMap<i64, [u8; 32]> = BTreeMap::new();
    // Charges for the current header only; they end when it is finished.
    let mut building = ChunkedCharge::new(owner);
    // Charges for the changed-reader digest map accumulated across excluded
    // frontiers until `verify_changed_footprints` finishes.
    let mut changed_charge = ChunkedCharge::new(owner);
    while let Some(at) = rows.next()? {
        let frontier: i64 = at.get(0)?;
        if current
            .as_ref()
            .is_none_or(|header| header.frontier != frontier)
        {
            finish(current.take(), &scope, &mut changed_sets)?;
            building.clear();
            changed_charge.cover(brokk_bifrost_core::hash::btree_map_slot_bytes(
                &changed_sets,
            ));
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            current = Some(Header {
                frontier,
                raw_input: digest(at.get(1)?)?,
                content: TopologyDigest(digest(at.get(2)?)?),
                counts: (at.get(3)?, at.get(4)?, at.get(5)?, at.get(6)?),
                header_digest: digest(at.get(19)?)?,
                members: HeaderMembers::default(),
            });
        }
        let members = &mut current.as_mut().expect("current frontier header").members;
        members.push_row(at, false)?;
        building.cover(members.verification_bytes());
    }
    finish(current, &scope, &mut changed_sets)?;
    building.clear();
    drop(rows);
    drop(statement);
    changed_charge.cover(brokk_bifrost_core::hash::btree_map_slot_bytes(
        &changed_sets,
    ));
    if changed_sets.is_empty() {
        return Ok(true);
    }
    verify_changed_footprints(conn, changed_sets, cancellation, owner)
}

fn verify_changed_footprints(
    conn: &Connection,
    mut expected_sets: BTreeMap<i64, [u8; 32]>,
    cancellation: &CancellationToken,
    owner: &RetentionBudget,
) -> Result<bool> {
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    let set_ids: Vec<i64> = expected_sets.keys().copied().collect();
    let _ids_vec_charge = AllocationCharge::acquire_required(
        owner,
        brokk_bifrost_core::hash::allocated_vec_slot_bytes(&set_ids),
    );
    let set_ids_json = serde_json::to_string(&set_ids).expect("reader set IDs serialize");
    let _ids_json_charge =
        AllocationCharge::acquire_required(owner, allocation_size(set_ids_json.capacity()));
    drop(set_ids);
    drop(_ids_vec_charge);

    let finish_reader = |current: Option<(i64, FootprintDigestHasher)>,
                         expected: &mut BTreeMap<i64, [u8; 32]>|
     -> Result<()> {
        let Some((set_id, hasher)) = current else {
            return Ok(());
        };
        let expected_digest = expected
            .remove(&set_id)
            .ok_or_else(|| corrupt(format!("unexpected footprint rows for reader set {set_id}")))?;
        if hasher.finish() != expected_digest {
            return Err(corrupt(format!(
                "reader set {set_id} footprint digest mismatch"
            )));
        }
        Ok(())
    };

    let parse_flag = |value: i64, column: &str| -> Result<bool> {
        match value {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(corrupt(format!("invalid footprint {column} flag {other}"))),
        }
    };

    let mut statement = conn.prepare_cached(CHANGED_FOOTPRINTS_SQL)?;
    let mut rows = statement.query([&set_ids_json])?;
    let mut current: Option<(i64, FootprintDigestHasher)> = None;
    let mut row_steps = 0usize;
    while let Some(row) = rows.next()? {
        row_steps += 1;
        let set_id: i64 = row.get(0)?;
        if current.as_ref().is_none_or(|&(id, _)| id != set_id) {
            finish_reader(current.take(), &mut expected_sets)?;
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            current = Some((set_id, FootprintDigestHasher::new()));
        } else if row_steps.is_multiple_of(256) && cancellation.is_cancelled() {
            return Ok(false);
        }
        if let Some(family) = row.get::<_, Option<String>>(1)? {
            let module_any = parse_flag(row.get(2)?, "module_any")?;
            let module_path: String = row.get(3)?;
            let name_any = parse_flag(row.get(4)?, "name_any")?;
            let name: String = row.get(5)?;
            current
                .as_mut()
                .expect("current reader set hasher")
                .1
                .push_row(&family, module_any, &module_path, name_any, &name);
        }
    }
    finish_reader(current, &mut expected_sets)?;
    if !expected_sets.is_empty() {
        return Err(corrupt(format!(
            "missing changed reader sets during footprint verification: {:?}",
            expected_sets.keys().collect::<Vec<_>>()
        )));
    }
    Ok(true)
}

impl DurableFrontier {
    pub(super) fn load_evidence(
        &self,
        conn: &Connection,
        budget: &StoreCacheBudget,
        changed: &BTreeSet<[u8; 32]>,
        cancellation: &CancellationToken,
    ) -> Result<Option<ScopedEvidence>> {
        let _timing = crate::profiling::scope("rust_crates.frontier_reload");
        let provider_ids: BTreeSet<_> = self
            .providers
            .iter()
            .filter_map(|&(id, unit)| changed.contains(&unit).then_some(id))
            .collect();
        let mut expected_readers: BTreeSet<_> = self
            .readers
            .iter()
            .filter_map(|(&id, reader)| provider_ids.contains(&reader.provider_id).then_some(id))
            .collect();
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("frontier reload cancelled"));
        }
        if expected_readers.is_empty() {
            return Ok(None);
        }
        let provider_ids_json =
            serde_json::to_string(&provider_ids).expect("provider IDs serialize");
        // An unchanged provider's key and footprint payload is unused. Validate
        // each payload when its provider needs proof, before using it to prune
        // or replay any read. The full metadata check already bound membership.
        // Stepping KEYS_SQL, decoding and checking each reader, and recomputing
        // its footprints alternate per row, so their times are summed into one
        // note instead of one span per reader.
        let timing = crate::profiling::scope("rust_crates.frontier_reload.keys");
        let mut lap = crate::profiling::enabled().then(std::time::Instant::now);
        let mut phases = [std::time::Duration::ZERO; 3];
        let mut mark = |phase: usize, lap: &mut Option<std::time::Instant>| {
            if let Some(at) = lap {
                let now = std::time::Instant::now();
                phases[phase] += now - *at;
                *at = now;
            }
        };
        let mut key_statement = conn.prepare_cached(KEYS_SQL)?;
        let mut key_rows = key_statement.query([&provider_ids_json])?;
        let reader_count = expected_readers.len();
        let (proof_storage_charge, mut proof_charges, mut proofs, mut proof_readers) = {
            let proof_charges = Vec::with_capacity(reader_count);
            let proofs = Vec::with_capacity(reader_count);
            // The reader row of each proof, in the same order.
            let proof_readers: Vec<i64> = Vec::with_capacity(reader_count);
            let charge = AllocationCharge::acquire_required(
                &budget.owner,
                allocation_size(proofs.capacity() * std::mem::size_of::<WitnessEvidence>())
                    + allocation_size(
                        proof_charges.capacity() * std::mem::size_of::<AllocationCharge>(),
                    )
                    + allocation_size(proof_readers.capacity() * std::mem::size_of::<i64>()),
            );
            (charge, proof_charges, proofs, proof_readers)
        };
        let mut durable_readers = BTreeMap::new();
        let mut key_count = 0;
        while let Some(row) = key_rows.next()? {
            mark(0, &mut lap);
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("frontier reload cancelled"));
            }
            let reader_id: i64 = frontier_column(row, 0, self.global)?;
            if !expected_readers.remove(&reader_id) {
                return Err(corrupt(format!("unexpected keys for reader {reader_id}")));
            }
            let metadata = &self.readers[&reader_id];
            let (unit, reader, expected) = metadata.member;
            let count = metadata.key_count;
            let complete = metadata.footprint_complete;
            let proof = decode_keys(
                unit,
                reader,
                &frontier_column::<String>(row, 1, self.global)?,
            )?;
            if proof.digest != expected || proof.keys.len() as i64 != count {
                return Err(corrupt(format!("reader {reader_id} digest/count mismatch")));
            }
            key_count += count;
            mark(1, &mut lap);
            proof_charges.push(AllocationCharge::acquire_required_with_control(
                &budget.owner,
                proof.retained_bytes() - std::mem::size_of_val(&proof),
            ));
            proofs.push(proof);
            proof_readers.push(reader_id);
            durable_readers.insert(metadata.member, (metadata.reader_set_id, complete));
        }
        mark(0, &mut lap);
        drop(key_rows);
        drop(key_statement);

        // Encode one reader's canonical footprint rows at a time. The JSON
        // bind stays batched without keeping a second frontier of owned strings.
        use serde::ser::{SerializeSeq, Serializer};
        let mut encoded = ChargedJson::new(&budget.owner, cancellation);
        let mut serializer = serde_json::Serializer::new(&mut encoded);
        let mut footprints = serializer
            .serialize_seq(None)
            .map_err(|error| ChargedJson::new(&budget.owner, cancellation).error(error))?;
        let mut footprint_count = 0i64;
        for (proof, &reader_id) in proofs.iter().zip(&proof_readers) {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("frontier reload cancelled"));
            }
            let metadata = &self.readers[&reader_id];
            let (set_id, complete) = (metadata.reader_set_id, metadata.footprint_complete);
            let buckets: Option<Vec<_>> = proof
                .keys
                .iter()
                .map(|key| proof.reader.footprint(key))
                .collect();
            if buckets.is_some() != complete {
                return Err(corrupt("footprint completeness mismatch"));
            }
            let _bucket_charge = buckets.as_ref().map(|buckets| {
                AllocationCharge::acquire_required(
                    &budget.owner,
                    buckets.retained_bytes() - std::mem::size_of_val(buckets),
                )
            });
            let (rows, _row_charge) =
                canonical_footprint_rows(buckets.as_deref().unwrap_or_default(), &budget.owner);
            if reader_footprint_digest(&rows) != metadata.footprint_digest {
                return Err(corrupt(format!(
                    "reader {reader_id} footprint digest mismatch"
                )));
            }
            footprint_count += rows.len() as i64;
            for (family, module_any, module_path, name_any, name) in rows {
                footprints
                    .serialize_element(&(
                        set_id,
                        family,
                        i64::from(module_any),
                        module_path,
                        i64::from(name_any),
                        name,
                    ))
                    .map_err(|error| ChargedJson::new(&budget.owner, cancellation).error(error))?;
            }
        }
        footprints
            .end()
            .map_err(|error| ChargedJson::new(&budget.owner, cancellation).error(error))?;
        mark(2, &mut lap);
        drop(timing);
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.frontier_reload phases consumer={} keys_sql={:?} decode_and_digest={:?} footprints={:?}",
                lower_hex_string(&self.consumer),
                phases[0],
                phases[1],
                phases[2]
            )
        });
        if !expected_readers.is_empty()
            || footprint_count > self.footprint_count
            || (provider_ids.len() == self.providers.len()
                && footprint_count != self.footprint_count)
        {
            return Err(corrupt(format!(
                "scoped member mismatch: missing readers={expected_readers:?}, scoped footprints={footprint_count}, full footprint count={}",
                self.footprint_count
            )));
        }
        // `encoded` holds the charges for its buffer until it drops below.
        let footprint_json =
            std::str::from_utf8(&encoded.bytes).expect("JSON serializer writes UTF-8");
        if conn
            .prepare_cached(VALIDATE_FOOTPRINTS_SQL)?
            .exists(params![provider_ids_json, footprint_json, footprint_count])?
        {
            return Err(corrupt(
                "persisted footprint set differs from validated keys",
            ));
        }
        drop(encoded);
        let timing = crate::profiling::scope("rust_crates.frontier_reload.arena");
        let (arena, _) = ForeignEvidenceArena::build(&proofs).map_err(|cause| {
            let detail = format!("construct scoped durable frontier arena: {cause:?}");
            if self.global {
                corrupt(detail)
            } else {
                StoreError::new(detail)
            }
        })?;
        drop(timing);
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.frontier_reload consumer={} providers={} readers={} keys={} footprints={} evidence_selects=3",
                lower_hex_string(&self.consumer),
                provider_ids.len(),
                proofs.len(),
                key_count,
                footprint_count
            )
        });
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("frontier reload cancelled"));
        }
        let charge = AllocationCharge::acquire_required(&budget.owner, arena.retained_bytes());
        // The new arena and decoded proofs have separate backing. Release
        // the decoded charges as soon as the arena owns the proof.
        drop(proofs);
        drop(proof_charges);
        drop(proof_storage_charge);
        Ok(Some(ScopedEvidence {
            arena,
            durable_readers,
            _charge: charge,
        }))
    }
}

/// Bind the actual selected captures before publishing a consumer. Only an
/// intact selected summary with its publication context can certify the capture.
pub(super) fn publication_identities(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    reads: &[TopologyRead],
    owner: &RetentionBudget,
) -> Result<Vec<([u8; 32], Option<SummaryDigest>)>> {
    const SQL: &str = concat!(
        "WITH carried(crate_key,summary_id) AS MATERIALIZED (
           SELECT unhex(value->>0),value->>1 FROM json_each(?5)
         )
         SELECT carried.crate_key,CASE WHEN count(context.read_ordinal)=1 THEN candidate.summary_digest END
         FROM carried
         JOIN main.rust_resolution_unit_summary_versions attachment
           ON attachment.workspace_id=?1 AND attachment.lang='rust' AND attachment.generation=?2
          AND attachment.unit_key=carried.crate_key AND attachment.profile_digest=zeroblob(32)
          AND attachment.summary_id=carried.summary_id
         JOIN main.resolution_unit_summary_versions version
           ON version.workspace_id=attachment.workspace_id AND version.lang=attachment.lang
          AND version.generation=attachment.generation AND version.unit_key=attachment.unit_key
          AND version.profile_digest=attachment.profile_digest AND version.valid_from=attachment.valid_from
          AND version.summary_id=attachment.summary_id AND version.valid_from<=?3
          AND (version.valid_until IS NULL OR ?3<version.valid_until)
         JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=carried.summary_id
         JOIN main.rust_resolution_unit_summary_contexts unit_context ON unit_context.summary_id=candidate.summary_id
         LEFT JOIN main.resolution_unit_summary_reads context ON context.summary_id=candidate.summary_id
           AND context.kind='context_publication'
         WHERE candidate.lang='rust' AND candidate.unit_kind='rust_crate'
           AND candidate.unit_key=carried.crate_key AND candidate.publication_state='complete'
           AND EXISTS(SELECT 1 FROM main.rust_unit_manifest_bindings binding
             WHERE binding.workspace_id=?1 AND binding.lang='rust' AND binding.generation=?2
               AND binding.unit_key=carried.crate_key AND binding.eligible=1 AND binding.valid_from<=?3
               AND (binding.valid_until IS NULL OR ?3<binding.valid_until))
           AND candidate.derivation_identity=?4
           AND candidate.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
           AND ",
        super::unit_summaries::summary_intact!(),
        " GROUP BY carried.crate_key,candidate.summary_id
           HAVING count(context.read_ordinal)<=1 ORDER BY carried.crate_key"
    );
    let mut ordered: Vec<_> = reads.iter().collect();
    ordered.sort_unstable_by_key(|read| read.unit_key);
    let _ordered_charge = AllocationCharge::acquire_required(
        owner,
        brokk_bifrost_core::allocation_size::allocation_size(
            ordered.capacity() * std::mem::size_of::<&TopologyRead>(),
        ),
    );
    let selections: Vec<_> = ordered
        .iter()
        .filter_map(|read| {
            read.summary
                .map(|summary| (lower_hex_string(&read.unit_key), summary))
        })
        .collect();
    let _selections_charge = AllocationCharge::acquire_required(owner, selections.retained_bytes());
    let encoded = serde_json::to_string(&selections).expect("publication selections serialize");
    let _encoded_charge = AllocationCharge::acquire_required(owner, encoded.retained_bytes());
    let mut statement = conn.prepare_cached(SQL)?;
    let mut rows = statement.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision,
        super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
        encoded,
    ])?;
    let invalid = |unit| {
        StoreError::corrupt(format!(
            "invalid selected Rust provider publication for unit {unit:?}"
        ))
    };
    let mut identities = Vec::with_capacity(reads.len());
    for read in ordered {
        let digest = match (read.availability, read.summary) {
            (TopologyAvailability::Present, Some(_)) => {
                let row = rows.next()?.ok_or_else(|| invalid(read.unit_key))?;
                if row.get::<_, [u8; 32]>(0)? != read.unit_key {
                    return Err(invalid(read.unit_key));
                }
                row.get(1)?
            }
            (TopologyAvailability::Absent | TopologyAvailability::Unavailable, None) => None,
            _ => return Err(invalid(read.unit_key)),
        };
        identities.push((read.unit_key, digest));
    }
    if let Some(row) = rows.next()? {
        return Err(invalid(row.get(0)?));
    }
    Ok(identities)
}

/// Called only inside summary publication's transaction. Statement counts
/// depend on typed row_batch chunks; keys stay one whole-reader JSONB value.
/// Returns false when a selected capture cannot be bound to its publication.
#[expect(
    clippy::too_many_arguments,
    reason = "the transaction validates the selected summary, witness, proof, budget, and cancellation together"
)]
pub(super) fn persist(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    consumer: [u8; 32],
    summary: i64,
    context: &[u8; 32],
    attested: bool,
    evidence: &RustFrontierEvidence<'_>,
    budget: &StoreCacheBudget,
    cancellation: &CancellationToken,
) -> Result<bool> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("frontier publication cancelled"));
    }
    let identities: BTreeMap<_, _> = evidence.identities.iter().copied().collect();
    conn.prepare_cached("DELETE FROM rust_content_frontiers WHERE workspace_id=?1 AND generation=?2 AND consumer_unit=?3 AND content_key=?4")?.execute(
        params![snapshot.workspace_id.as_str(),snapshot.generation.0,consumer.as_slice(),evidence.content_key.as_slice()])?;
    // A reader can use a selected summary whose context read is missing, but
    // it cannot certify a frontier against that summary. Withdraw any previous
    // evidence for this exact root before declining to publish its replacement.
    if evidence.reads.iter().any(|read| {
        read.availability == TopologyAvailability::Present && identities[&read.unit_key].is_none()
    }) {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("frontier publication cancelled"));
        }
        return Ok(false);
    }
    // One reader's footprint buckets, charged while live, or
    // None when a key has no footprint. Footprint rows are derived from these
    // one reader at a time and streamed per chunk, never held for the whole
    // frontier: once here to count them for the header, again to write them.
    let reader_buckets = |witness: &WitnessEvidence| {
        let buckets: Option<Vec<_>> = witness
            .keys
            .iter()
            .map(|key| witness.reader.footprint(key))
            .collect();
        buckets.map(|buckets| {
            let charge = AllocationCharge::acquire_required(
                &budget.owner,
                buckets.retained_bytes() - std::mem::size_of_val(&buckets),
            );
            (buckets, charge)
        })
    };
    let mut footprint_meta = BTreeMap::new();
    let mut reader_footprints = Vec::with_capacity(evidence.witnesses.len());
    let mut footprint_count = 0usize;
    for witness in evidence.witnesses {
        // Collecting, sorting and deduplicating a reader's buckets is
        // unbounded per reader; a cancelled publication stops between them.
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("frontier publication cancelled"));
        }
        let buckets = reader_buckets(witness);
        let complete = buckets.is_some();
        let (rows, _row_charge) = canonical_footprint_rows(
            buckets
                .as_ref()
                .map_or(&[], |(buckets, _)| buckets.as_slice()),
            &budget.owner,
        );
        let fp_digest = reader_footprint_digest(&rows);
        footprint_meta.insert(
            (witness.unit_key, witness.reader),
            (complete, fp_digest, rows.len()),
        );
        reader_footprints.push((witness.unit_key, witness.reader, complete, fp_digest));
        footprint_count += rows.len();
    }
    let producer = producer_identity();
    let persisted_identities: Vec<ProviderIdentity> = evidence
        .reads
        .iter()
        .map(|read| (read.unit_key, identities[&read.unit_key]))
        .collect();
    let header_digest = frontier_header_digest(&persisted_identities, &reader_footprints);
    let header = [(
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        consumer.as_slice(),
        summary,
        attested,
        evidence.raw_input.as_slice(),
        evidence.content_key.as_slice(),
        producer.as_slice(),
        header_digest.as_slice(),
        context.as_slice(),
        evidence.reads.len() as i64,
        evidence.witnesses.len() as i64,
        evidence
            .witnesses
            .iter()
            .map(|witness| witness.keys.len())
            .sum::<usize>() as i64,
        footprint_count as i64,
    )];
    if !super::row_batch::insert_typed_rows(
        conn,
        "INSERT INTO rust_content_frontiers(workspace_id,generation,consumer_unit,summary_id,attested,raw_input,content_key,derivation_identity,captured_identities_digest,publication_context,provider_count,reader_count,key_count,footprint_count) VALUES",
        "(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &header,
        cancellation,
    )? {
        return Err(StoreError::cancelled("frontier publication cancelled"));
    }
    let root = conn.last_insert_rowid();
    for chunk in evidence.reads.chunks(64) {
        let batch: Vec<_> = chunk
            .iter()
            .map(|read| {
                (
                    root,
                    read.unit_key.as_slice(),
                    identities[&read.unit_key]
                        .as_ref()
                        .map(|digest| digest.as_slice().to_vec()),
                    availability_label(read.availability),
                    kind_label(read.kind),
                )
            })
            .collect();
        if !super::row_batch::insert_typed_rows(
            conn,
            "INSERT INTO rust_frontier_providers(frontier_id,provider_unit,captured_publication_digest,availability,read_kind) VALUES",
            "(?,?,?,?,?)",
            &batch,
            cancellation,
        )? {
            return Err(StoreError::cancelled("frontier publication cancelled"));
        }
    }
    // Reader sets are content addressed and shared by every frontier of the
    // store. Inside this publication transaction SQLite's single writer makes
    // find-or-insert atomic. GC clears the digest only for unreferenced sets;
    // digest probes cannot find retired sets while their footprints drain.
    const FOOTPRINT_CHUNK: usize = 64;
    struct Encoded<'a> {
        witness: &'a WitnessEvidence,
        keys: String,
        set_digest: [u8; 32],
        complete: bool,
        footprint_digest: [u8; 32],
        footprint_rows: usize,
    }
    let mut footprint_chunk = Vec::with_capacity(FOOTPRINT_CHUNK);
    let flush = |chunk: &mut Vec<_>| -> Result<()> {
        if !chunk.is_empty()
            && !super::row_batch::insert_typed_rows(
                conn,
                "INSERT INTO rust_frontier_footprints_v3(reader_set_id,family,module_any,module_path,name_any,name) VALUES",
                "((SELECT reader_set_id FROM rust_frontier_reader_sets WHERE key_set_digest=?),?,?,?,?,?)",
                chunk.as_slice(),
                cancellation,
            )?
        {
            return Err(StoreError::cancelled("frontier publication cancelled"));
        }
        chunk.clear();
        Ok(())
    };
    for chunk in evidence.witnesses.chunks(64) {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("frontier publication cancelled"));
        }
        // Each reader's serialized key array is a second copy of its proof,
        // charged as it is written and while this chunk owns it.
        let mut charges = Vec::new();
        let encoded: Vec<Encoded<'_>> = chunk
            .iter()
            .map(|witness| {
                let mut writer = ChargedJson::new(&budget.owner, cancellation);
                serde_json::to_writer(&mut writer, &PersistedKeys(witness))
                    .map_err(|error| writer.error(error))?;
                charges.extend(writer.charges);
                let (complete, footprint_digest, footprint_rows) =
                    footprint_meta[&(witness.unit_key, witness.reader)];
                let keys = String::from_utf8(writer.bytes).expect("serde_json writes UTF-8");
                Ok(Encoded {
                    witness,
                    set_digest: reader_set_digest(&producer, witness.reader, keys.as_bytes()),
                    keys,
                    complete,
                    footprint_digest,
                    footprint_rows,
                })
            })
            .collect::<Result<_>>()?;
        // One probe finds every set of the chunk that already exists. The
        // digest is collision free, so a stored row whose metadata differs
        // from the freshly derived metadata is a damaged row.
        let mut wanted: Vec<String> = encoded
            .iter()
            .map(|entry| lower_hex_string(&entry.set_digest))
            .collect();
        wanted.sort_unstable();
        wanted.dedup();
        let wanted_json = serde_json::to_string(&wanted).expect("set digests serialize");
        let _wanted_charge = AllocationCharge::acquire_required(
            &budget.owner,
            wanted.retained_bytes() + allocation_size(wanted_json.capacity()),
        );
        let mut present: BTreeSet<[u8; 32]> = BTreeSet::new();
        {
            let mut probe = conn.prepare_cached(
                "SELECT key_set_digest,key_count,footprint_complete,footprint_digest
                 FROM rust_frontier_reader_sets
                 WHERE key_set_digest IN (SELECT unhex(value) FROM json_each(?1))",
            )?;
            let mut rows = probe.query([&wanted_json])?;
            while let Some(row) = rows.next()? {
                let set_digest = digest(row.get(0)?)?;
                let stored = (
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    digest(row.get(3)?)?,
                );
                let entry = encoded
                    .iter()
                    .find(|entry| entry.set_digest == set_digest)
                    .ok_or_else(|| corrupt("reader set probe returned an unrequested set"))?;
                let fresh = (
                    entry.witness.keys.len() as i64,
                    i64::from(entry.complete),
                    entry.footprint_digest,
                );
                if stored != fresh {
                    return Err(corrupt(format!(
                        "stored reader set {} has metadata {stored:?}, derived {fresh:?}",
                        lower_hex_string(&set_digest)
                    )));
                }
                present.insert(set_digest);
            }
        }
        // New sets: the first reader of each distinct missing digest.
        let mut new_sets: Vec<&Encoded<'_>> = Vec::new();
        for entry in &encoded {
            if !present.contains(&entry.set_digest)
                && !new_sets
                    .iter()
                    .any(|seen| seen.set_digest == entry.set_digest)
            {
                new_sets.push(entry);
            }
        }
        let set_rows: Vec<_> = new_sets
            .iter()
            .map(|entry| {
                (
                    entry.set_digest.as_slice(),
                    entry.witness.keys.len() as i64,
                    entry.complete,
                    entry.footprint_digest.as_slice(),
                    entry.keys.as_str(),
                )
            })
            .collect();
        if !super::row_batch::insert_typed_rows(
            conn,
            "INSERT INTO rust_frontier_reader_sets(key_set_digest,key_count,footprint_complete,footprint_digest,keys) VALUES",
            "(?,?,?,?,jsonb(?))",
            &set_rows,
            cancellation,
        )? {
            return Err(StoreError::cancelled("frontier publication cancelled"));
        }
        // Footprints are written only for the sets just created.
        for entry in new_sets {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("frontier publication cancelled"));
            }
            let Some((buckets, _charge)) = reader_buckets(entry.witness) else {
                continue;
            };
            let (rows, _row_charge) = canonical_footprint_rows(&buckets, &budget.owner);
            assert_eq!(
                rows.len(),
                entry.footprint_rows,
                "footprint rows match the counted rows"
            );
            for (family, module_any, module_path, name_any, name) in rows {
                footprint_chunk.push((
                    entry.set_digest.to_vec(),
                    family,
                    module_any,
                    module_path.to_owned(),
                    name_any,
                    name.to_owned(),
                ));
                if footprint_chunk.len() == FOOTPRINT_CHUNK {
                    flush(&mut footprint_chunk)?;
                }
            }
        }
        flush(&mut footprint_chunk)?;
        let readers: Vec<_> = encoded
            .iter()
            .map(|entry| {
                (
                    root,
                    entry.witness.unit_key.as_slice(),
                    entry.witness.reader.as_str(),
                    entry.set_digest.as_slice(),
                    entry.witness.digest.as_slice(),
                )
            })
            .collect();
        if !super::row_batch::insert_typed_rows(
            conn,
            "INSERT INTO rust_frontier_readers_v2(provider_id,reader,reader_set_id,expected_digest) VALUES",
            "((SELECT provider_id FROM rust_frontier_providers WHERE frontier_id=? AND provider_unit=?),?,(SELECT reader_set_id FROM rust_frontier_reader_sets WHERE key_set_digest=?),?)",
            &readers,
            cancellation,
        )? {
            return Err(StoreError::cancelled("frontier publication cancelled"));
        }
        drop(charges);
    }
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("frontier publication cancelled"));
    }
    Ok(true)
}

/// Content address of one reader set. The reader and the producer identity
/// are part of it: the same keys have different footprints under another
/// reader, and a changed footprint algorithm must not reuse a stale set.
fn reader_set_digest(producer: &[u8; 32], reader: Reader, keys: &[u8]) -> [u8; 32] {
    let mut hasher = CanonicalHasher::new(b"bifrost-rust-frontier-reader-set:v1");
    hasher.field("producer", producer);
    hasher.field("reader", reader.as_str().as_bytes());
    hasher.field("keys", keys);
    hasher.finish()
}

/// Attest only the exact selected root, after replay and before summary commit.
pub(super) fn attest(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    consumer: &[u8; 32],
    content: &TopologyDigest,
    context: &[u8; 32],
    summary: i64,
) -> Result<()> {
    conn.prepare_cached("UPDATE rust_content_frontiers SET publication_context=?2,attested=1
        WHERE summary_id=?1 AND workspace_id=?3 AND generation=?4 AND consumer_unit=?5 AND content_key=?6 AND derivation_identity=?7
          AND EXISTS(SELECT 1 FROM resolution_unit_summary_versions version
              JOIN rust_resolution_unit_summary_versions attachment
                USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
              JOIN resolution_unit_summaries candidate USING(summary_id)
              JOIN rust_resolution_unit_summary_contexts unit_context USING(summary_id)
              JOIN resolution_unit_summary_reads publication ON publication.summary_id=candidate.summary_id
                AND publication.kind='context_publication' AND publication.digest=?6
              WHERE version.workspace_id=?3 AND version.lang='rust' AND version.generation=?4
                AND version.unit_key=?5 AND version.profile_digest=zeroblob(32)
                AND version.summary_id=?1 AND version.valid_from<=?8
                AND (version.valid_until IS NULL OR ?8<version.valid_until)
                AND candidate.unit_key=?5 AND candidate.publication_state='complete'
                AND EXISTS(SELECT 1 FROM rust_unit_manifest_bindings binding
                  WHERE binding.workspace_id=?3 AND binding.lang='rust' AND binding.generation=?4
                    AND binding.unit_key=?5 AND binding.eligible=1 AND binding.valid_from<=?8
                    AND (binding.valid_until IS NULL OR ?8<binding.valid_until))
                AND (SELECT count(*) FROM resolution_unit_summary_reads read
                     WHERE read.summary_id=?1 AND read.kind='context_publication')=1)
          AND NOT EXISTS(SELECT 1 FROM resolution_unit_summary_versions v
              WHERE v.workspace_id=?3 AND v.lang='rust' AND v.generation=?4 AND v.unit_key=?5
                AND v.profile_digest=zeroblob(32) AND v.valid_from>?8)")?.execute(
        params![summary,context.as_slice(),snapshot.workspace_id.as_str(),snapshot.generation.0,consumer.as_slice(),content.as_slice(),producer_identity().as_slice(),snapshot.revision])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{GenerationId, WorkspaceId};
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn seed(conn: &mut Connection) -> (WorkspaceSnapshotId, TopologyDigest, WitnessEvidence) {
        let witness = foreign_capture::evidence(
            Reader::CrateName,
            vec![(LookupKey::Unit { unit_key: [2; 32] }, [7; 32])],
        )
        .pop()
        .unwrap();
        let (snapshot, content) = seed_witnesses(conn, std::slice::from_ref(&witness));
        (snapshot, content, witness)
    }

    #[test]
    #[hardwon("#15546: Rust Option ordering placed wildcard footprints before concrete footprints")]
    fn canonical_footprint_digest_matches_sqlite_primary_key_order() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        seed(&mut conn);
        conn.execute("DELETE FROM rust_frontier_footprints_v3", [])
            .unwrap();

        let bucket =
            |families, module: Option<&str>, name: Option<&str>| foreign_capture::Footprint {
                families,
                module: module.map(str::to_owned),
                name: name.map(str::to_owned),
            };
        let buckets = [
            bucket(&["gaps", "exports"], None, None),
            bucket(&["exports"], Some("crate"), None),
            bucket(&["exports"], Some("crate"), Some("Item")),
            bucket(&["gaps", "exports"], Some("crate"), Some("Item")),
        ];
        let owner = RetentionBudget::retain_nothing();
        let (rows, _charge) = canonical_footprint_rows(&buckets, &owner);
        assert_eq!(
            rows,
            [
                ("exports", false, "crate", false, "Item"),
                ("exports", false, "crate", true, ""),
                ("exports", true, "", true, ""),
                ("gaps", false, "crate", false, "Item"),
                ("gaps", true, "", true, ""),
            ]
        );
        for &(family, module_any, module, name_any, name) in rows.iter().rev() {
            conn.execute(
                "INSERT INTO rust_frontier_footprints_v3 VALUES(1,?1,?2,?3,?4,?5)",
                params![family, module_any, module, name_any, name],
            )
            .unwrap();
        }
        assert!(
            verify_changed_footprints(
                &conn,
                BTreeMap::from([(1, reader_footprint_digest(&rows))]),
                &CancellationToken::default(),
                &owner,
            )
            .unwrap()
        );
    }

    #[test]
    #[hardwon(
        "#15546: obsolete frontier producer identities must miss before footprint authentication"
    )]
    fn obsolete_frontier_producers_miss_and_republish_current_reader_sets() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, witness) = seed(&mut conn);
        let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        let cancellation = CancellationToken::default();
        let selected = SelectedFrontier {
            unit_key: [1; 32],
            content_key: content,
        };
        for identity in [legacy_v3_producer_identity(), legacy_v4_producer_identity()] {
            conn.execute(
                "UPDATE rust_content_frontiers SET derivation_identity=?1",
                [identity.as_slice()],
            )
            .unwrap();
            assert!(
                acquire(&conn, &budget, &snapshot, selected, None, &cancellation)
                    .unwrap()
                    .is_none()
            );
            let tx = conn.transaction().unwrap();
            assert!(
                persist(
                    &tx,
                    &snapshot,
                    [1; 32],
                    900000,
                    &[0; 32],
                    true,
                    &RustFrontierEvidence {
                        raw_input: [3; 32],
                        content_key: content,
                        reads: &[TopologyRead {
                            unit_key: [2; 32],
                            selected: None,
                            summary: None,
                            availability: TopologyAvailability::Present,
                            kind: ReadKind::ClosureBindings
                        }],
                        witnesses: std::slice::from_ref(&witness),
                        identities: vec![([2; 32], Some(SummaryDigest([8; 32])))],
                    },
                    &budget,
                    &cancellation
                )
                .unwrap()
            );
            tx.commit().unwrap();
            assert!(
                acquire(&conn, &budget, &snapshot, selected, None, &cancellation)
                    .unwrap()
                    .is_some()
            );
            load_all(&conn, &budget, &snapshot, content).unwrap();
        }
    }

    #[test]
    #[hardwon("#19296: withholding attestation must replace an earlier attested frontier")]
    fn republishing_a_frontier_preserves_the_current_attestation_decision() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, witness) = seed(&mut conn);
        let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        let cancellation = CancellationToken::default();
        let selected = SelectedFrontier {
            unit_key: [1; 32],
            content_key: content,
        };
        for attested in [false, true] {
            let tx = conn.transaction().unwrap();
            assert!(
                persist(
                    &tx,
                    &snapshot,
                    [1; 32],
                    900000,
                    &[0; 32],
                    attested,
                    &RustFrontierEvidence {
                        raw_input: [3; 32],
                        content_key: content,
                        reads: &[TopologyRead {
                            unit_key: [2; 32],
                            selected: None,
                            summary: None,
                            availability: TopologyAvailability::Present,
                            kind: ReadKind::ClosureBindings,
                        }],
                        witnesses: std::slice::from_ref(&witness),
                        identities: vec![([2; 32], Some(SummaryDigest([8; 32])))],
                    },
                    &budget,
                    &cancellation,
                )
                .unwrap()
            );
            tx.commit().unwrap();
            let stored: bool = conn
                .query_row("SELECT attested FROM rust_content_frontiers", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(stored, attested);
            assert_eq!(
                acquire(&conn, &budget, &snapshot, selected, None, &cancellation)
                    .unwrap()
                    .is_some(),
                attested
            );
        }
    }

    /// Publishes one consumer frontier with the providers named by its witnesses.
    fn seed_witnesses(
        conn: &mut Connection,
        witnesses: &[WitnessEvidence],
    ) -> (WorkspaceSnapshotId, TopologyDigest) {
        seed_witnesses_charged(
            conn,
            witnesses,
            &StoreCacheBudget::new(&RetentionBudget::retain_nothing()),
        )
    }

    fn seed_witnesses_charged(
        conn: &mut Connection,
        witnesses: &[WitnessEvidence],
        budget: &StoreCacheBudget,
    ) -> (WorkspaceSnapshotId, TopologyDigest) {
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 1,
        };
        let units: BTreeSet<_> = witnesses.iter().map(|witness| witness.unit_key).collect();
        let reads: Vec<_> = units
            .iter()
            .map(|&unit_key| TopologyRead {
                unit_key,
                selected: None,
                summary: None,
                availability: TopologyAvailability::Present,
                kind: ReadKind::ClosureBindings,
            })
            .collect();
        let content = derivation::topology_content_key(&[3; 32], &reads, witnesses);
        conn.execute(
            "INSERT OR IGNORE INTO resolution_producer_epochs VALUES('rust','test')",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state,consumed_count) VALUES(900000,'rust','rust_crate',?1,?2,'test',?3,1,zeroblob(32),'complete',0)",params![[1u8;32].as_slice(),[99u8;32].as_slice(),super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()]).unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(900000,0,0,0)",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete,export_surface_digest) VALUES(900000,'lib','consumer','2021','std',jsonb('[]'),1,0,1,zeroblob(32))", []).unwrap();
        conn.execute("INSERT INTO resolution_unit_summary_reads VALUES(900000,0,'context_publication',zeroblob(32),?1)",[content.as_slice()]).unwrap();
        conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id) VALUES(?1,'rust',0,?2,zeroblob(32),1,900000)",params![snapshot.workspace_id.as_str(),[1u8;32].as_slice()]).unwrap();
        conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id) VALUES(?1,'rust',0,?2,zeroblob(32),1,900000)",params![snapshot.workspace_id.as_str(),[1u8;32].as_slice()]).unwrap();
        conn.execute("INSERT OR IGNORE INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1)",[snapshot.workspace_id.as_str()]).unwrap();
        conn.execute("INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES(?1,'rust',0,?2,1,1)",params![snapshot.workspace_id.as_str(),[1u8;32].as_slice()]).unwrap();
        let tx = conn.transaction().unwrap();
        assert!(
            persist(
                &tx,
                &snapshot,
                [1; 32],
                900000,
                &[0; 32],
                true,
                &RustFrontierEvidence {
                    raw_input: [3; 32],
                    content_key: content,
                    reads: &reads,
                    witnesses,
                    identities: units
                        .into_iter()
                        .map(|unit| (unit, Some(SummaryDigest([8; 32]))))
                        .collect(),
                },
                budget,
                &CancellationToken::default(),
            )
            .unwrap()
        );
        tx.commit().unwrap();
        (snapshot, content)
    }

    fn seed_provider_publication(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> TopologyRead {
        let unit = [2u8; 32];
        conn.execute(
            "INSERT OR IGNORE INTO resolution_producer_epochs VALUES('rust','test')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summaries(
               summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,
               complete,output_digest,publication_state,consumed_count
             ) VALUES(2,'rust','rust_crate',?1,?2,'test',?3,1,zeroblob(32),'complete',0)",
            params![
                unit.as_slice(),
                [8u8; 32].as_slice(),
                super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(2,0,0,0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete) VALUES(2,'lib','provider','2021','std',jsonb('[]'),1,0,1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_versions(
               workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id
             ) VALUES(?1,'rust',0,?2,zeroblob(32),1,2)",
            params![snapshot.workspace_id.as_str(), unit.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_versions(
               workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id
             ) VALUES(?1,'rust',0,?2,zeroblob(32),1,2)",
            params![snapshot.workspace_id.as_str(), unit.as_slice()],
        )
        .unwrap();
        conn.execute("INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES(?1,'rust',0,?2,1,1)",params![snapshot.workspace_id.as_str(),unit.as_slice()]).unwrap();
        TopologyRead {
            unit_key: unit,
            selected: Some(2),
            summary: Some(2),
            availability: TopologyAvailability::Present,
            kind: ReadKind::ClosureBindings,
        }
    }

    #[test]
    #[hardwon(
        "#11173: a selected legacy summary without a context read aborted frontier publication"
    )]
    fn unbindable_provider_capture_withdraws_the_previous_frontier() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, witness) = seed(&mut conn);
        let reads = [seed_provider_publication(&conn, &snapshot)];
        let selected = SelectedFrontier {
            unit_key: [1; 32],
            content_key: content,
        };
        let cancellation = CancellationToken::default();
        let lookup = |conn: &Connection| {
            let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
            acquire(conn, &budget, &snapshot, selected, None, &cancellation).unwrap()
        };
        assert!(lookup(&conn).is_some());
        let tx = conn.transaction().unwrap();
        assert!(
            !persist(
                &tx,
                &snapshot,
                selected.unit_key,
                900000,
                &[0; 32],
                true,
                &RustFrontierEvidence {
                    raw_input: [3; 32],
                    content_key: content,
                    reads: &reads,
                    witnesses: &[witness],
                    identities: publication_identities(
                        &tx,
                        &snapshot,
                        &reads,
                        &RetentionBudget::retain_nothing(),
                    )
                    .unwrap(),
                },
                &StoreCacheBudget::new(&RetentionBudget::retain_nothing()),
                &cancellation,
            )
            .unwrap()
        );
        tx.commit().unwrap();
        assert!(lookup(&conn).is_none());
    }

    #[test]
    #[hardwon("#11173: conflicting provider context reads were treated as a legacy omission")]
    fn conflicting_provider_context_reads_refuse_publication() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, _) = seed(&mut conn);
        let reads = [seed_provider_publication(&conn, &snapshot)];
        conn.execute(
            "INSERT INTO resolution_unit_summary_reads
             VALUES(2,0,'context_publication',zeroblob(32),zeroblob(32))",
            [],
        )
        .unwrap();
        let owner = RetentionBudget::retain_nothing();
        assert_eq!(
            publication_identities(&conn, &snapshot, &reads, &owner).unwrap(),
            [([2; 32], Some(SummaryDigest([8; 32])))],
        );
        conn.execute(
            "INSERT INTO resolution_unit_summary_reads
             VALUES(2,1,'context_publication',?1,?1)",
            [[1u8; 32].as_slice()],
        )
        .unwrap();
        // The topology writer binds the captures and propagates refusal before
        // committing any of its changes or withdrawing the previous proof.
        let mut publish = || -> Result<()> {
            let tx = conn.transaction().unwrap();
            tx.execute(
                "UPDATE rust_resolution_unit_summary_contexts SET crate_name='replacement' WHERE summary_id=900000",
                [],
            )?;
            publication_identities(&tx, &snapshot, &reads, &owner)?;
            tx.commit()?;
            Ok(())
        };
        let error = publish().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid selected Rust provider publication"),
            "{error}"
        );
        let existing = conn
            .query_row(
                "SELECT context.crate_name FROM rust_content_frontiers frontier
             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             WHERE frontier.content_key=?1",
                [content.as_slice()],
                |row| row.get::<_, String>(0),
            )
            .unwrap();
        assert_eq!(existing, "consumer");
        conn.execute(
            "DELETE FROM resolution_unit_summary_reads WHERE summary_id=2 AND read_ordinal=0",
            [],
        )
        .unwrap();
        assert_eq!(
            publication_identities(&conn, &snapshot, &reads, &owner).unwrap(),
            [([2; 32], Some(SummaryDigest([8; 32])))]
        );
    }

    #[test]
    fn unattested_frontier_is_not_attested_after_a_later_summary_version() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, _) = seed(&mut conn);
        conn.execute(
            "UPDATE resolution_unit_summary_versions SET valid_until=2 WHERE summary_id=900000",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id) VALUES(?1,'rust',0,?2,zeroblob(32),2,900000)",params![snapshot.workspace_id.as_str(),[1u8;32].as_slice()]).unwrap();
        attest(&conn, &snapshot, &[1; 32], &content, &[9; 32], 900000).unwrap();
        let context: Vec<u8> = conn
            .query_row(
                "SELECT publication_context FROM rust_content_frontiers",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            context,
            vec![0; 32],
            "a later selected version fences an earlier attestation"
        );
        conn.execute(
            "DELETE FROM resolution_unit_summary_versions WHERE valid_from=2",
            [],
        )
        .unwrap();
        attest(&conn, &snapshot, &[1; 32], &content, &[9; 32], 900000).unwrap();
        let context: Vec<u8> = conn
            .query_row(
                "SELECT publication_context FROM rust_content_frontiers",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            context,
            vec![9; 32],
            "the selected summary can attest without a later version"
        );
    }

    #[test]
    fn attachment_refuses_a_mismatched_context_and_frontier_has_no_publication() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, _, _) = seed(&mut conn);
        let read = seed_provider_publication(&conn, &snapshot);
        conn.execute("INSERT INTO resolution_unit_summary_reads VALUES(2,0,'context_publication',zeroblob(32),zeroblob(32))", []).unwrap();
        conn.execute(
            "DELETE FROM rust_resolution_unit_summary_versions WHERE summary_id=2",
            [],
        )
        .unwrap();
        conn.execute_batch("CREATE TEMP TABLE rust_unit_summary_units(unit_id INTEGER PRIMARY KEY,selected_unit_id INTEGER,crate_key BLOB,label TEXT,content_witness BLOB); INSERT INTO rust_unit_summary_units VALUES(1,8,zeroblob(32),'provider',unhex(replace(printf('%064d',0),'0','8')));").unwrap();
        conn.execute(
            "UPDATE temp.rust_unit_summary_units SET crate_key=?1",
            [read.unit_key.as_slice()],
        )
        .unwrap();
        assert!(
            super::super::rust_unit_summaries::write_selected_version(
                &conn,
                &snapshot,
                &read.unit_key,
                "provider",
                2
            )
            .is_err_and(|error| error.is_stale_resolution())
        );
        let mismatch = TopologyRead {
            summary: Some(8),
            ..read
        };
        assert!(
            publication_identities(
                &conn,
                &snapshot,
                &[mismatch],
                &RetentionBudget::retain_nothing()
            )
            .is_err()
        );
    }

    #[test]
    fn frontier_refuses_scheduler_and_attachment_summary_mismatch() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, _, _) = seed(&mut conn);
        let read = seed_provider_publication(&conn, &snapshot);
        conn.execute("INSERT INTO resolution_unit_summary_reads VALUES(2,0,'context_publication',zeroblob(32),zeroblob(32))", []).unwrap();
        let mismatch = TopologyRead {
            summary: Some(8),
            ..read
        };
        assert!(
            publication_identities(
                &conn,
                &snapshot,
                &[mismatch],
                &RetentionBudget::retain_nothing()
            )
            .is_err()
        );
    }

    #[test]
    #[hardwon(
        "#11173: a cold frontier cannot reuse a provider whose selected summary does not match its attachment"
    )]
    fn cold_frontier_refuses_a_mismatched_selected_summary() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("frontier.sqlite");
        let mut conn = Connection::open(&path).unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, _) = seed(&mut conn);
        let provider = seed_provider_publication(&conn, &snapshot);
        conn.execute("INSERT INTO resolution_unit_summary_reads VALUES(2,0,'context_publication',zeroblob(32),zeroblob(32))", []).unwrap();
        drop(conn);
        let mut conn = Connection::open(&path).unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        let called = std::cell::Cell::new(false);
        let result = derivation::verify_retained_frontier(
            &conn,
            &budget,
            &snapshot,
            SelectedFrontier {
                unit_key: [1; 32],
                content_key: content,
            },
            None,
            &CancellationToken::default(),
            |unit| {
                assert_eq!(unit, provider.unit_key);
                called.set(true);
                Ok(TopologyRead {
                    summary: Some(8),
                    ..provider.clone()
                })
            },
        )
        .unwrap();
        assert!(
            called.get(),
            "the reopened durable frontier must inspect its provider"
        );
        assert!(
            result.is_none(),
            "the captured summary does not match the selected summary"
        );
    }

    fn load_all(
        conn: &Connection,
        budget: &StoreCacheBudget,
        snapshot: &WorkspaceSnapshotId,
        content: TopologyDigest,
    ) -> Result<ScopedEvidence> {
        Ok(load_changed(conn, budget, snapshot, content, None)?.expect("reader payload"))
    }

    /// Loads the frontier as a reload whose changed providers are `changed`,
    /// or every provider when it is None.
    fn load_changed(
        conn: &Connection,
        budget: &StoreCacheBudget,
        snapshot: &WorkspaceSnapshotId,
        content: TopologyDigest,
        changed: Option<&BTreeSet<[u8; 32]>>,
    ) -> Result<Option<ScopedEvidence>> {
        let cancel = CancellationToken::default();
        let candidate = acquire(
            conn,
            budget,
            snapshot,
            SelectedFrontier {
                unit_key: [1; 32],
                content_key: content,
            },
            None,
            &cancel,
        )?
        .expect("persisted frontier");
        let FrontierCandidate::Durable(durable) = candidate else {
            panic!("scoped proof must never become a hot hit");
        };
        let units = changed.cloned().unwrap_or_else(|| {
            durable
                .availability
                .iter()
                .map(|&(unit, _, _)| unit)
                .collect()
        });
        durable.load_evidence(conn, budget, &units, &cancel)
    }

    #[test]
    fn every_key_kind_persists_and_reloads_with_all_its_fields() {
        let unit_key = [2; 32];
        let text = |value: &str| value.to_owned();
        let (module_path, namespace, symbol) = (text("crate::m"), text("type"), text("\u{1f642}"));
        let by_reader = [
            (Reader::CrateName, vec![LookupKey::Unit { unit_key }]),
            (
                Reader::SurfaceBindings,
                vec![LookupKey::Module {
                    unit_key,
                    module_path: String::new(),
                }],
            ),
            (
                Reader::SurfaceLookupAliases,
                vec![
                    LookupKey::Name {
                        unit_key,
                        module_path: module_path.clone(),
                        namespace: namespace.clone(),
                        name: symbol.clone(),
                    },
                    LookupKey::ExportPresence {
                        unit_key,
                        module_path: module_path.clone(),
                        name: symbol.clone(),
                    },
                ],
            ),
            (
                Reader::Ambiguity,
                vec![
                    LookupKey::BindingSubject {
                        unit_key,
                        subject: module_path.clone(),
                        namespace: namespace.clone(),
                    },
                    LookupKey::Rankless {
                        unit_key,
                        module_path: module_path.clone(),
                        namespace: text("value"),
                        name: symbol.clone(),
                    },
                    LookupKey::DiagnosticMacro {
                        unit_key,
                        module_path: module_path.clone(),
                        namespace: text("macro"),
                        name: symbol.clone(),
                    },
                ],
            ),
            (
                Reader::ForeignConflict,
                vec![LookupKey::ConflictDeclaration {
                    unit_key,
                    module_path,
                    namespace,
                    name: symbol,
                }],
            ),
        ];
        let kinds: BTreeSet<_> = by_reader
            .iter()
            .flat_map(|(_, keys)| keys.iter().map(|key| key.kind().as_str()))
            .collect();
        assert_eq!(
            kinds.len(),
            foreign_capture::KeyKind::ALL.len(),
            "every key kind is covered: {kinds:?}"
        );
        for (_, keys) in &by_reader {
            for key in keys {
                assert_eq!(key.kind().as_str(), key.parts().0, "{key:?}");
            }
        }
        let witnesses: Vec<_> = by_reader
            .into_iter()
            .enumerate()
            .map(|(ordinal, (reader, keys))| {
                let keys = keys
                    .into_iter()
                    .enumerate()
                    .map(|(index, key)| (key, [(ordinal * 8 + index) as u8; 32]))
                    .collect();
                foreign_capture::evidence(reader, keys).pop().unwrap()
            })
            .collect();
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content) = seed_witnesses(&mut conn, &witnesses);
        let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        let proof = load_all(&conn, &budget, &snapshot, content).unwrap();
        let reloaded: BTreeMap<_, _> = proof
            .durable_readers
            .keys()
            .map(|&(unit, reader, digest)| {
                let witness = proof
                    .arena
                    .witness(unit, reader, &digest, None)
                    .expect("exact reader arena");
                (
                    reader.as_str(),
                    (witness.keys, witness.key_digests, witness.digest),
                )
            })
            .collect();
        let expected: BTreeMap<_, _> = witnesses
            .iter()
            .map(|witness| {
                (
                    witness.reader.as_str(),
                    (
                        witness.keys.clone(),
                        witness.key_digests.clone(),
                        witness.digest,
                    ),
                )
            })
            .collect();
        assert_eq!(reloaded, expected);
    }

    #[test]
    #[hardwon("#14219: a body edit reloaded unchanged providers' readers and footprints")]
    fn scoped_reload_reads_only_changed_provider_payload_and_validates_it() {
        use brokk_bifrost_core::cache_db::sql_profile::{self, ListenerEvent};
        use std::sync::{Arc, Mutex};

        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let changed = [2; 32];
        let unchanged = [4; 32];
        let mut witnesses = foreign_capture::evidence(
            Reader::CrateName,
            vec![
                (LookupKey::Unit { unit_key: changed }, [7; 32]),
                (
                    LookupKey::Unit {
                        unit_key: unchanged,
                    },
                    [9; 32],
                ),
            ],
        );
        witnesses.extend(foreign_capture::evidence(
            Reader::SurfaceBindings,
            vec![(
                LookupKey::Module {
                    unit_key: unchanged,
                    module_path: "crate".into(),
                },
                [10; 32],
            )],
        ));
        let (snapshot, content) = seed_witnesses(&mut conn, &witnesses);
        let budget = StoreCacheBudget::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        let cancel = CancellationToken::default();
        let selected = SelectedFrontier {
            unit_key: [1; 32],
            content_key: content,
        };
        let tx = conn.transaction().unwrap();
        sql_profile::install_catalog_session(&tx);
        let observed = Arc::new(Mutex::new([[0; 2]; 3]));
        let report = observed.clone();
        let _listener = sql_profile::attach_listener(
            &tx,
            Arc::new(move |event| {
                let (sql, metric) = match event {
                    ListenerEvent::Statement { sql, .. } => (sql, 0),
                    ListenerEvent::Row { sql, .. } => (sql, 1),
                    ListenerEvent::Profile { .. } => return,
                };
                if let Some(index) = [HEADER_SQL.as_str(), KEYS_SQL, VALIDATE_FOOTPRINTS_SQL]
                    .iter()
                    .position(|candidate| sql.is_some_and(|sql| sql.trim() == *candidate))
                {
                    report.lock().unwrap()[index][metric] += 1;
                }
            }),
        );

        let scoped = |units: &[[_; 32]]| {
            let acquired = acquire(&tx, &budget, &snapshot, selected, None, &cancel)?
                .expect("seeded frontier");
            let FrontierCandidate::Durable(durable) = acquired else {
                panic!("partial proof must never become a complete hot hit");
            };
            durable.load_evidence(&tx, &budget, &units.iter().copied().collect(), &cancel)
        };
        assert!(scoped(&[changed, unchanged]).unwrap().is_some());
        let all = std::mem::take(&mut *observed.lock().unwrap());
        assert_eq!(all, [[1, 3], [1, 3], [1, 0]], "[statements, rows]");
        assert!(scoped(&[changed]).unwrap().is_some());
        let one = std::mem::take(&mut *observed.lock().unwrap());
        assert_eq!(one, [[1, 3], [1, 1], [1, 0]], "[statements, rows]");
        assert!(scoped(&[]).unwrap().is_none());
        let none = std::mem::take(&mut *observed.lock().unwrap());
        assert_eq!(none, [[1, 3], [0, 0], [0, 0]], "[statements, rows]");

        // The scoped validation statement returns only corruption. Measure the
        // footprint rows it visits via the same indexed provider/reader join
        // used by its cardinality check.
        let count_footprints = |ids: &str| {
            tx.query_row(
                "SELECT count(*) FROM json_each(?1) selected
                 CROSS JOIN rust_frontier_readers_v2 r ON r.provider_id=selected.value
                 CROSS JOIN rust_frontier_footprints_v3 x ON x.reader_set_id=r.reader_set_id",
                [ids],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        let footprints = [count_footprints("[1,2]"), count_footprints("[1]")];
        assert!(
            footprints[0] > footprints[1] && footprints[1] == 1,
            "{footprints:?}"
        );
        eprintln!(
            "frontier all={all:?} scoped={one:?} unchanged={none:?}, footprint rows all/scoped={footprints:?}"
        );

        assert_eq!(
            tx.execute(
                "DELETE FROM rust_frontier_footprints_v3 WHERE
                (reader_set_id,family,module_any,module_path,name_any,name)=(
                SELECT x.reader_set_id,x.family,x.module_any,x.module_path,x.name_any,x.name
                FROM rust_frontier_footprints_v3 x
                JOIN rust_frontier_readers_v2 r USING(reader_set_id)
                JOIN rust_frontier_providers p USING(provider_id)
                WHERE p.provider_unit=?1 AND r.reader='rust_crate_insert_foreign'
                LIMIT 1)",
                [unchanged.as_slice()],
            )
            .unwrap(),
            1
        );
        assert!(scoped(&[changed]).unwrap().is_some());
        for units in [&[unchanged][..], &[changed, unchanged][..]] {
            let error = scoped(units).err().expect("loaded footprint damage");
            assert!(
                error.is_corrupt()
                    && error
                        .to_string()
                        .contains("persisted footprint set differs"),
                "{error}"
            );
        }
        tx.rollback().unwrap();
    }

    #[test]
    #[hardwon("#14219: cold frontier validation kept decoded proofs outside the owner budget")]
    fn cold_frontier_charges_decoded_proofs_until_the_arena_takes_over() {
        use brokk_bifrost_core::cache_db::sql_profile::{self, ListenerEvent};
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        };

        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let unit_key = [2; 32];
        let module_prefix = "long_module::".repeat(16);
        let key_count = 64;
        // This reader has no pruning footprints. The SQL validation bind is
        // tiny, so its accounted bytes cannot mask missing decoded proof bytes.
        let witnesses = foreign_capture::evidence(
            Reader::AuthorityAlternatives,
            (0..key_count)
                .map(|id| {
                    (
                        LookupKey::Name {
                            unit_key,
                            module_path: format!("{module_prefix}{id}"),
                            namespace: "type".into(),
                            name: "Bound".into(),
                        },
                        [9; 32],
                    )
                })
                .collect(),
        );
        let (snapshot, content) = seed_witnesses(&mut conn, &witnesses);
        let minimum_proof_bytes = key_count
            * (std::mem::size_of::<LookupKey>()
                + std::mem::size_of::<[u8; 32]>()
                + module_prefix.len());
        let owner = RetentionBudget::for_test_capacity(1);
        let budget = StoreCacheBudget::new(&owner);
        let tx = conn.transaction().unwrap();
        sql_profile::install_catalog_session(&tx);
        let during_validation = Arc::new(AtomicU64::new(0));
        let observed = during_validation.clone();
        let observed_owner = owner.clone();
        let _listener = sql_profile::attach_listener(
            &tx,
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql.trim() == VALIDATE_FOOTPRINTS_SQL
                {
                    observed.store(observed_owner.snapshot().accounted_bytes, Ordering::Relaxed);
                }
            }),
        );

        assert_eq!(owner.snapshot().accounted_bytes, 0);
        let evidence = load_all(&tx, &budget, &snapshot, content).unwrap();
        let during_validation = during_validation.load(Ordering::Relaxed);
        assert!(
            during_validation >= minimum_proof_bytes as u64,
            "SQL validation held {during_validation} accounted bytes for at least {minimum_proof_bytes} bytes of decoded proof"
        );
        assert_eq!(
            owner.snapshot().accounted_bytes,
            evidence.arena.retained_bytes() as u64,
            "only the arena charge survives the cold load"
        );
        drop(evidence);
        assert_eq!(owner.snapshot().accounted_bytes, 0);
    }

    #[test]
    #[hardwon(
        "#14219: a cold frontier's member metadata stayed uncharged for all of verification, and persist held every footprint row at once"
    )]
    fn cold_frontier_metadata_is_charged_until_drop_and_footprints_stream() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let unit_key = [2; 32];
        // One exports footprint row per key, five 64-row chunks.
        let witnesses = foreign_capture::evidence(
            Reader::SurfaceLookup,
            (0..300)
                .map(|id| {
                    (
                        LookupKey::Name {
                            unit_key,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: format!("Item{id}"),
                        },
                        [9; 32],
                    )
                })
                .collect(),
        );
        let owner = RetentionBudget::for_test_capacity(1);
        let budget = StoreCacheBudget::new(&owner);
        // Every persisted key carries its 64-character hex digest.
        let encoded_keys = witnesses[0].keys.len() * 64;
        let during_reader_insert = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let listener = {
            let observed = during_reader_insert.clone();
            let observed_owner = owner.clone();
            brokk_bifrost_core::cache_db::sql_profile::attach_listener(
                &conn,
                std::sync::Arc::new(move |event| {
                    if let brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Statement {
                        sql: Some(sql),
                        ..
                    } = event
                        && sql.starts_with("INSERT INTO rust_frontier_reader_sets")
                    {
                        observed.store(
                            observed_owner.snapshot().accounted_bytes,
                            std::sync::atomic::Ordering::Relaxed,
                        );
                    }
                }),
            )
        };
        let (snapshot, content) = seed_witnesses_charged(&mut conn, &witnesses, &budget);
        drop(listener);
        let during_reader_insert = during_reader_insert.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            during_reader_insert >= encoded_keys as u64,
            "the reader insert held {during_reader_insert} accounted bytes for {encoded_keys} bytes of serialized keys"
        );
        assert_eq!(
            owner.snapshot().accounted_bytes,
            0,
            "publication releases its charges"
        );
        let (header, rows): (i64, i64) = conn
            .query_row(
                "SELECT footprint_count,(SELECT count(*) FROM rust_frontier_footprints_v3)
                 FROM rust_content_frontiers",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (header, rows),
            (300, 300),
            "every streamed row is persisted and counted"
        );

        assert_eq!(owner.snapshot().accounted_bytes, 0);
        let cancel = CancellationToken::default();
        let candidate = acquire(
            &conn,
            &budget,
            &snapshot,
            SelectedFrontier {
                unit_key: [1; 32],
                content_key: content,
            },
            None,
            &cancel,
        )
        .unwrap()
        .expect("persisted frontier");
        let FrontierCandidate::Durable(durable) = candidate else {
            panic!("a retain-nothing budget never holds a hot proof");
        };
        let retained = durable.availability.len() * std::mem::size_of::<Availability>()
            + durable.identities.len() * std::mem::size_of::<ProviderIdentity>()
            + durable.members.len() * std::mem::size_of::<ReaderMember>()
            + durable.providers.len() * std::mem::size_of::<(i64, [u8; 32])>()
            + durable.readers.len() * std::mem::size_of::<(i64, ReaderMetadata)>();
        let held = owner.snapshot().accounted_bytes;
        assert!(
            retained > 0 && held >= retained as u64,
            "a live cold proof holds {held} accounted bytes for {retained} bytes of metadata"
        );
        // Every provider identity matches: the early return takes no charge
        // of its own and leaves the metadata charge with the proof.
        assert!(
            durable
                .load_evidence(&conn, &budget, &BTreeSet::new(), &cancel)
                .unwrap()
                .is_none()
        );
        assert_eq!(owner.snapshot().accounted_bytes, held);
        drop(durable);
        assert_eq!(owner.snapshot().accounted_bytes, 0);
    }

    #[test]
    #[hardwon(
        "#14219: frontier key and footprint encoding kept serializing a wide payload after the request was cancelled"
    )]
    fn charged_json_stops_and_reports_cancellation_while_encoding() {
        let owner = RetentionBudget::for_test_capacity(1);
        let payload: Vec<String> = (0..1000).map(|id| format!("key{id}")).collect();
        let live = CancellationToken::default();
        let mut writer = ChargedJson::new(&owner, &live);
        serde_json::to_writer(&mut writer, &payload).unwrap();
        assert!(owner.snapshot().accounted_bytes >= writer.bytes.len() as u64);
        drop(writer);
        assert_eq!(owner.snapshot().accounted_bytes, 0);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let mut writer = ChargedJson::new(&owner, &cancelled);
        let error = serde_json::to_writer(&mut writer, &payload)
            .map_err(|error| writer.error(error))
            .expect_err("a cancelled encoding stops");
        assert!(error.is_cancelled(), "{error}");
        assert!(
            writer.bytes.is_empty(),
            "nothing is written after cancellation"
        );
    }

    #[test]
    #[hardwon("#13317: partial or malformed durable witnesses must never authorize reuse")]
    fn damaged_members_error_and_publication_rollback_leaves_no_header() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, _) = seed(&mut conn);
        let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        for mutation in [
            "DELETE FROM rust_frontier_readers_v2",
            "DELETE FROM rust_frontier_footprints_v3",
            "UPDATE rust_frontier_reader_sets SET keys=jsonb('[]')",
            "UPDATE rust_frontier_reader_sets SET keys=jsonb('[[\"unit\",\"bad\"]]')",
            // Unknown kinds and wrong field counts or types are refused, never
            // read as a nearby key.
            "UPDATE rust_frontier_reader_sets SET keys=jsonb('[[\"crate\",\"7777777777777777777777777777777777777777777777777777777777777777\"]]')",
            "UPDATE rust_frontier_reader_sets SET keys=jsonb('[[\"unit\",\"7777777777777777777777777777777777777777777777777777777777777777\",\"\"]]')",
            "UPDATE rust_frontier_reader_sets SET keys=jsonb('[[\"impl_source\",\"7777777777777777777777777777777777777777777777777777777777777777\",\"crate\",\"oid\",\"rust\"]]')",
            "UPDATE rust_frontier_reader_sets SET keys=jsonb('[[\"declaration_identity\",\"7777777777777777777777777777777777777777777777777777777777777777\",\"oid\",\"rust\",\"\",\"3\"]]')",
            "UPDATE rust_frontier_readers_v2 SET expected_digest=zeroblob(32)",
            "UPDATE rust_frontier_providers SET captured_publication_digest=zeroblob(32)",
            "UPDATE rust_content_frontiers SET captured_identities_digest=zeroblob(32)",
        ] {
            let tx = conn.transaction().unwrap();
            tx.execute(mutation, []).unwrap();
            let error = match load_all(&tx, &budget, &snapshot, content) {
                Err(error) => error,
                Ok(_) => panic!("damaged proof reused: {mutation}"),
            };
            assert!(
                error.is_corrupt() && error.to_string().contains("frontier evidence"),
                "{mutation}: {error}"
            );
            tx.rollback().unwrap();
        }
        let tx = conn.transaction().unwrap();
        tx.execute("DELETE FROM rust_content_frontiers", [])
            .unwrap();
        tx.rollback().unwrap();
        load_all(&conn, &budget, &snapshot, content).unwrap();
        conn.execute("DELETE FROM rust_resolution_unit_summary_versions", [])
            .unwrap();
        conn.execute("DELETE FROM resolution_unit_summary_versions", [])
            .unwrap();
        conn.execute(
            "DELETE FROM resolution_unit_summaries WHERE summary_id=900000",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM rust_content_frontiers", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0,
            "consumer deletion cascades proof"
        );
    }

    fn count_rows(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    /// Publishes `witnesses` as the frontier of `snapshot` (consumer [1; 32],
    /// topology 1) over the providers they name.
    fn persist_for(
        conn: &mut Connection,
        snapshot: &WorkspaceSnapshotId,
        content: TopologyDigest,
        witnesses: &[WitnessEvidence],
    ) -> Result<bool> {
        let units: BTreeSet<_> = witnesses.iter().map(|witness| witness.unit_key).collect();
        let reads: Vec<_> = units
            .iter()
            .map(|&unit_key| TopologyRead {
                unit_key,
                selected: None,
                summary: None,
                availability: TopologyAvailability::Present,
                kind: ReadKind::ClosureBindings,
            })
            .collect();
        let tx = conn.transaction().unwrap();
        let persisted = persist(
            &tx,
            snapshot,
            [1; 32],
            900000,
            &[0; 32],
            true,
            &RustFrontierEvidence {
                raw_input: [3; 32],
                content_key: content,
                reads: &reads,
                witnesses,
                identities: units
                    .iter()
                    .map(|&unit| (unit, Some(SummaryDigest([8; 32]))))
                    .collect(),
            },
            &StoreCacheBudget::new(&RetentionBudget::retain_nothing()),
            &CancellationToken::default(),
        )?;
        if persisted {
            attest(&tx, snapshot, &[1; 32], &content, &[0; 32], 900000)?;
        }
        tx.commit().unwrap();
        Ok(persisted)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: a retired reader set must not be reused while its footprints drain"
    )]
    fn retired_reader_set_is_republished_with_a_fresh_set() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let witnesses = foreign_capture::evidence(
            Reader::SurfaceLookup,
            vec![(
                LookupKey::Name {
                    unit_key: [2; 32],
                    module_path: "crate::a".into(),
                    namespace: "type".into(),
                    name: "Item".into(),
                },
                [7; 32],
            )],
        );
        let (snapshot, content) = seed_witnesses(&mut conn, &witnesses);
        let (old_id, digest): (i64, Vec<u8>) = conn
            .query_row(
                "SELECT reader_set_id,key_set_digest FROM rust_frontier_reader_sets",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        conn.execute("DELETE FROM rust_content_frontiers", [])
            .unwrap();
        conn.execute(
            "UPDATE rust_frontier_reader_sets SET key_set_digest=NULL WHERE reader_set_id=?1",
            [old_id],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM rust_frontier_footprints_v3 WHERE reader_set_id=?1",
            [old_id],
        )
        .unwrap();
        assert!(persist_for(&mut conn, &snapshot, content, &witnesses).unwrap());
        let new_id: i64 = conn
            .query_row(
                "SELECT reader_set_id FROM rust_frontier_reader_sets WHERE key_set_digest=?1",
                [&digest],
                |row| row.get(0),
            )
            .unwrap();
        assert_ne!(new_id, old_id);
        assert_eq!(
            count_rows(
                &conn,
                "SELECT count(*) FROM rust_frontier_reader_sets WHERE key_set_digest IS NULL"
            ),
            1
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM rust_frontier_footprints_v3 WHERE reader_set_id=?1",
                [new_id],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        load_all(
            &conn,
            &StoreCacheBudget::new(&RetentionBudget::retain_nothing()),
            &snapshot,
            content,
        )
        .unwrap();
    }

    #[test]
    fn workspaces_over_one_tree_share_reader_sets_and_verify_identically() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        // Two providers' readers carry the same keys: their keys do not embed
        // the provider, so the one persisted set serves both readers.
        let named = |unit_key| {
            foreign_capture::evidence(
                Reader::SurfaceLookup,
                vec![(
                    LookupKey::Name {
                        unit_key,
                        module_path: "crate::a".into(),
                        namespace: "type".into(),
                        name: "Item".into(),
                    },
                    [7; 32],
                )],
            )
        };
        let mut witnesses = named([2; 32]);
        witnesses.extend(named([4; 32]));
        witnesses.extend(foreign_capture::evidence(
            Reader::SurfaceBindings,
            vec![(
                LookupKey::Module {
                    unit_key: [4; 32],
                    module_path: "crate::m".into(),
                },
                [9; 32],
            )],
        ));
        let (snapshot_a, content) = seed_witnesses(&mut conn, &witnesses);
        let snapshot_b = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("b".repeat(64)),
            ..snapshot_a.clone()
        };
        conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id) VALUES(?1,'rust',0,?2,zeroblob(32),1,900000)", params![snapshot_b.workspace_id.as_str(), [1u8;32].as_slice()]).unwrap();
        conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id) VALUES(?1,'rust',0,?2,zeroblob(32),1,900000)", params![snapshot_b.workspace_id.as_str(), [1u8;32].as_slice()]).unwrap();
        conn.execute("INSERT OR IGNORE INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1)",[snapshot_b.workspace_id.as_str()]).unwrap();
        conn.execute("INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES(?1,'rust',0,?2,1,1)",params![snapshot_b.workspace_id.as_str(),[1u8;32].as_slice()]).unwrap();
        let (sets, footprints) = (
            count_rows(&conn, "SELECT count(*) FROM rust_frontier_reader_sets"),
            count_rows(&conn, "SELECT count(*) FROM rust_frontier_footprints_v3"),
        );
        assert_eq!(
            (sets, footprints),
            (2, 2),
            "the two SurfaceLookup readers share one set; SurfaceBindings has its own"
        );
        assert_eq!(
            count_rows(&conn, "SELECT count(*) FROM rust_frontier_readers_v2"),
            3
        );
        assert!(persist_for(&mut conn, &snapshot_b, content, &witnesses).unwrap());
        assert_eq!(
            count_rows(&conn, "SELECT count(*) FROM rust_frontier_reader_sets"),
            sets,
            "the second workspace reuses every set"
        );
        assert_eq!(
            count_rows(&conn, "SELECT count(*) FROM rust_frontier_footprints_v3"),
            footprints,
            "the second workspace writes no footprint row"
        );
        assert_eq!(
            count_rows(&conn, "SELECT count(*) FROM rust_frontier_readers_v2"),
            6,
            "reader rows stay per workspace"
        );
        let headers: Vec<(i64, i64, i64)> = conn
            .prepare("SELECT reader_count,key_count,footprint_count FROM rust_content_frontiers ORDER BY workspace_id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            headers,
            [(3, 3, 3), (3, 3, 3)],
            "footprints are counted once per reader, shared or not"
        );
        let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        let answers: Vec<_> = [&snapshot_a, &snapshot_b]
            .into_iter()
            .map(|snapshot| {
                let evidence = load_all(&conn, &budget, snapshot, content).unwrap();
                witnesses
                    .iter()
                    .map(|witness| {
                        let loaded = evidence
                            .arena
                            .witness(witness.unit_key, witness.reader, &witness.digest, None)
                            .expect("every reader reloads");
                        (
                            loaded.keys.clone(),
                            loaded.key_digests.clone(),
                            loaded.digest,
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(answers[0], answers[1]);
        // Retiring one workspace leaves the other's evidence verifiable.
        conn.execute(
            "DELETE FROM rust_content_frontiers WHERE workspace_id=?1",
            [snapshot_a.workspace_id.as_str()],
        )
        .unwrap();
        assert_eq!(
            count_rows(&conn, "SELECT count(*) FROM rust_frontier_reader_sets"),
            sets
        );
        load_all(&conn, &budget, &snapshot_b, content).unwrap();
    }

    #[test]
    fn identical_keys_under_different_readers_get_distinct_sets_and_footprints() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let keys = || vec![(LookupKey::Unit { unit_key: [2; 32] }, [7; 32])];
        let mut witnesses = foreign_capture::evidence(Reader::CrateName, keys());
        witnesses.extend(foreign_capture::evidence(Reader::Containers, keys()));
        let (snapshot, content) = seed_witnesses(&mut conn, &witnesses);
        let rows: Vec<(String, Vec<u8>, Vec<u8>)> = conn
            .prepare(
                "SELECT r.reader,s.keys,s.footprint_digest
                 FROM rust_frontier_readers_v2 r JOIN rust_frontier_reader_sets s USING(reader_set_id)
                 ORDER BY r.reader",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1, rows[1].1, "both readers persist the same keys");
        assert_ne!(rows[0].2, rows[1].2, "their footprints differ");
        assert_eq!(
            count_rows(&conn, "SELECT count(*) FROM rust_frontier_reader_sets"),
            2
        );
        let families: Vec<String> = conn
            .prepare(
                "SELECT r.reader||':'||f.family FROM rust_frontier_readers_v2 r
                 JOIN rust_frontier_footprints_v3 f USING(reader_set_id) ORDER BY 1",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            families,
            [
                format!("{}:containers", Reader::Containers.as_str()),
                format!("{}:crate_name", Reader::CrateName.as_str()),
            ]
        );
        load_all(
            &conn,
            &StoreCacheBudget::new(&RetentionBudget::retain_nothing()),
            &snapshot,
            content,
        )
        .unwrap();
    }

    #[test]
    fn publishing_over_a_damaged_existing_set_fails_corrupt() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, witness) = seed(&mut conn);
        conn.execute(
            "UPDATE rust_frontier_reader_sets SET footprint_digest=zeroblob(32)",
            [],
        )
        .unwrap();
        let error = persist_for(&mut conn, &snapshot, content, &[witness])
            .expect_err("a set whose metadata differs from its digest is damaged");
        assert!(error.is_corrupt(), "{error}");
    }

    #[test]
    #[hardwon("#13317: retired workspace or generation scopes kept their frontier evidence")]
    fn retired_workspace_and_generation_scopes_drop_their_frontier_evidence() {
        let count = |conn: &Connection, sql: &str| -> i64 {
            conn.query_row(sql, [], |row| row.get(0)).unwrap()
        };
        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        let workspace_a = WorkspaceId("a".repeat(64));
        {
            let mut conn = store.conn.lock().unwrap();
            // The fixture guard is a thread-local permit for direct writes to
            // sealed families; it does not need this connection.
            let permit = Connection::open_in_memory().unwrap();
            let _fixture = super::super::sealed_families::Fixture::new(&permit);
            let (a, content, witness) = seed(&mut conn);
            assert_eq!(a.workspace_id, workspace_a);
            // A second workspace selects the same content-addressed topology,
            // so the topology and summary parents stay live after A retires.
            let b = WorkspaceSnapshotId {
                workspace_id: WorkspaceId("b".repeat(64)),
                ..a.clone()
            };
            let reads = [TopologyRead {
                unit_key: [2; 32],
                selected: None,
                summary: None,
                availability: TopologyAvailability::Present,
                kind: ReadKind::ClosureBindings,
            }];
            let tx = conn.transaction().unwrap();
            persist(
                &tx,
                &b,
                [1; 32],
                900000,
                &[0; 32],
                true,
                &RustFrontierEvidence {
                    raw_input: [3; 32],
                    content_key: content,
                    reads: &reads,
                    witnesses: std::slice::from_ref(&witness),
                    identities: vec![([2; 32], Some(SummaryDigest([8; 32])))],
                },
                &StoreCacheBudget::new(&RetentionBudget::retain_nothing()),
                &CancellationToken::default(),
            )
            .unwrap();
            tx.commit().unwrap();
            assert_eq!(
                count(&conn, "SELECT count(*) FROM rust_content_frontiers"),
                2
            );
        }
        store.delete_workspace_projection(&workspace_a).unwrap();
        {
            let conn = store.conn.lock().unwrap();
            let remaining: Vec<String> = conn
                .prepare("SELECT workspace_id FROM rust_content_frontiers")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert_eq!(remaining, vec!["b".repeat(64)], "only B's proof remains");
            assert_eq!(
                count(&conn, "SELECT count(*) FROM rust_frontier_providers"),
                1,
                "A's providers cascade with their root"
            );
            assert_eq!(
                count(&conn, "SELECT count(*) FROM rust_frontier_readers_v2"),
                1,
                "A's readers cascade with their root"
            );
        }
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('rust','test',1)
                 ON CONFLICT(lang) DO UPDATE SET generation=1",
                [],
            )
            .unwrap();
        }
        store.reclaim_stale_generations(1_000_000).unwrap();
        {
            let conn = store.conn.lock().unwrap();
            assert_eq!(
                count(&conn, "SELECT count(*) FROM rust_content_frontiers"),
                0,
                "a left-behind generation keeps no proof"
            );
            assert_eq!(
                count(&conn, "SELECT count(*) FROM rust_frontier_readers_v2"),
                0
            );
        }
    }

    #[test]
    #[hardwon(
        "#14219: the family-wide shortcut excluded consumers whose stored key arrays or footprints disagreed with their counts"
    )]
    fn family_shortcut_census_refuses_members_the_durable_loader_refuses() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, _) = seed(&mut conn);
        let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        let census = format!(
            "SELECT count(*) FROM rust_content_frontiers frontier WHERE {}",
            frontier_member_census_sql("1")
        );
        let admitted = |conn: &Connection| conn.query_row(&census, [], |row| row.get::<_, i64>(0));
        assert_eq!(
            admitted(&conn).unwrap(),
            1,
            "intact proof passes the census"
        );
        load_all(&conn, &budget, &snapshot, content).unwrap();
        // Each mutation keeps every count the old shortcut checked (provider
        // and reader rows) and every header count the loader compares with
        // the reader rows, so only the new census terms can see it.
        for mutation in [
            // Key array longer than both reader and header key counts say.
            "UPDATE rust_frontier_reader_sets SET keys=jsonb_insert(keys,'$[#]',jsonb_extract(keys,'$[0]'))
               WHERE reader_set_id=(SELECT min(reader_set_id) FROM rust_frontier_reader_sets)",
            // Reader and header key counts moved together, array unchanged.
            "UPDATE rust_frontier_reader_sets SET key_count=key_count+1
               WHERE reader_set_id=(SELECT min(reader_set_id) FROM rust_frontier_reader_sets);
             UPDATE rust_content_frontiers SET key_count=key_count+1",
            "UPDATE rust_frontier_reader_sets SET keys=jsonb('{}')
               WHERE reader_set_id=(SELECT min(reader_set_id) FROM rust_frontier_reader_sets)",
            "DELETE FROM rust_frontier_footprints_v3 WHERE (reader_set_id,family,module_any,module_path,name_any,name)=(
               SELECT reader_set_id,family,module_any,module_path,name_any,name FROM rust_frontier_footprints_v3 LIMIT 1)",
            "UPDATE rust_content_frontiers SET footprint_count=footprint_count+1",
        ] {
            let tx = conn.transaction().unwrap();
            tx.execute_batch(mutation).unwrap();
            assert_eq!(admitted(&tx).unwrap(), 0, "census admitted damage: {mutation}");
            let error = match load_all(&tx, &budget, &snapshot, content) {
                Err(error) => error,
                Ok(_) => panic!("damaged proof reused: {mutation}"),
            };
            assert!(error.is_corrupt(), "{mutation}: {error}");
            tx.rollback().unwrap();
        }
    }

    #[test]
    #[hardwon(
        "#14219: the cold footprint conflict check scanned every same-family footprint of a reader for each changed bucket"
    )]
    fn footprint_conflict_check_seeks_each_changed_bucket() {
        let bucket = |module: &str, name: &str| {
            serde_json::json!({ "buckets": [["exports", module, name]] }).to_string()
        };
        let steps_for = |names: usize| {
            let mut conn = Connection::open_in_memory().unwrap();
            brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
            brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
            let witnesses = foreign_capture::evidence(
                Reader::SurfaceLookup,
                (0..names)
                    .map(|index| {
                        (
                            LookupKey::Name {
                                unit_key: [2; 32],
                                module_path: "crate::a".into(),
                                namespace: "type".into(),
                                name: format!("n{index}"),
                            },
                            [7; 32],
                        )
                    })
                    .collect(),
            );
            seed_witnesses(&mut conn, &witnesses);
            let reader: i64 = conn
                .query_row(
                    "SELECT reader_set_id FROM rust_frontier_readers_v2",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let footprints: i64 = conn
                .query_row(
                    "SELECT count(*) FROM rust_frontier_footprints_v3 WHERE reader_set_id=?1",
                    [reader],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(footprints, names as i64, "one name footprint per key");
            let conflicts = |changed: &str| {
                conn.prepare(CONFLICTING_FOOTPRINT_SQL)
                    .unwrap()
                    .exists(params![reader, changed])
                    .unwrap()
            };
            assert!(
                conflicts(&bucket("crate::a", "n0")),
                "an exact name conflicts"
            );
            assert!(
                conflicts(&bucket("crate::a", "")),
                "a whole-module change conflicts"
            );
            assert!(
                !conflicts(&bucket("crate::a", "other")),
                "another name does not"
            );
            // The same number of changed names in another module of the provider.
            let changed = serde_json::json!({
                "buckets": (0..names)
                    .map(|index| ["exports".to_owned(), "crate::b".to_owned(), format!("n{index}")])
                    .collect::<Vec<_>>()
            })
            .to_string();
            let mut statement = conn.prepare(CONFLICTING_FOOTPRINT_SQL).unwrap();
            assert!(
                !statement.exists(params![reader, changed]).unwrap(),
                "disjoint modules"
            );
            statement.get_status(rusqlite::StatementStatus::VmStep)
        };
        let steps = [1, 8, 64].map(steps_for);
        eprintln!("FOOTPRINT CONFLICT VM steps at 1, 8, 64 names and buckets: {steps:?}");
        // Eight times the names and buckets: seeks measure about 8x, a scan of
        // the reader's footprints per bucket about 64x.
        assert!(
            steps[2] < steps[1] * 12,
            "the conflict check grew faster than the changed buckets: {steps:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14219: cold frontier reload built its member maps and proof vectors before charging the owner, so admission saw an understated balance"
    )]
    fn cold_header_load_charges_its_metadata_as_it_is_built() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, _) = seed(&mut conn);
        // An evictable resident entry that fits beside the returned frontier's
        // own charge but not beside one build chunk.
        let owner = RetentionBudget::for_test_capacity(96 * 1024);
        let resident = owner.region::<String, String>("resident", None);
        drop(resident.insert("entry".to_string(), "x".repeat(40 * 1024)));
        owner.run_pending_tasks();
        assert!(resident.get(&"entry".to_string()).is_some());
        let budget = StoreCacheBudget::new(&owner);
        let live = CancellationToken::default();
        let frontier = acquire(
            &conn,
            &budget,
            &snapshot,
            SelectedFrontier {
                unit_key: [1; 32],
                content_key: content,
            },
            None,
            &live,
        )
        .unwrap();
        assert!(frontier.is_some(), "the seeded header loads");
        owner.run_pending_tasks();
        assert!(
            resident.get(&"entry".to_string()).is_none(),
            "the header's metadata is charged while it is built, so the resident entry is reclaimed"
        );
    }

    #[test]
    #[hardwon(
        "#14219: excluded-frontier header verification built member maps and proof vectors without charging the owner, so admission saw an understated balance"
    )]
    fn member_header_verification_charges_the_owner_while_it_runs() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        seed(&mut conn);
        let frontiers: String = conn
            .query_row(
                "SELECT json_group_array(frontier_id) FROM rust_content_frontiers",
                [],
                |row| row.get(0),
            )
            .unwrap();
        // An evictable resident entry that fits beside nothing else of the
        // verifier's first charge chunk.
        let owner = RetentionBudget::for_test_capacity(96 * 1024);
        let resident = owner.region::<String, String>("resident", None);
        drop(resident.insert("entry".to_string(), "x".repeat(40 * 1024)));
        owner.run_pending_tasks();
        assert!(resident.get(&"entry".to_string()).is_some());
        let live = CancellationToken::default();
        assert!(
            verify_member_headers(
                &conn,
                &frontiers,
                ShortcutFootprintScope::All,
                &live,
                &owner
            )
            .unwrap()
        );
        owner.run_pending_tasks();
        assert!(
            resident.get(&"entry".to_string()).is_none(),
            "the verifier's live metadata is charged, so the resident entry is reclaimed"
        );
        assert_eq!(owner.accounted_bytes(), 0, "the charges end with the call");
    }

    #[test]
    #[hardwon(
        "#14219: the family-shortcut census walked every stored key array and footprint row on each warm pass, and refused payload damage the scoped loader never reads"
    )]
    fn family_shortcut_census_follows_the_changed_providers() {
        // Provider 2 changed; provider 4 is unchanged and holds `keys` keys,
        // one footprint row each.
        let seeded = |keys: usize| {
            let mut conn = Connection::open_in_memory().unwrap();
            brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
            brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
            let mut witnesses = foreign_capture::evidence(
                Reader::CrateName,
                vec![(LookupKey::Unit { unit_key: [2; 32] }, [7; 32])],
            );
            witnesses.extend(foreign_capture::evidence(
                Reader::SurfaceBindings,
                (0..keys)
                    .map(|index| {
                        (
                            LookupKey::Module {
                                unit_key: [4; 32],
                                module_path: format!("crate::m{index}"),
                            },
                            [7; 32],
                        )
                    })
                    .collect(),
            ));
            let (snapshot, content) = seed_witnesses(&mut conn, &witnesses);
            let unchanged_rows: i64 = conn
                .query_row(
                    "SELECT count(*) FROM rust_frontier_footprints_v3 JOIN rust_frontier_readers_v2 USING(reader_set_id)
                     JOIN rust_frontier_providers USING(provider_id) WHERE provider_unit=?1",
                    [[4u8; 32].as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                unchanged_rows, keys as i64,
                "one footprint row per unchanged key"
            );
            (conn, snapshot, content)
        };
        let census = |changed: &str| {
            format!(
                "SELECT count(*) FROM rust_content_frontiers frontier WHERE {}",
                frontier_member_census_sql(changed)
            )
        };
        let scoped = census(&format!("provider.provider_unit=x'{}'", "02".repeat(32)));
        let census_steps = |conn: &Connection, sql: &str| {
            let mut statement = conn.prepare(sql).unwrap();
            assert_eq!(
                statement.query_row([], |row| row.get::<_, i64>(0)).unwrap(),
                1
            );
            statement.get_status(rusqlite::StatementStatus::VmStep)
        };
        // The header proofs read member metadata only; neither counts an
        // unchanged reader's footprint rows.
        let header_steps =
            |conn: &Connection, snapshot: &WorkspaceSnapshotId, content: [u8; 32]| {
                let mut statement = conn.prepare(HEADER_SQL.as_str()).unwrap();
                let mut rows = statement
                    .query(params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.0,
                        [1u8; 32].as_slice(),
                        snapshot.revision,
                        content.as_slice(),
                        super::producer_identity().as_slice(),
                        Option::<&[u8]>::None
                    ])
                    .unwrap();
                let mut readers = 0;
                while rows.next().unwrap().is_some() {
                    readers += 1;
                }
                assert_eq!(readers, 2, "one header row per reader");
                drop(rows);
                let header = statement.get_status(rusqlite::StatementStatus::VmStep);
                let frontiers: String = conn
                    .query_row(
                        "SELECT json_group_array(frontier_id) FROM rust_content_frontiers",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                let mut statement = conn.prepare(HEADER_MEMBERS_SQL).unwrap();
                let mut rows = statement.query([&frontiers]).unwrap();
                while rows.next().unwrap().is_some() {}
                drop(rows);
                let members_steps = statement.get_status(rusqlite::StatementStatus::VmStep);
                // Changed-provider footprint batch streams only provider 2's
                // reader, never touching unchanged provider 4's footprints or
                // any `reader.keys`.
                let changed_reader_ids: String = conn
                    .query_row(
                        "SELECT json_group_array(r.reader_set_id)
                         FROM rust_frontier_readers_v2 r
                         JOIN rust_frontier_providers p USING(provider_id)
                         WHERE p.provider_unit=?1",
                        [[2u8; 32].as_slice()],
                        |row| row.get(0),
                    )
                    .unwrap();
                let mut fp_stmt = conn.prepare(CHANGED_FOOTPRINTS_SQL).unwrap();
                let mut fp_rows = fp_stmt.query([&changed_reader_ids]).unwrap();
                while fp_rows.next().unwrap().is_some() {}
                drop(fp_rows);
                let changed_fp_steps = fp_stmt.get_status(rusqlite::StatementStatus::VmStep);
                (header, members_steps, changed_fp_steps)
            };
        let steps: Vec<_> = [1, 8, 64]
            .into_iter()
            .map(|keys| {
                let (conn, snapshot, content) = seeded(keys);
                (
                    census_steps(&conn, &scoped),
                    census_steps(&conn, &census("1")),
                    header_steps(&conn, &snapshot, content.0),
                )
            })
            .collect();
        assert!(
            steps.iter().all(|&(_, _, header)| header == steps[0].2),
            "the header proofs do not grow with an unchanged provider's payload: {steps:?}"
        );
        assert!(
            steps.iter().all(|&(scoped, _, _)| scoped == steps[0].0),
            "the scoped census does not grow with an unchanged provider's payload: {steps:?}"
        );
        assert!(
            steps[2].1 >= steps[0].1 + 2 * 63,
            "the all-changed census visits every footprint row, so the count can see payload cost: {steps:?}"
        );

        let (mut conn, snapshot, content) = seeded(8);
        let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        let changed = BTreeSet::from([[2u8; 32]]);
        let reader_of = |unit: u8| {
            format!(
                "(SELECT reader_set_id FROM rust_frontier_readers_v2 JOIN rust_frontier_providers USING(provider_id)
                  WHERE provider_unit=x'{}')",
                format!("{unit:02x}").repeat(32)
            )
        };
        // (damage, refused): the census refuses exactly what the scoped
        // loader refuses for the same changed set.
        for (mutation, refused) in [
            (
                format!(
                    "UPDATE rust_frontier_reader_sets SET keys=jsonb('{{}}') WHERE reader_set_id={}",
                    reader_of(4)
                ),
                false,
            ),
            (
                format!(
                    "DELETE FROM rust_frontier_footprints_v3 WHERE (reader_set_id,family,module_any,module_path,name_any,name)=(
                       SELECT reader_set_id,family,module_any,module_path,name_any,name
                       FROM rust_frontier_footprints_v3 WHERE reader_set_id={} LIMIT 1)",
                    reader_of(4)
                ),
                false,
            ),
            (
                format!(
                    "UPDATE rust_frontier_reader_sets SET keys=jsonb('{{}}') WHERE reader_set_id={}",
                    reader_of(2)
                ),
                true,
            ),
            (
                format!(
                    "UPDATE rust_frontier_reader_sets SET keys=jsonb_insert(keys,'$[#]',jsonb_extract(keys,'$[0]')) WHERE reader_set_id={}",
                    reader_of(2)
                ),
                true,
            ),
            (
                "UPDATE rust_content_frontiers SET footprint_count=0".to_owned(),
                true,
            ),
        ] {
            let tx = conn.transaction().unwrap();
            tx.execute_batch(&mutation).unwrap();
            let admitted = tx
                .query_row(&scoped, [], |row| row.get::<_, i64>(0))
                .unwrap();
            assert_eq!(admitted, i64::from(!refused), "census: {mutation}");
            match load_changed(&tx, &budget, &snapshot, content, Some(&changed)) {
                Err(error) => assert!(refused && error.is_corrupt(), "{mutation}: {error}"),
                Ok(loaded) => assert!(!refused && loaded.is_some(), "loader admitted: {mutation}"),
            }
            tx.rollback().unwrap();
        }
    }

    #[test]
    #[hardwon(
        "#14219: the family-wide shortcut excluded consumers whose reader digests or captured provider identities no longer matched the header"
    )]
    fn family_shortcut_header_proof_refuses_damaged_reader_digests_and_identities() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        seed(&mut conn);
        let frontiers: String = conn
            .query_row(
                "SELECT json_group_array(frontier_id) FROM rust_content_frontiers",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let live = CancellationToken::default();
        assert!(
            verify_member_headers(
                &conn,
                &frontiers,
                ShortcutFootprintScope::All,
                &live,
                &RetentionBudget::retain_nothing()
            )
            .unwrap()
        );
        assert!(
            verify_member_headers(
                &conn,
                "[]",
                ShortcutFootprintScope::All,
                &live,
                &RetentionBudget::retain_nothing()
            )
            .unwrap()
        );
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(
            !verify_member_headers(
                &conn,
                &frontiers,
                ShortcutFootprintScope::All,
                &cancelled,
                &RetentionBudget::retain_nothing()
            )
            .unwrap(),
            "a cancelled certification stops before the next frontier"
        );
        // Counts stay equal, so the member census still admits each of these.
        for (mutation, detail) in [
            (
                "UPDATE rust_frontier_readers_v2 SET expected_digest=zeroblob(32)
                   WHERE reader_id=(SELECT min(reader_id) FROM rust_frontier_readers_v2)",
                "root content digest mismatch",
            ),
            (
                "UPDATE rust_frontier_providers SET captured_publication_digest=zeroblob(32)
                   WHERE provider_id=(SELECT min(provider_id) FROM rust_frontier_providers)",
                "frontier header integrity digest mismatch",
            ),
            (
                "UPDATE rust_frontier_reader_sets SET footprint_digest=zeroblob(32)
                   WHERE reader_set_id=(SELECT min(reader_set_id) FROM rust_frontier_reader_sets)",
                "frontier header integrity digest mismatch",
            ),
            (
                "UPDATE rust_frontier_reader_sets SET footprint_complete=0
                   WHERE reader_set_id=(SELECT min(reader_set_id) FROM rust_frontier_reader_sets)",
                "frontier header integrity digest mismatch",
            ),
        ] {
            let tx = conn.transaction().unwrap();
            tx.execute(mutation, []).unwrap();
            let census = format!(
                "SELECT count(*) FROM rust_content_frontiers frontier WHERE {}",
                frontier_member_census_sql("1")
            );
            assert_eq!(
                tx.query_row(&census, [], |row| row.get::<_, i64>(0))
                    .unwrap(),
                1,
                "census alone cannot see {mutation}"
            );
            let error = verify_member_headers(
                &tx,
                &frontiers,
                ShortcutFootprintScope::All,
                &live,
                &RetentionBudget::retain_nothing(),
            )
            .err()
            .unwrap_or_else(|| panic!("damaged header admitted: {mutation}"));
            assert!(
                error.is_corrupt() && error.to_string().contains(detail),
                "{mutation}: {error}"
            );
            tx.rollback().unwrap();
        }
    }

    #[test]
    #[hardwon(
        "#14219: tampering captured_publication_digest to match the provider's current topology must fail corrupt instead of skipping recapture"
    )]
    fn tampered_captured_publication_digest_fails_corrupt_during_verification() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let (snapshot, content, _) = seed(&mut conn);
        let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        let current_provider_digest = [9u8; 32];
        // Tamper the provider's captured_publication_digest to a valid 32-byte
        // digest matching a newer provider topology while witness keys still
        // describe the older publication ([8u8; 32]).
        assert_eq!(
            conn.execute(
                "UPDATE rust_frontier_providers SET captured_publication_digest = ?1",
                [current_provider_digest.as_slice()],
            )
            .unwrap(),
            1
        );
        let error = derivation::verify_retained_frontier(
            &conn,
            &budget,
            &snapshot,
            SelectedFrontier {
                unit_key: [1; 32],
                content_key: content,
            },
            None,
            &CancellationToken::default(),
            |_| unreachable!("header integrity must reject tampered provider identity before reading providers"),
        )
        .err()
        .expect("tampered captured_publication_digest must fail corrupt");
        assert!(
            error.is_corrupt()
                && error
                    .to_string()
                    .contains("frontier header integrity digest mismatch"),
            "{error}"
        );
    }

    #[test]
    #[hardwon(
        "#15125: family shortcut must verify changed-provider footprint digests, zero-footprint readers, missing set rows, and multi-family ordering without reading unchanged providers or keys"
    )]
    fn family_shortcut_verifies_changed_footprints_null_digests_incomplete_and_multifamily_readers()
    {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();

        // Provider 2 (changed) has:
        // - SurfaceLookup (exact module+name footprint),
        // - BindingOpen with Name key (multi-family `&["gaps", "bindings"]`,
        //   non-lexicographical slice order vs the family-first SQLite PK),
        // - AuthorityAlternatives (incomplete footprint: `footprint_complete = 0`,
        //   zero rows in `rust_frontier_footprints_v3`).
        // Provider 4 (unchanged) has SurfaceBindings footprints that must not
        // be read when only provider 2 changed.
        let mut witnesses = foreign_capture::evidence(
            Reader::SurfaceLookup,
            vec![(
                LookupKey::Name {
                    unit_key: [2; 32],
                    module_path: "crate::a".into(),
                    namespace: "type".into(),
                    name: "Item".into(),
                },
                [7; 32],
            )],
        );
        witnesses.extend(foreign_capture::evidence(
            Reader::BindingOpen,
            vec![(
                LookupKey::Name {
                    unit_key: [2; 32],
                    module_path: "crate::open".into(),
                    namespace: "value".into(),
                    name: "sym".into(),
                },
                [7; 32],
            )],
        ));
        witnesses.extend(foreign_capture::evidence(
            Reader::AuthorityAlternatives,
            vec![(
                LookupKey::Name {
                    unit_key: [2; 32],
                    module_path: "crate::alt".into(),
                    namespace: "type".into(),
                    name: "Alt".into(),
                },
                [7; 32],
            )],
        ));
        witnesses.extend(foreign_capture::evidence(
            Reader::SurfaceBindings,
            vec![(
                LookupKey::Module {
                    unit_key: [4; 32],
                    module_path: "crate::unchanged".into(),
                },
                [7; 32],
            )],
        ));
        let (snapshot, content) = seed_witnesses(&mut conn, &witnesses);
        let budget = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        let frontiers: String = conn
            .query_row(
                "SELECT json_group_array(frontier_id) FROM rust_content_frontiers",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let live = CancellationToken::default();
        let changed_provider_2 = BTreeSet::from([([2u8; 32], Some(SummaryDigest([8; 32])))]);

        // Intact: multi-family BindingOpen and zero-footprint AuthorityAlternatives
        // both verify cleanly on both shortcut and full durable load.
        assert!(
            verify_member_headers(
                &conn,
                &frontiers,
                ShortcutFootprintScope::Providers(&changed_provider_2),
                &live,
                &RetentionBudget::retain_nothing(),
            )
            .unwrap()
        );
        load_all(&conn, &budget, &snapshot, content).unwrap();

        let reader_set_of = |unit: [u8; 32], reader: Reader| -> i64 {
            conn.query_row(
                "SELECT r.reader_set_id FROM rust_frontier_readers_v2 r
                 JOIN rust_frontier_providers p USING(provider_id)
                 WHERE p.provider_unit=?1 AND r.reader=?2",
                params![unit.as_slice(), reader.as_str()],
                |row| row.get(0),
            )
            .unwrap()
        };
        let lookup_reader = reader_set_of([2; 32], Reader::SurfaceLookup);
        let incomplete_reader = reader_set_of([2; 32], Reader::AuthorityAlternatives);
        let unchanged_reader = reader_set_of([4; 32], Reader::SurfaceBindings);
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM rust_frontier_footprints_v3 WHERE reader_set_id=?1",
                [incomplete_reader],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0,
            "AuthorityAlternatives has zero persisted footprint rows"
        );

        // (1) Same-count valid mutation of changed provider 2's footprint row:
        // caught by shortcut footprint digest verification.
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(
                tx.execute(
                    "UPDATE rust_frontier_footprints_v3 SET name='Tampered'
                     WHERE (reader_set_id,family,module_any,module_path,name_any,name)=(
                       SELECT reader_set_id,family,module_any,module_path,name_any,name
                       FROM rust_frontier_footprints_v3 WHERE reader_set_id=?1 AND family='exports' LIMIT 1)",
                    [lookup_reader],
                )
                .unwrap(),
                1
            );
            let err = verify_member_headers(
                &tx,
                &frontiers,
                ShortcutFootprintScope::Providers(&changed_provider_2),
                &live,
                &RetentionBudget::retain_nothing(),
            )
            .unwrap_err();
            assert!(
                err.is_corrupt() && err.to_string().contains("footprint digest mismatch"),
                "{err}"
            );
            let load_error = load_all(&tx, &budget, &snapshot, content)
                .err()
                .expect("the durable loader must also reject a same-count footprint mutation");
            assert!(load_error.is_corrupt(), "{load_error}");
            // (2) Leaf + payload tamper: mutating BOTH the footprint row AND
            // `rust_frontier_reader_sets.footprint_digest` to match the tampered row
            // is still caught by the header integrity digest.
            let mut tampered = FootprintDigestHasher::new();
            tampered.push_row("exports", false, "crate::a", false, "Tampered");
            let tampered_digest = tampered.finish();
            assert_eq!(
                tx.execute(
                    "UPDATE rust_frontier_reader_sets SET footprint_digest=?1 WHERE reader_set_id=?2",
                    params![tampered_digest.as_slice(), lookup_reader],
                )
                .unwrap(),
                1
            );
            let err = verify_member_headers(
                &tx,
                &frontiers,
                ShortcutFootprintScope::Providers(&changed_provider_2),
                &live,
                &RetentionBudget::retain_nothing(),
            )
            .unwrap_err();
            assert!(
                err.is_corrupt()
                    && err
                        .to_string()
                        .contains("frontier header integrity digest mismatch"),
                "{err}"
            );
            tx.rollback().unwrap();
        }

        // (3) Zero-footprint / incomplete-footprint reader: inserting a rogue
        // footprint row fails footprint digest verification on the shortcut.
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(
                tx.execute(
                    "INSERT INTO rust_frontier_footprints_v3(reader_set_id,family,module_any,module_path,name_any,name)
                     VALUES(?1,'exports',1,'',1,'')",
                    [incomplete_reader],
                )
                .unwrap(),
                1
            );
            let err = verify_member_headers(
                &tx,
                &frontiers,
                ShortcutFootprintScope::Providers(&changed_provider_2),
                &live,
                &RetentionBudget::retain_nothing(),
            )
            .unwrap_err();
            assert!(
                err.is_corrupt() && err.to_string().contains("footprint digest mismatch"),
                "{err}"
            );
            tx.rollback().unwrap();
        }

        // (4) Current-producer reader whose set row is gone (the foreign key
        // check is deferred so the damage can be written inside the rolled
        // back transaction): refused by census and fails StoreError::corrupt
        // on both shortcut and load_header.
        {
            let tx = conn.transaction().unwrap();
            tx.execute_batch("PRAGMA defer_foreign_keys=ON").unwrap();
            assert_eq!(
                tx.execute(
                    "UPDATE rust_frontier_readers_v2 SET reader_set_id=?1+1000000 WHERE reader_set_id=?1",
                    [lookup_reader],
                )
                .unwrap(),
                1
            );
            let census = format!(
                "SELECT count(*) FROM rust_content_frontiers frontier WHERE {}",
                frontier_member_census_sql("1")
            );
            assert_eq!(
                tx.query_row(&census, [], |row| row.get::<_, i64>(0))
                    .unwrap(),
                0,
                "census must refuse a reader without its set row"
            );
            let shortcut_err = verify_member_headers(
                &tx,
                &frontiers,
                ShortcutFootprintScope::Providers(&changed_provider_2),
                &live,
                &RetentionBudget::retain_nothing(),
            )
            .unwrap_err();
            assert!(
                shortcut_err.is_corrupt()
                    && shortcut_err
                        .to_string()
                        .contains("missing reader footprint digest"),
                "{shortcut_err}"
            );
            let load_err = load_all(&tx, &budget, &snapshot, content).err().unwrap();
            assert!(
                load_err.is_corrupt()
                    && load_err
                        .to_string()
                        .contains("missing reader footprint digest"),
                "{load_err}"
            );
            tx.rollback().unwrap();
        }

        // (5) Unchanged provider scope contract: mutating unchanged provider 4's
        // footprint row is NOT touched when only provider 2 changed, matching
        // `load_changed(&changed = {[2; 32]})`.
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(
                tx.execute(
                    "UPDATE rust_frontier_footprints_v3 SET module_path='crate::other'
                     WHERE (reader_set_id,family,module_any,module_path,name_any,name)=(
                       SELECT reader_set_id,family,module_any,module_path,name_any,name
                       FROM rust_frontier_footprints_v3 WHERE reader_set_id=?1 AND family='exports' LIMIT 1)",
                    [unchanged_reader],
                )
                .unwrap(),
                1
            );
            assert!(
                verify_member_headers(
                    &tx,
                    &frontiers,
                    ShortcutFootprintScope::Providers(&changed_provider_2),
                    &live,
                    &RetentionBudget::retain_nothing(),
                )
                .unwrap(),
                "unchanged provider footprints must not be read when only provider 2 changed"
            );
            let changed_units = BTreeSet::from([[2u8; 32]]);
            assert!(
                load_changed(&tx, &budget, &snapshot, content, Some(&changed_units))
                    .unwrap()
                    .is_some()
            );
            tx.rollback().unwrap();
        }
    }
}
