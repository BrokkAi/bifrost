//! The shared per-unit resolution summary: one writer and one reconcile driver
//! for every language, and the one validity predicate the writer and every
//! reader use (derivation contract, kind 2; see
//! `.agents/docs/architecture-and-analyzer-store.md`).
//!
//! A language supplies its unit definition and its derivation through
//! [`UnitSummaryLanguage`]. The driver owns the algorithm: it orders the units
//! bottom-up, computes each unit's `lookup_digest` from its own inputs and from
//! the output digests of its direct dependencies, reuses a summary under that
//! digest whose recorded consumed units still have the output digests it saw
//! (`summary_valid_now`), derives and publishes the rest one transaction per
//! unit, and closes the version rows it did not rebind. A derived summary's
//! unique `summary_digest` covers the lookup digest and the consumed set the
//! derivation and its language rows recorded ([`ForeignReader`]).
//!
//! Unit of work: one unit. Retained after the call: rows in SQLite only. The
//! ordering of units lives in session temp tables that the driver empties before
//! it returns, and the only Rust heap structure is the rows of the unit being
//! published, dropped with its transaction.

pub use brokk_bifrost_store_api::unit_summaries::{
    PublicationDigests, UnitSummaryDiscovery, UnitSummaryFailureCause, UnitSummaryReconciliation,
};

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::rust_crates::package_routes::{ActiveAttempt, PublicationFence};
use super::{
    AnalyzerStore, Result, StoreError, WorkspaceProjectionIncarnation, WorkspaceSnapshotId,
    require_workspace_projection_incarnation,
};
use crate::CancellationToken;
use brokk_bifrost_core::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};

/// Role of a non-member file consulted by a unit summary.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum UnitSummaryInputRole {
    InactiveSource,
    PathProbe,
    OwnManifest,
    WorkspaceManifest,
    CargoConfig,
}

impl UnitSummaryInputRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InactiveSource => "inactive_source",
            Self::PathProbe => "path_probe",
            Self::OwnManifest => "own_manifest",
            Self::WorkspaceManifest => "workspace_manifest",
            Self::CargoConfig => "cargo_config",
        }
    }
}

/// A non-member file a unit consulted, with the value its key hashed.
#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
pub struct UnitInputFile {
    pub role: UnitSummaryInputRole,
    pub rel_path: String,
    pub value: InputFileValue,
}

/// What a unit knows of one input file. The three cases hash under distinct
/// tags, so an empty fingerprint set, a file without admitted facts and a path
/// with no file in the selected revision never share a key.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputFileValue {
    /// The blob has a current-list surface set; this is its fingerprint.
    Fingerprint([u8; 32]),
    /// The blob has no admitted facts; this is the selected blob's OID.
    NoFactsOid(String),
    /// The selected revision has no file at the path.
    Absent,
}

impl InputFileValue {
    /// The `input_value_kind` column spelling.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Fingerprint(_) => "fingerprint",
            Self::NoFactsOid(_) => "no_facts_oid",
            Self::Absent => "absent",
        }
    }

    /// The `input_value` column: a 32-byte blob, a 40-character OID, or NULL.
    pub(crate) fn stored(&self) -> rusqlite::types::Value {
        match self {
            Self::Fingerprint(fingerprint) => rusqlite::types::Value::Blob(fingerprint.to_vec()),
            Self::NoFactsOid(oid) => rusqlite::types::Value::Text(oid.clone()),
            Self::Absent => rusqlite::types::Value::Null,
        }
    }

    /// Decode a stored row; the column CHECK guarantees the shapes.
    pub(crate) fn from_stored(kind: Option<String>, value: rusqlite::types::Value) -> Self {
        match (kind.as_deref(), value) {
            (Some("fingerprint"), rusqlite::types::Value::Blob(bytes)) => {
                Self::Fingerprint(bytes.try_into().expect("32-byte fingerprint"))
            }
            (Some("no_facts_oid"), rusqlite::types::Value::Text(oid)) => Self::NoFactsOid(oid),
            (Some("absent"), rusqlite::types::Value::Null) => Self::Absent,
            other => panic!("unrecorded or malformed input value {other:?}"),
        }
    }
}

/// One file of a unit: the unit's own input.
#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
pub struct UnitMember {
    pub blob_id: i64,
    pub blob_oid: String,
    pub rel_path: String,
    pub source_role: String,
}

/// A recorded input that is neither a member nor a child summary.
#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
pub struct UnitRead {
    pub kind: &'static str,
    pub key_digest: [u8; 32],
    pub digest: [u8; 32],
}

/// A unit this one consumes. A workspace dependency that is itself a unit names
/// its `unit_id` so the driver can look up the child's live summary; an external
/// or standard-library dependency names the digest of the provenance it saw.
#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
pub struct UnitDependency {
    pub unit_key: [u8; 32],
    pub unit_id: Option<i64>,
    pub label: String,
    pub boundary: &'static str,
    pub provenance: Option<String>,
    pub external_digest: Option<[u8; 32]>,
}

#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
pub struct UnitInputs {
    pub unit_id: i64,
    pub unit_key: [u8; 32],
    pub label: String,
    pub members: Vec<UnitMember>,
    /// Non-member files the key covers, in `input_ordinal` order. Go and Python
    /// declare none.
    pub input_files: Vec<UnitInputFile>,
    pub reads: Vec<UnitRead>,
    pub dependencies: Vec<UnitDependency>,
    pub dependency_names: Vec<UnitDependencyName>,
    pub containers: Vec<UnitContainer>,
    pub placements: Vec<UnitPlacement>,
}

/// Language spelling is independent of consumption: several names can bind one unit.
#[derive(Debug)]
#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Clone, PartialEq, Eq))]
pub struct UnitDependencyName {
    pub role: String,
    pub name: String,
    pub unit_key: Option<[u8; 32]>,
}

#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
pub struct UnitContainer {
    pub path: String,
    pub parent_path: Option<String>,
}

#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
pub struct UnitPlacement {
    pub container_path: String,
    pub member_ordinal: usize,
    pub scope_ordinal: Option<UnitCoordinate>,
}

pub(crate) fn member_ordinals(
    members: &[UnitMember],
) -> std::collections::HashMap<(i64, &str, &str), usize> {
    members
        .iter()
        .enumerate()
        .map(|(ordinal, member)| {
            (
                (
                    member.blob_id,
                    member.rel_path.as_str(),
                    member.source_role.as_str(),
                ),
                ordinal,
            )
        })
        .collect()
}

pub(crate) fn dependency_ordinals(
    dependencies: &[ConsumedDependency],
) -> std::collections::HashMap<[u8; 32], usize> {
    dependencies
        .iter()
        .map(|dependency| (dependency.unit_key, dependency.ordinal))
        .collect()
}

/// A name-only consumer requires its selected dependency roles to agree on
/// the target of each name. The complete role/name rows remain independent.
pub(crate) fn dependency_keys_by_name(
    unit: &UnitInputs,
) -> std::collections::HashMap<String, [u8; 32]> {
    let mut keys = std::collections::HashMap::new();
    for binding in &unit.dependency_names {
        if let Some(key) = binding.unit_key
            && let Some(previous) = keys.insert(binding.name.clone(), key)
        {
            assert_eq!(
                previous, key,
                "{}: conflicting role/name bindings: {:?}",
                unit.label, unit.dependency_names
            );
        }
    }
    keys
}

/// One dependency as the derivation consumed it. `available` is false for a
/// workspace dependency that had no live summary at this pass; the digest is then
/// a marker that differs from every real output digest, so a dependent derived
/// without it is derived again when the dependency appears.
#[derive(Debug)]
#[doc(hidden)]
pub struct ConsumedDependency {
    pub ordinal: usize,
    pub unit_key: [u8; 32],
    pub label: String,
    pub consumed_interface_digest: [u8; 32],
    pub boundary: &'static str,
    pub available: bool,
}

/// Why a derivation read a unit beyond its direct dependencies. Diagnostics and
/// tests only: validation compares the recorded output digest and does not
/// read the kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum ReadKind {
    ReexportHop,
    ModuleHop,
    Endpoint,
    Absence,
    ClosureBindings,
    TraitEndpoint,
}

/// A unit a derivation consumed beyond its direct dependencies, with the interface
/// digest it had when read. `summary_id` is provenance: `None` when the unit had
/// no settled live summary, and then the digest is the unavailable marker.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct ConsumedUnit {
    pub unit_key: [u8; 32],
    pub interface_digest: [u8; 32],
    pub summary_id: Option<i64>,
    pub kinds: std::collections::BTreeSet<ReadKind>,
}

/// What one derivation read from units outside its own inputs and direct
/// dependencies. `derive` records into it; the driver stores the set with the
/// summary and hashes it into the summary's identity.
#[derive(Debug, Default)]
#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Clone))]
pub struct ConsumedReads(std::collections::HashMap<[u8; 32], ConsumedUnit>);

impl ConsumedReads {
    /// Record one read of `unit_key`. A unit read more than once in one
    /// derivation keeps every kind and must have the same digest each time.
    pub fn record(
        &mut self,
        unit_key: [u8; 32],
        interface_digest: [u8; 32],
        summary_id: Option<i64>,
        kind: ReadKind,
    ) {
        let unit = self.0.entry(unit_key).or_insert_with(|| ConsumedUnit {
            unit_key,
            interface_digest,
            summary_id,
            kinds: Default::default(),
        });
        assert_eq!(
            (unit.interface_digest, unit.summary_id),
            (interface_digest, summary_id),
            "one derivation read unit {} at two different outputs",
            lower_hex_string(&unit_key)
        );
        unit.kinds.insert(kind);
    }

    /// The recorded set in unit key order, which is the order the identity
    /// digest and the stored rows use.
    fn sorted(&self) -> Vec<ConsumedUnit> {
        let mut units: Vec<_> = self.0.values().cloned().collect();
        units.sort_unstable_by_key(|unit| unit.unit_key);
        units
    }
}

/// Explicit coordinate space at the derivation/writer boundary. M3 removes
/// Dense when Rust joins Go and Python in deriving from surface views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialOrd, Ord))]
pub enum UnitCoordinate {
    Surface(i64),
    Dense(i64),
}
impl UnitCoordinate {
    fn assert_language(self, language: &str) {
        assert_eq!(matches!(self, Self::Dense(_)), language == "rust");
    }
    fn value(self) -> i64 {
        match self {
            Self::Surface(value) | Self::Dense(value) => value,
        }
    }
}

/// The one way a derivation reads another unit's rows (#11173 D1): the settled
/// check and the live summary lookup of `consume_dependencies`, for a unit that
/// is not necessarily a direct dependency. `None` means the unit is unavailable:
/// it has not settled in this pass, so a row it has from an earlier revision has
/// not been checked against this revision's inputs, or it has no live summary.
pub(crate) fn consume_unit(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    producer_epoch: &str,
    unit_key: &[u8; 32],
) -> Result<Option<(i64, [u8; 32])>> {
    let settled: bool = conn
        .prepare_cached(SETTLED_KEY_SQL)?
        .query_row([unit_key.as_slice()], |row| row.get(0))?;
    if !settled {
        return Ok(None);
    }
    language
        .dependency_live_summary(conn, snapshot, producer_epoch, unit_key)?
        .map(|(summary_id, output)| Ok((summary_id, digest_from_row(output)?)))
        .transpose()
}

/// What a derivation reads of other units, and the recorder of it. `derive` and
/// `write_language_rows` reach another unit's rows only through [`Self::consume`],
/// so every foreign unit read is settled, live and recorded, whether the read
/// found something or nothing. The driver stores the recorded set with the summary
/// and hashes it into the summary's identity.
#[doc(hidden)]
pub struct ForeignReader<'a> {
    #[cfg(any(test, feature = "test-support"))]
    calls: usize,
    conn: &'a Connection,
    snapshot: &'a WorkspaceSnapshotId,
    language: &'a dyn UnitSummaryLanguage,
    producer_epoch: &'a str,
    /// The consuming unit, for the scheduling notes of its reads.
    unit_id: i64,
    /// Direct dependencies are recorded in the dependencies table and the lookup
    /// digest, not in the consumed set.
    direct: std::collections::HashSet<[u8; 32]>,
    /// One answer per unit for the whole derivation and publication.
    memo: std::collections::HashMap<[u8; 32], Option<(i64, [u8; 32])>>,
    /// Units that had no live summary at all when first read, settled or not.
    absent: std::collections::HashSet<[u8; 32]>,
    reads: ConsumedReads,
    /// (unit key, unavailable) of every first read of a non-direct unit. Held
    /// here, not written when read, so that undoing a publication attempt cannot
    /// drop them; the driver writes them once the attempt is resolved.
    scheduling: Vec<([u8; 32], bool)>,
    topology_reads: Option<Vec<super::rust_crates::derivation::TopologyRead>>,
    /// The summary attempt's spool owner and cancellation, supplied by the
    /// driver before derivation and retained through publication.
    product_context: Option<(super::cache_budget::StoreCacheBudget, CancellationToken)>,
}

impl<'a> ForeignReader<'a> {
    pub(super) fn new(
        conn: &'a Connection,
        snapshot: &'a WorkspaceSnapshotId,
        language: &'a dyn UnitSummaryLanguage,
        producer_epoch: &'a str,
        unit_id: i64,
        dependencies: &[ConsumedDependency],
    ) -> Self {
        Self {
            #[cfg(any(test, feature = "test-support"))]
            calls: 0,
            conn,
            snapshot,
            language,
            producer_epoch,
            unit_id,
            direct: dependencies.iter().map(|d| d.unit_key).collect(),
            memo: Default::default(),
            absent: Default::default(),
            reads: ConsumedReads::default(),
            scheduling: Vec::new(),
            topology_reads: None,
            product_context: None,
        }
    }

    pub(super) fn product_context(
        &self,
    ) -> Option<&(super::cache_budget::StoreCacheBudget, CancellationToken)> {
        self.product_context.as_ref()
    }
    pub(super) fn take_topology_reads(
        &mut self,
    ) -> Option<Vec<super::rust_crates::derivation::TopologyRead>> {
        self.topology_reads.take()
    }

    pub(super) fn snapshot(&self) -> &'a WorkspaceSnapshotId {
        self.snapshot
    }

    pub(super) fn language(&self) -> &'a dyn UnitSummaryLanguage {
        self.language
    }

    pub(super) fn producer_epoch(&self) -> &'a str {
        self.producer_epoch
    }

    /// Make this unit a dependent of every unit it read, for the rest of the
    /// request: a read that succeeded is stale when that unit's output moves in a
    /// later fixpoint round, and one that failed is retried when the unit settles.
    pub(super) fn flush_scheduling(&mut self) -> Result<()> {
        for (unit_key, unavailable) in self.scheduling.drain(..) {
            self.conn.prepare_cached(NOTE_READ_SQL)?.execute(params![
                self.unit_id,
                unit_key.as_slice(),
                unavailable
            ])?;
        }
        Ok(())
    }

    /// Consume `unit_key` for a read of `kind` and return its live summary id,
    /// or `None` when the unit is unavailable, in which case the caller reads
    /// nothing of it. A unit that is not a direct dependency is recorded either
    /// way: with its interface digest, or with the unavailable marker. Either way
    /// this unit is scheduled again when that unit's output moves or it settles.
    pub fn consume(&mut self, unit_key: [u8; 32], kind: ReadKind) -> Result<Option<i64>> {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.calls += 1;
        }
        let consumed = self.fetch(unit_key)?;
        self.note(unit_key, kind);
        Ok(consumed)
    }

    /// The first half of [`Self::consume`], for a read whose kind depends on what
    /// the unit's rows say: the live summary id of `unit_key`, or `None` when it
    /// is unavailable. The caller must [`Self::note`] the read before it returns.
    pub fn fetch(&mut self, unit_key: [u8; 32]) -> Result<Option<i64>> {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.calls += 1;
        }
        let consumed = match self.memo.get(&unit_key) {
            Some(consumed) => *consumed,
            None => {
                let consumed = consume_unit(
                    self.conn,
                    self.snapshot,
                    self.language,
                    self.producer_epoch,
                    &unit_key,
                )?;
                self.memo.insert(unit_key, consumed);
                if consumed.is_none()
                    && self
                        .language
                        .live_summary(self.conn, self.snapshot, self.producer_epoch, &unit_key)?
                        .is_none()
                {
                    self.absent.insert(unit_key);
                }
                if !self.direct.contains(&unit_key) {
                    self.scheduling.push((unit_key, consumed.is_none()));
                }
                consumed
            }
        };
        Ok(consumed.map(|(summary_id, _)| summary_id))
    }

    /// Record that `unit_key`, already fetched, was read for `kind`.
    pub fn note(&mut self, unit_key: [u8; 32], kind: ReadKind) {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.calls += 1;
        }
        let consumed = *self
            .memo
            .get(&unit_key)
            .expect("a unit is fetched before its read is noted");
        if !self.direct.contains(&unit_key) {
            let (summary_id, interface_digest) = match consumed {
                Some((summary_id, interface_digest)) => (Some(summary_id), interface_digest),
                // A unit with no live summary is recorded as absent, which stays
                // valid while it does; one that exists but had not settled gets
                // the unavailable marker, which never validates again. Only the
                // writer's marker for an unavailable direct workspace dependency
                // (an unstaged tested package is the Go case) stays current while
                // that unit has no live summary; see `absent_provider_marker!`.
                None if self.absent.contains(&unit_key) => (None, ABSENT_DIGEST),
                None => (None, unavailable_digest(&unit_key)),
            };
            self.reads
                .record(unit_key, interface_digest, summary_id, kind);
        }
    }

    /// Record a read whose answer the caller already holds.
    pub fn record(
        &mut self,
        unit_key: [u8; 32],
        interface_digest: [u8; 32],
        summary_id: Option<i64>,
        kind: ReadKind,
    ) {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.calls += 1;
        }
        // Direct dependencies are recorded in the dependency rows. Keeping them
        // out of the consumed set is what lets `absent_provider_marker!` read an
        // absence row that matches a workspace dependency row as the writer's
        // unavailable-dependency marker (#20076).
        assert!(
            !self.direct.contains(&unit_key),
            "a direct dependency {unit_key:?} was recorded as a consumed read"
        );
        self.reads
            .record(unit_key, interface_digest, summary_id, kind);
    }

    /// Replay a worker's recorded reads into the commit-side reader. The
    /// publication still writes the same consumed rows and scheduling notes a
    /// serial derivation would have produced.
    pub(super) fn seed(&mut self, recorded: &RecordedReads) {
        let mut reads = ConsumedReads::default();
        for consumed in &recorded.consumed {
            reads.record(
                consumed.unit_key,
                consumed.interface_digest,
                consumed.summary_id,
                *consumed
                    .kinds
                    .iter()
                    .next()
                    .expect("a consumed unit records at least one kind"),
            );
            for kind in consumed.kinds.iter().skip(1) {
                reads.record(
                    consumed.unit_key,
                    consumed.interface_digest,
                    consumed.summary_id,
                    *kind,
                );
            }
        }
        self.reads = reads;
        self.scheduling = recorded.scheduling.clone();
    }

    /// The recorded set so far, in unit key order.
    pub fn consumed(&self) -> Vec<ConsumedUnit> {
        self.reads.sorted()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn call_count(&self) -> usize {
        self.calls
    }
}

#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialOrd, Ord))]
pub struct UnitExport {
    pub identity_id: i64,
    pub identity_digest: [u8; 32],
    pub namespace: String,
    pub visibility: &'static str,
    pub origin: &'static str,
    pub alias_dependency_ordinal: Option<usize>,
    pub alias_identity_id: Option<i64>,
    /// Stable semantic content for `alias_identity_id`; row ids are store-local.
    pub alias_identity_digest: Option<[u8; 32]>,
    pub target: UnitExportTarget,
}

/// Locations belong only to the unit publishing them. A foreign export names
/// the defining endpoint and preserves its published multiplicity.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialOrd, Ord))]
pub enum UnitExportTarget {
    Own {
        blob: i64,
        site: UnitCoordinate,
        semantic_key: UnitCoordinate,
    },
    Foreign {
        unit_key: [u8; 32],
        module_path: String,
        kind: String,
        namespace: String,
        name: String,
        origin: String,
        occurrences: usize,
    },
}

#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialOrd, Ord))]
pub struct UnitImport {
    pub blob_id: i64,
    /// The blob's `source_imports.import_id`.
    pub import_id: UnitCoordinate,
    /// `named`, `blank` or `dot`.
    pub kind: &'static str,
    /// The blob-local import binding key; absent for a dot import.
    pub definition_key: Option<UnitCoordinate>,
    pub spelling: String,
    pub dependency_ordinal: Option<usize>,
    pub state: &'static str,
}

#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialOrd, Ord))]
pub struct UnitGap {
    pub kind: &'static str,
    pub subject: String,
    /// A JSON document, stored as JSONB.
    pub detail: String,
}

#[doc(hidden)]
#[cfg_attr(
    any(test, feature = "test-support"),
    derive(Debug, Clone, PartialEq, Eq)
)]
pub struct UnitOutputs {
    pub exports: Vec<UnitExport>,
    pub imports: Vec<UnitImport>,
    pub gaps: Vec<UnitGap>,
    pub complete: bool,
    pub(super) rust_attestation: Option<(
        super::rust_unit_summaries::UnitCompleteness,
        super::rust_unit_summaries::UnitAttemptEvidence,
    )>,
    /// Language output read by dependents, including any dependency-visible
    /// provenance relations; `None` keeps the encoding.
    pub public_surface_digest: Option<[u8; 32]>,
    /// Attempt-owned language rows, replayable if an existing summary needs
    /// repair. They are not part of the shared output digest.
    pub derived_rows: Option<UnitDerivedRows>,
}

/// The language-specific spool is shared only between the derived output and
/// an occasional cloned output in test-support. Its lock transfers ownership
/// safely to a future batch publisher.
#[derive(Clone)]
pub struct UnitDerivedRows(Arc<dyn std::any::Any + Send + Sync>);

impl UnitDerivedRows {
    pub(super) fn new<T: std::any::Any + Send + Sync>(value: T) -> Self {
        Self(Arc::new(value))
    }

    pub(super) fn get<T: std::any::Any>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl std::fmt::Debug for UnitDerivedRows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnitDerivedRows(..)")
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for UnitDerivedRows {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for UnitDerivedRows {}

pub(super) fn finish_output_digest(
    mut hash: CanonicalHasher,
    supplement: Option<[u8; 32]>,
) -> [u8; 32] {
    if let Some(supplement) = supplement {
        hash.field("language-child-rows:v1", &supplement);
    }
    hash.finish()
}

/// What a language supplies. Every method runs on the store's writer
/// connection, inside one reconcile.
#[doc(hidden)]
pub trait UnitSummaryLanguage {
    fn lang(&self) -> &'static str;
    fn unit_kind(&self) -> &'static str;
    fn derivation_identity(&self) -> [u8; 32];

    /// Opt in to Rust's shared summary worker while keeping custom languages serial.
    fn rust_batch_worker(&self) -> Option<super::rust_unit_summaries::RustUnitSummaries> {
        None
    }

    /// Languages whose summary inventory comes from a separate discovery pass
    /// require its certificate before staging.
    fn discovery_status(
        &self,
        _conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
    ) -> Result<UnitSummaryDiscovery> {
        Ok(UnitSummaryDiscovery::Ready)
    }

    fn uses_rust_feature_roster(&self) -> bool {
        self.lang() == "rust" && self.unit_kind() == "rust_crate"
    }

    /// Context selection whose revision intervals this pass may change.
    /// Languages with one profile use the schema's singleton zero digest.
    fn profile_digest(&self) -> [u8; 32] {
        [0; 32]
    }

    /// Rounds of re-derivation after the ordered pass. Tests of the limit lower it;
    /// a language does not raise it.
    fn fixpoint_rounds(&self) -> i64 {
        FIXPOINT_ROUNDS
    }

    /// Whether a cancelled pass retires versions that were not settled before
    /// cancellation. Languages whose per-unit publications survive cancellation
    /// and defer retirement until a completed pass return `false`.
    fn retire_unsettled_on_cancel(&self) -> bool {
        true
    }

    /// Fill `temp.unit_summary_work` with one row per unit and
    /// `temp.unit_summary_edges` with one row per consumed workspace unit. Both
    /// hold language-assigned integer unit ids; an edge must name two units of
    /// the work table.
    fn stage(&self, conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()>;

    /// Fill `temp.unit_schedule_keys` with the logical key of each unit `stage`
    /// put in `temp.unit_schedule_units`, in one set-based statement. The pass
    /// orders units within a dependency wave by this key, so the order never
    /// depends on database-assigned unit ids. A language that stages no keys
    /// keeps unit-id order; a batch language stages the key of every unit. Keys
    /// are unique within one pass.
    fn stage_schedule_keys(&self, _conn: &Connection) -> Result<()> {
        Ok(())
    }

    /// Certify unchanged units in one bulk pass, after all units are staged.
    /// Rows in unit_summary_candidates also identify affected units, with a
    /// NULL summary_id, so output changes can invalidate recorded consumers.
    /// The default performs the ordinary full reconciliation.
    fn stage_unchanged(
        &self,
        _conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        _producer_epoch: &str,
    ) -> Result<usize> {
        Ok(0)
    }

    /// Clear language-owned TEMP rows before this query-scoped reconcile
    /// returns. The default is enough for adapters that stage directly into
    /// the shared work and edge tables.
    fn clear_stage(&self, _conn: &Connection) -> Result<()> {
        Ok(())
    }

    fn inputs(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit_id: i64,
    ) -> Result<UnitInputs>;

    /// The live summary of one unit under this language's validity predicate:
    /// its summary id and interface digest. The default is the shared predicate;
    /// a language that keeps more than one live profile adds the profile match.
    fn live_summary(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        unit_key: &[u8; 32],
    ) -> Result<Option<(i64, Vec<u8>)>> {
        Ok(conn
            .prepare_cached(LIVE_SUMMARY_SQL)?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    self.lang(),
                    snapshot.generation.get(),
                    unit_key.as_slice(),
                    snapshot.revision,
                    producer_epoch,
                    self.derivation_identity()
                ],
                |row| {
                    let interface: Option<Vec<u8>> = row.get(1)?;
                    Ok((
                        row.get(0)?,
                        interface.expect("active summary has no interface_digest"),
                    ))
                },
            )
            .optional()?)
    }

    /// The live summary a direct dependency read uses. Rust requires the
    /// summary to be attached to the selected topology; the default is the
    /// same shared predicate every other reader uses.
    fn dependency_live_summary(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        unit_key: &[u8; 32],
    ) -> Result<Option<(i64, Vec<u8>)>> {
        self.live_summary(conn, snapshot, producer_epoch, unit_key)
    }

    fn derive(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        dependencies: &[ConsumedDependency],
        producer_epoch: &str,
        reader: &mut ForeignReader<'_>,
    ) -> Result<UnitOutputs>;

    /// Publish language-specific rows that are children of this shared
    /// summary. The default is appropriate for languages whose complete
    /// surface is already represented by the shared rows. A read of another
    /// unit goes through `reader`, as in `derive`: the identity digest is
    /// sealed after these rows are written.
    #[expect(
        clippy::too_many_arguments,
        reason = "publication passes the unit, derived rows and reader to language writers"
    )]
    fn write_language_rows(
        &self,
        _conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        _unit: &UnitInputs,
        _dependencies: &[ConsumedDependency],
        _summary_id: i64,
        _outputs: &UnitOutputs,
        _reader: &mut ForeignReader<'_>,
    ) -> Result<usize> {
        Ok(0)
    }

    /// A digest of the language child rows that another unit's derivation or a
    /// foreign reader reads, taken after [`Self::write_language_rows`] has written
    /// them. It is hashed into the unit's output digest. Languages using that
    /// output as their consumed interface must cover every foreign-reader column;
    /// languages with separate products override publication_digests. Only name-level values may be hashed, and no
    /// dense coordinate (an ordinal, a scope, an import or a site id), or an edit
    /// that moves coordinates would move the output and defeat early cutoff.
    /// `None` is for a language whose foreign readers read only the shared rows.
    fn output_supplement(&self, _conn: &Connection, _summary_id: i64) -> Result<Option<[u8; 32]>> {
        Ok(None)
    }

    /// Compute output and consumed interface together so languages may share
    /// their physical projection reads. Languages with one projection reuse it.
    /// `budget` is the owner a language charges any buffers it holds while
    /// computing the digests to; it is the pass's witness owner when it has one.
    fn publication_digests(
        &self,
        conn: &Connection,
        summary_id: i64,
        hash: CanonicalHasher,
        _budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
    ) -> Result<PublicationDigests> {
        let output = finish_output_digest(hash, self.output_supplement(conn, summary_id)?);
        Ok(PublicationDigests {
            output,
            interface: output,
        })
    }

    /// Publish revision-specific language context alongside the shared
    /// version row. The default is appropriate when the language has none.
    fn write_language_version(
        &self,
        _conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        _unit: &UnitInputs,
        _summary_id: i64,
    ) -> Result<usize> {
        Ok(0)
    }
}

/// The select the validity predicate is written in, once. A version row open at
/// the selected revision, a complete summary, and the active producer epoch and
/// derivation version, within the selected profile. The language supplies the
/// profile expression. Go and Python append `members_current_sql` (every member's
/// recorded input still equals its selected blob's), so a summary derived against
/// an older surface is not live; Rust records no member input. The writer and
/// every reader of a language use that one statement.
macro_rules! live_summary_select {
    ($profile:literal) => {
        $crate::analyzer::store::unit_summaries::live_summary_select!($profile, "?4")
    };
    ($profile:literal, $unit:literal) => {
        $crate::analyzer::store::unit_summaries::live_summary_select!($profile, $unit, "summaries.interface_digest")
    };
    ($profile:literal, $unit:literal, $digest:literal) => {
        concat!("SELECT versions.summary_id, ", $digest, "
     FROM resolution_unit_summary_versions AS versions
     JOIN resolution_unit_summaries AS summaries ON summaries.summary_id = versions.summary_id
     WHERE versions.workspace_id = ?1 AND versions.lang = ?2 AND versions.generation = ?3
       AND versions.unit_key = ", $unit, " AND versions.profile_digest = ", $profile, "
       AND versions.valid_from <= ?5 AND (versions.valid_until IS NULL OR ?5 < versions.valid_until)
       AND summaries.publication_state = 'complete'
       AND (summaries.lang<>'rust' OR EXISTS(SELECT 1 FROM rust_resolution_unit_summary_walk_state WHERE summary_id=summaries.summary_id))
       AND summaries.producer_epoch = ?6 AND summaries.derivation_identity = ?7")
    };
}
pub(crate) use live_summary_select;

/// The child's consumed interface for a language with one live profile. Go uses
/// `go_live_summary_sql`, which adds the profile read.
pub(crate) const LIVE_SUMMARY_SQL: &str = live_summary_select!("zeroblob(32)");

/// One name in one unit's export relation: the point reader's statement.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const UNIT_EXPORT_POINT_SQL: &str =
    "SELECT declaration.blob_id, site.site, declaration_key.dense_id, exports.visibility
     FROM main.resolution_unit_summary_exports AS exports
     CROSS JOIN main.resolution_unit_summary_members AS members
       ON members.summary_id = exports.summary_id
      AND members.member_ordinal = exports.declaration_member_ordinal
     CROSS JOIN temp.selected_unit_member_blobs AS declaration
       ON declaration.summary_id = members.summary_id
      AND declaration.member_ordinal = members.member_ordinal
     CROSS JOIN temp.surface_dense AS dense
       ON dense.blob_id = declaration.blob_id
      AND dense.id_space = 0
      AND dense.surface_ordinal = exports.site_surface_ordinal
     CROSS JOIN main.resolution_sites AS site
       ON site.blob_id = declaration.blob_id AND site.site = dense.dense_id
     CROSS JOIN temp.surface_dense AS declaration_key
       ON declaration_key.blob_id = declaration.blob_id
      AND declaration_key.id_space = 1
      AND declaration_key.surface_ordinal = exports.declaration_surface_ordinal
     WHERE exports.summary_id = ?1 AND exports.namespace = ?2 AND exports.identity_id = ?3
       AND exports.target_kind = 'own'";

/// The live units that consume one unit: the dependents the reconcile adds to
/// its work list when an output digest moved, and the reverse reader's unit
/// candidates. `CROSS JOIN` fixes the join order: without planner statistics
/// SQLite otherwise walks every version row of the workspace and probes the
/// dependency rows from each, which scales with units times revisions instead
/// of with the dependents of one unit.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const UNIT_DEPENDENTS_SQL: &str = "SELECT versions.unit_key
     FROM resolution_unit_summary_dependencies AS dependencies
     CROSS JOIN resolution_unit_summary_versions AS versions ON versions.summary_id = dependencies.summary_id
     WHERE dependencies.dependency_unit_key = ?1 AND versions.workspace_id = ?2
       AND versions.lang = ?3 AND versions.generation = ?4 AND versions.profile_digest = ?5
       AND versions.valid_until IS NULL";

/// The graph stage's join: each member's root-reaching reference paths against
/// the unit's own export relation. `CROSS JOIN` fixes the order members, paths,
/// exports, so the work is one export probe per root-reaching path; the planner's
/// own choice without statistics probes the paths index once per member and
/// export instead.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const UNIT_GRAPH_JOIN_SQL: &str =
    "SELECT member_blobs.blob_id, paths.path, declaration.blob_id, site.site
     FROM resolution_unit_summary_members AS members
     CROSS JOIN temp.selected_unit_member_blobs AS member_blobs
       ON member_blobs.summary_id = members.summary_id
      AND member_blobs.member_ordinal = members.member_ordinal
     CROSS JOIN resolution_paths AS paths INDEXED BY resolution_paths_root_terminal
       ON paths.blob_id = member_blobs.blob_id AND paths.root_terminal IS NOT NULL
     CROSS JOIN resolution_unit_summary_exports AS exports
       ON exports.summary_id = members.summary_id
      AND exports.identity_id = paths.root_terminal AND exports.target_kind = 'own'
     CROSS JOIN main.resolution_unit_summary_members AS declaration_member
       ON declaration_member.summary_id = exports.summary_id
      AND declaration_member.member_ordinal = exports.declaration_member_ordinal
     CROSS JOIN temp.selected_unit_member_blobs AS declaration
       ON declaration.summary_id = declaration_member.summary_id
      AND declaration.member_ordinal = declaration_member.member_ordinal
     CROSS JOIN temp.surface_dense AS dense
       ON dense.blob_id = declaration.blob_id
      AND dense.id_space = 0
      AND dense.surface_ordinal = exports.site_surface_ordinal
     CROSS JOIN main.resolution_sites AS site
       ON site.blob_id = declaration.blob_id AND site.site = dense.dense_id
     WHERE members.summary_id = ?1";

/// Persist-path hook for a replaced Rust blob. Rust summaries still retain
/// derived-from blob IDs, so replacement cascades their children away and must
/// withdraw every version, including historical versions, before deleting facts.
/// Go and Python members carry NULL: their keys track surface fingerprints (or
/// the tagged OID when facts are unavailable), so repairs re-key them and this
/// join deliberately leaves their reusable versions intact.
/// Seeks blobs(blob_oid, lang, parse_variant), members(blob_id), versions(summary_id).
pub(super) const WITHDRAW_VERSIONS_OF_REPLACED_BLOB_SQL: &str =
    "DELETE FROM resolution_unit_summary_versions
     WHERE summary_id IN (
       SELECT members.summary_id
       FROM blobs
       JOIN resolution_unit_summary_members AS members ON members.blob_id = blobs.id
       WHERE blobs.blob_oid = ?1 AND blobs.lang = ?2 AND blobs.parse_variant = ?3)";

/// Before deleting a blob's summary versions, invalidate the current heads
/// that select those versions. Seek from the exact blob through its members and
/// versions; deduplicate heads before updating the reconciliation primary key.
pub(super) const INVALIDATE_WITHDRAWN_RUST_HEADS_SQL: &str = "
  UPDATE rust_crate_reconciliations AS rec SET head_parsed_seq=rec.head_parsed_seq+1
  FROM (
    SELECT DISTINCT heads.workspace_id, heads.generation
    FROM main.blobs AS blob
    CROSS JOIN main.resolution_unit_summary_members AS members
      INDEXED BY resolution_unit_summary_members_blob ON members.blob_id=blob.id
    CROSS JOIN main.resolution_unit_summary_versions AS versions
      INDEXED BY resolution_unit_summary_versions_summary ON versions.summary_id=members.summary_id
    CROSS JOIN main.workspace_heads AS heads
      ON heads.workspace_id=versions.workspace_id AND heads.lang=versions.lang
     AND heads.generation=versions.generation
    WHERE blob.blob_oid=?1 AND blob.lang='rust' AND blob.parse_variant=?2
      AND versions.lang='rust' AND versions.valid_from<=heads.revision
      AND (versions.valid_until IS NULL OR heads.revision<versions.valid_until)
  ) affected
  WHERE rec.workspace_id=affected.workspace_id AND rec.generation=affected.generation";

/// Revoke placement coverage while the summaries' original members and
/// selection intervals are still available to the repair.
pub(super) fn withdraw_versions_of_replaced_blob(
    conn: &Connection,
    oid: &str,
    lang: &str,
    variant: super::ParseVariant,
) -> Result<()> {
    if lang == "rust" {
        let invalidate = || {
            conn.prepare_cached(INVALIDATE_WITHDRAWN_RUST_HEADS_SQL)?
                .execute(params![oid, variant])
        };
        #[cfg(any(test, feature = "test-support"))]
        super::test_support::with_blob_summary_invalidation_prepare_audit_scope(invalidate)?;
        #[cfg(not(any(test, feature = "test-support")))]
        invalidate()?;
        let blobs = conn
            .prepare_cached(
                "SELECT id FROM blobs WHERE blob_oid=?1 AND lang=?2 AND parse_variant=?3",
            )?
            .query_map(params![oid, lang, variant], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        for blob in blobs {
            super::rust_placement_root_routes::revoke_blob(conn, blob)?;
        }
    }
    let _cascade = super::sealed_families::CascadeDelete::new(conn);
    let withdraw = || {
        super::sealed_families::prepare_cached(conn, WITHDRAW_VERSIONS_OF_REPLACED_BLOB_SQL)?
            .execute(params![oid, lang, variant])
    };
    #[cfg(any(test, feature = "test-support"))]
    super::test_support::with_blob_cascade_prepare_audit_scope(withdraw)?;
    #[cfg(not(any(test, feature = "test-support")))]
    withdraw()?;
    Ok(())
}

/// Withdraw one workspace's version rows (`delete_workspace_projection`).
pub(super) const DELETE_WORKSPACE_VERSIONS_SQL: &str =
    "DELETE FROM resolution_unit_summary_versions WHERE workspace_id = ?1";

/// Withdraw every version row of one language (analysis epoch rotation).
#[doc(hidden)]
pub const DELETE_LANGUAGE_VERSIONS_SQL: &str =
    "DELETE FROM resolution_unit_summary_versions WHERE lang = ?1";

/// Withdraw the version rows of generations the language epoch has left behind
/// (stale-generation reclaim; the rotation hook normally already did).
pub(super) const DELETE_STALE_GENERATION_VERSIONS_SQL: &str =
    "DELETE FROM resolution_unit_summary_versions
     WHERE generation <> COALESCE(
       (SELECT generation FROM analysis_epochs
        WHERE analysis_epochs.lang = resolution_unit_summary_versions.lang), 0)";

#[cfg(test)]
pub(super) use brokk_bifrost_core::cache_gc::DELETE_UNBOUND_SUMMARIES_SQL;

pub(crate) const OPEN_VERSION_SQL: &str =
    "SELECT summary_id, valid_from FROM resolution_unit_summary_versions
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND unit_key = ?4
       AND profile_digest = ?5 AND valid_until IS NULL";
const INSERT_VERSION_SQL: &str = "INSERT INTO resolution_unit_summary_versions(workspace_id, lang, generation, unit_key, valid_from, valid_until, summary_id, profile_digest)
     VALUES(?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)";
pub(crate) const CLOSE_VERSION_SQL: &str =
    "UPDATE resolution_unit_summary_versions SET valid_until = ?5
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND unit_key = ?4
       AND profile_digest = ?6 AND valid_until IS NULL";
// An open row that this very revision opened has the empty interval [R, R), which
// the schema rejects; it is withdrawn instead (see `rust_crates.rs`
// `end_open_crate_version`).
pub(crate) const WITHDRAW_VERSION_SQL: &str = "DELETE FROM resolution_unit_summary_versions
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND unit_key = ?4
       AND profile_digest = ?6 AND valid_until IS NULL AND valid_from = ?5";

/// Complete, with every blob-referencing child still present, for the summary
/// aliased `candidate`. A blob row replaced since publication cascades its
/// children away, and the counts stored in the header no longer match.
macro_rules! summary_intact {
    () => {
        "candidate.publication_state = 'complete'
       AND (candidate.lang<>'rust' OR (
         EXISTS(SELECT 1 FROM rust_resolution_unit_summary_walk_state WHERE summary_id=candidate.summary_id)
         AND EXISTS(SELECT 1 FROM rust_resolution_unit_summary_contexts WHERE summary_id=candidate.summary_id)))
       AND candidate.member_count = (SELECT count(*) FROM resolution_unit_summary_members WHERE summary_id = candidate.summary_id)
       AND candidate.export_count = (SELECT count(*) FROM resolution_unit_summary_exports WHERE summary_id = candidate.summary_id)
       AND candidate.import_count = (SELECT count(*) FROM resolution_unit_summary_imports WHERE summary_id = candidate.summary_id)
       AND candidate.consumed_count IS NOT NULL
       AND candidate.consumed_count = (SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE summary_id = candidate.summary_id)"
    };
}

pub(crate) use summary_intact;

// The staged candidate can be reclaimed or rebuilt before this transaction.
// Recheck it and the destination crosswalk while holding the writer lock.
fn require_carried_rust_summary(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit_id: i64,
    summary_id: i64,
    unit_key: &[u8; 32],
    lookup: &[u8; 32],
    producer_epoch: &str,
) -> Result<()> {
    let valid: bool = conn.query_row(
        concat!(
            "SELECT EXISTS(SELECT 1 FROM temp.rust_unit_summary_units units
             JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=?1
             WHERE units.unit_id=?2 AND units.crate_key=?3
               AND candidate.unit_key=?3 AND candidate.lang='rust'
               AND candidate.unit_kind='rust_crate'
               AND candidate.lookup_digest=?4 AND candidate.derivation_identity=?5
               AND candidate.producer_epoch=?6
               AND candidate.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust') AND ",
            super::rust_unit_summaries::selected_content_publication_sql!(
                "candidate.summary_id",
                "units.content_witness"
            ),
            " AND ",
            super::rust_crates::derivation::non_conflicted_active_attachment_sql!(
                "candidate.summary_id",
                "units.crate_key",
                "?7",
                "?8",
                "?9"
            ),
            " AND ",
            summary_intact!(),
            ")"
        ),
        params![
            summary_id,
            unit_id,
            unit_key.as_slice(),
            lookup.as_slice(),
            super::rust_unit_summaries::rust_unit_summary_derivation_identity().as_slice(),
            producer_epoch,
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision
        ],
        |row| row.get(0),
    )?;
    if !valid {
        return Err(StoreError::stale_resolution(
            "carried Rust summary changed before publication",
        ));
    }
    Ok(())
}

/// The summary with this identity digest `?1` other than `?2` (the header being
/// written), for a derivation that arrived at an identity that exists already.
pub(super) const FIND_SUMMARY_SQL: &str = concat!(
    "SELECT candidate.summary_id, ",
    summary_intact!(),
    " FROM resolution_unit_summaries AS candidate
      WHERE candidate.summary_digest = ?1 AND candidate.summary_id <> ?2"
);

/// Compare the extra consumed units against the selected providers. The
/// queries are correlated over `consumed`. A recorded absent provider only
/// matches a proved absence, so it stays current until the provider appears.
/// It is either the zero digest, or the marker the writer synthesizes for an
/// unavailable direct workspace dependency: an absence read that also appears,
/// at the same digest, as one of the summary's workspace dependency rows.
/// `read_absence` alone does not mark an absent provider: it is a read kind,
/// and a derivation records it for a lookup that found nothing in a present,
/// non-direct provider. Such a read is current only while that provider keeps
/// the recorded interface digest. The caller must establish selection coverage.
macro_rules! absent_provider_marker {
    ($consumed:literal) => {
        concat!(
            "(",
            $consumed,
            ".consumed_interface_digest = zeroblob(32)
          OR (",
            $consumed,
            ".read_absence = 1 AND EXISTS (SELECT 1 FROM resolution_unit_summary_dependencies AS marker
                WHERE marker.summary_id = ",
            $consumed,
            ".summary_id
                  AND marker.dependency_unit_key = ",
            $consumed,
            ".consumed_unit_key
                  AND marker.boundary = 'workspace'
                  AND marker.consumed_interface_digest = ",
            $consumed,
            ".consumed_interface_digest)))"
        )
    };
}

macro_rules! consumed_units_current {
    ($summary:literal, $provider:expr, $matching_provider:expr) => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM resolution_unit_summary_consumed_units AS consumed
       WHERE consumed.summary_id = ",
            $summary,
            "
         AND NOT CASE WHEN ",
            $crate::analyzer::store::unit_summaries::absent_provider_marker!("consumed"),
            "
           THEN NOT EXISTS (",
            $provider,
            ")
           ELSE EXISTS (",
            $matching_provider,
            ") END)"
        )
    };
}

macro_rules! settled_consumed_units_current_sql {
    ($summary:literal) => {
        concat!(
            "SELECT ",
            $crate::analyzer::store::unit_summaries::consumed_units_current!(
                $summary,
                $crate::analyzer::store::unit_summaries::live_summary_select!(
                    "?8",
                    "consumed.consumed_unit_key"
                ),
                concat!(
                    $crate::analyzer::store::unit_summaries::live_summary_select!(
                        "?8",
                        "consumed.consumed_unit_key"
                    ),
                    " AND summaries.interface_digest = consumed.consumed_interface_digest
         AND EXISTS (SELECT 1 FROM temp.unit_summary_order AS settled
                     WHERE settled.unit_key = consumed.consumed_unit_key)"
                )
            )
        )
    };
}
pub(crate) use absent_provider_marker;
pub(super) use consumed_units_current;
pub(super) use settled_consumed_units_current_sql;

/// Are the units a summary recorded as consumed beyond its direct dependencies
/// still at the output digests it saw? `?4` is the summary id; `?1`..`?3` and
/// `?5`..`?8` are the selection (workspace, language, generation, revision,
/// producer epoch, derivation version, profile). Each recorded unit must have,
/// at this pass, a settled live summary whose output digest is the recorded
/// one. Liveness is `live_summary_select!`, the statement the writer and every
/// reader use. The unit must also have settled in the pass now running, as
/// `consume_dependencies` requires: a live row of an earlier revision has not
/// been checked against this revision's inputs. A unit recorded absent (the zero
/// digest, or the marker the writer synthesizes for an unavailable direct
/// workspace dependency; see `absent_provider_marker!`) is current while it
/// still has no live summary, and stale once it has one, settled or not: its
/// appearance is the change. An absence read of a present provider is not such
/// a marker; it needs the provider at the recorded digest like any other read.
/// One statement, one probe per recorded unit.
pub(super) const CONSUMED_UNITS_CURRENT_SQL: &str = settled_consumed_units_current_sql!("?4");

/// Recorded dependency outputs before the ordered pass, for a candidate summary
/// `candidate.summary_id`. It accepts what the per-unit path accepts, minus the
/// "settled in this pass" test, which cannot hold before the pass runs. A
/// workspace or consumed unit must be staged in this pass (an open version of a
/// unit with no selected inputs now is not a live output), and a staged unit's
/// later output change invalidates this unit through this pass's edges and
/// replayed reads. A workspace dependency recorded unavailable (the provider is
/// not staged, so it cannot settle in this pass) is current while it stays
/// unstageable and has no live summary, and its appearance makes this unit
/// stale. An `external` or `standard` dependency records the provider's digest,
/// which the language hook compares against the current provider
/// (`$provider_current`, over `dependency`).
macro_rules! bulk_dependencies_current_sql {
    ($provider_current:literal) => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM resolution_unit_summary_dependencies dependency
       WHERE dependency.summary_id=candidate.summary_id AND NOT CASE dependency.boundary
         WHEN 'workspace' THEN (
           EXISTS (SELECT 1 FROM temp.unit_summary_candidates staged
                WHERE staged.unit_key=dependency.dependency_unit_key)
           AND EXISTS (",
            $crate::analyzer::store::unit_summaries::live_summary_select!(
                "?8",
                "dependency.dependency_unit_key"
            ),
            " AND summaries.interface_digest=dependency.consumed_interface_digest)
           OR (NOT EXISTS (SELECT 1 FROM temp.unit_summary_candidates staged
                WHERE staged.unit_key=dependency.dependency_unit_key)
             AND NOT EXISTS (",
            $crate::analyzer::store::unit_summaries::live_summary_select!(
                "?8",
                "dependency.dependency_unit_key"
            ),
            ")
             AND EXISTS (SELECT 1 FROM resolution_unit_summary_consumed_units absence
                  WHERE absence.summary_id=candidate.summary_id
                    AND absence.consumed_unit_key=dependency.dependency_unit_key
                    AND absence.consumed_interface_digest=dependency.consumed_interface_digest
                    AND (absence.read_absence=1
                         OR absence.consumed_interface_digest=zeroblob(32)))))
         ELSE ",
            $provider_current,
            " END)
     AND NOT EXISTS (SELECT 1 FROM resolution_unit_summary_consumed_units consumed
       WHERE consumed.summary_id=candidate.summary_id AND NOT CASE
         WHEN ",
            $crate::analyzer::store::unit_summaries::absent_provider_marker!("consumed"),
            " THEN NOT EXISTS (",
            $crate::analyzer::store::unit_summaries::live_summary_select!(
                "?8",
                "consumed.consumed_unit_key"
            ),
            ") ELSE EXISTS (SELECT 1 FROM temp.unit_summary_candidates staged
                WHERE staged.unit_key=consumed.consumed_unit_key)
           AND EXISTS (",
            $crate::analyzer::store::unit_summaries::live_summary_select!(
                "?8",
                "consumed.consumed_unit_key"
            ),
            " AND summaries.interface_digest=consumed.consumed_interface_digest) END)"
        )
    };
}
pub(crate) use bulk_dependencies_current_sql;

/// The open summary `?2` as a candidate for the lookup digest `?1`: its id when
/// it carries that digest and is intact, and whether it recorded any consumed
/// unit (a summary that recorded none needs no check).
pub(super) const OPEN_CANDIDATE_SQL: &str = concat!(
    "SELECT candidate.summary_id,
            EXISTS (SELECT 1 FROM resolution_unit_summary_consumed_units
                    WHERE summary_id = candidate.summary_id)
     FROM resolution_unit_summaries AS candidate
     WHERE candidate.summary_id = ?2 AND candidate.lookup_digest = ?1 AND ",
    summary_intact!()
);

/// The other intact candidates under the lookup digest `?1`, newest first,
/// skipping `?2`. The lookup index yields them in summary id order, so `DESC`
/// needs no sort and the caller stops at the first one that is current: the cost
/// follows the candidates examined, not the history under one lookup digest.
pub(super) const OTHER_CANDIDATES_SQL: &str = concat!(
    "SELECT candidate.summary_id,
            EXISTS (SELECT 1 FROM resolution_unit_summary_consumed_units
                    WHERE summary_id = candidate.summary_id)
     FROM resolution_unit_summaries AS candidate
     WHERE candidate.lookup_digest = ?1 AND candidate.summary_id IS NOT ?2 AND ",
    summary_intact!(),
    " ORDER BY candidate.summary_id DESC"
);

// Close every open row this pass did not rebind. A row opened by this revision
// is withdrawn; an earlier one is closed at this revision. Pin the profile-leading
// open index: otherwise SQLite chooses a primary-key range over every profile
// of the workspace, because the unit key precedes the profile in that key.
pub(crate) const WITHDRAW_UNSETTLED_SQL: &str = "DELETE FROM resolution_unit_summary_versions
       INDEXED BY resolution_unit_summary_versions_open
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
       AND profile_digest = ?5 AND valid_until IS NULL AND valid_from = ?4
       AND NOT EXISTS (SELECT 1 FROM temp.unit_summary_order AS settled
                       WHERE settled.unit_key = resolution_unit_summary_versions.unit_key)
     RETURNING unit_key, summary_id, valid_from";
pub(crate) const CLOSE_UNSETTLED_SQL: &str =
    "UPDATE resolution_unit_summary_versions INDEXED BY resolution_unit_summary_versions_open
       SET valid_until = ?4
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
       AND profile_digest = ?5 AND valid_until IS NULL AND valid_from < ?4
       AND NOT EXISTS (SELECT 1 FROM temp.unit_summary_order AS settled
                       WHERE settled.unit_key = resolution_unit_summary_versions.unit_key)
     RETURNING unit_key, summary_id, valid_from";
pub(crate) const LATER_OPEN_VERSION_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM resolution_unit_summary_versions
       INDEXED BY resolution_unit_summary_versions_open
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
       AND profile_digest = ?5 AND valid_until IS NULL AND valid_from > ?4)";

pub(super) const STAGING_SCHEMA_SQL: &str = "
CREATE TEMP TABLE IF NOT EXISTS unit_summary_candidates(
  unit_id INTEGER PRIMARY KEY,
  unit_key BLOB NOT NULL UNIQUE,
  summary_id INTEGER
) STRICT;
CREATE TEMP TABLE IF NOT EXISTS unit_summary_work(unit_id INTEGER PRIMARY KEY) STRICT;
CREATE TEMP TABLE IF NOT EXISTS unit_summary_edges(
  unit_id INTEGER NOT NULL,
  dependency_unit_id INTEGER NOT NULL,
  -- Declared dependencies participate in component ordering. A recorded read
  -- can be retry-only (0) if it is discovered during the pass.
  orders INTEGER NOT NULL DEFAULT 1 CHECK(orders IN (0, 1)),
  PRIMARY KEY(unit_id, dependency_unit_id)
) WITHOUT ROWID, STRICT;
CREATE INDEX IF NOT EXISTS temp.unit_summary_edges_dependency
  ON unit_summary_edges(dependency_unit_id);
-- The units a unit's derivation read beyond its ordering edges, for the rest of
-- this request: the consumed set of its summary, and every dependency it read as
-- unavailable because the pass had not settled it yet. A moved output sends the
-- units that read it to the next fixpoint round. Keyed by unit key, so a read of
-- a unit that is not staged costs nothing and never fires.
CREATE TEMP TABLE IF NOT EXISTS unit_summary_reads(
  unit_id INTEGER NOT NULL,
  read_unit_key BLOB NOT NULL,
  unavailable INTEGER NOT NULL CHECK(unavailable IN (0, 1)),
  PRIMARY KEY(unit_id, read_unit_key)
) WITHOUT ROWID, STRICT;
CREATE INDEX IF NOT EXISTS temp.unit_summary_reads_key ON unit_summary_reads(read_unit_key);
-- The units to derive again in a fixpoint round.
CREATE TEMP TABLE IF NOT EXISTS unit_summary_fixpoint(
  round INTEGER NOT NULL,
  unit_id INTEGER NOT NULL,
  PRIMARY KEY(round, unit_id)
) WITHOUT ROWID, STRICT;
CREATE INDEX IF NOT EXISTS temp.unit_summary_fixpoint_unit ON unit_summary_fixpoint(unit_id, round);
CREATE TEMP TABLE IF NOT EXISTS unit_summary_order(
  ordinal INTEGER PRIMARY KEY,
  unit_id INTEGER NOT NULL UNIQUE,
  unit_key BLOB UNIQUE,
  -- A processed unit may still lack an admitted publication.
  publication_available INTEGER NOT NULL DEFAULT 1 CHECK(publication_available IN (0, 1)),
  published_summary_id INTEGER,
  publication_epoch INTEGER NOT NULL DEFAULT 0
) STRICT;
DELETE FROM temp.unit_summary_candidates;
DELETE FROM temp.unit_summary_work;
DELETE FROM temp.unit_summary_edges;
DELETE FROM temp.unit_summary_reads;
DELETE FROM temp.unit_summary_fixpoint;
DELETE FROM temp.unit_summary_order;";

const CLEAR_STAGING: [&str; 6] = [
    "DELETE FROM temp.unit_summary_candidates",
    "DELETE FROM temp.unit_summary_work",
    "DELETE FROM temp.unit_summary_edges",
    "DELETE FROM temp.unit_summary_reads",
    "DELETE FROM temp.unit_summary_fixpoint",
    "DELETE FROM temp.unit_summary_order",
];

/// Runs each statement under its own timing span (`BIFROST_TIMING`), so a
/// slow cleanup names the table that holds the rows.
pub(super) fn execute_timed(
    conn: &Connection,
    label: &str,
    statements: &[&str],
) -> rusqlite::Result<()> {
    for sql in statements {
        let _timing = crate::profiling::scope_with(|| format!("{label}: {sql}"));
        conn.execute_batch(sql)?;
    }
    Ok(())
}

/// Use dependency-first component waves for the ordered pass. Rust's topology
/// forcing policy is separate from this driver's consumed-only-edge retries.
fn order_units(conn: &Connection, language: &dyn UnitSummaryLanguage) -> Result<()> {
    conn.execute_batch(super::unit_schedule::SCHEMA_SQL)?;
    execute_timed(
        conn,
        "unit_summaries.order_units.clear",
        &super::unit_schedule::CLEAR,
    )?;
    conn.execute_batch("INSERT INTO temp.unit_schedule_units SELECT unit_id FROM temp.unit_summary_work;
        INSERT INTO temp.unit_schedule_edges SELECT unit_id,dependency_unit_id,orders FROM temp.unit_summary_edges;")?;
    language.stage_schedule_keys(conn)?;
    super::unit_schedule::build(conn)?;
    conn.execute(
        &format!(
            "INSERT INTO temp.unit_summary_order(unit_id) {}",
            super::unit_schedule::ORDER_SQL
        ),
        [],
    )?;
    Ok(())
}

// A unit that consumed a dependency as unavailable is derived again once the
// dependency has an admitted publication, and so is every unit that consumes a
// unit whose output moved in the previous round. Bounded by FIXPOINT_ROUNDS.
const SEED_FIXPOINT_SQL: &str = "SELECT DISTINCT reads.unit_id, settled.unit_key, settled.publication_epoch
     FROM temp.unit_summary_reads AS reads
     JOIN temp.unit_summary_order AS settled ON settled.unit_key = reads.read_unit_key
     WHERE reads.unavailable = 1 AND settled.publication_available = 1
       AND NOT EXISTS (SELECT 1 FROM temp.unit_summary_fixpoint f WHERE f.unit_id=reads.unit_id AND f.round>1)";

fn seed_fixpoint(
    conn: &Connection,
    seeded: &mut std::collections::BTreeMap<(i64, [u8; 32]), i64>,
) -> Result<()> {
    let mut query = conn.prepare_cached(SEED_FIXPOINT_SQL)?;
    let mut rows = query.query([])?;
    let mut insert = conn.prepare_cached(
        "INSERT OR IGNORE INTO temp.unit_summary_fixpoint(round,unit_id) VALUES(1,?1)",
    )?;
    while let Some(row) = rows.next()? {
        let unit_id: i64 = row.get(0)?;
        let key: [u8; 32] = row.get(1)?;
        let epoch: i64 = row.get(2)?;
        if seeded.insert((unit_id, key), epoch) != Some(epoch) {
            insert.execute([unit_id])?;
        }
    }
    Ok(())
}
// The dependents of the unit `?1`, whose output moved: the units with an ordering
// edge to it and the units that read it, available or not.
const MARK_DEPENDENTS_SQL: &str = "INSERT OR IGNORE INTO temp.unit_summary_fixpoint(round, unit_id)
     SELECT ?2, edges.unit_id FROM temp.unit_summary_edges AS edges
     WHERE edges.dependency_unit_id = ?1
     UNION ALL
     SELECT ?2, reads.unit_id FROM (SELECT ordered.unit_id, COALESCE(ordered.unit_key, candidates.unit_key) AS unit_key
           FROM temp.unit_summary_order ordered LEFT JOIN temp.unit_summary_candidates candidates
             ON candidates.unit_id=ordered.unit_id) AS moved
     JOIN temp.unit_summary_reads AS reads ON reads.read_unit_key = moved.unit_key
     WHERE moved.unit_id = ?1";
const CLEAR_ROUND_ZERO_MARK_SQL: &str =
    "DELETE FROM temp.unit_summary_fixpoint WHERE round=0 AND unit_id=?1";
const NEXT_FIXPOINT_UNIT_SQL: &str = "SELECT ordered.ordinal, ordered.unit_id
     FROM temp.unit_summary_fixpoint AS fixpoint
     JOIN temp.unit_summary_order AS ordered ON ordered.unit_id = fixpoint.unit_id
     WHERE fixpoint.round = ?1 AND ordered.ordinal > ?2 ORDER BY ordered.ordinal LIMIT 1";
const NEXT_FIXPOINT_ROUND_SQL: &str =
    "SELECT min(round) FROM temp.unit_summary_fixpoint WHERE round >= ?1";
const FORGET_READS_SQL: &str = "DELETE FROM temp.unit_summary_reads WHERE unit_id = ?1";
const NOTE_READ_SQL: &str =
    "INSERT OR REPLACE INTO temp.unit_summary_reads(unit_id, read_unit_key, unavailable)
     VALUES(?1, ?2, ?3)";
/// A reused summary reads again what it recorded. A unit it recorded as absent
/// may appear later in this pass, so it is also retried once that unit settles.
const NOTE_RECORDED_READS_SQL: &str =
    "INSERT OR REPLACE INTO temp.unit_summary_reads(unit_id, read_unit_key, unavailable)
     SELECT ?1, consumed_unit_key, consumed_interface_digest = zeroblob(32)
     FROM resolution_unit_summary_consumed_units WHERE summary_id = ?2";
/// Rounds of re-derivation after the ordered pass. A unit derived before a
/// dependency it consumes gets that dependency in round one; a round that moves
/// an output sends its dependents to the next. Dependency chains behind a
/// library and its dev-dependency settle within a few rounds.
pub(super) const FIXPOINT_ROUNDS: i64 = 4;
/// The units still queued for round `?1` (one past the last) and, transitively,
/// every settled unit with an ordering edge to one or a recorded read of one.
const STRANDED_UNITS_SQL: &str = "WITH RECURSIVE stranded(unit_id) AS (
       SELECT unit_id FROM temp.unit_summary_fixpoint WHERE round = ?1
       UNION
       SELECT edges.unit_id FROM stranded
       JOIN temp.unit_summary_edges AS edges ON edges.dependency_unit_id = stranded.unit_id
       UNION
       SELECT reads.unit_id FROM stranded
       JOIN temp.unit_summary_order AS ordered ON ordered.unit_id = stranded.unit_id
       JOIN temp.unit_summary_reads AS reads ON reads.read_unit_key = ordered.unit_key
     )
     SELECT ordered.unit_id, ordered.unit_key FROM stranded
     JOIN temp.unit_summary_order AS ordered ON ordered.unit_id = stranded.unit_id
     WHERE ordered.unit_key IS NOT NULL ORDER BY ordered.ordinal";
const UNSETTLE_UNIT_SQL: &str =
    "UPDATE temp.unit_summary_order SET unit_key = NULL WHERE unit_id = ?1";
// An already-settled unit only needs an ordered visit if it belongs to the
// current candidate set or an earlier publication invalidated it.
const NEXT_UNIT_SQL: &str = "SELECT ordered.ordinal, ordered.unit_id,
       CASE WHEN dirty.unit_id IS NULL THEN candidates.summary_id END,
       candidates.unit_key
     FROM temp.unit_summary_order ordered
     LEFT JOIN temp.unit_summary_candidates candidates ON candidates.unit_id=ordered.unit_id
     LEFT JOIN temp.unit_summary_fixpoint dirty ON dirty.round=0 AND dirty.unit_id=ordered.unit_id
     WHERE ordered.ordinal > ?1
       AND (ordered.unit_key IS NULL OR candidates.unit_id IS NOT NULL OR dirty.unit_id IS NOT NULL)
     ORDER BY ordered.ordinal LIMIT 1";
const SETTLE_UNIT_SQL: &str = "UPDATE temp.unit_summary_order SET unit_key = ?2, publication_available = 1, publication_epoch = publication_epoch + (published_summary_id IS NOT ?3), published_summary_id = ?3 WHERE unit_id = ?1";
/// Has this pass settled the unit with key `?1`? (`unit_key` is NULL until it has.)
pub(crate) const SETTLED_KEY_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM temp.unit_summary_order WHERE unit_key = ?1)";

/// A movable lease: acquire outside the writer, then retain across writer jobs.
#[derive(Default)]
pub(super) struct SummaryPassGate {
    lock: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    file_path: Option<std::path::PathBuf>,
    #[cfg(test)]
    on_wait: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl SummaryPassGate {
    pub(super) fn persistent(db_path: &std::path::Path) -> Self {
        // Full builds already hold the build lock, so use a distinct sidecar.
        // Every process must keep locking the same inode, so only retirement
        // of the whole store unlinks it, after the database itself.
        Self {
            file_path: Some(brokk_bifrost_core::cache_db::store_file_with_suffix(
                db_path,
                brokk_bifrost_core::cache_db::SUMMARY_PASS_LOCK_SUFFIX,
            )),
            ..Default::default()
        }
    }

    /// Take the lease, or `None` if `cancellation` fires while another pass
    /// holds it.
    pub(super) fn acquire(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<Option<SummaryPassGuard>> {
        let (mutex, ready) = &*self.lock;
        let mut active = mutex.lock().unwrap();
        let mut contended = false;
        while *active {
            contended = true;
            #[cfg(test)]
            if let Some(waiting) = self.on_wait.lock().unwrap().take() {
                waiting
                    .send(())
                    .expect("the interleaving observer is alive");
            }
            // A waiting request reports its own cancellation instead of
            // waiting out the holder's whole pass.
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            active = ready
                .wait_timeout(active, Duration::from_millis(10))
                .unwrap()
                .0;
        }
        // A waiter cancelled just before the holder released wakes with the
        // gate free; it must still report its cancellation, not run a pass.
        // Free initial acquisitions preserve caller cancelled-pass cleanup.
        if contended && cancellation.is_cancelled() {
            ready.notify_one();
            return Ok(None);
        }
        *active = true;
        drop(active);
        let mut guard = SummaryPassGuard {
            lock: Arc::clone(&self.lock),
            file: None,
        };
        if let Some(path) = &self.file_path {
            // Retirement of a whole store unlinks its lease after the
            // database; a pass that waited on that inode relocks the path.
            let file = loop {
                crate::cache_db::reject_lock_file_aliases(path, "summary pass lock")
                    .map_err(StoreError::new)?;
                let file = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .open(path)
                    .map_err(|error| {
                        StoreError::new(format!(
                            "opening summary pass lock {}: {error}",
                            path.display()
                        ))
                    })?;
                let Some(file) = brokk_bifrost_core::cache_gc::acquire_file_lock_cancellable(
                    file,
                    path,
                    "analyzer summary pass lock",
                    Some(cancellation),
                    || {
                        format!(
                            "waiting for the analyzer summary pass lock at {}",
                            path.display()
                        )
                    },
                )
                .map_err(StoreError::new)?
                else {
                    return Ok(None);
                };
                if !brokk_bifrost_core::cache_db::held_lock_file_was_unlinked(&file, path)
                    .map_err(StoreError::new)?
                {
                    break file;
                }
            };
            guard.file = Some(file);
        }
        Ok(Some(guard))
    }
}

// Acquire: full-build lock (if held) -> local gate -> summary file lease ->
// unit transactions. Keep both leases through cleanup, including error/unwind.
pub(super) struct SummaryPassGuard {
    lock: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    file: Option<std::fs::File>,
}

impl Drop for SummaryPassGuard {
    fn drop(&mut self) {
        drop(self.file.take());
        let (mutex, ready) = &*self.lock;
        *mutex.lock().unwrap() = false;
        ready.notify_one();
    }
}

/// Authority captured by the owner and checked again inside each writer transaction.
#[derive(Clone, Copy)]
pub(super) enum SummaryWriteFence {
    Projection(WorkspaceProjectionIncarnation),
    RustActive(ActiveAttempt),
    RustFinished(WorkspaceProjectionIncarnation, PublicationFence),
    #[cfg(test)]
    Fixture,
}

impl SummaryWriteFence {
    pub(super) fn require_current(
        self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<()> {
        match self {
            Self::Projection(incarnation) => {
                require_workspace_projection_incarnation(conn, snapshot, incarnation)
            }
            Self::RustActive(attempt) => attempt.require_current(conn, snapshot),
            Self::RustFinished(incarnation, publication) => {
                super::rust_crates::package_routes::require_no_newer_route_publication(
                    conn, snapshot,
                )?;
                require_workspace_projection_incarnation(conn, snapshot, incarnation)?;
                publication.require_current(conn, snapshot)?;
                publication.require_finished_receipt(conn, snapshot)
            }
            #[cfg(test)]
            Self::Fixture => Ok(()),
        }
    }
}

impl AnalyzerStore {
    /// Reconcile one language's unit summaries against one workspace snapshot.
    ///
    /// Runs as one writer job: the units, their inputs and their derivations are
    /// read on the writer connection, so a child published a moment ago is
    /// visible to its dependents. Each unit is its own transaction, so unrelated
    /// writes can proceed between units; other summary passes wait on the lease.
    #[doc(hidden)]
    pub fn reconcile_unit_summaries(
        &self,
        snapshot: &WorkspaceSnapshotId,
        language: impl UnitSummaryLanguage + Send + 'static,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation> {
        self.reconcile_unit_summaries_with_capture(snapshot, None, language, cancellation)
    }

    /// Reconcile staged inputs belonging to the caller's projection.
    #[doc(hidden)]
    pub fn reconcile_unit_summaries_in_projection(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        language: impl UnitSummaryLanguage + Send + 'static,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation> {
        self.reconcile_unit_summaries_with_capture(
            snapshot,
            Some(incarnation),
            language,
            cancellation,
        )
    }

    fn reconcile_unit_summaries_with_capture(
        &self,
        snapshot: &WorkspaceSnapshotId,
        captured: Option<WorkspaceProjectionIncarnation>,
        language: impl UnitSummaryLanguage + Send + 'static,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation> {
        assert_eq!(snapshot.lang, language.lang());
        // The shared pass can publish or withdraw Rust summary rows before it
        // delegates to the topology owner; witness readers must see the whole pass.
        let _rust_write = (snapshot.lang == "rust")
            .then(|| self.enter_rust_resolution_write_for_workspace(&snapshot.workspace_id));
        let topology_snapshot = snapshot.clone();
        let topology_cancellation = cancellation.clone();
        let snapshot = snapshot.clone();
        let cancellation = cancellation.clone();
        let Some(guard) = self.summary_pass_gate.acquire(&cancellation)? else {
            return Ok(UnitSummaryReconciliation {
                cancelled: true,
                ..Default::default()
            });
        };
        let guard = Arc::new(guard);
        let statements = self.statement_counter();
        let (mut result, language, incarnation) =
            self.execute_selection_publication(move |conn| {
                let started = Instant::now();
                let statements_before = statements.count();
                let _trace = StatementCount::register(conn, &statements);
                let incarnation = match captured {
                    Some(incarnation) => {
                        require_workspace_projection_incarnation(conn, &snapshot, incarnation)?;
                        incarnation
                    }
                    None => super::workspace_inputs::capture_workspace_projection_incarnation(
                        conn, &snapshot,
                    )?,
                };
                let mut result = reconcile(
                    conn,
                    &snapshot,
                    incarnation,
                    &language,
                    &cancellation,
                    &statements,
                    Arc::clone(&guard),
                )?;
                result.report.elapsed = started.elapsed();
                result.report.statements = statements.count() - statements_before;
                Ok::<_, StoreError>((result, language, incarnation))
            })?;
        if let Some(topology) = result.topology
            && !result.report.cancelled
        {
            // The shared pass left deferred versions open. The topology owner
            // discovers the inventory or rederives the requested units.
            result.report.unchanged = 0;
            return self.reconcile_rust_topology_owned_summaries(
                &topology_snapshot,
                incarnation,
                Box::new(language),
                topology_cancellation,
                topology,
                result.report,
            );
        }
        Ok(result.report)
    }

    #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: coordinator-held store reader permits bound batch worker connections"
    )]
    fn acquire_worker_reader_permits(
        &self,
        workers: usize,
    ) -> Result<Vec<crate::analyzer::store::ReaderGuard<'_>>> {
        debug_assert!(workers == 0 || !self.readers.held_by_current_thread());
        let count = workers.min(self.readers.capacity);
        let mut permits = Vec::with_capacity(count);
        for _ in 0..count {
            permits.push(self.read_conn()?);
        }
        Ok(permits)
    }

    /// The counter a measurement installs on the store, or an inert one.
    pub(super) fn statement_counter(&self) -> StatementCounter {
        #[cfg(any(test, feature = "test-support"))]
        {
            StatementCounter(self.crate_statement_counter.lock().unwrap().clone())
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            StatementCounter(None)
        }
    }
}

/// Statements run on the writer connection, when a measurement asked for them.
#[derive(Clone)]
pub(super) struct StatementCounter(Option<Arc<AtomicUsize>>);

impl StatementCounter {
    pub(super) fn count(&self) -> usize {
        self.0
            .as_ref()
            .map_or(0, |counter| counter.load(Ordering::Relaxed))
    }
}

/// Counts statements on one pass without borrowing its mutable connection.
pub(super) struct StatementCount {
    _guard: Option<brokk_bifrost_core::cache_db::sql_profile::ListenerGuard>,
}

impl StatementCount {
    pub(super) fn register(conn: &Connection, counter: &StatementCounter) -> Self {
        let guard =
            counter.0.as_ref().map(|counter| {
                let counter = Arc::clone(counter);
                brokk_bifrost_core::cache_db::sql_profile::attach_listener(
                    conn,
                    Arc::new(move |event| {
                        if !event.is_debug_only()
                            && matches!(
                        event,
                        brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Statement { .. }
                    ) {
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                    }),
                )
            });
        Self { _guard: guard }
    }
}

#[derive(Debug)]
struct ReconciledSummaries {
    report: UnitSummaryReconciliation,
    topology: Option<super::rust_crates::RustSummaryTopology>,
}

#[allow(clippy::too_many_arguments)]
fn reconcile(
    conn: &mut Connection,
    snapshot: &WorkspaceSnapshotId,
    incarnation: WorkspaceProjectionIncarnation,
    language: &dyn UnitSummaryLanguage,
    cancellation: &CancellationToken,
    statements: &StatementCounter,
    guard: Arc<SummaryPassGuard>,
) -> Result<ReconciledSummaries> {
    let cleanup_state = super::rust_unit_summaries::staged::cleanup_state(conn);
    let _staging_cancellation =
        super::rust_unit_summaries::staged::CancellationScope::enter(cancellation);
    // Discovery owns the complete roster, including units without a summary.
    // Missing certification requires discovery even when there are no published
    // units to put in a retry set; it must not certify an empty workspace.
    let mut fence = SummaryWriteFence::Projection(incarnation);
    if language.uses_rust_feature_roster() {
        let publication =
            super::rust_crates::package_routes::current_publication_finished(conn, snapshot)?;
        let roster = super::rust_feature_projections::selected_roster(conn, snapshot)?;
        // An ephemeral store can be asked about a snapshot owned by another
        // store. An unknown generation is unavailable, never a certified empty roster.
        if roster.is_none()
            && !conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM workspace_heads WHERE workspace_id=?1 AND lang='rust' AND generation=?2)",
                params![snapshot.workspace_id.as_str(), snapshot.generation.get()],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(StoreError::new(format!(
                "Rust discovery unavailable: workspace {} generation {} is not owned by this store",
                snapshot.workspace_id.as_str(),
                snapshot.generation.get()
            )));
        }
        let (Some(roster), Some(publication)) = (roster, publication) else {
            return Ok(ReconciledSummaries {
                report: UnitSummaryReconciliation::default(),
                topology: Some(super::rust_crates::RustSummaryTopology::Discover),
            });
        };
        fence = SummaryWriteFence::RustFinished(incarnation, publication);
        fence.require_current(conn, snapshot)?;
        let needs_topology = roster
            .into_iter()
            .filter(|unit| unit.summary_id.is_none())
            .map(|unit| unit.unit_key)
            .collect::<std::collections::BTreeSet<_>>();
        if !needs_topology.is_empty() {
            return Ok(ReconciledSummaries {
                report: UnitSummaryReconciliation::default(),
                topology: Some(super::rust_crates::RustSummaryTopology::Units(
                    needs_topology,
                )),
            });
        }
    } else if matches!(
        language.discovery_status(conn, snapshot)?,
        UnitSummaryDiscovery::Required
    ) {
        return Ok(ReconciledSummaries {
            report: UnitSummaryReconciliation::default(),
            topology: Some(super::rust_crates::RustSummaryTopology::Discover),
        });
    }
    initialize_staging(conn)?;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reconcile_staged(
            conn,
            snapshot,
            fence,
            language,
            cancellation,
            statements,
            guard,
        )
    }));
    let cleanup = clear_pass(conn, language);
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(panic) => {
            if let Err(error) = cleanup {
                if language.lang() == "rust" && language.unit_kind() == "rust_crate" {
                    super::rust_unit_summaries::staged::report_cleanup_error(
                        &error,
                        &cleanup_state,
                    );
                } else {
                    eprintln!("Summary staging cleanup during unwind failed: {error}");
                }
            }
            std::panic::resume_unwind(panic)
        }
    };
    if let Err(error) = cleanup {
        if language.lang() == "rust" && language.unit_kind() == "rust_crate" {
            // Committed publications and cancellation retain their original result.
            // Cleanup failure is operational evidence, never an answer mutation.
            super::rust_unit_summaries::staged::report_cleanup_error(&error, &cleanup_state);
        } else {
            return Err(StoreError::new(format!(
                "{error}; reconciliation: {outcome:?}"
            )));
        }
    }
    outcome
}

/// Initialize TEMP state on the writer connection that owns this pass.
pub(super) fn initialize_staging(conn: &Connection) -> Result<()> {
    super::rust_unit_summaries::retry_failed_cleanup(conn)?;
    #[cfg(any(test, debug_assertions))]
    {
        let exists: bool = conn.query_row(
            "/* debug-only */ SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name = 'unit_summary_order')",
            [],
            |row| row.get(0),
        )?;
        if exists {
            let empty: bool = conn.query_row(
                "/* debug-only */ SELECT NOT EXISTS(SELECT 1 FROM temp.unit_summary_order)
                    AND NOT EXISTS(SELECT 1 FROM temp.unit_summary_work)
                    AND NOT EXISTS(SELECT 1 FROM temp.unit_summary_edges)
                    AND NOT EXISTS(SELECT 1 FROM temp.unit_summary_reads)
                    AND NOT EXISTS(SELECT 1 FROM temp.unit_summary_fixpoint)",
                [],
                |row| row.get(0),
            )?;
            assert!(empty, "summary TEMP state belongs to an unfinished pass");
        }
    }
    // Derivation and publication share the same connection-local bridges.
    // Persistent writers have no bootstrap TEMP bridges, so install them once
    // per pass instead of repeating the idempotent DDL in every unit's
    // transaction.
    super::surface_relations::create_summary_translation_views(conn)?;
    conn.execute_batch(super::unit_schedule::SCHEMA_SQL)?;
    conn.execute_batch(STAGING_SCHEMA_SQL)?;
    Ok(())
}

/// Install any missing tables before retrying an interrupted Rust cleanup.
/// Calling initialize_staging here would assert on precisely the dirty shared
/// rows this recovery must remove. The normal initialization still asserts.
pub(super) fn reset_after_failed_rust_cleanup(conn: &Connection) -> Result<()> {
    conn.execute_batch(super::unit_schedule::SCHEMA_SQL)?;
    conn.execute_batch(STAGING_SCHEMA_SQL)?;
    clear_pass(conn, &super::rust_unit_summaries::RustUnitSummaries)
}

/// Clear all pass-owned TEMP state, attempting each cleanup even after failure.
pub(super) fn clear_pass(conn: &Connection, language: &dyn UnitSummaryLanguage) -> Result<()> {
    // The staging rows are this pass's working set and never outlive it.
    let mut cleanup_errors = Vec::new();
    for cleanup in [
        language.clear_stage(conn),
        execute_timed(conn, "unit_summaries.clear_pass", &CLEAR_STAGING).map_err(StoreError::from),
        execute_timed(
            conn,
            "unit_summaries.clear_pass",
            &super::unit_schedule::CLEAR,
        )
        .map_err(StoreError::from),
    ] {
        if let Err(error) = cleanup {
            cleanup_errors.push(error);
        }
    }
    if language.lang() == "rust" && language.unit_kind() == "rust_crate" {
        super::rust_unit_summaries::staged::cleanup_state(conn)
            .set_retry(!cleanup_errors.is_empty());
    }
    if !cleanup_errors.is_empty() {
        return Err(StoreError::new(format!(
            "unit summary cleanup failed: {cleanup_errors:?}"
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reconcile_staged(
    conn: &mut Connection,
    snapshot: &WorkspaceSnapshotId,
    fence: SummaryWriteFence,
    language: &dyn UnitSummaryLanguage,
    cancellation: &CancellationToken,
    statements: &StatementCounter,
    guard: Arc<SummaryPassGuard>,
) -> Result<ReconciledSummaries> {
    let mut state = begin_staged_pass_fenced(conn, snapshot, fence, language, guard)?;
    #[cfg(test)]
    if language.uses_rust_feature_roster() {
        use super::workspace_inputs::projection_incarnation_tests::{
            PublicationBoundary, before_crate_publication,
        };
        before_crate_publication(PublicationBoundary::SummaryStaged);
    }
    let rust_carried_reads_owned = language.lang() == "rust"
        && language.unit_kind() == "rust_crate"
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name='rust_unit_summary_units')",
            [],
            |row| row.get::<_, bool>(0),
        )?;
    if rust_carried_reads_owned {
        // Unknown recorded Rust walk inputs need the topology owner's current
        // recipe before inputs() can assemble a key. Route them through the same
        // owner as a missing consumed-topology witness, without closing versions.
        state.needs_topology = conn
            .prepare_cached("SELECT crate_key FROM temp.rust_unit_summary_units WHERE pending=1")?
            .query_map([], |row| row.get::<_, [u8; 32]>(0))?
            .collect::<rusqlite::Result<_>>()?;
        if !state.needs_topology.is_empty() {
            return Ok(ReconciledSummaries {
                report: state.report,
                topology: Some(super::rust_crates::RustSummaryTopology::Units(
                    state.needs_topology,
                )),
            });
        }
        // #11173: share the owner's carried-summary validation. Read-only
        // consumers must reuse that same underlying currentness predicate.
        super::rust_unit_summaries::reuse_unaffected_carried(conn, snapshot, &mut state, language)?;
        super::rust_unit_summaries::publish_ready_carried(
            conn,
            snapshot,
            &mut state,
            statements,
            language,
            cancellation,
        )?;
    }
    // Rust preflight has already recorded and counted the closed carried set.
    // A fully carried snapshot needs no second candidate or scheduling pass.
    let all_rust_units_reused =
        rust_carried_reads_owned && state.report.unchanged == state.report.units;
    if all_rust_units_reused && state.report.units > 0 && cancellation.is_cancelled() {
        state.report.cancelled = true;
    }
    let bulk = if all_rust_units_reused {
        false
    } else if let Some(epoch) = state.producer_epoch.as_deref() {
        let candidates = language.stage_unchanged(conn, snapshot, epoch)?;
        // An ordinary publication can still invalidate a carried unit through
        // the preflight's scheduling reads, including on a mixed pass where
        // generic staging found no additional candidates.
        candidates > 0 || (rust_carried_reads_owned && state.report.unchanged > 0)
    } else {
        false
    };
    if bulk {
        let mut seed = "INSERT INTO temp.unit_summary_reads(unit_id,read_unit_key,unavailable)
       SELECT candidates.unit_id,reads.consumed_unit_key,reads.consumed_interface_digest=zeroblob(32)
       FROM temp.unit_summary_candidates candidates
       JOIN resolution_unit_summary_consumed_units reads ON reads.summary_id=candidates.summary_id".to_owned();
        if rust_carried_reads_owned {
            // The Rust preflight already recorded this exact immutable summary's
            // complete consumed set. Reuse its rows; every other candidate keeps
            // the generic strict insertion and its uniqueness check.
            seed.push_str(
                " WHERE NOT EXISTS(SELECT 1 FROM temp.rust_unit_summary_carried owner
                WHERE owner.unit_id=candidates.unit_id AND owner.summary_id=candidates.summary_id)",
            );
        }
        conn.execute(&seed, [])?;
    }
    if state.report.units > 0 && !all_rust_units_reused {
        let mut after = 0_i64;
        loop {
            if cancellation.is_cancelled() {
                state.report.cancelled = true;
                break;
            }
            struct ScheduledUnit {
                ordinal: i64,
                unit_id: i64,
                unchanged: Option<i64>,
                key: Option<Vec<u8>>,
            }
            let next = conn
                .query_row(NEXT_UNIT_SQL, [after], |row| {
                    Ok(ScheduledUnit {
                        ordinal: row.get(0)?,
                        unit_id: row.get(1)?,
                        unchanged: row.get(2)?,
                        key: row.get(3)?,
                    })
                })
                .optional()?;
            let Some(ScheduledUnit {
                ordinal,
                unit_id,
                unchanged,
                key,
            }) = next
            else {
                break;
            };
            after = ordinal;
            let statements_before = statements.count();
            if let Some(summary_id) = unchanged {
                conn.prepare_cached(SETTLE_UNIT_SQL)?.execute(params![
                    unit_id,
                    key.expect("a certified candidate has a key"),
                    summary_id
                ])?;
                state.report.unchanged += 1;
            } else {
                let failures = state.report.failed.len();
                let mut pass = state.context(snapshot, language, cancellation);
                let published = publish_unit(conn, &mut pass, unit_id)?;
                if state.report.cancelled {
                    break;
                }
                if bulk && (published.output_moved || state.report.failed.len() != failures) {
                    conn.prepare_cached(MARK_DEPENDENTS_SQL)?
                        .execute(params![unit_id, 0])?;
                }
                if bulk {
                    conn.prepare_cached(CLEAR_ROUND_ZERO_MARK_SQL)?
                        .execute([unit_id])?;
                }
            }
            state.report.max_unit_statements = state
                .report
                .max_unit_statements
                .max(statements.count() - statements_before);
        }
    }
    // Consumers already visited need the ordinary fixpoint. Consumers visited
    // later were invalidated before their ordered visit and removed their mark.
    if bulk {
        conn.execute(
            "INSERT OR IGNORE INTO temp.unit_summary_fixpoint(round,unit_id)
                  SELECT 1,unit_id FROM temp.unit_summary_fixpoint WHERE round=0",
            [],
        )?;
    }
    let report = if state.report.cancelled && !language.retire_unsettled_on_cancel() {
        std::mem::take(&mut state.report)
    } else if state.needs_topology.is_empty() || state.report.cancelled {
        finish_pass(
            conn,
            &mut state,
            snapshot,
            language,
            cancellation,
            statements,
        )?
    } else {
        std::mem::take(&mut state.report)
    };
    let topology = (!state.needs_topology.is_empty()).then(|| {
        super::rust_crates::RustSummaryTopology::Units(std::mem::take(&mut state.needs_topology))
    });
    Ok(ReconciledSummaries { report, topology })
}

/// Provenance belongs to the summary attempt, not just the selected topology.
#[derive(Clone)]
pub(super) enum RustTopologyWitness {
    CarriedSummary(Vec<super::rust_crates::derivation::TopologyRead>),
    CarriedTopology(Vec<super::rust_crates::derivation::TopologyRead>),
    S1Verified(Vec<super::rust_crates::derivation::TopologyRead>),
    Produced(Vec<super::rust_crates::derivation::TopologyRead>),
}

impl RustTopologyWitness {
    pub(super) fn reads(&self) -> &[super::rust_crates::derivation::TopologyRead] {
        match self {
            Self::CarriedSummary(reads)
            | Self::CarriedTopology(reads)
            | Self::S1Verified(reads)
            | Self::Produced(reads) => reads,
        }
    }

    pub(super) fn into_reads(self) -> Vec<super::rust_crates::derivation::TopologyRead> {
        match self {
            Self::CarriedSummary(reads)
            | Self::CarriedTopology(reads)
            | Self::S1Verified(reads)
            | Self::Produced(reads) => reads,
        }
    }
}

/// The pass lease keeps this token's identity alive; the generation changes
/// before any further publication attempt or carried-certification invocation.
pub(super) struct SummaryPublicationToken {
    guard: Arc<SummaryPassGuard>,
    generation: u64,
}

/// Owned state retained between a scheduler's per-unit writer jobs.
pub(super) struct UnitSummaryPassState {
    pub(super) fence: SummaryWriteFence,
    pub(super) witness_budget: Option<super::cache_budget::StoreCacheBudget>,
    /// Pass-scoped charge region for batch extraction and staged outputs, for
    /// every language (not only Rust).
    pub(super) batch_budget: Option<super::cache_budget::StoreCacheBudget>,
    pub(super) rust_batch_view: Option<PreWaveView>,
    pub(super) rust_batch_dirty: Vec<[u8; 32]>,
    _guard: Arc<SummaryPassGuard>,
    publication_generation: u64,
    seeded_unavailable: std::collections::BTreeMap<(i64, [u8; 32]), i64>,
    pub(super) topology_reads: std::collections::BTreeMap<[u8; 32], RustTopologyWitness>,
    pub(super) needs_topology: std::collections::BTreeSet<[u8; 32]>,
    // Explicit results of Rust publication attempts since the scheduler's last handoff.
    pub(super) scheduler_updates: std::collections::BTreeMap<[u8; 32], bool>,
    /// Live-slot updates for exactly the units this carried call rebounded,
    /// published or left unsettled. No other source feeds the scheduler.
    pub(super) live_refreshes: std::collections::BTreeMap<
        [u8; 32],
        Option<super::rust_unit_summaries::AdmittedSummarySlot>,
    >,
    pub(super) producer_epoch: Option<String>,
    // Only a failed staged hit forces the next turn past the legacy proof
    // lookup. Ordinary M5 summary repair may still reuse its verified topology.
    pub(super) s1_replay_refusals: std::collections::BTreeSet<[u8; 32]>,
    /// Providers that failed or withdrew in this pass; their certified
    /// importers must be revalidated even if an old live interface remains.
    pub(super) failed_units: std::collections::HashSet<i64>,
    pub(super) report: UnitSummaryReconciliation,
}

impl UnitSummaryPassState {
    /// Supersede a carried proof only once the replacement worker handoff's
    /// actual output keys have been validated. A produced attempt is never
    /// retired: the insertion assertion must reject a second fresh handoff.
    pub(super) fn retire_carried_topology_witness(&mut self, key: &[u8; 32]) {
        if matches!(
            self.topology_reads.get(key),
            Some(
                RustTopologyWitness::CarriedSummary(_)
                    | RustTopologyWitness::CarriedTopology(_)
                    | RustTopologyWitness::S1Verified(_)
            )
        ) {
            self.topology_reads.remove(key);
        }
    }

    pub(super) fn invalidate_carried_certificates(&mut self) {
        self.publication_generation = self
            .publication_generation
            .checked_add(1)
            .expect("one pass cannot exhaust its publication generation");
    }

    pub(super) fn publication_token(&self) -> SummaryPublicationToken {
        SummaryPublicationToken {
            guard: self._guard.clone(),
            generation: self.publication_generation,
        }
    }

    pub(super) fn assert_publication_token(&self, token: &SummaryPublicationToken) {
        debug_assert!(
            Arc::ptr_eq(&self._guard, &token.guard)
                && self.publication_generation == token.generation,
            "carried certificates must be consumed in their pass before another batch or publication"
        );
    }

    pub(super) fn retry_unsettled(
        &mut self,
        conn: &mut Connection,
        snapshot: &WorkspaceSnapshotId,
        language: &dyn UnitSummaryLanguage,
        statements: &StatementCounter,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        self.invalidate_carried_certificates();
        if self.report.units == 0 {
            return Ok(());
        }
        seed_fixpoint(conn, &mut self.seeded_unavailable)?;
        reconcile_fixpoint(
            conn,
            &mut UnitSummaryPass {
                witness_budget: self.witness_budget.as_ref(),
                fence: self.fence,
                snapshot,
                language,
                producer_epoch: self
                    .producer_epoch
                    .as_deref()
                    .expect("staged units have an epoch"),
                cancellation,
                report: &mut self.report,
                topology_reads: &mut self.topology_reads,
                needs_topology: &mut self.needs_topology,
                scheduler_updates: &mut self.scheduler_updates,
                staged_output: None,
                expected_lookup: None,
            },
            statements,
        )
    }

    /// A carried unit can be reached by a later wave. Queue its old readers
    /// before clearing the key that identifies them, even if publication fails.
    /// The barrier calls this for its entire set before publishing any unit.
    pub(super) fn invalidate_scheduled_units(
        &mut self,
        conn: &Connection,
        units: &[i64],
    ) -> Result<()> {
        self.invalidate_carried_certificates();
        for &unit_id in units {
            invalidate_scheduled_unit(conn, unit_id)?;
        }
        Ok(())
    }

    pub(super) fn publish_scheduled_unit(
        &mut self,
        conn: &mut Connection,
        snapshot: &WorkspaceSnapshotId,
        language: &dyn UnitSummaryLanguage,
        cancellation: &CancellationToken,
        statements: &StatementCounter,
        unit_id: i64,
    ) -> Result<Published> {
        if self.producer_epoch.is_none() {
            return Err(StoreError::corrupt(format!(
                "{} has a staged unit but no resolution producer epoch",
                language.lang()
            )));
        }
        let before = statements.count();
        let published = publish_unit(
            conn,
            &mut self.context(snapshot, language, cancellation),
            unit_id,
        )?;
        self.report.max_unit_statements = self
            .report
            .max_unit_statements
            .max(statements.count() - before);
        Ok(published)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn publish_attested_s1(
        &mut self,
        conn: &mut Connection,
        snapshot: &WorkspaceSnapshotId,
        language: &dyn UnitSummaryLanguage,
        cancellation: &CancellationToken,
        statements: &StatementCounter,
        unit_id: i64,
        hit: super::rust_crates::S1InteriorIdentity,
    ) -> Result<Published> {
        let before = statements.count();
        let published = publish_unit_with_expected_reuse(
            conn,
            &mut self.context(snapshot, language, cancellation),
            unit_id,
            Some(hit),
            &mut None,
        )?;
        self.report.max_unit_statements = self
            .report
            .max_unit_statements
            .max(statements.count() - before);
        Ok(published)
    }

    pub(super) fn context<'a>(
        &'a mut self,
        snapshot: &'a WorkspaceSnapshotId,
        language: &'a dyn UnitSummaryLanguage,
        cancellation: &'a CancellationToken,
    ) -> UnitSummaryPass<'a> {
        self.invalidate_carried_certificates();
        UnitSummaryPass {
            witness_budget: self.witness_budget.as_ref(),
            fence: self.fence,
            snapshot,
            language,
            producer_epoch: self
                .producer_epoch
                .as_deref()
                .expect("a staged unit requires an epoch"),
            cancellation,
            report: &mut self.report,
            topology_reads: &mut self.topology_reads,
            needs_topology: &mut self.needs_topology,
            scheduler_updates: &mut self.scheduler_updates,
            staged_output: None,
            expected_lookup: None,
        }
    }
}

/// Stage and order the selected units before their first publications.
#[cfg(test)]
fn begin_staged_pass(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    guard: Arc<SummaryPassGuard>,
) -> Result<UnitSummaryPassState> {
    begin_staged_pass_fenced(conn, snapshot, SummaryWriteFence::Fixture, language, guard)
}

pub(super) fn begin_staged_pass_fenced(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    fence: SummaryWriteFence,
    language: &dyn UnitSummaryLanguage,
    guard: Arc<SummaryPassGuard>,
) -> Result<UnitSummaryPassState> {
    let stage = |conn: &Connection| {
        fence.require_current(conn, snapshot)?;
        language.stage(conn, snapshot)?;
        order_units(conn, language)?;
        begin_prepared_pass_fenced(conn, snapshot, fence, language, guard)
    };
    if matches!(fence, SummaryWriteFence::RustFinished(..)) {
        // Pin Rust's selected features and topology to the completed receipt.
        let tx = conn.unchecked_transaction()?;
        let state = stage(&tx)?;
        tx.commit()?;
        Ok(state)
    } else {
        stage(conn)
    }
}

#[cfg(test)]
pub(super) fn begin_prepared_pass(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    guard: Arc<SummaryPassGuard>,
) -> Result<UnitSummaryPassState> {
    begin_prepared_pass_fenced(conn, snapshot, SummaryWriteFence::Fixture, language, guard)
}

pub(super) fn begin_prepared_pass_fenced(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    fence: SummaryWriteFence,
    language: &dyn UnitSummaryLanguage,
    guard: Arc<SummaryPassGuard>,
) -> Result<UnitSummaryPassState> {
    assert_eq!(snapshot.lang, language.lang());
    let report = UnitSummaryReconciliation {
        units: conn.query_row("SELECT count(*) FROM temp.unit_summary_order", [], |row| {
            row.get::<_, usize>(0)
        })?,
        ..Default::default()
    };
    let producer_epoch: Option<String> = conn
        .query_row(
            "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang = ?1",
            [snapshot.lang.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    if report.units > 0 && producer_epoch.is_none() {
        return Err(StoreError::corrupt(format!(
            "{} has {} units but no resolution producer epoch",
            snapshot.lang, report.units
        )));
    }
    Ok(UnitSummaryPassState {
        fence,
        _guard: guard,
        publication_generation: 0,
        seeded_unavailable: Default::default(),
        witness_budget: None,
        batch_budget: None,
        rust_batch_view: None,
        rust_batch_dirty: Vec::new(),
        topology_reads: Default::default(),
        needs_topology: Default::default(),
        scheduler_updates: Default::default(),
        live_refreshes: Default::default(),
        s1_replay_refusals: Default::default(),
        failed_units: Default::default(),
        producer_epoch,
        report,
    })
}

/// Settle reads that changed after the ordered pass. A topology owner may then
/// retire the unsettled versions in its own publication transaction.
pub(super) fn settle_pass(
    conn: &mut Connection,
    state: &mut UnitSummaryPassState,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    cancellation: &CancellationToken,
    statements: &StatementCounter,
) -> Result<()> {
    begin_settle(conn, state, snapshot)?;
    let UnitSummaryPassState {
        fence,
        producer_epoch,
        witness_budget,
        report,
        topology_reads,
        needs_topology,
        scheduler_updates,
        ..
    } = state;
    if report.units > 0 && !report.cancelled {
        let producer_epoch = producer_epoch
            .as_deref()
            .expect("staged units require an epoch");
        reconcile_fixpoint(
            conn,
            &mut UnitSummaryPass {
                witness_budget: witness_budget.as_ref(),
                fence: *fence,
                snapshot,
                language,
                producer_epoch,
                cancellation,
                report,
                topology_reads,
                needs_topology,
                scheduler_updates,
                staged_output: None,
                expected_lookup: None,
            },
            statements,
        )?;
    }
    end_settle(state, language);
    Ok(())
}

/// The first half of settling: check the write fence and queue every read that
/// moved or was unavailable. The fixpoint rounds follow.
pub(super) fn begin_settle(
    conn: &Connection,
    state: &mut UnitSummaryPassState,
    snapshot: &WorkspaceSnapshotId,
) -> Result<()> {
    state.fence.require_current(conn, snapshot)?;
    state.invalidate_carried_certificates();
    let UnitSummaryPassState {
        report,
        seeded_unavailable,
        ..
    } = state;
    if report.units > 0 && !report.cancelled {
        seed_fixpoint(conn, seeded_unavailable)?;
    }
    Ok(())
}

/// The second half of settling, after the fixpoint rounds.
pub(super) fn end_settle(state: &mut UnitSummaryPassState, language: &dyn UnitSummaryLanguage) {
    let report = &mut state.report;
    if language.lang() == "rust" {
        note_rust_witness_handoffs(report);
        report.rust_carried_proof_owners.clear();
        report.rust_topology_reuse_owners.clear();
        report.rust_produced_owners.clear();
    }
}

/// Finish the shared-only pass, which owns its retirement transaction.
pub(super) fn finish_pass(
    conn: &mut Connection,
    state: &mut UnitSummaryPassState,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    cancellation: &CancellationToken,
    statements: &StatementCounter,
) -> Result<UnitSummaryReconciliation> {
    settle_pass(conn, state, snapshot, language, cancellation, statements)?;
    retire_pass(conn, state, snapshot, language, cancellation)
}

/// Retire the versions the pass did not settle, once its fixpoint finished.
pub(super) fn retire_pass(
    conn: &mut Connection,
    state: &mut UnitSummaryPassState,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    cancellation: &CancellationToken,
) -> Result<UnitSummaryReconciliation> {
    let report = &mut state.report;
    if report.cancelled || cancellation.is_cancelled() {
        report.failed_unit_keys.clear();
    }
    if !language.retire_unsettled_on_cancel() && (report.cancelled || cancellation.is_cancelled()) {
        report.cancelled = true;
        report.failed_unit_keys.clear();
        return Ok(std::mem::take(report));
    }
    if !state.needs_topology.is_empty() && !report.cancelled {
        report.failed_unit_keys.clear();
        return Ok(std::mem::take(report));
    }
    if !close_unsettled(conn, snapshot, state.fence, language, cancellation, report)? {
        report.cancelled = true;
        report.failed_unit_keys.clear();
        return Ok(std::mem::take(report));
    }
    finish_report(conn, snapshot, language, std::mem::take(report))
}

/// Compare the published products after the retirement transaction commits.
pub(super) fn finish_report(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    mut report: UnitSummaryReconciliation,
) -> Result<UnitSummaryReconciliation> {
    let lang = language.lang();
    for (key, before) in std::mem::take(&mut report.touched) {
        match (before, live_unit_output(conn, snapshot, language, &key)?) {
            (Some(before), Some(after)) if before != after => {
                report.output_changed.push((lang.to_owned(), key));
            }
            (Some(_), None) => report.closed.push((lang.to_owned(), key)),
            (None, Some(_)) => report.added.push((lang.to_owned(), key)),
            _ => {}
        }
    }
    for keys in [
        &mut report.output_changed,
        &mut report.added,
        &mut report.closed,
    ] {
        keys.sort_unstable();
    }
    report.admitted_units = Default::default();
    report.interface_touched.clear();
    report.failed_unit_keys.sort_unstable();
    report.failed_unit_keys.dedup();
    Ok(report)
}

fn note_rust_witness_handoffs(report: &UnitSummaryReconciliation) {
    let summary: Vec<_> = report
        .rust_carried_proof_owners
        .intersection(&report.rust_produced_owners)
        .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
        .collect();
    let topology: Vec<_> = report
        .rust_topology_reuse_owners
        .intersection(&report.rust_produced_owners)
        .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
        .collect();
    crate::profiling::note_with(|| {
        format!(
            "rust_crates.witness_handoffs carried_summary_to_produced={summary:?} topology_only_to_produced={topology:?}"
        )
    });
    #[cfg(any(test, feature = "test-support"))]
    {
        RUST_WITNESS_HANDOFFS.with(|passes| {
            passes.borrow_mut().push(RustWitnessHandoffs {
                carried_summary_to_produced: summary,
                topology_only_to_produced: topology,
            })
        });
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
#[doc(hidden)]
pub struct RustWitnessHandoffs {
    pub carried_summary_to_produced: Vec<String>,
    pub topology_only_to_produced: Vec<String>,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static RUST_WITNESS_HANDOFFS: std::cell::RefCell<Vec<RustWitnessHandoffs>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(any(test, feature = "test-support"))]
impl super::AnalyzerStore {
    pub fn take_rust_witness_handoffs_for_test(&self) -> Vec<RustWitnessHandoffs> {
        self.conn
            .execute(|_| {
                Ok::<_, super::StoreError>(RUST_WITNESS_HANDOFFS.with(|passes| passes.take()))
            })
            .unwrap()
    }
}

/// The output digest of a unit's live summary version at the snapshot's
/// revision, if it has one.
pub(super) fn live_unit_output(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    unit_key: &[u8; 32],
) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .prepare_cached(
            "SELECT summaries.output_digest
             FROM resolution_unit_summary_versions AS versions
             JOIN resolution_unit_summaries AS summaries
               ON summaries.summary_id = versions.summary_id
             WHERE versions.workspace_id = ?1 AND versions.lang = ?2
               AND versions.generation = ?3 AND versions.unit_key = ?4
               AND versions.profile_digest = ?5
               AND versions.valid_until IS NULL AND versions.valid_from <= ?6",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                language.lang(),
                snapshot.generation.get(),
                unit_key.as_slice(),
                language.profile_digest().as_slice(),
                snapshot.revision
            ],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .flatten())
}

/// The interface digest of a unit's live summary version at the snapshot's
/// revision, if it has one.
pub(super) fn live_unit_interface(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    unit_key: &[u8; 32],
) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .prepare_cached(
            "SELECT summaries.interface_digest
             FROM resolution_unit_summary_versions AS versions
             JOIN resolution_unit_summaries AS summaries
               ON summaries.summary_id = versions.summary_id
             WHERE versions.workspace_id = ?1 AND versions.lang = ?2
               AND versions.generation = ?3 AND versions.unit_key = ?4
               AND versions.profile_digest = ?5
               AND versions.valid_until IS NULL AND versions.valid_from <= ?6",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                language.lang(),
                snapshot.generation.get(),
                unit_key.as_slice(),
                language.profile_digest().as_slice(),
                snapshot.revision
            ],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .flatten())
}

/// Scheduler decision against the interface its consumers last recorded.
/// Unknown requires deriving again or retrying, just as unavailable reads do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InterfaceCutoff {
    Unchanged,
    Changed,
    Unknown,
}

/// Compare a just-published unit with its previously consumed interface. Capture
/// `previous` from the live version before publication: same-revision replacement
/// can delete that version, so looking back through history is insufficient.
/// Call before clearing pass settlement. A missing live version after withdrawal
/// changes availability; an old live version without settlement proves nothing.
pub(super) fn interface_cutoff(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    unit_key: &[u8; 32],
    previous: Option<&[u8]>,
) -> Result<InterfaceCutoff> {
    let current = live_unit_interface(conn, snapshot, language, unit_key)?;
    let Some(current) = current else {
        return Ok(if previous.is_some() {
            InterfaceCutoff::Changed
        } else {
            InterfaceCutoff::Unknown
        });
    };
    let settled: bool = conn
        .prepare_cached(SETTLED_KEY_SQL)?
        .query_row([unit_key.as_slice()], |row| row.get(0))?;
    if !settled {
        return Ok(InterfaceCutoff::Unknown);
    }
    Ok(if previous == Some(current.as_slice()) {
        InterfaceCutoff::Unchanged
    } else {
        InterfaceCutoff::Changed
    })
}

fn summary_digests(conn: &Connection, summary_id: i64) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    Ok(conn
        .prepare_cached(
            "SELECT coalesce(output_digest,zeroblob(32)),interface_digest FROM resolution_unit_summaries WHERE summary_id = ?1",
        )?
        .query_row([summary_id], |row| Ok((row.get(0)?,row.get(1)?)))?)
}

/// Derive again, in order, the units that consumed a dependency before the pass
/// settled it, then the units that consume a unit whose output moved. A unit
/// whose consumed digests did not move finds its summary and publishes nothing.
fn reconcile_fixpoint(
    conn: &mut Connection,
    pass: &mut UnitSummaryPass<'_>,
    statements: &StatementCounter,
) -> Result<()> {
    let rounds = pass.language.fixpoint_rounds();
    let mut min_round = 1_i64;
    while min_round <= rounds {
        let next_round: Option<i64> = conn
            .prepare_cached(NEXT_FIXPOINT_ROUND_SQL)?
            .query_row([min_round], |row| row.get(0))?;
        let Some(round) = next_round else {
            return Ok(());
        };
        if round > rounds {
            break;
        }
        pass.report.fixpoint_rounds = pass.report.fixpoint_rounds.max(round as usize);
        let mut after = 0_i64;
        loop {
            if pass.cancellation.is_cancelled() {
                pass.report.cancelled = true;
                return Ok(());
            }
            let next: Option<(i64, i64)> = conn
                .prepare_cached(NEXT_FIXPOINT_UNIT_SQL)?
                .query_row(params![round, after], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()?;
            let Some((ordinal, unit_id)) = next else {
                break;
            };
            after = ordinal;
            let statements_before = statements.count();
            let published = publish_unit(conn, pass, unit_id)?;
            if pass.report.cancelled || pass.cancellation.is_cancelled() {
                pass.report.cancelled = true;
                return Ok(());
            }
            // Dependency-deferred turns retain their marker until the scheduler retries them.
            if published.consumed_turn {
                conn.prepare_cached(
                    "DELETE FROM temp.unit_summary_fixpoint WHERE round=?1 AND unit_id=?2",
                )?
                .execute(params![round, unit_id])?;
            }
            pass.report.rederived += usize::from(published.republished);
            if published.output_moved {
                conn.prepare_cached(MARK_DEPENDENTS_SQL)?
                    .execute(params![unit_id, round + 1])?;
            }
            pass.report.max_unit_statements = pass
                .report
                .max_unit_statements
                .max(statements.count() - statements_before);
        }
        min_round = round + 1;
    }
    if !pass.needs_topology.is_empty() {
        return Ok(());
    }
    withdraw_stranded(conn, pass.report, pass.language, rounds)
}

/// The round limit stopped the fixpoint with units still queued: their
/// summaries describe inputs that have since moved. Present none of them, nor
/// anything derived from one, as current: unsettle them, so the end of the pass
/// closes their version rows and a reader finds no live summary, and report
/// each as failed.
fn withdraw_stranded(
    conn: &Connection,
    report: &mut UnitSummaryReconciliation,
    language: &dyn UnitSummaryLanguage,
    rounds: i64,
) -> Result<()> {
    let stranded = conn
        .prepare_cached(STRANDED_UNITS_SQL)?
        .query_map([rounds + 1], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for (unit_id, unit_key) in &stranded {
        let unit_key: [u8; 32] = digest_from_row(unit_key.clone())?;
        report.failed_unit_keys.push(unit_key);
        conn.prepare_cached(UNSETTLE_UNIT_SQL)?.execute([unit_id])?;
        let label = format!("{} unit {}", language.lang(), lower_hex_string(&unit_key));
        report
            .failed_causes
            .push((label.clone(), UnitSummaryFailureCause::FixpointExhausted));
        report.failed.push((
            label,
            format!(
                "the fixpoint did not settle within {rounds} rounds; \
                 its summary is withdrawn until the next reconciliation"
            ),
        ));
    }
    if !stranded.is_empty() {
        conn.prepare_cached("DELETE FROM temp.unit_summary_fixpoint WHERE round=?1")?
            .execute([rounds + 1])?;
    }
    report.fixpoint_unsettled = stranded.len();
    Ok(())
}

/// What publishing one unit did to its version row.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct Published {
    /// The unit's summary was replaced or rebound.
    republished: bool,
    /// A summary appeared or its output changed, so its consumers are stale.
    output_moved: bool,
    /// This turn was processed or explicitly handed to the scheduler.
    consumed_turn: bool,
}

impl Published {
    pub(super) fn deferred() -> Self {
        Self {
            republished: false,
            output_moved: false,
            consumed_turn: false,
        }
    }
}

/// The state of one reconciliation pass that `publish_unit` needs for every
/// unit. The owning pass state lends this context to each publication.
pub(super) struct UnitSummaryPass<'a> {
    fence: SummaryWriteFence,
    witness_budget: Option<&'a super::cache_budget::StoreCacheBudget>,
    snapshot: &'a WorkspaceSnapshotId,
    language: &'a dyn UnitSummaryLanguage,
    producer_epoch: &'a str,
    cancellation: &'a CancellationToken,
    report: &'a mut UnitSummaryReconciliation,
    topology_reads: &'a mut std::collections::BTreeMap<[u8; 32], RustTopologyWitness>,
    needs_topology: &'a mut std::collections::BTreeSet<[u8; 32]>,
    scheduler_updates: &'a mut std::collections::BTreeMap<[u8; 32], bool>,
    /// A worker's staged derivation, consumed by the next commit.
    pub(super) staged_output: Option<StagedWorker>,
    /// The lookup digest the worker saw; the commit recomputes and compares it.
    pub(super) expected_lookup: Option<[u8; 32]>,
}

pub(super) fn normalize_unit_inputs(unit: &mut UnitInputs) {
    unit.containers
        .sort_by(|left, right| left.path.cmp(&right.path));
    unit.containers.dedup_by(|right, left| {
        if left.path != right.path {
            return false;
        }
        assert_eq!(
            left.parent_path, right.parent_path,
            "a container has one parent"
        );
        true
    });
    unit.placements.sort_by(|left, right| {
        (&left.container_path, left.member_ordinal)
            .cmp(&(&right.container_path, right.member_ordinal))
    });
    unit.dependency_names
        .sort_by(|left, right| (&left.role, &left.name).cmp(&(&right.role, &right.name)));
    // Keep the first language-supplied provenance for a consumed unit. Names
    // remain separate rows even when their consumed unit is the same.
    let mut dependency_keys = std::collections::HashSet::new();
    unit.dependencies
        .retain(|dependency| dependency_keys.insert(dependency.unit_key));
}

/// Withdraw a unit that settled earlier and was then refused in a fixpoint
/// turn: its summary describes inputs that have since moved. Its dependents and
/// readers queue for `next_round` while it still has its key (they find readers
/// by that key), a self-requeue it did not already have is dropped so a refused
/// self-loop does not refuse again unless a peer moves, and the unit is then
/// unsettled so retirement closes its version.
fn withdraw_refused_unit(conn: &Connection, unit_id: i64, next_round: i64) -> Result<()> {
    let settled: bool = conn
        .prepare_cached(
            "SELECT unit_key IS NOT NULL FROM temp.unit_summary_order WHERE unit_id = ?1",
        )?
        .query_row([unit_id], |row| row.get(0))?;
    if !settled {
        return Ok(());
    }
    let queued: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM temp.unit_summary_fixpoint WHERE round = ?1 AND unit_id = ?2)",
        )?
        .query_row(params![next_round, unit_id], |row| row.get(0))?;
    conn.prepare_cached(MARK_DEPENDENTS_SQL)?
        .execute(params![unit_id, next_round])?;
    if !queued {
        conn.prepare_cached(
            "DELETE FROM temp.unit_summary_fixpoint WHERE round = ?1 AND unit_id = ?2",
        )?
        .execute(params![next_round, unit_id])?;
    }
    conn.prepare_cached(UNSETTLE_UNIT_SQL)?.execute([unit_id])?;
    Ok(())
}

fn invalidate_scheduled_unit(conn: &Connection, unit_id: i64) -> Result<()> {
    let settled: bool = conn.query_row(
        "SELECT unit_key IS NOT NULL FROM temp.unit_summary_order WHERE unit_id = ?1",
        [unit_id],
        |row| row.get(0),
    )?;
    if settled {
        conn.execute(MARK_DEPENDENTS_SQL, params![unit_id, 1])?;
        conn.execute(UNSETTLE_UNIT_SQL, [unit_id])?;
    }
    Ok(())
}

/// Check the current unit and its reachable staged dependencies, including
/// unordered edges. The recursion looks up outgoing edges by unit ID.
pub(super) fn has_pending_rust_dependency(conn: &Connection, unit_id: i64) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "WITH RECURSIVE dependencies(unit_id) AS (
               SELECT ?1 UNION SELECT edges.dependency_unit_id
               FROM dependencies JOIN temp.unit_summary_edges edges USING(unit_id)
             ) SELECT EXISTS(SELECT 1 FROM dependencies
               JOIN temp.rust_unit_summary_units units USING(unit_id)
               WHERE units.pending=1)",
        )?
        .query_row([unit_id], |row| row.get(0))?)
}

fn defer_rust_summary_products(
    conn: &Connection,
    needs_topology: &mut std::collections::BTreeSet<[u8; 32]>,
    unit_id: i64,
    unit_key: [u8; 32],
) -> Result<()> {
    needs_topology.insert(unit_key);
    conn.execute(UNSETTLE_UNIT_SQL, [unit_id])?;
    conn.execute(
        "UPDATE temp.rust_unit_summary_units SET pending=1 WHERE unit_id=?1",
        [unit_id],
    )?;
    Ok(())
}

/// Publish one unit: reuse its summary when the digest exists, otherwise derive
/// and write it, then bind the version row. A unit whose inputs or derivation
/// fail publishes nothing and is not settled, so the end of the pass closes its
/// open version row; the failure is reported, not propagated, so one bad unit
/// does not withhold the others. Store errors still propagate.
pub(super) fn publish_unit(
    conn: &mut Connection,
    pass: &mut UnitSummaryPass<'_>,
    unit_id: i64,
) -> Result<Published> {
    let budget = pass.witness_budget;
    let mut pending = None;
    let result = publish_unit_with_expected_reuse(conn, pass, unit_id, None, &mut pending);
    if result.as_ref().is_err_and(StoreError::is_stale_resolution)
        && let (Some(budget), Some((key, frontier))) = (budget, pending.take())
    {
        budget.rust_staged_memory.stage_frontier(key, frontier);
    }
    result
}

fn refuse_s1_reuse(
    conn: &Connection,
    _witness_budget: Option<&super::cache_budget::StoreCacheBudget>,
    needs_topology: &mut BTreeSet<[u8; 32]>,
    unit_id: i64,
    unit: [u8; 32],
) -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(budget) = _witness_budget {
        budget
            .rust_s1_events
            .lock()
            .unwrap()
            .push(super::rust_crates::S1Event::ReplayRefused(unit));
    }
    conn.execute(MARK_DEPENDENTS_SQL, params![unit_id, 1])?;
    defer_rust_topology(conn, needs_topology, unit_id, unit)
}

fn defer_rust_topology(
    conn: &Connection,
    needs_topology: &mut BTreeSet<[u8; 32]>,
    unit_id: i64,
    unit: [u8; 32],
) -> Result<()> {
    needs_topology.insert(unit);
    conn.execute(UNSETTLE_UNIT_SQL, [unit_id])?;
    conn.execute(
        "UPDATE temp.rust_unit_summary_units SET pending=1 WHERE unit_id=?1",
        [unit_id],
    )?;
    Ok(())
}

enum StagedFreshness {
    Current,
    StaleLookup,
    StaleSettled(i64),
    Cancelled,
}

struct StagedLookupContext<'a> {
    snapshot: &'a WorkspaceSnapshotId,
    language: &'a dyn UnitSummaryLanguage,
    producer_epoch: &'a str,
    cancellation: &'a CancellationToken,
}

fn verify_staged_lookup_and_settled(
    conn: &Connection,
    context: &StagedLookupContext<'_>,
    unit: &UnitInputs,
    expected: [u8; 32],
    settled: &[(i64, [u8; 32])],
) -> Result<StagedFreshness> {
    let inputs = match member_inputs(conn, context.language, unit, context.cancellation) {
        Err(error) if error.is_cancelled() => return Ok(StagedFreshness::Cancelled),
        result => result?,
    };
    let dependencies = consume_dependencies(
        conn,
        context.snapshot,
        context.language,
        context.producer_epoch,
        unit,
    )?;
    let lookup = lookup_digest(
        context.language,
        context.snapshot,
        context.producer_epoch,
        unit,
        &inputs,
        &dependencies,
    )?;
    if lookup != expected {
        return Ok(StagedFreshness::StaleLookup);
    }
    for (summary_id, summary_digest) in settled {
        let current: Option<(String, Vec<u8>)> = conn
            .prepare_cached(
                "SELECT publication_state, summary_digest
                 FROM resolution_unit_summaries WHERE summary_id = ?1",
            )?
            .query_row([summary_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        if !matches!(current, Some((state, digest)) if state == "complete" && digest == summary_digest.to_vec())
        {
            return Ok(StagedFreshness::StaleSettled(*summary_id));
        }
    }
    Ok(StagedFreshness::Current)
}

fn publish_unit_with_expected_reuse(
    conn: &mut Connection,
    pass: &mut UnitSummaryPass<'_>,
    unit_id: i64,
    expected: Option<super::rust_crates::S1InteriorIdentity>,
    pending_frontier_out: &mut Option<(
        [u8; 32],
        super::rust_unit_summaries::staged::PendingFrontier,
    )>,
) -> Result<Published> {
    let UnitSummaryPass {
        fence,
        witness_budget,
        snapshot,
        language,
        producer_epoch,
        cancellation,
        report,
        topology_reads,
        needs_topology,
        scheduler_updates,
        staged_output,
        expected_lookup,
    } = pass;
    let snapshot = *snapshot;
    let language = *language;
    let producer_epoch = *producer_epoch;
    let cancellation = *cancellation;
    let report = &mut **report;
    let nothing = Published {
        republished: false,
        output_moved: false,
        consumed_turn: false,
    };
    let consumed = || Published {
        consumed_turn: true,
        ..nothing
    };
    let expected_lookup = expected_lookup.take();
    let mut staged_output = staged_output.take();
    // Keep the staged output's real-heap charge alive until publication has
    // finished writing, not just until the outputs are handed to the writer.
    let mut publication_charge: Option<brokk_bifrost_core::retention_budget::AllocationCharge> =
        None;
    #[cfg(any(test, feature = "test-support"))]
    let charge_held = std::cell::Cell::new(false);
    #[cfg(any(test, feature = "test-support"))]
    struct PublicationChargeHold<'a>(&'a std::cell::Cell<bool>);
    #[cfg(any(test, feature = "test-support"))]
    impl Drop for PublicationChargeHold<'_> {
        fn drop(&mut self) {
            if self.0.get() {
                OUTPUT_CHARGES_HELD.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    let _publication_charge_hold = PublicationChargeHold(&charge_held);
    if report.admitted_units.insert(unit_id) {
        report.admitted += 1;
    }
    // Rust derives summaries only from worker-owned staged products. A
    // verified reuse turn can assemble the existing lookup inputs before
    // deciding whether it needs a fresh worker.
    let staged_owner: Option<[u8; 32]> = if language.lang() == "rust"
        && language.unit_kind() == "rust_crate"
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name='rust_unit_summary_units')",
            [],
            |row| row.get::<_, bool>(0),
        )? {
        conn.prepare_cached(
            "SELECT crate_key FROM temp.rust_unit_summary_units WHERE unit_id=?1 AND selected_unit_id IS NOT NULL",
        )?
        .query_row([unit_id], |row| row.get(0))
        .optional()?
    } else {
        None
    };
    if staged_owner.is_some() && expected.is_none() {
        // A settled key alone cannot skip a queued fixpoint retry: a
        // later provider publication can invalidate an earlier answer.
        let carried: bool = conn.prepare_cached("SELECT unit_key IS NOT NULL AND NOT EXISTS(SELECT 1 FROM temp.unit_summary_fixpoint dirty WHERE dirty.unit_id=unit_summary_order.unit_id) FROM temp.unit_summary_order WHERE unit_id=?1")?
            .query_row([unit_id],|row|row.get(0))?;
        if carried {
            return Ok(consumed());
        }
    }
    if let Some(key) = staged_owner {
        // A later refusal must overwrite any earlier success for this unit.
        scheduler_updates.insert(key, false);
    }
    // Defer before acquiring worker products or constructing inputs: a missing
    // product is not evidence that a blocked consumer needs topology work.
    // A dependency awaiting topology regeneration is not an input change to
    // cascade through its consumers. Retry after its normal output cutoff.
    // Follow the whole staged dependency graph. Merely deferring a direct
    // reader does not settle it: its readers must also wait, rather than
    // treating that temporarily unavailable output as a new topology input.
    if !needs_topology.is_empty() && has_pending_rust_dependency(conn, unit_id)? {
        conn.execute(
            "UPDATE temp.rust_unit_summary_units SET attempted=0 WHERE unit_id=?1",
            [unit_id],
        )?;
        return Ok(nothing);
    }
    let mut owns_staged_products = false;
    let mut reuse_retained_inputs = false;
    if let Some(key) = staged_owner {
        owns_staged_products = super::rust_unit_summaries::staged::is_selected(conn, &key)?;
        reuse_retained_inputs = !owns_staged_products
            && matches!(
                topology_reads.get(&key),
                Some(
                    RustTopologyWitness::S1Verified(_)
                        | RustTopologyWitness::CarriedTopology(_)
                        | RustTopologyWitness::CarriedSummary(_)
                )
            );
        if !owns_staged_products && !reuse_retained_inputs {
            if matches!(
                topology_reads.get(&key),
                Some(RustTopologyWitness::Produced(_))
            ) {
                return Err(StoreError::stale_resolution(format!(
                    "Rust worker output has no selected staged products: {key:?}"
                )));
            }
            defer_rust_summary_products(conn, needs_topology, unit_id, key)?;
            return Ok(consumed());
        }
    }
    let defer_cpu = crate::profiling::enabled().then(crate::profiling::thread_cpu_time);
    let mut witness = expected
        .as_ref()
        .and_then(|hit| topology_reads.remove(&hit.unit()));
    let timing = crate::profiling::scope("unit_summaries.publish_unit.inputs");
    let selected_inputs = if reuse_retained_inputs {
        super::rust_unit_summaries::retained_reuse_inputs(
            conn,
            snapshot,
            unit_id,
            expected.as_ref().and_then(|hit| hit.source_frontier()),
        )
    } else {
        language.inputs(conn, snapshot, unit_id)
    };
    let mut unit = match (selected_inputs, expected.as_ref()) {
        (Ok(unit), _) => unit,
        (Err(error), Some(hit)) if error.is_missing_required_source_facts() => {
            refuse_s1_reuse(conn, *witness_budget, needs_topology, unit_id, hit.unit())?;
            return Ok(consumed());
        }
        (Err(error), _) if reuse_retained_inputs && error.is_stale_resolution() => {
            crate::profiling::note_with(|| {
                format!("rust_summary.retained_reuse_refused unit={unit_id} reason={error}")
            });
            let key = staged_owner.expect("only a Rust owner reuses retained inputs");
            topology_reads.remove(&key);
            defer_rust_summary_products(conn, needs_topology, unit_id, key)?;
            return Ok(consumed());
        }
        (Err(error), _) if error.is_busy() => return Err(error),
        (Err(error), _) => {
            if language.lang() == "go" {
                let key: Vec<u8> = conn
                    .prepare_cached(
                        "SELECT unit_key FROM temp.go_unit_summary_contexts WHERE unit_id = ?1",
                    )?
                    .query_row([unit_id], |row| row.get(0))?;
                report.failed_unit_keys.push(digest_from_row(key)?);
            }
            let label = format!("{} unit {unit_id}", language.lang());
            report.failed_causes.push((
                label.clone(),
                if error.is_missing_required_source_facts() {
                    UnitSummaryFailureCause::MissingRequiredSourceFacts
                } else {
                    UnitSummaryFailureCause::Other(error.kind)
                },
            ));
            report.failed.push((label, error.to_string()));
            return Ok(consumed());
        }
    };
    drop(timing);
    if witness.is_none() {
        witness = topology_reads.remove(&unit.unit_key);
    }
    #[cfg(any(test, feature = "test-support"))]
    if language.lang() == "rust" {
        crate::profiling::note_with(|| {
            format!("rust_crates.summary_writer_turn unit={:?}", unit.unit_key)
        });
    }
    if needs_topology.contains(&unit.unit_key) {
        return Ok(nothing);
    }
    normalize_unit_inputs(&mut unit);
    if expected
        .as_ref()
        .is_some_and(|hit| !hit.matches_declared_inputs(&unit))
    {
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.s1_declared_inputs_changed unit={:?}",
                unit.unit_key,
            )
        });
        refuse_s1_reuse(
            conn,
            *witness_budget,
            needs_topology,
            unit_id,
            unit.unit_key,
        )?;
        return Ok(consumed());
    }
    // A dependency awaiting topology regeneration is not an input change to
    // cascade through its consumers. Retry after its normal output cutoff.
    // Follow the whole staged dependency graph. Merely deferring a direct
    // reader does not settle it: its readers must also wait, rather than
    // treating that temporarily unavailable output as a new topology input.
    if !needs_topology.is_empty()
        && conn
            .prepare_cached(
                "WITH RECURSIVE dependencies(unit_id) AS (
               SELECT ?1 UNION SELECT edges.dependency_unit_id
               FROM dependencies JOIN temp.unit_summary_edges edges USING(unit_id)
             ) SELECT EXISTS(SELECT 1 FROM dependencies
               JOIN temp.rust_unit_summary_units units USING(unit_id)
               WHERE units.pending=1)",
            )?
            .query_row([unit_id], |row| row.get::<_, bool>(0))?
    {
        conn.execute(
            "UPDATE temp.rust_unit_summary_units SET attempted=0 WHERE unit_id=?1",
            [unit_id],
        )?;
        return Ok(nothing);
    }
    let timing = crate::profiling::scope("unit_summaries.publish_unit.consume");
    let dependencies = consume_dependencies(conn, snapshot, language, producer_epoch, &unit)?;
    conn.prepare_cached(FORGET_READS_SQL)?.execute([unit_id])?;
    for dependency in dependencies
        .iter()
        .filter(|dependency| !dependency.available)
    {
        // Only a staged workspace dependency settles later.
        if unit
            .dependencies
            .iter()
            .any(|input| input.unit_key == dependency.unit_key && input.unit_id.is_some())
        {
            conn.prepare_cached(NOTE_READ_SQL)?.execute(params![
                unit_id,
                dependency.unit_key.as_slice(),
                true
            ])?;
        }
    }
    drop(timing);
    let timing = crate::profiling::scope("unit_summaries.publish_unit.lookup");
    let inputs = match member_inputs(conn, language, &unit, cancellation) {
        Err(error) if error.is_cancelled() => {
            report.cancelled = true;
            return Ok(nothing);
        }
        result => result?,
    };
    let lookup = lookup_digest(
        language,
        snapshot,
        producer_epoch,
        &unit,
        &inputs,
        &dependencies,
    )?;
    if let Some(expected) = expected_lookup
        && lookup != expected
    {
        return Err(StoreError::stale_resolution(format!(
            "{}: worker lookup digest moved before the commit job",
            unit.label
        )));
    }
    let open = open_version(conn, snapshot, language, &unit.unit_key)?;
    drop(timing);
    let selection = Selection::of(snapshot, language, producer_epoch);
    let carried_reuse = !owns_staged_products
        && matches!(
            witness,
            Some(RustTopologyWitness::CarriedTopology(_) | RustTopologyWitness::CarriedSummary(_))
        );
    let mut topology_witness = witness.map(RustTopologyWitness::into_reads);
    let mut frontier_context_to_note = None;
    let mut selected_context = None;
    let timing = crate::profiling::scope("unit_summaries.publish_unit.frontier");
    if let Some(budget) = witness_budget {
        let mut context = CanonicalHasher::new(b"bifrost-rust-content-frontier-context:v1");
        let mut reads: Vec<_> = unit.reads.iter().collect();
        reads.sort_by_key(|read| (read.kind, read.key_digest, read.digest));
        for read in reads {
            context.field("kind", read.kind.as_bytes());
            context.field("key", &read.key_digest);
            context.field("value", &read.digest);
        }
        // A direct output change still follows M4's ordinary topology input
        // cutoff. It cannot authorize an old raw input signature merely
        // because a narrower foreign projection happened to stay equal.
        let mut context_dependencies: Vec<_> = dependencies.iter().collect();
        context_dependencies.sort_by_key(|dependency| dependency.unit_key);
        for dependency in context_dependencies {
            context.field("dependency", &dependency.unit_key);
            context.field("output", &dependency.consumed_interface_digest);
            context.field("available", &[u8::from(dependency.available)]);
        }
        let context = context.finish();
        selected_context = Some(context);
        if let Some(topology) = unit
            .reads
            .iter()
            .find(|read| read.kind == "context_publication")
        {
            if topology_witness.is_some() {
                frontier_context_to_note = Some((
                    super::rust_crates::derivation::TopologyDigest(topology.digest),
                    context,
                ));
            } else {
                let content_key = super::rust_crates::derivation::TopologyDigest(topology.digest);
                match super::rust_crates::derivation::verify_retained_frontier_at(
                    conn,
                    budget,
                    snapshot,
                    super::rust_crates::derivation::SelectedFrontier {
                        unit_key: unit.unit_key,
                        content_key,
                    },
                    None,
                    cancellation,
                    super::rust_crates::derivation::FrontierSelection {
                        identities: None,
                        changes: None,
                        publications_verified: true,
                        read: &mut |key| {
                            super::rust_unit_summaries::barrier_topology_read(
                                conn,
                                snapshot,
                                language,
                                producer_epoch,
                                key,
                            )
                        },
                    },
                ) {
                    Ok(super::rust_crates::derivation::RetainedFrontier::Verified(verified))
                        if verified.content_key == content_key =>
                    {
                        // The same selected content is new attempt-local evidence.
                        // Publication still replays and validates every read below.
                        topology_witness = Some(verified.reads);
                        if verified.publication_context != Some(context) {
                            frontier_context_to_note = Some((content_key, context));
                        }
                    }
                    Ok(_) => {}
                    Err(error) if error.is_cancelled() => {
                        report.cancelled = true;
                        return Ok(nothing);
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }
    drop(timing);
    let timing = crate::profiling::scope("unit_summaries.publish_unit.reusable");
    let mut reusable = if carried_reuse
        && dependencies
            .iter()
            .any(|dependency| dependency.boundary == "workspace" && !dependency.available)
    {
        None
    } else {
        reusable_summary(conn, &selection, &lookup, open.map(|(id, _)| id))?
    };
    let attested = expected
        .as_ref()
        .filter(|hit| hit.nominates(reusable, &lookup));
    // An attested summary that no longer matches this turn cannot supply
    // staged products. Ask the producer for a fresh export instead of
    // proceeding with the old topology-only proof.
    let mut refused_hit = (expected.is_some() && attested.is_none())
        || attested.is_some_and(|hit| {
            topology_witness.is_none() || !hit.matches_context(selected_context)
        });
    if !refused_hit
        && let (Some((summary_id, _)), Some(reads)) = (reusable, topology_witness.as_deref())
    {
        let mut reader = ForeignReader::new(
            conn,
            snapshot,
            language,
            producer_epoch,
            unit_id,
            &dependencies,
        );
        match super::rust_unit_summaries::replay_topology_reads(conn, &mut reader, reads) {
            Ok(()) => {
                // A new demanded unit or read kind cannot be added to an
                // immutable cached summary. Derive its complete consumed set.
                if !consumed_reads_cover(conn, summary_id, &reader.consumed())? {
                    reusable = None;
                    refused_hit = attested.is_some();
                }
                if !refused_hit {
                    reader.flush_scheduling()?;
                }
            }
            Err(error) if attested.is_some()
                && error.kind == brokk_bifrost_core::analyzer::store_error::StoreErrorKind::StaleResolution =>
            {
                refused_hit = true;
            }
            Err(error) if carried_reuse && error.is_stale_resolution() =>
            {
                reusable = None;
            }
            Err(error) => return Err(error),
        }
    }
    if carried_reuse && cancellation.is_cancelled() {
        report.cancelled = true;
        return Ok(nothing);
    }
    if let Some((summary_id, true)) = reusable.filter(|_| !refused_hit) {
        conn.prepare_cached(NOTE_RECORDED_READS_SQL)?
            .execute(params![unit_id, summary_id])?;
    }
    let reusable = reusable.map(|(summary_id, _)| summary_id);
    drop(timing);
    // Historical producers can intentionally omit the topology digest from
    // their input reads. Topology ownership comes from the staged unit, not
    // from a producer's mutable read inventory. Shared-driver fixtures do not
    // stage Rust topology units.
    let needs_witness = language.lang() == "rust"
        && reusable.is_none()
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name='rust_unit_summary_units')",
            [],
            |row| row.get::<_, bool>(0),
        )?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM temp.rust_unit_summary_units
             WHERE unit_id=?1 AND crate_key=?2 AND selected_unit_id IS NOT NULL)",
            params![unit_id, unit.unit_key.as_slice()],
            |row| row.get::<_, bool>(0),
        )?;
    let needs_witness = needs_witness && (topology_witness.is_none() || !owns_staged_products);
    if needs_witness || refused_hit {
        if refused_hit {
            refuse_s1_reuse(
                conn,
                *witness_budget,
                needs_topology,
                unit_id,
                unit.unit_key,
            )?;
        } else {
            defer_rust_summary_products(conn, needs_topology, unit_id, unit.unit_key)?;
        }
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.needs_topology unit={} key={:?} cpu={:?}",
                unit.label,
                unit.unit_key,
                crate::profiling::thread_cpu_time() - defer_cpu.expect("profiling is enabled")
            )
        });
        return Ok(consumed());
    }

    // Only a nominated S1 identity that survived context and read replay can
    // transfer its existing attestation to this frontier.
    let verified_s1_summary = attested.and(reusable);

    #[cfg(test)]
    if language.uses_rust_feature_roster() {
        use super::workspace_inputs::projection_incarnation_tests::{
            PublicationBoundary, before_crate_publication,
        };
        before_crate_publication(PublicationBoundary::SummaryInputs);
    }
    // Taking the proof makes its charge local to this publication. A stale
    // batch retry restores it; other returns release it. The wave guard clears
    // units that never reached this point.
    let pending =
        witness_budget.and_then(|budget| budget.rust_staged_memory.take_frontier(&unit.unit_key));
    *pending_frontier_out = pending.map(|frontier| (unit.unit_key, frontier));
    let pending_frontier = pending_frontier_out.as_ref().map(|(_, frontier)| frontier);
    let mut output_moved = false;
    let mut published_identities = None;
    let mut attestation_written = false;
    let (publication, published_summary_id) = if let (Some(reusable), Some((open_summary, opened))) =
        (reusable, open)
        && reusable == open_summary
    {
        let repair_attachment = staged_owner.is_some()
            && language.lang() == "rust"
            && super::rust_unit_summaries::detached_language_version_needs_repair(
                conn,
                snapshot,
                &unit.unit_key,
                opened,
                reusable,
            )?;
        if repair_attachment || frontier_context_to_note.is_some() || pending_frontier.is_some() {
            let _timing = crate::profiling::scope("unit_summaries.publish_unit.attest_unchanged");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            fence.require_current(&tx, snapshot)?;
            if language.lang() == "rust" && (carried_reuse || expected.is_some()) {
                require_carried_rust_summary(
                    &tx,
                    snapshot,
                    unit_id,
                    reusable,
                    &unit.unit_key,
                    &lookup,
                    producer_epoch,
                )?;
            }
            if repair_attachment {
                #[cfg(any(test, debug_assertions, feature = "test-support"))]
                let _owner = super::sealed_families::Scope::new(
                    &tx,
                    super::sealed_families::Owner::UnitSummary,
                );
                language.write_language_version(&tx, snapshot, &unit, reusable)?;
            }
            if let Some((content, context)) = &frontier_context_to_note {
                if cancellation.is_cancelled() {
                    report.cancelled = true;
                    return Ok(nothing);
                }
                let complete: bool = tx.query_row(
                    "SELECT complete FROM resolution_unit_summaries WHERE summary_id=?1",
                    [reusable],
                    |row| row.get(0),
                )?;
                let is_attested = complete || verified_s1_summary == Some(reusable);
                if let (Some(proof), Some(budget)) = (pending_frontier, *witness_budget) {
                    published_identities = publish_pending_rust_frontier(
                        &tx,
                        snapshot,
                        &unit.unit_key,
                        reusable,
                        content,
                        context,
                        proof,
                        budget,
                        is_attested,
                        cancellation,
                    )?;
                    attestation_written = is_attested;
                } else if is_attested {
                    super::rust_frontier_evidence::attest(
                        &tx,
                        snapshot,
                        &unit.unit_key,
                        content,
                        context,
                        reusable,
                    )?;
                    attestation_written = true;
                }
                if !is_attested {
                    brokk_bifrost_core::profiling::note_with(|| {
                        "rust_unit_summaries.attestation_withheld reason=reusable_incomplete"
                            .to_owned()
                    });
                }
            }
            tx.commit()?;
        }
        (UnitPublication::Unchanged, reusable)
    } else {
        if let std::collections::hash_map::Entry::Vacant(slot) = report.touched.entry(unit.unit_key)
        {
            let (output, interface) = match open {
                Some((open_summary, _)) => {
                    let (output, interface) = summary_digests(conn, open_summary)?;
                    (Some(output), interface)
                }
                None => (None, None),
            };
            slot.insert(output);
            assert!(
                report
                    .interface_touched
                    .insert(unit.unit_key, interface)
                    .is_none()
            );
        }
        let transaction_started = Instant::now();
        let mut _shared_rust_write: Vec<super::writer::RustResolutionWriteGuard> = Vec::new();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        fence.require_current(&tx, snapshot)?;
        if language.lang() == "rust"
            && (carried_reuse || expected.is_some())
            && let Some(summary_id) = reusable
        {
            require_carried_rust_summary(
                &tx,
                snapshot,
                unit_id,
                summary_id,
                &unit.unit_key,
                &lookup,
                producer_epoch,
            )?;
        }
        let mut rows_written = 0;
        let mut attempt_attestation = None;
        let (summary_id, derived_interface) = match reusable {
            Some(summary_id) => (summary_id, None),
            None => {
                // Unconditional commit revalidation: recompute the lookup
                // digest in the unit's own IMMEDIATE transaction and require
                // the worker's witness. Every settled summary the worker read
                // must still be complete under the exact digest it saw.
                if let Some(expected) = expected_lookup {
                    let context = StagedLookupContext {
                        snapshot,
                        language,
                        producer_epoch,
                        cancellation,
                    };
                    let settled = staged_output
                        .as_ref()
                        .map(|staged| staged.recorded.settled.as_slice())
                        .unwrap_or(&[]);
                    let freshness =
                        verify_staged_lookup_and_settled(&tx, &context, &unit, expected, settled)?;
                    match freshness {
                        StagedFreshness::Current => {}
                        StagedFreshness::Cancelled => {
                            report.cancelled = true;
                            return Ok(nothing);
                        }
                        StagedFreshness::StaleLookup => {
                            return Err(StoreError::stale_resolution(format!(
                                "{}: worker lookup digest moved before commit",
                                unit.label
                            )));
                        }
                        StagedFreshness::StaleSettled(summary_id) => {
                            return Err(StoreError::stale_resolution(format!(
                                "{}: consumed summary {} was invalidated before commit",
                                unit.label, summary_id
                            )));
                        }
                    }
                }
                // A batch commit never derives: a reuse proof that lapsed
                // between extraction and commit is stale, and the coordinator
                // runs a fresh outside-writer turn.
                if expected_lookup.is_some() && staged_output.is_none() {
                    return Err(StoreError::stale_resolution(format!(
                        "{}: the reuse proof lapsed before commit",
                        unit.label
                    )));
                }
                let mut reader = ForeignReader::new(
                    &tx,
                    snapshot,
                    language,
                    producer_epoch,
                    unit_id,
                    &dependencies,
                );
                if let Some(staged) = &staged_output {
                    reader.seed(&staged.recorded);
                }
                reader.topology_reads = topology_witness;
                reader.product_context =
                    witness_budget.map(|budget| (budget.clone(), cancellation.clone()));
                if staged_output.is_some() && language.rust_batch_worker().is_some() {
                    let reads = reader.take_topology_reads().ok_or_else(|| {
                        StoreError::stale_resolution("Rust staged summary has no topology witness")
                    })?;
                    super::rust_unit_summaries::replay_topology_reads(&tx, &mut reader, &reads)?;
                }
                #[cfg(any(test, feature = "test-support"))]
                let fence = match language.lang() {
                    "go" => Some(super::surface_relations::SurfaceReadGuard::new(
                        &tx,
                        super::surface_relations::GO_RELATIONS,
                    )?),
                    "python" => Some(super::surface_relations::SurfaceReadGuard::new(
                        &tx,
                        super::surface_relations::PYTHON_RELATIONS,
                    )?),
                    _ => None,
                };
                #[cfg(any(test, feature = "test-support"))]
                if let Some(budget) = witness_budget {
                    debug_assert_eq!(language.lang(), "rust");
                    budget.rust_s1_events.lock().unwrap().push(
                        super::rust_crates::S1Event::SummaryDeriveStarted(unit.unit_key),
                    );
                }
                #[cfg(any(test, feature = "test-support"))]
                if language.lang() == "rust" {
                    crate::profiling::note_with(|| {
                        format!("rust_crates.summary_derive_start unit={:?}", unit.unit_key)
                    });
                }
                let timing = crate::profiling::scope("unit_summaries.publish_unit.derive");
                let mut derive = || {
                    if let Some(staged) = staged_output.take() {
                        #[cfg(test)]
                        if let Some(budget) = witness_budget {
                            budget.rust_s1_events.lock().unwrap().push(
                                super::rust_crates::S1Event::StagedSummaryConsumed(unit.unit_key),
                            );
                        }
                        #[cfg(any(test, feature = "test-support"))]
                        if staged.output_charge.is_some() {
                            charge_held.set(true);
                        }
                        publication_charge = staged.output_charge;
                        Ok(staged.outputs)
                    } else {
                        language.derive(
                            &tx,
                            snapshot,
                            &unit,
                            &dependencies,
                            producer_epoch,
                            &mut reader,
                        )
                    }
                };
                #[cfg(any(test, feature = "test-support"))]
                let derived = if matches!(language.lang(), "go" | "python") {
                    super::connection_authorizer::without_member_blob_reads(&tx, derive)
                } else {
                    derive()
                };
                #[cfg(not(any(test, feature = "test-support")))]
                let derived = derive();
                drop(timing);
                let outputs = match derived {
                    Ok(outputs) => outputs,
                    Err(error) if error.is_busy() || error.is_stale_resolution() => {
                        return Err(error);
                    }
                    Err(error) if error.is_cancelled() => {
                        report.cancelled = true;
                        return Ok(nothing);
                    }
                    Err(error) => {
                        report.failed_unit_keys.push(unit.unit_key);
                        report.failed_causes.push((
                            unit.label.clone(),
                            if error.is_missing_required_source_facts() {
                                UnitSummaryFailureCause::MissingRequiredSourceFacts
                            } else {
                                UnitSummaryFailureCause::Other(error.kind)
                            },
                        ));
                        report.failed.push((unit.label.clone(), error.to_string()));
                        return Ok(consumed());
                    }
                };
                #[cfg(any(test, feature = "test-support"))]
                drop(fence);
                if cancellation.is_cancelled() {
                    report.cancelled = true;
                    return Ok(nothing);
                }
                // Unchanged cached facts may predate this binary's surface list.
                // Ensure every member before any shared or Python child lookup.
                let timing = crate::profiling::scope("unit_summaries.publish_unit.ensure_surface");
                for chunk in unit.members.chunks(256) {
                    if cancellation.is_cancelled() {
                        report.cancelled = true;
                        return Ok(nothing);
                    }
                    let admitted = if language.lang() == "python" {
                        let ids: Vec<_> = chunk.iter().map(|member| member.blob_id).collect();
                        super::surface_relations::admitted_surface_fingerprints(
                            &tx,
                            &ids,
                            &super::surface_relations::list_digest(
                                super::surface_relations::PYTHON_RELATIONS,
                            ),
                        )?
                    } else {
                        Default::default()
                    };
                    for member in chunk {
                        if admitted.contains_key(&member.blob_id) {
                            continue;
                        }
                        if language.lang() == "rust"
                            && let Some(guard) = super::surface_relations::guard_rust_surface_write(
                                &tx,
                                member.blob_id,
                                Some(&snapshot.workspace_id),
                            )?
                        {
                            _shared_rust_write.push(guard);
                        }
                        let (surface, cost) =
                            super::surface_relations::ensure_surface_set_tx(&tx, member.blob_id)?;
                        if surface.is_none() {
                            // The member's facts are not admitted completely enough
                            // to publish a surface set, so its child rows have no
                            // surface coordinates to translate to. Refuse the unit
                            // instead of writing the -1 that the summary CHECK
                            // constraints reject.
                            return Err(StoreError::missing_required_source_facts(format!(
                                "{}: member {} ({}) has no publishable surface set",
                                unit.label, member.rel_path, member.blob_oid
                            )));
                        }
                        rows_written += cost.logical_rows;
                    }
                }
                drop(timing);
                let timing = crate::profiling::scope("unit_summaries.publish_unit.write_summary");
                let output_digest = output_digest(&unit, &dependencies, &outputs);
                // The identity covers what the derivation and the language rows
                // read, so it is known only when the rows are written.
                let written = match write_summary(
                    &tx,
                    language,
                    snapshot,
                    producer_epoch,
                    &lookup,
                    &unit,
                    &inputs,
                    &dependencies,
                    &mut reader,
                    &outputs,
                    &output_digest,
                    &mut rows_written,
                    witness_budget.map(|budget| &budget.owner),
                    &mut _shared_rust_write,
                ) {
                    Ok(written) => written,
                    Err(error) if error.is_cancelled() => {
                        report.cancelled = true;
                        return Ok(nothing);
                    }
                    Err(error) => return Err(error),
                };
                attempt_attestation = outputs.rust_attestation.clone();
                if let Some((_, evidence)) = &mut attempt_attestation
                    && reader
                        .scheduling
                        .iter()
                        .any(|(_, unavailable)| *unavailable)
                {
                    evidence.operational = true;
                    evidence.causes.push("foreign_unavailable");
                }
                // The attempt is resolved, so its scheduling notes cannot be undone.
                reader.flush_scheduling()?;
                drop(timing);
                match written {
                    Written::Summary(summary_id, interface_digest) => {
                        (summary_id, Some(interface_digest))
                    }
                    Written::Existing(summary_id) => (summary_id, None),
                }
            }
        };
        let timing = crate::profiling::scope("unit_summaries.publish_unit.write_version");
        let previous_interface = match open {
            Some((open_summary, _)) if open_summary != summary_id => tx
                .query_row(
                    "SELECT coalesce(interface_digest,zeroblob(32)) FROM resolution_unit_summaries WHERE summary_id = ?1",
                    [open_summary],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()?,
            _ => None,
        };
        if let Some((open_summary, opened)) = open
            && open_summary != summary_id
        {
            end_open_version(&tx, snapshot, language, &unit.unit_key, opened)?;
            rows_written += 1;
        }
        if open.is_none_or(|(open_summary, _)| open_summary != summary_id) {
            if open.is_none() && language.lang() == "rust" {
                super::rust_placement_root_routes::revoke_from(&tx, snapshot)?;
            }
            tx.execute(
                INSERT_VERSION_SQL,
                params![
                    snapshot.workspace_id.as_str(),
                    language.lang(),
                    snapshot.generation.get(),
                    unit.unit_key.as_slice(),
                    snapshot.revision,
                    summary_id,
                    language.profile_digest().as_slice()
                ],
            )?;
            rows_written += 1;
        }
        drop(timing);
        let timing = crate::profiling::scope("unit_summaries.publish_unit.write_language_version");
        {
            #[cfg(any(test, debug_assertions, feature = "test-support"))]
            let _owner =
                super::sealed_families::Scope::new(&tx, super::sealed_families::Owner::UnitSummary);
            rows_written += language.write_language_version(&tx, snapshot, &unit, summary_id)?;
        }
        drop(timing);
        if let Some((content, context)) = &frontier_context_to_note {
            if cancellation.is_cancelled() {
                report.cancelled = true;
                return Ok(nothing);
            }
            let _timing = crate::profiling::scope("unit_summaries.publish_unit.attest");
            let complete: bool = tx.query_row(
                "SELECT complete FROM resolution_unit_summaries WHERE summary_id=?1",
                [summary_id],
                |row| row.get(0),
            )?;
            let blocking = if complete || verified_s1_summary == Some(summary_id) {
                None
            } else if let Some((reasons, evidence)) = &attempt_attestation {
                reasons.attestation_blocker(evidence)
            } else {
                Some("reusable_incomplete")
            };
            if let Some(reason) = blocking {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!("rust_unit_summaries.attestation_withheld reason={reason}")
                });
            }
            let is_attested = blocking.is_none();
            if let (Some(proof), Some(budget)) = (pending_frontier, *witness_budget) {
                published_identities = publish_pending_rust_frontier(
                    &tx,
                    snapshot,
                    &unit.unit_key,
                    summary_id,
                    content,
                    context,
                    proof,
                    budget,
                    is_attested,
                    cancellation,
                )?;
                attestation_written = is_attested;
            } else if is_attested {
                super::rust_frontier_evidence::attest(
                    &tx,
                    snapshot,
                    &unit.unit_key,
                    content,
                    context,
                    summary_id,
                )?;
                attestation_written = true;
            }
        }
        let timing = crate::profiling::scope("unit_summaries.publish_unit.commit");
        tx.commit()?;
        drop(timing);
        let held = transaction_started.elapsed();
        report.transaction_total += held;
        report.transaction_max = report.transaction_max.max(held);
        report.max_unit_rows = report.max_unit_rows.max(rows_written);
        output_moved = match (&previous_interface, open) {
            (Some(previous), Some(_)) => {
                let current: Vec<u8> = match &derived_interface {
                    Some(interface_digest) => interface_digest.to_vec(),
                    None => conn.query_row(
                        "SELECT coalesce(interface_digest,zeroblob(32)) FROM resolution_unit_summaries WHERE summary_id = ?1",
                        [summary_id],
                        |row| row.get(0),
                    )?,
                };
                *previous != current
            }
            (None, None) => true,
            _ => false,
        };
        (
            match derived_interface {
                Some(interface_digest) => UnitPublication::Derived {
                    rows_written,
                    output_changed: previous_interface
                        .is_some_and(|previous| previous.as_slice() != interface_digest.as_slice()),
                },
                None => UnitPublication::Rebound { rows_written },
            },
            summary_id,
        )
    };
    finish_frontier_publication(
        *witness_budget,
        snapshot,
        &unit.unit_key,
        frontier_context_to_note
            .as_ref()
            .map(|(content, _)| content),
        pending_frontier.is_some(),
        attestation_written,
    );
    let timing = crate::profiling::scope("unit_summaries.publish_unit.settle");
    conn.prepare_cached(SETTLE_UNIT_SQL)?.execute(params![
        unit_id,
        unit.unit_key.as_slice(),
        published_summary_id
    ])?;
    report.failed_unit_keys.retain(|key| key != &unit.unit_key);
    drop(timing);
    if let Some(key) = staged_owner {
        scheduler_updates.insert(key, true);
    }
    #[cfg(any(test, feature = "test-support"))]
    if attested.is_some()
        && let Some(budget) = witness_budget
    {
        budget
            .rust_s1_events
            .lock()
            .unwrap()
            .push(super::rust_crates::S1Event::Hit(unit.unit_key));
    }
    match publication {
        UnitPublication::Unchanged => report.unchanged += 1,
        UnitPublication::Rebound { rows_written } => {
            report.rebound_count += 1;
            report.rows_written += rows_written;
        }
        UnitPublication::Derived {
            rows_written,
            output_changed,
        } => {
            report.derived += 1;
            report.rows_written += rows_written;
            report.output_changes += usize::from(output_changed);
        }
    }
    if attestation_written
        && let (
            Some(published),
            Some(super::rust_unit_summaries::staged::PendingFrontier::Produced(proof)),
            Some(budget),
        ) = (published_identities, pending_frontier, *witness_budget)
    {
        let evidence = super::cache_budget::RustFrontierEvidence {
            raw_input: proof.raw_input,
            content_key: proof.content_key,
            reads: &proof.reads,
            witnesses: &proof.witnesses,
            identities: published.identities,
        };
        if let Err(cause) = budget.remember_rust_content_frontier(snapshot, unit.unit_key, evidence)
        {
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.frontier_retention_refused unit={:?} cause={cause:?}",
                    unit.unit_key
                )
            });
        }
    }
    if let (true, Some(budget), Some((content_key, context))) = (
        attestation_written,
        witness_budget,
        frontier_context_to_note,
    ) {
        // Cache attestation follows successful replay/publication. A failed
        // attempt must not certify its context for the next request.
        budget.note_rust_content_frontier_context(snapshot, &unit.unit_key, &content_key, context);
    }
    Ok(Published {
        republished: !matches!(publication, UnitPublication::Unchanged),
        output_moved,
        consumed_turn: true,
    })
}

fn finish_frontier_publication(
    budget: Option<&super::cache_budget::StoreCacheBudget>,
    snapshot: &WorkspaceSnapshotId,
    unit: &[u8; 32],
    content: Option<&super::rust_crates::derivation::TopologyDigest>,
    pending: bool,
    attestation_written: bool,
) {
    // A WAL reader may have restored the old proof after the pre-write eviction.
    if pending
        && !attestation_written
        && let (Some(budget), Some(content)) = (budget, content)
    {
        budget.forget_rust_content_frontier(snapshot, unit, content);
    }
}

struct PublishedFrontierIdentities {
    identities: Vec<(
        [u8; 32],
        Option<super::rust_crates::derivation::SummaryDigest>,
    )>,
    _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

#[expect(
    clippy::too_many_arguments,
    reason = "publication validates the selected unit, witness, proof, budget, and cancellation together"
)]
fn publish_pending_rust_frontier(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit: &[u8; 32],
    summary: i64,
    content: &super::rust_crates::derivation::TopologyDigest,
    context: &[u8; 32],
    proof: &super::rust_unit_summaries::staged::PendingFrontier,
    budget: &super::cache_budget::StoreCacheBudget,
    attested: bool,
    cancellation: &crate::CancellationToken,
) -> Result<Option<PublishedFrontierIdentities>> {
    use super::rust_unit_summaries::staged::PendingFrontier;
    budget.forget_rust_content_frontier(snapshot, unit, content);
    match proof {
        PendingFrontier::Produced(proof) => {
            if &proof.content_key != content {
                return Err(StoreError::stale_resolution(
                    "Rust frontier content moved before summary publication",
                ));
            }
            let identities = super::rust_frontier_evidence::publication_identities(
                conn,
                snapshot,
                &proof.reads,
                &budget.owner,
            )?;
            let identity_charge =
                brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                    &budget.owner,
                    brokk_bifrost_core::allocation_size::allocation_size(
                        identities.capacity()
                            * std::mem::size_of::<(
                                [u8; 32],
                                Option<super::rust_crates::derivation::SummaryDigest>,
                            )>(),
                    ),
                );
            let evidence = super::cache_budget::RustFrontierEvidence {
                raw_input: proof.raw_input,
                content_key: proof.content_key,
                reads: &proof.reads,
                witnesses: &proof.witnesses,
                identities,
            };
            let persisted = super::rust_frontier_evidence::persist(
                conn,
                snapshot,
                *unit,
                summary,
                context,
                attested,
                &evidence,
                budget,
                cancellation,
            )?;
            if persisted {
                return Ok(Some(PublishedFrontierIdentities {
                    identities: evidence.identities,
                    _charge: identity_charge,
                }));
            }
        }
        PendingFrontier::Global {
            raw_input,
            content_key,
            frontier_id,
            reads,
            candidate,
            ..
        } => {
            if content_key != content {
                return Err(StoreError::stale_resolution(
                    "Rust frontier content moved before summary publication",
                ));
            }
            let identities = super::rust_frontier_evidence::publication_identities(
                conn,
                snapshot,
                reads,
                &budget.owner,
            )?;
            let copied = if identities == candidate.metadata().identities {
                matches!(
                    super::rust_frontier_evidence::copy_global_frontier(
                        conn,
                        budget,
                        snapshot,
                        super::rust_crates::derivation::SelectedFrontier {
                            unit_key: *unit,
                            content_key: *content
                        },
                        raw_input,
                        *frontier_id,
                        candidate,
                        summary,
                        context,
                        attested,
                        cancellation
                    )?,
                    super::rust_frontier_evidence::GlobalFrontierCopy::Copied
                )
            } else {
                false
            };
            if !copied {
                // A missing, changed or damaged optional proof must not leave
                // a stale destination header available for later reuse.
                conn.execute("DELETE FROM rust_content_frontiers WHERE workspace_id=?1 AND generation=?2 AND consumer_unit=?3 AND content_key=?4",
                    params![snapshot.workspace_id.as_str(), snapshot.generation.0, unit.as_slice(), content.as_slice()])?;
            }
        }
    }
    Ok(None)
}

enum UnitPublication {
    Unchanged,
    Rebound {
        rows_written: usize,
    },
    Derived {
        rows_written: usize,
        output_changed: bool,
    },
}

struct ExistingSummary {
    summary_id: i64,
    /// See `summary_intact!`.
    intact: bool,
}

/// What a reuse decision is made against: the workspace revision and the
/// language's live-summary parameters.
#[doc(hidden)]
pub struct Selection<'a> {
    snapshot: &'a WorkspaceSnapshotId,
    lang: &'static str,
    profile: [u8; 32],
    producer_epoch: &'a str,
    derivation_identity: [u8; 32],
}

impl<'a> Selection<'a> {
    pub(super) fn of(
        snapshot: &'a WorkspaceSnapshotId,
        language: &dyn UnitSummaryLanguage,
        producer_epoch: &'a str,
    ) -> Self {
        Self {
            snapshot,
            lang: language.lang(),
            profile: language.profile_digest(),
            producer_epoch,
            derivation_identity: language.derivation_identity(),
        }
    }
}

/// Is a summary valid for reuse now? The one predicate for "this summary still
/// describes its inputs" (#11173 D9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SummaryValidity {
    Valid,
    Stale,
}

/// Is `summary_id` valid at `selection`? Today that is the consumed-set check:
/// every unit it recorded beyond its direct dependencies is settled and still at
/// the output digest it recorded, one batched query, O(the recorded set). A
/// summary that recorded none is valid.
///
/// The member-input half of the identity is already in the lookup digest:
/// Go and Python hash the selected member surfaces, and Rust hashes blob OIDs.
/// A candidate found by this selection's lookup therefore already matches the
/// selected inputs, and this check covers the consumed set beyond direct
/// dependencies.
pub(crate) fn summary_valid_now(
    conn: &Connection,
    summary_id: i64,
    selection: &Selection<'_>,
) -> Result<SummaryValidity> {
    let current: bool = conn.prepare_cached(CONSUMED_UNITS_CURRENT_SQL)?.query_row(
        params![
            selection.snapshot.workspace_id.as_str(),
            selection.lang,
            selection.snapshot.generation.get(),
            summary_id,
            selection.snapshot.revision,
            selection.producer_epoch,
            selection.derivation_identity,
            selection.profile.as_slice()
        ],
        |row| row.get(0),
    )?;
    Ok(if current {
        SummaryValidity::Valid
    } else {
        SummaryValidity::Stale
    })
}

/// A topology witness replay can discover a read absent from a reusable
/// candidate. Its key and read kinds must already be covered by that immutable
/// summary, even when all of its previously recorded units are still current.
pub(super) fn consumed_reads_cover(
    conn: &Connection,
    summary_id: i64,
    consumed: &[ConsumedUnit],
) -> Result<bool> {
    if consumed.is_empty() {
        return Ok(true);
    }
    let mut statement = conn.prepare_cached(
        "SELECT consumed_unit_key, consumed_interface_digest,
                read_reexport_hop, read_module_hop, read_endpoint, read_absence,
                read_closure_bindings, read_trait_endpoint
         FROM resolution_unit_summary_consumed_units WHERE summary_id=?1",
    )?;
    let recorded = statement
        .query_map([summary_id], |row| {
            let kinds = [
                ReadKind::ReexportHop,
                ReadKind::ModuleHop,
                ReadKind::Endpoint,
                ReadKind::Absence,
                ReadKind::ClosureBindings,
                ReadKind::TraitEndpoint,
            ]
            .into_iter()
            .enumerate()
            .filter_map(|(index, kind)| match row.get::<_, bool>(index + 2) {
                Ok(true) => Some(Ok(kind)),
                Ok(false) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()?;
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                (row.get::<_, Vec<u8>>(1)?, kinds),
            ))
        })?
        .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()?;
    Ok(consumed.iter().all(|read| {
        recorded
            .get(read.unit_key.as_slice())
            .is_some_and(|(digest, kinds)| {
                digest.as_slice() == read.interface_digest && read.kinds.is_subset(kinds)
            })
    }))
}

/// The summary to publish without deriving: the open one when it is still a
/// candidate for the lookup digest and its recorded consumed units are current
/// (the unit is unchanged), otherwise the newest other such candidate (the unit
/// is rebound to it). `None` means derive and write a new immutable summary. A
/// summary whose recorded consumed units moved is never changed in place:
/// version rows of older revisions keep pointing at it.
fn reusable_summary(
    conn: &Connection,
    selection: &Selection<'_>,
    lookup: &[u8; 32],
    open: Option<i64>,
) -> Result<Option<(i64, bool)>> {
    let current =
        |(summary_id, recorded): (i64, bool)| -> Result<Option<(i64, bool)>> {
            Ok((!recorded
                || summary_valid_now(conn, summary_id, selection)? == SummaryValidity::Valid)
                .then_some((summary_id, recorded)))
        };
    if let Some(open) = open {
        let candidate = conn
            .prepare_cached(OPEN_CANDIDATE_SQL)?
            .query_row(params![lookup.as_slice(), open], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        if let Some(open) = candidate.map(current).transpose()?.flatten() {
            return Ok(Some(open));
        }
    }
    let mut statement = conn.prepare_cached(OTHER_CANDIDATES_SQL)?;
    let mut candidates = statement.query(params![lookup.as_slice(), open])?;
    while let Some(row) = candidates.next()? {
        if let Some(found) = current((row.get(0)?, row.get(1)?))? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

fn find_summary(
    conn: &Connection,
    digest: &[u8; 32],
    other_than: i64,
) -> Result<Option<ExistingSummary>> {
    Ok(conn
        .prepare_cached(FIND_SUMMARY_SQL)?
        .query_row(params![digest.as_slice(), other_than], |row| {
            Ok(ExistingSummary {
                summary_id: row.get(0)?,
                intact: row.get(1)?,
            })
        })
        .optional()?)
}

fn open_version(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    unit_key: &[u8; 32],
) -> Result<Option<(i64, i64)>> {
    Ok(conn
        .prepare_cached(OPEN_VERSION_SQL)?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                language.lang(),
                snapshot.generation.get(),
                unit_key.as_slice(),
                language.profile_digest().as_slice()
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?)
}

pub(super) fn end_open_version(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    unit_key: &[u8; 32],
    opened: i64,
) -> Result<()> {
    if language.lang() == "rust" {
        super::rust_placement_root_routes::revoke_from(conn, snapshot)?;
    }
    let changed = match opened.cmp(&snapshot.revision) {
        std::cmp::Ordering::Less => conn.execute(
            CLOSE_VERSION_SQL,
            params![
                snapshot.workspace_id.as_str(),
                language.lang(),
                snapshot.generation.get(),
                unit_key.as_slice(),
                snapshot.revision,
                language.profile_digest().as_slice()
            ],
        )?,
        std::cmp::Ordering::Equal => conn.execute(
            WITHDRAW_VERSION_SQL,
            params![
                snapshot.workspace_id.as_str(),
                language.lang(),
                snapshot.generation.get(),
                unit_key.as_slice(),
                snapshot.revision,
                language.profile_digest().as_slice()
            ],
        )?,
        std::cmp::Ordering::Greater => {
            return Err(StoreError::new(format!(
                "{} unit summary reconcile at revision {} of workspace {} generation {} found \
                 unit {} open since the later revision {opened}",
                language.lang(),
                snapshot.revision,
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                lower_hex_string(unit_key)
            )));
        }
    };
    assert_eq!(
        changed,
        1,
        "unit {} must have exactly one open version row",
        lower_hex_string(unit_key)
    );
    Ok(())
}

fn close_unsettled(
    conn: &mut Connection,
    snapshot: &WorkspaceSnapshotId,
    fence: SummaryWriteFence,
    language: &dyn UnitSummaryLanguage,
    cancellation: &CancellationToken,
    report: &mut UnitSummaryReconciliation,
) -> Result<bool> {
    let preserve_on_cancel = !language.retire_unsettled_on_cancel();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if preserve_on_cancel && cancellation.is_cancelled() {
        return Ok(false);
    }
    fence.require_current(&tx, snapshot)?;
    let retirements = retire_unsettled(&tx, snapshot, language, report)?;
    if preserve_on_cancel && cancellation.is_cancelled() {
        return Ok(false);
    }
    tx.commit()?;
    retirements.record(report);
    Ok(true)
}

pub(super) struct SummaryRetirements {
    count: usize,
    touched: Vec<RetiredSummary>,
    pub(super) retired_versions: std::collections::BTreeSet<([u8; 32], i64, i64)>,
}

struct RetiredSummary {
    key: [u8; 32],
    output_digest: Vec<u8>,
    interface_digest: Option<Vec<u8>>,
}

impl SummaryRetirements {
    /// Only committed retirements count in the report.
    pub(super) fn record(self, report: &mut UnitSummaryReconciliation) {
        report.closed_versions += self.count;
        for RetiredSummary {
            key,
            output_digest,
            interface_digest,
        } in self.touched
        {
            assert!(report.touched.insert(key, Some(output_digest)).is_none());
            assert!(
                report
                    .interface_touched
                    .insert(key, interface_digest)
                    .is_none()
            );
        }
    }
}

/// Retire the unsettled summary versions within the caller's transaction.
/// Unbound content-addressed headers remain reusable until periodic GC.
pub(super) fn retire_unsettled(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    report: &UnitSummaryReconciliation,
) -> Result<SummaryRetirements> {
    let later: bool = tx.query_row(
        LATER_OPEN_VERSION_SQL,
        params![
            snapshot.workspace_id.as_str(),
            language.lang(),
            snapshot.generation.get(),
            snapshot.revision,
            language.profile_digest().as_slice()
        ],
        |row| row.get(0),
    )?;
    if later {
        return Err(StoreError::new(format!(
            "{} unit summary reconcile at revision {} of workspace {} generation {} found a \
             version open since a later revision",
            language.lang(),
            snapshot.revision,
            snapshot.workspace_id.as_str(),
            snapshot.generation.get()
        )));
    }
    // The closing statements return the versions they end, so the report
    // learns which units closed without another pass over the live versions.
    // Stage report updates until commit succeeds so a cancelled rollback leaves
    // both the store and report untouched.
    let mut closed_versions = 0_usize;
    let mut newly_touched = Vec::new();
    let mut seen_newly_touched = std::collections::HashSet::new();
    let mut retired_versions = std::collections::BTreeSet::new();
    for statement in [WITHDRAW_UNSETTLED_SQL, CLOSE_UNSETTLED_SQL] {
        let ended = tx
            .prepare_cached(statement)?
            .query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    language.lang(),
                    snapshot.generation.get(),
                    snapshot.revision,
                    language.profile_digest().as_slice()
                ],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        closed_versions += ended.len();
        for (key, summary_id, valid_from) in ended {
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| StoreError::corrupt("invalid unit key"))?;
            retired_versions.insert((key, valid_from, summary_id));
            if !report.touched.contains_key(&key) && seen_newly_touched.insert(key) {
                let (output_digest, interface_digest) = summary_digests(tx, summary_id)?;
                newly_touched.push(RetiredSummary {
                    key,
                    output_digest,
                    interface_digest,
                });
            }
        }
    }
    if language.lang() == "rust" && closed_versions > 0 {
        super::rust_placement_root_routes::revoke_from(tx, snapshot)?;
    }
    Ok(SummaryRetirements {
        count: closed_versions,
        touched: newly_touched,
        retired_versions,
    })
}

/// Resolve each consumed unit to its live summary's output digest. A workspace
/// dependency counts only when this pass already settled it: a live row from an
/// earlier revision has not been checked against this revision's inputs.
fn consume_dependencies(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    producer_epoch: &str,
    unit: &UnitInputs,
) -> Result<Vec<ConsumedDependency>> {
    let mut sorted: Vec<&UnitDependency> = unit.dependencies.iter().collect();
    sorted.sort_by_key(|dependency| dependency.unit_key);
    assert!(
        sorted
            .windows(2)
            .all(|pair| pair[0].unit_key != pair[1].unit_key),
        "unit {} lists a dependency twice: {:?}",
        unit.label,
        unit.dependencies
            .iter()
            .map(|dependency| dependency.label.as_str())
            .collect::<Vec<_>>()
    );
    let mut consumed = Vec::with_capacity(sorted.len());
    for (ordinal, dependency) in sorted.into_iter().enumerate() {
        let live = match dependency.unit_id {
            Some(_) => consume_unit(
                conn,
                snapshot,
                language,
                producer_epoch,
                &dependency.unit_key,
            )?,
            None => None,
        };
        let (digest, available) = match (live, dependency.external_digest) {
            (Some((_, output)), _) => (output, true),
            (None, Some(external)) => (external, true),
            (None, None) => (unavailable_digest(&dependency.unit_key), false),
        };
        consumed.push(ConsumedDependency {
            ordinal,
            unit_key: dependency.unit_key,
            label: dependency.label.clone(),
            consumed_interface_digest: digest,
            boundary: dependency.boundary,
            available,
        });
    }
    Ok(consumed)
}

/// The consumed digest of a read of a unit that had no live summary. All zero:
/// the validity statement recognizes it, and no output digest is a hash of zero.
const ABSENT_DIGEST: [u8; 32] = [0; 32];

pub(super) fn unavailable_digest(unit_key: &[u8; 32]) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-unit-summary-unavailable:v1");
    hash.field("unit", unit_key);
    hash.finish()
}

fn digest_from_row(value: Vec<u8>) -> Result<[u8; 32]> {
    value
        .try_into()
        .map_err(|value: Vec<u8>| StoreError::corrupt(format!("digest is {} bytes", value.len())))
}

/// Single member-input authority for summary keys and coverage checks.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MemberInput {
    Surface([u8; 32]),
    NoFactsOid(String),
}

pub(crate) fn member_input_for_derivation(
    conn: &Connection,
    language: &str,
    blob_id: i64,
    blob_oid: &str,
) -> Result<MemberInput> {
    if let Some(input) = member_input_selected(conn, language, blob_id, blob_oid)? {
        return Ok(input);
    }
    Ok(match member_surface_fingerprint(conn, language, blob_id)? {
        Some(fingerprint) => MemberInput::Surface(fingerprint),
        None => {
            let has_manifest: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM source_fact_manifests WHERE blob_id=?1)",
                [blob_id],
                |row| row.get(0),
            )?;
            if has_manifest {
                return Err(StoreError::missing_required_source_facts(format!(
                    "source facts for blob {blob_id} are not admitted for surface derivation"
                )));
            }
            MemberInput::NoFactsOid(blob_oid.to_owned())
        }
    })
}

/// Read the current list without publishing a missing set; missing admitted sets fail closed.
pub(crate) fn member_input_selected(
    conn: &Connection,
    language: &str,
    blob_id: i64,
    blob_oid: &str,
) -> Result<Option<MemberInput>> {
    use super::surface_relations::{GO_RELATIONS, PYTHON_RELATIONS, RUST_RELATIONS, list_digest};
    let relations = match language {
        "go" => GO_RELATIONS,
        "python" => PYTHON_RELATIONS,
        "rust" => RUST_RELATIONS,
        _ => unreachable!("only converted unit languages read surface inputs"),
    };
    let fingerprint = super::surface_relations::admitted_surface_fingerprint(
        conn,
        blob_id,
        &list_digest(relations),
    )?;
    if let Some(fingerprint) = fingerprint {
        return Ok(Some(MemberInput::Surface(digest_from_row(fingerprint)?)));
    }
    let has_manifest: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM source_fact_manifests WHERE blob_id=?1)",
        [blob_id],
        |row| row.get(0),
    )?;
    Ok((!has_manifest).then(|| MemberInput::NoFactsOid(blob_oid.to_owned())))
}

fn hash_member_input(hash: &mut CanonicalHasher, input: &MemberInput) {
    match input {
        MemberInput::Surface(fingerprint) => hash.field("member-surface", fingerprint),
        MemberInput::NoFactsOid(oid) => hash.field("member-no-facts-oid", oid.as_bytes()),
    }
}

/// Read one selected member's current-list fingerprint, publishing only a missing set.
pub(super) fn member_surface_fingerprint(
    conn: &Connection,
    language: &str,
    blob_id: i64,
) -> Result<Option<[u8; 32]>> {
    use super::surface_relations::{
        GO_RELATIONS, PYTHON_RELATIONS, RUST_RELATIONS, ensure_surface_set_tx, list_digest,
    };
    let relations = match language {
        "go" => GO_RELATIONS,
        "python" => PYTHON_RELATIONS,
        "rust" => RUST_RELATIONS,
        _ => unreachable!("only converted unit languages read surface inputs"),
    };
    let fingerprint = super::surface_relations::admitted_surface_fingerprint(
        conn,
        blob_id,
        &list_digest(relations),
    )?;
    if let Some(fingerprint) = fingerprint {
        return Ok(Some(digest_from_row(fingerprint)?));
    }
    if !conn.is_autocommit() {
        // The set publishes in its own transaction. Retry the turn, whose inputs
        // are read outside the caller's transaction.
        return Err(StoreError::stale_resolution(format!(
            "surface set for {language} blob {blob_id} is missing inside a transaction"
        )));
    }
    let mut _rust_write = None;
    let tx = conn.unchecked_transaction()?;
    if language == "rust" {
        _rust_write = super::surface_relations::guard_rust_surface_write(&tx, blob_id, None)?;
    }
    let (fingerprint, _) = ensure_surface_set_tx(&tx, blob_id)?;
    tx.commit()?;
    Ok(fingerprint)
}

/// Each member's consumed input, read once so the key and the member rows record
/// the same value. Rust keeps its OID recipe and records none.
pub(super) fn member_inputs(
    conn: &Connection,
    language: &dyn UnitSummaryLanguage,
    unit: &UnitInputs,
    cancellation: &CancellationToken,
) -> Result<Vec<MemberInput>> {
    if !matches!(language.lang(), "go" | "python") {
        return Ok(Vec::new());
    }
    use super::surface_relations::{GO_RELATIONS, PYTHON_RELATIONS, list_digest};
    let relations = if language.lang() == "go" {
        GO_RELATIONS
    } else {
        PYTHON_RELATIONS
    };
    let mut result = Vec::with_capacity(unit.members.len());
    for chunk in unit.members.chunks(256) {
        super::source_facts::check_cancelled(cancellation)?;
        let ids: Vec<_> = chunk.iter().map(|member| member.blob_id).collect();
        let fingerprints = super::surface_relations::admitted_surface_fingerprints(
            conn,
            &ids,
            &list_digest(relations),
        )?;
        for member in chunk {
            super::source_facts::check_cancelled(cancellation)?;
            result.push(match fingerprints.get(&member.blob_id) {
                Some(fingerprint) => MemberInput::Surface(digest_from_row(fingerprint.clone())?),
                None => member_input_for_derivation(
                    conn,
                    language.lang(),
                    member.blob_id,
                    &member.blob_oid,
                )?,
            });
        }
    }
    Ok(result)
}

/// The lookup digest, the first phase of a summary's identity: the unit's own
/// inputs and its direct dependencies' output digests. It is known before any
/// derivation, so it finds the candidates; it is not unique, because summaries
/// that read different foreign units under equal own inputs share it. An unmoved
/// output digest of a dependency leaves its dependents' lookup digests unmoved.
pub(super) fn lookup_digest(
    language: &dyn UnitSummaryLanguage,
    snapshot: &WorkspaceSnapshotId,
    producer_epoch: &str,
    unit: &UnitInputs,
    inputs: &[MemberInput],
    dependencies: &[ConsumedDependency],
) -> Result<[u8; 32]> {
    // Rust members keep hashing their OIDs until its M3 row conversion; its
    // input files already hash by surface value, so it moved to v3 with them.
    let surfaced = matches!(language.lang(), "go" | "python");
    assert!(
        language.lang() == "rust" || unit.input_files.is_empty(),
        "only Rust declares input files"
    );
    let mut hash = CanonicalHasher::new(b"bifrost-unit-summary:v3");
    hash.field("lang", language.lang().as_bytes());
    hash.field("unit-kind", language.unit_kind().as_bytes());
    hash.field("derivation-version", &language.derivation_identity());
    hash.field("producer-epoch", producer_epoch.as_bytes());
    hash.field("generation", &snapshot.generation.get().to_be_bytes());
    hash.field("unit", &unit.unit_key);
    assert_eq!(
        inputs.len(),
        if surfaced { unit.members.len() } else { 0 },
        "a surfaced unit hashes one input per member"
    );
    for (ordinal, member) in unit.members.iter().enumerate() {
        hash.field("member-path", member.rel_path.as_bytes());
        hash.field("member-role", member.source_role.as_bytes());
        if surfaced {
            hash_member_input(&mut hash, &inputs[ordinal]);
        } else {
            hash.field("member-oid", member.blob_oid.as_bytes());
        }
    }
    let mut reads: Vec<&UnitRead> = unit.reads.iter().collect();
    reads.sort_by_key(|read| read.key_digest);
    for read in reads {
        hash.field("read-kind", read.kind.as_bytes());
        hash.field("read-key", &read.key_digest);
        hash.field("read-digest", &read.digest);
    }
    for dependency in dependencies {
        hash.field("dependency", &dependency.unit_key);
        hash.field("dependency-digest", &dependency.consumed_interface_digest);
        hash.field("dependency-boundary", dependency.boundary.as_bytes());
    }
    // The declared input files, in `input_ordinal` order. Exactly one tagged
    // value field follows each path, so the three cases cannot collide.
    assert!(
        unit.input_files
            .windows(2)
            .all(|pair| (pair[0].role.as_str(), &pair[0].rel_path)
                < (pair[1].role.as_str(), &pair[1].rel_path)),
        "declared inputs must be sorted and unique by role and path"
    );
    for file in &unit.input_files {
        hash.field("input-role", file.role.as_str().as_bytes());
        hash.field("input-path", file.rel_path.as_bytes());
        match &file.value {
            InputFileValue::Fingerprint(fingerprint) => {
                hash.field("input-fingerprint", fingerprint)
            }
            InputFileValue::NoFactsOid(oid) => hash.field("input-no-facts-oid", oid.as_bytes()),
            InputFileValue::Absent => hash.field("input-absent", &[]),
        }
    }
    hash_summary_relations(unit, &mut hash);
    Ok(hash.finish())
}

/// The stored, unique identity digest, the second phase: the lookup digest and
/// the consumed set the derivation recorded, in unit key order. It is computed
/// once, at write time, from the recorded set and never recomputed, so two
/// derivations with an equal lookup digest and an equal set write byte-identical
/// digests, and the unique constraint can collide only on equal content.
fn summary_digest(lookup: &[u8; 32], consumed: &[ConsumedUnit]) -> [u8; 32] {
    debug_assert!(
        consumed
            .windows(2)
            .all(|pair| pair[0].unit_key < pair[1].unit_key)
    );
    let mut hash = CanonicalHasher::new(b"bifrost-unit-summary-identity:v1");
    hash.field("lookup", lookup);
    for unit in consumed {
        hash.field("consumed-unit", &unit.unit_key);
        hash.field("consumed-output", &unit.interface_digest);
    }
    hash.finish()
}

/// The digest of what a dependent can see of a unit: its exports (identity,
/// namespace, visibility, origin and alias target), whether it is complete, and the
/// `conflicting_names` gaps (two declarations of one name). It leaves out
/// declaration blob ids, sites and keys, and dependency ordinals, which name
/// where a declaration lives or a dependency sits rather than what the unit exports.
/// It leaves out authored imports unless a language publishes their edges to
/// dependent readers through its output supplement (Rust route provenance).
/// Every relation a dependent reads belongs in that language output. An edit that
/// keeps the surface keeps this digest and stops at the unit's dependents.
/// Readers never copy coordinates out of a summary, so an equal digest cannot
/// leave a stale coordinate behind.
fn output_digest(
    unit: &UnitInputs,
    dependencies: &[ConsumedDependency],
    outputs: &UnitOutputs,
) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-unit-summary-output-content:v1");
    hash.field("complete", &[u8::from(outputs.complete)]);
    let mut exports: Vec<_> = outputs
        .exports
        .iter()
        .map(|export| {
            let alias_dependency_key = export.alias_dependency_ordinal.map(|ordinal| {
                dependencies
                    .iter()
                    .find(|dependency| dependency.ordinal == ordinal)
                    .unwrap_or_else(|| {
                        panic!(
                            "export identity {} references dependency ordinal {ordinal}; consumed dependencies: {:?}",
                            export.identity_id,
                            dependencies
                                .iter()
                                .map(|dependency| (dependency.ordinal, dependency.unit_key))
                                .collect::<Vec<_>>()
                        )
                    })
                    .unit_key
            });
            (
                export.identity_digest,
                export.namespace.as_str(),
                export.visibility,
                export.origin,
                alias_dependency_key,
                export.alias_identity_digest,
            )
        })
        .collect();
    exports.sort_unstable();
    exports.dedup();
    for (identity, namespace, visibility, origin, alias_dependency_key, alias_identity) in exports {
        hash.field("export-identity", &identity);
        hash.field("export-namespace", namespace.as_bytes());
        hash.field("export-visibility", visibility.as_bytes());
        hash.field("export-origin", origin.as_bytes());
        match alias_dependency_key {
            Some(key) => {
                hash.field("export-alias-dependency-present", &[1]);
                hash.field("export-alias-dependency-key", &key);
            }
            None => hash.field("export-alias-dependency-present", &[0]),
        }
        match alias_identity {
            Some(identity) => {
                hash.field("export-alias-identity-present", &[1]);
                hash.field("export-alias-identity", &identity);
            }
            None => hash.field("export-alias-identity-present", &[0]),
        }
    }
    let mut conflicts: Vec<_> = outputs
        .gaps
        .iter()
        .filter(|gap| gap.kind == "conflicting_names")
        .map(|gap| gap.subject.as_str())
        .collect();
    conflicts.sort_unstable();
    conflicts.dedup();
    for subject in conflicts {
        hash.field("conflicting-subject", subject.as_bytes());
    }
    if let Some(digest) = outputs.public_surface_digest {
        hash.field("language-public-surface:v1", &digest);
    }
    hash_summary_containers(unit, &mut hash);
    for placement in &unit.placements {
        hash.field("placement-container", placement.container_path.as_bytes());
        hash.field(
            "placement-member",
            &(placement.member_ordinal as u64).to_be_bytes(),
        );
    }
    hash_summary_dependency_names(unit, &mut hash);
    hash.finish()
}

fn hash_summary_relations(unit: &UnitInputs, hash: &mut CanonicalHasher) {
    // The input digest retains dense scope invalidation while Rust child rows
    // still depend on the derived-from layout. The output digest does not.
    hash_summary_containers(unit, hash);
    for placement in &unit.placements {
        hash.field("placement-container", placement.container_path.as_bytes());
        hash.field(
            "placement-member",
            &(placement.member_ordinal as u64).to_be_bytes(),
        );
        if let Some(scope) = placement.scope_ordinal {
            hash.field("placement-scope", &scope.value().to_be_bytes());
        }
    }
    hash_summary_dependency_names(unit, hash);
}

fn hash_summary_containers(unit: &UnitInputs, hash: &mut CanonicalHasher) {
    for container in &unit.containers {
        hash.field("container", container.path.as_bytes());
        hash.field(
            "parent-container",
            container.parent_path.as_deref().unwrap_or("").as_bytes(),
        );
    }
}

fn hash_summary_dependency_names(unit: &UnitInputs, hash: &mut CanonicalHasher) {
    for binding in &unit.dependency_names {
        hash.field("dependency-role", binding.role.as_bytes());
        hash.field("dependency-name", binding.name.as_bytes());
        if let Some(key) = binding.unit_key {
            hash.field("named-dependency", &key);
        }
    }
}

const EXPORT_INSERT_SQL: &str = "
WITH
 staged AS (SELECT value->>0 identity_id,value->>1 namespace,value->>2 visibility,
 value->>3 origin,value->>4 dependency,value->>5 alias_identity,value->>6 blob,
 value->>7 site,value->>8 declaration,value->>9 member FROM json_each(?2)),
 translated AS (
 SELECT s.*,CASE WHEN member IS NULL THEN 'foreign' ELSE 'own' END target_kind,
 CASE WHEN member IS NULL THEN NULL WHEN site->>'$.Surface' IS NOT NULL THEN site->>'$.Surface' ELSE coalesce((SELECT ids.surface_ordinal FROM main.surface_sets sets JOIN main.surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=0 AND ids.dense_id=s.site->>'$.Dense' WHERE sets.blob_id=s.blob AND sets.list_digest=?3),-1) END site_surface,
 CASE WHEN member IS NULL THEN NULL WHEN declaration->>'$.Surface' IS NOT NULL THEN declaration->>'$.Surface' ELSE coalesce((SELECT ids.surface_ordinal FROM main.surface_sets sets JOIN main.surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=1 AND ids.dense_id=s.declaration->>'$.Dense' WHERE sets.blob_id=s.blob AND sets.list_digest=?3),-1) END declaration_surface,
 dep.dependency_unit_key
 FROM staged s
 LEFT JOIN resolution_unit_summary_dependencies dep ON dep.summary_id=?1 AND dep.dependency_ordinal=s.dependency)
INSERT INTO resolution_unit_summary_exports(summary_id,identity_id,namespace,visibility,origin,alias_dependency_ordinal,alias_identity_id,target_kind,declaration_member_ordinal,site_surface_ordinal,declaration_surface_ordinal,export_rank)
SELECT ?1,identity_id,namespace,visibility,origin,dependency,alias_identity,target_kind,member,site_surface,declaration_surface,
 row_number() OVER (PARTITION BY identity_id,namespace ORDER BY target_kind='foreign',member,site_surface,dependency_unit_key,alias_identity)-1
FROM translated RETURNING identity_id,namespace,target_kind";

/// What writing one derived summary produced.
enum Written {
    /// A new summary, sealed, and its interface digest.
    Summary(i64, [u8; 32]),
    /// A summary with the identity this derivation arrived at was already intact:
    /// the derivation read exactly the units it had read, at the outputs it had
    /// seen.
    Existing(i64),
}

enum Attempt {
    /// A sealed summary and the interface digest consumed by dependents.
    Sealed(i64, [u8; 32]),
    /// The final identity digest belongs to another summary.
    Duplicate(ExistingSummary),
}

/// The identity digest a header carries until the language rows have been
/// written and the derivation's whole consumed set is known. It is never
/// committed: sealing replaces it, and a rolled-back attempt leaves nothing.
fn building_digest(lookup: &[u8; 32]) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-unit-summary-building:v1");
    hash.field("lookup", lookup);
    hash.finish()
}

/// Write one summary's header and children, seal it, and give it its identity:
/// the lookup digest and the consumed set the derivation and the language rows
/// recorded. Reads of other units happen in both phases, so the unique digest
/// is final only here. When another summary already has it, this attempt is
/// undone and that summary is reused if it is intact; a summary whose
/// blob-referencing children were lost is rebuilt in place, so version rows that
/// point at it stay valid.
#[allow(clippy::too_many_arguments)]
fn write_summary(
    tx: &Connection,
    language: &dyn UnitSummaryLanguage,
    snapshot: &WorkspaceSnapshotId,
    producer_epoch: &str,
    lookup: &[u8; 32],
    unit: &UnitInputs,
    inputs: &[MemberInput],
    dependencies: &[ConsumedDependency],
    reader: &mut ForeignReader<'_>,
    outputs: &UnitOutputs,
    output_digest: &[u8; 32],
    rows_written: &mut usize,
    budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
    shared_rust_write: &mut Vec<super::writer::RustResolutionWriteGuard>,
) -> Result<Written> {
    let rows_before = *rows_written;
    tx.execute_batch("SAVEPOINT unit_summary_attempt")?;
    let attempt = match write_summary_attempt(
        tx,
        language,
        snapshot,
        producer_epoch,
        lookup,
        None,
        unit,
        inputs,
        dependencies,
        reader,
        outputs,
        output_digest,
        rows_written,
        budget,
        shared_rust_write,
    ) {
        Ok(attempt) => attempt,
        Err(error) => {
            let _ =
                tx.execute_batch("ROLLBACK TO unit_summary_attempt; RELEASE unit_summary_attempt");
            *rows_written = rows_before;
            return Err(error);
        }
    };
    match attempt {
        Attempt::Sealed(summary_id, interface_digest) => {
            tx.execute_batch("RELEASE unit_summary_attempt")?;
            Ok(Written::Summary(summary_id, interface_digest))
        }
        Attempt::Duplicate(existing) => {
            tx.execute_batch("ROLLBACK TO unit_summary_attempt; RELEASE unit_summary_attempt")?;
            *rows_written = rows_before;
            if existing.intact && consumed_reads_cover(tx, existing.summary_id, &reader.consumed())?
            {
                return Ok(Written::Existing(existing.summary_id));
            }
            match write_summary_attempt(
                tx,
                language,
                snapshot,
                producer_epoch,
                lookup,
                Some(existing.summary_id),
                unit,
                inputs,
                dependencies,
                reader,
                outputs,
                output_digest,
                rows_written,
                budget,
                shared_rust_write,
            )? {
                Attempt::Sealed(summary_id, interface_digest) => {
                    Ok(Written::Summary(summary_id, interface_digest))
                }
                Attempt::Duplicate(other) => panic!(
                    "{}: rebuilding summary {} reached the identity of summary {}",
                    unit.label, existing.summary_id, other.summary_id
                ),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_summary_attempt(
    tx: &Connection,
    language: &dyn UnitSummaryLanguage,
    snapshot: &WorkspaceSnapshotId,
    producer_epoch: &str,
    lookup: &[u8; 32],
    replace: Option<i64>,
    unit: &UnitInputs,
    inputs: &[MemberInput],
    dependencies: &[ConsumedDependency],
    reader: &mut ForeignReader<'_>,
    outputs: &UnitOutputs,
    output_digest: &[u8; 32],
    rows_written: &mut usize,
    budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
    shared_rust_write: &mut Vec<super::writer::RustResolutionWriteGuard>,
) -> Result<Attempt> {
    let _owner = super::sealed_families::Scope::new(tx, super::sealed_families::Owner::UnitSummary);
    let summary_id = match replace {
        Some(summary_id) => {
            if super::candidate_isolation::writer_has_active_candidate(tx) {
                return Err(StoreError::new(
                    "shared summary repair requires exclusive workspace recovery",
                ));
            }
            if language.lang() == "rust"
                && let Some(epochs) = super::writer::rust_resolution_epoch_for_connection(tx)
            {
                shared_rust_write.push(epochs.enter_global());
            }
            if tx.prepare_cached(
                    "UPDATE resolution_unit_summaries SET publication_state = 'building',
                            output_digest = NULL, member_count = 0, export_count = 0, import_count = 0
                     WHERE summary_id = ?1
                       AND NOT EXISTS(SELECT 1 FROM pending_candidate_revisions)",
                )?.execute([summary_id])? != 1
            {
                return Err(StoreError::new(
                    "shared summary repair requires exclusive workspace recovery",
                ));
            }
            tx.execute(
                "DELETE FROM resolution_unit_summary_dependency_names WHERE summary_id=?1",
                [summary_id],
            )?;
            tx.execute(
                "DELETE FROM resolution_unit_summary_containers WHERE summary_id=?1",
                [summary_id],
            )?;
            for table in [
                "resolution_unit_summary_imports",
                "resolution_unit_summary_exports",
                "resolution_unit_summary_gaps",
                "resolution_unit_summary_reads",
                "resolution_unit_summary_consumed_units",
                "resolution_unit_summary_dependencies",
                "resolution_unit_summary_members",
            ] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE summary_id = ?1"),
                    [summary_id],
                )?;
            }
            summary_id
        }
        None => {
            tx.prepare_cached(
                "INSERT INTO resolution_unit_summaries(lang, unit_kind, unit_key, summary_digest,
                        lookup_digest, producer_epoch, derivation_identity, complete, publication_state)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 'building')",
            )?
            .execute(params![
                language.lang(),
                language.unit_kind(),
                unit.unit_key.as_slice(),
                building_digest(lookup).as_slice(),
                lookup.as_slice(),
                producer_epoch,
                language.derivation_identity()
            ])?;
            tx.last_insert_rowid()
        }
    };
    *rows_written += 1;
    let members: Vec<_> = unit
        .members
        .iter()
        .enumerate()
        .map(|(ordinal, m)| {
            // Rust alone retains the derived-from blob until M3. Go/Python
            // summaries bind current facts through member paths and re-key on
            // repair; they are reusable across blobs and bypass blob withdrawal.
            let blob = match language.lang() {
                "rust" => Some(m.blob_id),
                "go" | "python" => None,
                other => unreachable!("unsupported unit summary language: {other}"),
            };
            assert_eq!(blob.is_some(), language.lang() == "rust");
            // The recorded input is the value the key hashed; liveness compares
            // it with the selected blob's current input.
            let (fingerprint, no_facts_oid) = match inputs.get(ordinal) {
                Some(MemberInput::Surface(fingerprint)) => {
                    (Some(lower_hex_string(fingerprint)), None)
                }
                Some(MemberInput::NoFactsOid(oid)) => (None, Some(oid.as_str())),
                None => (None, None),
            };
            serde_json::json!([
                ordinal,
                blob,
                m.rel_path,
                m.source_role,
                fingerprint,
                no_facts_oid
            ])
        })
        .collect();
    tx.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role,member_surface_fingerprint,member_no_facts_oid) SELECT ?1,value->>0,value->>1,value->>2,value->>3,unhex(value->>4),value->>5 FROM json_each(?2)", params![summary_id,serde_json::to_string(&members).expect("members serialize")])?;
    let provenance: std::collections::HashMap<_, _> = unit
        .dependencies
        .iter()
        .map(|d| (d.unit_key, d.provenance.as_deref()))
        .collect();
    let deps: Vec<_> = dependencies
        .iter()
        .map(|d| {
            serde_json::json!([
                d.ordinal,
                lower_hex_string(&d.unit_key),
                lower_hex_string(&d.consumed_interface_digest),
                d.boundary,
                provenance[&d.unit_key]
            ])
        })
        .collect();
    tx.execute("INSERT INTO resolution_unit_summary_dependencies SELECT ?1,value->>0,unhex(value->>1),unhex(value->>2),value->>3,value->>4 FROM json_each(?2)",params![summary_id,serde_json::to_string(&deps).expect("dependencies serialize")])?;
    let mut reads: Vec<_> = unit.reads.iter().collect();
    reads.sort_by_key(|r| r.key_digest);
    let reads: Vec<_> = reads
        .iter()
        .enumerate()
        .map(|(ordinal, r)| {
            serde_json::json!([
                ordinal,
                r.kind,
                lower_hex_string(&r.key_digest),
                lower_hex_string(&r.digest)
            ])
        })
        .collect();
    tx.execute("INSERT INTO resolution_unit_summary_reads SELECT ?1,value->>0,value->>1,unhex(value->>2),unhex(value->>3) FROM json_each(?2)",params![summary_id,serde_json::to_string(&reads).expect("reads serialize")])?;
    let exports: Vec<_> = outputs
        .exports
        .iter()
        .map(|e| {
            let (blob, site, semantic_key, member) = match &e.target {
                UnitExportTarget::Own {
                    blob,
                    site,
                    semantic_key,
                } => {
                    site.assert_language(language.lang());
                    semantic_key.assert_language(language.lang());
                    let member = unit.members.iter().position(|m| m.blob_id == *blob);
                    // Rust may report an unplaced declaration. Preserve its
                    // existing fallible publication path; do not abort the
                    // writer before the row contract can refuse that export.
                    assert!(
                        member.is_some() || language.lang() == "rust",
                        "a non-Rust own export has a declaring member"
                    );
                    (Some(*blob), Some(*site), Some(*semantic_key), member)
                }
                UnitExportTarget::Foreign { .. } => {
                    assert_eq!(
                        language.lang(),
                        "rust",
                        "only Rust publishes foreign exports"
                    );
                    (None, None, None, None)
                }
            };
            serde_json::json!([
                e.identity_id,
                e.namespace,
                e.visibility,
                e.origin,
                e.alias_dependency_ordinal,
                e.alias_identity_id,
                blob,
                site,
                semantic_key,
                member
            ])
        })
        .collect();
    let mut statement = tx.prepare_cached(EXPORT_INSERT_SQL)?;
    let mut translated = statement.query(params![
        summary_id,
        serde_json::to_string(&exports).expect("export rows serialize"),
        super::surface_relations::surface_list_digest(language.lang())
    ])?;
    let identities: std::collections::HashMap<_, _> = outputs
        .exports
        .iter()
        .map(|e| (e.identity_id, e.identity_digest))
        .collect();
    let mut targets = Vec::new();
    while let Some(row) = translated.next()? {
        let identity: i64 = row.get(0)?;
        targets.push((
            identities[&identity],
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ));
    }
    targets.sort_unstable();
    let imports: Vec<_> = outputs
        .imports
        .iter()
        .map(|i| {
            i.import_id.assert_language(language.lang());
            if let Some(coordinate) = i.definition_key {
                coordinate.assert_language(language.lang());
            }
            let member = unit
                .members
                .iter()
                .position(|m| m.blob_id == i.blob_id)
                .expect("summary import belongs to a member");
            serde_json::json!([
                member,
                i.blob_id,
                i.import_id,
                i.kind,
                i.definition_key,
                i.dependency_ordinal,
                i.state
            ])
        })
        .collect();
    let (import_space, site_space) = match language.lang() {
        "go" => (5, 1),
        "rust" => (4, 4),
        "python" => {
            assert!(imports.is_empty());
            (1, 0)
        }
        lang => panic!("unexpected import language {lang}"),
    };
    tx.execute("INSERT INTO resolution_unit_summary_imports(summary_id,member_ordinal,import_surface_ordinal,kind,site_surface_ordinal,dependency_ordinal,state)
      SELECT ?1,j.value->>0,coalesce(j.value->>'$[2].Surface',(SELECT ids.surface_ordinal FROM main.surface_sets sets JOIN main.surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=?3 AND ids.dense_id=j.value->>'$[2].Dense' WHERE sets.blob_id=j.value->>1 AND sets.list_digest=?5)),j.value->>3,CASE WHEN j.value->>4 IS NULL THEN NULL ELSE coalesce(j.value->>'$[4].Surface',(SELECT ids.surface_ordinal FROM main.surface_sets sets JOIN main.surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=?4 AND ids.dense_id=j.value->>'$[4].Dense' WHERE sets.blob_id=j.value->>1 AND sets.list_digest=?5),-1) END,j.value->>5,j.value->>6
      FROM json_each(?2) j",
      params![summary_id,serde_json::to_string(&imports).expect("import rows serialize"),import_space,site_space,super::surface_relations::surface_list_digest(language.lang())])?;
    let gaps = outputs.gaps.iter().map(|g| (g.kind, &g.subject, &g.detail));
    super::for_each_json_array_batch_with_target(
        tx,
        "resolution_unit_summary_gaps",
        "insert_resolution_unit_summary_gaps",
        super::WRITER_JSON_ARRAY_BATCH_TARGET_BYTES,
        gaps,
        |batch| {
            tx.execute(
                "INSERT INTO resolution_unit_summary_gaps SELECT ?1,value->>0,value->>1,jsonb(value->>2) FROM json_each(?2)",
                params![summary_id, batch],
            )?;
            Ok(true)
        },
    )?;
    let containers: Vec<_> = unit
        .containers
        .iter()
        .map(|c| serde_json::json!([c.path, c.parent_path]))
        .collect();
    *rows_written += tx.execute("INSERT INTO resolution_unit_summary_containers SELECT ?1,value->>0,value->>1 FROM json_each(?2)",params![summary_id,serde_json::to_string(&containers).expect("containers serialize")])?;
    let placements: Vec<_> = unit
        .placements
        .iter()
        .map(|p| {
            if let Some(coordinate) = p.scope_ordinal {
                coordinate.assert_language(language.lang());
            }
            serde_json::json!([
                p.container_path,
                p.member_ordinal,
                unit.members[p.member_ordinal].blob_id,
                p.scope_ordinal
            ])
        })
        .collect();
    *rows_written += tx.execute("INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal,scope_surface_ordinal)
      SELECT ?1,j.value->>0,j.value->>1,CASE WHEN j.value->>3 IS NULL THEN NULL ELSE coalesce(j.value->>'$[3].Surface',(SELECT ids.surface_ordinal FROM main.surface_sets sets JOIN main.surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=7 AND ids.dense_id=j.value->>'$[3].Dense' WHERE sets.blob_id=j.value->>2 AND sets.list_digest=?3),-1) END
      FROM json_each(?2) j",
      params![summary_id,serde_json::to_string(&placements).expect("placement rows serialize"),super::surface_relations::surface_list_digest(language.lang())])?;
    let ordinals = dependency_ordinals(dependencies);
    let names: Vec<_> = unit
        .dependency_names
        .iter()
        .map(|b| serde_json::json!([b.role, b.name, b.unit_key.map(|k| ordinals[&k])]))
        .collect();
    *rows_written += tx.execute("INSERT INTO resolution_unit_summary_dependency_names SELECT ?1,value->>0,value->>1,value->>2 FROM json_each(?2)",params![summary_id,serde_json::to_string(&names).expect("names serialize")])?;
    *rows_written += language.write_language_rows(
        tx,
        snapshot,
        unit,
        dependencies,
        summary_id,
        outputs,
        reader,
    )?;
    // The language child rows exist now, so what a foreign reader reads of them can be
    // hashed into the output.
    let mut hash = CanonicalHasher::new(b"bifrost-unit-summary-output:v5");
    hash.field("content", output_digest);
    for (identity, namespace, target_kind) in targets {
        hash.field("identity", &identity);
        hash.field("namespace", namespace.as_bytes());
        hash.field("target-kind", target_kind.as_bytes());
    }
    let PublicationDigests {
        output: output_digest,
        interface: interface_digest,
    } = language.publication_digests(tx, summary_id, hash, budget)?;
    // The non-optional 32-byte return type makes a missing interface impossible
    // for a newly published summary. Old Rust NULLs remain historical only.
    // Every unit the derivation and the language rows read beyond the direct
    // dependencies is recorded now, so the identity is known.
    // consumed_interface_digest stores the dependency language's consumption
    // projection: every language publishes interface_digest; languages without
    // a split define it as output_digest.
    let mut consumed = reader.consumed();
    // The marker rows below are the only consumed rows for a direct dependency:
    // `absent_provider_marker!` relies on that to tell them apart from an
    // absence read of a present non-direct provider (#20076).
    assert!(
        consumed
            .iter()
            .all(|read| !provenance.contains_key(&read.unit_key)),
        "{}: the consumed reads include a direct dependency: {:?}",
        unit.label,
        consumed
            .iter()
            .filter(|read| provenance.contains_key(&read.unit_key))
            .collect::<Vec<_>>()
    );
    // A selected direct provider that was unavailable leaves no foreign read
    // (there was nothing to read) but it is still an input outcome. Record the
    // same absent/unavailable marker the dependency row carries in the sealed
    // consumed set, so summary_valid_now treats the provider's appearance as
    // stale instead of accepting a summary that never saw it. Available direct
    // providers keep their content-based dependency identity.
    for dependency in dependencies
        .iter()
        .filter(|dependency| !dependency.available && dependency.boundary == "workspace")
    {
        consumed.push(ConsumedUnit {
            unit_key: dependency.unit_key,
            interface_digest: dependency.consumed_interface_digest,
            summary_id: None,
            kinds: [ReadKind::Absence].into_iter().collect(),
        });
    }
    consumed.sort_unstable_by_key(|read| read.unit_key);
    let digest = summary_digest(lookup, &consumed);
    if let Some(existing) = find_summary(tx, &digest, summary_id)? {
        assert!(
            replace.is_none(),
            "{}: rebuilding summary {summary_id} reached the identity of summary {}",
            unit.label,
            existing.summary_id
        );
        return Ok(Attempt::Duplicate(existing));
    }
    // An empty set (a language that reads no other unit) writes no statement.
    if !consumed.is_empty() {
        let rows: Vec<_> = consumed
            .iter()
            .map(|c| {
                let has = |kind| u8::from(c.kinds.contains(&kind));
                serde_json::json!([
                    lower_hex_string(&c.unit_key),
                    lower_hex_string(&c.interface_digest),
                    c.summary_id,
                    has(ReadKind::ReexportHop),
                    has(ReadKind::ModuleHop),
                    has(ReadKind::Endpoint),
                    has(ReadKind::Absence),
                    has(ReadKind::ClosureBindings),
                    has(ReadKind::TraitEndpoint)
                ])
            })
            .collect();
        let written = tx.execute("INSERT INTO resolution_unit_summary_consumed_units SELECT ?1,unhex(value->>0),unhex(value->>1),value->>2,value->>3,value->>4,value->>5,value->>6,value->>7,value->>8 FROM json_each(?2)",params![summary_id,serde_json::to_string(&rows).expect("consumed units serialize")])?;
        assert_eq!(written, consumed.len(), "consumed rows of {}", unit.label);
        *rows_written += written;
    }
    let counts = |table: &str| -> Result<usize> {
        Ok(tx.query_row(
            &format!("SELECT count(*) FROM {table} WHERE summary_id = ?1"),
            [summary_id],
            |row| row.get(0),
        )?)
    };
    let (members, exports, imports) = (
        counts("resolution_unit_summary_members")?,
        counts("resolution_unit_summary_exports")?,
        counts("resolution_unit_summary_imports")?,
    );
    assert_eq!(members, unit.members.len(), "member rows of {}", unit.label);
    assert_eq!(
        exports,
        outputs.exports.len(),
        "export rows of {}",
        unit.label
    );
    assert_eq!(
        imports,
        outputs.imports.len(),
        "import rows of {}",
        unit.label
    );
    assert_eq!(
        counts("resolution_unit_summary_dependencies")?,
        dependencies.len(),
        "dependency rows of {}",
        unit.label
    );
    *rows_written +=
        members + exports + imports + dependencies.len() + unit.reads.len() + outputs.gaps.len();
    super::publication::seal(
        tx,
        "resolution_unit_summaries",
        "summary_id",
        summary_id,
        &[
            ("complete", &outputs.complete),
            ("member_count", &members),
            ("export_count", &exports),
            ("import_count", &imports),
            ("consumed_count", &consumed.len()),
            ("output_digest", &output_digest.as_slice()),
            ("interface_digest", &interface_digest.as_slice()),
            ("summary_digest", &digest.as_slice()),
        ],
    )?;
    Ok(Attempt::Sealed(summary_id, interface_digest))
}

// ---------------------------------------------------------------------------
// P5a shared batch summary driver.
//
// The serial entry point above keeps every language on the same writer-job
// path. A language opts into the batch entry point through
// `BatchSummaryLanguage`: the coordinator below freezes one pre-wave view,
// extracts owned worker inputs per window, runs pure derivations on the
// dedicated build pool, and commits units in `ORDER_SQL` order. Workers never
// touch writer-local TEMP and never submit writer jobs.
// ---------------------------------------------------------------------------

/// How a language may execute independent (acyclic) summary waves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BatchExecutionSupport {
    /// The serial ordered pass. This is the default for every language.
    #[default]
    SerialOnly,
    /// Acyclic waves run in bounded windows on the dedicated build pool.
    ParallelIndependentWaves,
}

/// One unit's owned worker input: the shared summary inputs plus the
/// language's immutable extraction.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub(in crate::analyzer::store) struct FrozenRustTopologySelection {
    pub pending: bool,
    pub selected_unit_id: Option<i64>,
    pub carried_summary_id: Option<i64>,
}

pub struct PreparedWorkerInput<W> {
    pub(crate) unit: UnitInputs,
    pub(crate) member_inputs: Vec<MemberInput>,
    /// The lookup digest a pre-extraction reuse check proved, so the commit
    /// can rebind without a worker. `None` means a worker must derive.
    pub(crate) reusable: Option<[u8; 32]>,
    pub(crate) charge: Option<brokk_bifrost_core::retention_budget::AllocationCharge>,
    pub(in crate::analyzer::store) topology_reads:
        Option<Vec<super::rust_crates::derivation::TopologyRead>>,
    pub(in crate::analyzer::store) topology_selections:
        Option<Vec<Option<FrozenRustTopologySelection>>>,
    /// Language-owned extraction; the Go opt-in consumes it in P5a.
    #[allow(dead_code)]
    pub(crate) input: W,
}

/// What one worker read of other units, resolved against the frozen pre-wave
/// view. `settled` is the commit-time validation evidence: the exact summary
/// header digest the worker observed under each proven summary id.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct RecordedReads {
    pub consumed: Vec<ConsumedUnit>,
    pub scheduling: Vec<([u8; 32], bool)>,
    pub settled: Vec<(i64, [u8; 32])>,
}

impl RecordedReads {
    fn from_reader(consumed: Vec<ConsumedUnit>, scheduling: Vec<([u8; 32], bool)>) -> Self {
        Self {
            consumed,
            scheduling,
            settled: Vec::new(),
        }
    }
}

/// The frozen three-state read answer for one staged key before the wave ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum PreWaveKeyState {
    Settled {
        summary_id: i64,
        summary_digest: [u8; 32],
        interface_digest: [u8; 32],
    },
    LiveUnsettled,
    Absent,
}

/// The pre-wave view: every staged key's state when the wave started. A
/// settled key additionally pins the exact summary id and digest a worker may
/// read; commit revalidates them.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct PreWaveView {
    frozen: std::sync::Arc<std::collections::HashMap<[u8; 32], PreWaveKeyState>>,
    /// Refreshed entries retained across turns, read before the frozen map.
    overlay: std::collections::HashMap<[u8; 32], PreWaveKeyState>,
}

impl PreWaveView {
    pub fn state(&self, unit_key: &[u8; 32]) -> Option<PreWaveKeyState> {
        self.overlay
            .get(unit_key)
            .or_else(|| self.frozen.get(unit_key))
            .copied()
    }

    pub fn len(&self) -> usize {
        self.frozen.len()
            + self
                .overlay
                .keys()
                .filter(|key| !self.frozen.contains_key(*key))
                .count()
    }

    pub fn is_empty(&self) -> bool {
        self.frozen.is_empty() && self.overlay.is_empty()
    }

    pub(super) fn set(&mut self, unit_key: [u8; 32], state: PreWaveKeyState) {
        self.overlay.insert(unit_key, state);
    }

    /// Fold refreshed overlay entries into the frozen map when uniquely owned
    /// so cloning the view for the next wave is O(1).
    pub(super) fn compact_into_frozen(&mut self) {
        let frozen = std::sync::Arc::get_mut(&mut self.frozen)
            .expect("retained PreWaveView must be uniquely owned across waves");
        frozen.extend(std::mem::take(&mut self.overlay));
    }

    /// Settled summaries a worker actually consumed, with the digest it saw.
    /// Rule 1c revalidates every entry before the commit writes.
    pub fn settled_entries(&self) -> impl Iterator<Item = (i64, [u8; 32])> + '_ {
        self.frozen
            .iter()
            .filter(|(key, _)| !self.overlay.contains_key(*key))
            .chain(self.overlay.iter())
            .filter_map(|(_, state)| match state {
                PreWaveKeyState::Settled {
                    summary_id,
                    summary_digest,
                    ..
                } => Some((*summary_id, *summary_digest)),
                PreWaveKeyState::LiveUnsettled | PreWaveKeyState::Absent => None,
            })
    }
}

/// The summary a unit's pass slot advertises to a dependent: set only when the
/// unit settled in this pass with an available slot, under the language's own
/// direct-dependency predicate, and the slot's published summary (when
/// recorded) is that live one. An unavailable or NULL slot never falls back to
/// an older live summary.
fn settled_slot_summary(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    producer_epoch: &str,
    unit_key: &[u8; 32],
) -> Result<Option<(i64, Vec<u8>)>> {
    let slot: Option<(bool, Option<i64>)> = conn
        .prepare_cached(
            "SELECT publication_available, published_summary_id
             FROM temp.unit_summary_order WHERE unit_key = ?1",
        )?
        .query_row([unit_key.as_slice()], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    let Some((available, published)) = slot else {
        return Ok(None);
    };
    if !available {
        return Ok(None);
    }
    let Some((summary_id, interface)) =
        language.dependency_live_summary(conn, snapshot, producer_epoch, unit_key)?
    else {
        return Ok(None);
    };
    if published.is_some_and(|published| published != summary_id) {
        return Ok(None);
    }
    Ok(Some((summary_id, interface)))
}

/// A settled key's pinned state: the summary id, its header digest and its
/// interface digest.
fn settled_state(
    conn: &Connection,
    summary_id: i64,
    interface: Vec<u8>,
) -> Result<PreWaveKeyState> {
    let summary_digest: Vec<u8> = conn
        .prepare_cached(
            "SELECT summary_digest FROM resolution_unit_summaries
             WHERE summary_id = ?1 AND publication_state = 'complete'",
        )?
        .query_row([summary_id], |row| row.get(0))?;
    Ok(PreWaveKeyState::Settled {
        summary_id,
        summary_digest: digest_from_row(summary_digest)?,
        interface_digest: digest_from_row(interface)?,
    })
}

fn freeze_pre_wave_view(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    producer_epoch: &str,
    keys: &[(i64, [u8; 32])],
) -> Result<(PreWaveView, usize)> {
    let mut loads = 0;
    let mut states = std::collections::HashMap::with_capacity(keys.len());
    for (_, key) in keys {
        states.insert(*key, PreWaveKeyState::LiveUnsettled);
    }
    // Only certified candidates can already be settled before wave 1.
    for (_, key) in keys {
        let Some((summary_id, interface)) =
            settled_slot_summary(conn, snapshot, language, producer_epoch, key)?
        else {
            continue;
        };
        states.insert(*key, settled_state(conn, summary_id, interface)?);
        loads += 1;
    }
    Ok((
        PreWaveView {
            frozen: std::sync::Arc::new(states),
            overlay: std::collections::HashMap::new(),
        },
        loads,
    ))
}

/// Update the single frozen map with the units that settled in one wave. Only
/// these keys are reloaded, so a chain of N packages costs O(N) view loads.
fn refresh_pre_wave_view(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    producer_epoch: &str,
    unit_ids: &[i64],
    view: &mut PreWaveView,
) -> Result<usize> {
    let mut loads = 0;
    for unit_id in unit_ids {
        let key: Option<Vec<u8>> = conn
            .prepare_cached("SELECT unit_key FROM temp.unit_summary_order WHERE unit_id = ?1")?
            .query_row([unit_id], |row| row.get(0))?;
        let Some(key) = key else {
            continue;
        };
        let key: [u8; 32] = key
            .try_into()
            .map_err(|_| StoreError::corrupt("invalid settled unit key"))?;
        if matches!(view.state(&key), Some(PreWaveKeyState::Settled { .. })) {
            continue;
        }
        let Some((summary_id, interface)) =
            settled_slot_summary(conn, snapshot, language, producer_epoch, &key)?
        else {
            continue;
        };
        view.set(key, settled_state(conn, summary_id, interface)?);
        loads += 1;
    }
    Ok(loads)
}

/// Refresh the keys a turn or retry reads, from the writer's current state,
/// so a dependency that settled or moved after the wave snapshot does not
/// reproduce the same stale witness on every attempt.
fn refresh_view_for_keys(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    producer_epoch: &str,
    keys: &[[u8; 32]],
    view: &mut PreWaveView,
) -> Result<()> {
    for key in keys {
        let state = match settled_slot_summary(conn, snapshot, language, producer_epoch, key)? {
            Some((summary_id, interface)) => settled_state(conn, summary_id, interface)?,
            None if matches!(view.state(key), Some(PreWaveKeyState::Absent))
                && language
                    .live_summary(conn, snapshot, producer_epoch, key)?
                    .is_none() =>
            {
                PreWaveKeyState::Absent
            }
            None => PreWaveKeyState::LiveUnsettled,
        };
        view.set(*key, state);
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub static BATCH_WINDOW_UNITS_SEEN: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Largest number of prepared units one window handed to the parallel worker
/// iterator. It records the driver's dispatch width, not whether workers
/// happened to overlap on a loaded machine.
#[cfg(any(test, feature = "test-support"))]
pub static BATCH_WINDOW_PREPARED_UNITS_MAX: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub static BUDGET_CHARGES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "test-support"))]
pub static RETRY_VIEW_ENTRIES_COPIED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(any(test, feature = "test-support"))]
pub static OUTPUT_CHARGES_HELD: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(any(test, feature = "test-support"))]
pub static CYCLIC_KEY_LOOKUPS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(any(test, feature = "test-support"))]
pub static WINDOW_REMAINDER_UNITS_REQUEUED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "test-support"))]
pub static NO_READ_DERIVATIONS_IN_FLIGHT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(any(test, feature = "test-support"))]
pub static NO_READ_DERIVATIONS_MAX: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub static WORKER_READ_CONNECTIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(any(test, feature = "test-support"))]
pub static WORKER_READ_CONNECTIONS_MAX: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "test-support"))]
pub fn reset_worker_read_connection_peak() {
    WORKER_READ_CONNECTIONS.store(0, std::sync::atomic::Ordering::Relaxed);
    WORKER_READ_CONNECTIONS_MAX.store(0, std::sync::atomic::Ordering::Relaxed);
}

/// A worker's foreign reader over the frozen pre-wave view and one consistent
/// SQLite read transaction. It never reads writer-local TEMP.
#[doc(hidden)]
pub struct SnapshotForeignReader<'a> {
    conn: &'a Connection,
    snapshot: &'a WorkspaceSnapshotId,
    language: &'a dyn UnitSummaryLanguage,
    producer_epoch: &'a str,
    view: &'a PreWaveView,
    unit_id: i64,
    direct: std::collections::HashSet<[u8; 32]>,
    memo: std::collections::HashMap<[u8; 32], Option<(i64, [u8; 32])>>,
    absent: std::collections::HashSet<[u8; 32]>,
    reads: ConsumedReads,
    scheduling: Vec<([u8; 32], bool)>,
    settled: std::collections::BTreeSet<(i64, [u8; 32])>,
    topology_reads: Option<Vec<super::rust_crates::derivation::TopologyRead>>,
    topology_selections: Option<Vec<Option<FrozenRustTopologySelection>>>,
    /// The caller's request-scoped budget and cancellation, as on
    /// [`ForeignReader`].
    product_context: Option<(super::cache_budget::StoreCacheBudget, CancellationToken)>,
}

impl<'a> SnapshotForeignReader<'a> {
    pub fn new(
        conn: &'a Connection,
        snapshot: &'a WorkspaceSnapshotId,
        language: &'a dyn UnitSummaryLanguage,
        producer_epoch: &'a str,
        view: &'a PreWaveView,
        unit_id: i64,
        dependencies: &[ConsumedDependency],
    ) -> Self {
        Self {
            conn,
            snapshot,
            language,
            producer_epoch,
            view,
            unit_id,
            direct: dependencies.iter().map(|d| d.unit_key).collect(),
            memo: Default::default(),
            absent: Default::default(),
            reads: ConsumedReads::default(),
            scheduling: Vec::new(),
            settled: Default::default(),
            topology_reads: None,
            topology_selections: None,
            product_context: None,
        }
    }

    pub(super) fn with_product_context(
        mut self,
        budget: super::cache_budget::StoreCacheBudget,
        cancellation: CancellationToken,
    ) -> Self {
        self.product_context = Some((budget, cancellation));
        self
    }

    #[allow(dead_code)]
    pub(super) fn with_topology_reads(
        mut self,
        reads: Vec<super::rust_crates::derivation::TopologyRead>,
    ) -> Self {
        self.topology_reads = Some(reads);
        self
    }

    pub(super) fn with_topology_selections(
        mut self,
        selections: Vec<Option<FrozenRustTopologySelection>>,
    ) -> Self {
        self.topology_selections = Some(selections);
        self
    }

    pub(super) fn take_topology_selections(
        &mut self,
    ) -> Option<Vec<Option<FrozenRustTopologySelection>>> {
        self.topology_selections.take()
    }

    pub(super) fn snapshot(&self) -> &'a WorkspaceSnapshotId {
        self.snapshot
    }
    pub(super) fn language(&self) -> &'a dyn UnitSummaryLanguage {
        self.language
    }
    pub(super) fn producer_epoch(&self) -> &'a str {
        self.producer_epoch
    }

    /// The caller's request-scoped budget and cancellation, for a language's
    /// spooled derived products.
    #[allow(dead_code)]
    pub(super) fn product_context(
        &self,
    ) -> Option<&(super::cache_budget::StoreCacheBudget, CancellationToken)> {
        self.product_context.as_ref()
    }

    #[allow(dead_code)]
    pub(super) fn take_topology_reads(
        &mut self,
    ) -> Option<Vec<super::rust_crates::derivation::TopologyRead>> {
        self.topology_reads.take()
    }

    fn resolve(&mut self, unit_key: [u8; 32]) -> Result<Option<(i64, [u8; 32])>> {
        if let Some(consumed) = self.memo.get(&unit_key) {
            return Ok(*consumed);
        }
        let state = match self.view.state(&unit_key) {
            Some(state) => state,
            None => {
                // Not staged in this pass. A live summary from an earlier
                // revision is unavailable; no live summary is absent.
                if self
                    .language
                    .live_summary(self.conn, self.snapshot, self.producer_epoch, &unit_key)?
                    .is_some()
                {
                    PreWaveKeyState::LiveUnsettled
                } else {
                    PreWaveKeyState::Absent
                }
            }
        };
        let consumed = match state {
            PreWaveKeyState::Settled {
                summary_id,
                summary_digest,
                interface_digest,
            } => {
                let observed: Option<(String, Vec<u8>)> = self
                    .conn
                    .prepare_cached(
                        "SELECT publication_state, summary_digest
                         FROM resolution_unit_summaries WHERE summary_id = ?1",
                    )?
                    .query_row([summary_id], |row| Ok((row.get(0)?, row.get(1)?)))
                    .optional()?;
                match observed {
                    Some((state, digest))
                        if state == "complete" && digest == summary_digest.to_vec() => {}
                    _ => {
                        return Err(StoreError::stale_resolution(format!(
                            "pre-wave summary {} was invalidated before its reader ran",
                            summary_id
                        )));
                    }
                }
                self.settled.insert((summary_id, summary_digest));
                Some((summary_id, interface_digest))
            }
            PreWaveKeyState::LiveUnsettled => {
                // A staged peer with no live summary is treated as absent for
                // the recorded read, exactly as the serial reader does. The
                // scheduling view still waits for it; if it settles, lookup
                // revalidation or consumed-witness currentness re-derives this
                // reader. A peer that refuses therefore does not leave an
                // unavailable witness the serial path would never write.
                if self
                    .language
                    .live_summary(self.conn, self.snapshot, self.producer_epoch, &unit_key)?
                    .is_none()
                {
                    self.absent.insert(unit_key);
                }
                None
            }
            PreWaveKeyState::Absent => {
                self.absent.insert(unit_key);
                None
            }
        };
        self.memo.insert(unit_key, consumed);
        if !self.direct.contains(&unit_key) {
            self.scheduling.push((unit_key, consumed.is_none()));
        }
        Ok(consumed)
    }

    pub fn consume(&mut self, unit_key: [u8; 32], kind: ReadKind) -> Result<Option<i64>> {
        let consumed = self.resolve(unit_key)?;
        self.note(unit_key, kind);
        Ok(consumed.map(|(summary_id, _)| summary_id))
    }

    pub fn fetch(&mut self, unit_key: [u8; 32]) -> Result<Option<i64>> {
        Ok(self.resolve(unit_key)?.map(|(summary_id, _)| summary_id))
    }

    pub fn note(&mut self, unit_key: [u8; 32], kind: ReadKind) {
        let consumed = *self
            .memo
            .get(&unit_key)
            .expect("a unit is fetched before its read is noted");
        if !self.direct.contains(&unit_key) {
            let (summary_id, interface_digest) = match consumed {
                Some((summary_id, interface_digest)) => (Some(summary_id), interface_digest),
                None if self.absent.contains(&unit_key) => (None, ABSENT_DIGEST),
                None => (None, unavailable_digest(&unit_key)),
            };
            self.reads
                .record(unit_key, interface_digest, summary_id, kind);
        }
    }

    pub fn consumed(&self) -> Vec<ConsumedUnit> {
        self.reads.sorted()
    }

    pub fn recorded(&self) -> RecordedReads {
        let mut recorded = RecordedReads::from_reader(self.consumed(), self.scheduling.clone());
        recorded.settled = self.settled.iter().copied().collect();
        recorded
    }

    pub fn unit_id(&self) -> i64 {
        self.unit_id
    }

    pub fn conn(&self) -> &'a Connection {
        self.conn
    }

    pub fn dependencies(&self, unit: &UnitInputs) -> Vec<ConsumedDependency> {
        consume_dependencies_pre_wave(unit, self.view)
    }
}

/// One worker's staged output, waiting for its ordered commit.
pub(super) struct StagedWorker<P = ()> {
    #[allow(dead_code)]
    pub charge: Option<brokk_bifrost_core::retention_budget::AllocationCharge>,
    #[allow(dead_code)]
    pub output_charge: Option<brokk_bifrost_core::retention_budget::AllocationCharge>,
    pub payload_charge: Option<brokk_bifrost_core::retention_budget::AllocationCharge>,
    pub unit_id: i64,
    pub unit_key: [u8; 32],
    pub outputs: UnitOutputs,
    pub recorded: RecordedReads,
    pub lookup_digest: [u8; 32],
    pub retry_keys: Vec<[u8; 32]>,
    pub payload: P,
}

pub(super) struct RustPrefetchedSummary {
    pub(super) result: Result<StagedWorker>,
    pub(super) retry_keys: Vec<[u8; 32]>,
}

/// Finish the Rust summary on the native worker's already pinned snapshot.
#[allow(clippy::too_many_arguments)]
pub(super) fn derive_native_rust_summary(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    epoch: &str,
    view: &PreWaveView,
    unit: UnitInputs,
    header: super::rust_unit_summaries::NativeSummaryHeader,
    topology_reads: Vec<super::rust_crates::derivation::TopologyRead>,
    topology_selections: Vec<Option<FrozenRustTopologySelection>>,
    budget: &super::cache_budget::StoreCacheBudget,
    cancellation: &CancellationToken,
) -> RustPrefetchedSummary {
    let mut retry_keys: Vec<_> = topology_reads
        .iter()
        .map(|read| read.unit_key)
        .chain(
            unit.dependencies
                .iter()
                .map(|dependency| dependency.unit_key),
        )
        .collect();
    let result = (|| -> Result<StagedWorker> {
        let language = super::rust_unit_summaries::RustUnitSummaries;
        let members = member_inputs(conn, &language, &unit, cancellation)?;
        let mut prepared = PreparedWorkerInput {
            unit,
            member_inputs: members,
            reusable: None,
            charge: None,
            topology_reads: Some(topology_reads),
            topology_selections: Some(topology_selections),
            input: (),
        };
        prepared.charge = Some(
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                &budget.owner,
                prepared_bytes(&prepared),
            ),
        );
        let dependencies = consume_dependencies_pre_wave(&prepared.unit, view);
        let mut reader = SnapshotForeignReader::new(
            conn,
            snapshot,
            &language,
            epoch,
            view,
            prepared.unit.unit_id,
            &dependencies,
        )
        .with_product_context(budget.clone(), cancellation.clone())
        .with_topology_reads(
            prepared
                .topology_reads
                .take()
                .expect("native topology reads"),
        )
        .with_topology_selections(
            prepared
                .topology_selections
                .take()
                .expect("native topology selections"),
        );
        let outputs = super::rust_unit_summaries::derive_native_worker_summary(
            &prepared.unit,
            &mut reader,
            header,
        );
        let recorded = reader.recorded();
        retry_keys.extend(recorded_keys(&recorded));
        let outputs = outputs?;
        let lookup_digest = lookup_digest(
            &language,
            snapshot,
            epoch,
            &prepared.unit,
            &prepared.member_inputs,
            &dependencies,
        )?;
        let output_charge =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                &budget.owner,
                output_bytes(&outputs)
                    .saturating_add(retry_keys.len() * std::mem::size_of::<[u8; 32]>()),
            );
        Ok(StagedWorker {
            charge: prepared.charge.take(),
            output_charge: Some(output_charge),
            payload_charge: None,
            unit_id: prepared.unit.unit_id,
            unit_key: prepared.unit.unit_key,
            outputs,
            recorded,
            lookup_digest,
            retry_keys: retry_keys.clone(),
            payload: (),
        })
    })();
    retry_keys.sort_unstable();
    retry_keys.dedup();
    RustPrefetchedSummary { result, retry_keys }
}

/// Resolve one unit's direct dependencies against the frozen pre-wave view,
/// the batch counterpart of `consume_dependencies` (which needs writer TEMP).
fn consume_dependencies_pre_wave(unit: &UnitInputs, view: &PreWaveView) -> Vec<ConsumedDependency> {
    let mut sorted: Vec<&UnitDependency> = unit.dependencies.iter().collect();
    sorted.sort_by_key(|dependency| dependency.unit_key);
    sorted
        .into_iter()
        .enumerate()
        .map(|(ordinal, dependency)| {
            let state = dependency
                .unit_id
                .and_then(|_| view.state(&dependency.unit_key));
            let (digest, available) = match (state, dependency.external_digest) {
                (
                    Some(PreWaveKeyState::Settled {
                        interface_digest, ..
                    }),
                    _,
                ) => (interface_digest, true),
                (Some(PreWaveKeyState::LiveUnsettled), Some(external)) => (external, true),
                (Some(PreWaveKeyState::LiveUnsettled), None) => {
                    (unavailable_digest(&dependency.unit_key), false)
                }
                (Some(PreWaveKeyState::Absent), Some(external)) => (external, true),
                (Some(PreWaveKeyState::Absent), None) => {
                    (unavailable_digest(&dependency.unit_key), false)
                }
                (None, Some(external)) => (external, true),
                (None, None) => (unavailable_digest(&dependency.unit_key), false),
            };
            ConsumedDependency {
                ordinal,
                unit_key: dependency.unit_key,
                label: dependency.label.clone(),
                consumed_interface_digest: digest,
                boundary: dependency.boundary,
                available,
            }
        })
        .collect()
}

pub(super) fn prepared_bytes<W>(input: &PreparedWorkerInput<W>) -> usize {
    std::mem::size_of::<PreparedWorkerInput<W>>()
        + input.unit.dependencies.capacity() * std::mem::size_of::<UnitDependency>()
        + input.member_inputs.capacity() * std::mem::size_of::<MemberInput>()
        + input.unit.reads.capacity() * std::mem::size_of::<UnitRead>()
        + input.topology_reads.as_ref().map_or(0, |reads| {
            reads.capacity() * std::mem::size_of::<super::rust_crates::derivation::TopologyRead>()
        })
        + input.topology_selections.as_ref().map_or(0, |selections| {
            selections.capacity() * std::mem::size_of::<Option<FrozenRustTopologySelection>>()
        })
}

fn output_bytes(outputs: &UnitOutputs) -> usize {
    fn foreign_target_bytes(target: &UnitExportTarget) -> usize {
        match target {
            UnitExportTarget::Own { .. } => 0,
            UnitExportTarget::Foreign {
                module_path,
                kind,
                namespace,
                name,
                origin,
                ..
            } => {
                module_path.capacity()
                    + kind.capacity()
                    + namespace.capacity()
                    + name.capacity()
                    + origin.capacity()
            }
        }
    }
    std::mem::size_of::<UnitOutputs>()
        + outputs.exports.capacity() * std::mem::size_of::<UnitExport>()
        + outputs
            .exports
            .iter()
            .map(|export| export.namespace.capacity() + foreign_target_bytes(&export.target))
            .sum::<usize>()
        + outputs.imports.capacity() * std::mem::size_of::<UnitImport>()
        + outputs
            .imports
            .iter()
            .map(|import| import.spelling.capacity())
            .sum::<usize>()
        + outputs.gaps.capacity() * std::mem::size_of::<UnitGap>()
        + outputs
            .gaps
            .iter()
            .map(|gap| gap.subject.capacity() + gap.detail.capacity())
            .sum::<usize>()
}

/// The per-unit certificate check/// The per-unit certificate check for a retained candidate, run at the unit's
/// turn after its wave's providers settled. Reads only the unit's recorded
/// direct dependencies.
fn settle_unchanged_direct(conn: &Connection, unit_id: i64, summary_id: i64) -> Result<[u8; 32]> {
    let unit_key: Vec<u8> = conn.query_row(
        "SELECT unit_key FROM temp.unit_summary_candidates WHERE unit_id = ?1",
        [unit_id],
        |row| row.get(0),
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO temp.unit_summary_reads(unit_id, read_unit_key, unavailable)
         SELECT ?1, reads.consumed_unit_key,
                reads.consumed_interface_digest = zeroblob(32)
         FROM resolution_unit_summary_consumed_units AS reads
         WHERE reads.summary_id = ?2",
        params![unit_id, summary_id],
    )?;
    conn.prepare_cached(SETTLE_UNIT_SQL)?.execute(params![
        unit_id,
        unit_key.as_slice(),
        summary_id
    ])?;
    digest_from_row(unit_key)
}

fn record_batch_unit_failure(
    state: &mut UnitSummaryPassState,
    language: &dyn UnitSummaryLanguage,
    unit_id: i64,
    error: StoreError,
) {
    state.failed_units.insert(unit_id);
    let label = format!("{} unit {unit_id}", language.lang());
    let cause = if error.is_missing_required_source_facts() {
        UnitSummaryFailureCause::MissingRequiredSourceFacts
    } else {
        UnitSummaryFailureCause::Other(error.kind)
    };
    state.report.failed.push((label.clone(), error.to_string()));
    state.report.failed_causes.push((label, cause));
}

fn certificate_holds(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    producer_epoch: &str,
    unit_id: i64,
    summary_id: i64,
    failed_units: &std::collections::HashSet<i64>,
) -> Result<(bool, usize)> {
    if failed_units.contains(&unit_id) {
        return Ok((false, 0));
    }
    // The shared currentness predicate also covers recorded nonlocal reads,
    // not just declared dependency edges. A provider republished earlier in
    // this pass makes the certificate stale.
    let selection = Selection::of(snapshot, language, producer_epoch);
    if summary_valid_now(conn, summary_id, &selection)? == SummaryValidity::Stale {
        return Ok((false, 0));
    }
    let declared = conn
        .prepare_cached(
            "SELECT dependency_unit_id FROM temp.unit_summary_edges
             WHERE unit_id = ?1 AND orders = 1",
        )?
        .query_map([unit_id], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if declared
        .into_iter()
        .any(|provider| failed_units.contains(&provider))
    {
        return Ok((false, 0));
    }
    let dependencies = conn
        .prepare_cached(
            "SELECT dependency_unit_key, consumed_interface_digest
             FROM resolution_unit_summary_dependencies WHERE summary_id = ?1",
        )?
        .query_map([summary_id], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut rows = 0;
    for (provider_key, recorded) in dependencies {
        rows += 1;
        let provider: Option<(i64, bool)> = conn
            .prepare_cached(
                "SELECT candidates.unit_id, order_row.unit_key IS NOT NULL
                 FROM temp.unit_summary_candidates AS candidates
                 LEFT JOIN temp.unit_summary_order AS order_row
                   ON order_row.unit_id = candidates.unit_id
                 WHERE candidates.unit_key = ?1",
            )?
            .query_row([provider_key.as_slice()], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?))
            })
            .optional()?;
        let Some((provider_unit, settled)) = provider else {
            continue;
        };
        if failed_units.contains(&provider_unit) {
            return Ok((false, rows));
        }
        if !settled {
            return Ok((false, rows));
        }
        let provider_key: [u8; 32] = provider_key
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::corrupt("dependency key width"))?;
        match language.live_summary(conn, snapshot, producer_epoch, &provider_key)? {
            Some((_, current)) if current.as_slice() == recorded => {}
            _ => return Ok((false, rows)),
        }
    }
    Ok((true, rows))
}

/// Prove a summary reusable before any language rows are extracted. Returns
/// the lookup digest the commit must revalidate.
pub(super) fn batch_reusable_summary(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    producer_epoch: &str,
    unit: &UnitInputs,
    inputs: &[MemberInput],
    view: &PreWaveView,
) -> Result<Option<[u8; 32]>> {
    let dependencies = consume_dependencies_pre_wave(unit, view);
    let lookup = lookup_digest(
        language,
        snapshot,
        producer_epoch,
        unit,
        inputs,
        &dependencies,
    )?;
    let selection = Selection::of(snapshot, language, producer_epoch);
    let open = open_version(conn, snapshot, language, &unit.unit_key)?;
    let reusable = reusable_summary(conn, &selection, &lookup, open.map(|(id, _)| id))?;
    Ok(reusable.map(|_| lookup))
}

#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerReadMode {
    None,
    DriverManaged,
    LanguageManaged,
}

#[doc(hidden)]
pub struct ManagedDeriveOutcome<P>(pub(super) WindowOutcome<P>);

#[doc(hidden)]
pub enum CombinedKind<'a> {
    None,
    Produced {
        witness: Option<&'a CombinedTopologyWitness>,
    },
    NativeThenWriterPublish,
}

#[doc(hidden)]
pub struct CombinedTopologyWitness(pub(super) RustTopologyWitness);

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CombinedPostCommitAction {
    Continue,
    Refused,
}

#[doc(hidden)]
pub struct AttestedPublishOutcome(pub(super) AttestedResult);

pub(super) enum AttestedResult {
    Published(Option<Published>),
    Stale,
}

#[doc(hidden)]
pub struct AttestedPublishContext<'a> {
    pub(super) state: &'a mut UnitSummaryPassState,
    pub(super) snapshot: &'a WorkspaceSnapshotId,
    pub(super) cancellation: &'a CancellationToken,
    pub(super) statements: &'a StatementCounter,
}

#[doc(hidden)]
pub struct CombinedCommitResult<T> {
    pub(super) decision: CombinedCommitDecision,
    pub(super) tail: Option<T>,
}

#[derive(Clone, Copy)]
pub(super) enum CombinedCommitDecision {
    Commit,
    Rollback,
}

impl<T> CombinedCommitResult<T> {
    pub(super) fn rolled_back() -> Self {
        Self {
            decision: CombinedCommitDecision::Rollback,
            tail: None,
        }
    }
}

enum FencedDecision<T> {
    Commit(T),
    Rollback(T),
    Cancelled,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) mod combined_tx1_test_hook {
    type Hook = Box<dyn FnOnce(&rusqlite::Connection) + Send>;
    thread_local! { static HOOK: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) }; }
    #[cfg(test)]
    pub(in crate::analyzer::store) fn arm(
        hook: impl FnOnce(&rusqlite::Connection) + Send + 'static,
    ) {
        HOOK.with(|slot| assert!(slot.borrow_mut().replace(Box::new(hook)).is_none()));
    }
    pub(super) fn take() -> Option<Hook> {
        HOOK.with(|slot| slot.borrow_mut().take())
    }
}

fn run_fenced_writer_tx<T>(
    conn: &mut Connection,
    fence: SummaryWriteFence,
    snapshot: &WorkspaceSnapshotId,
    cancellation: &CancellationToken,
    work: impl FnOnce(&Transaction<'_>) -> Result<FencedDecision<T>>,
) -> Result<FencedDecision<T>> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if cancellation.is_cancelled() {
        return Ok(FencedDecision::Cancelled);
    }
    fence.require_current(&tx, snapshot)?;
    match work(&tx)? {
        FencedDecision::Commit(result) => {
            tx.commit()?;
            Ok(FencedDecision::Commit(result))
        }
        other => Ok(other),
    }
}

/// A language that runs acyclic waves on the shared batch driver.
///
/// `extract_worker_input` runs on the writer, per window, and must return
/// owned values only. `derive_batch` runs on a worker, inside one read
/// transaction and against the frozen pre-wave view; it must not write or
/// submit writer jobs.
#[doc(hidden)]
pub trait BatchSummaryLanguage: UnitSummaryLanguage + Send + Sync {
    type WorkerInput: Send + Sync + 'static;
    type WorkerEnv<'env>: Sync;

    /// Per-pass context; Rust batch turns carry wave and post-commit state,
    /// while the other implementations use `()`.
    type PassContext: Default + Send;

    /// Per-turn payload; Rust batch turns carry native and staged products,
    /// while the other implementations use `()`. `payload_bytes` charges it
    /// into the staged worker's output charge until commit.
    type TurnPayload: Default + Send;
    type CommitTail: Send;
    type AttestedToken: Send;

    /// A pure projection of the payload; repeated calls must return the same variant.
    fn combined_kind<'a>(&self, _payload: &'a Self::TurnPayload) -> CombinedKind<'a> {
        CombinedKind::None
    }

    fn prepare_combined_commit(
        &self,
        _conn: &Connection,
        _payload: &Self::TurnPayload,
    ) -> Result<Option<brokk_bifrost_core::profiling::Scope>> {
        Ok(None)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn before_commit_combined(&self, _store: &AnalyzerStore, _payload: &Self::TurnPayload) {}

    #[cfg(any(test, feature = "test-support"))]
    fn before_combined_summary_publish(
        &self,
        _store: &AnalyzerStore,
        _snapshot: &WorkspaceSnapshotId,
    ) {
    }

    fn commit_combined(
        &self,
        _tx: &Transaction<'_>,
        _ctx: &mut Self::PassContext,
        _payload: &mut Self::TurnPayload,
    ) -> Result<CombinedCommitResult<Self::CommitTail>> {
        Ok(CombinedCommitResult {
            decision: CombinedCommitDecision::Commit,
            tail: None,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the handoff carries the fenced commit result and summary error"
    )]
    fn after_combined_commit(
        &self,
        _publish: &mut AttestedPublishContext<'_>,
        _conn: &Connection,
        _ctx: &mut Self::PassContext,
        _tail: Self::CommitTail,
        _payload: Self::TurnPayload,
        _summary_error: Option<StoreError>,
        _timing: Option<brokk_bifrost_core::profiling::Scope>,
    ) -> Result<Option<Self::AttestedToken>> {
        Ok(None)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn check_forced_refusal_after_combined_commit(
        &self,
        _publish: &mut AttestedPublishContext<'_>,
        _ctx: &mut Self::PassContext,
        _unit_key: [u8; 32],
    ) -> CombinedPostCommitAction {
        CombinedPostCommitAction::Continue
    }

    fn publish_attested(
        &self,
        _publish: &mut AttestedPublishContext<'_>,
        _conn: &mut Connection,
        _ctx: &mut Self::PassContext,
        _unit_id: i64,
        _token: Self::AttestedToken,
    ) -> Result<AttestedPublishOutcome> {
        unreachable!("publish_attested called without an attested token")
    }

    /// The most units one window may extract at once, for a language whose
    /// derived outputs hold a bounded resource (a spool permit, a file) until
    /// they commit. Without a cap, concurrent workers can exhaust that resource
    /// while the coordinator waits for the whole window. `None` is unbounded.
    fn max_window_units(&self) -> Option<usize> {
        None
    }

    /// A batch language stages the key of every unit in
    /// [`UnitSummaryLanguage::stage_schedule_keys`]. `allow_reuse` is false
    /// only for a stale-retry turn; window first attempts pass true.
    #[allow(clippy::too_many_arguments)]
    fn extract_worker_input(
        &self,
        context: &Self::PassContext,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        view: &PreWaveView,
        allow_reuse: bool,
        unit_id: i64,
    ) -> Result<PreparedWorkerInput<Self::WorkerInput>>;

    fn derive_batch(
        &self,
        input: &PreparedWorkerInput<Self::WorkerInput>,
        reader: &mut SnapshotForeignReader<'_>,
    ) -> Result<(UnitOutputs, Self::TurnPayload)>;

    /// Prepare a read-only worker connection before its snapshot begins.
    fn prepare_worker_connection(
        &self,
        _conn: &Connection,
        _input: &PreparedWorkerInput<Self::WorkerInput>,
    ) -> Result<()> {
        Ok(())
    }

    /// Release connection-local resources after its snapshot finishes.
    fn cleanup_worker_connection(&self, _conn: &Connection) -> Result<()> {
        Ok(())
    }

    /// Capacity-based charge for this unit's owned extraction.
    fn worker_input_bytes(&self, input: &PreparedWorkerInput<Self::WorkerInput>) -> usize {
        prepared_bytes(input)
    }

    /// Retention charge for one turn payload, folded into the staged
    /// worker's `output_charge` and held until commit.
    fn payload_bytes(&self, _payload: &Self::TurnPayload) -> usize {
        0
    }

    /// Whether `derive_batch` needs a worker SQLite connection at all.
    fn worker_read_mode(&self) -> WorkerReadMode {
        WorkerReadMode::DriverManaged
    }

    fn derive_batch_managed(
        &self,
        _env: &Self::WorkerEnv<'_>,
        _prepared: PreparedWorkerInput<Self::WorkerInput>,
        _view: &PreWaveView,
    ) -> ManagedDeriveOutcome<Self::TurnPayload> {
        unreachable!("derive_batch_managed called when worker_read_mode is not LanguageManaged")
    }

    /// Derive without a worker connection when the language only reads owned
    /// rows and the frozen view. `None` means the generic reader path is used.
    fn derive_batch_without_reads(
        &self,
        _input: &PreparedWorkerInput<Self::WorkerInput>,
        _dependencies: &[ConsumedDependency],
    ) -> Option<Result<UnitOutputs>> {
        None
    }
}

/// Window width for acyclic waves. Tests narrow it to force boundary changes.
pub(super) fn batch_window_units(budget_capacity: u64, language_cap: Option<usize>) -> usize {
    let width = unbounded_window_units(budget_capacity);
    match language_cap {
        Some(cap) => {
            assert!(cap >= 1, "a language window cap admits at least one unit");
            width.min(cap)
        }
        None => width,
    }
}

fn unbounded_window_units(budget_capacity: u64) -> usize {
    #[cfg(any(test, feature = "test-support"))]
    if let Ok(raw) = std::env::var("BIFROST_P5A_WINDOW_UNITS")
        && let Ok(value) = raw.trim().parse::<usize>()
        && value > 0
    {
        return value;
    }
    let width = brokk_bifrost_core::analyzer::config::default_parallelism().max(1);
    if budget_capacity < 1024 { 1 } else { width }
}

/// One wave's units in exact `ORDER_SQL` order, with the cyclic flag.
#[derive(Default)]
struct BatchWave {
    ordered: Vec<(i64, bool)>,
}

fn plan_batch_waves(conn: &Connection) -> Result<Vec<BatchWave>> {
    let rows = conn
        .prepare_cached(
            "SELECT waves.wave, component.unit_id, component.cyclic
             FROM temp.unit_schedule_waves AS waves
             CROSS JOIN temp.unit_schedule_components AS component
               ON component.component_id = waves.component_id
             LEFT JOIN temp.unit_schedule_keys AS keys ON keys.unit_id = component.unit_id
             ORDER BY waves.wave, keys.unit_key, component.unit_id",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, bool>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut waves: Vec<BatchWave> = Vec::new();
    for (wave, unit_id, cyclic) in rows {
        let index = wave as usize;
        while waves.len() <= index {
            waves.push(BatchWave::default());
        }
        waves[index].ordered.push((unit_id, cyclic));
    }
    Ok(waves)
}

fn recorded_reads_from_temp(conn: &Connection, unit_id: i64) -> Result<RecordedReads> {
    let rows = conn
        .prepare_cached(
            "SELECT read_unit_key, unavailable FROM temp.unit_summary_reads WHERE unit_id = ?1",
        )?
        .query_map([unit_id], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, bool>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let scheduling = rows
        .into_iter()
        .map(|(key, unavailable)| {
            Ok((
                key.try_into()
                    .map_err(|_| StoreError::corrupt("read key width"))?,
                unavailable,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(RecordedReads::from_reader(Vec::new(), scheduling))
}

enum ExtractedUnit<W> {
    Reuse {
        unit_id: i64,
        unit_key: [u8; 32],
        lookup: [u8; 32],
    },
    Prepared(Box<PreparedWorkerInput<W>>),
}

pub(super) enum WindowOutcome<P = ()> {
    Skipped,
    Staged(Box<StagedWorker<P>>),
    Retry {
        unit_id: i64,
        unit_key: [u8; 32],
        retry_keys: Vec<[u8; 32]>,
    },
    Reuse {
        unit_id: i64,
        unit_key: [u8; 32],
        lookup: [u8; 32],
    },
    Refused {
        unit_id: i64,
        label: String,
        message: String,
        cause: UnitSummaryFailureCause,
    },
    /// Busy/locked or stale-resolution: abort the pass so the caller retries,
    /// exactly as the serial path propagates these errors.
    Abort(StoreError),
    /// The derivation observed cancellation; the unit is neither failed nor
    /// committed.
    Cancelled,
}

fn merge_worker_reads(conn: &Connection, unit_id: i64, recorded: &RecordedReads) -> Result<()> {
    for (unit_key, unavailable) in &recorded.scheduling {
        conn.prepare_cached(
            "INSERT OR REPLACE INTO temp.unit_summary_reads(unit_id, read_unit_key, unavailable)
             VALUES(?1, ?2, ?3)",
        )?
        .execute(params![unit_id, unit_key.as_slice(), unavailable])?;
    }
    Ok(())
}

fn mark_readers_of(conn: &Connection, unit_key: &[u8; 32]) -> Result<()> {
    conn.prepare_cached(
        "INSERT OR IGNORE INTO temp.unit_summary_fixpoint(round, unit_id)
         SELECT 1, reads.unit_id FROM temp.unit_summary_reads AS reads
         WHERE reads.read_unit_key = ?1",
    )?
    .execute([unit_key.as_slice()])?;
    Ok(())
}

fn mark_self_when_consumed_moved(
    conn: &Connection,
    unit_id: i64,
    recorded: &RecordedReads,
    moved_or_settled: &std::collections::HashMap<[u8; 32], bool>,
) -> Result<()> {
    let touched = recorded
        .consumed
        .iter()
        .map(|consumed| consumed.unit_key)
        .chain(recorded.scheduling.iter().map(|(key, _)| *key))
        .any(|key| moved_or_settled.get(&key).copied().unwrap_or(false));
    if touched {
        conn.prepare_cached(
            "INSERT OR IGNORE INTO temp.unit_summary_fixpoint(round, unit_id) VALUES(1, ?1)",
        )?
        .execute([unit_id])?;
    }
    Ok(())
}

impl AnalyzerStore {
    /// Reconcile one language's unit summaries through the P5a shared batch
    /// driver. Only languages that opt in implement [`BatchSummaryLanguage`];
    /// every other language keeps [`AnalyzerStore::reconcile_unit_summaries`].
    #[doc(hidden)]
    pub fn reconcile_unit_summaries_batch<L>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        language: L,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation>
    where
        for<'env> L: BatchSummaryLanguage<WorkerEnv<'env> = ()> + 'static,
    {
        self.reconcile_unit_summaries_batch_with_capture(snapshot, None, language, cancellation)
    }

    /// Batch counterpart of `reconcile_unit_summaries_in_projection`.
    #[doc(hidden)]
    pub fn reconcile_unit_summaries_batch_in_projection<L>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        language: L,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation>
    where
        for<'env> L: BatchSummaryLanguage<WorkerEnv<'env> = ()> + 'static,
    {
        self.reconcile_unit_summaries_batch_with_capture(
            snapshot,
            Some(incarnation),
            language,
            cancellation,
        )
    }

    fn reject_nested_batch_reader_scope(&self, language: &impl BatchSummaryLanguage) -> Result<()> {
        if language.worker_read_mode() != WorkerReadMode::None
            && self.readers.held_by_current_thread()
        {
            return Err(StoreError::new(
                "read-enabled batch reconciliation cannot run inside a pooled-reader scope",
            ));
        }
        Ok(())
    }

    fn reconcile_unit_summaries_batch_with_capture<L>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        captured: Option<WorkspaceProjectionIncarnation>,
        language: L,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation>
    where
        for<'env> L: BatchSummaryLanguage<WorkerEnv<'env> = ()> + 'static,
    {
        let _rust_write = (snapshot.lang == "rust")
            .then(|| self.enter_rust_resolution_write_for_workspace(&snapshot.workspace_id));
        self.reject_nested_batch_reader_scope(&language)?;
        let language = Arc::new(language);
        // A waiter cancelled before it owns the gate must not touch the shared
        // TEMP staging: another pass may own it.
        let Some(guard) = self.summary_pass_gate.acquire(cancellation)? else {
            return Ok(UnitSummaryReconciliation {
                cancelled: true,
                ..Default::default()
            });
        };
        let guard = Arc::new(guard);
        let result = self
            .capture_batch_fence(snapshot, captured)
            .and_then(|fence| {
                self.reconcile_unit_summaries_batch_guarded(
                    snapshot,
                    fence,
                    Arc::clone(&guard),
                    self.cache_budget.clone(),
                    Arc::clone(&language),
                    cancellation,
                )
            });
        // Cleanup stays inside the gated region. Another reconciliation must
        // not be able to stage between the pass and its clear.
        let cleanup = self.execute_selection_publication({
            let language = Arc::clone(&language);
            move |conn| clear_pass(conn, &*language)
        });
        drop(guard);
        match (result, cleanup) {
            (Ok(report), Ok(())) => {
                #[cfg(any(test, feature = "test-support"))]
                {
                    *self.last_batch_summary_report.lock().unwrap() = Some(report.clone());
                }
                Ok(report)
            }
            (Ok(_), Err(error)) => Err(error),
            (Err(error), _) => Err(error),
        }
    }

    fn capture_batch_fence(
        &self,
        snapshot: &WorkspaceSnapshotId,
        captured: Option<WorkspaceProjectionIncarnation>,
    ) -> Result<SummaryWriteFence> {
        let snapshot = snapshot.clone();
        self.execute_selection_publication(move |conn| -> Result<_> {
            let incarnation = match captured {
                Some(incarnation) => {
                    require_workspace_projection_incarnation(conn, &snapshot, incarnation)?;
                    incarnation
                }
                None => super::workspace_inputs::capture_workspace_projection_incarnation(
                    conn, &snapshot,
                )?,
            };
            Ok(SummaryWriteFence::Projection(incarnation))
        })
    }

    /// Run one batch pass for a caller that already owns the summary-pass
    /// lease, under its own write fence, request-scoped budget and
    /// cancellation. The caller owns the staging cleanup (`clear_pass`) once
    /// the pass returns, and must keep `guard` alive until then. The public
    /// entry points acquire the lease and delegate here.
    pub(super) fn reconcile_unit_summaries_batch_guarded<L>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        fence: SummaryWriteFence,
        guard: Arc<SummaryPassGuard>,
        budget: super::cache_budget::StoreCacheBudget,
        language: Arc<L>,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation>
    where
        for<'env> L: BatchSummaryLanguage<WorkerEnv<'env> = ()> + 'static,
    {
        assert_eq!(snapshot.lang, language.lang());
        self.reject_nested_batch_reader_scope(&*language)?;
        let worker_env = ();
        let (mut pass, waves) = BatchPass::begin(
            self,
            snapshot,
            fence,
            guard,
            budget,
            language,
            cancellation,
            &worker_env,
        )?;
        for wave in waves {
            if pass.run_wave(wave)? {
                break;
            }
        }
        pass.finish()
    }
}

/// Freeze all currently selected Rust slots without starting a second pass.
pub(super) fn freeze_existing_rust_batch_view(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    state: &mut UnitSummaryPassState,
) -> Result<(PreWaveView, std::path::PathBuf)> {
    let producer_epoch = state
        .producer_epoch
        .as_deref()
        .ok_or_else(|| StoreError::corrupt("Rust batch summary has no producer epoch"))?;
    let language = super::rust_unit_summaries::RustUnitSummaries;
    let mut view = if let Some(view) = state.rust_batch_view.take() {
        view
    } else {
        let keys = conn.prepare_cached("SELECT unit_id,unit_key FROM temp.unit_summary_order WHERE unit_key IS NOT NULL ORDER BY unit_id")?
            .query_map([], |row| Ok((row.get::<_,i64>(0)?, row.get::<_,Vec<u8>>(1)?)))?
            .map(|row| { let (id, key) = row?; Ok((id, digest_from_row(key)?)) }).collect::<Result<Vec<_>>>()?;
        freeze_pre_wave_view(conn, snapshot, &language, producer_epoch, &keys)?.0
    };
    let mut dirty = std::mem::take(&mut state.rust_batch_dirty);
    dirty.extend(state.scheduler_updates.keys().copied());
    dirty.sort_unstable();
    dirty.dedup();
    refresh_view_for_keys(conn, snapshot, &language, producer_epoch, &dirty, &mut view)?;
    let path = super::reader_source_path(conn)
        .ok_or_else(|| StoreError::new("Rust summary batch needs a file-backed analyzer store"))?;
    Ok((view, path))
}

impl AnalyzerStore {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_combined_rust_summary_window<'env>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        mut state: UnitSummaryPassState,
        view: PreWaveView,
        path: std::path::PathBuf,
        ordered: &[(i64, [u8; 32])],
        context: super::rust_crates::RustCombinedPassContext,
        env: &'env super::rust_crates::RustCombinedWorkerEnv<'env>,
        cancellation: &CancellationToken,
    ) -> (
        UnitSummaryPassState,
        super::rust_crates::RustCombinedPassContext,
        Result<()>,
    ) {
        let budget = state
            .witness_budget
            .clone()
            .expect("Rust batch summary has a budget");
        let epoch = state
            .producer_epoch
            .clone()
            .expect("Rust batch summary has an epoch");
        state.batch_budget = Some(budget.clone());
        let statements = self.statement_counter();
        let staged_keys = Arc::new(ordered.iter().copied().collect());
        let worker = Arc::new(WorkerPass {
            language: Arc::new(super::rust_unit_summaries::RustBatchUnitSummaries),
            snapshot: snapshot.clone(),
            epoch,
            path,
            budget: budget.clone(),
            cancellation: cancellation.clone(),
            statements: statements.clone(),
            #[cfg(any(test, feature = "test-support"))]
            listener: self.batch_summary_listener.lock().unwrap().clone(),
        });
        let width = batch_window_units(
            budget.owner.capacity_bytes(),
            worker.language.max_window_units(),
        );
        let mut pass = BatchPass::begin_with(
            self,
            worker,
            state,
            context,
            env,
            view,
            staged_keys,
            width,
            0,
            Instant::now(),
            statements.count(),
        );
        let result = (|| -> Result<()> {
            let mut index = 0;
            while index < ordered.len() {
                if pass.cancelled() {
                    break;
                }
                let end = (index + width).min(ordered.len());
                let window: Vec<_> = ordered[index..end]
                    .iter()
                    .map(|(id, _)| (*id, false))
                    .collect();
                let (processed, stopped) = pass.execute_window(&window)?;
                index += processed;
                if stopped {
                    break;
                }
                if processed == 0 {
                    return Err(StoreError::new(
                        "Rust combined batch window made no progress",
                    ));
                }
            }
            let refresh_units = !pass.context.lock().unwrap().topologies.is_empty();
            if refresh_units {
                pass.writer(|conn, bs| {
                    bs.pass.report.units = conn
                        .prepare_cached("SELECT count(*) FROM temp.unit_summary_order")?
                        .query_row([], |row| row.get(0))?;
                    Ok(())
                })?;
            }
            Ok(())
        })();
        let bs = pass.bs.take().expect("batch state returned after window");
        let mut state = bs.pass;
        state.rust_batch_dirty.extend(bs.dirty);
        state.rust_batch_view = Some(
            Arc::try_unwrap(bs.view)
                .unwrap_or_else(|_| panic!("batch view retained after worker completion")),
        );
        let context = std::mem::take(&mut *pass.context.lock().unwrap());
        (state, context, result)
    }

    /// Run a bounded Rust window inside the caller's existing summary pass.
    /// The state is returned even when extraction, derivation or commit fails.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_existing_rust_summary_window(
        &self,
        snapshot: &WorkspaceSnapshotId,
        state: UnitSummaryPassState,
        view: PreWaveView,
        path: std::path::PathBuf,
        ordered: &[(i64, [u8; 32])],
        mut prefetched: std::collections::HashMap<[u8; 32], RustPrefetchedSummary>,
        cancellation: &CancellationToken,
    ) -> (UnitSummaryPassState, Result<()>) {
        let Some(budget) = state.witness_budget.clone() else {
            return (
                state,
                Err(StoreError::corrupt("Rust batch summary has no budget")),
            );
        };
        let Some(epoch) = state.producer_epoch.clone() else {
            return (
                state,
                Err(StoreError::corrupt(
                    "Rust batch summary has no producer epoch",
                )),
            );
        };
        let mut state = state;
        let language = Arc::new(super::rust_unit_summaries::RustUnitSummaries);
        state.batch_budget = Some(budget.clone());
        let statements = self.statement_counter();
        let staged_keys = Arc::new(ordered.iter().copied().collect());
        let worker = Arc::new(WorkerPass {
            language,
            snapshot: snapshot.clone(),
            epoch,
            path,
            budget: budget.clone(),
            cancellation: cancellation.clone(),
            statements: statements.clone(),
            #[cfg(any(test, feature = "test-support"))]
            listener: self.batch_summary_listener.lock().unwrap().clone(),
        });
        let width = batch_window_units(
            budget.owner.capacity_bytes(),
            worker.language.max_window_units(),
        );
        let mut pass = BatchPass::begin_with(
            self,
            worker,
            state,
            (),
            &(),
            view,
            staged_keys,
            width,
            0,
            Instant::now(),
            statements.count(),
        );
        let result = (|| -> Result<()> {
            let mut index = 0;
            while index < ordered.len() {
                if pass.cancelled() {
                    break;
                }
                let limit = (index + width).min(ordered.len());
                let mut batch = Vec::new();
                while index < limit {
                    let Some(outcome) = prefetched.remove(&ordered[index].1) else {
                        break;
                    };
                    let (id, key) = ordered[index];
                    let outcome = match outcome.result {
                        Ok(staged) => WindowOutcome::Staged(Box::new(staged)),
                        Err(error) if error.is_stale_resolution() => WindowOutcome::Retry {
                            unit_id: id,
                            unit_key: key,
                            retry_keys: outcome.retry_keys,
                        },
                        Err(error) if error.is_busy() => WindowOutcome::Abort(error),
                        Err(error) if error.is_cancelled() => WindowOutcome::Cancelled,
                        Err(error) => {
                            let cause = if error.is_missing_required_source_facts() {
                                UnitSummaryFailureCause::MissingRequiredSourceFacts
                            } else {
                                UnitSummaryFailureCause::Other(error.kind)
                            };
                            let label = pass.writer(move |conn, _| {
                                Ok(conn.prepare_cached("SELECT label FROM temp.rust_unit_summary_units WHERE unit_id=?1")?
                                    .query_row([id], |row| row.get::<_, String>(0))?)
                            })?;
                            WindowOutcome::Refused {
                                unit_id: id,
                                label,
                                message: error.to_string(),
                                cause,
                            }
                        }
                    };
                    index += 1;
                    batch.push(outcome);
                }
                if !batch.is_empty() {
                    if pass.commit_derived_window(batch)? {
                        break;
                    }
                    continue;
                }
                let limit = (index + width).min(ordered.len());
                let end = ordered[index + 1..limit]
                    .iter()
                    .position(|(_, key)| prefetched.contains_key(key))
                    .map_or(limit, |offset| index + 1 + offset);
                let window: Vec<_> = ordered[index..end]
                    .iter()
                    .map(|(id, _)| (*id, false))
                    .collect();
                let (processed, stopped) = pass.execute_window(&window)?;
                index += processed;
                if stopped {
                    break;
                }
                if processed == 0 {
                    return Err(StoreError::new("Rust batch window made no progress"));
                }
            }
            Ok(())
        })();
        let bs = pass.bs.take().expect("batch state returned after window");
        let mut state = bs.pass;
        state.rust_batch_dirty.extend(bs.dirty);
        state.rust_batch_view = Some(
            Arc::try_unwrap(bs.view)
                .unwrap_or_else(|_| panic!("batch view retained after worker completion")),
        );
        let result = match result {
            Err(error) if error.is_cancelled() => {
                state.report.cancelled = true;
                Ok(())
            }
            other => other,
        };
        (state, result)
    }
}

/// How one language's pass runs on workers: everything a worker needs that does
/// not change between windows and turns.
struct WorkerPass<L> {
    language: Arc<L>,
    snapshot: WorkspaceSnapshotId,
    epoch: String,
    path: std::path::PathBuf,
    /// The caller's request-scoped budget: extraction and output charges, and
    /// the product context every worker reader carries.
    budget: super::cache_budget::StoreCacheBudget,
    cancellation: CancellationToken,
    statements: StatementCounter,
    #[cfg(any(test, feature = "test-support"))]
    listener: Option<super::BatchSummaryListener>,
}

/// The pass state a writer job owns while it runs.
struct BatchState {
    pass: UnitSummaryPassState,
    view: Arc<PreWaveView>,
    /// Whether each unit committed in the current wave moved its output.
    wave_moved: std::collections::HashMap<[u8; 32], bool>,
    /// Keys committed since a turn last refreshed the shared view.
    dirty: Vec<[u8; 32]>,
    /// The logical key of every staged unit.
    staged_keys: Arc<std::collections::HashMap<i64, [u8; 32]>>,
}

type ExtractionFailure = (i64, String, String, UnitSummaryFailureCause);
type Extraction<W> = std::result::Result<ExtractedUnit<W>, ExtractionFailure>;

/// What one committed unit hands its caller's bookkeeping.
enum Committed {
    Published {
        published: Published,
        failed: bool,
        /// The unit's pass slot went between unavailable and available.
        slot_changed: bool,
    },
    Stale,
}

enum CommitItem<P = ()> {
    Staged(Box<StagedWorker<P>>),
    Reuse { unit_id: i64, lookup: [u8; 32] },
}

/// One window commit's stale retry unit and its still-pending suffix.
type CommitWindowOutcome<P> = (
    Option<StaleUnit>,
    std::collections::VecDeque<WindowOutcome<P>>,
);

/// The outcome of one writer-prepare, worker, fenced-commit turn.
enum TurnOutcome {
    Committed {
        unit_key: [u8; 32],
        published: Published,
        failed: bool,
        slot_changed: bool,
        recorded: RecordedReads,
    },
    /// The unit failed; the failure is recorded in the report.
    Refused,
    /// The commit found the worker's snapshot stale and committed nothing. The
    /// keys are every unit the worker read, for the retry to refresh.
    Stale(Vec<[u8; 32]>),
    Cancelled,
}

/// A window unit whose commit found its worker snapshot stale.
struct StaleUnit {
    unit_id: i64,
    unit_key: [u8; 32],
    retry_keys: Vec<[u8; 32]>,
}

struct BatchPass<'a, 'env, L: BatchSummaryLanguage + 'static> {
    worker_env: &'env L::WorkerEnv<'env>,
    store: &'a AnalyzerStore,
    worker: Arc<WorkerPass<L>>,
    bs: Option<BatchState>,
    context: Arc<std::sync::Mutex<L::PassContext>>,
    staged_keys: Arc<std::collections::HashMap<i64, [u8; 32]>>,
    window_units: usize,
    view_loads: usize,
    started: Instant,
    statements_before: usize,
    #[cfg(any(test, feature = "test-support"))]
    attempted_units: std::collections::HashSet<i64>,
    #[cfg(any(test, feature = "test-support"))]
    summary_hook_started: bool,
}

enum CombinedOutcome<L: BatchSummaryLanguage> {
    Produced(Box<StagedWorker<L::TurnPayload>>),
    #[cfg(any(test, feature = "test-support"))]
    PendingAttested(Box<StagedWorker<L::TurnPayload>>, L::AttestedToken),
    Attested {
        unit_id: i64,
        unit_key: [u8; 32],
        published: Published,
        failed: bool,
        slot_changed: bool,
        recorded: RecordedReads,
    },
    Stale(StaleUnit),
    Refused,
    Cancelled,
}

enum CombinedTxResult<T> {
    Committed(CombinedCommitResult<T>, Option<StoreError>),
    Invalid(CombinedValidation),
    NativeFailure,
}

/// Run work on the summary batch pool. Running the dispatch from a Rayon worker
/// must not block that worker: Rayon would service its own pool's jobs while
/// waiting, and a stolen Rust reconcile waits on the summary-pass gate this
/// batch holds. A plain OS thread join does not run Rayon jobs.
fn dispatch_on_batch_pool<R: Send>(work: impl FnOnce() -> R + Send) -> R {
    if rayon::current_thread_index().is_some() {
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    brokk_bifrost_core::analyzer::pool_memo::install_on_summary_batch_pool(work)
                })
                .join()
                .expect("summary batch dispatch thread")
        })
    } else {
        brokk_bifrost_core::analyzer::pool_memo::install_on_summary_batch_pool(work)
    }
}

/// Record a unit's refusal, as the serial publish does: the unit's key joins
/// `failed_unit_keys` even when an earlier wave already settled the unit, so
/// the report names every refusal; a later settle removes it again.
fn record_refusal(
    bs: &mut BatchState,
    unit_id: i64,
    label: String,
    message: String,
    cause: UnitSummaryFailureCause,
) {
    let state = &mut bs.pass;
    state.topology_reads.remove(&bs.staged_keys[&unit_id]);
    state.failed_units.insert(unit_id);
    state.report.failed.push((label.clone(), message));
    state.report.failed_causes.push((label, cause));
    state.report.failed_unit_keys.push(bs.staged_keys[&unit_id]);
}

fn recorded_keys(recorded: &RecordedReads) -> Vec<[u8; 32]> {
    recorded
        .consumed
        .iter()
        .map(|read| read.unit_key)
        .chain(recorded.scheduling.iter().map(|(key, _)| *key))
        .collect()
}

fn extend_retry_witness(keys: &mut Vec<[u8; 32]>, witness: Option<&RustTopologyWitness>) {
    if let Some(witness) = witness {
        keys.extend(witness.reads().iter().map(|read| read.unit_key));
    }
    keys.sort_unstable();
    keys.dedup();
}

pub(super) fn readonly_sqlite_uri(path: &std::path::Path) -> Result<String> {
    let mut uri = url::Url::from_file_path(path).map_err(|_| {
        StoreError::new(format!("invalid absolute SQLite path: {}", path.display()))
    })?;
    uri.set_query(Some("mode=ro"));
    Ok(uri.into())
}

pub(super) struct WorkerConnectionGuard<'a, L: BatchSummaryLanguage> {
    pub(super) conn: &'a Connection,
    pub(super) language: &'a L,
    pub(super) active: bool,
}

impl<L: BatchSummaryLanguage> WorkerConnectionGuard<'_, L> {
    pub(super) fn finish(mut self) -> Result<()> {
        self.conn.flush_prepared_statement_cache();
        let result = self.language.cleanup_worker_connection(self.conn);
        self.active = false;
        result
    }
}

impl<L: BatchSummaryLanguage> Drop for WorkerConnectionGuard<'_, L> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if !self.conn.is_autocommit()
            && let Err(error) = self.conn.execute_batch("ROLLBACK")
        {
            eprintln!("batch worker rollback failed: {error}");
        }
        self.conn.flush_prepared_statement_cache();
        if let Err(error) = self.language.cleanup_worker_connection(self.conn) {
            eprintln!("batch worker cleanup failed: {error}");
        }
    }
}

/// Derive one prepared unit on a worker: open a read connection when the
/// language reads, run `derive_batch` in one read transaction against the
/// frozen `view`, and charge the staged output. It never writes and never
/// touches writer TEMP.
fn derive_prepared_unit<'env, L: BatchSummaryLanguage>(
    env: &'env L::WorkerEnv<'env>,
    pass: &WorkerPass<L>,
    view: &PreWaveView,
    prepared: PreparedWorkerInput<L::WorkerInput>,
) -> WindowOutcome<L::TurnPayload> {
    if pass.language.worker_read_mode() == WorkerReadMode::LanguageManaged {
        let mut outcome = pass.language.derive_batch_managed(env, prepared, view).0;
        if let WindowOutcome::Staged(staged) = &mut outcome {
            staged.payload_charge = Some(
                brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                    &pass.budget.owner,
                    pass.language.payload_bytes(&staged.payload).saturating_add(
                        if staged.output_charge.is_none() {
                            staged.retry_keys.len() * std::mem::size_of::<[u8; 32]>()
                        } else {
                            0
                        },
                    ),
                ),
            );
        }
        return outcome;
    }
    let mut prepared = prepared;
    let unit_id = prepared.unit.unit_id;
    let unit_key = prepared.unit.unit_key;
    let label = prepared.unit.label.clone();
    let language = &*pass.language;
    let dependencies = consume_dependencies_pre_wave(&prepared.unit, view);
    let worker_conn = if language.worker_read_mode() == WorkerReadMode::DriverManaged {
        let uri = match readonly_sqlite_uri(&pass.path) {
            Ok(uri) => uri,
            Err(error) => return WindowOutcome::Abort(error),
        };
        match Connection::open_with_flags(
            uri,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        ) {
            Ok(conn) => match conn.busy_timeout(Duration::from_secs(30)) {
                Ok(()) => {
                    #[cfg(any(test, feature = "test-support"))]
                    {
                        let open = WORKER_READ_CONNECTIONS.fetch_add(1, Ordering::Relaxed) + 1;
                        WORKER_READ_CONNECTIONS_MAX.fetch_max(open, Ordering::Relaxed);
                    }
                    Some(conn)
                }
                Err(error) => {
                    return WindowOutcome::Abort(StoreError::new(format!(
                        "batch worker connection: {error}"
                    )));
                }
            },
            Err(error) => {
                return WindowOutcome::Abort(StoreError::new(format!(
                    "batch worker connection: {error}"
                )));
            }
        }
    } else {
        None
    };
    let _worker_trace = worker_conn
        .as_ref()
        .map(|conn| StatementCount::register(conn, &pass.statements));
    #[cfg(any(test, feature = "test-support"))]
    let _batch_trace = worker_conn.as_ref().and_then(|conn| {
        pass.listener.clone().map(|listener| {
            brokk_bifrost_core::cache_db::sql_profile::attach_listener(conn, listener)
        })
    });
    let mut run = || -> Result<StagedWorker<L::TurnPayload>> {
        let (outputs, payload, recorded) =
            if let Some(result) = language.derive_batch_without_reads(&prepared, &dependencies) {
                (result?, Default::default(), RecordedReads::default())
            } else {
                let conn = worker_conn
                    .as_ref()
                    .expect("reader path opened a connection");
                if !conn.is_readonly("main")? {
                    return Err(StoreError::new(
                        "batch worker main database is not read-only",
                    ));
                }
                let guard = WorkerConnectionGuard {
                    conn,
                    language,
                    active: true,
                };
                language.prepare_worker_connection(conn, &prepared)?;
                conn.execute_batch("BEGIN")?;
                let mut reader = SnapshotForeignReader::new(
                    conn,
                    &pass.snapshot,
                    language,
                    &pass.epoch,
                    view,
                    unit_id,
                    &dependencies,
                )
                .with_product_context(pass.budget.clone(), pass.cancellation.clone());
                if let Some(reads) = prepared.topology_reads.take() {
                    reader = reader.with_topology_reads(reads);
                }
                if let Some(selections) = prepared.topology_selections.take() {
                    reader = reader.with_topology_selections(selections);
                }
                let attempt = (|| -> Result<_> {
                    let (outputs, payload) = language.derive_batch(&prepared, &mut reader)?;
                    Ok((outputs, payload, reader.recorded()))
                })();
                match &attempt {
                    Ok(_) => conn.execute_batch("COMMIT")?,
                    Err(_) => conn.execute_batch("ROLLBACK")?,
                }
                let cleanup = guard.finish();
                match (attempt, cleanup) {
                    (Ok(value), Ok(())) => value,
                    (Err(error), Ok(())) | (Ok(_), Err(error)) => return Err(error),
                    (Err(error), Err(cleanup)) => {
                        return Err(StoreError::new(format!(
                            "{error}; batch worker cleanup: {cleanup}"
                        )));
                    }
                }
            };
        let lookup = lookup_digest(
            language,
            &pass.snapshot,
            &pass.epoch,
            &prepared.unit,
            &prepared.member_inputs,
            &dependencies,
        )?;
        let output_charge =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                &pass.budget.owner,
                output_bytes(&outputs)
                    .saturating_add(language.payload_bytes(&payload))
                    .saturating_add(
                        prepared.unit.dependencies.len() * std::mem::size_of::<[u8; 32]>(),
                    ),
            );
        Ok(StagedWorker {
            charge: prepared.charge.take(),
            output_charge: Some(output_charge),
            payload_charge: None,
            unit_id,
            unit_key,
            outputs,
            recorded,
            lookup_digest: lookup,
            retry_keys: prepared
                .unit
                .dependencies
                .iter()
                .map(|dependency| dependency.unit_key)
                .collect(),
            payload,
        })
    };
    let outcome = match run() {
        Ok(staged) => WindowOutcome::Staged(Box::new(staged)),
        Err(error) if error.is_busy() || error.is_stale_resolution() => WindowOutcome::Abort(error),
        Err(error) if error.is_cancelled() => WindowOutcome::Cancelled,
        Err(error) => {
            let cause = if error.is_missing_required_source_facts() {
                UnitSummaryFailureCause::MissingRequiredSourceFacts
            } else {
                UnitSummaryFailureCause::Other(error.kind)
            };
            WindowOutcome::Refused {
                unit_id,
                label,
                message: error.to_string(),
                cause,
            }
        }
    };
    #[cfg(any(test, feature = "test-support"))]
    if worker_conn.is_some() {
        WORKER_READ_CONNECTIONS.fetch_sub(1, Ordering::Relaxed);
    }
    outcome
}

/// Whether the unit's pass slot advertises a summary: settled and available.
fn unit_slot_available(conn: &Connection, unit_id: i64) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT unit_key IS NOT NULL AND publication_available = 1
             FROM temp.unit_summary_order WHERE unit_id = ?1",
        )?
        .query_row([unit_id], |row| row.get(0))?)
}

/// Commit one unit's worker output (or reuse proof) in its own fenced writer
/// transaction. A stale snapshot commits nothing and reports `Stale`; the
/// commit never derives.
fn commit_unit<L: BatchSummaryLanguage>(
    conn: &mut Connection,
    bs: &mut BatchState,
    worker: &WorkerPass<L>,
    item: CommitItem<L::TurnPayload>,
) -> Result<Committed> {
    let (unit_id, staged_output, expected) = match item {
        CommitItem::Staged(staged) => {
            // Any combined commit hook has already run; drop the remaining
            // payload and its charge here before publishing the summary.
            let StagedWorker {
                charge,
                output_charge,
                payload_charge,
                unit_id,
                unit_key,
                outputs,
                recorded,
                lookup_digest,
                retry_keys,
                payload,
            } = *staged;
            drop(payload);
            let staged = StagedWorker {
                charge,
                output_charge,
                payload_charge,
                unit_id,
                unit_key,
                outputs,
                recorded,
                lookup_digest,
                retry_keys,
                payload: (),
            };
            let expected = staged.lookup_digest;
            (staged.unit_id, Some(staged), expected)
        }
        CommitItem::Reuse { unit_id, lookup } => (unit_id, None, lookup),
    };
    let failures = bs.pass.report.failed.len();
    let was_available = unit_slot_available(conn, unit_id)?;
    bs.pass.invalidate_carried_certificates();
    let unit_key = bs.staged_keys[&unit_id];
    let retry_witness = bs.pass.topology_reads.get(&unit_key).cloned();
    let state = &mut bs.pass;
    let producer_epoch = state
        .producer_epoch
        .as_deref()
        .expect("staged units have an epoch");
    let mut pass = UnitSummaryPass {
        fence: state.fence,
        witness_budget: state.witness_budget.as_ref(),
        snapshot: &worker.snapshot,
        language: &*worker.language,
        producer_epoch,
        cancellation: &worker.cancellation,
        report: &mut state.report,
        topology_reads: &mut state.topology_reads,
        needs_topology: &mut state.needs_topology,
        scheduler_updates: &mut state.scheduler_updates,
        staged_output,
        expected_lookup: Some(expected),
    };
    let before = worker.statements.count();
    match publish_unit(conn, &mut pass, unit_id) {
        Ok(published) => {
            drop(pass);
            state.report.max_unit_statements = state
                .report
                .max_unit_statements
                .max(worker.statements.count() - before);
            let failed = state.report.failed.len() != failures;
            Ok(Committed::Published {
                published,
                failed,
                slot_changed: was_available != unit_slot_available(conn, unit_id)?,
            })
        }
        Err(error) if error.is_stale_resolution() => {
            drop(pass);
            if let Some(witness) = retry_witness {
                state.topology_reads.entry(unit_key).or_insert(witness);
            }
            crate::profiling::note_with(|| {
                format!("unit_summaries.batch.stale unit={unit_id} {error}")
            });
            Ok(Committed::Stale)
        }
        Err(error) => Err(error),
    }
}

enum CombinedValidation {
    Current,
    Stale(Vec<[u8; 32]>),
    Cancelled,
    Refused(StoreError),
}

fn verify_combined_reads<L: BatchSummaryLanguage>(
    conn: &Connection,
    bs: &BatchState,
    worker: &WorkerPass<L>,
    staged: &StagedWorker<L::TurnPayload>,
    witness: Option<&CombinedTopologyWitness>,
) -> Result<CombinedValidation> {
    let epoch = bs
        .pass
        .producer_epoch
        .as_deref()
        .expect("staged units have an epoch");
    let mut retry_keys = recorded_keys(&staged.recorded);
    retry_keys.extend_from_slice(&staged.retry_keys);
    extend_retry_witness(
        &mut retry_keys,
        witness
            .map(|w| &w.0)
            .or_else(|| bs.pass.topology_reads.get(&staged.unit_key)),
    );
    for consumed in &staged.recorded.consumed {
        let current = consume_unit(
            conn,
            &worker.snapshot,
            &*worker.language,
            epoch,
            &consumed.unit_key,
        )?;
        let observed = match current {
            Some((id, digest)) => (Some(id), digest),
            None if worker
                .language
                .live_summary(conn, &worker.snapshot, epoch, &consumed.unit_key)?
                .is_none() =>
            {
                (None, ABSENT_DIGEST)
            }
            None => (None, unavailable_digest(&consumed.unit_key)),
        };
        if observed != (consumed.summary_id, consumed.interface_digest) {
            return Ok(CombinedValidation::Stale(retry_keys));
        }
    }
    for (key, was_unavailable) in &staged.recorded.scheduling {
        if consume_unit(conn, &worker.snapshot, &*worker.language, epoch, key)?.is_none()
            != *was_unavailable
        {
            return Ok(CombinedValidation::Stale(retry_keys));
        }
    }
    if worker.language.rust_batch_worker().is_some() {
        let Some(witness) = witness
            .map(|w| &w.0)
            .or_else(|| bs.pass.topology_reads.get(&staged.unit_key))
        else {
            return Ok(CombinedValidation::Stale(retry_keys));
        };
        let mut reader = ForeignReader::new(
            conn,
            &worker.snapshot,
            &*worker.language,
            epoch,
            staged.unit_id,
            &[],
        );
        reader.product_context = bs
            .pass
            .witness_budget
            .as_ref()
            .map(|budget| (budget.clone(), worker.cancellation.clone()));
        if let Err(error) =
            super::rust_unit_summaries::replay_topology_reads(conn, &mut reader, witness.reads())
        {
            if error.is_busy() {
                return Err(error);
            }
            if error.is_cancelled() {
                return Ok(CombinedValidation::Cancelled);
            }
            if error.is_stale_resolution() {
                return Ok(CombinedValidation::Stale(retry_keys));
            }
            return Err(error);
        }
    }
    Ok(CombinedValidation::Current)
}

fn verify_staged_before_combined<L: BatchSummaryLanguage>(
    conn: &Connection,
    bs: &BatchState,
    worker: &WorkerPass<L>,
    staged: &StagedWorker<L::TurnPayload>,
    witness: Option<&CombinedTopologyWitness>,
) -> Result<CombinedValidation> {
    let epoch = bs
        .pass
        .producer_epoch
        .as_deref()
        .expect("staged units have an epoch");
    let mut retry_keys = recorded_keys(&staged.recorded);
    retry_keys.extend_from_slice(&staged.retry_keys);
    extend_retry_witness(
        &mut retry_keys,
        witness
            .map(|w| &w.0)
            .or_else(|| bs.pass.topology_reads.get(&staged.unit_key)),
    );
    #[cfg(any(test, feature = "test-support"))]
    if worker.language.rust_batch_worker().is_some()
        && let Some(budget) = &bs.pass.batch_budget
    {
        let mut injected = budget.rust_step_c_failure.lock().unwrap();
        if *injected == Some(staged.unit_key) {
            *injected = None;
            return Ok(CombinedValidation::Refused(
                StoreError::missing_required_source_facts("injected Step C inputs failure"),
            ));
        }
    }
    let mut unit = match worker
        .language
        .inputs(conn, &worker.snapshot, staged.unit_id)
    {
        Ok(unit) => unit,
        Err(error) if error.is_busy() => return Err(error),
        Err(error) if error.is_cancelled() => return Ok(CombinedValidation::Cancelled),
        Err(error) if error.is_stale_resolution() => {
            return Ok(CombinedValidation::Stale(retry_keys));
        }
        Err(error) => return Ok(CombinedValidation::Refused(error)),
    };
    normalize_unit_inputs(&mut unit);
    retry_keys.extend(
        unit.dependencies
            .iter()
            .map(|dependency| dependency.unit_key),
    );
    retry_keys.sort_unstable();
    retry_keys.dedup();
    let context = StagedLookupContext {
        snapshot: &worker.snapshot,
        language: &*worker.language,
        producer_epoch: epoch,
        cancellation: &worker.cancellation,
    };
    let freshness = verify_staged_lookup_and_settled(
        conn,
        &context,
        &unit,
        staged.lookup_digest,
        &staged.recorded.settled,
    )?;
    Ok(match freshness {
        StagedFreshness::Current => CombinedValidation::Current,
        StagedFreshness::Cancelled => CombinedValidation::Cancelled,
        StagedFreshness::StaleLookup | StagedFreshness::StaleSettled(_) => {
            CombinedValidation::Stale(retry_keys)
        }
    })
}

fn publish_combined_attested<L: BatchSummaryLanguage>(
    conn: &mut Connection,
    bs: &mut BatchState,
    worker: &WorkerPass<L>,
    context: &mut L::PassContext,
    staged: StagedWorker<L::TurnPayload>,
    token: L::AttestedToken,
) -> Result<CombinedOutcome<L>> {
    if worker.cancellation.is_cancelled() {
        bs.pass.report.cancelled = true;
        return Ok(CombinedOutcome::Cancelled);
    }
    let failures = bs.pass.report.failed.len();
    let was_available = unit_slot_available(conn, staged.unit_id)?;
    let mut publish = AttestedPublishContext {
        state: &mut bs.pass,
        snapshot: &worker.snapshot,
        cancellation: &worker.cancellation,
        statements: &worker.statements,
    };
    let outcome =
        match worker
            .language
            .publish_attested(&mut publish, conn, context, staged.unit_id, token)
        {
            Ok(outcome) => outcome,
            Err(error) if error.is_cancelled() => {
                bs.pass.report.cancelled = true;
                return Ok(CombinedOutcome::Cancelled);
            }
            Err(error) => return Err(error),
        };
    let published = match outcome.0 {
        AttestedResult::Stale => {
            return Ok(CombinedOutcome::Stale(StaleUnit {
                unit_id: staged.unit_id,
                unit_key: staged.unit_key,
                retry_keys: staged.retry_keys,
            }));
        }
        AttestedResult::Published(Some(published)) => published,
        AttestedResult::Published(None) => {
            bs.pass.topology_reads.remove(&staged.unit_key);
            return Ok(if bs.pass.report.cancelled {
                CombinedOutcome::Cancelled
            } else {
                CombinedOutcome::Refused
            });
        }
    };
    Ok(CombinedOutcome::Attested {
        unit_id: staged.unit_id,
        unit_key: staged.unit_key,
        published,
        failed: bs.pass.report.failed.len() != failures,
        slot_changed: was_available != unit_slot_available(conn, staged.unit_id)?,
        recorded: staged.recorded.clone(),
    })
}

/// Refresh the shared view for `keys` from the writer's current state. No
/// worker holds the view between turns, so it is uniquely owned here.
fn refresh_shared_view<L: BatchSummaryLanguage>(
    conn: &Connection,
    bs: &mut BatchState,
    worker: &WorkerPass<L>,
    keys: &[[u8; 32]],
) -> Result<()> {
    let view = Arc::get_mut(&mut bs.view).expect("no worker holds the view between turns");
    refresh_view_for_keys(
        conn,
        &worker.snapshot,
        &*worker.language,
        &worker.epoch,
        keys,
        view,
    )
}

fn capture_rust_worker_topology<L: BatchSummaryLanguage>(
    conn: &Connection,
    state: &UnitSummaryPassState,
    worker: &WorkerPass<L>,
    prepared: &mut PreparedWorkerInput<L::WorkerInput>,
) -> Result<()> {
    if worker.language.rust_batch_worker().is_none()
        || worker.language.worker_read_mode() == WorkerReadMode::LanguageManaged
    {
        return Ok(());
    }
    let witness = state
        .topology_reads
        .get(&prepared.unit.unit_key)
        .ok_or_else(|| StoreError::stale_resolution("Rust worker has no topology witness"))?;
    let reads = witness.reads().to_vec();
    let mut selections = Vec::with_capacity(reads.len());
    for read in &reads {
        if worker.cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust topology capture cancelled"));
        }
        let actual = super::rust_unit_summaries::barrier_topology_read(
            conn,
            &worker.snapshot,
            &*worker.language,
            &worker.epoch,
            read.unit_key,
        )?;
        if actual.selected != read.selected
            || actual.summary != read.summary
            || actual.availability != read.availability
        {
            return Err(StoreError::stale_resolution(format!(
                "Rust topology changed before worker extraction: {read:?}"
            )));
        }
        let selection = conn.prepare_cached("SELECT units.pending,units.selected_unit_id,carried.summary_id FROM temp.rust_unit_summary_units units LEFT JOIN temp.rust_unit_summary_carried carried ON carried.unit_id=units.unit_id AND carried.selected_unit_id=units.selected_unit_id WHERE units.crate_key=?1")?
            .query_row([read.unit_key.as_slice()], |row| Ok(FrozenRustTopologySelection { pending: row.get(0)?, selected_unit_id: row.get(1)?, carried_summary_id: row.get(2)? })).optional()?;
        selections.push(selection);
    }
    prepared.topology_reads = Some(reads);
    prepared.topology_selections = Some(selections);
    Ok(())
}

/// Writer half of a turn: refresh the view for everything committed since the
/// last turn plus the retry keys, then extract the unit's worker input from the
/// current writer state. `None` means the unit failed and the failure is
/// recorded.
fn prepare_turn<L: BatchSummaryLanguage>(
    conn: &Connection,
    bs: &mut BatchState,
    worker: &WorkerPass<L>,
    context: &mut L::PassContext,
    unit_id: i64,
    allow_reuse: bool,
    retry_keys: &[[u8; 32]],
) -> Result<Option<ExtractedUnit<L::WorkerInput>>> {
    let mut keys = std::mem::take(&mut bs.dirty);
    keys.extend_from_slice(retry_keys);
    keys.sort_unstable();
    keys.dedup();
    refresh_shared_view(conn, bs, worker, &keys)?;
    let mut prepared = match worker.language.extract_worker_input(
        context,
        conn,
        &worker.snapshot,
        &worker.epoch,
        &bs.view,
        allow_reuse,
        unit_id,
    ) {
        Ok(prepared) => prepared,
        Err(error) if error.is_busy() || error.is_stale_resolution() => return Err(error),
        Err(error) if error.is_cancelled() => {
            bs.pass.report.cancelled = true;
            return Ok(None);
        }
        Err(error) => {
            record_batch_unit_failure(&mut bs.pass, &*worker.language, unit_id, error);
            let key = bs.staged_keys[&unit_id];
            bs.pass.topology_reads.remove(&key);
            bs.pass.report.failed_unit_keys.push(key);
            return Ok(None);
        }
    };
    if let Some(lookup) = prepared.reusable {
        return Ok(Some(ExtractedUnit::Reuse {
            unit_id,
            unit_key: prepared.unit.unit_key,
            lookup,
        }));
    }
    capture_rust_worker_topology(conn, &bs.pass, worker, &mut prepared)?;
    let mut dependency_keys: Vec<[u8; 32]> = prepared
        .unit
        .dependencies
        .iter()
        .map(|dependency| dependency.unit_key)
        .collect();
    dependency_keys.sort_unstable();
    dependency_keys.dedup();
    refresh_shared_view(conn, bs, worker, &dependency_keys)?;
    #[cfg(any(test, feature = "test-support"))]
    if !allow_reuse {
        let mut refreshed = retry_keys.to_vec();
        refreshed.extend_from_slice(&dependency_keys);
        refreshed.sort_unstable();
        refreshed.dedup();
        RETRY_VIEW_ENTRIES_COPIED.fetch_add(refreshed.len(), Ordering::Relaxed);
    }
    let bytes = worker.language.worker_input_bytes(&prepared);
    prepared.charge = Some(
        brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
            &worker.budget.owner,
            bytes,
        ),
    );
    Ok(Some(ExtractedUnit::Prepared(Box::new(prepared))))
}

/// Bookkeeping after a window unit committed: schedule its readers when its
/// output moved, record what it read, and remember it for the next turn.
#[allow(clippy::too_many_arguments)]
fn window_bookkeeping(
    conn: &Connection,
    bs: &mut BatchState,
    language: &dyn UnitSummaryLanguage,
    unit_id: i64,
    unit_key: [u8; 32],
    slot_changed: bool,
    failed: bool,
    published: &Published,
    recorded: &RecordedReads,
) -> Result<()> {
    if failed && language.rust_batch_worker().is_some() {
        bs.pass.topology_reads.remove(&unit_key);
        bs.pass.failed_units.insert(unit_id);
        bs.pass.report.failed_unit_keys.push(unit_key);
    }
    let moved = published.output_moved || slot_changed;
    if language.rust_batch_worker().is_some() {
        // Rust's topology barrier propagates moved and unavailable providers
        // after publication. Marking all existing readers here would schedule
        // the same carried readers a second time.
        merge_worker_reads(conn, unit_id, recorded)?;
        // A peer in this same window may have moved after this worker's
        // snapshot; retain the shared driver's self-retry for that race.
        mark_self_when_consumed_moved(conn, unit_id, recorded, &bs.wave_moved)?;
    } else {
        if moved {
            mark_readers_of(conn, &unit_key)?;
        }
        merge_worker_reads(conn, unit_id, recorded)?;
        // Defense in depth for peers frozen LiveUnsettled in the same wave.
        mark_self_when_consumed_moved(conn, unit_id, recorded, &bs.wave_moved)?;
    }
    bs.wave_moved.insert(unit_key, moved);
    bs.dirty.push(unit_key);
    Ok(())
}

impl<'a, 'env, L: BatchSummaryLanguage + 'static> BatchPass<'a, 'env, L> {
    /// The sole `BatchPass` construction site, shared by `begin` and the Rust
    /// summary window so both passes start from identical fields.
    #[allow(clippy::too_many_arguments)]
    fn begin_with(
        store: &'a AnalyzerStore,
        worker: Arc<WorkerPass<L>>,
        state: UnitSummaryPassState,
        context: L::PassContext,
        worker_env: &'env L::WorkerEnv<'env>,
        view: PreWaveView,
        staged_keys: Arc<std::collections::HashMap<i64, [u8; 32]>>,
        window_units: usize,
        view_loads: usize,
        started: Instant,
        statements_before: usize,
    ) -> Self {
        Self {
            store,
            worker,
            worker_env,
            context: Arc::new(std::sync::Mutex::new(context)),
            bs: Some(BatchState {
                pass: state,
                view: Arc::new(view),
                wave_moved: Default::default(),
                dirty: Vec::new(),
                staged_keys: Arc::clone(&staged_keys),
            }),
            staged_keys,
            window_units,
            view_loads,
            started,
            statements_before,
            #[cfg(any(test, feature = "test-support"))]
            attempted_units: Default::default(),
            #[cfg(any(test, feature = "test-support"))]
            summary_hook_started: false,
        }
    }

    /// Setup writer job: stage, certify unchanged units, freeze the pre-wave
    /// view and plan the waves.
    #[allow(clippy::too_many_arguments)]
    fn begin(
        store: &'a AnalyzerStore,
        snapshot: &WorkspaceSnapshotId,
        fence: SummaryWriteFence,
        guard: Arc<SummaryPassGuard>,
        budget: super::cache_budget::StoreCacheBudget,
        language: Arc<L>,
        cancellation: &CancellationToken,
        worker_env: &'env L::WorkerEnv<'env>,
    ) -> Result<(Self, Vec<BatchWave>)> {
        let statements = store.statement_counter();
        #[cfg(any(test, feature = "test-support"))]
        let listener = store.batch_summary_listener.lock().unwrap().clone();
        let started = Instant::now();
        let statements_before = statements.count();
        let setup = {
            let snapshot = snapshot.clone();
            let language = Arc::clone(&language);
            let budget = budget.clone();
            let statements = statements.clone();
            store.execute_selection_publication(move |conn| -> Result<_> {
                let _trace = StatementCount::register(conn, &statements);
                initialize_staging(conn)?;
                // The pass state owns the lease for as long as the pass runs: it
                // is dropped only after the final report, on every path.
                let mut state =
                    begin_staged_pass_fenced(conn, &snapshot, fence, &*language, guard)?;
                if language.lang() == "rust" {
                    state.witness_budget = Some(budget.clone());
                }
                state.batch_budget = Some(budget);
                let epoch = state.producer_epoch.clone().unwrap_or_default();
                // Certified-unchanged fast path before any extraction: a warm
                // retained pass settles these units without reading their
                // language rows. Certification only records each candidate's
                // summary. A certified unit stays a normal unsettled unit of
                // its wave; its turn checks the certificate before settling it
                // as unchanged, so cancellation leaves it unsettled and no
                // stale importer can be retired.
                language.stage_unchanged(conn, &snapshot, &epoch)?;
                let keys = conn
                    .prepare_cached(
                        "SELECT unit_id, unit_key FROM temp.unit_schedule_keys ORDER BY unit_id",
                    )?
                    .query_map([], |row| {
                        Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                    .into_iter()
                    .map(|(unit_id, key)| Ok((unit_id, digest_from_row(key)?)))
                    .collect::<Result<Vec<_>>>()?;
                let unkeyed: i64 = conn.query_row(
                    "SELECT count(*) FROM temp.unit_summary_order AS ordered
                     WHERE NOT EXISTS(SELECT 1 FROM temp.unit_schedule_keys AS keys
                                      WHERE keys.unit_id = ordered.unit_id)",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(
                    unkeyed, 0,
                    "a batch language stages a logical key for every unit"
                );
                let key_map: std::collections::HashMap<i64, [u8; 32]> =
                    keys.iter().copied().collect();
                let (view, view_loads) =
                    freeze_pre_wave_view(conn, &snapshot, &*language, &epoch, &keys)?;
                let waves = plan_batch_waves(conn)?;
                let path = super::reader_source_path(conn).ok_or_else(|| {
                    StoreError::new("batch summary driver needs a file-backed analyzer store")
                })?;
                Ok((state, waves, path, epoch, view, view_loads, key_map))
            })?
        };
        let (state, waves, path, epoch, view, view_loads, key_map) = setup;
        let staged_keys = Arc::new(key_map);
        let window_units =
            batch_window_units(budget.owner.capacity_bytes(), language.max_window_units());
        let mut state = state;
        state.report.batch_window_units = window_units;
        #[cfg(any(test, feature = "test-support"))]
        BATCH_WINDOW_UNITS_SEEN.store(window_units, Ordering::Relaxed);
        let worker = Arc::new(WorkerPass {
            language,
            snapshot: snapshot.clone(),
            epoch,
            path,
            budget,
            cancellation: cancellation.clone(),
            statements,
            #[cfg(any(test, feature = "test-support"))]
            listener,
        });
        Ok((
            Self::begin_with(
                store,
                worker,
                state,
                Default::default(),
                worker_env,
                view,
                staged_keys,
                window_units,
                view_loads,
                started,
                statements_before,
            ),
            waves,
        ))
    }

    fn bs(&self) -> &BatchState {
        self.bs.as_ref().expect("the pass state is between jobs")
    }

    fn bs_mut(&mut self) -> &mut BatchState {
        self.bs.as_mut().expect("the pass state is between jobs")
    }

    fn view(&self) -> Arc<PreWaveView> {
        Arc::clone(&self.bs().view)
    }

    /// Whether the pass must stop: the token fired, or a publication already
    /// observed cancellation.
    fn cancelled(&mut self) -> bool {
        if self.bs().pass.report.cancelled || self.worker.cancellation.is_cancelled() {
            self.bs_mut().pass.report.cancelled = true;
            return true;
        }
        false
    }

    /// Run one writer job over the pass state. The pass state travels into the
    /// job and back, so no job runs while a worker holds it.
    fn writer<T: Send + 'static>(
        &mut self,
        job: impl FnOnce(&mut Connection, &mut BatchState) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let mut bs = self.bs.take().expect("the pass state is between jobs");
        let statements = self.worker.statements.clone();
        let cancellation = self.worker.cancellation.clone();
        let (bs, result) = self.store.execute_selection_publication(move |conn| {
            let _cancellation =
                super::rust_unit_summaries::staged::CancellationScope::enter(&cancellation);
            let _trace = StatementCount::register(conn, &statements);
            let result = job(conn, &mut bs);
            (bs, result)
        });
        self.bs = Some(bs);
        result
    }

    /// One wave in logical-key order. Returns `true` when the pass must stop.
    fn run_wave(&mut self, wave: BatchWave) -> Result<bool> {
        let ordered: Vec<(i64, bool)> = wave.ordered;
        self.bs_mut().wave_moved.clear();
        let mut index = 0;
        while index < ordered.len() {
            if self.cancelled() {
                return Ok(true);
            }
            if ordered[index].1 {
                let unit_id = ordered[index].0;
                if self.cyclic_unit(unit_id)? {
                    return Ok(true);
                }
                #[cfg(any(test, feature = "test-support"))]
                self.attempted_units.insert(unit_id);
                index += 1;
                continue;
            }
            let start = index;
            while index < ordered.len() && !ordered[index].1 {
                index += 1;
            }
            let mut windows: std::collections::VecDeque<Vec<(i64, bool)>> = ordered[start..index]
                .chunks(self.window_units)
                .map(|chunk| chunk.to_vec())
                .collect();
            while let Some(window) = windows.pop_front() {
                if self.cancelled() {
                    return Ok(true);
                }
                let (processed, stop) = self.execute_window(&window)?;
                #[cfg(any(test, feature = "test-support"))]
                self.attempted_units
                    .extend(window[..processed].iter().map(|(id, _)| *id));
                if stop {
                    return Ok(true);
                }
                if processed < window.len() {
                    // A mid-window allocation refusal leaves a prefix
                    // extracted. Put only that remainder at the front of the
                    // next window; later windows stay where they are.
                    let rest = window[processed..].to_vec();
                    #[cfg(any(test, feature = "test-support"))]
                    WINDOW_REMAINDER_UNITS_REQUEUED.fetch_add(rest.len(), Ordering::Relaxed);
                    windows.push_front(rest);
                }
            }
        }
        // Refresh only the keys this wave settled; the map persists.
        let unit_ids: Vec<i64> = ordered.iter().map(|(id, _)| *id).collect();
        let worker = Arc::clone(&self.worker);
        let loads = self.writer(move |conn, bs| {
            // A key a turn already refreshed to Settled is skipped below, so
            // reload every committed key that holds a Settled entry: its
            // summary may have changed since.
            let mut dirty = std::mem::take(&mut bs.dirty);
            dirty.sort_unstable();
            dirty.dedup();
            dirty.retain(|key| matches!(bs.view.state(key), Some(PreWaveKeyState::Settled { .. })));
            let view =
                Arc::get_mut(&mut bs.view).expect("all window workers released the pre-wave view");
            let loads = refresh_pre_wave_view(
                conn,
                &worker.snapshot,
                &*worker.language,
                &worker.epoch,
                &unit_ids,
                view,
            )?;
            refresh_view_for_keys(
                conn,
                &worker.snapshot,
                &*worker.language,
                &worker.epoch,
                &dirty,
                view,
            )?;
            Ok(loads)
        })?;
        self.view_loads += loads;
        #[cfg(any(test, feature = "test-support"))]
        for (unit_id, _) in &ordered {
            assert!(
                self.attempted_units.contains(unit_id),
                "wave unit {unit_id} ended without a publication attempt or failure report"
            );
        }
        Ok(false)
    }

    /// One window: extract on the writer, derive on workers outside it, commit
    /// in logical-key order. Returns the units processed and whether the pass
    /// must stop.
    fn execute_window(&mut self, window: &[(i64, bool)]) -> Result<(usize, bool)> {
        let unit_ids: Vec<i64> = window.iter().map(|(id, _)| *id).collect();
        let (extracted, processed) = self.extract_window(unit_ids)?;
        if self.bs().pass.report.cancelled {
            return Ok((processed, true));
        }
        let outcomes = self.derive_window(extracted)?;
        if self.cancelled() {
            return Ok((processed, true));
        }
        // Commit in logical-key order. The first stale unit stops the batch
        // commit and gets its fresh turn now, so no later unit of the window
        // commits before it.
        let stopped = self.commit_derived_window(outcomes)?;
        Ok((processed, stopped))
    }

    /// Combined turns call prepare before opening the fenced Immediate transaction;
    /// `CombinedKind::None` calls neither prepare nor commit. The test hook
    /// runs immediately before writer submission, after the initial cancellation check.
    fn run_combined_commit(
        &mut self,
        staged: Box<StagedWorker<L::TurnPayload>>,
    ) -> Result<CombinedOutcome<L>> {
        let produced = match self.worker.language.combined_kind(&staged.payload) {
            CombinedKind::None => return Ok(CombinedOutcome::Produced(staged)),
            CombinedKind::Produced { .. } => true,
            CombinedKind::NativeThenWriterPublish => false,
        };
        if self.cancelled() {
            return Ok(CombinedOutcome::Cancelled);
        }
        #[cfg(any(test, feature = "test-support"))]
        self.worker
            .language
            .before_commit_combined(self.store, &staged.payload);
        let context = Arc::clone(&self.context);
        let worker = Arc::clone(&self.worker);
        #[cfg(any(test, feature = "test-support"))]
        let mut tx1_hook = combined_tx1_test_hook::take();
        let outcome = self.writer(move |conn, bs| {
            let mut staged = staged;
            if worker.cancellation.is_cancelled() || bs.pass.report.cancelled {
                bs.pass.report.cancelled = true;
                return Ok(CombinedOutcome::Cancelled);
            }
            let timing = worker
                .language
                .prepare_combined_commit(conn, &staged.payload)?;
            #[cfg(any(test, feature = "test-support"))]
            let mut test_hook_armed = false;
            let result = run_fenced_writer_tx(
                conn,
                bs.pass.fence,
                &worker.snapshot,
                &worker.cancellation,
                |tx| {
                    let witness = match worker.language.combined_kind(&staged.payload) {
                        CombinedKind::Produced { witness } => {
                            assert!(produced, "combined kind changed");
                            witness
                        }
                        CombinedKind::NativeThenWriterPublish => {
                            assert!(!produced, "combined kind changed");
                            None
                        }
                        CombinedKind::None => panic!("combined kind changed"),
                    };
                    if produced {
                        let validation = verify_combined_reads(tx, bs, &worker, &staged, witness)?;
                        if !matches!(validation, CombinedValidation::Current) {
                            return Ok(FencedDecision::Rollback(CombinedTxResult::Invalid(
                                validation,
                            )));
                        }
                    }
                    let result = worker.language.commit_combined(
                        tx,
                        &mut context.lock().unwrap(),
                        &mut staged.payload,
                    )?;
                    if matches!(result.decision, CombinedCommitDecision::Rollback) {
                        return Ok(FencedDecision::Rollback(CombinedTxResult::NativeFailure));
                    }
                    let mut summary_error = None;
                    if produced {
                        let witness = match worker.language.combined_kind(&staged.payload) {
                            CombinedKind::Produced { witness } => witness,
                            _ => unreachable!(),
                        };
                        let validation =
                            verify_staged_before_combined(tx, bs, &worker, &staged, witness)?;
                        match validation {
                            CombinedValidation::Current => {}
                            CombinedValidation::Refused(error)
                                if worker.language.rust_batch_worker().is_some() =>
                            {
                                summary_error = Some(error);
                            }
                            other => {
                                return Ok(FencedDecision::Rollback(CombinedTxResult::Invalid(
                                    other,
                                )));
                            }
                        }
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    if let Some(hook) = tx1_hook.take() {
                        hook(tx);
                        test_hook_armed = true;
                    }
                    Ok(FencedDecision::Commit(CombinedTxResult::Committed(
                        result,
                        summary_error,
                    )))
                },
            );
            #[cfg(any(test, feature = "test-support"))]
            if test_hook_armed {
                conn.commit_hook(None::<fn() -> bool>)?;
            }
            let result = result?;
            match result {
                FencedDecision::Rollback(CombinedTxResult::NativeFailure) => {
                    drop(timing);
                    Ok(CombinedOutcome::Refused)
                }
                FencedDecision::Cancelled
                | FencedDecision::Rollback(CombinedTxResult::Invalid(
                    CombinedValidation::Cancelled,
                )) => {
                    bs.pass.report.cancelled = true;
                    drop(timing);
                    Ok(CombinedOutcome::Cancelled)
                }
                FencedDecision::Rollback(CombinedTxResult::Invalid(CombinedValidation::Stale(
                    retry_keys,
                ))) => {
                    let stale = StaleUnit {
                        unit_id: staged.unit_id,
                        unit_key: staged.unit_key,
                        retry_keys,
                    };
                    drop(timing);
                    drop(staged);
                    Ok(CombinedOutcome::Stale(stale))
                }
                FencedDecision::Rollback(CombinedTxResult::Invalid(
                    CombinedValidation::Refused(error),
                )) => {
                    let label = format!("{} unit {}", worker.language.lang(), staged.unit_id);
                    let cause = if error.is_missing_required_source_facts() {
                        UnitSummaryFailureCause::MissingRequiredSourceFacts
                    } else {
                        UnitSummaryFailureCause::Other(error.kind)
                    };
                    drop(timing);
                    record_refusal(bs, staged.unit_id, label, error.to_string(), cause);
                    Ok(CombinedOutcome::Refused)
                }
                FencedDecision::Commit(CombinedTxResult::Committed(result, summary_error)) => {
                    let witness = match worker.language.combined_kind(&staged.payload) {
                        CombinedKind::Produced { witness } => {
                            witness.map(|w| (staged.unit_key, w.0.clone()))
                        }
                        _ => None,
                    };
                    let payload = std::mem::take(&mut staged.payload);
                    let mut context = context.lock().unwrap();
                    let token = if let Some(tail) = result.tail {
                        let mut publish = AttestedPublishContext {
                            state: &mut bs.pass,
                            snapshot: &worker.snapshot,
                            cancellation: &worker.cancellation,
                            statements: &worker.statements,
                        };
                        worker.language.after_combined_commit(
                            &mut publish,
                            conn,
                            &mut context,
                            tail,
                            payload,
                            summary_error,
                            timing,
                        )?
                    } else {
                        drop(timing);
                        None
                    };
                    // The handoff changed this key even if summary publication fails or retries.
                    bs.dirty.push(staged.unit_key);
                    #[cfg(any(test, feature = "test-support"))]
                    if produced {
                        let mut publish = AttestedPublishContext {
                            state: &mut bs.pass,
                            snapshot: &worker.snapshot,
                            cancellation: &worker.cancellation,
                            statements: &worker.statements,
                        };
                        if worker.language.check_forced_refusal_after_combined_commit(
                            &mut publish,
                            &mut context,
                            staged.unit_key,
                        ) == CombinedPostCommitAction::Refused
                        {
                            bs.pass.topology_reads.remove(&staged.unit_key);
                            return Ok(CombinedOutcome::Refused);
                        }
                    }
                    if let Some((key, witness)) = witness {
                        bs.pass.topology_reads.insert(key, witness);
                    }
                    if let Some(token) = token {
                        #[cfg(any(test, feature = "test-support"))]
                        return Ok(CombinedOutcome::PendingAttested(staged, token));
                        #[cfg(not(any(test, feature = "test-support")))]
                        return publish_combined_attested(
                            conn,
                            bs,
                            &worker,
                            &mut context,
                            *staged,
                            token,
                        );
                    }
                    Ok(CombinedOutcome::Produced(staged))
                }
                _ => unreachable!("invalid combined transaction decision"),
            }
        })?;
        #[cfg(any(test, feature = "test-support"))]
        let outcome = match outcome {
            CombinedOutcome::Produced(staged) => {
                if !self.summary_hook_started {
                    self.worker
                        .language
                        .before_combined_summary_publish(self.store, &self.worker.snapshot);
                    self.summary_hook_started = true;
                }
                CombinedOutcome::Produced(staged)
            }
            CombinedOutcome::PendingAttested(staged, token) => {
                if !self.summary_hook_started {
                    self.worker
                        .language
                        .before_combined_summary_publish(self.store, &self.worker.snapshot);
                    self.summary_hook_started = true;
                }
                let context = Arc::clone(&self.context);
                let worker = Arc::clone(&self.worker);
                self.writer(move |conn, bs| {
                    publish_combined_attested(
                        conn,
                        bs,
                        &worker,
                        &mut context.lock().unwrap(),
                        *staged,
                        token,
                    )
                })?
            }
            other => other,
        };
        Ok(outcome)
    }

    fn retry_stale_turn(&mut self, stale: StaleUnit) -> Result<bool> {
        let StaleUnit {
            unit_id,
            unit_key,
            retry_keys,
        } = stale;
        match self.turn(unit_id, false, retry_keys)? {
            TurnOutcome::Committed {
                published,
                slot_changed,
                recorded,
                failed,
                ..
            } => {
                let worker = Arc::clone(&self.worker);
                self.writer(move |conn, bs| {
                    window_bookkeeping(
                        conn,
                        bs,
                        &*worker.language,
                        unit_id,
                        unit_key,
                        slot_changed,
                        failed,
                        &published,
                        &recorded,
                    )
                })?;
            }
            TurnOutcome::Refused => {}
            TurnOutcome::Cancelled => return Ok(true),
            TurnOutcome::Stale(_) => {
                return Err(StoreError::stale_resolution(format!(
                    "{} unit {unit_id} stayed stale after a refreshed retry",
                    self.worker.language.lang()
                )));
            }
        }
        Ok(false)
    }

    fn commit_derived_window(
        &mut self,
        outcomes: Vec<WindowOutcome<L::TurnPayload>>,
    ) -> Result<bool> {
        let mut pending: std::collections::VecDeque<_> = outcomes.into();
        while !pending.is_empty() {
            let mut prefix = std::collections::VecDeque::new();
            let mut combined = None;
            while let Some(outcome) = pending.pop_front() {
                match outcome {
                    WindowOutcome::Staged(staged)
                        if !matches!(
                            self.worker.language.combined_kind(&staged.payload),
                            CombinedKind::None
                        ) =>
                    {
                        combined = Some(staged);
                        break;
                    }
                    other => prefix.push_back(other),
                }
            }
            if !prefix.is_empty() {
                let (stale, rest) = self.commit_window(prefix)?;
                if self.bs().pass.report.cancelled {
                    return Ok(true);
                }
                if let Some(stale) = stale {
                    if self.retry_stale_turn(stale)? {
                        return Ok(true);
                    }
                    if let Some(staged) = combined {
                        pending.push_front(WindowOutcome::Staged(staged));
                    }
                    for outcome in rest.into_iter().rev() {
                        pending.push_front(outcome);
                    }
                    continue;
                }
            }
            if let Some(staged) = combined {
                match self.run_combined_commit(staged)? {
                    CombinedOutcome::Cancelled => return Ok(true),
                    CombinedOutcome::Refused => {}
                    CombinedOutcome::Stale(stale) => {
                        if self.retry_stale_turn(stale)? {
                            return Ok(true);
                        }
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    CombinedOutcome::PendingAttested(..) => {
                        unreachable!("attested handoff completed")
                    }
                    CombinedOutcome::Attested {
                        unit_id,
                        unit_key,
                        published,
                        failed,
                        slot_changed,
                        recorded,
                    } => {
                        let worker = Arc::clone(&self.worker);
                        self.writer(move |conn, bs| {
                            window_bookkeeping(
                                conn,
                                bs,
                                &*worker.language,
                                unit_id,
                                unit_key,
                                slot_changed,
                                failed,
                                &published,
                                &recorded,
                            )
                        })?;
                    }
                    CombinedOutcome::Produced(staged) => {
                        let (stale, rest) =
                            self.commit_window([WindowOutcome::Staged(staged)].into())?;
                        if self.bs().pass.report.cancelled {
                            return Ok(true);
                        }
                        if let Some(stale) = stale
                            && self.retry_stale_turn(stale)?
                        {
                            return Ok(true);
                        }
                        for outcome in rest.into_iter().rev() {
                            pending.push_front(outcome);
                        }
                    }
                }
            }
        }
        Ok(false)
    }

    fn extract_window(
        &mut self,
        unit_ids: Vec<i64>,
    ) -> Result<(Vec<Extraction<L::WorkerInput>>, usize)> {
        let worker = Arc::clone(&self.worker);
        let context = Arc::clone(&self.context);
        self.writer(move |conn, bs| {
            let context = context.lock().unwrap();
            #[cfg(any(test, feature = "test-support"))]
            let _batch_trace = worker.listener.clone().map(|listener| {
                brokk_bifrost_core::cache_db::sql_profile::attach_listener(conn, listener)
            });
            let mut extracted = Vec::with_capacity(unit_ids.len());
            let mut processed = 0;
            for unit_id in unit_ids {
                let certified: Option<i64> = if worker.language.rust_batch_worker().is_some() { None } else { conn
                    .query_row(
                        "SELECT summary_id FROM temp.unit_summary_candidates
                         WHERE unit_id = ?1",
                        [unit_id],
                        |row| row.get(0),
                    )
                    .optional()?
                    .flatten() };
                if let Some(summary_id) = certified {
                    bs.pass.report.certificate_checks += 1;
                    let (holds, rows) = certificate_holds(
                        conn,
                        &worker.snapshot,
                        &*worker.language,
                        &worker.epoch,
                        unit_id,
                        summary_id,
                        &bs.pass.failed_units,
                    )?;
                    bs.pass.report.certificate_dependency_rows += rows;
                    if holds {
                        // A later turn of this wave must see the settled unit.
                        let unit_key = settle_unchanged_direct(conn, unit_id, summary_id)?;
                        bs.dirty.push(unit_key);
                        bs.pass.report.unchanged += 1;
                        processed += 1;
                        continue;
                    }
                }
                match worker.language.extract_worker_input(
                    &context,
                    conn,
                    &worker.snapshot,
                    &worker.epoch,
                    &bs.view,
                    true,
                    unit_id,
                ) {
                    Ok(mut prepared) => match prepared.reusable {
                        Some(lookup) => {
                            processed += 1;
                            extracted.push(Ok(ExtractedUnit::Reuse {
                                unit_id,
                                unit_key: prepared.unit.unit_key,
                                lookup,
                            }));
                        }
                        None => {
                            capture_rust_worker_topology(conn, &bs.pass, &worker, &mut prepared)?;
                            let bytes = worker.language.worker_input_bytes(&prepared);
                            let charge = if processed == 0 {
                                brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                                    &worker.budget.owner,
                                    bytes,
                                )
                            } else {
                                brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                                    &worker.budget.owner,
                                    bytes,
                                )
                            };
                            if processed > 0 && charge.resident_refused() {
                                break;
                            }
                            #[cfg(any(test, feature = "test-support"))]
                            BUDGET_CHARGES.fetch_add(1, Ordering::Relaxed);
                            prepared.charge = Some(charge);
                            processed += 1;
                            extracted.push(Ok(ExtractedUnit::Prepared(Box::new(prepared))));
                        }
                    },
                    Err(error) => {
                        if error.is_busy() || error.is_stale_resolution() {
                            return Err(error);
                        }
                        if error.is_cancelled() {
                            bs.pass.report.cancelled = true;
                            break;
                        }
                        let cause = if error.is_missing_required_source_facts() {
                            UnitSummaryFailureCause::MissingRequiredSourceFacts
                        } else {
                            UnitSummaryFailureCause::Other(error.kind)
                        };
                        processed += 1;
                        extracted.push(Err((
                            unit_id,
                            format!("{} unit {unit_id}", worker.language.lang()),
                            error.to_string(),
                            cause,
                        )));
                    }
                }
            }
            Ok((extracted, processed))
        })
    }

    /// Derive a window's prepared units on the batch pool, outside the writer.
    /// Reader permits bound only units that borrow a reader connection; they
    /// return before the commit job starts.
    fn derive_window(
        &self,
        extracted: Vec<Extraction<L::WorkerInput>>,
    ) -> Result<Vec<WindowOutcome<L::TurnPayload>>> {
        use rayon::prelude::*;
        let worker = Arc::clone(&self.worker);
        let worker_env = self.worker_env;
        let view = self.view();
        let mut extracted = extracted;
        let read_workers = if worker.language.worker_read_mode() == WorkerReadMode::DriverManaged {
            extracted.len()
        } else {
            0
        };
        let permits = self.store.acquire_worker_reader_permits(read_workers)?;
        // A no-read language (Go) can run a whole window in parallel; the pool
        // width bounds it.
        let chunk = if permits.is_empty() {
            extracted.len().max(1)
        } else {
            permits.len().max(1)
        };
        let mut chunks = Vec::new();
        while !extracted.is_empty() {
            let take = chunk.min(extracted.len());
            chunks.push(extracted.drain(..take).collect::<Vec<_>>());
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            let prepared = chunks
                .iter()
                .map(|chunk| {
                    chunk
                        .iter()
                        .filter(|item| matches!(item, Ok(ExtractedUnit::Prepared(_))))
                        .count()
                })
                .max()
                .unwrap_or(0);
            BATCH_WINDOW_PREPARED_UNITS_MAX.fetch_max(prepared, Ordering::Relaxed);
        }
        let outcomes = dispatch_on_batch_pool(move || {
            let mut outcomes = Vec::new();
            for chunk in chunks {
                let chunk_outcomes = chunk
                    .into_par_iter()
                    .map(|item| match item {
                        Ok(ExtractedUnit::Reuse {
                            unit_id,
                            unit_key,
                            lookup,
                        }) => WindowOutcome::Reuse {
                            unit_id,
                            unit_key,
                            lookup,
                        },
                        Err((unit_id, label, message, cause)) => WindowOutcome::Refused {
                            unit_id,
                            label,
                            message,
                            cause,
                        },
                        Ok(ExtractedUnit::Prepared(prepared)) => {
                            derive_prepared_unit(worker_env, &worker, &view, *prepared)
                        }
                    })
                    .collect::<Vec<_>>();
                outcomes.extend(chunk_outcomes);
            }
            outcomes
        });
        drop(permits);
        Ok(outcomes)
    }

    /// Commit a window's outcomes in order, stopping at the first unit whose
    /// snapshot went stale. That unit commits nothing; it comes back with the
    /// outcomes after it, none of which was touched, for a fresh turn.
    fn commit_window(
        &mut self,
        outcomes: std::collections::VecDeque<WindowOutcome<L::TurnPayload>>,
    ) -> Result<CommitWindowOutcome<L::TurnPayload>> {
        let worker = Arc::clone(&self.worker);
        self.writer(move |conn, bs| {
            let mut outcomes = outcomes;
            while let Some(outcome) = outcomes.pop_front() {
                if worker.cancellation.is_cancelled() {
                    bs.pass.report.cancelled = true;
                    break;
                }
                match outcome {
                    WindowOutcome::Retry {
                        unit_id,
                        unit_key,
                        retry_keys,
                    } => {
                        return Ok((
                            Some(StaleUnit {
                                unit_id,
                                unit_key,
                                retry_keys,
                            }),
                            outcomes,
                        ));
                    }
                    WindowOutcome::Abort(error) => return Err(error),
                    WindowOutcome::Skipped => {}
                    WindowOutcome::Cancelled => {
                        bs.pass.report.cancelled = true;
                        break;
                    }
                    WindowOutcome::Refused {
                        unit_id,
                        label,
                        message,
                        cause,
                    } => record_refusal(bs, unit_id, label, message, cause),
                    WindowOutcome::Reuse {
                        unit_id,
                        unit_key,
                        lookup,
                        ..
                    } => {
                        match commit_unit(conn, bs, &worker, CommitItem::Reuse { unit_id, lookup })?
                        {
                            Committed::Published {
                                published,
                                slot_changed,
                                failed,
                            } => {
                                let recorded = recorded_reads_from_temp(conn, unit_id)?;
                                window_bookkeeping(
                                    conn,
                                    bs,
                                    &*worker.language,
                                    unit_id,
                                    unit_key,
                                    slot_changed,
                                    failed,
                                    &published,
                                    &recorded,
                                )?;
                            }
                            Committed::Stale => {
                                let mut retry_keys =
                                    recorded_keys(&recorded_reads_from_temp(conn, unit_id)?);
                                extend_retry_witness(
                                    &mut retry_keys,
                                    bs.pass.topology_reads.get(&unit_key),
                                );
                                return Ok((
                                    Some(StaleUnit {
                                        unit_id,
                                        unit_key,
                                        retry_keys,
                                    }),
                                    outcomes,
                                ));
                            }
                        }
                    }
                    WindowOutcome::Staged(staged) => {
                        let unit_id = staged.unit_id;
                        let unit_key = staged.unit_key;
                        let recorded = staged.recorded.clone();
                        match commit_unit(conn, bs, &worker, CommitItem::Staged(staged))? {
                            Committed::Published {
                                published,
                                slot_changed,
                                failed,
                            } => {
                                window_bookkeeping(
                                    conn,
                                    bs,
                                    &*worker.language,
                                    unit_id,
                                    unit_key,
                                    slot_changed,
                                    failed,
                                    &published,
                                    &recorded,
                                )?;
                            }
                            Committed::Stale => {
                                let mut retry_keys = recorded_keys(&recorded);
                                extend_retry_witness(
                                    &mut retry_keys,
                                    bs.pass.topology_reads.get(&unit_key),
                                );
                                return Ok((
                                    Some(StaleUnit {
                                        unit_id,
                                        unit_key,
                                        retry_keys,
                                    }),
                                    outcomes,
                                ));
                            }
                        }
                    }
                }
            }
            Ok((None, outcomes))
        })
    }

    /// One unit as writer prepare, one worker turn outside the writer on the
    /// latest settled view, and a fenced writer commit. The writer is never
    /// held while the worker derives, and a stale snapshot is never committed.
    fn turn(
        &mut self,
        unit_id: i64,
        allow_reuse: bool,
        retry_keys: Vec<[u8; 32]>,
    ) -> Result<TurnOutcome> {
        if self.cancelled() {
            return Ok(TurnOutcome::Cancelled);
        }
        let worker = Arc::clone(&self.worker);
        let prepared = self.writer({
            let worker = Arc::clone(&worker);
            let context = Arc::clone(&self.context);
            move |conn, bs| {
                prepare_turn(
                    conn,
                    bs,
                    &worker,
                    &mut context.lock().unwrap(),
                    unit_id,
                    allow_reuse,
                    &retry_keys,
                )
            }
        })?;
        let item = match prepared {
            None if self.bs().pass.report.cancelled => return Ok(TurnOutcome::Cancelled),
            None => return Ok(TurnOutcome::Refused),
            Some(ExtractedUnit::Reuse {
                unit_id, lookup, ..
            }) => CommitItem::Reuse { unit_id, lookup },
            Some(ExtractedUnit::Prepared(prepared)) => {
                let view = self.view();
                let permits = self.store.acquire_worker_reader_permits(usize::from(
                    worker.language.worker_read_mode() == WorkerReadMode::DriverManaged,
                ))?;
                let outcome = {
                    let worker = Arc::clone(&worker);
                    let worker_env = self.worker_env;
                    dispatch_on_batch_pool(move || {
                        derive_prepared_unit(worker_env, &worker, &view, *prepared)
                    })
                };
                drop(permits);
                match outcome {
                    WindowOutcome::Abort(error) => return Err(error),
                    WindowOutcome::Skipped => return Ok(TurnOutcome::Refused),
                    WindowOutcome::Cancelled => {
                        self.bs_mut().pass.report.cancelled = true;
                        return Ok(TurnOutcome::Cancelled);
                    }
                    WindowOutcome::Refused {
                        unit_id,
                        label,
                        message,
                        cause,
                    } => {
                        self.writer(move |_, bs| {
                            record_refusal(bs, unit_id, label, message, cause);
                            Ok(())
                        })?;
                        return Ok(TurnOutcome::Refused);
                    }
                    WindowOutcome::Staged(staged) => CommitItem::Staged(staged),
                    WindowOutcome::Retry { retry_keys, .. } => {
                        return Ok(TurnOutcome::Stale(retry_keys));
                    }
                    WindowOutcome::Reuse { .. } => {
                        unreachable!("a derived worker never reports a reuse hit")
                    }
                }
            }
        };
        if self.cancelled() {
            return Ok(TurnOutcome::Cancelled);
        }
        let item = match item {
            CommitItem::Staged(staged)
                if !matches!(
                    worker.language.combined_kind(&staged.payload),
                    CombinedKind::None
                ) =>
            {
                match self.run_combined_commit(staged)? {
                    CombinedOutcome::Produced(staged) => CommitItem::Staged(staged),
                    CombinedOutcome::Attested {
                        unit_key,
                        published,
                        failed,
                        slot_changed,
                        recorded,
                        ..
                    } => {
                        return Ok(TurnOutcome::Committed {
                            unit_key,
                            published,
                            failed,
                            slot_changed,
                            recorded,
                        });
                    }
                    CombinedOutcome::Stale(stale) => {
                        return Ok(TurnOutcome::Stale(stale.retry_keys));
                    }
                    CombinedOutcome::Cancelled => return Ok(TurnOutcome::Cancelled),
                    CombinedOutcome::Refused => return Ok(TurnOutcome::Refused),
                    #[cfg(any(test, feature = "test-support"))]
                    CombinedOutcome::PendingAttested(..) => {
                        unreachable!("attested handoff completed")
                    }
                }
            }
            other => other,
        };
        let (unit_key, staged_recorded) = match &item {
            CommitItem::Staged(staged) => (staged.unit_key, Some(staged.recorded.clone())),
            CommitItem::Reuse { unit_id, .. } => (self.staged_keys[unit_id], None),
        };
        self.writer(move |conn, bs| {
            Ok(match commit_unit(conn, bs, &worker, item)? {
                Committed::Published {
                    published,
                    failed,
                    slot_changed,
                } => TurnOutcome::Committed {
                    unit_key,
                    published,
                    failed,
                    slot_changed,
                    recorded: match staged_recorded {
                        Some(recorded) => recorded,
                        None => recorded_reads_from_temp(conn, unit_id)?,
                    },
                },
                Committed::Stale => {
                    let mut keys = match &staged_recorded {
                        Some(recorded) => recorded_keys(recorded),
                        None => recorded_keys(&recorded_reads_from_temp(conn, unit_id)?),
                    };
                    extend_retry_witness(&mut keys, bs.pass.topology_reads.get(&unit_key));
                    TurnOutcome::Stale(keys)
                }
            })
        })
    }

    /// A turn on the latest view, with one fresh turn when the first commit
    /// found its snapshot stale. A second stale commit is an error.
    fn settled_turn(&mut self, unit_id: i64) -> Result<TurnOutcome> {
        match self.turn(unit_id, true, Vec::new())? {
            TurnOutcome::Stale(retry_keys) => match self.turn(unit_id, false, retry_keys)? {
                TurnOutcome::Stale(_) => Err(StoreError::stale_resolution(format!(
                    "{} unit {unit_id} stayed stale after a refreshed retry",
                    self.worker.language.lang()
                ))),
                outcome => Ok(outcome),
            },
            outcome => Ok(outcome),
        }
    }

    /// A cyclic unit: its members commit one at a time, each deriving on the
    /// view that already holds the peers committed before it. Returns `true`
    /// when the pass must stop.
    fn cyclic_unit(&mut self, unit_id: i64) -> Result<bool> {
        let outcome = self.settled_turn(unit_id)?;
        let staged_keys = Arc::clone(&self.staged_keys);
        let (published, failed, slot_changed) = match outcome {
            TurnOutcome::Cancelled => return Ok(true),
            TurnOutcome::Stale(_) => unreachable!("a settled turn reports stale as an error"),
            TurnOutcome::Committed {
                published,
                failed,
                slot_changed,
                ..
            } => (Some(published), failed, slot_changed),
            TurnOutcome::Refused => (None, true, false),
        };
        self.writer(move |conn, bs| {
            if failed {
                bs.pass.failed_units.insert(unit_id);
            }
            let output_moved = published.is_some_and(|published| published.output_moved);
            let unit_key = staged_keys.get(&unit_id).copied();
            if output_moved || failed {
                if failed {
                    #[cfg(any(test, feature = "test-support"))]
                    CYCLIC_KEY_LOOKUPS.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(unit_key) = unit_key {
                    mark_readers_of(conn, &unit_key)?;
                }
                conn.prepare_cached(MARK_DEPENDENTS_SQL)?
                    .execute(params![unit_id, 1])?;
            } else if slot_changed && let Some(unit_key) = unit_key {
                // The unit became available with an unchanged output: a peer
                // that already ran and read it unavailable must run again. A
                // dependent that has not run yet is untouched.
                mark_readers_of(conn, &unit_key)?;
            }
            bs.dirty.extend(unit_key);
            Ok(())
        })?;
        Ok(false)
    }

    /// The fixpoint rounds, each re-derivation a turn. The rounds, the
    /// stranded-unit withdrawal and the dependents marking are the serial
    /// driver's.
    fn fixpoint(&mut self) -> Result<()> {
        let rounds = self.worker.language.fixpoint_rounds();
        let mut min_round = 1_i64;
        while min_round <= rounds {
            let next_round: Option<i64> = self.writer(move |conn, _| {
                Ok(conn
                    .prepare_cached(NEXT_FIXPOINT_ROUND_SQL)?
                    .query_row([min_round], |row| row.get(0))?)
            })?;
            let Some(round) = next_round else {
                return Ok(());
            };
            if round > rounds {
                break;
            }
            {
                let report = &mut self.bs_mut().pass.report;
                report.fixpoint_rounds = report.fixpoint_rounds.max(round as usize);
            }
            let mut after = 0_i64;
            loop {
                if self.cancelled() {
                    return Ok(());
                }
                let next: Option<(i64, i64)> = self.writer(move |conn, _| {
                    Ok(conn
                        .prepare_cached(NEXT_FIXPOINT_UNIT_SQL)?
                        .query_row(params![round, after], |row| Ok((row.get(0)?, row.get(1)?)))
                        .optional()?)
                })?;
                let Some((ordinal, unit_id)) = next else {
                    break;
                };
                after = ordinal;
                let outcome = self.settled_turn(unit_id)?;
                let staged_keys = Arc::clone(&self.staged_keys);
                let (published, unit_key, refused, slot_changed) = match outcome {
                    TurnOutcome::Cancelled => return Ok(()),
                    TurnOutcome::Stale(_) => {
                        unreachable!("a settled turn reports stale as an error")
                    }
                    TurnOutcome::Committed {
                        published,
                        unit_key,
                        failed,
                        slot_changed,
                        ..
                    } => (published, Some(unit_key), failed, slot_changed),
                    // A refused unit's turn is consumed; its failure is recorded.
                    TurnOutcome::Refused => (
                        Published {
                            republished: false,
                            output_moved: false,
                            consumed_turn: true,
                        },
                        staged_keys.get(&unit_id).copied(),
                        true,
                        false,
                    ),
                };
                self.writer(move |conn, bs| {
                    // Dependency-deferred turns retain their marker until the
                    // scheduler retries them.
                    if published.consumed_turn {
                        conn.prepare_cached(
                            "DELETE FROM temp.unit_summary_fixpoint WHERE round=?1 AND unit_id=?2",
                        )?
                        .execute(params![round, unit_id])?;
                    }
                    bs.pass.report.rederived += usize::from(published.republished);
                    if refused {
                        // The unit's prior summary describes obsolete inputs:
                        // withdraw it and requeue everything that read it.
                        if let Some(unit_key) = unit_key {
                            bs.pass.report.failed_unit_keys.push(unit_key);
                        }
                        withdraw_refused_unit(conn, unit_id, round + 1)?;
                    } else if published.output_moved || slot_changed {
                        conn.prepare_cached(MARK_DEPENDENTS_SQL)?
                            .execute(params![unit_id, round + 1])?;
                    }
                    bs.dirty.extend(unit_key);
                    Ok(())
                })?;
                if self.cancelled() {
                    return Ok(());
                }
            }
            min_round = round + 1;
        }
        if !self.bs().pass.needs_topology.is_empty() {
            return Ok(());
        }
        let worker = Arc::clone(&self.worker);
        self.writer(move |conn, bs| {
            withdraw_stranded(conn, &mut bs.pass.report, &*worker.language, rounds)
        })
    }

    /// Settle the pass: seed the fixpoint, run its rounds as turns, then retire
    /// what the pass did not settle and assemble the report.
    fn finish(mut self) -> Result<UnitSummaryReconciliation> {
        let worker = Arc::clone(&self.worker);
        self.writer({
            let worker = Arc::clone(&worker);
            move |conn, bs| begin_settle(conn, &mut bs.pass, &worker.snapshot)
        })?;
        {
            let report = &self.bs().pass.report;
            if report.units > 0 && !report.cancelled {
                self.fixpoint()?;
            }
        }
        let staged_keys = Arc::clone(&self.staged_keys);
        let view_loads = self.view_loads;
        let started = self.started;
        let statements_before = self.statements_before;
        self.writer(move |conn, bs| {
            end_settle(&mut bs.pass, &*worker.language);
            let mut report = retire_pass(
                conn,
                &mut bs.pass,
                &worker.snapshot,
                &*worker.language,
                &worker.cancellation,
            )?;
            if !report.cancelled && bs.pass.needs_topology.is_empty() {
                let mut unsettled = conn.prepare_cached(
                    "SELECT unit_key IS NULL FROM temp.unit_summary_order WHERE unit_id = ?1",
                )?;
                for unit_id in &bs.pass.failed_units {
                    if unsettled.query_row([unit_id], |row| row.get::<_, bool>(0))?
                        && let Some(key) = staged_keys.get(unit_id)
                    {
                        report.failed_unit_keys.push(*key);
                    }
                }
                report.failed_unit_keys.sort_unstable();
                report.failed_unit_keys.dedup();
            }
            report.elapsed = started.elapsed();
            report.statements = worker.statements.count().saturating_sub(statements_before);
            report.batch_view_loads = view_loads;
            Ok(report)
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn write_graph_fixture_rust_context(
    conn: &Connection,
    summary_id: i64,
) -> Result<usize> {
    Ok(conn.execute(
        "INSERT OR REPLACE INTO rust_resolution_unit_summary_contexts
         (summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
         VALUES(?1,'lib','fixture','2021','std',jsonb('[]'),1,0)",
        [summary_id],
    )?)
}

#[cfg(test)]
mod reconciliation_report_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    struct FixtureUnit {
        key: [u8; 32],
        input: u8,
        surface: u8,
    }

    #[derive(Clone)]
    struct Fixture(Arc<Mutex<Vec<FixtureUnit>>>);

    impl UnitSummaryLanguage for Fixture {
        fn uses_rust_feature_roster(&self) -> bool {
            false
        }
        fn write_language_rows(
            &self,
            conn: &Connection,
            _: &WorkspaceSnapshotId,
            _: &UnitInputs,
            _: &[ConsumedDependency],
            summary_id: i64,
            _: &UnitOutputs,
            _: &mut ForeignReader<'_>,
        ) -> Result<usize> {
            write_graph_fixture_rust_context(conn, summary_id)
        }
        fn write_language_version(
            &self,
            conn: &Connection,
            _: &WorkspaceSnapshotId,
            _: &UnitInputs,
            summary_id: i64,
        ) -> Result<usize> {
            // These graph-only fixture units have an empty, uncapped target walk.
            Ok(conn.execute(
                "INSERT OR REPLACE INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
                [summary_id],
            )?)
        }
        fn lang(&self) -> &'static str {
            "rust"
        }
        fn unit_kind(&self) -> &'static str {
            "rust_crate"
        }
        fn derivation_identity(&self) -> [u8; 32] {
            [1; 32]
        }
        fn stage(&self, conn: &Connection, _: &WorkspaceSnapshotId) -> Result<()> {
            for (ordinal, _) in self.0.lock().unwrap().iter().enumerate() {
                conn.execute(
                    "INSERT INTO temp.unit_summary_work(unit_id) VALUES(?1)",
                    [ordinal as i64 + 1],
                )?;
            }
            Ok(())
        }
        fn inputs(
            &self,
            _: &Connection,
            _: &WorkspaceSnapshotId,
            unit_id: i64,
        ) -> Result<UnitInputs> {
            let FixtureUnit { key, input, .. } = self.0.lock().unwrap()[unit_id as usize - 1];
            Ok(UnitInputs {
                unit_id,
                unit_key: key,
                label: format!("crate-{unit_id}"),
                members: vec![],
                input_files: Vec::new(),
                reads: vec![UnitRead {
                    kind: "configuration",
                    key_digest: [0; 32],
                    digest: [input; 32],
                }],
                dependencies: vec![],
                dependency_names: vec![],
                containers: vec![],
                placements: vec![],
            })
        }
        fn derive(
            &self,
            _: &Connection,
            _: &WorkspaceSnapshotId,
            unit: &UnitInputs,
            _: &[ConsumedDependency],
            _: &str,
            _: &mut ForeignReader<'_>,
        ) -> Result<UnitOutputs> {
            let surface = self.0.lock().unwrap()[unit.unit_id as usize - 1].surface;
            if surface == u8::MAX {
                return Err(StoreError::missing_required_source_facts(
                    "fixture unavailable",
                ));
            }
            Ok(UnitOutputs {
                exports: vec![],
                imports: vec![],
                gaps: vec![],
                complete: true,
                rust_attestation: None,
                public_surface_digest: Some([surface; 32]),
                derived_rows: None,
            })
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: adding a Rust unit invalidates the current and later root route certificates"
    )]
    fn inserting_an_absent_unit_revokes_current_and_future_root_route_coverage() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let fixture = Fixture(Arc::new(Mutex::new(vec![FixtureUnit {
            key: [1; 32],
            input: 1,
            surface: 1,
        }])));
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 2,
        };
        let mut conn = store.conn.lock().unwrap();
        conn.execute_batch(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','fixture');
             INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
             SELECT replace(printf('%064d',0),'0','a'),'rust',0,column1 FROM (VALUES(1),(2),(3));",
        )
        .unwrap();
        {
            let _owner = super::super::sealed_families::Scope::new(
                &conn,
                super::super::sealed_families::Owner::UnitSummary,
            );
            conn.execute(
                "INSERT INTO rust_placement_root_route_publications
                 SELECT workspace_id,lang,generation,revision,0,zeroblob(32),zeroblob(32),0
                 FROM workspace_revisions WHERE workspace_id=?1",
                [snapshot.workspace_id.as_str()],
            )
            .unwrap();
        }
        initialize_staging(&conn).unwrap();
        let cancel = CancellationToken::new();
        let mut state = begin_staged_pass(
            &conn,
            &snapshot,
            &fixture,
            SummaryPassGate::default()
                .acquire(&cancel)
                .unwrap()
                .unwrap()
                .into(),
        )
        .unwrap();
        publish_unit(
            &mut conn,
            &mut state.context(&snapshot, &fixture, &cancel),
            1,
        )
        .unwrap();
        let remaining: Vec<i64> = conn
            .prepare(
                "SELECT revision FROM rust_placement_root_route_publications ORDER BY revision",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(remaining, [1]);
        assert!(
            conn.prepare("SELECT 1 FROM resolution_unit_summary_versions WHERE valid_from=2")
                .unwrap()
                .exists([])
                .unwrap()
        );
        clear_pass(&conn, &fixture).unwrap();
    }

    #[test]
    fn interface_cutoff_tracks_publication_settlement_and_withdrawal() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let fixture = Fixture(Arc::new(Mutex::new(vec![FixtureUnit {
            key: [1; 32],
            input: 1,
            surface: 1,
        }])));
        store.conn.execute(|conn| conn.execute(
            "INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'fixture')", []
        )).unwrap();
        let mut snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        let mut conn = store.conn.lock().unwrap();
        let cancel = CancellationToken::default();
        initialize_staging(&conn).unwrap();
        let mut state = begin_staged_pass(
            &conn,
            &snapshot,
            &fixture,
            SummaryPassGate::default()
                .acquire(&CancellationToken::new())
                .unwrap()
                .unwrap()
                .into(),
        )
        .unwrap();
        publish_unit(
            &mut conn,
            &mut state.context(&snapshot, &fixture, &cancel),
            1,
        )
        .unwrap();
        assert_eq!(
            interface_cutoff(&conn, &snapshot, &fixture, &[1; 32], None).unwrap(),
            InterfaceCutoff::Changed
        );
        let previous = live_unit_interface(&conn, &snapshot, &fixture, &[1; 32])
            .unwrap()
            .unwrap();
        assert_eq!(
            interface_cutoff(&conn, &snapshot, &fixture, &[1; 32], Some(&previous)).unwrap(),
            InterfaceCutoff::Unchanged
        );
        clear_pass(&conn, &fixture).unwrap();

        snapshot.revision += 1;
        initialize_staging(&conn).unwrap();
        let mut state = begin_staged_pass(
            &conn,
            &snapshot,
            &fixture,
            SummaryPassGate::default()
                .acquire(&CancellationToken::new())
                .unwrap()
                .unwrap()
                .into(),
        )
        .unwrap();
        let decision =
            interface_cutoff(&conn, &snapshot, &fixture, &[1; 32], Some(&previous)).unwrap();
        assert_eq!(
            decision,
            InterfaceCutoff::Unknown,
            "an old live row is not settled"
        );
        let mut consumer_derivations = 0;
        match decision {
            InterfaceCutoff::Unchanged => {}
            InterfaceCutoff::Changed | InterfaceCutoff::Unknown => consumer_derivations += 1,
        }
        assert_eq!(consumer_derivations, 1);
        // A body-only input edit republishes without moving the public output.
        fixture.0.lock().unwrap()[0].input = 2;
        publish_unit(
            &mut conn,
            &mut state.context(&snapshot, &fixture, &cancel),
            1,
        )
        .unwrap();
        assert_eq!(
            interface_cutoff(&conn, &snapshot, &fixture, &[1; 32], Some(&previous)).unwrap(),
            InterfaceCutoff::Unchanged
        );
        clear_pass(&conn, &fixture).unwrap();

        snapshot.revision += 1;
        fixture.0.lock().unwrap()[0] = FixtureUnit {
            key: [1; 32],
            input: 3,
            surface: 2,
        };
        initialize_staging(&conn).unwrap();
        let mut state = begin_staged_pass(
            &conn,
            &snapshot,
            &fixture,
            SummaryPassGate::default()
                .acquire(&CancellationToken::new())
                .unwrap()
                .unwrap()
                .into(),
        )
        .unwrap();
        publish_unit(
            &mut conn,
            &mut state.context(&snapshot, &fixture, &cancel),
            1,
        )
        .unwrap();
        assert_eq!(
            interface_cutoff(&conn, &snapshot, &fixture, &[1; 32], Some(&previous)).unwrap(),
            InterfaceCutoff::Changed
        );
        let previous = live_unit_interface(&conn, &snapshot, &fixture, &[1; 32])
            .unwrap()
            .unwrap();
        // A later wave republishes this carried unit in the same pass. A
        // failed attempt must not retain settlement from its earlier publication.
        state.invalidate_scheduled_units(&conn, &[1]).unwrap();
        fixture.0.lock().unwrap()[0] = FixtureUnit {
            key: [1; 32],
            input: 4,
            surface: u8::MAX,
        };
        publish_unit(
            &mut conn,
            &mut state.context(&snapshot, &fixture, &cancel),
            1,
        )
        .unwrap();
        assert_eq!(
            interface_cutoff(&conn, &snapshot, &fixture, &[1; 32], Some(&previous)).unwrap(),
            InterfaceCutoff::Unknown
        );
        close_unsettled(
            &mut conn,
            &snapshot,
            state.fence,
            &fixture,
            &CancellationToken::new(),
            &mut state.report,
        )
        .unwrap();
        assert_eq!(
            interface_cutoff(&conn, &snapshot, &fixture, &[1; 32], Some(&previous)).unwrap(),
            InterfaceCutoff::Changed
        );
        clear_pass(&conn, &fixture).unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: cleanup failure after commit must not replace a successful publication result"
    )]
    fn cleanup_failure_preserves_committed_publication_and_records_metric() {
        use rusqlite::hooks::{AuthAction, Authorization};
        use std::sync::atomic::{AtomicBool, Ordering};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let fixture = Fixture(Arc::new(Mutex::new(vec![FixtureUnit {
            key: [1; 32],
            input: 1,
            surface: 1,
        }])));
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        super::super::workspace_inputs::projection_incarnation_tests::ensure_fixture_revision(
            &store, &snapshot,
        );
        let incarnation = store
            .capture_workspace_projection_incarnation(&snapshot)
            .unwrap();
        let mut conn = store.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','fixture')",
            [],
        )
        .unwrap();
        let cancellation = CancellationToken::default();
        let guard = SummaryPassGate::default()
            .acquire(&cancellation)
            .unwrap()
            .expect("a fresh token never cancels the wait")
            .into();
        let sealed = Arc::new(AtomicBool::new(false));
        let observed = sealed.clone();
        let before = super::super::rust_unit_summaries::staged::cleanup_failure_count(&conn);
        let result = super::super::connection_authorizer::with_test_authorizer(
            &mut conn,
            move |context| match context.action {
                AuthAction::Update {
                    table_name: "resolution_unit_summaries",
                    column_name: "publication_state",
                } => {
                    observed.store(true, Ordering::Relaxed);
                    Authorization::Allow
                }
                AuthAction::Delete {
                    table_name: "unit_summary_work",
                } if observed.load(Ordering::Relaxed) => Authorization::Deny,
                _ => Authorization::Allow,
            },
            |conn| {
                reconcile(
                    conn,
                    &snapshot,
                    incarnation,
                    &fixture,
                    &cancellation,
                    &StatementCounter(None),
                    guard,
                )
            },
        )
        .unwrap();
        assert!(sealed.load(Ordering::Relaxed));
        assert_eq!(result.report.added, vec![("rust".into(), [1; 32])]);
        assert!(!result.report.cancelled);
        assert!(
            live_unit_interface(&conn, &snapshot, &fixture, &[1; 32])
                .unwrap()
                .is_some(),
            "cleanup must not withdraw the committed answer"
        );
        assert_eq!(
            super::super::rust_unit_summaries::staged::cleanup_failure_count(&conn),
            before + 1
        );
        clear_pass(&conn, &fixture).unwrap();
    }

    #[test]
    fn reconciliation_reports_only_changed_live_unit_outputs() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute(|conn| conn.execute(
            "INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'fixture')", []
        )).unwrap();
        let fixture = Fixture(Arc::new(Mutex::new(vec![FixtureUnit {
            key: [1; 32],
            input: 1,
            surface: 1,
        }])));
        let mut snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        let run = |snapshot: &WorkspaceSnapshotId| {
            super::consumed_set_tests::certify_no_selected_rust_units(&store, snapshot);
            store
                .reconcile_unit_summaries(snapshot, fixture.clone(), &CancellationToken::default())
                .unwrap()
        };
        let first = run(&snapshot);
        assert_eq!(first.added, vec![("rust".into(), [1; 32])], "{first:?}");
        fixture.0.lock().unwrap()[0].input = 2;
        snapshot.revision += 1;
        let body = run(&snapshot);
        assert!(
            body.output_changed.is_empty() && body.added.is_empty() && body.closed.is_empty(),
            "{body:?}"
        );
        fixture.0.lock().unwrap()[0] = FixtureUnit {
            key: [1; 32],
            input: 3,
            surface: 2,
        };
        snapshot.revision += 1;
        let surface = run(&snapshot);
        assert_eq!(
            surface.output_changed,
            vec![("rust".into(), [1; 32])],
            "{surface:?}"
        );
        fixture.0.lock().unwrap().push(FixtureUnit {
            key: [2; 32],
            input: 1,
            surface: 1,
        });
        snapshot.revision += 1;
        let added = run(&snapshot);
        assert_eq!(added.added, vec![("rust".into(), [2; 32])], "{added:?}");
        fixture.0.lock().unwrap().pop();
        snapshot.revision += 1;
        let closed = run(&snapshot);
        assert_eq!(closed.closed, vec![("rust".into(), [2; 32])], "{closed:?}");
        fixture.0.lock().unwrap()[0] = FixtureUnit {
            key: [1; 32],
            input: 2,
            surface: 1,
        };
        snapshot.revision += 1;
        let rebound = run(&snapshot);
        assert_eq!(
            (rebound.rebound_count, &rebound.output_changed),
            (1, &vec![("rust".into(), [1; 32])]),
            "{rebound:?}"
        );
    }
}

#[cfg(test)]
mod consumed_set_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::{Arc, Mutex};

    /// A unit with an input, a surface and the units its derivation reads
    /// beyond any direct dependency (unit ids, 1-based).
    #[derive(Clone)]
    struct Unit {
        key: [u8; 32],
        input: u8,
        surface: u8,
        consumes: Vec<usize>,
        /// Units whose keys the derivation reads with no ordering edge.
        peeks: Vec<[u8; 32]>,
        /// Units read while the summary rows are written.
        write_peeks: Vec<[u8; 32]>,
        /// Units whose closure bindings the derivation reads, with no ordering edge.
        closure_peeks: Vec<[u8; 32]>,
    }

    #[derive(Clone)]
    struct Fixture(
        Arc<Mutex<Vec<Unit>>>,
        Arc<std::sync::atomic::AtomicI64>,
        &'static str,
    );

    impl Fixture {
        fn new(units: Vec<Unit>) -> Self {
            Self(
                Arc::new(Mutex::new(units)),
                Arc::new(std::sync::atomic::AtomicI64::new(FIXPOINT_ROUNDS)),
                "rust",
            )
        }
    }

    impl UnitSummaryLanguage for Fixture {
        fn uses_rust_feature_roster(&self) -> bool {
            false
        }
        fn write_language_version(
            &self,
            conn: &Connection,
            _: &WorkspaceSnapshotId,
            _: &UnitInputs,
            summary_id: i64,
        ) -> Result<usize> {
            // These graph-only fixture units have an empty, uncapped target walk.
            Ok(conn.execute(
                "INSERT OR REPLACE INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
                [summary_id],
            )?)
        }
        fn lang(&self) -> &'static str {
            self.2
        }
        fn unit_kind(&self) -> &'static str {
            match self.2 {
                "go" => "go_package",
                "python" => "python_environment",
                "rust" => "rust_crate",
                other => panic!("unsupported fixture language {other}"),
            }
        }
        fn derivation_identity(&self) -> [u8; 32] {
            [1; 32]
        }
        fn fixpoint_rounds(&self) -> i64 {
            self.1.load(std::sync::atomic::Ordering::Relaxed)
        }
        fn stage(&self, conn: &Connection, _: &WorkspaceSnapshotId) -> Result<()> {
            for (index, unit) in self.0.lock().unwrap().iter().enumerate() {
                let unit_id = index as i64 + 1;
                conn.execute(
                    "INSERT INTO temp.unit_summary_work(unit_id) VALUES(?1)",
                    [unit_id],
                )?;
                // Consumed units order the pass; they are not direct dependencies.
                for consumed in &unit.consumes {
                    conn.execute(
                        "INSERT INTO temp.unit_summary_edges(unit_id, dependency_unit_id) VALUES(?1, ?2)",
                        [unit_id, *consumed as i64],
                    )?;
                }
            }
            Ok(())
        }
        fn inputs(
            &self,
            _: &Connection,
            _: &WorkspaceSnapshotId,
            unit_id: i64,
        ) -> Result<UnitInputs> {
            let unit = self.0.lock().unwrap()[unit_id as usize - 1].clone();
            Ok(UnitInputs {
                unit_id,
                unit_key: unit.key,
                label: format!("unit-{unit_id}"),
                members: vec![],
                input_files: Vec::new(),
                reads: vec![UnitRead {
                    kind: "configuration",
                    key_digest: [0; 32],
                    digest: [unit.input; 32],
                }],
                dependencies: vec![],
                dependency_names: vec![],
                containers: vec![],
                placements: vec![],
            })
        }
        fn derive(
            &self,
            _: &Connection,
            _: &WorkspaceSnapshotId,
            unit: &UnitInputs,
            _: &[ConsumedDependency],
            _: &str,
            consumed: &mut ForeignReader<'_>,
        ) -> Result<UnitOutputs> {
            let units = self.0.lock().unwrap().clone();
            let this = &units[unit.unit_id as usize - 1];
            for other in &this.consumes {
                let key = units[other - 1].key;
                consumed
                    .consume(key, ReadKind::Endpoint)?
                    .expect("a consumed unit settles before its consumer");
            }
            let mut degraded = false;
            for key in &this.peeks {
                // Unordered: the unit may not have settled yet, or may not exist.
                degraded |= consumed.consume(*key, ReadKind::Absence)?.is_none();
            }
            for key in &this.closure_peeks {
                degraded |= consumed.consume(*key, ReadKind::ClosureBindings)?.is_none();
            }
            Ok(UnitOutputs {
                rust_attestation: None,
                exports: vec![],
                imports: vec![],
                gaps: vec![],
                complete: true,
                // A unit that read an unavailable unit publishes a different surface.
                public_surface_digest: Some([if degraded { 0xEE } else { this.surface }; 32]),
                derived_rows: None,
            })
        }
        fn write_language_rows(
            &self,
            conn: &Connection,
            _: &WorkspaceSnapshotId,
            unit: &UnitInputs,
            _: &[ConsumedDependency],
            summary_id: i64,
            _outputs: &UnitOutputs,
            reader: &mut ForeignReader<'_>,
        ) -> Result<usize> {
            let this = self.0.lock().unwrap()[unit.unit_id as usize - 1].clone();
            for key in &this.write_peeks {
                reader.consume(*key, ReadKind::Absence)?;
            }
            if self.lang() == "rust" {
                write_graph_fixture_rust_context(conn, summary_id)
            } else {
                Ok(0)
            }
        }
    }

    fn producer(key: u8, input: u8) -> Unit {
        Unit {
            key: [key; 32],
            input,
            surface: input,
            consumes: vec![],
            peeks: vec![],
            write_peeks: vec![],
            closure_peeks: vec![],
        }
    }

    fn open_store() -> AnalyzerStore {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store
            .conn
            .execute(|conn| {
                conn.execute(
                    "INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'fixture')",
                    [],
                )
            })
            .unwrap();
        store
    }

    fn snapshot(revision: i64) -> WorkspaceSnapshotId {
        WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision,
        }
    }

    /// Publish the discovery certificate Rust reconciliation requires: discovery
    /// selected no units at this revision. The fixture units are graph-only, so
    /// discovery owns none of them and they stay out of its roster, which the
    /// derivation identity of these fixtures (not Rust's) keeps outside the
    /// certificate's coverage check.
    pub(super) fn certify_no_selected_rust_units(
        store: &AnalyzerStore,
        snapshot: &WorkspaceSnapshotId,
    ) {
        super::super::workspace_inputs::projection_incarnation_tests::ensure_fixture_revision(
            store, snapshot,
        );
        let snapshot = snapshot.clone();
        store
            .conn
            .execute_fixture(move |conn| {
                conn.execute(
                    "INSERT INTO rust_crate_reconciliations(workspace_id, generation, revision, derivation_identity)
                     VALUES(?1, ?2, ?3, ?4)
                     ON CONFLICT(workspace_id, generation) DO UPDATE SET revision=excluded.revision,
                       derivation_identity=excluded.derivation_identity",
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        snapshot.revision,
                        super::super::rust_unit_summaries::rust_unit_summary_derivation_identity().as_slice()
                    ],
                )?;
                conn.execute(
                    "INSERT OR REPLACE INTO rust_feature_discoveries(workspace_id, generation, input_digest, publication_revision)
                     VALUES(?1, ?2, zeroblob(32), ?3)",
                    params![snapshot.workspace_id.as_str(), snapshot.generation.get(), snapshot.revision],
                )
            })
            .unwrap();
    }

    #[test]
    #[hardwon("#14727: staged unit summary cannot publish into a recreated projection")]
    fn unit_summary_publication_rejects_recreated_projection() {
        let store = open_store();
        let fixture = Fixture::new(vec![producer(1, 1)]);
        super::super::workspace_inputs::projection_incarnation_tests::assert_stale_staged_unit_summary(
            &store, &snapshot(1), fixture,
        );
    }

    fn run(store: &AnalyzerStore, fixture: &Fixture, revision: i64) -> UnitSummaryReconciliation {
        certify_no_selected_rust_units(store, &snapshot(revision));
        store
            .reconcile_unit_summaries(
                &snapshot(revision),
                fixture.clone(),
                &CancellationToken::default(),
            )
            .unwrap()
    }

    #[test]
    #[hardwon(
        "#11173: cancellation during Rust summary spool capture was reported as a unit failure"
    )]
    fn cancellation_during_summary_spool_capture_is_not_a_failed_unit() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use rusqlite::types::Value;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Clone)]
        struct CancelSpool(Fixture, CancellationToken, Arc<AtomicBool>, bool);
        impl UnitSummaryLanguage for CancelSpool {
            fn lang(&self) -> &'static str {
                self.0.lang()
            }
            fn unit_kind(&self) -> &'static str {
                self.0.unit_kind()
            }
            fn derivation_identity(&self) -> [u8; 32] {
                self.0.derivation_identity()
            }
            fn uses_rust_feature_roster(&self) -> bool {
                false
            }
            fn stage(&self, conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
                self.0.stage(conn, snapshot)
            }
            fn inputs(
                &self,
                conn: &Connection,
                snapshot: &WorkspaceSnapshotId,
                unit_id: i64,
            ) -> Result<UnitInputs> {
                self.0.inputs(conn, snapshot, unit_id)
            }
            fn derive(
                &self,
                conn: &Connection,
                snapshot: &WorkspaceSnapshotId,
                unit: &UnitInputs,
                dependencies: &[ConsumedDependency],
                epoch: &str,
                reader: &mut ForeignReader<'_>,
            ) -> Result<UnitOutputs> {
                let owner = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
                let budget = super::super::cache_budget::StoreCacheBudget::new(&owner)
                    .for_rust_request(&owner);
                let spool = super::super::rust_unit_summaries::staged::owned::OwnedRows::create_for_summary(conn, &budget, &self.1)?;
                let rows = (0..65).map(|index| {
                    if index == 64 && !self.3 {
                        self.1.cancel();
                    }
                    Ok(vec![
                        Value::Text("type".into()),
                        Value::Text("Item".into()),
                        Value::Integer(index),
                    ])
                });
                let captured = spool.append("summary_identities", rows);
                if !self.3 {
                    let error = captured.unwrap_err();
                    assert!(error.is_cancelled(), "{error:?}");
                    assert_eq!(
                        spool.total_rows(),
                        64,
                        "the first spool chunk must have been written"
                    );
                    self.2.store(true, Ordering::Relaxed);
                    return Err(error);
                }
                captured?;
                spool.seal()?;
                let mut outputs =
                    self.0
                        .derive(conn, snapshot, unit, dependencies, epoch, reader)?;
                outputs.derived_rows = Some(UnitDerivedRows::new(Mutex::new(spool)));
                Ok(outputs)
            }
            fn write_language_rows(
                &self,
                _: &Connection,
                _: &WorkspaceSnapshotId,
                _: &UnitInputs,
                _: &[ConsumedDependency],
                _: i64,
                outputs: &UnitOutputs,
                _: &mut ForeignReader<'_>,
            ) -> Result<usize> {
                assert!(self.3, "capture cancellation cannot reach publication");
                let spool = outputs
                    .derived_rows
                    .as_ref()
                    .unwrap()
                    .get::<Mutex<super::super::rust_unit_summaries::staged::owned::OwnedRows>>()
                    .unwrap()
                    .lock()
                    .unwrap();
                assert_eq!(spool.total_rows(), 65);
                self.1.cancel();
                let error = spool
                    .visit("summary_identities", 0, |_, _| Ok(()))
                    .unwrap_err();
                assert!(error.is_cancelled(), "{error:?}");
                self.2.store(true, Ordering::Relaxed);
                Err(error)
            }
        }

        for during_write in [false, true] {
            let store = open_store();
            let snapshot = snapshot(1);
            certify_no_selected_rust_units(&store, &snapshot);
            let cancellation = CancellationToken::default();
            let captured = Arc::new(AtomicBool::new(false));
            let fixture = CancelSpool(
                Fixture::new(vec![producer(1, 1)]),
                cancellation.clone(),
                captured.clone(),
                during_write,
            );
            let report = store
                .reconcile_unit_summaries(&snapshot, fixture, &cancellation)
                .unwrap();
            assert!(
                captured.load(Ordering::Relaxed),
                "spool path must reach cancellation: write={during_write}"
            );
            assert!(report.cancelled, "{report:?}");
            assert!(
                report.failed.is_empty() && report.failed_causes.is_empty(),
                "{report:?}"
            );
            let summaries: i64 = store
                .conn
                .execute(|conn| {
                    conn.query_row(
                        "SELECT count(*) FROM resolution_unit_summaries",
                        [],
                        |row| row.get(0),
                    )
                })
                .unwrap();
            assert_eq!(summaries, 0, "cancelled publication must roll back");
        }
    }

    #[test]
    #[hardwon("#13454: whole-unit gaps JSON multiplied publication transport memory")]
    fn bounded_summary_gap_publication_preserves_rows_and_rolls_back_late_failure() {
        use super::super::{
            WRITER_JSON_ARRAY_BATCH_TARGET_BYTES as TARGET, observe_json_publication_batches,
        };
        use brokk_bifrost_core::analyzer::store_error::StoreErrorKind;
        use rusqlite::limits::Limit;

        open_store().conn.execute(|conn| {
            let fixture = Fixture::new(vec![producer(1, 1)]);
            let snapshot = snapshot(1);
            let unit = fixture.inputs(conn, &snapshot, 1).unwrap();
            let mut outputs = fixture.derive(
                conn,
                &snapshot,
                &unit,
                &[],
                "fixture",
                &mut ForeignReader::new(conn, &snapshot, &fixture, "fixture", 1, &[]),
            ).unwrap();
            let detail = serde_json::to_string(&"quotes\" and slashes\\ and unicode \u{00e9}".repeat(38_000)).unwrap();
            let large = serde_json::to_string(&"x".repeat(TARGET)).unwrap();
            let sizes = Arc::new(Mutex::new(Vec::new()));
            let captured = Arc::clone(&sizes);
            let _trace = observe_json_publication_batches(
                conn,
                "INSERT INTO resolution_unit_summary_gaps SELECT",
                move |bytes| captured.lock().unwrap().push(bytes),
            );
            let publish = |lookup, outputs: &UnitOutputs, rows_written: &mut usize| {
                let mut reader = ForeignReader::new(conn, &snapshot, &fixture, "fixture", 1, &[]);
                write_summary(
                    conn, &fixture, &snapshot, "fixture", &[lookup; 32], &unit, &[], &[],
                    &mut reader, outputs, &[0; 32], rows_written, None, &mut Vec::new(),
                )
            };
            let mut rows_written = 0;
            assert!(matches!(publish(1, &outputs, &mut rows_written).unwrap(), Written::Summary(..)));
            assert!(sizes.lock().unwrap().is_empty());

            outputs.gaps = (0..8)
                .map(|i| UnitGap {
                    kind: "gap",
                    subject: format!("subject{i}"),
                    detail: detail.clone(),
                })
                .collect();
            outputs.gaps.extend([
                UnitGap {
                    kind: "gap",
                    subject: "large".into(),
                    detail: large,
                },
                UnitGap {
                    kind: "gap",
                    subject: "tail".into(),
                    detail,
                },
            ]);

            let old_values: Vec<_> = outputs.gaps.iter().map(|gap| {
                serde_json::json!([gap.kind, gap.subject, gap.detail])
            }).collect();
            let whole = serde_json::to_string(&old_values).unwrap();
            let expected_sizes: Vec<_> = [
                &old_values[..2], &old_values[2..4], &old_values[4..6], &old_values[6..8],
                &old_values[8..9], &old_values[9..],
            ].into_iter().map(|chunk| serde_json::to_string(chunk).unwrap().len()).collect();
            assert!(expected_sizes[..4].iter().all(|&bytes| bytes <= TARGET));
            assert!(serde_json::to_string(&old_values[..3]).unwrap().len() > TARGET);
            assert!(expected_sizes[4] > TARGET);

            conn.execute_batch(
                "CREATE TEMP TABLE single(summary_id INTEGER, kind TEXT, subject TEXT, detail BLOB);
                 CREATE TEMP TABLE gap_order(subject TEXT);
                 CREATE TEMP TRIGGER record_gap_order AFTER INSERT ON main.resolution_unit_summary_gaps
                 BEGIN INSERT INTO gap_order VALUES(NEW.subject); END;",
            ).unwrap();
            let Written::Summary(summary_id, _) = publish(2, &outputs, &mut rows_written).unwrap() else {
                panic!("fresh summary");
            };
            assert_eq!(*sizes.lock().unwrap(), expected_sizes);
            conn.execute(
                "INSERT INTO single SELECT ?1,value->>0,value->>1,jsonb(value->>2) FROM json_each(?2)",
                params![summary_id, whole],
            ).unwrap();
            let count = |sql| conn.query_row(sql, [], |row| row.get::<_, usize>(0)).unwrap();
            assert_eq!(count("SELECT count(*) FROM resolution_unit_summary_gaps"), 10);
            assert_eq!(count(
                "SELECT count(*) FROM (
                    SELECT * FROM single EXCEPT SELECT * FROM resolution_unit_summary_gaps
                 )"
            ), 0, "raw JSONB, owners and values must agree");
            assert_eq!(count(
                "SELECT count(*) FROM (
                    SELECT rowid,subject FROM single EXCEPT SELECT rowid,subject FROM gap_order
                 )"
            ), 0, "gap insertion order must agree");

            // With two full chunks already executed, a singleton that exceeds
            // SQLite's hard limit must undo all writes in this summary attempt.
            outputs.gaps.truncate(6);
            outputs.gaps.push(UnitGap {
                kind: "gap",
                subject: "oversize".into(),
                detail: serde_json::to_string(&"z".repeat(TARGET + 1024 * 1024)).unwrap(),
            });
            conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, TARGET as i32).unwrap();
            sizes.lock().unwrap().clear();
            let rows_before = rows_written;
            let error = publish(3, &outputs, &mut rows_written).err().expect("oversize item must fail");
            assert_eq!(error.kind(), StoreErrorKind::ValueTooLarge);
            let message = error.to_string();
            assert!(message.contains("table: resolution_unit_summary_gaps, statement: insert_resolution_unit_summary_gaps, bound bytes: "), "{message}");
            assert_eq!(*sizes.lock().unwrap(), expected_sizes[..2]);
            assert_eq!(rows_written, rows_before);
            assert_eq!(count("SELECT count(*) FROM resolution_unit_summaries"), 2);
            assert_eq!(count("SELECT count(*) FROM resolution_unit_summary_gaps"), 10);
            assert_eq!(count("SELECT count(*) FROM gap_order"), 10);
            assert!(conn.is_autocommit(), "the failed attempt closed its savepoint");
        });
    }

    /// The summary id the unit's open version row points at.
    fn live_id(store: &AnalyzerStore, key: u8) -> i64 {
        store
            .conn
            .execute(move |conn| {
                conn.query_row(
                    "SELECT summary_id FROM resolution_unit_summary_versions
                     WHERE unit_key = ?1 AND valid_until IS NULL",
                    [[key; 32].as_slice()],
                    |row| row.get(0),
                )
            })
            .unwrap()
    }

    #[test]
    #[hardwon("#11173: reused summaries dropped new topology witness reads")]
    fn cached_consumed_rows_cover_witness_keys_digests_and_kinds() {
        let store = open_store();
        let mut consumer = producer(2, 1);
        consumer.consumes.push(1);
        consumer.closure_peeks.push([1; 32]);
        let fixture = Fixture::new(vec![producer(1, 1), consumer]);
        let report = run(&store, &fixture, 1);
        assert!(report.failed.is_empty(), "{report:?}");
        let summary_id = live_id(&store, 2);
        let producer_id = live_id(&store, 1);
        let output: [u8; 32] = output_of(&store, producer_id).try_into().unwrap();
        store
            .conn
            .execute(move |conn| -> Result<()> {
                let read = ConsumedUnit {
                    unit_key: [1; 32],
                    interface_digest: output,
                    summary_id: Some(producer_id),
                    kinds: std::collections::BTreeSet::from([ReadKind::ClosureBindings]),
                };
                assert!(consumed_reads_cover(
                    conn,
                    summary_id,
                    std::slice::from_ref(&read)
                )?);
                let mut unknown = read.clone();
                unknown.unit_key = [3; 32];
                assert!(!consumed_reads_cover(conn, summary_id, &[unknown])?);
                let mut moved = read.clone();
                moved.interface_digest[0] ^= 1;
                assert!(!consumed_reads_cover(conn, summary_id, &[moved])?);
                let mut new_kind = read;
                new_kind.kinds.insert(ReadKind::TraitEndpoint);
                assert!(!consumed_reads_cover(conn, summary_id, &[new_kind])?);
                Ok(())
            })
            .unwrap();
    }

    /// (consumed unit key byte, consumed output digest) rows of one summary.
    fn consumed_rows(store: &AnalyzerStore, summary_id: i64) -> Vec<(u8, Vec<u8>)> {
        store
            .conn
            .execute(move |conn| {
                conn.prepare(
                    "SELECT consumed_unit_key, consumed_interface_digest
                     FROM resolution_unit_summary_consumed_units
                     WHERE summary_id = ?1 ORDER BY consumed_unit_key",
                )?
                .query_map([summary_id], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?[0], row.get::<_, Vec<u8>>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    }

    fn output_of(store: &AnalyzerStore, summary_id: i64) -> Vec<u8> {
        store
            .conn
            .execute(move |conn| {
                summary_digests(conn, summary_id)
                    .map(|(output, _)| output)
                    .map_err(|e| e.to_string())
            })
            .unwrap()
    }

    /// A candidate whose recorded consumed unit moved is not reused and not
    /// changed; a candidate whose recorded outputs hold again is reused.
    #[test]
    fn reuse_follows_the_recorded_consumed_outputs() {
        let store = open_store();
        let consumer = Unit {
            key: [2; 32],
            input: 1,
            surface: 1,
            consumes: vec![1],
            peeks: vec![],
            write_peeks: vec![],
            closure_peeks: vec![],
        };
        let fixture = Fixture::new(vec![producer(1, 1), consumer]);

        let first = run(&store, &fixture, 1);
        assert_eq!((first.derived, first.rebound_count), (2, 0), "{first:?}");
        let (consumer_v1, producer_v1) = (live_id(&store, 2), live_id(&store, 1));
        let producer_output_v1 = output_of(&store, producer_v1);
        assert_eq!(
            consumed_rows(&store, consumer_v1),
            vec![(1, producer_output_v1.clone())]
        );

        // The producer's output moves; the consumer's own inputs and direct
        // dependencies did not, so its lookup digest is the same. Its summary
        // recorded the old producer output, so it must be derived again.
        fixture.0.lock().unwrap()[0] = producer(1, 2);
        let second = run(&store, &fixture, 2);
        assert_eq!((second.derived, second.unchanged), (2, 0), "{second:?}");
        let consumer_v2 = live_id(&store, 2);
        assert_ne!(consumer_v2, consumer_v1);
        let producer_output_v2 = output_of(&store, live_id(&store, 1));
        assert_ne!(producer_output_v1, producer_output_v2);
        assert_eq!(
            consumed_rows(&store, consumer_v2),
            vec![(1, producer_output_v2.clone())]
        );
        // The old summary is immutable: older revisions still point at it.
        assert_eq!(
            consumed_rows(&store, consumer_v1),
            vec![(1, producer_output_v1)]
        );
        let lookups: Vec<Vec<u8>> = store
            .conn
            .execute(move |conn| {
                conn.prepare("SELECT lookup_digest FROM resolution_unit_summaries WHERE summary_id IN (?1, ?2)")?
                    .query_map([consumer_v1, consumer_v2], |row| row.get(0))?
                    .collect::<rusqlite::Result<_>>()
            })
            .unwrap();
        assert_eq!(lookups[0], lookups[1], "equal lookup, different sets");

        // The producer returns to its first output: the first consumer summary
        // is valid again and the consumer is rebound to it without a derivation.
        fixture.0.lock().unwrap()[0] = producer(1, 1);
        let third = run(&store, &fixture, 3);
        assert_eq!((third.derived, third.rebound_count), (0, 2), "{third:?}");
        assert_eq!(live_id(&store, 2), consumer_v1);
        assert_eq!(live_id(&store, 1), producer_v1);
    }

    /// Two derivations with an equal lookup digest and an equal recorded set
    /// store byte-identical digests, whichever order the reads were recorded in.
    #[test]
    fn equal_lookup_and_equal_set_give_equal_summary_digests() {
        let digests = || {
            let store = open_store();
            let fixture = Fixture::new(vec![
                producer(1, 1),
                producer(3, 3),
                Unit {
                    key: [2; 32],
                    input: 1,
                    surface: 1,
                    consumes: vec![2, 1],
                    peeks: vec![],
                    write_peeks: vec![],
                    closure_peeks: vec![],
                },
            ]);
            run(&store, &fixture, 1);
            let id = live_id(&store, 2);
            store
                .conn
                .execute(move |conn| {
                    conn.query_row(
                        "SELECT summary_digest, lookup_digest FROM resolution_unit_summaries WHERE summary_id = ?1",
                        [id],
                        |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
                    )
                })
                .unwrap()
        };
        let (first, lookup) = digests();
        assert_eq!((first.clone(), lookup.clone()), digests());
        assert_ne!(first, lookup);

        let lookup: [u8; 32] = lookup.try_into().unwrap();
        let unit = |key: u8, digest: u8| ConsumedUnit {
            unit_key: [key; 32],
            interface_digest: [digest; 32],
            summary_id: None,
            kinds: Default::default(),
        };
        let base = summary_digest(&lookup, &[unit(1, 9), unit(3, 9)]);
        assert_ne!(base, summary_digest(&lookup, &[unit(1, 9), unit(3, 8)]));
        assert_ne!(base, summary_digest(&lookup, &[unit(1, 9)]));
        assert_ne!(base, summary_digest(&[0; 32], &[unit(1, 9), unit(3, 9)]));
        let mut reads = ConsumedReads::default();
        for key in [3, 1, 3] {
            reads.record([key; 32], [9; 32], None, ReadKind::Absence);
        }
        assert_eq!(base, summary_digest(&lookup, &reads.sorted()));
    }

    /// A summary written before the migration has an empty consumed set and
    /// its lookup digest equals its summary digest: it stays reusable.
    #[test]
    fn a_pre_migration_summary_stays_reusable() {
        let store = open_store();
        let fixture = Fixture::new(vec![producer(1, 1)]);
        run(&store, &fixture, 1);
        store
            .conn
            .execute(|conn| {
                let _fixture = super::super::sealed_families::Fixture::new(conn);
                conn.execute_batch(
                    "UPDATE resolution_unit_summaries SET summary_digest = lookup_digest;
                     INSERT INTO rust_resolution_unit_summary_walk_state
                       SELECT summary_id,0,0,0 FROM resolution_unit_summaries",
                )
            })
            .unwrap();
        let again = run(&store, &fixture, 2);
        assert_eq!((again.unchanged, again.derived), (1, 0), "{again:?}");
    }

    #[test]
    #[hardwon(
        "#3737: serial Rust summary reuse is workspace scoped but shared in-place repair invalidates siblings"
    )]
    fn serial_shared_summary_repair_advances_sibling_epoch() {
        let store = open_store();
        let mut consumer = producer(2, 1);
        consumer.consumes = vec![1];
        let fixture = Fixture::new(vec![producer(1, 1), consumer]);
        assert_eq!(run(&store, &fixture, 1).derived, 2);
        let summary_id = live_id(&store, 2);
        let mut sibling = snapshot(1);
        sibling.workspace_id = super::super::WorkspaceId("b".repeat(64));
        certify_no_selected_rust_units(&store, &sibling);
        let id = sibling.workspace_id.as_str().to_owned();
        store.conn.execute_fixture(move |conn| {
            assert_eq!(conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,valid_until,summary_id) SELECT ?1,lang,generation,unit_key,profile_digest,valid_from,valid_until,summary_id FROM resolution_unit_summary_versions WHERE workspace_id=?2 AND summary_id=?3", params![id, "a".repeat(64), summary_id]).unwrap(), 1);
        });
        let a = snapshot(1).workspace_id;
        let b = sibling.workspace_id;
        let a0 = store.rust_resolution_write_epoch_for_workspace(&a).unwrap();
        let b0 = store.rust_resolution_write_epoch_for_workspace(&b).unwrap();
        assert_eq!(run(&store, &fixture, 1).derived, 0);
        assert!(store.rust_resolution_write_epoch_for_workspace(&a).unwrap() > a0);
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&b),
            Some(b0)
        );
        store.conn.execute_fixture(move |conn| {
            assert_eq!(
                conn.execute(
                    "DELETE FROM resolution_unit_summary_consumed_units WHERE summary_id=?1",
                    [summary_id]
                )
                .unwrap(),
                1
            );
        });
        let report = run(&store, &fixture, 1);
        assert_eq!(report.derived, 1, "{report:?}");
        assert_eq!(live_id(&store, 2), summary_id);
        assert!(store.rust_resolution_write_epoch_for_workspace(&b).unwrap() > b0);
        let selected: bool = store.conn.execute(move |conn| conn.query_row("SELECT EXISTS(SELECT 1 FROM resolution_unit_summary_versions WHERE workspace_id=?1 AND summary_id=?2)", params!["b".repeat(64), summary_id], |row| row.get(0)).unwrap());
        assert!(selected);
    }

    #[test]
    #[hardwon("#14092: a summary with lost consumed rows was reused unverified")]
    fn lost_consumed_rows_require_derivation_and_preserve_identity() {
        let store = open_store();
        let mut consumer = producer(2, 1);
        consumer.consumes = vec![1];
        let fixture = Fixture::new(vec![producer(1, 1), consumer]);
        assert_eq!(run(&store, &fixture, 1).derived, 2);
        let before = live_id(&store, 2);
        store.conn.execute(move |conn| {
            let _fixture = super::super::sealed_families::Fixture::new(conn);
            assert_eq!(
                conn.execute(
                    "DELETE FROM resolution_unit_summary_consumed_units WHERE summary_id=?1",
                    [before]
                )
                .unwrap(),
                1
            );
            let sql = concat!(
                "SELECT ",
                summary_intact!(),
                " FROM resolution_unit_summaries candidate WHERE summary_id=?1"
            );
            assert!(
                !conn
                    .query_row(sql, [before], |row| row.get::<_, bool>(0))
                    .unwrap()
            );
        });
        assert_eq!(run(&store, &fixture, 2).derived, 1);
        assert_eq!(
            live_id(&store, 2),
            before,
            "repair does not change content identity"
        );
        assert_eq!(consumed_rows(&store, before).len(), 1);
    }

    #[test]
    #[hardwon("#14092: interrupted publication must not seal a count without its consumed rows")]
    fn interrupted_consumed_count_seal_rolls_back_with_its_rows() {
        let store = open_store();
        let fixture = Fixture::new(vec![producer(1, 1)]);
        run(&store, &fixture, 1);
        let mut consumer = producer(2, 1);
        consumer.consumes = vec![1];
        fixture.0.lock().unwrap().push(consumer);
        // Match the real 32-byte consumer key, without any text-key convention.
        store.conn.execute(|conn| {
            conn.execute_batch(&format!(
                "CREATE TEMP TRIGGER interrupt_consumed_seal
                AFTER UPDATE OF publication_state ON main.resolution_unit_summaries
                WHEN NEW.publication_state='complete' AND NEW.unit_key=x'{}'
                BEGIN SELECT RAISE(ABORT,'interrupted consumed seal'); END;",
                lower_hex_string(&[2; 32])
            ))
            .unwrap();
        });
        certify_no_selected_rust_units(&store, &snapshot(2));
        assert!(
            store
                .reconcile_unit_summaries(
                    &snapshot(2),
                    fixture.clone(),
                    &CancellationToken::default()
                )
                .is_err()
        );
        store.conn.execute(|conn| {
            let bad: i64 = conn.query_row(
                "SELECT count(*) FROM resolution_unit_summaries candidate
                 WHERE publication_state='complete' AND (consumed_count IS NULL OR consumed_count<>(
                   SELECT count(*) FROM resolution_unit_summary_consumed_units consumed WHERE consumed.summary_id=candidate.summary_id))",
                [], |row| row.get(0),
            ).unwrap();
            assert_eq!(bad, 0, "no interrupted count can read as intact");
            assert_eq!(conn.query_row("SELECT count(*) FROM resolution_unit_summaries WHERE unit_key=?1",
                [[2;32].as_slice()], |row| row.get::<_,i64>(0)).unwrap(), 0);
            conn.execute_batch("DROP TRIGGER temp.interrupt_consumed_seal;").unwrap();
        });
        assert_eq!(run(&store, &fixture, 3).derived, 1);
    }

    /// Validation cost in SQLite VM steps for a consumer of `n` units with
    /// `history` unreachable candidates under the same lookup digest. Returns
    /// the steps of the recorded-set check and of the candidate seek.
    fn validation_steps(n: usize, history: usize) -> (i64, i64) {
        let consumer = Unit {
            key: [200; 32],
            input: 1,
            surface: 1,
            consumes: (1..=n).collect(),
            peeks: vec![],
            write_peeks: vec![],
            closure_peeks: vec![],
        };
        let mut units: Vec<Unit> = (1..=n as u8).map(|key| producer(key, 1)).collect();
        units.push(consumer);
        let fixture = Fixture::new(units);
        // The lookup digest depends on the unit's inputs only, so a scratch
        // store names it before the real store gets its history.
        let lookup: Vec<u8> = {
            let scratch = open_store();
            run(&scratch, &fixture, 1);
            let id = live_id(&scratch, 200);
            scratch
                .conn
                .execute(move |conn| {
                    conn.query_row(
                        "SELECT lookup_digest FROM resolution_unit_summaries WHERE summary_id = ?1",
                        [id],
                        |row| row.get(0),
                    )
                })
                .unwrap()
        };
        let store = open_store();
        let stale = lookup.clone();
        store
            .conn
            .execute(move |conn| -> rusqlite::Result<()> {
                let _fixture = super::super::sealed_families::Fixture::new(conn);
                for index in 0..history {
                    let digest = [index as u8, (index >> 8) as u8, 99]
                        .into_iter()
                        .chain([0; 29])
                        .collect::<Vec<u8>>();
                    conn.execute(
                        "INSERT INTO resolution_unit_summaries(lang,unit_kind,unit_key,summary_digest,lookup_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state,consumed_count)
                         VALUES('rust','rust_crate',?1,?2,?3,'fixture',x'0101010101010101010101010101010101010101010101010101010101010101',1,?2,'complete',1)",
                        rusqlite::params![[200u8; 32].as_slice(), digest, stale],
                    )?;
                    // Each recorded the first consumed unit at a stale output.
                    conn.execute(
                        "INSERT INTO resolution_unit_summary_consumed_units
                         VALUES(last_insert_rowid(), ?1, x'0100000000000000000000000000000000000000000000000000000000000000', NULL, 0, 0, 1, 0, 0, 0)",
                        [[1u8; 32].as_slice()],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        run(&store, &fixture, 1);
        let open = live_id(&store, 200);
        assert_eq!(consumed_rows(&store, open).len(), n);
        store
            .conn
            .execute(move |conn| -> (i64, i64) {
                for key in 1..=n as i64 {
                    conn.execute(
                        "INSERT INTO temp.unit_summary_order(ordinal, unit_id, unit_key) VALUES(?1, ?1, ?2)",
                        rusqlite::params![key, [key as u8; 32].as_slice()],
                    )
                    .unwrap();
                }
                let snapshot = snapshot(1);
                let selection = Selection {
                    snapshot: &snapshot,
                    lang: "rust",
                    profile: [0; 32],
                    producer_epoch: "fixture",
                    derivation_identity: [1; 32],
                };
                let lookup: [u8; 32] = lookup.try_into().unwrap();
                let steps = |statement: &rusqlite::Statement<'_>| {
                    i64::from(statement.get_status(rusqlite::StatementStatus::VmStep))
                };
                // The check of the recorded set, as `reusable_summary` runs it.
                let mut check = conn.prepare(CONSUMED_UNITS_CURRENT_SQL).unwrap();
                let current = check
                    .query_row(
                        rusqlite::params![
                            snapshot.workspace_id.as_str(),
                            "rust",
                            snapshot.generation.get(),
                            open,
                            snapshot.revision,
                            "fixture",
                            selection.derivation_identity,
                            selection.profile.as_slice()
                        ],
                        |row| row.get::<_, bool>(0),
                    )
                    .unwrap();
                assert!(current);
                assert_eq!(
                    summary_valid_now(conn, open, &selection).unwrap(),
                    SummaryValidity::Valid
                );
                // The seek for the other candidates, up to the first row it yields.
                let mut seek = conn.prepare(OTHER_CANDIDATES_SQL).unwrap();
                let mut rows = seek
                    .query(rusqlite::params![lookup.as_slice(), Option::<i64>::None])
                    .unwrap();
                let first: i64 = rows.next().unwrap().unwrap().get(0).unwrap();
                drop(rows);
                assert_eq!(first, open);
                assert_eq!(
                    reusable_summary(conn, &selection, &lookup, None).unwrap(),
                    Some((open, true))
                );
                (steps(&check), steps(&seek))
            })
    }

    #[test]
    fn validation_cost_follows_the_consumed_set_and_not_the_history() {
        let measured: Vec<_> = [1, 8, 32]
            .into_iter()
            .map(|n| (n, validation_steps(n, 0), validation_steps(n, 200)))
            .collect();
        for (n, bare, with_history) in &measured {
            assert_eq!(bare, with_history, "history changed the cost of n={n}");
        }
        // Per consumed unit the cost is constant: equal increments per unit.
        let [
            (_, (open_1, seek_1), _),
            (_, (open_8, seek_8), _),
            (_, (open_32, seek_32), _),
        ] = measured[..]
        else {
            unreachable!()
        };
        assert_eq!(
            (open_8 - open_1) * 24,
            (open_32 - open_8) * 7,
            "{measured:?}"
        );
        // Candidate intactness checks the sealed consumed cardinality too.
        // That count scales with this candidate's owned set, never history.
        assert_eq!(
            (seek_8 - seek_1) * 24,
            (seek_32 - seek_8) * 7,
            "{measured:?}"
        );
        assert!(seek_32 > seek_8 && seek_8 > seek_1, "{measured:?}");
        assert!(open_32 > open_8 && open_8 > open_1, "{measured:?}");
    }

    #[test]
    fn the_candidate_seek_uses_the_lookup_index_without_a_sort() {
        let store = open_store();
        let plan: Vec<String> = store
            .conn
            .execute(|conn| {
                conn.execute_batch(STAGING_SCHEMA_SQL)?;
                conn.prepare(&format!("EXPLAIN QUERY PLAN {OTHER_CANDIDATES_SQL}"))?
                    .query_map(
                        rusqlite::params_from_iter(std::iter::repeat_n(Option::<i64>::None, 2)),
                        |row| row.get::<_, String>(3),
                    )?
                    .collect::<rusqlite::Result<_>>()
            })
            .unwrap();
        assert!(
            plan.iter()
                .any(|step| step.contains("USING INDEX resolution_unit_summaries_lookup")),
            "{plan:?}"
        );
        assert!(
            !plan.iter().any(|step| step.contains("TEMP B-TREE")),
            "{plan:?}"
        );
    }

    #[test]
    #[hardwon("#13317: a dependent consumed an unsettled carried dependency and re-derived")]
    fn transitive_readers_wait_for_pending_topology_without_requesting_their_own() {
        let store = open_store();
        let mut b = producer(2, 1);
        b.consumes.push(1);
        let mut c = producer(3, 1);
        c.consumes.push(2);
        let fixture = Fixture::new(vec![producer(1, 1), b, c]);
        assert_eq!(run(&store, &fixture, 1).derived, 3);
        let ids = [live_id(&store, 1), live_id(&store, 2), live_id(&store, 3)];
        let mut conn = store.conn.lock().unwrap();
        {
            let _fixture = super::super::sealed_families::Fixture::new(&conn);
            conn.execute(
                "UPDATE resolution_unit_summaries SET consumed_count=NULL WHERE summary_id=?1",
                [ids[0]],
            )
            .unwrap();
            // Keep the walk recipe valid while leaving the consumed count unknown.
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
                [ids[0]],
            )
            .unwrap();
        }
        initialize_staging(&conn).unwrap();
        let snapshot = snapshot(2);
        let cancellation = CancellationToken::new();
        let mut state = begin_staged_pass(
            &conn,
            &snapshot,
            &fixture,
            Arc::new(
                store
                    .summary_pass_gate
                    .acquire(&cancellation)
                    .unwrap()
                    .unwrap(),
            ),
        )
        .unwrap();
        // The shared publisher has selected topology handles, but no fresh
        // topology witnesses. A's unknown consumed count requires its owner.
        super::super::rust_unit_summaries::prepare_feature_stage(&conn, None).unwrap();
        for id in 1..=3_i64 {
            conn.execute(
                "INSERT INTO temp.rust_unit_summary_units(unit_id,selected_unit_id,crate_key,label)
                VALUES(?1,?1,?2,?3)",
                params![id, [id as u8; 32].as_slice(), format!("unit-{id}")],
            )
            .unwrap();
        }
        for id in 1..=3 {
            publish_unit(
                &mut conn,
                &mut state.context(&snapshot, &fixture, &cancellation),
                id,
            )
            .unwrap();
        }
        assert_eq!(
            state.needs_topology,
            std::collections::BTreeSet::from([[1; 32]]),
            "B and transitive C must stay carried while A awaits its topology owner"
        );
        assert_eq!(state.report.derived, 0);
        let pending: Vec<i64> = conn
            .prepare(
                "SELECT unit_id FROM temp.rust_unit_summary_units WHERE pending=1 ORDER BY unit_id",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(pending, vec![1]);
        let still_live: Vec<i64> = conn
            .prepare(
                "SELECT summary_id FROM resolution_unit_summary_versions
            WHERE valid_until IS NULL ORDER BY unit_key",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(still_live, ids);
        clear_pass(&conn, &fixture).unwrap();
    }

    #[test]
    #[hardwon(
        "#11173: a fresh token in the topology owner's retry fixpoint ignored caller cancellation"
    )]
    fn topology_retry_reports_cancellation_without_closing_unsettled_units() {
        let store = open_store();
        let fixture = Fixture::new(vec![producer(1, 1), producer(2, 1)]);
        let mut conn = store.conn.lock().unwrap();
        let snapshot = snapshot(1);
        initialize_staging(&conn).unwrap();
        let mut state = begin_staged_pass(
            &conn,
            &snapshot,
            &fixture,
            Arc::new(
                store
                    .summary_pass_gate
                    .acquire(&CancellationToken::new())
                    .unwrap()
                    .expect("a fresh token never cancels the wait"),
            ),
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.unit_summary_fixpoint(round, unit_id) VALUES(1,1),(1,2)",
            [],
        )
        .unwrap();
        let cancellation = CancellationToken::cancel_after_checks_for_test(2);
        assert!(!cancellation.is_cancelled(), "topology owner's outer check");
        state
            .retry_unsettled(
                &mut conn,
                &snapshot,
                &fixture,
                &StatementCounter(None),
                &cancellation,
            )
            .unwrap();
        assert!(cancellation.cancel_after_checks_tripped_for_test());
        assert!(state.report.cancelled, "{:?}", state.report);
        assert_eq!(state.report.rederived, 0);
        let unsettled: i64 = conn
            .query_row(
                "SELECT count(*) FROM temp.unit_summary_order WHERE unit_key IS NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unsettled, 2);
        let versions: i64 = conn
            .query_row(
                "SELECT count(*) FROM resolution_unit_summary_versions",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            versions, 0,
            "cancelled retry must not close or publish a version"
        );
    }

    #[test]
    fn rust_summary_pass_holds_its_lease_during_discovery_publication_and_cleanup() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};

        let store = open_store();
        let snapshot = snapshot(1);
        let workspace = snapshot.workspace_id.as_str().to_owned();
        let gate = Arc::clone(&store.summary_pass_gate.lock);
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let results = Arc::clone(&observed);
        let _listener = store.conn.execute_fixture(move |conn| {
            conn.execute(
                "INSERT INTO analysis_epochs(lang,epoch) VALUES('rust','fixture')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
                 VALUES(?1,'rust',0,1)",
                [&workspace],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_heads VALUES(?1,'rust',0,1)",
                [&workspace],
            )
            .unwrap();
            attach_listener(
                conn,
                Arc::new(move |event| {
                    let ListenerEvent::Statement { sql: Some(sql), .. } = event else {
                        return;
                    };
                    let sql = sql.trim_start();
                    let phase = if sql.starts_with(
                        "SELECT json_group_array(json_array(hex(unit_key),hex(projection_digest)",
                    ) {
                        "discovery publication"
                    } else if sql.starts_with("DELETE FROM temp.unit_summary_order") {
                        "summary cleanup"
                    } else {
                        return;
                    };
                    results
                        .lock()
                        .unwrap()
                        .push((phase, *gate.0.lock().unwrap()));
                }),
            )
        });

        store.reconcile_rust_crates(&snapshot).unwrap();
        let observed = observed.lock().unwrap();
        assert!(
            observed.ends_with(&[("discovery publication", true), ("summary cleanup", true)]),
            "{observed:?}"
        );
        assert!(!*store.summary_pass_gate.lock.0.lock().unwrap());
    }

    #[test]
    #[hardwon(
        "#14219: finish_pass retired unsettled Rust summary versions when cancellation fired with no fixpoint work queued"
    )]
    fn finish_pass_checks_cancellation_before_retiring_when_language_preserves_versions() {
        struct PreserveOnCancel(Fixture);
        impl UnitSummaryLanguage for PreserveOnCancel {
            fn lang(&self) -> &'static str {
                self.0.lang()
            }
            fn unit_kind(&self) -> &'static str {
                self.0.unit_kind()
            }
            fn derivation_identity(&self) -> [u8; 32] {
                self.0.derivation_identity()
            }
            fn retire_unsettled_on_cancel(&self) -> bool {
                false
            }
            fn stage(&self, conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
                self.0.stage(conn, snapshot)
            }
            fn inputs(
                &self,
                conn: &Connection,
                snapshot: &WorkspaceSnapshotId,
                unit_id: i64,
            ) -> Result<UnitInputs> {
                self.0.inputs(conn, snapshot, unit_id)
            }
            fn derive(
                &self,
                conn: &Connection,
                snapshot: &WorkspaceSnapshotId,
                unit: &UnitInputs,
                dependencies: &[ConsumedDependency],
                producer_epoch: &str,
                reader: &mut ForeignReader<'_>,
            ) -> Result<UnitOutputs> {
                self.0
                    .derive(conn, snapshot, unit, dependencies, producer_epoch, reader)
            }
        }

        let store = open_store();
        let fixture = Fixture::new(vec![producer(1, 1), producer(2, 1)]);
        let initial = run(&store, &fixture, 1);
        assert!(
            !initial.cancelled && initial.failed.is_empty(),
            "{initial:?}"
        );

        let preserving = PreserveOnCancel(fixture.clone());
        let snap2 = snapshot(2);
        // Test all three cancellation windows around close_unsettled:
        // 1: before entering close_unsettled;
        // 2: after acquiring the IMMEDIATE write transaction;
        // 3: after running the withdrawal/close statements, right before tx.commit().
        for checks in [1, 2, 3] {
            let guard = Arc::new(
                store
                    .summary_pass_gate
                    .acquire(&CancellationToken::new())
                    .unwrap()
                    .expect("fresh gate"),
            );
            let mut conn = store.conn.lock().unwrap();
            initialize_staging(&conn).unwrap();
            let mut state = begin_staged_pass(&conn, &snap2, &preserving, guard).unwrap();
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let report = finish_pass(
                &mut conn,
                &mut state,
                &snap2,
                &preserving,
                &cancellation,
                &StatementCounter(None),
            )
            .unwrap();
            clear_pass(&conn, &preserving).unwrap();
            assert!(
                cancellation.cancel_after_checks_tripped_for_test(),
                "checks={checks} must trip cancellation"
            );
            assert!(report.cancelled, "checks={checks}: {report:?}");
            assert_eq!(report.closed_versions, 0, "checks={checks}: {report:?}");
            let open: i64 = conn
                .query_row(
                    "SELECT count(*) FROM resolution_unit_summary_versions WHERE valid_until IS NULL",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                open, 2,
                "checks={checks}: cancelled finish_pass must roll back and leave open summary versions live"
            );
        }
    }

    fn persisted_summary_rows(
        store: &AnalyzerStore,
    ) -> Vec<(String, Vec<Vec<rusqlite::types::Value>>)> {
        store.conn.execute(|conn| -> rusqlite::Result<_> {
            let tables = conn.prepare(
                "SELECT name FROM sqlite_schema WHERE type='table'
                 AND (name='resolution_unit_summaries' OR name GLOB '*unit_summary*') ORDER BY name",
            )?.query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            tables.into_iter().map(|table| {
                let columns = conn.prepare(&format!("SELECT * FROM {table}"))?.column_count();
                let order = (1..=columns).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
                let rows = conn.prepare(&format!("SELECT * FROM {table} ORDER BY {order}"))?
                    .query_map([], |row| (0..columns).map(|i| row.get::<_, rusqlite::types::Value>(i))
                        .collect::<rusqlite::Result<Vec<_>>>())?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok((table, rows))
            }).collect::<rusqlite::Result<Vec<_>>>()
        }).unwrap()
    }

    fn spawn_summary_child(
        path: &std::path::Path,
        marker: &std::path::Path,
        test: &str,
    ) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env("BIFROST_SUMMARY_CHILD_DB", path)
            .env("BIFROST_SUMMARY_CHILD_WAIT", marker)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn wait_for_summary_child(child: &mut std::process::Child, marker: &std::path::Path) -> bool {
        let started = Instant::now();
        loop {
            if marker.exists() {
                return true;
            }
            if child.try_wait().unwrap().is_some() {
                return false;
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "child never waited or finished"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn run_summary_child(path: std::path::PathBuf, fixture: &Fixture, revision: i64) {
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        let marker = std::env::var_os("BIFROST_SUMMARY_CHILD_WAIT").unwrap();
        let cancellation = CancellationToken::new();
        let observed = cancellation.clone();
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done = finished.clone();
        let monitor = std::thread::spawn(move || {
            let started = Instant::now();
            loop {
                if observed
                    .phase()
                    .is_some_and(|phase| phase.contains(".summary-pass.lock"))
                {
                    std::fs::write(marker, b"waiting").unwrap();
                    return;
                }
                if done.load(Ordering::Acquire) {
                    return;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "child pass never waited or finished"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let result =
            store.reconcile_unit_summaries(&snapshot(revision), fixture.clone(), &cancellation);
        finished.store(true, Ordering::Release);
        monitor.join().unwrap();
        let report = result.unwrap();
        assert!(!report.cancelled && report.failed.is_empty(), "{report:?}");
    }

    #[test]
    #[hardwon("#14219: independent processes must retain summary pass leases between writer jobs")]
    fn cross_process_summary_passes_match_fresh() {
        let fixture = Fixture::new(vec![
            Unit {
                peeks: vec![[1; 32]],
                ..producer(2, 1)
            },
            producer(1, 1),
        ]);
        if let Some(path) = std::env::var_os("BIFROST_SUMMARY_CHILD_DB") {
            run_summary_child(path.into(), &fixture, 1);
            return;
        }
        let fresh = open_store();
        run(&fresh, &fixture, 1);
        // Compare the same two requests on a fresh store, including unbound
        // historical headers left by a later re-derivation.
        run(&fresh, &fixture, 1);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("analyzer.db");
        let marker = directory.path().join("waiting");
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        store.conn.execute_fixture(|conn| conn.execute("INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'fixture')", [])).unwrap();
        certify_no_selected_rust_units(&store, &snapshot(1));
        let guard = Arc::new(
            store
                .summary_pass_gate
                .acquire(&CancellationToken::new())
                .unwrap()
                .unwrap(),
        );
        let initial = fixture.clone();
        let mut state = store
            .conn
            .execute(move |conn| -> Result<_> {
                initialize_staging(conn)?;
                let snapshot = snapshot(1);
                let mut state = begin_staged_pass(conn, &snapshot, &initial, guard)?;
                publish_unit(
                    conn,
                    &mut state.context(&snapshot, &initial, &CancellationToken::new()),
                    1,
                )?;
                Ok(state)
            })
            .unwrap();
        let mut child = spawn_summary_child(
            &path,
            &marker,
            "analyzer::store::unit_summaries::consumed_set_tests::cross_process_summary_passes_match_fresh",
        );
        let waited = wait_for_summary_child(&mut child, &marker);
        let report = store
            .conn
            .execute(move |conn| -> Result<_> {
                let snapshot = snapshot(1);
                let cancellation = CancellationToken::new();
                publish_unit(
                    conn,
                    &mut state.context(&snapshot, &fixture, &cancellation),
                    2,
                )?;
                let report = finish_pass(
                    conn,
                    &mut state,
                    &snapshot,
                    &fixture,
                    &cancellation,
                    &StatementCounter(None),
                )?;
                clear_pass(conn, &fixture)?;
                Ok(report)
            })
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(!report.cancelled && report.failed.is_empty(), "{report:?}");
        assert!(
            waited,
            "foreign pass must wait outside the writer until cleanup"
        );
        assert_eq!(
            persisted_summary_rows(&fresh),
            persisted_summary_rows(&store)
        );
    }

    #[test]
    #[hardwon(
        "#14219: a foreign publication between open_version and BEGIN closed a new same-revision row"
    )]
    fn cross_process_read_to_begin_publication_matches_fresh() {
        let fixture = Fixture::new(vec![producer(1, 2)]);
        if let Some(path) = std::env::var_os("BIFROST_SUMMARY_CHILD_DB") {
            run_summary_child(path.into(), &fixture, 2);
            return;
        }
        let fresh = open_store();
        run(&fresh, &Fixture::new(vec![producer(1, 1)]), 1);
        run(&fresh, &fixture, 2);
        run(&fresh, &fixture, 2);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("analyzer.db");
        let marker = directory.path().join("waiting");
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        store.conn.execute_fixture(|conn| conn.execute("INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'fixture')", [])).unwrap();
        run(&store, &Fixture::new(vec![producer(1, 1)]), 1);
        certify_no_selected_rust_units(&store, &snapshot(2));
        let incarnation = store
            .capture_workspace_projection_incarnation(&snapshot(2))
            .unwrap();
        let guard = Arc::new(
            store
                .summary_pass_gate
                .acquire(&CancellationToken::new())
                .unwrap()
                .unwrap(),
        );
        let (sent, received) = std::sync::mpsc::channel();
        let result = store.conn.execute(move |conn| {
            use brokk_bifrost_core::cache_db::sql_profile::{attach_listener, ListenerEvent};
            let once = std::sync::atomic::AtomicBool::new(false);
            let _listener = attach_listener(conn, Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some("BEGIN IMMEDIATE"), .. } = event
                    && !once.swap(true, Ordering::SeqCst)
                {
                    let mut child = spawn_summary_child(&path, &marker,
                        "analyzer::store::unit_summaries::consumed_set_tests::cross_process_read_to_begin_publication_matches_fresh");
                    let waited = wait_for_summary_child(&mut child, &marker);
                    sent.send((child, waited)).unwrap();
                }
            }));
            reconcile(conn, &snapshot(2), incarnation, &fixture, &CancellationToken::new(), &StatementCounter(None), guard.clone())
                .map(|result| result.report)
        });
        let (child, waited) = received.recv_timeout(Duration::from_secs(10)).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let report =
            result.expect("a foreign same-revision publication must not cause a store error");
        assert!(!report.cancelled && report.failed.is_empty(), "{report:?}");
        assert!(
            waited,
            "foreign publication must not enter the read-to-BEGIN gap"
        );
        assert_eq!(
            persisted_summary_rows(&fresh),
            persisted_summary_rows(&store)
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    #[hardwon(
        "#14219: summary lease aliases to the held build lock must reject instead of self-wait"
    )]
    fn summary_file_lease_rejects_build_lock_aliases() {
        let directory = tempfile::tempdir().unwrap();
        let db = directory.path().join("analyzer.db");
        let _build =
            brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire(&db, "test build")
                .unwrap();
        let gate = SummaryPassGate::persistent(&db);
        let path = gate.file_path.as_ref().unwrap();
        let build_path =
            brokk_bifrost_core::cache_db::store_file_with_suffix(&db, ".initial-build.lock");
        type Link = fn(&std::path::Path, &std::path::Path) -> std::io::Result<()>;
        let links: &[Link] = &[
            #[cfg(unix)]
            |source, target| std::os::unix::fs::symlink(source, target),
            |source, target| std::fs::hard_link(source, target),
        ];
        for link in links {
            link(&build_path, path).unwrap();
            let cancellation =
                CancellationToken::new().with_deadline(Instant::now() + Duration::from_secs(1));
            let error = gate
                .acquire(&cancellation)
                .err()
                .expect("alias must fail before waiting on our own build lock");
            assert!(error.to_string().contains("summary pass lock"), "{error}");
            std::fs::remove_file(path).unwrap();
            assert!(
                gate.acquire(&CancellationToken::new()).unwrap().is_some(),
                "error must release the local gate"
            );
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    #[hardwon("#14219: waiting on a cross-process summary lease must return typed cancellation")]
    fn summary_file_lease_wait_returns_typed_cancellation() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(
            AnalyzerStore::open_persistent(&directory.path().join("analyzer.db")).unwrap(),
        );
        store.conn.execute_fixture(|conn| conn.execute("INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'fixture')", [])).unwrap();
        let held = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(store.summary_pass_gate.file_path.as_ref().unwrap())
            .unwrap();
        held.lock().unwrap();
        let cancellation = CancellationToken::new();
        let token = cancellation.clone();
        let waiter = store.clone();
        let before = store.conn.execute_submissions();
        let worker = std::thread::spawn(move || {
            waiter.reconcile_unit_summaries(
                &snapshot(1),
                Fixture::new(vec![producer(1, 1)]),
                &token,
            )
        });
        let started = Instant::now();
        while !cancellation
            .phase()
            .is_some_and(|phase| phase.contains(".summary-pass.lock"))
        {
            assert!(started.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(5));
        }
        cancellation.cancel();
        // Release immediately: a waiter waking from its polling sleep must
        // still report cancellation rather than acquire and enqueue a job.
        drop(held);
        assert_eq!(
            worker.join().unwrap().unwrap(),
            UnitSummaryReconciliation {
                cancelled: true,
                ..Default::default()
            }
        );
        assert_eq!(
            store.conn.execute_submissions(),
            before,
            "cancelled wait must enqueue no writer job"
        );
        assert_eq!(cancellation.phase(), None);
        assert_eq!(
            run(&store, &Fixture::new(vec![producer(1, 1)]), 1).derived,
            1
        );
    }

    #[test]
    #[hardwon("#14219: two persistent handles interleaved summary worksets and lost a Rust retry")]
    fn persistent_handles_preserve_rust_summary_retries_between_writer_jobs() {
        let fixture = Fixture::new(vec![
            Unit {
                peeks: vec![[1; 32]],
                ..producer(2, 1)
            },
            producer(1, 1),
        ]);
        let solo = open_store();
        run(&solo, &fixture, 1);
        let expected_fixture = fixture.clone();
        let expected = solo
            .conn
            .execute(move |conn| live_unit_output(conn, &snapshot(1), &expected_fixture, &[2; 32]))
            .unwrap();
        assert!(expected.is_some());

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("analyzer.db");
        let first = AnalyzerStore::open_persistent(&path).unwrap();
        let second = AnalyzerStore::open_persistent(&path).unwrap();
        assert_eq!(first.conn.identity(), second.conn.identity());
        first.conn.execute_fixture(|conn| conn.execute("INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'fixture')", [])).unwrap();
        let mut other_snapshot = snapshot(1);
        other_snapshot.workspace_id = super::super::WorkspaceId("b".repeat(64));
        certify_no_selected_rust_units(&first, &other_snapshot);
        let guard = Arc::new(
            first
                .summary_pass_gate
                .acquire(&CancellationToken::new())
                .unwrap()
                .unwrap(),
        );
        let first_fixture = fixture.clone();
        let mut state = first
            .conn
            .execute(move |conn| -> Result<_> {
                initialize_staging(conn)?;
                let snapshot = snapshot(1);
                let mut state = begin_staged_pass(conn, &snapshot, &first_fixture, guard)?;
                // The Rust topology scheduler returns to the caller between waves.
                // The consumer must retry after the next wave settles its producer.
                publish_unit(
                    conn,
                    &mut state.context(&snapshot, &first_fixture, &CancellationToken::new()),
                    1,
                )?;
                Ok(state)
            })
            .unwrap();

        let (progress, observed) = std::sync::mpsc::channel();
        *second.summary_pass_gate.on_wait.lock().unwrap() = Some(progress.clone());
        let other = std::thread::spawn(move || {
            let mut other_snapshot = snapshot(1);
            other_snapshot.workspace_id = super::super::WorkspaceId("b".repeat(64));
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                second.reconcile_unit_summaries(
                    &other_snapshot,
                    Fixture::new(vec![producer(3, 1)]),
                    &CancellationToken::new(),
                )
            }));
            // On the broken implementation the second pass finishes and clears
            // the first pass's worksets. On the fix it signals from gate wait.
            progress.send(()).unwrap();
            result
        });
        observed
            .recv_timeout(Duration::from_secs(10))
            .expect("the second handle waits or finishes");
        let actual_fixture = fixture.clone();
        let report = first
            .conn
            .execute(move |conn| -> Result<_> {
                let snapshot = snapshot(1);
                let cancellation = CancellationToken::new();
                publish_unit(
                    conn,
                    &mut state.context(&snapshot, &fixture, &cancellation),
                    2,
                )?;
                let report = finish_pass(
                    conn,
                    &mut state,
                    &snapshot,
                    &fixture,
                    &cancellation,
                    &StatementCounter(None),
                )?;
                clear_pass(conn, &fixture)?;
                Ok(report)
            })
            .unwrap();
        other
            .join()
            .expect("second pass thread")
            .expect("second pass must not panic")
            .expect("second pass succeeds");
        assert!(!report.cancelled && report.failed.is_empty(), "{report:?}");
        let actual = first
            .conn
            .execute(move |conn| live_unit_output(conn, &snapshot(1), &actual_fixture, &[2; 32]))
            .unwrap();
        assert_eq!(
            expected, actual,
            "the completed consumer must match a fresh pass: {report:?}"
        );
    }

    #[test]
    fn externally_scheduled_rust_waves_block_go_and_match_the_solo_rows_after_retry() {
        let fixture = Fixture::new(vec![
            Unit {
                key: [2; 32],
                input: 1,
                surface: 1,
                consumes: vec![],
                peeks: vec![[1; 32]],
                write_peeks: vec![],
                closure_peeks: vec![],
            },
            producer(1, 1),
        ]);
        let driven = open_store();
        let mut expected = run(&driven, &fixture, 1);
        let scheduled = Arc::new(open_store());
        let mut go_snapshot = snapshot(1);
        go_snapshot.lang = "go".into();
        super::super::workspace_inputs::projection_incarnation_tests::ensure_fixture_revision(
            &scheduled,
            &go_snapshot,
        );
        let go_workspace_id = go_snapshot.workspace_id.clone();
        let go_profile = [0_u8; 32];
        let context_id = scheduled
            .conn
            .execute(move |conn| -> rusqlite::Result<_> {
                let workspace = go_workspace_id.as_str();
                conn.execute(
                    "INSERT INTO go_context_selections(
                    workspace_id,lang,generation,base_profile_digest,domain_dir,gowork_path,
                    profile_digest,derivation_identity
                 ) VALUES(?1,'go',0,?2,'','',?2,?3)",
                    params![
                        workspace,
                        go_profile,
                        super::super::go_package_context::derivation_identity()
                    ],
                )?;
                let selection_id = conn.last_insert_rowid();
                conn.execute(
                    "INSERT INTO go_context_publications(
                    selection_id,workspace_id,lang,generation,valid_from,input_digest,
                    publication_digest,complete,gaps
                 ) VALUES(?1,?2,'go',0,1,zeroblob(32),zeroblob(32),1,jsonb('[]'))",
                    params![selection_id, workspace],
                )?;
                Ok(conn.last_insert_rowid())
            })
            .unwrap();
        let guard = Arc::new(
            scheduled
                .summary_pass_gate
                .acquire(&CancellationToken::new())
                .unwrap()
                .unwrap(),
        );
        let first_fixture = fixture.clone();
        let mut state = scheduled
            .conn
            .execute(move |conn| -> Result<_> {
                let snapshot = snapshot(1);
                initialize_staging(conn)?;
                let mut state = begin_staged_pass(conn, &snapshot, &first_fixture, guard)?;
                // Wave one reads the producer before wave two has settled it.
                publish_unit(
                    conn,
                    &mut state.context(&snapshot, &first_fixture, &CancellationToken::default()),
                    1,
                )?;
                Ok(state)
            })
            .unwrap();
        let (waiting, observed_wait) = std::sync::mpsc::channel();
        *scheduled.summary_pass_gate.on_wait.lock().unwrap() = Some(waiting);
        let other = Arc::clone(&scheduled);
        let go = std::thread::spawn(move || {
            other.reconcile_unit_summaries(
                &go_snapshot,
                super::super::go_unit_summaries::GoUnitSummaries {
                    context_id,
                    profile: go_profile,
                },
                &CancellationToken::default(),
            )
        });
        observed_wait
            .recv_timeout(Duration::from_secs(10))
            .expect("Go must wait outside the writer while Rust owns its pass");
        assert!(!go.is_finished());
        let mut actual = scheduled
            .conn
            .execute(move |conn| -> Result<_> {
                let snapshot = snapshot(1);
                let cancellation = CancellationToken::default();
                publish_unit(
                    conn,
                    &mut state.context(&snapshot, &fixture, &cancellation),
                    2,
                )?;
                assert_eq!(state.report.rederived, 0);
                let report = finish_pass(
                    conn,
                    &mut state,
                    &snapshot,
                    &fixture,
                    &cancellation,
                    &StatementCounter(None),
                )?;
                clear_pass(conn, &fixture)?;
                Ok(report)
            })
            .unwrap();
        go.join()
            .expect("Go reconciliation thread")
            .expect("Go reconciliation after the Rust pass");
        assert!(actual.rederived > 0, "{actual:?}");
        for report in [&mut expected, &mut actual] {
            report.elapsed = Duration::ZERO;
            report.transaction_total = Duration::ZERO;
            report.transaction_max = Duration::ZERO;
        }
        assert_eq!(expected, actual);

        assert_eq!(
            persisted_summary_rows(&driven),
            persisted_summary_rows(&scheduled)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a cancelled request waited on the summary-pass gate for the holder's whole pass"
    )]
    fn a_cancelled_waiter_leaves_the_summary_pass_gate_while_another_pass_holds_it() {
        let store = Arc::new(open_store());
        let holder = store
            .summary_pass_gate
            .acquire(&CancellationToken::new())
            .unwrap()
            .unwrap();
        let (waiting, observed_wait) = std::sync::mpsc::channel();
        *store.summary_pass_gate.on_wait.lock().unwrap() = Some(waiting);
        let cancellation = CancellationToken::new();
        let (finished, result) = std::sync::mpsc::channel();
        let waiter = Arc::clone(&store);
        let waiter_cancellation = cancellation.clone();
        let go = std::thread::spawn(move || {
            let mut snapshot = snapshot(1);
            snapshot.lang = "go".into();
            let report = waiter.reconcile_unit_summaries(
                &snapshot,
                super::super::go_unit_summaries::GoUnitSummaries {
                    context_id: -1,
                    profile: [0; 32],
                },
                &waiter_cancellation,
            );
            finished.send(report.unwrap()).unwrap();
        });
        observed_wait
            .recv_timeout(Duration::from_secs(10))
            .expect("the request waits while another pass holds the gate");
        cancellation.cancel();
        let report = result
            .recv_timeout(Duration::from_secs(5))
            .expect("a cancelled waiter returns while the holder still holds the gate");
        assert_eq!(
            report,
            UnitSummaryReconciliation {
                cancelled: true,
                ..Default::default()
            }
        );
        go.join().unwrap();
        drop(holder);

        // A contended waiter cancelled right before the holder releases wakes
        // with the gate free and still reports cancellation without a writer job.
        let holder = store
            .summary_pass_gate
            .acquire(&CancellationToken::new())
            .unwrap()
            .unwrap();
        let (waiting, observed_wait) = std::sync::mpsc::channel();
        *store.summary_pass_gate.on_wait.lock().unwrap() = Some(waiting);
        let cancellation = CancellationToken::new();
        let waiter = Arc::clone(&store);
        let waiter_cancellation = cancellation.clone();
        let before = store.conn.execute_submissions();
        let go = std::thread::spawn(move || {
            let mut snapshot = snapshot(1);
            snapshot.lang = "go".into();
            waiter.reconcile_unit_summaries(
                &snapshot,
                super::super::go_unit_summaries::GoUnitSummaries {
                    context_id: -1,
                    profile: [0; 32],
                },
                &waiter_cancellation,
            )
        });
        observed_wait
            .recv_timeout(Duration::from_secs(10))
            .expect("the request enters the gate wait");
        // Acquire and release the gate mutex so the waiter is parked in
        // wait_timeout past its in-loop cancellation check before release.
        drop(store.summary_pass_gate.lock.0.lock().unwrap());
        cancellation.cancel();
        drop(holder);
        assert_eq!(
            go.join().unwrap().unwrap(),
            UnitSummaryReconciliation {
                cancelled: true,
                ..Default::default()
            }
        );
        assert_eq!(
            store.conn.execute_submissions(),
            before,
            "a cancelled waiter waking to a free gate must enqueue no writer job"
        );

        // An initially free gate still lets a cancelled caller run pass cleanup.
        let free_cancelled = CancellationToken::cancel_after_checks_for_test(1);
        let guard = store
            .summary_pass_gate
            .acquire(&free_cancelled)
            .unwrap()
            .expect("free initial acquisition preserves cancelled-pass cleanup");
        assert!(!free_cancelled.cancel_after_checks_tripped_for_test());
        drop(guard);
    }

    /// The three defects of master's foreign reads, on the shared primitive. Master read
    /// another unit's live row with no settled check (a unit not yet derived this
    /// pass was read at its previous revision's row), discarded the result of a
    /// probe that found nothing, and so recorded nothing a consumer could be
    /// invalidated by.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a foreign read of a unit not settled this pass read its previous revision's row"
    )]
    fn a_foreign_read_of_an_unsettled_unit_is_unavailable_and_then_retried() {
        let store = open_store();
        // The consumer is unit 1, so it runs before the producer (unit 2): no
        // edge orders them, and the reader must not use the producer's row.
        let consumer = Unit {
            key: [2; 32],
            input: 1,
            surface: 1,
            consumes: vec![],
            peeks: vec![[1; 32]],
            write_peeks: vec![],
            closure_peeks: vec![],
        };
        let fixture = Fixture::new(vec![consumer, producer(1, 1)]);
        let first = run(&store, &fixture, 1);
        assert_eq!(first.fixpoint_unsettled, 0, "{first:?}");
        assert!(
            first.rederived >= 1,
            "retry after the producer settled: {first:?}"
        );
        assert_eq!(
            consumed_rows(&store, live_id(&store, 2)),
            vec![(1, output_of(&store, live_id(&store, 1)))]
        );

        // The producer's output moves. At the consumer's turn the producer has a
        // live row from revision 1 and has not settled: that row is not read.
        fixture.0.lock().unwrap()[1] = producer(1, 2);
        let second = run(&store, &fixture, 2);
        assert!(second.rederived >= 1, "{second:?}");
        let producer_v2 = output_of(&store, live_id(&store, 1));
        assert_eq!(
            consumed_rows(&store, live_id(&store, 2)),
            vec![(1, producer_v2)],
            "the consumer ends at the producer's new output, not the old row"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a probe that found nothing was discarded, so adding the probed unit left its consumer stale"
    )]
    fn a_probe_that_finds_nothing_is_recorded_and_invalidated_by_the_unit_appearing() {
        let store = open_store();
        let consumer = Unit {
            key: [2; 32],
            input: 1,
            surface: 1,
            consumes: vec![],
            peeks: vec![[9; 32]],
            write_peeks: vec![],
            closure_peeks: vec![],
        };
        let fixture = Fixture::new(vec![consumer]);
        run(&store, &fixture, 1);
        let absent = live_id(&store, 2);
        let rows = consumed_rows(&store, absent);
        assert_eq!(rows.len(), 1, "the absent unit is recorded: {rows:?}");
        assert_eq!(rows[0].0, 9);
        assert_eq!(
            store
                .conn
                .execute(move |conn| conn.query_row(
                    "SELECT consumed_summary_id, read_absence FROM resolution_unit_summary_consumed_units WHERE summary_id = ?1",
                    [absent],
                    |row| Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, bool>(1)?)),
                ))
                .unwrap(),
            (None, true)
        );

        // The probed unit appears: the consumer is derived again and now records
        // the unit's output.
        fixture.0.lock().unwrap().push(producer(9, 1));
        run(&store, &fixture, 2);
        assert_ne!(live_id(&store, 2), absent);
        assert_eq!(
            consumed_rows(&store, live_id(&store, 2)),
            vec![(9, output_of(&store, live_id(&store, 9)))]
        );
    }

    /// A successful foreign read makes the consumer a dependent of the unit it
    /// read for the rest of the request. Master's retry followed only the ordering
    /// edges, so a consumer kept the output of a producer that a later fixpoint
    /// round refreshed.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a consumer kept a foreign producer's output after a later fixpoint round moved it"
    )]
    fn a_consumer_follows_a_read_unit_whose_output_moves_in_a_later_round() {
        let store = open_store();
        // Order is by unit id: x, y, then c. x reads y before y has settled and
        // publishes a degraded surface; c reads x, settled, with no ordering edge.
        // Round one derives x again, its output moves, and c must follow in round two.
        let x = Unit {
            key: [1; 32],
            input: 1,
            surface: 1,
            consumes: vec![],
            peeks: vec![[2; 32]],
            write_peeks: vec![],
            closure_peeks: vec![],
        };
        let c = Unit {
            key: [3; 32],
            input: 1,
            surface: 1,
            consumes: vec![],
            peeks: vec![[1; 32]],
            write_peeks: vec![],
            closure_peeks: vec![],
        };
        let fixture = Fixture::new(vec![x, producer(2, 1), c]);
        let report = run(&store, &fixture, 1);
        assert_eq!(report.fixpoint_unsettled, 0, "{report:?}");
        assert!(report.fixpoint_rounds >= 2, "{report:?}");
        assert_eq!(
            consumed_rows(&store, live_id(&store, 3)),
            vec![(1, output_of(&store, live_id(&store, 1)))],
            "the consumer ends at the producer's final output, as a fresh derivation does"
        );
    }

    /// Two units that read each other, with no ordering edge: whichever runs first
    /// reads the other unavailable and is retried. An edit then ends at the outputs
    /// a fresh store derives, not at the first round's degraded ones.
    #[test]
    fn a_read_cycle_converges_to_the_fresh_outputs_after_an_edit() {
        let units = |input_b: u8| {
            let a = Unit {
                key: [1; 32],
                input: 1,
                surface: 1,
                consumes: vec![],
                peeks: vec![[2; 32]],
                write_peeks: vec![],
                closure_peeks: vec![],
            };
            let b = Unit {
                key: [2; 32],
                input: input_b,
                surface: input_b,
                consumes: vec![],
                peeks: vec![[1; 32]],
                write_peeks: vec![],
                closure_peeks: vec![],
            };
            vec![a, b]
        };
        let store = open_store();
        let fixture = Fixture::new(units(1));
        run(&store, &fixture, 1);
        fixture.0.lock().unwrap().clone_from(&units(2));
        let incremental = run(&store, &fixture, 2);
        assert_eq!(incremental.fixpoint_unsettled, 0, "{incremental:?}");

        let fresh_store = open_store();
        let fresh_fixture = Fixture::new(units(2));
        run(&fresh_store, &fresh_fixture, 1);
        for key in [1, 2] {
            assert_eq!(
                consumed_rows(&store, live_id(&store, key)),
                consumed_rows(&fresh_store, live_id(&fresh_store, key)),
                "unit {key} consumed set"
            );
            assert_eq!(
                output_of(&store, live_id(&store, key)),
                output_of(&fresh_store, live_id(&fresh_store, key)),
                "unit {key} output"
            );
        }
    }

    /// A closure-binding read skips the dependency-witness check, so its correctness
    /// rests on this path: a read of a unit not settled when the consumer derives is
    /// recorded unavailable, seeds a retry when the unit settles, and the consumer
    /// ends settled at the unit's final output, as a fresh derivation does.
    #[test]
    fn an_unsettled_closure_binding_read_is_retried_and_ends_at_the_fresh_outputs() {
        let units = |consumer_first: bool| {
            let consumer = Unit {
                key: [3; 32],
                input: 1,
                surface: 1,
                consumes: vec![],
                peeks: vec![],
                write_peeks: vec![],
                closure_peeks: vec![[2; 32]],
            };
            let producer = producer(2, 1);
            if consumer_first {
                vec![consumer, producer]
            } else {
                vec![producer, consumer]
            }
        };
        // Unit ids order the pass: the consumer (1) derives before the producer (2).
        let store = open_store();
        let fixture = Fixture::new(units(true));
        let report = run(&store, &fixture, 1);
        assert_eq!(report.fixpoint_unsettled, 0, "{report:?}");
        assert!(
            report.fixpoint_rounds >= 1 && report.rederived >= 1,
            "the unavailable read seeded a retry: {report:?}"
        );
        let consumer = live_id(&store, 3);
        let kinds: bool = store
            .conn
            .execute(move |conn| {
                conn.query_row(
                    "SELECT read_closure_bindings FROM resolution_unit_summary_consumed_units
                     WHERE summary_id = ?1",
                    [consumer],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert!(kinds, "the read is recorded as a closure-binding read");
        assert_eq!(
            consumed_rows(&store, consumer),
            vec![(2, output_of(&store, live_id(&store, 2)))],
            "settled at the unit's final output, not the unavailable marker"
        );

        // A fresh store whose producer settles first never reads it unavailable.
        let fresh_store = open_store();
        let fresh_fixture = Fixture::new(units(false));
        let fresh = run(&fresh_store, &fresh_fixture, 1);
        assert_eq!(fresh.fixpoint_rounds, 0, "{fresh:?}");
        let fresh_consumer = live_id(&fresh_store, 3);
        assert_eq!(
            consumed_rows(&store, consumer),
            consumed_rows(&fresh_store, fresh_consumer)
        );
        assert_eq!(
            output_of(&store, consumer),
            output_of(&fresh_store, fresh_consumer),
            "the retried consumer publishes the fresh output, not the degraded one"
        );
    }

    /// Scheduling notes made while the summary rows are written survive the undo of
    /// a publication attempt whose identity already exists.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a duplicate-identity rollback dropped the retry seed of a read made while writing rows"
    )]
    fn a_rolled_back_attempt_keeps_the_retry_of_a_read_made_while_writing_rows() {
        let store = open_store();
        let c = Unit {
            key: [2; 32],
            input: 1,
            surface: 1,
            consumes: vec![],
            peeks: vec![],
            write_peeks: vec![[1; 32]],
            closure_peeks: vec![],
        };
        let fixture = Fixture::new(vec![c, producer(1, 1)]);
        run(&store, &fixture, 1);
        // The producer's output moves. The consumer runs first, reads it as
        // unavailable and so arrives at the identity of its first summary, which
        // exists: the attempt is undone and that summary is reused.
        fixture.0.lock().unwrap()[1] = producer(1, 2);
        let second = run(&store, &fixture, 2);
        assert_eq!(second.fixpoint_unsettled, 0, "{second:?}");
        assert_eq!(
            consumed_rows(&store, live_id(&store, 2)),
            vec![(1, output_of(&store, live_id(&store, 1)))],
            "the consumer was retried after the producer settled"
        );
    }

    /// A recorded absence stays valid while the unit stays absent. Otherwise a
    /// unit probing a unit that is never indexed was derived again, and its rows
    /// written and undone, on every reconciliation.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a recorded absent unit never validated, so its consumer was derived again every reconcile"
    )]
    fn a_consumer_of_a_permanently_absent_unit_is_reused_until_the_unit_appears() {
        let store = open_store();
        let consumer = Unit {
            key: [2; 32],
            input: 1,
            surface: 1,
            consumes: vec![],
            peeks: vec![[9; 32]],
            write_peeks: vec![],
            closure_peeks: vec![],
        };
        let fixture = Fixture::new(vec![consumer]);
        let first = run(&store, &fixture, 1);
        assert_eq!(first.derived, 1, "{first:?}");
        let recorded = live_id(&store, 2);

        let second = run(&store, &fixture, 2);
        assert_eq!(
            (second.derived, second.unchanged, second.rebound_count),
            (0, 1, 0),
            "{second:?}"
        );
        assert_eq!(live_id(&store, 2), recorded);

        // The unit appears: its appearance is the change.
        fixture.0.lock().unwrap().push(producer(9, 1));
        let third = run(&store, &fixture, 3);
        assert_ne!(live_id(&store, 2), recorded, "{third:?}");
        assert_eq!(
            consumed_rows(&store, live_id(&store, 2)),
            vec![(9, output_of(&store, live_id(&store, 9)))]
        );
    }

    /// When the round limit stops the fixpoint, the units still queued and the
    /// units derived from them are not left live with the stale output they were
    /// published with: their version rows are closed, so a reader finds them
    /// unavailable, and the stop is reported.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a chain of output changes longer than the round limit left its consumers live with stale output and no diagnostic"
    )]
    fn units_stranded_by_the_round_limit_are_withdrawn_and_reported() {
        let store = open_store();
        // x reads y unsettled and publishes a degraded surface; round one derives
        // it again and its output moves, which would need round two for c (reads
        // x) and then d (reads c). The limit is one round.
        let reading = |key: u8, reads: u8| Unit {
            key: [key; 32],
            input: 1,
            surface: 1,
            consumes: vec![],
            peeks: vec![[reads; 32]],
            write_peeks: vec![],
            closure_peeks: vec![],
        };
        let fixture = Fixture::new(vec![
            reading(1, 2),
            producer(2, 1),
            reading(3, 1),
            reading(4, 3),
        ]);
        fixture.1.store(1, std::sync::atomic::Ordering::Relaxed);
        let report = run(&store, &fixture, 1);
        assert_eq!(report.fixpoint_unsettled, 2, "{report:?}");
        assert_eq!(report.failed.len(), 2, "{report:?}");
        assert_eq!(report.failed_unit_keys, vec![[3; 32], [4; 32]]);
        assert!(
            report
                .failed
                .iter()
                .all(|(_, why)| why.contains("did not settle")),
            "{report:?}"
        );
        let live_units = |store: &AnalyzerStore| -> Vec<u8> {
            store
                .conn
                .execute(|conn| {
                    conn.prepare(
                        "SELECT unit_key FROM resolution_unit_summary_versions
                         WHERE valid_until IS NULL ORDER BY unit_key",
                    )?
                    .query_map([], |row| Ok(row.get::<_, Vec<u8>>(0)?[0]))?
                    .collect::<rusqlite::Result<_>>()
                })
                .unwrap()
        };
        assert_eq!(
            live_units(&store),
            vec![1, 2],
            "c and d are not live with the stale output they were published with"
        );

        // The next reconciliation, with room to settle, derives them from x's final output.
        fixture
            .1
            .store(FIXPOINT_ROUNDS, std::sync::atomic::Ordering::Relaxed);
        let next = run(&store, &fixture, 2);
        assert!(
            next.failed.is_empty() && next.fixpoint_unsettled == 0,
            "{next:?}"
        );
        assert_eq!(live_units(&store), vec![1, 2, 3, 4]);
        assert_eq!(
            consumed_rows(&store, live_id(&store, 3)),
            vec![(1, output_of(&store, live_id(&store, 1)))]
        );
        assert_eq!(
            consumed_rows(&store, live_id(&store, 4)),
            vec![(3, output_of(&store, live_id(&store, 3)))]
        );
    }

    #[test]
    #[hardwon(
        "#11173: deferred fixpoint retry must still run intermediate rounds and exhaustion check"
    )]
    fn deferred_fixpoint_retry_reports_stranded_dependents() {
        for last_round in [1_i64, 2] {
            let mut conn = Connection::open_in_memory().unwrap();
            initialize_staging(&conn).unwrap();
            conn.execute_batch(super::super::rust_unit_summaries::STAGE_UNITS_SCHEMA_SQL)
                .unwrap();
            let keys = [[1_u8; 32], [2; 32], [3; 32]];
            for (i, key) in keys.iter().enumerate() {
                let id = i as i64 + 1;
                conn.execute("INSERT INTO temp.unit_summary_order(ordinal,unit_id,unit_key) VALUES(?1,?1,?2)", params![id, key.as_slice()]).unwrap();
            }
            conn.execute("INSERT INTO temp.rust_unit_summary_units(unit_id,crate_key,label,selected_unit_id) VALUES(1,?1,'deferred',1)", [keys[0].as_slice()]).unwrap();
            conn.execute_batch(
                "INSERT INTO temp.unit_summary_edges(unit_id,dependency_unit_id) VALUES(3,2);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO temp.unit_summary_fixpoint(round,unit_id) VALUES(0,3),(?1,1),(?2,2)",
                params![last_round, last_round + 1],
            )
            .unwrap();
            let fixture = Fixture::new(vec![producer(1, 1)]);
            fixture
                .1
                .store(last_round, std::sync::atomic::Ordering::Relaxed);
            let snapshot = snapshot(1);
            let cancellation = CancellationToken::new();
            let mut report = UnitSummaryReconciliation::default();
            let mut reads = std::collections::BTreeMap::new();
            let mut needs = BTreeSet::new();
            let mut updates = std::collections::BTreeMap::new();
            let mut pass = UnitSummaryPass {
                fence: SummaryWriteFence::Fixture,
                witness_budget: None,
                snapshot: &snapshot,
                language: &fixture,
                producer_epoch: "fixture",
                cancellation: &cancellation,
                report: &mut report,
                topology_reads: &mut reads,
                needs_topology: &mut needs,
                scheduler_updates: &mut updates,
                staged_output: None,
                expected_lookup: None,
            };
            let statements = StatementCounter(None);
            reconcile_fixpoint(&mut conn, &mut pass, &statements).unwrap();
            assert!(pass.needs_topology.contains(&keys[0]));
            assert_eq!(pass.report.fixpoint_rounds, last_round as usize);
            assert_eq!(pass.report.fixpoint_unsettled, 0);
            pass.needs_topology.clear();
            reconcile_fixpoint(&mut conn, &mut pass, &statements).unwrap();
            assert_eq!(pass.report.fixpoint_unsettled, 2);
            assert_eq!(pass.report.failed_causes.len(), 2);
            assert!(
                pass.report
                    .failed_causes
                    .iter()
                    .all(|(_, cause)| *cause == UnitSummaryFailureCause::FixpointExhausted)
            );
            let remaining: i64 = conn.query_row("SELECT count(*) FROM temp.unit_summary_order WHERE unit_id IN (2,3) AND unit_key IS NOT NULL", [], |row| row.get(0)).unwrap();
            assert_eq!(remaining, 0);
            reconcile_fixpoint(&mut conn, &mut pass, &statements).unwrap();
            assert_eq!(
                pass.report.failed_causes.len(),
                2,
                "stranded work is reported once"
            );
        }
    }

    #[test]
    #[hardwon("#11173: unavailable reads must seed once per provider publication")]
    fn unavailable_reads_seed_once_per_publication_and_after_restore() {
        // The consumer lookup must be bounded even when many rounds are queued.
        {
            let conn = Connection::open_in_memory().unwrap();
            initialize_staging(&conn).unwrap();
            let plans = |state: &str| {
                for (sql, expected) in [
                    (format!("EXPLAIN QUERY PLAN {SEED_FIXPOINT_SQL}"), "SEARCH f USING COVERING INDEX unit_summary_fixpoint_unit (unit_id=? AND round>?)"),
                    ("EXPLAIN QUERY PLAN SELECT unit_key IS NOT NULL AND NOT EXISTS(SELECT 1 FROM temp.unit_summary_fixpoint dirty WHERE dirty.unit_id=unit_summary_order.unit_id) FROM temp.unit_summary_order WHERE unit_id=?1".to_owned(), "SEARCH dirty USING COVERING INDEX unit_summary_fixpoint_unit (unit_id=?)"),
                ] {
                    let mut stmt = conn.prepare(&sql).unwrap();
                    let mut rows = if stmt.parameter_count() == 0 { stmt.query([]).unwrap() } else { stmt.query([1]).unwrap() };
                    let mut details = Vec::new();
                    while let Some(row) = rows.next().unwrap() { details.push(row.get::<_, String>(3).unwrap()); }
                    eprintln!("fixpoint plan {state}: {details:?}");
                    assert!(details.iter().any(|detail| detail.contains(expected)), "{state}: {details:?}");
                }
            };
            plans("no statistics");
            conn.execute_batch("ANALYZE temp").unwrap();
            plans("empty analysis");
            for unit_id in 1_i64..=256 {
                let mut key = [0_u8; 32];
                key[..8].copy_from_slice(&unit_id.to_be_bytes());
                conn.execute(
                    "INSERT INTO temp.unit_summary_order(unit_id,unit_key) VALUES(?1,?2)",
                    params![unit_id, key.as_slice()],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO temp.unit_summary_reads VALUES(?1,?2,1)",
                    params![unit_id, key.as_slice()],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO temp.unit_summary_fixpoint VALUES(2,?1)",
                    [unit_id],
                )
                .unwrap();
            }
            conn.execute_batch("ANALYZE temp").unwrap();
            plans("populated analysis");
        }
        let conn = Connection::open_in_memory().unwrap();
        initialize_staging(&conn).unwrap();
        let provider = [1_u8; 32];
        conn.execute(
            "INSERT INTO temp.unit_summary_order(ordinal,unit_id) VALUES(1,1),(2,2)",
            [],
        )
        .unwrap();
        conn.prepare_cached(SETTLE_UNIT_SQL)
            .unwrap()
            .execute(params![1, provider.as_slice(), 10])
            .unwrap();
        conn.execute(
            "INSERT INTO temp.unit_summary_reads VALUES(2,?1,1)",
            [provider.as_slice()],
        )
        .unwrap();
        let mut seeded = std::collections::BTreeMap::new();
        let count = || {
            conn.query_row(
                "SELECT count(*) FROM temp.unit_summary_fixpoint",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        seed_fixpoint(&conn, &mut seeded).unwrap();
        assert_eq!(count(), 1);
        conn.execute("DELETE FROM temp.unit_summary_fixpoint", [])
            .unwrap();
        conn.execute(UNSETTLE_UNIT_SQL, [1]).unwrap();
        conn.prepare_cached(SETTLE_UNIT_SQL)
            .unwrap()
            .execute(params![1, provider.as_slice(), 10])
            .unwrap();
        seed_fixpoint(&conn, &mut seeded).unwrap();
        assert_eq!(count(), 0, "identical republish does not reseed");
        conn.execute("UPDATE temp.unit_summary_order SET publication_available=0,published_summary_id=NULL WHERE unit_id=1", []).unwrap();
        conn.prepare_cached(SETTLE_UNIT_SQL)
            .unwrap()
            .execute(params![1, provider.as_slice(), 10])
            .unwrap();
        seed_fixpoint(&conn, &mut seeded).unwrap();
        assert_eq!(count(), 1, "restoring even the same summary reseeds");
        conn.execute("DELETE FROM temp.unit_summary_fixpoint", [])
            .unwrap();
        conn.execute("INSERT INTO temp.unit_summary_fixpoint VALUES(2,2)", [])
            .unwrap();
        conn.prepare_cached(SETTLE_UNIT_SQL)
            .unwrap()
            .execute(params![1, provider.as_slice(), 11])
            .unwrap();
        seed_fixpoint(&conn, &mut seeded).unwrap();
        assert_eq!(count(), 1, "a later round is not reset to round one");
        conn.execute("DELETE FROM temp.unit_summary_fixpoint", [])
            .unwrap();
        seed_fixpoint(&conn, &mut seeded).unwrap();
        assert_eq!(
            count(),
            1,
            "a changed provider is seeded when no later round remains"
        );
    }

    #[test]
    #[hardwon("#11173: dependency-deferred fixpoint retry must keep its queue marker")]
    fn dependency_deferred_fixpoint_retry_keeps_its_marker() {
        let mut conn = Connection::open_in_memory().unwrap();
        initialize_staging(&conn).unwrap();
        conn.execute_batch(super::super::rust_unit_summaries::STAGE_UNITS_SCHEMA_SQL)
            .unwrap();
        let keys = [[1_u8; 32], [2; 32], [3; 32]];
        for (i, key) in keys.iter().enumerate() {
            let id = i as i64 + 1;
            conn.execute("INSERT INTO temp.unit_summary_order(ordinal,unit_id,unit_key,publication_available) VALUES(?1,?1,?2,?3)", params![id,key.as_slice(), id != 1]).unwrap();
            conn.execute("INSERT INTO temp.rust_unit_summary_units(unit_id,crate_key,label,selected_unit_id,attempted,pending) VALUES(?1,?2,'unit',?1,1,?3)", params![id,key.as_slice(), id == 1]).unwrap();
        }
        conn.execute_batch("INSERT INTO temp.unit_summary_edges(unit_id,dependency_unit_id) VALUES(2,1),(3,1); INSERT INTO temp.unit_summary_fixpoint(round,unit_id) VALUES(1,2),(1,3);").unwrap();
        let fixture = Fixture::new(vec![producer(1, 1), producer(2, 1), producer(3, 1)]);
        let snapshot = snapshot(1);
        let cancellation = CancellationToken::new();
        let mut report = UnitSummaryReconciliation::default();
        let mut reads = std::collections::BTreeMap::new();
        let mut needs = BTreeSet::from([keys[0]]);
        let mut updates = std::collections::BTreeMap::new();
        let mut pass = UnitSummaryPass {
            fence: SummaryWriteFence::Fixture,
            witness_budget: None,
            snapshot: &snapshot,
            language: &fixture,
            producer_epoch: "fixture",
            cancellation: &cancellation,
            report: &mut report,
            topology_reads: &mut reads,
            needs_topology: &mut needs,
            scheduler_updates: &mut updates,
            staged_output: None,
            expected_lookup: None,
        };
        let statements = StatementCounter(None);
        reconcile_fixpoint(&mut conn, &mut pass, &statements).unwrap();
        let queued: i64 = conn
            .query_row(
                "SELECT count(*) FROM temp.unit_summary_fixpoint WHERE round=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let attempted: i64 = conn
            .query_row(
                "SELECT sum(attempted) FROM temp.rust_unit_summary_units WHERE unit_id IN (2,3)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!((queued, attempted), (2, 0));
        conn.execute(
            "UPDATE temp.rust_unit_summary_units SET pending=0 WHERE unit_id=1",
            [],
        )
        .unwrap();
        pass.needs_topology.clear();
        reconcile_fixpoint(&mut conn, &mut pass, &statements).unwrap();
        let queued: i64 = conn
            .query_row(
                "SELECT count(*) FROM temp.unit_summary_fixpoint WHERE round=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(queued, 0);
        assert!(pass.needs_topology.contains(&keys[1]));
        assert!(pass.needs_topology.contains(&keys[2]));
    }

    /// Collection of unreachable candidates: the candidates under a lookup digest
    /// are bounded by what version rows keep reachable, and a row that names a
    /// collected summary keeps its output digest and loses only the provenance id.
    #[test]
    fn collection_removes_unreachable_candidates_with_their_consumed_rows() {
        let store = open_store();
        let consumer = Unit {
            key: [2; 32],
            input: 1,
            surface: 1,
            consumes: vec![1],
            peeks: vec![],
            write_peeks: vec![],
            closure_peeks: vec![],
        };
        let fixture = Fixture::new(vec![producer(1, 1), consumer]);
        run(&store, &fixture, 1);
        let (consumer_v1, producer_v1) = (live_id(&store, 2), live_id(&store, 1));
        fixture.0.lock().unwrap()[0] = producer(1, 2);
        run(&store, &fixture, 2);
        let (consumer_v2, producer_v2) = (live_id(&store, 2), live_id(&store, 1));
        assert!(consumer_v1 != consumer_v2 && producer_v1 != producer_v2);

        // The statement `cache_gc` runs, under the permission a cascade needs.
        let collect = |store: &AnalyzerStore, unbind: i64| {
            store
                .conn
                .execute(move |conn| -> rusqlite::Result<()> {
                    conn.execute(
                        "DELETE FROM resolution_unit_summary_versions WHERE summary_id = ?1",
                        [unbind],
                    )?;
                    let _cascade = super::super::sealed_families::CascadeDelete::new(conn);
                    conn.execute(DELETE_UNBOUND_SUMMARIES_SQL, [])?;
                    Ok(())
                })
                .unwrap()
        };
        let provenance = |store: &AnalyzerStore, summary_id: i64| -> Vec<Option<i64>> {
            store
                .conn
                .execute(move |conn| {
                    conn.prepare("SELECT consumed_summary_id FROM resolution_unit_summary_consumed_units WHERE summary_id = ?1")?
                        .query_map([summary_id], |row| row.get(0))?
                        .collect::<rusqlite::Result<_>>()
                })
                .unwrap()
        };
        assert_eq!(provenance(&store, consumer_v1), vec![Some(producer_v1)]);
        let digests = consumed_rows(&store, consumer_v1);

        // The first producer summary becomes unreachable and is collected. The
        // consumer summary that read it is still bound.
        collect(&store, producer_v1);
        assert_eq!(provenance(&store, consumer_v1), vec![None]);
        assert_eq!(consumed_rows(&store, consumer_v1), digests);

        // The first consumer summary becomes unreachable: it goes with its rows.
        collect(&store, consumer_v1);
        assert!(consumed_rows(&store, consumer_v1).is_empty());
        let remaining: Vec<i64> = store
            .conn
            .execute(|conn| {
                conn.prepare(
                    "SELECT summary_id FROM resolution_unit_summaries ORDER BY summary_id",
                )?
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()
            })
            .unwrap();
        assert_eq!(remaining, vec![producer_v2, consumer_v2]);
        assert_eq!(provenance(&store, consumer_v2), vec![Some(producer_v2)]);
    }
}

pub use brokk_bifrost_store_api::unit_summary::UnitLive;

/// Read with the same revision, profile, epoch and version predicate as reconciliation.
pub fn live_unit_summary(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit_key: &[u8; 32],
    producer_epoch: &str,
    derivation_identity: [u8; 32],
) -> Result<UnitLive> {
    let row: Option<Vec<u8>> = conn
        .prepare_cached(live_summary_select!(
            "zeroblob(32)",
            "?4",
            "summaries.output_digest"
        ))?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang.as_str(),
                snapshot.generation.get(),
                unit_key.as_slice(),
                snapshot.revision,
                producer_epoch,
                derivation_identity
            ],
            |row| row.get(1),
        )
        .optional()?;
    match row {
        Some(bytes) => {
            let output_digest: [u8; 32] = bytes
                .try_into()
                .map_err(|_| StoreError::corrupt("unit summary output digest width"))?;
            Ok(UnitLive::Present { output_digest })
        }
        None => Ok(UnitLive::Absent),
    }
}

#[cfg(test)]
mod input_file_key_tests {
    use super::*;
    use crate::analyzer::store::{
        GenerationId, WorkspaceId, rust_unit_summaries::RustUnitSummaries,
    };

    fn unit(input_files: Vec<UnitInputFile>) -> UnitInputs {
        UnitInputs {
            unit_id: 1,
            unit_key: [1; 32],
            label: "input-files".into(),
            members: vec![],
            input_files,
            reads: vec![],
            dependencies: vec![],
            dependency_names: vec![],
            containers: vec![],
            placements: vec![],
        }
    }

    fn file(path: &str, value: InputFileValue) -> UnitInputFile {
        UnitInputFile {
            role: UnitSummaryInputRole::InactiveSource,
            rel_path: path.into(),
            value,
        }
    }

    fn key(input_files: Vec<UnitInputFile>) -> [u8; 32] {
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId(0),
            revision: 1,
        };
        lookup_digest(
            &RustUnitSummaries,
            &snapshot,
            "epoch",
            &unit(input_files),
            &[],
            &[],
        )
        .unwrap()
    }

    #[test]
    fn input_file_values_hash_under_distinct_tags() {
        let fingerprint = key(vec![file("a.rs", InputFileValue::Fingerprint([7; 32]))]);
        let no_facts = key(vec![file(
            "a.rs",
            InputFileValue::NoFactsOid("7".repeat(40)),
        )]);
        let absent = key(vec![file("a.rs", InputFileValue::Absent)]);
        let missing_row = key(vec![]);
        // An empty fingerprint set is a fingerprint, not Absent, and Absent is
        // not a missing row.
        let empty_fingerprint = key(vec![file("a.rs", InputFileValue::Fingerprint([0; 32]))]);
        let digests = [
            fingerprint,
            no_facts,
            absent,
            missing_row,
            empty_fingerprint,
        ];
        for (index, left) in digests.iter().enumerate() {
            for right in &digests[index + 1..] {
                assert_ne!(left, right, "{digests:?}");
            }
        }
    }

    #[test]
    fn changing_one_input_file_value_moves_the_key() {
        let files = |second: [u8; 32]| {
            vec![
                file("a.rs", InputFileValue::Fingerprint([1; 32])),
                file("b.rs", InputFileValue::Fingerprint(second)),
            ]
        };
        assert_eq!(key(files([2; 32])), key(files([2; 32])));
        assert_ne!(key(files([2; 32])), key(files([3; 32])));
        let mut renamed = files([2; 32]);
        renamed[1].rel_path = "c.rs".into();
        assert_ne!(key(files([2; 32])), key(renamed));
    }
}

#[cfg(test)]
mod context_publication_identity_tests {
    use super::*;
    use crate::analyzer::store::{
        GenerationId, WorkspaceId, rust_unit_summaries::RustUnitSummaries,
    };

    fn lookup(context: [u8; 32]) -> [u8; 32] {
        let unit = UnitInputs {
            unit_id: 1,
            unit_key: [1; 32],
            label: "context".into(),
            members: vec![],
            input_files: vec![],
            reads: vec![UnitRead {
                kind: "context_publication",
                key_digest: [4; 32],
                digest: context,
            }],
            dependencies: vec![],
            dependency_names: vec![],
            containers: vec![],
            placements: vec![],
        };
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId(0),
            revision: 1,
        };
        lookup_digest(&RustUnitSummaries, &snapshot, "epoch", &unit, &[], &[]).unwrap()
    }

    /// Summary identity includes the exact context publication recorded by
    /// the producer, which is checked when a consumer frontier is published.
    #[test]
    fn the_summary_identity_moves_with_the_context_topology_digest() {
        let (a, b) = (lookup([7; 32]), lookup([8; 32]));
        assert_ne!(a, b, "the lookup digest folds the context_publication read");
        assert_eq!(a, lookup([7; 32]), "the lookup digest is deterministic");
        assert_ne!(
            summary_digest(&a, &[]),
            summary_digest(&b, &[]),
            "the summary identity folds the lookup digest"
        );
    }
}

#[cfg(test)]
mod derivation_live_tests {
    use super::*;
    use crate::analyzer::store::{GenerationId, WorkspaceId};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11183: premature coordinate-free cutoff retained stale foreign summary rows"
    )]
    fn output_digest_ignores_dense_scope_coordinates() {
        let mut unit = UnitInputs {
            unit_id: 1,
            unit_key: [1; 32],
            label: "placement-coordinate-perturbation".into(),
            members: ["a.rs", "b.rs"]
                .into_iter()
                .enumerate()
                .map(|(index, path)| UnitMember {
                    blob_id: index as i64,
                    blob_oid: format!("blob-{index}"),
                    rel_path: path.into(),
                    source_role: "source".into(),
                })
                .collect(),
            input_files: Vec::new(),
            reads: vec![],
            dependencies: vec![],
            dependency_names: vec![],
            containers: vec![],
            placements: vec![UnitPlacement {
                container_path: "crate".into(),
                member_ordinal: 0,
                scope_ordinal: Some(UnitCoordinate::Dense(7)),
            }],
        };
        let outputs = UnitOutputs {
            exports: vec![],
            imports: vec![],
            gaps: vec![],
            complete: true,
            rust_attestation: None,
            public_surface_digest: None,
            derived_rows: None,
        };
        let expected = output_digest(&unit, &[], &outputs);
        unit.placements[0].scope_ordinal = Some(UnitCoordinate::Dense(99));
        assert_eq!(expected, output_digest(&unit, &[], &outputs));
    }

    #[test]
    fn live_unit_tracks_rebound_change_close_add_and_missing() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE resolution_unit_summary_versions (
                workspace_id TEXT, lang TEXT, generation INTEGER, unit_key BLOB,
                profile_digest BLOB, valid_from INTEGER, valid_until INTEGER, summary_id INTEGER);
             CREATE TABLE resolution_unit_summaries (
                summary_id INTEGER, output_digest BLOB, publication_state TEXT,
                producer_epoch TEXT, derivation_identity BLOB, lang TEXT DEFAULT 'rust');
             CREATE TABLE rust_resolution_unit_summary_walk_state (summary_id INTEGER PRIMARY KEY);",
        )
        .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId(0),
            revision: 1,
        };
        let key = [1; 32];
        let added = [2; 32];
        for (id, digest, state, epoch) in [
            (1, [3u8; 32], "complete", "epoch"),
            (2, [3; 32], "complete", "epoch"),
            (3, [4; 32], "complete", "epoch"),
            (4, [5; 32], "building", "epoch"),
            (5, [6; 32], "complete", "old"),
            (6, [7; 32], "complete", "epoch"),
        ] {
            conn.execute(
                "INSERT INTO resolution_unit_summaries (summary_id,output_digest,publication_state,producer_epoch,derivation_identity) VALUES (?1, ?2, ?3, ?4, x'0101010101010101010101010101010101010101010101010101010101010101')",
                params![id, digest.as_slice(), state, epoch],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1)",
                [id],
            )
            .unwrap();
        }
        for (unit_key, from, until, id) in [
            (key, 1, Some(2), 1),
            (key, 2, Some(3), 2),
            (key, 3, Some(4), 3),
            (key, 4, Some(5), 4),
            (key, 5, Some(6), 5),
            (added, 2, None, 6),
        ] {
            conn.execute("INSERT INTO resolution_unit_summary_versions VALUES (?1, 'rust', 0, ?2, zeroblob(32), ?3, ?4, ?5)",
                params![snapshot.workspace_id.as_str(), unit_key.as_slice(), from, until, id]).unwrap();
        }
        let read = |revision, unit_key| {
            let mut selected = snapshot.clone();
            selected.revision = revision;
            live_unit_summary(&conn, &selected, unit_key, "epoch", [1; 32]).unwrap()
        };
        assert_eq!(
            read(1, &key),
            UnitLive::Present {
                output_digest: [3; 32]
            }
        );
        assert_eq!(
            read(2, &key),
            UnitLive::Present {
                output_digest: [3; 32]
            }
        );
        assert_eq!(
            read(3, &key),
            UnitLive::Present {
                output_digest: [4; 32]
            }
        );
        assert_eq!(read(4, &key), UnitLive::Absent);
        assert_eq!(read(5, &key), UnitLive::Absent);
        assert_eq!(read(6, &key), UnitLive::Absent);
        assert_eq!(read(1, &added), UnitLive::Absent);
        assert_eq!(
            read(2, &added),
            UnitLive::Present {
                output_digest: [7; 32]
            }
        );
        assert_eq!(read(2, &[9; 32]), UnitLive::Absent);
        let mut selected = snapshot;
        selected.revision = 2;
        assert_eq!(
            live_unit_summary(&conn, &selected, &key, "epoch", [2; 32]).unwrap(),
            UnitLive::Absent
        );
    }

    #[test]
    fn early_refusal_clears_topology_reads_for_retry_wave() {
        struct EarlyRefusalFixture;
        impl UnitSummaryLanguage for EarlyRefusalFixture {
            fn lang(&self) -> &'static str {
                "rust"
            }
            fn unit_kind(&self) -> &'static str {
                "rust_crate"
            }
            fn derivation_identity(&self) -> [u8; 32] {
                [1; 32]
            }
            fn stage(&self, _conn: &Connection, _snapshot: &WorkspaceSnapshotId) -> Result<()> {
                Ok(())
            }
            fn inputs(
                &self,
                _conn: &Connection,
                _snapshot: &WorkspaceSnapshotId,
                unit_id: i64,
            ) -> Result<UnitInputs> {
                Ok(UnitInputs {
                    unit_id,
                    unit_key: [7; 32],
                    label: "retry:lib".into(),
                    members: Vec::new(),
                    input_files: Vec::new(),
                    reads: Vec::new(),
                    dependencies: Vec::new(),
                    dependency_names: Vec::new(),
                    containers: Vec::new(),
                    placements: Vec::new(),
                })
            }
            fn derive(
                &self,
                _conn: &Connection,
                _snapshot: &WorkspaceSnapshotId,
                _unit: &UnitInputs,
                _dependencies: &[ConsumedDependency],
                _producer_epoch: &str,
                _reader: &mut ForeignReader<'_>,
            ) -> Result<UnitOutputs> {
                unreachable!("early return should happen before derive")
            }
        }

        let mut conn = Connection::open_in_memory().unwrap();
        initialize_staging(&conn).unwrap();
        conn.execute_batch(super::super::rust_unit_summaries::STAGE_UNITS_SCHEMA_SQL)
            .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("ws".into()),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(1),
            revision: 1,
        };
        let unit_key = [7; 32];
        let mut report = Default::default();
        let mut topology_reads = std::collections::BTreeMap::new();
        assert!(
            topology_reads
                .insert(unit_key, RustTopologyWitness::CarriedTopology(Vec::new()))
                .is_none()
        );
        let mut needs_topology = BTreeSet::from([unit_key]);
        let mut scheduler_updates = Default::default();
        let language = EarlyRefusalFixture;
        let cancellation = crate::CancellationToken::new();
        let mut pass = UnitSummaryPass {
            fence: SummaryWriteFence::Fixture,
            witness_budget: None,
            snapshot: &snapshot,
            language: &language,
            producer_epoch: "epoch",
            cancellation: &cancellation,
            report: &mut report,
            topology_reads: &mut topology_reads,
            needs_topology: &mut needs_topology,
            scheduler_updates: &mut scheduler_updates,
            staged_output: None,
            expected_lookup: None,
        };
        let published =
            publish_unit_with_expected_reuse(&mut conn, &mut pass, 1, None, &mut None).unwrap();
        assert!(!published.republished);
        assert!(
            topology_reads
                .insert(unit_key, RustTopologyWitness::CarriedTopology(Vec::new()))
                .is_none(),
            "a topology witness belongs to one pending publication attempt: {unit_key:?}"
        );
    }

    #[test]
    fn missing_walk_inputs_fails_closed_and_rolls_back_summary_write() {
        struct MissingWalkStateFixture([u8; 32]);
        impl UnitSummaryLanguage for MissingWalkStateFixture {
            fn lang(&self) -> &'static str {
                "rust"
            }
            fn unit_kind(&self) -> &'static str {
                "rust_crate"
            }
            fn derivation_identity(&self) -> [u8; 32] {
                [1; 32]
            }
            fn stage(&self, conn: &Connection, _snapshot: &WorkspaceSnapshotId) -> Result<()> {
                super::super::rust_unit_summaries::declared_inputs::prepare(conn)?;
                conn.execute("INSERT INTO temp.unit_summary_work(unit_id) VALUES(1)", [])?;
                Ok(())
            }
            fn inputs(
                &self,
                _conn: &Connection,
                _snapshot: &WorkspaceSnapshotId,
                unit_id: i64,
            ) -> Result<UnitInputs> {
                Ok(UnitInputs {
                    unit_id,
                    unit_key: self.0,
                    label: "missing-walk:lib".into(),
                    members: Vec::new(),
                    input_files: Vec::new(),
                    reads: Vec::new(),
                    dependencies: Vec::new(),
                    dependency_names: Vec::new(),
                    containers: Vec::new(),
                    placements: Vec::new(),
                })
            }
            fn derive(
                &self,
                _conn: &Connection,
                _snapshot: &WorkspaceSnapshotId,
                _unit: &UnitInputs,
                _dependencies: &[ConsumedDependency],
                _producer_epoch: &str,
                _reader: &mut ForeignReader<'_>,
            ) -> Result<UnitOutputs> {
                Ok(UnitOutputs {
                    rust_attestation: None,
                    complete: true,
                    exports: Vec::new(),
                    imports: Vec::new(),
                    gaps: Vec::new(),
                    public_surface_digest: None,
                    derived_rows: None,
                })
            }
            fn write_language_version(
                &self,
                conn: &Connection,
                _snapshot: &WorkspaceSnapshotId,
                unit: &UnitInputs,
                summary_id: i64,
            ) -> Result<usize> {
                let (written, _) = super::super::rust_unit_summaries::declared_inputs::write_state(
                    conn,
                    &unit.unit_key,
                    summary_id,
                )?;
                Ok(written)
            }
        }

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let unit_key = [9; 32];
        let fixture = MissingWalkStateFixture(unit_key);
        store
            .conn
            .execute(|conn| {
                conn.execute(
                    "INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'fixture')",
                    [],
                )
            })
            .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 1,
        };
        let mut conn = store.conn.lock().unwrap();
        let cancel = CancellationToken::default();
        initialize_staging(&conn).unwrap();
        let mut state = begin_staged_pass(
            &conn,
            &snapshot,
            &fixture,
            SummaryPassGate::default()
                .acquire(&CancellationToken::new())
                .unwrap()
                .unwrap()
                .into(),
        )
        .unwrap();

        let state_err = super::super::rust_unit_summaries::declared_inputs::state(&conn, &unit_key)
            .unwrap_err();
        assert!(
            state_err
                .to_string()
                .contains("temp.rust_summary_walk_inputs"),
            "expected missing TEMP-table error from declared_inputs::state, got {state_err}"
        );

        let write_result = publish_unit(
            &mut conn,
            &mut state.context(&snapshot, &fixture, &cancel),
            1,
        );
        let write_err = match write_result {
            Ok(_) => panic!("publish_unit unexpectedly succeeded without walk inputs"),
            Err(error) => error,
        };
        assert!(
            write_err
                .to_string()
                .contains("temp.rust_summary_walk_inputs"),
            "expected missing TEMP-table error from write_state, got {write_err}"
        );

        let summary_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM resolution_unit_summaries",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let version_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM resolution_unit_summary_versions",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let walk_state_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM rust_resolution_unit_summary_walk_state",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(summary_count, 0, "summary insert must roll back on error");
        assert_eq!(version_count, 0, "version insert must roll back on error");
        assert_eq!(
            walk_state_count, 0,
            "walk_state must stay absent after rollback"
        );
    }
}

#[cfg(test)]
mod batch_gate_tests {
    use super::*;
    use crate::analyzer::store::batch_fixture_language::{
        FixtureHooks, FixtureHooksContext, FixtureLanguage, FixtureScenario, FixtureUnit,
        NoFixtureHooks, fixture_snapshot, prepare_fixture_workspace,
    };
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use std::sync::{Arc, Mutex, mpsc};

    struct BlockingHook {
        started: Mutex<Option<mpsc::Sender<()>>>,
        release: Mutex<mpsc::Receiver<()>>,
        blocked: AtomicBool,
    }

    impl FixtureHooks for BlockingHook {
        fn before_worker_derive(&self, _unit_id: i64, _context: &FixtureHooksContext) {
            if !self.blocked.swap(true, AtomicOrdering::SeqCst) {
                if let Some(started) = self.started.lock().unwrap().take() {
                    let _ = started.send(());
                }
                let _ = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(30));
            }
        }
    }

    fn scenario() -> Arc<FixtureScenario> {
        let unit = |seed: u8, label: &'static str| FixtureUnit {
            key: [seed; 32],
            label,
            input: seed,
            next_input: None,
            surface: seed,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        };
        Arc::new(FixtureScenario::new(vec![
            unit(0xc1, "gate-1"),
            unit(0xc2, "gate-2"),
        ]))
    }

    fn staging_rows(store: &AnalyzerStore) -> i64 {
        store.conn.execute(|conn| {
            conn.query_row(
                "SELECT (SELECT count(*) FROM temp.unit_summary_order)
                          + (SELECT count(*) FROM temp.unit_summary_work)
                          + (SELECT count(*) FROM temp.unit_summary_candidates)",
                [],
                |row| row.get(0),
            )
            .unwrap()
        })
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: batch Rust summary reuse is workspace scoped but shared in-place repair invalidates siblings"
    )]
    fn batch_shared_summary_repair_advances_sibling_epoch() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let scenario = scenario();
        let make = || {
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
        };
        let first = store
            .reconcile_unit_summaries_batch(&snapshot, make(), &CancellationToken::default())
            .unwrap();
        assert_eq!(first.derived, 2, "{first:?}");
        let summary_id: i64 = store.conn.execute(|conn| conn.query_row("SELECT summary_id FROM resolution_unit_summary_versions WHERE workspace_id=?1 ORDER BY summary_id LIMIT 1", ["a".repeat(64)], |row| row.get(0)).unwrap());
        let mut sibling = snapshot.clone();
        sibling.workspace_id = super::super::WorkspaceId("b".repeat(64));
        prepare_fixture_workspace(&store, &sibling);
        let id = sibling.workspace_id.as_str().to_owned();
        store.conn.execute_fixture(move |conn| {
            assert_eq!(conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,valid_until,summary_id) SELECT ?1,lang,generation,unit_key,profile_digest,valid_from,valid_until,summary_id FROM resolution_unit_summary_versions WHERE workspace_id=?2 AND summary_id=?3", params![id, "a".repeat(64), summary_id]).unwrap(), 1);
        });
        let a0 = store
            .rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
            .unwrap();
        let b0 = store
            .rust_resolution_write_epoch_for_workspace(&sibling.workspace_id)
            .unwrap();
        let unchanged = store
            .reconcile_unit_summaries_batch(&snapshot, make(), &CancellationToken::default())
            .unwrap();
        assert_eq!(unchanged.derived, 0, "{unchanged:?}");
        assert!(
            store
                .rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
                .unwrap()
                > a0
        );
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&sibling.workspace_id),
            Some(b0)
        );
        store.conn.execute_fixture(move |conn| {
            assert_eq!(
                conn.execute(
                    "UPDATE resolution_unit_summaries SET consumed_count=NULL WHERE summary_id=?1",
                    [summary_id]
                )
                .unwrap(),
                1
            );
        });
        let repaired = store
            .reconcile_unit_summaries_batch(&snapshot, make(), &CancellationToken::default())
            .unwrap();
        assert_eq!(repaired.derived, 1, "{repaired:?}");
        let id_after: i64 = store.conn.execute(move |conn| conn.query_row("SELECT summary_id FROM resolution_unit_summary_versions WHERE workspace_id=?1 AND summary_id=?2", params!["a".repeat(64), summary_id], |row| row.get(0)).unwrap());
        assert_eq!(id_after, summary_id);
        assert!(
            store
                .rust_resolution_write_epoch_for_workspace(&sibling.workspace_id)
                .unwrap()
                > b0
        );
        let selected: bool = store.conn.execute(move |conn| conn.query_row("SELECT EXISTS(SELECT 1 FROM resolution_unit_summary_versions WHERE workspace_id=?1 AND summary_id=?2)", params!["b".repeat(64), summary_id], |row| row.get(0)).unwrap());
        assert!(selected);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test the nested pooled-reader scope"
    )]
    fn read_enabled_batch_rejects_nested_reader_scope() {
        let directory = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&directory.path().join("cache.db")).unwrap();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let reader = store.read_conn().unwrap();
        let error = store
            .reconcile_unit_summaries_batch(
                &snapshot,
                FixtureLanguage::new(
                    scenario(),
                    0,
                    CancellationToken::default(),
                    Arc::new(NoFixtureHooks),
                ),
                &CancellationToken::default(),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot run inside a pooled-reader scope")
        );
        drop(reader);
        let report = store
            .reconcile_unit_summaries_batch(
                &snapshot,
                FixtureLanguage::new(
                    scenario(),
                    0,
                    CancellationToken::default(),
                    Arc::new(NoFixtureHooks),
                ),
                &CancellationToken::default(),
            )
            .unwrap();
        assert_eq!(report.derived, 2);
    }

    #[test]
    fn batch_listener_observes_extraction_and_worker_reads() {
        use brokk_bifrost_core::cache_db::sql_profile::ListenerEvent;
        let directory = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&directory.path().join("cache.db")).unwrap();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let statements = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&statements);
        *store.batch_summary_listener.lock().unwrap() = Some(Arc::new(move |event| {
            if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                observed.lock().unwrap().push(sql.to_owned());
            }
        }));
        store
            .reconcile_unit_summaries_batch(
                &snapshot,
                FixtureLanguage::new(
                    scenario(),
                    0,
                    CancellationToken::default(),
                    Arc::new(NoFixtureHooks),
                ),
                &CancellationToken::default(),
            )
            .unwrap();
        let statements = statements.lock().unwrap();
        assert!(
            statements
                .iter()
                .any(|sql| sql.contains("temp.unit_summary_candidates")),
            "missing extraction: {statements:?}"
        );
        assert!(
            statements.iter().any(|sql| sql == "BEGIN"),
            "missing worker read transaction: {statements:?}"
        );
    }

    #[test]
    fn batch_cleanup_keeps_an_active_pass_staging_intact() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        let store = Arc::new(AnalyzerStore::open_persistent(&path).unwrap());
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let scenario = scenario();
        let (started, started_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        let hook = Arc::new(BlockingHook {
            started: Mutex::new(Some(started)),
            release: Mutex::new(release_rx),
            blocked: AtomicBool::new(false),
        });

        let active_snapshot = snapshot.clone();
        let active = {
            let store = Arc::clone(&store);
            let scenario = Arc::clone(&scenario);
            std::thread::spawn(move || {
                store.reconcile_unit_summaries_batch(
                    &active_snapshot,
                    FixtureLanguage::new(scenario, 0, CancellationToken::default(), hook),
                    &CancellationToken::default(),
                )
            })
        };
        started_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the active pass stages before its worker blocks");
        let before = staging_rows(&store);
        assert!(before >= 2, "active staging is present: {before}");

        // A caller cancelled while waiting must not clear the active staging.
        let (waiting, waiting_rx) = mpsc::channel();
        *store.summary_pass_gate.on_wait.lock().unwrap() = Some(waiting);
        let cancelled_token = CancellationToken::default();
        let cancelled_snapshot = snapshot.clone();
        let cancelled = {
            let store = Arc::clone(&store);
            let scenario = Arc::clone(&scenario);
            let token = cancelled_token.clone();
            std::thread::spawn(move || {
                store.reconcile_unit_summaries_batch(
                    &cancelled_snapshot,
                    FixtureLanguage::new(scenario, 0, token.clone(), Arc::new(NoFixtureHooks)),
                    &token,
                )
            })
        };
        waiting_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the second caller waits on the pass gate");
        cancelled_token.cancel();
        let cancelled_report = cancelled
            .join()
            .expect("cancelled waiter thread")
            .expect("cancelled wait returns a report");
        assert!(cancelled_report.cancelled, "{cancelled_report:?}");
        assert_eq!(
            staging_rows(&store),
            before,
            "a cancelled waiter leaves the active pass staging alone"
        );

        // A second live reconciliation waits; the active pass releases only
        // after its own cleanup, then the waiter runs normally.
        let (waiting, waiting_rx) = mpsc::channel();
        *store.summary_pass_gate.on_wait.lock().unwrap() = Some(waiting);
        let second_snapshot = snapshot.clone();
        let second = {
            let store = Arc::clone(&store);
            let scenario = Arc::clone(&scenario);
            std::thread::spawn(move || {
                store.reconcile_unit_summaries_batch(
                    &second_snapshot,
                    FixtureLanguage::new(
                        scenario,
                        0,
                        CancellationToken::default(),
                        Arc::new(NoFixtureHooks),
                    ),
                    &CancellationToken::default(),
                )
            })
        };
        waiting_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the second live caller waits on the pass gate");
        release.send(()).unwrap();
        let active_report = active
            .join()
            .expect("active pass thread")
            .expect("active pass succeeds");
        assert_eq!(active_report.units, 2, "{active_report:?}");
        assert!(active_report.derived >= 2, "{active_report:?}");
        let second_report = second
            .join()
            .expect("second pass thread")
            .expect("second pass succeeds");
        assert_eq!(second_report.units, 2, "{second_report:?}");
        assert_eq!(staging_rows(&store), 0, "cleanup leaves no staging");
    }
}

#[cfg(test)]
mod carried_publication_recheck_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19394: a carried summary can be reclaimed between staging and publication"
    )]
    fn carried_summary_is_rechecked_under_the_writer_transaction() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TEMP TABLE rust_unit_summary_units(unit_id INTEGER, crate_key BLOB, selected_unit_id INTEGER, content_witness BLOB);
             CREATE TABLE resolution_unit_summaries(summary_id INTEGER PRIMARY KEY, unit_key BLOB, lang TEXT, unit_kind TEXT, lookup_digest BLOB, derivation_identity BLOB, producer_epoch TEXT, publication_state TEXT, member_count INTEGER, export_count INTEGER, import_count INTEGER, consumed_count INTEGER);
             CREATE TABLE resolution_unit_summary_reads(summary_id INTEGER,kind TEXT,digest BLOB);
             CREATE TABLE resolution_producer_epochs(lang TEXT PRIMARY KEY,producer_epoch TEXT);
             CREATE TABLE rust_resolution_unit_summary_walk_state(summary_id INTEGER);
             CREATE TABLE rust_resolution_unit_summary_contexts(summary_id INTEGER);
             CREATE TABLE resolution_unit_summary_members(summary_id INTEGER);
             CREATE TABLE resolution_unit_summary_exports(summary_id INTEGER);
             CREATE TABLE resolution_unit_summary_imports(summary_id INTEGER);
             CREATE TABLE resolution_unit_summary_consumed_units(summary_id INTEGER);
             CREATE TABLE rust_resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,summary_id INTEGER);
             CREATE TABLE resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,summary_id INTEGER,valid_until INTEGER);
             CREATE INDEX resolution_unit_summary_versions_summary ON resolution_unit_summary_versions(summary_id,workspace_id,lang,generation);",
        ).unwrap();
        let key = [1_u8; 32];
        let lookup = [2_u8; 32];
        let content = [3_u8; 32];
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        conn.execute(
            "INSERT INTO temp.rust_unit_summary_units VALUES(1,?1,1,?2)",
            params![key, content],
        )
        .unwrap();
        conn.execute("INSERT INTO resolution_unit_summaries VALUES(1,?1,'rust','rust_crate',?2,?3,'epoch','complete',0,0,0,0)", params![key,lookup,super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()]).unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_reads VALUES(1,'context_publication',?1)",
            [content],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO resolution_producer_epochs VALUES('rust','epoch'); INSERT INTO rust_resolution_unit_summary_walk_state VALUES(1); INSERT INTO rust_resolution_unit_summary_contexts VALUES(1);").unwrap();
        for mutation in [
            "DELETE FROM resolution_unit_summaries WHERE summary_id=1",
            "UPDATE resolution_unit_summaries SET publication_state='reclaiming' WHERE summary_id=1",
            "UPDATE resolution_unit_summaries SET publication_state='building' WHERE summary_id=1",
            "DELETE FROM rust_resolution_unit_summary_walk_state WHERE summary_id=1",
            "UPDATE resolution_unit_summaries SET derivation_identity=zeroblob(32) WHERE summary_id=1",
            "UPDATE resolution_producer_epochs SET producer_epoch='advanced' WHERE lang='rust'",
            "UPDATE resolution_unit_summary_reads SET digest=zeroblob(32) WHERE summary_id=1",
            "INSERT INTO rust_resolution_unit_summary_versions VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0,zeroblob(32),zeroblob(32),1,1); INSERT INTO resolution_unit_summary_versions VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0,zeroblob(32),zeroblob(32),1,1,NULL)",
        ] {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            assert!(
                require_carried_rust_summary(&tx, &snapshot, 1, 1, &key, &lookup, "epoch").is_ok(),
                "control for {mutation}"
            );
            tx.execute_batch(mutation).unwrap();
            let error = require_carried_rust_summary(&tx, &snapshot, 1, 1, &key, &lookup, "epoch")
                .unwrap_err();
            assert!(error.is_stale_resolution(), "{mutation}: {error:?}");
            tx.rollback().unwrap();
        }
    }
}

#[cfg(test)]
mod rust_frontier_publication_tests {
    use super::*;
    use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a withheld frontier must evict a proof reloaded before commit"
    )]
    fn withheld_frontier_evicts_precommit_cache_refill() {
        use super::super::cache_budget::RustFrontierEvidence;
        use super::super::rust_crates::derivation::SelectedFrontier;
        use super::super::rust_frontier_evidence::acquire;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');").unwrap();
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let budget =
            super::super::cache_budget::StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let cold =
            super::super::cache_budget::StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId(0),
            revision: 1,
        };
        let unit = [0; 32];
        let content = super::super::rust_crates::derivation::TopologyDigest([2; 32]);
        let proof = super::super::rust_unit_summaries::staged::PendingFrontier::Produced(
            super::super::rust_unit_summaries::staged::PendingProducedFrontier {
                raw_input: [3; 32],
                content_key: content,
                reads: Vec::new(),
                witnesses: Vec::new(),
                _witness_charge: AllocationCharge::acquire_required(&owner, 64),
                _reads_charge: AllocationCharge::acquire_required(&owner, 64),
            },
        );
        let evidence = || RustFrontierEvidence {
            raw_input: [3; 32],
            content_key: content,
            reads: &[],
            witnesses: &[],
            identities: vec![],
        };
        let selected = SelectedFrontier {
            unit_key: unit,
            content_key: content,
        };
        let cancellation = CancellationToken::new();
        let tx = conn.unchecked_transaction().unwrap();
        publish_pending_rust_frontier(
            &tx,
            &snapshot,
            &unit,
            1,
            &content,
            &[4; 32],
            &proof,
            &budget,
            true,
            &cancellation,
        )
        .unwrap();
        tx.commit().unwrap();
        budget
            .remember_rust_content_frontier(&snapshot, unit, evidence())
            .unwrap();
        assert!(
            acquire(&conn, &budget, &snapshot, selected, None, &cancellation)
                .unwrap()
                .is_some()
        );
        let tx = conn.unchecked_transaction().unwrap();
        publish_pending_rust_frontier(
            &tx,
            &snapshot,
            &unit,
            1,
            &content,
            &[4; 32],
            &proof,
            &budget,
            false,
            &cancellation,
        )
        .unwrap();
        assert!(
            budget
                .acquire_rust_frontier(&snapshot, &unit, &content)
                .is_none()
        );
        // Model a reader of the old committed row refilling the cache before commit.
        budget
            .remember_rust_content_frontier(&snapshot, unit, evidence())
            .unwrap();
        assert!(
            budget
                .acquire_rust_frontier(&snapshot, &unit, &content)
                .is_some()
        );
        tx.commit().unwrap();
        finish_frontier_publication(Some(&budget), &snapshot, &unit, Some(&content), true, false);
        assert!(
            acquire(&conn, &budget, &snapshot, selected, None, &cancellation)
                .unwrap()
                .is_none()
        );
        assert!(
            acquire(&conn, &cold, &snapshot, selected, None, &cancellation)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn summary_frontier_publication_rolls_back_with_its_transaction() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');").unwrap();
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let budget =
            super::super::cache_budget::StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId(0),
            revision: 1,
        };
        let content = super::super::rust_crates::derivation::TopologyDigest([2; 32]);
        let proof = super::super::rust_unit_summaries::staged::PendingFrontier::Produced(
            super::super::rust_unit_summaries::staged::PendingProducedFrontier {
                raw_input: [3; 32],
                content_key: content,
                reads: Vec::new(),
                witnesses: Vec::new(),
                _witness_charge: AllocationCharge::acquire_required(&owner, 64),
                _reads_charge: AllocationCharge::acquire_required(&owner, 64),
            },
        );
        let count = || {
            conn.query_row("SELECT count(*) FROM rust_content_frontiers", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
        };
        let tx = conn.unchecked_transaction().unwrap();
        publish_pending_rust_frontier(
            &tx,
            &snapshot,
            &[0; 32],
            1,
            &content,
            &[4; 32],
            &proof,
            &budget,
            true,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(count(), 1);
        tx.rollback().unwrap();
        assert_eq!(count(), 0);
        let tx = conn.unchecked_transaction().unwrap();
        publish_pending_rust_frontier(
            &tx,
            &snapshot,
            &[0; 32],
            1,
            &content,
            &[4; 32],
            &proof,
            &budget,
            true,
            &CancellationToken::new(),
        )
        .unwrap();
        tx.commit().unwrap();
        assert!(
            conn.query_row(
                "SELECT summary_id=1 AND publication_context=?1 FROM rust_content_frontiers",
                [[4u8; 32].as_slice()],
                |row| row.get::<_, bool>(0)
            )
            .unwrap()
        );
    }
}

#[cfg(test)]
pub(super) mod batch_turn_tests {
    use super::*;
    use crate::analyzer::store::batch_fixture_language::{
        FixtureHooks, FixtureHooksContext, FixtureLanguage, FixtureRead, FixtureReadKind,
        FixtureScenario, FixtureUnit, NoFixtureHooks, PermitPool, canonical_workload,
        fixture_snapshot, prepare_fixture_workspace,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Arc, Mutex};

    fn unit(
        key: u8,
        label: &'static str,
        input: u8,
        dependencies: Vec<i64>,
        reads: Vec<FixtureRead>,
        cycles: bool,
    ) -> FixtureUnit {
        FixtureUnit {
            key: [key; 32],
            label,
            input,
            next_input: None,
            surface: key,
            next_surface: None,
            interface_ignores_input: false,
            dependencies,
            reads,
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles,
        }
    }

    fn language(scenario: &Arc<FixtureScenario>, hooks: Arc<dyn FixtureHooks>) -> FixtureLanguage {
        FixtureLanguage::new(Arc::clone(scenario), 0, CancellationToken::default(), hooks)
    }

    struct CombinedFixture {
        rust_worker: bool,
        real_writer_stale: bool,
        inner: FixtureLanguage,
        after: Arc<std::sync::atomic::AtomicUsize>,
        fail_first: bool,
        fail_both: bool,
        step_c_error: Option<super::super::StoreErrorKind>,
        attempts: Arc<std::sync::atomic::AtomicUsize>,
        snapshots: Option<Arc<Mutex<SnapshotObservations>>>,
    }
    #[derive(Default)]
    struct SnapshotObservations {
        items: Vec<(
            i64,
            std::sync::Weak<super::super::rust_unit_summaries::staged::UnitStageSnapshot>,
            std::path::PathBuf,
        )>,
        peak: usize,
        retries: usize,
    }
    impl UnitSummaryLanguage for CombinedFixture {
        fn rust_batch_worker(
            &self,
        ) -> Option<super::super::rust_unit_summaries::RustUnitSummaries> {
            self.rust_worker
                .then_some(super::super::rust_unit_summaries::RustUnitSummaries)
        }

        fn lang(&self) -> &'static str {
            self.inner.lang()
        }
        fn unit_kind(&self) -> &'static str {
            self.inner.unit_kind()
        }
        fn derivation_identity(&self) -> [u8; 32] {
            self.inner.derivation_identity()
        }
        fn uses_rust_feature_roster(&self) -> bool {
            false
        }
        fn stage(&self, conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
            self.inner.stage(conn, snapshot)
        }
        fn stage_schedule_keys(&self, conn: &Connection) -> Result<()> {
            self.inner.stage_schedule_keys(conn)
        }
        fn inputs(
            &self,
            conn: &Connection,
            snapshot: &WorkspaceSnapshotId,
            id: i64,
        ) -> Result<UnitInputs> {
            if id == 1
                && self.attempts.load(Ordering::Relaxed) > 0
                && let Some(kind) = self.step_c_error
            {
                return Err(match kind {
                    super::super::StoreErrorKind::Cancelled => {
                        StoreError::cancelled("injected Step-C cancellation")
                    }
                    super::super::StoreErrorKind::StaleResolution => {
                        StoreError::stale_resolution("injected Step-C stale")
                    }
                    _ => StoreError::missing_required_source_facts("injected Step-C refusal"),
                });
            }
            self.inner.inputs(conn, snapshot, id)
        }
        fn derive(
            &self,
            conn: &Connection,
            snapshot: &WorkspaceSnapshotId,
            unit: &UnitInputs,
            dependencies: &[ConsumedDependency],
            epoch: &str,
            reader: &mut ForeignReader<'_>,
        ) -> Result<UnitOutputs> {
            self.inner
                .derive(conn, snapshot, unit, dependencies, epoch, reader)
        }
        fn write_language_rows(
            &self,
            conn: &Connection,
            snapshot: &WorkspaceSnapshotId,
            unit: &UnitInputs,
            dependencies: &[ConsumedDependency],
            id: i64,
            outputs: &UnitOutputs,
            reader: &mut ForeignReader<'_>,
        ) -> Result<usize> {
            self.inner
                .write_language_rows(conn, snapshot, unit, dependencies, id, outputs, reader)
        }
        fn publication_digests(
            &self,
            conn: &Connection,
            id: i64,
            hash: CanonicalHasher,
            budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
        ) -> Result<PublicationDigests> {
            self.inner.publication_digests(conn, id, hash, budget)
        }
        fn write_language_version(
            &self,
            conn: &Connection,
            snapshot: &WorkspaceSnapshotId,
            unit: &UnitInputs,
            id: i64,
        ) -> Result<usize> {
            self.inner.write_language_version(conn, snapshot, unit, id)
        }
    }
    impl BatchSummaryLanguage for CombinedFixture {
        type WorkerInput = ();
        type WorkerEnv<'env> = ();
        type PassContext = BTreeMap<[u8; 32], StoreError>;
        type TurnPayload =
            Option<Arc<super::super::rust_unit_summaries::staged::UnitStageSnapshot>>;
        type CommitTail = ();
        type AttestedToken = Option<StoreError>;
        fn combined_kind<'a>(&self, _: &'a Self::TurnPayload) -> CombinedKind<'a> {
            if self.real_writer_stale {
                CombinedKind::NativeThenWriterPublish
            } else {
                static EMPTY: std::sync::OnceLock<CombinedTopologyWitness> =
                    std::sync::OnceLock::new();
                CombinedKind::Produced {
                    witness: self.rust_worker.then(|| {
                        EMPTY.get_or_init(|| {
                            CombinedTopologyWitness(RustTopologyWitness::Produced(Vec::new()))
                        })
                    }),
                }
            }
        }
        fn extract_worker_input(
            &self,
            _: &Self::PassContext,
            conn: &Connection,
            snapshot: &WorkspaceSnapshotId,
            epoch: &str,
            view: &PreWaveView,
            reuse: bool,
            id: i64,
        ) -> Result<PreparedWorkerInput<()>> {
            self.inner
                .extract_worker_input(&(), conn, snapshot, epoch, view, reuse, id)
        }
        fn worker_read_mode(&self) -> WorkerReadMode {
            if self.real_writer_stale {
                WorkerReadMode::LanguageManaged
            } else {
                WorkerReadMode::DriverManaged
            }
        }
        fn derive_batch_managed(
            &self,
            _: &(),
            mut input: PreparedWorkerInput<()>,
            _: &PreWaveView,
        ) -> ManagedDeriveOutcome<Self::TurnPayload> {
            assert!(self.real_writer_stale);
            ManagedDeriveOutcome(WindowOutcome::Staged(Box::new(StagedWorker {
                charge: input.charge.take(),
                output_charge: None,
                payload_charge: None,
                unit_id: input.unit.unit_id,
                unit_key: input.unit.unit_key,
                outputs: UnitOutputs {
                    exports: Vec::new(),
                    imports: Vec::new(),
                    gaps: Vec::new(),
                    complete: false,
                    rust_attestation: None,
                    public_surface_digest: None,
                    derived_rows: None,
                },
                recorded: RecordedReads::default(),
                lookup_digest: [0; 32],
                retry_keys: vec![[0x90; 32]],
                payload: None,
            })))
        }
        fn derive_batch(
            &self,
            input: &PreparedWorkerInput<()>,
            reader: &mut SnapshotForeignReader<'_>,
        ) -> Result<(UnitOutputs, Self::TurnPayload)> {
            let (outputs, ()) = self.inner.derive_batch(input, reader)?;
            let Some(observations) = &self.snapshots else {
                return Ok((outputs, None));
            };
            let mut observations = observations.lock().unwrap();
            if let Some((_, weak, path)) = observations
                .items
                .iter()
                .find(|(id, _, _)| *id == input.unit.unit_id)
            {
                assert!(weak.upgrade().is_none());
                assert!(!path.exists());
                observations.retries += 1;
            }
            let conn = Connection::open_in_memory()?;
            let _stage =
                super::super::rust_unit_summaries::staged::PlannerPinStage::prepare(&conn)?;
            let key = [1u8; 32];
            conn.execute(&super::super::rust_unit_summaries::staged::sql("INSERT INTO $stage.attempts VALUES(?1,'w',1,2,zeroblob(32),zeroblob(32),zeroblob(32))"), [key.as_slice()])?;
            let snapshot = Arc::new(super::super::rust_unit_summaries::staged::UnitStageSnapshot::copy_unit_from_staging(&conn, &key)?);
            observations.items.push((
                input.unit.unit_id,
                Arc::downgrade(&snapshot),
                snapshot.test_path().to_owned(),
            ));
            let live = observations
                .items
                .iter()
                .filter(|(_, weak, _)| weak.strong_count() > 0)
                .count();
            let files = observations
                .items
                .iter()
                .filter(|(_, _, path)| path.exists())
                .count();
            assert_eq!(live, files);
            observations.peak = observations.peak.max(live);
            Ok((outputs, Some(snapshot)))
        }
        fn payload_bytes(&self, payload: &Self::TurnPayload) -> usize {
            super::super::rust_crates::combined_stage_bytes(payload.as_deref())
        }
        fn max_window_units(&self) -> Option<usize> {
            self.snapshots.as_ref().map(|_| 2)
        }
        fn commit_combined(
            &self,
            tx: &Transaction<'_>,
            failures: &mut Self::PassContext,
            _: &mut Self::TurnPayload,
        ) -> Result<CombinedCommitResult<()>> {
            let attempt = self.attempts.fetch_add(1, Ordering::Relaxed) + 1;
            tx.prepare_cached("INSERT INTO temp.combined_rollback_marker VALUES(?1)")?
                .execute([attempt as i64])?;
            if (self.fail_first && attempt == 1) || self.fail_both {
                failures.insert(
                    [0x50 + attempt as u8; 32],
                    StoreError::new(format!("injected native failure {attempt}")),
                );
                return Ok(CombinedCommitResult::rolled_back());
            }
            Ok(CombinedCommitResult {
                decision: CombinedCommitDecision::Commit,
                tail: Some(()),
            })
        }
        fn after_combined_commit(
            &self,
            _: &mut AttestedPublishContext<'_>,
            _: &Connection,
            _: &mut Self::PassContext,
            _: (),
            _: Self::TurnPayload,
            summary_error: Option<StoreError>,
            _: Option<brokk_bifrost_core::profiling::Scope>,
        ) -> Result<Option<Self::AttestedToken>> {
            self.after.fetch_add(1, Ordering::Relaxed);
            Ok(self.rust_worker.then_some(summary_error))
        }
        fn publish_attested(
            &self,
            publish: &mut AttestedPublishContext<'_>,
            _conn: &mut Connection,
            _: &mut Self::PassContext,
            _unit_id: i64,
            error: Option<StoreError>,
        ) -> Result<AttestedPublishOutcome> {
            if let Some(error) = error {
                publish
                    .state
                    .report
                    .failed
                    .push(("fixture".into(), error.to_string()));
                return Ok(AttestedPublishOutcome(AttestedResult::Published(None)));
            }
            if self.real_writer_stale {
                use super::super::rust_crates::{
                    RustCombinedAttested, RustCombinedPassContext,
                    derivation::{TopologyAvailability, TopologyRead},
                };
                let mut context = RustCombinedPassContext::default();
                let token = RustCombinedAttested::WriterSummary {
                    key: [0x51; 32],
                    witness: CombinedTopologyWitness(RustTopologyWitness::Produced(vec![
                        TopologyRead {
                            unit_key: [0x90; 32],
                            selected: Some(77),
                            summary: Some(77),
                            availability: TopologyAvailability::Present,
                            kind: ReadKind::ClosureBindings,
                        },
                    ])),
                    error: StoreError::stale_resolution("fixture writer replay stale"),
                };
                let result = super::super::rust_unit_summaries::RustBatchUnitSummaries
                    .publish_attested(publish, _conn, &mut context, _unit_id, token);
                assert!(
                    context.unadmitted.is_empty(),
                    "failed={:?} needs_topology={:?}",
                    publish.state.report.failed,
                    publish.state.needs_topology
                );
                return result;
            }
            publish
                .state
                .report
                .failed
                .push(("fixture".into(), "retry refusal".into()));
            Ok(AttestedPublishOutcome(AttestedResult::Published(Some(
                Published::deferred(),
            ))))
        }
    }

    #[test]
    fn combined_stale_active_attempt_rejects_native_write() {
        let scenario = Arc::new(FixtureScenario::new(vec![unit(
            0x51,
            "first",
            1,
            Vec::new(),
            Vec::new(),
            false,
        )]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let active =
            super::super::rust_crates::claim_active_attempt_for_test(&store, &snapshot).unwrap();
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let language = CombinedFixture {
            rust_worker: false,
            real_writer_stale: false,
            inner: language(&scenario, Arc::new(NoFixtureHooks)),
            after: Arc::default(),
            fail_first: false,
            fail_both: false,
            step_c_error: None,
            attempts: attempts.clone(),
            snapshots: None,
        };
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            SummaryWriteFence::RustActive(active),
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        batch
            .writer(|conn, _| {
                conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
                Ok(())
            })
            .unwrap();
        let (extracted, _) = batch.extract_window(vec![1]).unwrap();
        let mut outcomes = batch.derive_window(extracted).unwrap();
        let WindowOutcome::Staged(staged) = outcomes.pop().unwrap() else {
            panic!("worker must stage output")
        };
        super::super::rust_crates::claim_active_attempt_for_test(&store, &snapshot).unwrap();
        let error = match batch.run_combined_commit(staged) {
            Err(error) => error,
            Ok(_) => panic!("superseded attempt must fail"),
        };
        assert!(error.is_stale_generation(), "{error}");
        assert_eq!(attempts.load(Ordering::Relaxed), 0);
        let rows = batch
            .writer(|conn, _| {
                Ok(conn.query_row(
                    "SELECT count(*) FROM temp.combined_rollback_marker",
                    [],
                    |row| row.get::<_, i64>(0),
                )?)
            })
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn combined_stale_rolls_back_and_releases_permit_before_retry() {
        for stale_after_write in [false, true] {
            let scenario = Arc::new(FixtureScenario::new(vec![unit(
                0x51,
                "combined-rollback",
                1,
                Vec::new(),
                Vec::new(),
                false,
            )]));
            let store = open();
            let snapshot = fixture_snapshot(1);
            prepare_fixture_workspace(&store, &snapshot);
            let token = CancellationToken::default();
            let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
            let fence = store.capture_batch_fence(&snapshot, None).unwrap();
            let budget = store
                .cache_budget
                .for_rust_request_with_memory(store.retention_budget(), Arc::default());
            let pool = PermitPool::new(1);
            let after = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let language = CombinedFixture {
                rust_worker: false,
                real_writer_stale: false,
                inner: language(&scenario, Arc::new(NoFixtureHooks))
                    .with_output_permits(pool.clone()),
                after: after.clone(),
                fail_first: false,
                fail_both: false,
                step_c_error: None,
                attempts: Arc::default(),
                snapshots: None,
            };
            let (mut batch, _) = BatchPass::begin(
                &store,
                &snapshot,
                fence,
                guard,
                budget,
                Arc::new(language),
                &token,
                &(),
            )
            .unwrap();
            batch
                .writer(|conn, _| {
                    conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
                    Ok(())
                })
                .unwrap();
            let (extracted, _) = batch.extract_window(vec![1]).unwrap();
            let mut outcomes = batch.derive_window(extracted).unwrap();
            let WindowOutcome::Staged(mut staged) = outcomes.pop().unwrap() else {
                panic!("worker must stage output");
            };
            assert_eq!(pool.available(), 0);
            if stale_after_write {
                staged.lookup_digest = [0xff; 32];
            } else {
                staged.recorded.consumed.push(ConsumedUnit {
                    unit_key: [0xee; 32],
                    interface_digest: [0x99; 32],
                    summary_id: None,
                    kinds: Default::default(),
                });
            }
            let CombinedOutcome::Stale(stale) = batch.run_combined_commit(staged).unwrap() else {
                panic!("staged validation must be stale");
            };
            assert_eq!(
                pool.available(),
                1,
                "stale output permit must be released before retry"
            );
            assert_eq!(after.load(Ordering::Relaxed), 0);
            let count = batch
                .writer(|conn, _| {
                    Ok(conn.query_row(
                        "SELECT count(*) FROM temp.combined_rollback_marker",
                        [],
                        |row| row.get::<_, i64>(0),
                    )?)
                })
                .unwrap();
            assert_eq!(count, 0, "uncommitted native write must roll back");
            assert!(matches!(
                batch.turn(1, false, stale.retry_keys).unwrap(),
                TurnOutcome::Committed { .. }
            ));
            assert_eq!(after.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn combined_step_c_cancelled_and_second_stale_fail_closed() {
        for kind in [
            super::super::StoreErrorKind::Cancelled,
            super::super::StoreErrorKind::StaleResolution,
        ] {
            let scenario = Arc::new(FixtureScenario::new(vec![unit(
                0x51,
                "first",
                1,
                Vec::new(),
                Vec::new(),
                false,
            )]));
            let store = open();
            let snapshot = fixture_snapshot(1);
            prepare_fixture_workspace(&store, &snapshot);
            let token = CancellationToken::default();
            let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
            let fence = store.capture_batch_fence(&snapshot, None).unwrap();
            let budget = store
                .cache_budget
                .for_rust_request_with_memory(store.retention_budget(), Arc::default());
            let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let language = CombinedFixture {
                rust_worker: false,
                real_writer_stale: false,
                inner: language(&scenario, Arc::new(NoFixtureHooks)),
                after: Arc::default(),
                fail_first: false,
                fail_both: false,
                step_c_error: Some(kind),
                attempts: attempts.clone(),
                snapshots: None,
            };
            let (mut batch, _) = BatchPass::begin(
                &store,
                &snapshot,
                fence,
                guard,
                budget,
                Arc::new(language),
                &token,
                &(),
            )
            .unwrap();
            batch
                .writer(|conn, _| {
                    conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
                    Ok(())
                })
                .unwrap();
            if kind == super::super::StoreErrorKind::Cancelled {
                assert!(matches!(
                    batch.settled_turn(1).unwrap(),
                    TurnOutcome::Cancelled
                ));
                assert!(batch.bs().pass.report.cancelled);
                assert!(batch.bs().pass.report.failed_causes.is_empty());
                assert_eq!(attempts.load(Ordering::Relaxed), 1);
            } else {
                let error = match batch.settled_turn(1) {
                    Err(error) => error,
                    Ok(_) => panic!("second stale must fail"),
                };
                assert_eq!(error.kind(), super::super::StoreErrorKind::StaleResolution);
                assert_eq!(attempts.load(Ordering::Relaxed), 2);
            }
            let rows = batch
                .writer(|conn, _| {
                    Ok(conn.query_row(
                        "SELECT count(*) FROM temp.combined_rollback_marker",
                        [],
                        |row| row.get::<_, i64>(0),
                    )?)
                })
                .unwrap();
            assert_eq!(rows, 0);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a committed Step C refusal left a settled view stale"
    )]
    fn committed_step_c_refusal_refreshes_previously_settled_view() {
        let scenario = Arc::new(FixtureScenario::new(vec![unit(
            0x51,
            "first",
            1,
            Vec::new(),
            Vec::new(),
            false,
        )]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let language = CombinedFixture {
            rust_worker: true,
            real_writer_stale: false,
            inner: language(&scenario, Arc::new(NoFixtureHooks)),
            after: Arc::default(),
            fail_first: false,
            fail_both: false,
            step_c_error: Some(super::super::StoreErrorKind::Generic),
            attempts: Arc::default(),
            snapshots: None,
        };
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        let key = [0x51; 32];
        batch
            .writer(move |conn, bs| {
                conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
                bs.pass
                    .topology_reads
                    .insert(key, RustTopologyWitness::Produced(Vec::new()));
                Ok(())
            })
            .unwrap();
        let (extracted, _) = batch.extract_window(vec![1]).unwrap();
        let outcomes = batch.derive_window(extracted).unwrap();
        Arc::get_mut(&mut batch.bs_mut().view).unwrap().set(
            key,
            PreWaveKeyState::Settled {
                summary_id: 999,
                summary_digest: [1; 32],
                interface_digest: [2; 32],
            },
        );
        assert!(!batch.commit_derived_window(outcomes).unwrap());
        assert!(
            !batch.bs().pass.topology_reads.contains_key(&key),
            "refused unit must release its topology witness"
        );
        let worker = Arc::clone(&batch.worker);
        batch
            .writer(move |conn, bs| {
                let dirty = std::mem::take(&mut bs.dirty);
                refresh_shared_view(conn, bs, &worker, &dirty)?;
                assert_eq!(bs.view.state(&key), Some(PreWaveKeyState::LiveUnsettled));
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn combined_step_c_refusal_rolls_back_and_records_structured_failure() {
        let scenario = Arc::new(FixtureScenario::new(vec![unit(
            0x51,
            "first",
            1,
            Vec::new(),
            Vec::new(),
            false,
        )]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let after = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let language = CombinedFixture {
            rust_worker: false,
            real_writer_stale: false,
            inner: language(&scenario, Arc::new(NoFixtureHooks)),
            after: after.clone(),
            fail_first: false,
            fail_both: false,
            step_c_error: Some(super::super::StoreErrorKind::Generic),
            attempts: Arc::default(),
            snapshots: None,
        };
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        batch
            .writer(|conn, _| {
                conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
                Ok(())
            })
            .unwrap();
        let (extracted, _) = batch.extract_window(vec![1]).unwrap();
        let outcomes = batch.derive_window(extracted).unwrap();
        assert!(!batch.commit_derived_window(outcomes).unwrap());
        assert_eq!(after.load(Ordering::Relaxed), 0);
        batch
            .writer(|conn, bs| {
                assert_eq!(
                    conn.query_row(
                        "SELECT count(*) FROM temp.combined_rollback_marker",
                        [],
                        |row| row.get::<_, i64>(0)
                    )?,
                    0
                );
                assert!(bs.pass.failed_units.contains(&1));
                assert_eq!(bs.pass.report.failed_unit_keys, vec![[0x51; 32]]);
                assert_eq!(bs.pass.report.failed.len(), 1);
                assert!(matches!(
                    bs.pass.report.failed_causes[0].1,
                    UnitSummaryFailureCause::MissingRequiredSourceFacts
                ));
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn stale_prefix_keeps_remaining_units_in_commit_order() {
        let scenario = Arc::new(FixtureScenario::new(vec![
            unit(0x51, "first", 1, Vec::new(), Vec::new(), false),
            unit(0x52, "second", 1, Vec::new(), Vec::new(), false),
            unit(0x53, "third", 1, Vec::new(), Vec::new(), false),
        ]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let language = CombinedFixture {
            rust_worker: false,
            real_writer_stale: false,
            inner: language(&scenario, Arc::new(NoFixtureHooks)),
            after: Arc::default(),
            fail_first: false,
            fail_both: false,
            step_c_error: None,
            attempts: Arc::default(),
            snapshots: None,
        };
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        batch
            .writer(|conn, _| {
                conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
                Ok(())
            })
            .unwrap();
        let (extracted, _) = batch.extract_window(vec![3]).unwrap();
        let mut staged = batch.derive_window(extracted).unwrap();
        let mut outcomes = vec![
            WindowOutcome::Retry {
                unit_id: 1,
                unit_key: [0x51; 32],
                retry_keys: Vec::new(),
            },
            WindowOutcome::Retry {
                unit_id: 2,
                unit_key: [0x52; 32],
                retry_keys: Vec::new(),
            },
        ];
        outcomes.append(&mut staged);
        assert!(!batch.commit_derived_window(outcomes).unwrap());
        let keys = batch
            .writer(|conn, _| {
                Ok(conn
                    .prepare_cached(
                        "SELECT unit_key FROM resolution_unit_summaries ORDER BY summary_id",
                    )?
                    .query_map([], |row| row.get::<_, [u8; 32]>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .unwrap();
        assert_eq!(keys, vec![[0x51; 32], [0x52; 32], [0x53; 32]]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "36c293f15763: retry_stale_turn discarded TurnOutcome::Committed.failed and omitted failed_units and failed_unit_keys for Rust"
    )]
    fn retry_stale_turn_records_rust_failed_unit() {
        let scenario = Arc::new(FixtureScenario::new(vec![unit(
            0x51,
            "first",
            1,
            Vec::new(),
            Vec::new(),
            false,
        )]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let language = CombinedFixture {
            inner: language(&scenario, Arc::new(NoFixtureHooks)),
            after: Arc::default(),
            fail_first: false,
            fail_both: false,
            step_c_error: None,
            rust_worker: true,
            real_writer_stale: false,
            attempts: Arc::default(),
            snapshots: None,
        };
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        batch
            .writer(|conn, bs| {
                conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
                bs.pass
                    .topology_reads
                    .insert([0x51; 32], RustTopologyWitness::Produced(Vec::new()));
                Ok(())
            })
            .unwrap();
        assert!(
            !batch
                .retry_stale_turn(StaleUnit {
                    unit_id: 1,
                    unit_key: [0x51; 32],
                    retry_keys: Vec::new()
                })
                .unwrap()
        );
        assert!(batch.bs().pass.failed_units.contains(&1));
        assert!(
            batch
                .bs()
                .pass
                .report
                .failed_unit_keys
                .contains(&[0x51; 32])
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "c383767dd9e9: WriterSummary publish_scheduled_unit swallowed replay_topology_reads StaleResolution as a failed unit instead of retrying"
    )]
    fn writer_summary_replay_stale_retries_once_without_failure() {
        let scenario = Arc::new(FixtureScenario::new(vec![unit(
            0x51,
            "first",
            1,
            Vec::new(),
            Vec::new(),
            false,
        )]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let language = CombinedFixture {
            inner: language(&scenario, Arc::new(NoFixtureHooks)),
            after: Arc::default(),
            fail_first: false,
            fail_both: false,
            step_c_error: None,
            rust_worker: true,
            real_writer_stale: true,
            attempts: attempts.clone(),
            snapshots: None,
        };
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        let setup_snapshot = snapshot.clone();
        batch.writer(move |conn, _| {
            use super::super::rust_unit_summaries as rust;
            rust::prepare_feature_stage(conn, None)?;
            rust::staged::prepare(conn)?;
            conn.execute("INSERT INTO temp.rust_summary_snapshot_inputs VALUES(1,?1,?2,?3,zeroblob(32),zeroblob(32),0)", params![setup_snapshot.workspace_id.as_str(), setup_snapshot.generation.get(), setup_snapshot.revision])?;
            conn.execute("INSERT INTO temp.rust_summary_host_inputs VALUES('',zeroblob(32))", [])?;
            conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
            let key = [0x51; 32];
            rust::declared_inputs::stage(conn, &key, rust::declared_inputs::WalkState { forced: false, unbounded: false, capped: false }, BTreeMap::new())?;
            rust::declared_inputs::stage_placed(conn, &key, &Default::default())?;
            conn.execute("INSERT INTO temp.rust_unit_summary_units(unit_id,selected_unit_id,crate_key,label,content_witness) VALUES(1,1,?1,'fixture [lib]',zeroblob(32))", [key.as_slice()])?;
            conn.execute("INSERT INTO temp.rust_discovery_features VALUES(?1,zeroblob(32),1,NULL,'Cargo.toml','')", [key.as_slice()])?;
            rust::declared_inputs::note_worker_reads(conn, &setup_snapshot, &key)?;
            conn.execute(&rust::staged::sql("INSERT INTO $stage.attempts VALUES(?1,'fixture',0,1,?2,zeroblob(32),zeroblob(32))"), params![key.as_slice(),rust::rust_unit_summary_derivation_identity().as_slice()])?;
            conn.execute(&rust::staged::sql("INSERT INTO $stage.context(unit_key,row_ordinal,inventory_complete,public_surface_digest,broad_complete) VALUES(?1,0,1,zeroblob(32),1)"), [key.as_slice()])?;
            Ok(())
        }).unwrap();
        let (extracted, _) = batch.extract_window(vec![1]).unwrap();
        let outcomes = batch.derive_window(extracted).unwrap();
        let error = batch.commit_derived_window(outcomes).unwrap_err();
        assert!(error.is_stale_resolution(), "{error}");
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        let events = batch
            .bs()
            .pass
            .witness_budget
            .as_ref()
            .unwrap()
            .rust_s1_events
            .lock()
            .unwrap();
        assert_eq!(events.iter().filter(|event| matches!(event, super::super::rust_crates::S1Event::SummaryDeriveStarted(key) if *key == [0x51; 32])).count(), 2);
        drop(events);
        assert!(batch.bs().pass.report.failed.is_empty());
        assert!(batch.bs().pass.report.failed_unit_keys.is_empty());
        assert!(batch.bs().pass.report.failed_causes.is_empty());
        assert!(batch.bs().pass.failed_units.is_empty());
        assert!(!batch.bs().pass.topology_reads.contains_key(&[0x51; 32]));
    }

    #[test]
    fn combined_native_failure_rolls_back_and_commits_completed_sibling() {
        let scenario = Arc::new(FixtureScenario::new(vec![
            unit(0x51, "first", 1, Vec::new(), Vec::new(), false),
            unit(0x52, "second", 1, Vec::new(), Vec::new(), false),
        ]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let after = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let language = CombinedFixture {
            rust_worker: false,
            real_writer_stale: false,
            inner: language(&scenario, Arc::new(NoFixtureHooks)),
            after: after.clone(),
            fail_first: true,
            fail_both: false,
            step_c_error: None,
            attempts: Arc::default(),
            snapshots: None,
        };
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        batch
            .writer(|conn, _| {
                conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
                Ok(())
            })
            .unwrap();
        let (extracted, _) = batch.extract_window(vec![1, 2]).unwrap();
        let outcomes = batch.derive_window(extracted).unwrap();
        assert!(!batch.commit_derived_window(outcomes).unwrap());
        assert_eq!(after.load(Ordering::Relaxed), 1);
        let (rows, failed) = batch
            .writer(|conn, bs| {
                let mut stmt =
                    conn.prepare_cached("SELECT n FROM temp.combined_rollback_marker ORDER BY n")?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, i64>(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                Ok((rows, bs.pass.report.failed.len()))
            })
            .unwrap();
        assert_eq!(rows, vec![2]);
        assert_eq!(failed, 0);
        let failures = std::mem::take(&mut *batch.context.lock().unwrap());
        let mut report = UnitSummaryReconciliation::default();
        let error =
            super::super::rust_crates::resolve_combined_wave_outcome(failures, Ok(()), &mut report)
                .unwrap_err();
        assert!(error.to_string().contains("injected native failure"));
    }

    #[test]
    fn two_native_rollbacks_aggregate_sibling_errors() {
        let scenario = Arc::new(FixtureScenario::new(vec![
            unit(0x51, "first", 1, Vec::new(), Vec::new(), false),
            unit(0x52, "second", 1, Vec::new(), Vec::new(), false),
        ]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let language = CombinedFixture {
            inner: language(&scenario, Arc::new(NoFixtureHooks)),
            after: Arc::default(),
            fail_first: false,
            fail_both: true,
            step_c_error: None,
            rust_worker: false,
            real_writer_stale: false,
            attempts: Arc::default(),
            snapshots: None,
        };
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        batch
            .writer(|conn, _| {
                conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
                Ok(())
            })
            .unwrap();
        let (extracted, _) = batch.extract_window(vec![1, 2]).unwrap();
        let outcomes = batch.derive_window(extracted).unwrap();
        assert!(!batch.commit_derived_window(outcomes).unwrap());
        let rows = batch
            .writer(|conn, _| {
                Ok(conn.query_row(
                    "SELECT count(*) FROM temp.combined_rollback_marker",
                    [],
                    |row| row.get::<_, i64>(0),
                )?)
            })
            .unwrap();
        assert_eq!(rows, 0);
        let failures = std::mem::take(&mut *batch.context.lock().unwrap());
        assert_eq!(failures.len(), 2);
        let error = super::super::rust_crates::resolve_combined_wave_outcome(
            failures,
            Ok(()),
            &mut UnitSummaryReconciliation::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("injected native failure 1")
                && error.contains("injected native failure 2")
        );
    }

    pub(in crate::analyzer::store) fn check_snapshot_window_bounds() {
        let scenario = Arc::new(FixtureScenario::new(
            ["one", "two", "three", "four", "five"]
                .into_iter()
                .enumerate()
                .map(|(i, label)| unit(0x51 + i as u8, label, 1, Vec::new(), Vec::new(), false))
                .collect(),
        ));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let observations = Arc::new(Mutex::new(SnapshotObservations::default()));
        let hook = StaleAfterDerive::new(1, Some(1), 90);
        let language = CombinedFixture {
            rust_worker: false,
            real_writer_stale: false,
            inner: language(&scenario, hook),
            after: Arc::default(),
            fail_first: false,
            fail_both: false,
            step_c_error: None,
            attempts: Arc::default(),
            snapshots: Some(observations.clone()),
        };
        let (mut batch, waves) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        batch.window_units = 2;
        batch
            .writer(|conn, _| {
                conn.execute_batch("CREATE TEMP TABLE combined_rollback_marker(n INTEGER)")?;
                Ok(())
            })
            .unwrap();
        for wave in waves {
            assert!(!batch.run_wave(wave).unwrap());
        }
        drop(batch);
        let observations = observations.lock().unwrap();
        assert_eq!(observations.retries, 1);
        assert!(
            observations.peak <= 2,
            "peak live snapshots exceeded the window: {}",
            observations.peak
        );
        assert_eq!(
            observations
                .items
                .iter()
                .filter(|(_, weak, _)| weak.strong_count() > 0)
                .count(),
            0
        );
        assert_eq!(
            observations
                .items
                .iter()
                .filter(|(_, _, path)| path.exists())
                .count(),
            0
        );
    }

    /// Changes `target`'s own input after its derivation `trigger_on` (every
    /// derivation when `None`), so the worker's lookup digest is stale by the
    /// time its commit recomputes it.
    struct StaleAfterDerive {
        target: i64,
        trigger_on: Option<u32>,
        value: u8,
        derivations: Mutex<HashMap<i64, u32>>,
    }

    impl StaleAfterDerive {
        fn new(target: i64, trigger_on: Option<u32>, value: u8) -> Arc<Self> {
            Arc::new(Self {
                target,
                trigger_on,
                value,
                derivations: Mutex::new(HashMap::new()),
            })
        }

        fn derivations_of(&self, unit_id: i64) -> u32 {
            self.derivations
                .lock()
                .unwrap()
                .get(&unit_id)
                .copied()
                .unwrap_or(0)
        }
    }

    impl FixtureHooks for StaleAfterDerive {
        fn after_unit_derived(
            &self,
            unit_id: i64,
            _answer: &crate::analyzer::store::batch_fixture_language::FixtureAnswer,
            context: &FixtureHooksContext,
        ) {
            let attempt = {
                let mut derivations = self.derivations.lock().unwrap();
                let attempt = derivations.entry(unit_id).or_insert(0);
                *attempt += 1;
                *attempt
            };
            if unit_id == self.target && self.trigger_on.is_none_or(|trigger| trigger == attempt) {
                // A distinct value per attempt keeps every retry stale.
                let value = self.value.wrapping_add(attempt as u8);
                context.overrides.lock().unwrap().insert(unit_id, value);
            }
        }
    }

    fn open() -> AnalyzerStore {
        AnalyzerStore::open_ephemeral().unwrap()
    }

    fn run_batch(
        store: &AnalyzerStore,
        scenario: &Arc<FixtureScenario>,
        hooks: Arc<dyn FixtureHooks>,
    ) -> Result<UnitSummaryReconciliation> {
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(store, &snapshot);
        store.reconcile_unit_summaries_batch(
            &snapshot,
            language(scenario, hooks),
            &CancellationToken::default(),
        )
    }

    fn answers(
        store: &AnalyzerStore,
        scenario: &FixtureScenario,
        label: &str,
    ) -> (
        Option<crate::analyzer::store::batch_fixture_language::FixtureAnswer>,
        usize,
    ) {
        let workload = canonical_workload(store, scenario, &fixture_snapshot(1), Vec::new());
        let unit = workload.unit(label);
        (unit.answer.clone(), unit.versions.len())
    }

    fn cycle_scenario(input: u8) -> Arc<FixtureScenario> {
        Arc::new(FixtureScenario::new(vec![
            unit(0x61, "turn-cycle-a", input, vec![2], Vec::new(), true),
            unit(0x62, "turn-cycle-b", 2, vec![1], Vec::new(), true),
        ]))
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a stale batch commit consumed the retry topology witness"
    )]
    fn stale_batch_commit_retains_witness_and_refusal_retires_it() {
        let scenario = Arc::new(FixtureScenario::new(vec![unit(
            0x61,
            "witness-retry",
            1,
            Vec::new(),
            Vec::new(),
            false,
        )]));
        let hook = StaleAfterDerive::new(1, Some(1), 90);
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let memory = Arc::clone(&budget.rust_staged_memory);
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language(&scenario, hook.clone())),
            &token,
            &(),
        )
        .unwrap();
        let key = [0x61; 32];
        use super::super::rust_unit_summaries::staged::{PendingFrontier, PendingProducedFrontier};
        use brokk_bifrost_core::retention_budget::AllocationCharge;
        memory.stage_frontier(
            key,
            PendingFrontier::Produced(PendingProducedFrontier {
                raw_input: [1; 32],
                content_key: super::super::rust_crates::derivation::TopologyDigest([2; 32]),
                reads: Vec::new(),
                witnesses: Vec::new(),
                _witness_charge: AllocationCharge::acquire_required(store.retention_budget(), 128),
                _reads_charge: AllocationCharge::acquire_required(store.retention_budget(), 128),
            }),
        );
        batch
            .bs_mut()
            .pass
            .topology_reads
            .insert(key, RustTopologyWitness::Produced(Vec::new()));
        let (extracted, count) = batch.extract_window(vec![1]).unwrap();
        assert_eq!(count, 1);
        let outcomes = batch.derive_window(extracted).unwrap();
        let (stale, remaining) = batch.commit_window(outcomes.into()).unwrap();
        let stale = stale.expect("the changed input must reject the staged commit");
        assert!(remaining.is_empty());
        assert!(
            batch.bs().pass.topology_reads.contains_key(&key),
            "the stale commit must restore the witness"
        );
        let frontier = memory
            .take_frontier(&key)
            .expect("the stale commit must restore the frontier");
        memory.stage_frontier(key, frontier);
        assert!(matches!(
            batch.turn(1, false, stale.retry_keys).unwrap(),
            TurnOutcome::Committed { .. }
        ));
        assert!(
            !batch.bs().pass.topology_reads.contains_key(&key),
            "the successful retry consumes the witness"
        );
        assert!(
            memory.take_frontier(&key).is_none(),
            "the successful retry consumes the frontier"
        );
        batch
            .bs_mut()
            .pass
            .topology_reads
            .insert(key, RustTopologyWitness::Produced(Vec::new()));
        let worker = Arc::clone(&batch.worker);
        let reuse = batch
            .writer(move |conn, bs| {
                commit_unit(
                    conn,
                    bs,
                    &worker,
                    CommitItem::Reuse {
                        unit_id: 1,
                        lookup: [0; 32],
                    },
                )
            })
            .unwrap();
        assert!(matches!(reuse, Committed::Stale));
        assert!(
            batch.bs().pass.topology_reads.contains_key(&key),
            "a stale reuse commit restores the witness"
        );
        assert!(matches!(
            batch.turn(1, false, Vec::new()).unwrap(),
            TurnOutcome::Committed { .. }
        ));
        assert!(!batch.bs().pass.topology_reads.contains_key(&key));
        batch
            .bs_mut()
            .pass
            .topology_reads
            .insert(key, RustTopologyWitness::Produced(Vec::new()));
        let refused = WindowOutcome::Refused {
            unit_id: 1,
            label: "refused".into(),
            message: "fixture refusal".into(),
            cause: UnitSummaryFailureCause::Other(
                brokk_bifrost_core::analyzer::store_error::StoreErrorKind::Generic,
            ),
        };
        batch
            .commit_window(std::collections::VecDeque::from([refused]))
            .unwrap();
        assert!(
            batch
                .bs_mut()
                .pass
                .topology_reads
                .insert(key, RustTopologyWitness::Produced(Vec::new()))
                .is_none()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: extraction refusal left a topology witness for a later wave"
    )]
    fn extraction_refusal_retires_batch_witness() {
        let scenario = Arc::new(FixtureScenario::new(vec![unit(
            0x62,
            "refused",
            1,
            Vec::new(),
            Vec::new(),
            false,
        )]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let language =
            language(&scenario, Arc::new(NoFixtureHooks)).with_extraction_refusal_on_retry(1);
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        let (first, _) = batch.extract_window(vec![1]).unwrap();
        drop(first);
        let key = [0x62; 32];
        batch
            .bs_mut()
            .pass
            .topology_reads
            .insert(key, RustTopologyWitness::Produced(Vec::new()));
        assert!(matches!(
            batch.turn(1, false, Vec::new()).unwrap(),
            TurnOutcome::Refused
        ));
        assert!(
            batch
                .bs_mut()
                .pass
                .topology_reads
                .insert(key, RustTopologyWitness::Produced(Vec::new()))
                .is_none()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: worker refusal left a topology witness for a later wave"
    )]
    fn worker_refusal_retires_batch_witness() {
        let mut target = unit(0x63, "worker-refused", 1, Vec::new(), Vec::new(), false);
        target.refuse = true;
        let scenario = Arc::new(FixtureScenario::new(vec![target]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        let guard = Arc::new(store.summary_pass_gate.acquire(&token).unwrap().unwrap());
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let budget = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let language = language(&scenario, Arc::new(NoFixtureHooks));
        let (mut batch, _) = BatchPass::begin(
            &store,
            &snapshot,
            fence,
            guard,
            budget,
            Arc::new(language),
            &token,
            &(),
        )
        .unwrap();
        let key = [0x63; 32];
        batch
            .bs_mut()
            .pass
            .topology_reads
            .insert(key, RustTopologyWitness::Produced(Vec::new()));
        let (processed, stopped) = batch.execute_window(&[(1, false)]).unwrap();
        assert_eq!((processed, stopped), (1, false));
        assert_eq!(batch.bs().pass.report.failed.len(), 1);
        assert!(
            batch
                .bs_mut()
                .pass
                .topology_reads
                .insert(key, RustTopologyWitness::Produced(Vec::new()))
                .is_none()
        );
    }

    #[test]
    fn a_stale_cyclic_turn_commits_only_the_refreshed_snapshot() {
        let hook = StaleAfterDerive::new(1, Some(1), 90);
        let store = open();
        run_batch(&store, &cycle_scenario(1), hook.clone()).unwrap();
        // The refreshed turn reads the new input (the hook sets 91).
        let baseline = open();
        run_batch(&baseline, &cycle_scenario(91), Arc::new(NoFixtureHooks)).unwrap();
        let scenario = cycle_scenario(1);
        let (answer, versions) = answers(&store, &scenario, "turn-cycle-a");
        assert!(
            hook.derivations_of(1) >= 2,
            "a stale derivation and its retry"
        );
        assert_eq!(versions, 1, "the stale snapshot was never committed");
        assert_eq!(answer, answers(&baseline, &scenario, "turn-cycle-a").0);
        assert!(answer.is_some());
    }

    #[test]
    fn a_cyclic_turn_that_stays_stale_is_a_typed_error_and_commits_nothing() {
        let hook = StaleAfterDerive::new(1, None, 90);
        let store = open();
        let error = run_batch(&store, &cycle_scenario(1), hook.clone()).unwrap_err();
        assert!(error.is_stale_resolution(), "{error}");
        assert_eq!(hook.derivations_of(1), 2);
        let (answer, versions) = answers(&store, &cycle_scenario(1), "turn-cycle-a");
        assert_eq!((answer, versions), (None, 0), "nothing stale committed");
    }

    #[test]
    fn a_stale_fixpoint_turn_commits_only_the_refreshed_snapshot() {
        // The consumer derives with the producer unavailable in the cold
        // window; its fixpoint turn is derivation 2 and goes stale.
        let scenario = |input: u8| {
            Arc::new(FixtureScenario::new(vec![
                unit(0x51, "turn-producer", 1, Vec::new(), Vec::new(), false),
                unit(
                    0x52,
                    "turn-consumer",
                    input,
                    Vec::new(),
                    vec![FixtureRead {
                        kind: FixtureReadKind::Unavailable,
                        target_unit: 1,
                        absent_key: [0; 32],
                    }],
                    false,
                ),
            ]))
        };
        let hook = StaleAfterDerive::new(2, Some(2), 70);
        let store = open();
        let report = run_batch(&store, &scenario(2), hook.clone()).unwrap();
        assert!(
            report.fixpoint_rounds >= 1,
            "the consumer re-derived: {report:?}"
        );
        assert_eq!(hook.derivations_of(2), 3, "cold, stale fixpoint, retry");
        let baseline = open();
        // The hook sets 70 + attempt 2.
        run_batch(&baseline, &scenario(72), Arc::new(NoFixtureHooks)).unwrap();
        assert_eq!(
            answers(&store, &scenario(2), "turn-consumer").0,
            answers(&baseline, &scenario(2), "turn-consumer").0,
            "the committed answer comes from the refreshed input"
        );
    }

    /// Invalidates the summary `key` the first time `target` derives, as an
    /// outside writer would between the worker's read and its commit.
    struct InvalidateReadOnce {
        store: Arc<AnalyzerStore>,
        target: i64,
        key: [u8; 32],
        fired: std::sync::atomic::AtomicBool,
    }

    impl FixtureHooks for InvalidateReadOnce {
        fn after_unit_derived(
            &self,
            unit_id: i64,
            _answer: &crate::analyzer::store::batch_fixture_language::FixtureAnswer,
            _context: &FixtureHooksContext,
        ) {
            if unit_id == self.target && !self.fired.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                let key = self.key;
                let changed = self.store.conn.execute_fixture(move |conn| {
                    conn.execute(
                        "UPDATE resolution_unit_summaries SET summary_digest = randomblob(32)
                         WHERE unit_key = ?1",
                        [key.as_slice()],
                    )
                    .unwrap()
                });
                assert_eq!(changed, 1, "the read summary exists");
            }
        }
    }

    #[test]
    fn a_stale_nonlocal_read_is_refreshed_by_the_retry_turn() {
        // The cyclic member reads a settled unit nonlocally. That unit's summary
        // changes between the worker's read and the commit: the retry must
        // refresh the nonlocal key, not repeat the stale view entry.
        let scenario = Arc::new(FixtureScenario::new(vec![
            unit(0x31, "read-target", 1, Vec::new(), Vec::new(), false),
            unit(
                0x32,
                "read-cycle-a",
                2,
                vec![3],
                vec![FixtureRead {
                    kind: FixtureReadKind::Successful,
                    target_unit: 1,
                    absent_key: [0; 32],
                }],
                true,
            ),
            unit(0x33, "read-cycle-b", 3, vec![2], Vec::new(), true),
        ]));
        let store = Arc::new(open());
        let hook = Arc::new(InvalidateReadOnce {
            store: Arc::clone(&store),
            target: 2,
            key: [0x31; 32],
            fired: std::sync::atomic::AtomicBool::new(false),
        });
        let report = run_batch(&store, &scenario, hook.clone()).unwrap();
        assert!(hook.fired.load(std::sync::atomic::Ordering::SeqCst));
        assert!(report.failed.is_empty(), "{report:?}");
        let (answer, versions) = answers(&store, &scenario, "read-cycle-a");
        assert!(answer.is_some(), "the retried member published");
        assert_eq!(versions, 1, "only the refreshed derivation committed");
    }

    #[test]
    fn a_unit_retried_in_a_mixed_wave_reaches_the_next_wave_with_its_new_summary() {
        // X goes stale in its window and commits on a retry turn; cyclic turns
        // of the same wave run around it. Z in the next wave depends on X and
        // must read X's committed summary, not an older view entry.
        let scenario = Arc::new(FixtureScenario::new(vec![
            unit(0x31, "mixed-x", 1, Vec::new(), Vec::new(), false),
            unit(0x32, "mixed-a", 2, vec![3], Vec::new(), true),
            unit(0x33, "mixed-b", 3, vec![2], Vec::new(), true),
            unit(0x34, "mixed-z", 4, vec![1], Vec::new(), false),
        ]));
        let hook = StaleAfterDerive::new(1, Some(1), 40);
        let store = open();
        let report = run_batch(&store, &scenario, hook.clone()).unwrap();
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(hook.derivations_of(1) >= 2, "X retried");
        let workload = canonical_workload(&store, &scenario, &fixture_snapshot(1), Vec::new());
        let x = workload.unit("mixed-x");
        let consumed = workload
            .unit("mixed-z")
            .dependencies
            .iter()
            .find(|dependency| dependency.unit_key == x.unit_key)
            .expect("Z records its dependency on X");
        assert_eq!(
            Some(&consumed.interface_digest),
            x.live.as_ref().map(|live| &live.interface_digest),
            "Z read X's committed summary"
        );
    }

    /// P is the producer; C reads P nonlocally and refuses its second
    /// derivation (so it settles cold and is refused in fixpoint round one); D
    /// is a direct dependent of C and R a nonlocal reader of C.
    fn refusal_scenario() -> Arc<FixtureScenario> {
        let read = |kind, target_unit| FixtureRead {
            kind,
            target_unit,
            absent_key: [0; 32],
        };
        Arc::new(FixtureScenario::new(vec![
            unit(0x51, "refuse-producer", 1, Vec::new(), Vec::new(), false),
            unit(
                0x52,
                "refuse-consumer",
                2,
                Vec::new(),
                vec![read(FixtureReadKind::Unavailable, 1)],
                false,
            ),
            unit(0x53, "refuse-dependent", 3, vec![2], Vec::new(), false),
            unit(
                0x54,
                "refuse-reader",
                4,
                Vec::new(),
                vec![read(FixtureReadKind::Successful, 2)],
                false,
            ),
        ]))
    }

    fn run_refusal(
        language: impl FnOnce(FixtureLanguage) -> FixtureLanguage,
    ) -> (
        UnitSummaryReconciliation,
        crate::analyzer::store::batch_fixture_language::CanonicalWorkload,
    ) {
        let scenario = refusal_scenario();
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let language = language(self::language(&scenario, Arc::new(NoFixtureHooks)));
        let report = store
            .reconcile_unit_summaries_batch(&snapshot, language, &CancellationToken::default())
            .unwrap();
        let workload = canonical_workload(&store, &scenario, &snapshot, Vec::new());
        (report, workload)
    }

    fn degraded(
        workload: &crate::analyzer::store::batch_fixture_language::CanonicalWorkload,
        label: &str,
    ) -> bool {
        workload.unit(label).answer.clone().unwrap().degraded
    }

    #[test]
    fn a_fixpoint_refusal_withdraws_the_prior_publication_and_requeues_its_readers() {
        let (report, workload) = run_refusal(|language| {
            *language.hook_context().refuse_on_retry.lock().unwrap() = Some(2);
            language
        });
        assert!(report.fixpoint_rounds >= 2, "{report:?}");
        assert_eq!(report.failed.len(), 1, "{report:?}");
        assert!(
            report.failed_unit_keys.contains(&[0x52_u8; 32]),
            "the refused consumer is named although it settled earlier: {report:?}"
        );
        assert!(
            workload.unit("refuse-consumer").live.is_none(),
            "the refused unit's prior summary is withdrawn"
        );
        // The direct dependent and the nonlocal reader re-derived, seeing the
        // refused unit unavailable.
        assert!(degraded(&workload, "refuse-dependent"));
        assert!(degraded(&workload, "refuse-reader"));
    }

    #[test]
    fn an_extraction_refusal_in_fixpoint_withdraws_the_prior_publication_too() {
        let (report, workload) =
            run_refusal(|language| language.with_extraction_refusal_on_retry(2));
        assert_eq!(report.failed.len(), 1, "{report:?}");
        assert!(
            report.failed_unit_keys.contains(&[0x52_u8; 32]),
            "{report:?}"
        );
        assert!(workload.unit("refuse-consumer").live.is_none());
        assert!(degraded(&workload, "refuse-dependent"));
        assert!(degraded(&workload, "refuse-reader"));
    }

    #[test]
    fn a_refusal_in_the_last_round_withdraws_its_readers_as_stranded() {
        let (report, workload) = run_refusal(|language| {
            *language.hook_context().refuse_on_retry.lock().unwrap() = Some(2);
            language.with_fixpoint_rounds(1)
        });
        assert!(workload.unit("refuse-consumer").live.is_none());
        for label in ["refuse-dependent", "refuse-reader"] {
            assert!(
                workload.unit(label).live.is_none(),
                "{label} is withdrawn with the refused provider: {report:?}"
            );
        }
        assert!(
            report
                .failed_causes
                .iter()
                .any(|(_, cause)| matches!(cause, UnitSummaryFailureCause::FixpointExhausted)),
            "{report:?}"
        );
        assert!(report.fixpoint_unsettled >= 2, "{report:?}");
    }

    #[test]
    fn a_refused_self_loop_in_fixpoint_is_withdrawn_and_fails_once() {
        let scenario = Arc::new(FixtureScenario::new(vec![unit(
            0x61,
            "refuse-self-loop",
            1,
            vec![1],
            Vec::new(),
            true,
        )]));
        let store = open();
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let language = language(&scenario, Arc::new(NoFixtureHooks));
        *language.hook_context().refuse_on_retry.lock().unwrap() = Some(1);
        let report = store
            .reconcile_unit_summaries_batch(&snapshot, language, &CancellationToken::default())
            .unwrap();
        assert!(report.fixpoint_rounds >= 1, "{report:?}");
        assert_eq!(report.failed.len(), 1, "one failure row: {report:?}");
        assert!(
            report.failed_unit_keys.contains(&[0x61_u8; 32]),
            "{report:?}"
        );
        let workload = canonical_workload(&store, &scenario, &snapshot, Vec::new());
        assert!(workload.unit("refuse-self-loop").live.is_none());
    }

    #[test]
    fn a_stale_unit_stops_the_window_before_any_later_unit_commits() {
        let scenario = Arc::new(FixtureScenario::new(vec![
            unit(0x41, "window-first", 1, Vec::new(), Vec::new(), false),
            unit(0x42, "window-second", 2, Vec::new(), Vec::new(), false),
        ]));
        let hook = StaleAfterDerive::new(1, None, 30);
        let store = open();
        let error = run_batch(&store, &scenario, hook).unwrap_err();
        assert!(error.is_stale_resolution(), "{error}");
        let workload = canonical_workload(&store, &scenario, &fixture_snapshot(1), Vec::new());
        for label in ["window-first", "window-second"] {
            let unit = workload.unit(label);
            assert!(unit.live.is_none() && unit.versions.is_empty(), "{label}");
        }
    }

    #[test]
    fn a_derivation_that_observes_cancellation_cancels_the_pass_without_a_failure() {
        // A window unit and a cyclic unit (a turn) each fail with a cancelled
        // error from the worker: neither is a refusal, neither commits.
        let window = Arc::new(FixtureScenario::new(vec![
            unit(0x91, "cancel-error-first", 1, Vec::new(), Vec::new(), false),
            unit(
                0x92,
                "cancel-error-second",
                2,
                Vec::new(),
                Vec::new(),
                false,
            ),
        ]));
        for (scenario, labels) in [
            (window, ["cancel-error-first", "cancel-error-second"]),
            (cycle_scenario(1), ["turn-cycle-a", "turn-cycle-b"]),
        ] {
            let store = open();
            let snapshot = fixture_snapshot(1);
            prepare_fixture_workspace(&store, &snapshot);
            let report = store
                .reconcile_unit_summaries_batch(
                    &snapshot,
                    language(&scenario, Arc::new(NoFixtureHooks)).with_cancel_error_on_unit(1),
                    &CancellationToken::default(),
                )
                .unwrap();
            assert!(report.cancelled, "{report:?}");
            assert!(report.failed.is_empty(), "{report:?}");
            let workload = canonical_workload(&store, &scenario, &snapshot, Vec::new());
            assert!(workload.unit(labels[0]).live.is_none(), "{labels:?}");
        }
    }

    /// Z moves P into the first round; P (whose output never changes) is
    /// refused there, so D (a direct dependent) and N (a nonlocal reader)
    /// requeue and degrade; D moves, which requeues P (it reads D), and P
    /// recovers with exactly its earlier output.
    fn recovery_scenario() -> Arc<FixtureScenario> {
        let read = |kind, target_unit| FixtureRead {
            kind,
            target_unit,
            absent_key: [0; 32],
        };
        Arc::new(FixtureScenario::new(vec![
            unit(0x70, "recover-z", 1, Vec::new(), Vec::new(), false),
            unit(
                0x71,
                "recover-provider",
                2,
                Vec::new(),
                vec![
                    read(FixtureReadKind::Unavailable, 1),
                    read(FixtureReadKind::Unavailable, 3),
                ],
                false,
            ),
            unit(0x72, "recover-dependent", 3, vec![2], Vec::new(), false),
            unit(
                0x73,
                "recover-reader",
                4,
                Vec::new(),
                vec![read(FixtureReadKind::Successful, 2)],
                false,
            ),
        ]))
    }

    #[test]
    fn a_refused_fixpoint_unit_that_recovers_with_the_same_output_requeues_its_readers() {
        let run = |refuse: bool| {
            let scenario = recovery_scenario();
            let store = open();
            let snapshot = fixture_snapshot(1);
            prepare_fixture_workspace(&store, &snapshot);
            let mut language = language(&scenario, Arc::new(NoFixtureHooks))
                .with_stable_answer(2)
                .with_fixpoint_rounds(8);
            if refuse {
                language = language.with_refusal_on_attempt(2, 2);
            }
            let report = store
                .reconcile_unit_summaries_batch(&snapshot, language, &CancellationToken::default())
                .unwrap();
            (
                report,
                canonical_workload(&store, &scenario, &snapshot, Vec::new()),
            )
        };
        let (_, baseline) = run(false);
        let (report, workload) = run(true);
        assert_eq!(report.failed.len(), 1, "one refusal row: {report:?}");
        assert!(report.fixpoint_rounds >= 3, "{report:?}");
        assert!(
            report.failed_unit_keys.is_empty(),
            "the recovered unit is no longer failed: {report:?}"
        );
        let provider =
            |workload: &crate::analyzer::store::batch_fixture_language::CanonicalWorkload| {
                workload
                    .unit("recover-provider")
                    .live
                    .as_ref()
                    .expect("the provider is live")
                    .interface_digest
                    .clone()
            };
        assert_eq!(provider(&workload), provider(&baseline), "same output");
        // Both readers re-derived after the recovery and see the provider.
        assert!(!degraded(&workload, "recover-dependent"));
        assert!(!degraded(&workload, "recover-reader"));
    }

    #[test]
    fn a_warm_wave_refusal_that_recovers_in_fixpoint_with_the_same_output_requeues_its_reader() {
        // X (a self-loop) changes in the second pass and queues its dependent P
        // for fixpoint round one. P is refused in its wave, so its reader R runs
        // with P unavailable; P then recovers with exactly its warm output.
        let scenario = Arc::new(FixtureScenario::new(vec![
            FixtureUnit {
                next_input: Some(9),
                ..unit(0x70, "warm-x", 1, vec![1], Vec::new(), true)
            },
            unit(0x71, "warm-provider", 2, vec![1], Vec::new(), false),
            unit(0x72, "warm-reader", 3, vec![2], Vec::new(), false),
        ]));
        let store = open();
        let first = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &first);
        store
            .reconcile_unit_summaries_batch(
                &first,
                language(&scenario, Arc::new(NoFixtureHooks)).with_stable_answer(2),
                &CancellationToken::default(),
            )
            .unwrap();
        let warm = canonical_workload(&store, &scenario, &first, Vec::new());
        let second = fixture_snapshot(2);
        prepare_fixture_workspace(&store, &second);
        let report = store
            .reconcile_unit_summaries_batch(
                &second,
                FixtureLanguage::new(
                    Arc::clone(&scenario),
                    1,
                    CancellationToken::default(),
                    Arc::new(NoFixtureHooks),
                )
                .with_stable_answer(2)
                .with_refusal_on_attempt(2, 1),
                &CancellationToken::default(),
            )
            .unwrap();
        assert_eq!(report.failed.len(), 1, "one refusal row: {report:?}");
        assert!(report.fixpoint_rounds >= 1, "{report:?}");
        assert!(report.failed_unit_keys.is_empty(), "{report:?}");
        let workload = canonical_workload(&store, &scenario, &second, Vec::new());
        let interface =
            |workload: &crate::analyzer::store::batch_fixture_language::CanonicalWorkload| {
                workload
                    .unit("warm-provider")
                    .live
                    .as_ref()
                    .expect("the provider is live")
                    .interface_digest
                    .clone()
            };
        assert_eq!(interface(&workload), interface(&warm), "same warm output");
        assert!(!degraded(&workload, "warm-reader"), "the reader re-derived");
    }

    #[test]
    fn staging_schedule_keys_costs_a_fixed_number_of_statements() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        let keyed_statements = |units: u8| {
            let conn = Connection::open_in_memory().unwrap();
            initialize_staging(&conn).unwrap();
            for id in 1..=i64::from(units) {
                conn.execute(
                    "INSERT INTO temp.unit_summary_work(unit_id) VALUES(?1)",
                    [id],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO temp.unit_summary_candidates(unit_id, unit_key, summary_id)
                     VALUES(?1, ?2, NULL)",
                    params![id, [id as u8; 32].as_slice()],
                )
                .unwrap();
            }
            let scenario = cycle_scenario(1);
            let language = language(&scenario, Arc::new(NoFixtureHooks));
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = Arc::clone(&count);
            let _listener = attach_listener(
                &conn,
                Arc::new(move |event| {
                    if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                        && sql.contains("unit_schedule_keys")
                    {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                }),
            );
            order_units(&conn, &language).unwrap();
            let keyed: i64 = conn
                .query_row("SELECT count(*) FROM temp.unit_schedule_keys", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(keyed, i64::from(units));
            count.load(Ordering::Relaxed)
        };
        let small = keyed_statements(4);
        assert_eq!(small, keyed_statements(64), "independent of the unit count");
        assert!(small <= 6, "{small} statements");
    }

    #[test]
    fn a_cancelled_window_releases_permits_charges_and_outputs() {
        let store = open();
        let scenario = Arc::new(FixtureScenario::new(
            (1..=4)
                .map(|seed| {
                    unit(
                        0x90 + seed,
                        "cancel-unit",
                        seed,
                        Vec::new(),
                        Vec::new(),
                        false,
                    )
                })
                .collect(),
        ));
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let pool = PermitPool::new(8);
        let token = CancellationToken::default();
        let charged = store.cache_budget.owner.accounted_bytes();
        let report = store
            .reconcile_unit_summaries_batch(
                &snapshot,
                FixtureLanguage::new(
                    Arc::clone(&scenario),
                    0,
                    token.clone(),
                    Arc::new(NoFixtureHooks),
                )
                .with_output_permits(Arc::clone(&pool))
                .with_cancel_on_unit(2),
                &token,
            )
            .unwrap();
        assert!(report.cancelled, "{report:?}");
        assert_eq!(
            pool.available(),
            pool.capacity(),
            "held outputs were dropped"
        );
        assert_eq!(store.cache_budget.owner.accounted_bytes(), charged);
        let permits = store
            .acquire_worker_reader_permits(store.readers.capacity)
            .unwrap();
        assert_eq!(
            permits.len(),
            store.readers.capacity,
            "reader permits returned"
        );
    }

    #[test]
    fn the_guarded_entry_runs_under_the_callers_lease_and_request_budget() {
        let store = open();
        let scenario = cycle_scenario(1);
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let token = CancellationToken::default();
        // The caller holds the summary-pass lease the way Rust's outer pass does.
        let guard = Arc::new(
            store
                .summary_pass_gate
                .acquire(&token)
                .unwrap()
                .expect("an idle gate is acquired"),
        );
        let fence = store.capture_batch_fence(&snapshot, None).unwrap();
        let request = store
            .cache_budget
            .for_rust_request_with_memory(store.retention_budget(), Arc::default());
        let language = Arc::new(language(&scenario, Arc::new(NoFixtureHooks)));
        let report = store
            .reconcile_unit_summaries_batch_guarded(
                &snapshot,
                fence,
                Arc::clone(&guard),
                request.clone(),
                Arc::clone(&language),
                &token,
            )
            .unwrap();
        assert!(
            report.failed.is_empty() && report.derived >= 2,
            "{report:?}"
        );
        let contexts = language.product_contexts();
        assert!(!contexts.is_empty(), "workers carried a product context");
        for (memory, _) in &contexts {
            assert!(Arc::ptr_eq(memory, &request.rust_staged_memory));
            assert!(!Arc::ptr_eq(memory, &store.cache_budget.rust_staged_memory));
        }
        // The caller owns the staging cleanup and the lease.
        store
            .execute_selection_publication({
                let language = Arc::clone(&language);
                move |conn| clear_pass(conn, &*language)
            })
            .unwrap();
        drop(guard);
    }

    #[test]
    fn a_dependency_live_override_decides_what_a_direct_dependent_sees() {
        let scenario = Arc::new(FixtureScenario::new(vec![
            unit(0x71, "dep-provider", 1, Vec::new(), Vec::new(), false),
            unit(0x72, "dep-consumer", 2, vec![1], Vec::new(), false),
        ]));
        let degraded = |hidden: bool| {
            let store = open();
            let snapshot = fixture_snapshot(1);
            prepare_fixture_workspace(&store, &snapshot);
            let mut language = language(&scenario, Arc::new(NoFixtureHooks));
            if hidden {
                language = language.with_dependency_live([0x71; 32], None);
            }
            store
                .reconcile_unit_summaries_batch(&snapshot, language, &CancellationToken::default())
                .unwrap();
            let workload = canonical_workload(&store, &scenario, &snapshot, Vec::new());
            assert!(workload.unit("dep-provider").live.is_some());
            workload
                .unit("dep-consumer")
                .answer
                .clone()
                .unwrap()
                .degraded
        };
        assert!(!degraded(false));
        assert!(
            degraded(true),
            "a provider hidden by dependency_live_summary is unavailable to its dependent"
        );
    }

    #[test]
    fn an_unavailable_slot_never_falls_back_to_an_older_live_summary() {
        let conn = Connection::open_in_memory().unwrap();
        initialize_staging(&conn).unwrap();
        let snapshot = fixture_snapshot(1);
        let key = [0x33_u8; 32];
        let interface = vec![9_u8; 32];
        let scenario = cycle_scenario(1);
        // `live_summary` knows no such unit: only the dependency predicate answers.
        let language = |answer| {
            language(&scenario, Arc::new(NoFixtureHooks))
                .with_dependency_live(key, Some((7, answer)))
        };
        let slot = |language: &FixtureLanguage| {
            settled_slot_summary(&conn, &snapshot, language, "epoch", &key).unwrap()
        };
        conn.execute(
            "INSERT INTO temp.unit_summary_order(ordinal,unit_id) VALUES(1,1)",
            [],
        )
        .unwrap();
        assert!(slot(&language(interface.clone())).is_none(), "unsettled");
        let settle = |summary: i64| {
            conn.prepare_cached(SETTLE_UNIT_SQL)
                .unwrap()
                .execute(params![1, key.as_slice(), summary])
                .unwrap();
        };
        settle(7);
        assert_eq!(
            slot(&language(interface.clone())),
            Some((7, interface.clone())),
            "the dependency predicate, not live_summary, answers"
        );
        settle(8);
        assert!(
            slot(&language(interface.clone())).is_none(),
            "a slot publishing another summary is unavailable"
        );
        settle(7);
        conn.execute(
            "UPDATE temp.unit_summary_order SET publication_available=0 WHERE unit_id=1",
            [],
        )
        .unwrap();
        assert!(
            slot(&language(interface)).is_none(),
            "an unavailable slot reports unavailable"
        );
    }

    #[test]
    fn a_snapshot_reader_carries_the_product_context_and_topology_reads() {
        use crate::analyzer::store::rust_crates::derivation::{TopologyAvailability, TopologyRead};
        let store = open();
        let conn = Connection::open_in_memory().unwrap();
        let snapshot = fixture_snapshot(1);
        let scenario = cycle_scenario(1);
        let language = language(&scenario, Arc::new(NoFixtureHooks));
        let view = PreWaveView::default();
        let token = CancellationToken::default();
        let read = TopologyRead {
            unit_key: [1; 32],
            selected: None,
            summary: None,
            availability: TopologyAvailability::Absent,
            kind: ReadKind::Absence,
        };
        let mut reader =
            SnapshotForeignReader::new(&conn, &snapshot, &language, "epoch", &view, 1, &[])
                .with_product_context(store.cache_budget.clone(), token)
                .with_topology_reads(vec![read]);
        let (budget, _) = reader.product_context().expect("product context");
        assert!(Arc::ptr_eq(
            &budget.rust_staged_memory,
            &store.cache_budget.rust_staged_memory
        ));
        assert_eq!(
            reader.take_topology_reads().map(|reads| reads.len()),
            Some(1)
        );
        assert!(reader.take_topology_reads().is_none());
    }
}

#[cfg(test)]
mod worker_uri_tests {
    use super::readonly_sqlite_uri;
    use rusqlite::{Connection, OpenFlags};

    #[test]
    fn readonly_worker_uri_preserves_special_paths() {
        let directory = tempfile::tempdir().unwrap();
        let main = directory.path().join("main #% file.sqlite");
        let stage = directory.path().join("stage #% file.sqlite");
        // `?` is forbidden in a Win32 file name, so prove its URI escaping
        // without materializing it.
        let escaped = readonly_sqlite_uri(&directory.path().join("probe ?#% file.sqlite")).unwrap();
        assert!(
            escaped.contains("%20")
                && escaped.contains("%3F")
                && escaped.contains("%23")
                && escaped.contains("%25"),
            "{escaped}"
        );
        for path in [&main, &stage] {
            Connection::open(path)
                .unwrap()
                .execute_batch("CREATE TABLE data(value INTEGER); INSERT INTO data VALUES(7);")
                .unwrap();
        }
        let conn = Connection::open_with_flags(
            readonly_sqlite_uri(&main).unwrap(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )
        .unwrap();
        assert!(conn.is_readonly("main").unwrap());
        conn.execute(
            "ATTACH DATABASE ?1 AS rust_summary_staging",
            [readonly_sqlite_uri(&stage).unwrap()],
        )
        .unwrap();
        assert!(conn.is_readonly("rust_summary_staging").unwrap());
        assert_eq!(
            conn.prepare_cached("SELECT value FROM rust_summary_staging.data")
                .unwrap()
                .query_row([], |row| row.get::<_, i64>(0))
                .unwrap(),
            7
        );
        assert!(
            conn.execute("INSERT INTO rust_summary_staging.data VALUES(8)", [])
                .is_err()
        );
        conn.flush_prepared_statement_cache();
        conn.execute_batch("DETACH DATABASE rust_summary_staging")
            .unwrap();
    }
}
