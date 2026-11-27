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
        .live_summary(conn, snapshot, producer_epoch, unit_key)?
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
        }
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
        let consumed = self.fetch(unit_key)?;
        self.note(unit_key, kind);
        Ok(consumed)
    }

    /// The first half of [`Self::consume`], for a read whose kind depends on what
    /// the unit's rows say: the live summary id of `unit_key`, or `None` when it
    /// is unavailable. The caller must [`Self::note`] the read before it returns.
    pub fn fetch(&mut self, unit_key: [u8; 32]) -> Result<Option<i64>> {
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
        let consumed = *self
            .memo
            .get(&unit_key)
            .expect("a unit is fetched before its read is noted");
        if !self.direct.contains(&unit_key) {
            let (summary_id, interface_digest) = match consumed {
                Some((summary_id, interface_digest)) => (Some(summary_id), interface_digest),
                // A unit with no live summary is recorded as absent, which stays
                // valid while it does; one that exists but had not settled gets
                // the unavailable marker, which never validates again.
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
        self.reads
            .record(unit_key, interface_digest, summary_id, kind);
    }

    /// The recorded set so far, in unit key order.
    pub fn consumed(&self) -> Vec<ConsumedUnit> {
        self.reads.sorted()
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
    /// Language output read by dependents, including any dependency-visible
    /// provenance relations; `None` keeps the encoding.
    pub public_surface_digest: Option<[u8; 32]>,
}

/// The two persisted scalar products of one publication.
#[doc(hidden)]
pub struct PublicationDigests {
    pub output: [u8; 32],
    pub interface: [u8; 32],
}

pub(super) fn finish_output_digest(
    mut hash: CanonicalHasher,
    supplement: Option<[u8; 32]>,
) -> [u8; 32] {
    if let Some(supplement) = supplement {
        hash.field("language-child-rows:v1", &supplement);
    }
    hash.finish()
}

/// Whether the selected summary inputs are ready for staging.
#[doc(hidden)]
pub enum UnitSummaryDiscovery {
    Ready,
    Required,
}

/// What a language supplies. Every method runs on the store's writer
/// connection, inside one reconcile.
#[doc(hidden)]
pub trait UnitSummaryLanguage {
    fn lang(&self) -> &'static str;
    fn unit_kind(&self) -> &'static str;
    fn derivation_identity(&self) -> [u8; 32];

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
    fn write_language_rows(
        &self,
        _conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        _unit: &UnitInputs,
        _dependencies: &[ConsumedDependency],
        _summary_id: i64,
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

/// What one reconcile pass did, for profiling and for the caller to report.
#[derive(Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct UnitSummaryReconciliation {
    pub units: usize,
    /// Distinct units admitted to inputs/validation, including fixpoint visits.
    pub admitted: usize,
    pub(crate) admitted_units: std::collections::HashSet<i64>,
    pub(crate) rust_carried_proof_owners: std::collections::BTreeSet<[u8; 32]>,
    pub(crate) rust_topology_reuse_owners: std::collections::BTreeSet<[u8; 32]>,
    pub(crate) rust_produced_owners: std::collections::BTreeSet<[u8; 32]>,
    /// Units whose live version row already pointed at the digest's summary.
    pub unchanged: usize,
    /// Units rebound to an existing summary, without derivation.
    pub rebound_count: usize,
    /// The pass's net effect on live units, as (language, unit key): for each
    /// unit the pass published or closed, its live output before the pass
    /// compared with its live output after it, so a unit that a fixpoint round
    /// republished several times, or published back to its original output,
    /// is reported once or not at all. Units the pass left alone cost nothing.
    /// Units live both before and after the pass whose output digest differs.
    pub output_changed: Vec<(String, [u8; 32])>,
    /// Units live after the pass and not before it.
    pub added: Vec<(String, [u8; 32])>,
    /// Units live before the pass and not after it.
    pub closed: Vec<(String, [u8; 32])>,
    /// The live output before the pass of every unit the pass published or
    /// closed, by unit key, until the pass classifies them.
    pub(crate) touched: std::collections::HashMap<[u8; 32], Option<Vec<u8>>>,
    /// Interface before the first publication, for Rust topology propagation.
    pub(crate) interface_touched: std::collections::HashMap<[u8; 32], Option<Vec<u8>>>,
    pub derived: usize,
    /// Rows written by derived units (header, children and version rows).
    pub rows_written: usize,
    /// Output digest changes among derived units that already had a live summary.
    pub output_changes: usize,
    pub closed_versions: usize,
    /// Fixpoint rounds that derived units again, and the units the round limit
    /// stranded: those still queued after the last round and every unit that
    /// consumes one, transitively. They are unsettled, so their version rows are
    /// closed with the pass and readers see them as unavailable, and each is also
    /// listed in `failed`. Zero when the pass settled.
    pub fixpoint_rounds: usize,
    pub fixpoint_unsettled: usize,
    /// Units whose summary a fixpoint round replaced or rebound.
    pub rederived: usize,
    /// Units whose derivation failed and so publish nothing, with the error.
    pub failed: Vec<(String, String)>,
    pub cancelled: bool,
    /// Wall time of the whole pass: the time the writer job holds the writer.
    pub elapsed: Duration,
    /// Time inside unit transactions, in total and for the longest one: the
    /// time another process's writer can be held off.
    pub transaction_total: Duration,
    pub transaction_max: Duration,
    /// The most rows one derived unit wrote.
    pub max_unit_rows: usize,
    /// Statements the writer connection ran for the pass and for the busiest
    /// unit. Counted only when the store carries a statement counter, which is
    /// test and measurement builds; zero otherwise.
    pub statements: usize,
    pub max_unit_statements: usize,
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
/// `GO_LIVE_SUMMARY_SQL`, which adds the profile read.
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

/// Revoke placement coverage while the summaries' original members and
/// selection intervals are still available to the repair.
pub(super) fn withdraw_versions_of_replaced_blob(
    conn: &Connection,
    oid: &str,
    lang: &str,
    variant: super::ParseVariant,
) -> Result<()> {
    if lang == "rust" {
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
    super::sealed_families::prepare_cached(conn, WITHDRAW_VERSIONS_OF_REPLACED_BLOB_SQL)?
        .execute(params![oid, lang, variant])?;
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
       AND (candidate.lang<>'rust' OR EXISTS(SELECT 1 FROM rust_resolution_unit_summary_walk_state WHERE summary_id=candidate.summary_id))
       AND candidate.member_count = (SELECT count(*) FROM resolution_unit_summary_members WHERE summary_id = candidate.summary_id)
       AND candidate.export_count = (SELECT count(*) FROM resolution_unit_summary_exports WHERE summary_id = candidate.summary_id)
       AND candidate.import_count = (SELECT count(*) FROM resolution_unit_summary_imports WHERE summary_id = candidate.summary_id)
       AND candidate.consumed_count IS NOT NULL
       AND candidate.consumed_count = (SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE summary_id = candidate.summary_id)"
    };
}

pub(crate) use summary_intact;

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
/// matches a proved absence. The caller must establish selection coverage.
macro_rules! consumed_units_current {
    ($summary:literal, $provider:expr, $matching_provider:expr) => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM resolution_unit_summary_consumed_units AS consumed
       WHERE consumed.summary_id = ",
            $summary,
            "
         AND NOT CASE WHEN consumed.consumed_interface_digest = zeroblob(32)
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
/// been checked against this revision's inputs. A unit recorded absent
/// (`ABSENT_DIGEST`, it had no live summary) is current while it still has none,
/// and stale once it has one, settled or not: its appearance is the change. A
/// unit recorded unavailable (it existed, unsettled) never validates: it is
/// settled by the time of a reuse and its real output must be read. One
/// statement, one probe per recorded unit.
pub(super) const CONSUMED_UNITS_CURRENT_SQL: &str = settled_consumed_units_current_sql!("?4");

/// Recorded dependency outputs before the ordered pass, for a candidate summary
/// `candidate.summary_id`. It accepts what the per-unit path accepts, minus the
/// "settled in this pass" test, which cannot hold before the pass runs. A
/// workspace or consumed unit must be staged in this pass (an open version of a
/// unit with no selected inputs now is not a live output), and a staged unit's
/// later output change invalidates this unit through this pass's edges and
/// replayed reads. An `external` or `standard` dependency records the provider's
/// digest, which the language hook compares against the current provider
/// (`$provider_current`, over `dependency`).
macro_rules! bulk_dependencies_current_sql {
    ($provider_current:literal) => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM resolution_unit_summary_dependencies dependency
       WHERE dependency.summary_id=candidate.summary_id AND NOT CASE dependency.boundary
         WHEN 'workspace' THEN EXISTS (SELECT 1 FROM temp.unit_summary_candidates staged
                WHERE staged.unit_key=dependency.dependency_unit_key)
           AND EXISTS (",
            $crate::analyzer::store::unit_summaries::live_summary_select!(
                "?8",
                "dependency.dependency_unit_key"
            ),
            " AND summaries.interface_digest=dependency.consumed_interface_digest)
         ELSE ",
            $provider_current,
            " END)
     AND NOT EXISTS (SELECT 1 FROM resolution_unit_summary_consumed_units consumed
       WHERE consumed.summary_id=candidate.summary_id AND NOT CASE
         WHEN consumed.consumed_interface_digest=zeroblob(32) THEN NOT EXISTS (",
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
     RETURNING unit_key, summary_id";
pub(crate) const CLOSE_UNSETTLED_SQL: &str =
    "UPDATE resolution_unit_summary_versions INDEXED BY resolution_unit_summary_versions_open
       SET valid_until = ?4
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
       AND profile_digest = ?5 AND valid_until IS NULL AND valid_from < ?4
       AND NOT EXISTS (SELECT 1 FROM temp.unit_summary_order AS settled
                       WHERE settled.unit_key = resolution_unit_summary_versions.unit_key)
     RETURNING unit_key, summary_id";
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
CREATE TEMP TABLE IF NOT EXISTS unit_summary_order(
  ordinal INTEGER PRIMARY KEY,
  unit_id INTEGER NOT NULL UNIQUE,
  unit_key BLOB UNIQUE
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
fn order_units(conn: &Connection) -> Result<()> {
    conn.execute_batch(super::unit_schedule::SCHEMA_SQL)?;
    execute_timed(
        conn,
        "unit_summaries.order_units.clear",
        &super::unit_schedule::CLEAR,
    )?;
    conn.execute_batch("INSERT INTO temp.unit_schedule_units SELECT unit_id FROM temp.unit_summary_work;
        INSERT INTO temp.unit_schedule_edges SELECT unit_id,dependency_unit_id,orders FROM temp.unit_summary_edges;")?;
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
// dependency has settled, and so is every unit that consumes a unit whose output
// moved in the previous round. Bounded by FIXPOINT_ROUNDS.
const SEED_FIXPOINT_SQL: &str = "INSERT OR IGNORE INTO temp.unit_summary_fixpoint(round, unit_id)
     SELECT DISTINCT 1, reads.unit_id FROM temp.unit_summary_reads AS reads
     JOIN temp.unit_summary_order AS settled ON settled.unit_key = reads.read_unit_key
     WHERE reads.unavailable = 1";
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
const COUNT_FIXPOINT_UNITS_SQL: &str =
    "SELECT count(*) FROM temp.unit_summary_fixpoint WHERE round = ?1";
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
const FIXPOINT_ROUNDS: i64 = 4;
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
const SETTLE_UNIT_SQL: &str = "UPDATE temp.unit_summary_order SET unit_key = ?2 WHERE unit_id = ?1";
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
        // Never unlink it: every process must keep locking the same inode.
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
            if unchanged.is_some() {
                conn.prepare_cached(SETTLE_UNIT_SQL)?.execute(params![
                    unit_id,
                    key.expect("a certified candidate has a key")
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
    _guard: Arc<SummaryPassGuard>,
    publication_generation: u64,
    pub(super) topology_reads: std::collections::BTreeMap<[u8; 32], RustTopologyWitness>,
    pub(super) needs_topology: std::collections::BTreeSet<[u8; 32]>,
    pub(super) producer_epoch: Option<String>,
    // Only a failed staged hit forces the next turn past the legacy proof
    // lookup. Ordinary M5 summary repair may still reuse its verified topology.
    pub(super) s1_replay_refusals: std::collections::BTreeSet<[u8; 32]>,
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
        conn.execute(SEED_FIXPOINT_SQL, [])?;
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
    ) -> Result<()> {
        if self.producer_epoch.is_none() {
            return Err(StoreError::corrupt(format!(
                "{} has a staged unit but no resolution producer epoch",
                language.lang()
            )));
        }
        let before = statements.count();
        publish_unit(
            conn,
            &mut self.context(snapshot, language, cancellation),
            unit_id,
        )?;
        self.report.max_unit_statements = self
            .report
            .max_unit_statements
            .max(statements.count() - before);
        Ok(())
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
    ) -> Result<()> {
        let before = statements.count();
        publish_unit_with_expected_reuse(
            conn,
            &mut self.context(snapshot, language, cancellation),
            unit_id,
            Some(hit),
        )?;
        self.report.max_unit_statements = self
            .report
            .max_unit_statements
            .max(statements.count() - before);
        Ok(())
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
        order_units(conn)?;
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
        witness_budget: None,
        topology_reads: Default::default(),
        needs_topology: Default::default(),
        s1_replay_refusals: Default::default(),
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
    state.fence.require_current(conn, snapshot)?;
    state.invalidate_carried_certificates();
    let UnitSummaryPassState {
        fence,
        producer_epoch,
        witness_budget,
        report,
        topology_reads,
        needs_topology,
        ..
    } = state;
    if report.units > 0 {
        let producer_epoch = producer_epoch
            .as_deref()
            .expect("staged units require an epoch");
        if !report.cancelled {
            conn.execute(SEED_FIXPOINT_SQL, [])?;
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
                },
                statements,
            )?;
        }
    }
    if language.lang() == "rust" {
        report.note_rust_witness_handoffs();
        report.rust_carried_proof_owners.clear();
        report.rust_topology_reuse_owners.clear();
        report.rust_produced_owners.clear();
    }
    Ok(())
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
    let report = &mut state.report;
    if !language.retire_unsettled_on_cancel() && (report.cancelled || cancellation.is_cancelled()) {
        report.cancelled = true;
        return Ok(std::mem::take(report));
    }
    if !state.needs_topology.is_empty() && !report.cancelled {
        return Ok(std::mem::take(report));
    }
    if !close_unsettled(conn, snapshot, state.fence, language, cancellation, report)? {
        report.cancelled = true;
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
    Ok(report)
}

impl UnitSummaryReconciliation {
    fn note_rust_witness_handoffs(&self) {
        let summary: Vec<_> = self
            .rust_carried_proof_owners
            .intersection(&self.rust_produced_owners)
            .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
            .collect();
        let topology: Vec<_> = self
            .rust_topology_reuse_owners
            .intersection(&self.rust_produced_owners)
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
    for round in 1..=rounds {
        let queued: usize = conn
            .prepare_cached(COUNT_FIXPOINT_UNITS_SQL)?
            .query_row([round], |row| row.get(0))?;
        if queued == 0 {
            return Ok(());
        }
        pass.report.fixpoint_rounds = round as usize;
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
            if pass.report.cancelled {
                return Ok(());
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
    }
    if !pass.needs_topology.is_empty() {
        return Ok(());
    }
    // The round limit stopped the fixpoint with units still queued: their
    // summaries describe inputs that have since moved. Present none of them, nor
    // anything derived from one, as current: unsettle them, so the end of the pass
    // closes their version rows and a reader finds no live summary, and report
    // each as failed.
    let stranded = conn
        .prepare_cached(STRANDED_UNITS_SQL)?
        .query_map([rounds + 1], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for (unit_id, unit_key) in &stranded {
        let unit_key: [u8; 32] = digest_from_row(unit_key.clone())?;
        conn.prepare_cached(UNSETTLE_UNIT_SQL)?.execute([unit_id])?;
        pass.report.failed.push((
            format!(
                "{} unit {}",
                pass.language.lang(),
                lower_hex_string(&unit_key)
            ),
            format!(
                "the fixpoint did not settle within {rounds} rounds; \
                 its summary is withdrawn until the next reconciliation"
            ),
        ));
    }
    pass.report.fixpoint_unsettled = stranded.len();
    Ok(())
}

/// What publishing one unit did to its version row.
#[doc(hidden)]
pub struct Published {
    /// The unit's summary was replaced or rebound.
    republished: bool,
    /// A summary appeared or its output changed, so its consumers are stale.
    output_moved: bool,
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
    publish_unit_with_expected_reuse(conn, pass, unit_id, None)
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

fn publish_unit_with_expected_reuse(
    conn: &mut Connection,
    pass: &mut UnitSummaryPass<'_>,
    unit_id: i64,
    expected: Option<super::rust_crates::S1InteriorIdentity>,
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
    } = pass;
    let snapshot = *snapshot;
    let language = *language;
    let producer_epoch = *producer_epoch;
    let cancellation = *cancellation;
    let report = &mut **report;
    let nothing = Published {
        republished: false,
        output_moved: false,
    };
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
            "SELECT crate_key FROM temp.rust_unit_summary_units WHERE unit_id=?1 AND topology_id IS NOT NULL",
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
            return Ok(nothing);
        }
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
            return Ok(nothing);
        }
    }
    let defer_cpu = crate::profiling::enabled().then(crate::profiling::thread_cpu_time);
    let mut witness = expected
        .as_ref()
        .and_then(|hit| topology_reads.remove(&hit.unit()));
    let timing = crate::profiling::scope("unit_summaries.publish_unit.inputs");
    let selected_inputs = if reuse_retained_inputs {
        super::rust_unit_summaries::retained_reuse_inputs(conn, snapshot, unit_id)
    } else {
        language.inputs(conn, snapshot, unit_id)
    };
    let mut unit = match (selected_inputs, expected.as_ref()) {
        (Ok(unit), _) => unit,
        (Err(error), Some(hit)) if error.is_missing_required_source_facts() => {
            refuse_s1_reuse(conn, *witness_budget, needs_topology, unit_id, hit.unit())?;
            return Ok(nothing);
        }
        (Err(error), _) if reuse_retained_inputs && error.is_stale_resolution() => {
            let key = staged_owner.expect("only a Rust owner reuses retained inputs");
            topology_reads.remove(&key);
            defer_rust_summary_products(conn, needs_topology, unit_id, key)?;
            return Ok(nothing);
        }
        (Err(error), _) => {
            report.failed.push((
                format!("{} unit {unit_id}", language.lang()),
                error.to_string(),
            ));
            return Ok(nothing);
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
        return Ok(nothing);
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
    let inputs = member_inputs(conn, language, &unit)?;
    let lookup = lookup_digest(
        language,
        snapshot,
        producer_epoch,
        &unit,
        &inputs,
        &dependencies,
    )?;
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
                        staging: None,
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
    if expected.is_some() && attested.is_none() {
        // The topology proof still supports the ordinary legacy summary turn.
        invalidate_scheduled_unit(conn, unit_id)?;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(budget) = witness_budget {
            budget.rust_s1_events.lock().unwrap().push(
                super::rust_crates::S1Event::LegacyTopologyVerified(unit.unit_key),
            );
        }
    }
    let mut refused_hit = attested
        .is_some_and(|hit| topology_witness.is_none() || !hit.matches_context(selected_context));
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
             WHERE unit_id=?1 AND crate_key=?2 AND topology_id IS NOT NULL)",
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
        return Ok(nothing);
    }

    #[cfg(test)]
    if language.uses_rust_feature_roster() {
        use super::workspace_inputs::projection_incarnation_tests::{
            PublicationBoundary, before_crate_publication,
        };
        before_crate_publication(PublicationBoundary::SummaryInputs);
    }
    let mut output_moved = false;
    let publication = if let (Some(reusable), Some((open_summary, opened))) = (reusable, open)
        && reusable == open_summary
    {
        let repair_attachment = language.lang() == "rust"
            && super::rust_unit_summaries::detached_language_version_needs_repair(
                conn,
                snapshot,
                &unit.unit_key,
                opened,
                reusable,
            )?;
        if repair_attachment || frontier_context_to_note.is_some() {
            let _timing = crate::profiling::scope("unit_summaries.publish_unit.attest_unchanged");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            fence.require_current(&tx, snapshot)?;
            if repair_attachment {
                #[cfg(any(test, debug_assertions, feature = "test-support"))]
                let _owner = super::sealed_families::Scope::new(
                    &tx,
                    super::sealed_families::Owner::UnitSummary,
                );
                language.write_language_version(&tx, snapshot, &unit, reusable)?;
            }
            if let Some((content, context)) = &frontier_context_to_note {
                super::rust_frontier_evidence::attest(
                    &tx,
                    snapshot,
                    &unit.unit_key,
                    content,
                    context,
                    reusable,
                )?;
            }
            tx.commit()?;
        }
        UnitPublication::Unchanged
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        fence.require_current(&tx, snapshot)?;
        let mut rows_written = 0;
        let (summary_id, derived_interface) = match reusable {
            Some(summary_id) => (summary_id, None),
            None => {
                let mut reader = ForeignReader::new(
                    &tx,
                    snapshot,
                    language,
                    producer_epoch,
                    unit_id,
                    &dependencies,
                );
                reader.topology_reads = topology_witness;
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
                    language.derive(
                        &tx,
                        snapshot,
                        &unit,
                        &dependencies,
                        producer_epoch,
                        &mut reader,
                    )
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
                    Err(error) => {
                        report.failed.push((unit.label.clone(), error.to_string()));
                        return Ok(nothing);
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
                for member in &unit.members {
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
                drop(timing);
                let timing = crate::profiling::scope("unit_summaries.publish_unit.write_summary");
                let output_digest = output_digest(&unit, &dependencies, &outputs);
                // The identity covers what the derivation and the language rows
                // read, so it is known only when the rows are written.
                let written = write_summary(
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
                )?;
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
            let _timing = crate::profiling::scope("unit_summaries.publish_unit.attest");
            super::rust_frontier_evidence::attest(
                &tx,
                snapshot,
                &unit.unit_key,
                content,
                context,
                summary_id,
            )?;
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
        match derived_interface {
            Some(interface_digest) => UnitPublication::Derived {
                rows_written,
                output_changed: previous_interface
                    .is_some_and(|previous| previous.as_slice() != interface_digest.as_slice()),
            },
            None => UnitPublication::Rebound { rows_written },
        }
    };
    let timing = crate::profiling::scope("unit_summaries.publish_unit.settle");
    conn.prepare_cached(SETTLE_UNIT_SQL)?
        .execute(params![unit_id, unit.unit_key.as_slice()])?;
    drop(timing);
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
    if let (Some(budget), Some((content_key, context))) = (witness_budget, frontier_context_to_note)
    {
        // Cache attestation follows successful replay/publication. A failed
        // attempt must not certify its context for the next request.
        budget.note_rust_content_frontier_context(snapshot, &unit.unit_key, &content_key, context);
    }
    Ok(Published {
        republished: !matches!(publication, UnitPublication::Unchanged),
        output_moved,
    })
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

fn end_open_version(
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
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        closed_versions += ended.len();
        for (key, summary_id) in ended {
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| StoreError::corrupt("invalid unit key"))?;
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

fn unavailable_digest(unit_key: &[u8; 32]) -> [u8; 32] {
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
        None => MemberInput::NoFactsOid(blob_oid.to_owned()),
    })
}

/// Read the current list without publishing a missing set; missing admitted sets fail closed.
pub(crate) fn member_input_selected(
    conn: &Connection,
    language: &str,
    blob_id: i64,
    blob_oid: &str,
) -> Result<Option<MemberInput>> {
    use super::surface_relations::{
        GO_RELATIONS, PYTHON_RELATIONS, RUST_RELATIONS, list_digest, member_has_admitted_facts,
    };
    let relations = match language {
        "go" => GO_RELATIONS,
        "python" => PYTHON_RELATIONS,
        "rust" => RUST_RELATIONS,
        _ => unreachable!("only converted unit languages read surface inputs"),
    };
    let fingerprint = conn
        .query_row(
            "SELECT fingerprint FROM surface_sets WHERE blob_id=?1 AND list_digest=?2",
            params![blob_id, list_digest(relations)],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    if let Some(fingerprint) = fingerprint {
        return Ok(Some(MemberInput::Surface(digest_from_row(fingerprint)?)));
    }
    Ok((!member_has_admitted_facts(conn, blob_id)?)
        .then(|| MemberInput::NoFactsOid(blob_oid.to_owned())))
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
    let fingerprint = conn
        .query_row(
            "SELECT fingerprint FROM surface_sets WHERE blob_id=?1 AND list_digest=?2",
            params![blob_id, list_digest(relations)],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    if let Some(fingerprint) = fingerprint {
        return Ok(Some(digest_from_row(fingerprint)?));
    }
    let tx = conn.unchecked_transaction()?;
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
) -> Result<Vec<MemberInput>> {
    if !matches!(language.lang(), "go" | "python") {
        return Ok(Vec::new());
    }
    unit.members
        .iter()
        .map(|member| {
            member_input_for_derivation(conn, language.lang(), member.blob_id, &member.blob_oid)
        })
        .collect()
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
) -> Result<Attempt> {
    let _owner = super::sealed_families::Scope::new(tx, super::sealed_families::Owner::UnitSummary);
    let summary_id = match replace {
        Some(summary_id) => {
            tx.execute(
                "UPDATE resolution_unit_summaries SET publication_state = 'building',
                        output_digest = NULL, member_count = 0, export_count = 0, import_count = 0
                 WHERE summary_id = ?1",
                [summary_id],
            )?;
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
    *rows_written +=
        language.write_language_rows(tx, snapshot, unit, dependencies, summary_id, reader)?;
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
    let consumed = reader.consumed();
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
                public_surface_digest: Some([surface; 32]),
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
                exports: vec![],
                imports: vec![],
                gaps: vec![],
                complete: true,
                // A unit that read an unavailable unit publishes a different surface.
                public_surface_digest: Some([if degraded { 0xEE } else { this.surface }; 32]),
            })
        }
        fn write_language_rows(
            &self,
            _: &Connection,
            _: &WorkspaceSnapshotId,
            unit: &UnitInputs,
            _: &[ConsumedDependency],
            _: i64,
            reader: &mut ForeignReader<'_>,
        ) -> Result<usize> {
            let this = self.0.lock().unwrap()[unit.unit_id as usize - 1].clone();
            for key in &this.write_peeks {
                reader.consume(*key, ReadKind::Absence)?;
            }
            Ok(0)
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
                    &mut reader, outputs, &[0; 32], rows_written, None,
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
    #[hardwon("#14092: a summary with lost consumed rows was reused unverified")]
    fn populated_non_rust_upgrade_refuses_unknown_consumed_counts() {
        for lang in ["go", "python"] {
            let directory = tempfile::tempdir().unwrap();
            let database = directory.path().join("cache.sqlite3");
            let store = AnalyzerStore::open_persistent(&database).unwrap();
            let mut consumer = producer(2, 1);
            consumer.consumes = vec![1];
            let mut fixture = Fixture::new(vec![producer(1, 1), consumer]);
            fixture.2 = lang;
            store.conn.execute(move |conn| {
                conn.execute(
                    "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES(?1,'fixture')",
                    [lang],
                ).unwrap();
            });
            let reconcile = |store: &AnalyzerStore, revision| {
                let mut selected = snapshot(revision);
                selected.lang = lang.into();
                super::super::workspace_inputs::projection_incarnation_tests::ensure_fixture_revision(store, &selected);
                store
                    .reconcile_unit_summaries(
                        &selected,
                        fixture.clone(),
                        &CancellationToken::default(),
                    )
                    .unwrap()
            };
            assert_eq!(reconcile(&store, 1).derived, 2);
            let before = [live_id(&store, 1), live_id(&store, 2)];
            let identities = store.conn.execute(move |conn| {
                before.map(|id| conn.query_row(
                    "SELECT summary_digest,output_digest,interface_digest FROM resolution_unit_summaries WHERE summary_id=?1",
                    [id], |row| Ok((row.get::<_,Vec<u8>>(0)?,row.get::<_,Vec<u8>>(1)?,row.get::<_,Vec<u8>>(2)?)),
                ).unwrap())
            });
            drop(store);
            let mut conn = Connection::open(&database).unwrap();
            let previous = brokk_bifrost_core::cache_db::test_pre_reloadable_frontier_evidence_migration_version();
            brokk_bifrost_core::cache_db::test_rewind_schema_to_migration(&mut conn, previous);
            brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
            let unknown: usize = conn
                .query_row(
                    "SELECT count(*) FROM resolution_unit_summaries WHERE consumed_count IS NULL",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(unknown, 2, "upgrade must not invent a consumed count");
            let sql = concat!(
                "SELECT count(*) FROM resolution_unit_summaries candidate WHERE ",
                summary_intact!()
            );
            assert_eq!(
                conn.query_row(sql, [], |row| row.get::<_, usize>(0))
                    .unwrap(),
                0
            );
            drop(conn);
            let store = AnalyzerStore::open_persistent(&database).unwrap();
            let upgraded = reconcile(&store, 2);
            assert_eq!(
                upgraded.derived, 2,
                "{lang}: unknown requires full derive: {upgraded:?}"
            );
            let after = [live_id(&store, 1), live_id(&store, 2)];
            store.conn.execute(move |conn| {
                let actual = after.map(|id| conn.query_row(
                    "SELECT summary_digest,output_digest,interface_digest FROM resolution_unit_summaries WHERE summary_id=?1",
                    [id], |row| Ok((row.get::<_,Vec<u8>>(0)?,row.get::<_,Vec<u8>>(1)?,row.get::<_,Vec<u8>>(2)?)),
                ).unwrap());
                assert_eq!(actual, identities, "upgrade changes no identity or logical output");
                let counts: Vec<(i64,i64)> = conn.prepare(
                    "SELECT consumed_count,(SELECT count(*) FROM resolution_unit_summary_consumed_units consumed
                      WHERE consumed.summary_id=candidate.summary_id) FROM resolution_unit_summaries candidate",
                ).unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?))).unwrap()
                    .collect::<rusqlite::Result<_>>().unwrap();
                assert_eq!(counts, vec![(0,0),(1,1)]);
            });
            assert_eq!(
                reconcile(&store, 3).derived,
                0,
                "the upgrade cost is paid once"
            );
        }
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
                "INSERT INTO temp.rust_unit_summary_units(unit_id,topology_id,crate_key,label)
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
            public_surface_digest: None,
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
        };
        let published = publish_unit_with_expected_reuse(&mut conn, &mut pass, 1, None).unwrap();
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
                    complete: true,
                    exports: Vec::new(),
                    imports: Vec::new(),
                    gaps: Vec::new(),
                    public_surface_digest: None,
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
