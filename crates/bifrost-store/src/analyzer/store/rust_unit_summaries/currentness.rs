//! Rust summary carry predicates, canonical input receipts, and selected currentness.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use brokk_bifrost_rust::cargo_routes::rust_case_fold_key;
use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationRevision as _;
use rusqlite::{Connection, OptionalExtension, params};

use crate::CancellationToken;
use crate::analyzer::canonical_hash::lower_hex_string;

use super::super::{
    AnalyzerStore, GenerationId, StoreError, WorkspaceId,
    reader_binding::ReaderBinding,
    resolution::with_resolution_read_progress_handler,
    resolution_selection::SelectedResolutionMountInventory,
    rust_crates::derivation::selected_publication_rows_sql,
    surface_relations::surface_list_digest,
    workspace_inputs::{self, RetainedManifestSet},
};
use super::declared_inputs::{self, Declaration, SelectedDeclarations, WalkState};

use super::super::unit_summaries;
use super::{
    CanonicalHasher, ConsumedDependency, Result, UnitRead, UnitSummaryLanguage,
    WorkspaceSnapshotId, digest_from_row, read_key, rust_unit_summary_derivation_identity,
    value_digest,
};

/// Whether the pinned selection proves the published Rust summary current.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustSummaryCurrentness {
    Current { summary_digest: [u8; 32] },
    Stale,
    Unavailable,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FORCE_POINT_CURRENTNESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DECLARED_RECEIPTS: std::cell::RefCell<Option<Vec<DeclaredReceiptForTest>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredReceiptForTest {
    pub unit: [u8; 32],
    pub reads: Option<Vec<UnitRead>>,
    pub files: Vec<super::UnitInputFile>,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_point_currentness_for_test<T>(f: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            FORCE_POINT_CURRENTNESS.with(|forced| forced.set(self.0));
        }
    }
    let _reset = Reset(FORCE_POINT_CURRENTNESS.with(|forced| forced.replace(true)));
    f()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn capture_declared_receipts_for_test<T>(
    f: impl FnOnce() -> T,
) -> (T, Vec<DeclaredReceiptForTest>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            DECLARED_RECEIPTS.with(|receipts| {
                receipts.borrow_mut().take();
            });
        }
    }
    DECLARED_RECEIPTS.with(|receipts| assert!(receipts.borrow_mut().replace(Vec::new()).is_none()));
    let _reset = Reset;
    let value = f();
    let receipts = DECLARED_RECEIPTS.with(|receipts| {
        receipts
            .borrow_mut()
            .take()
            .expect("receipt capture active")
    });
    (value, receipts)
}

// The language attachment must belong to this exact shared version. A reused
// summary can acquire another attachment, even at the same revision.
macro_rules! selected_attachment {
    ($handle:literal) => {
        concat!("EXISTS (SELECT 1 FROM main.rust_resolution_unit_summary_versions attachment
          WHERE attachment.workspace_id=versions.workspace_id AND attachment.lang=versions.lang
            AND attachment.generation=versions.generation AND attachment.unit_key=versions.unit_key
            AND attachment.profile_digest=versions.profile_digest AND attachment.valid_from=versions.valid_from
            AND attachment.summary_id=versions.summary_id AND ", $handle, " IS NOT NULL)")
    };
}

pub(in crate::analyzer::store) use selected_attachment;

/// A carried candidate is reusable only while every declared input file still
/// has the value recorded with the summary (`?1` workspace, `?3` generation,
/// `?5` revision, `?9` the Rust surface list digest). A NULL recorded value
/// (a row written before the columns existed), a changed or missing file, or
/// a fingerprint with no current surface set fails closed. One shared
/// predicate for the carried set that the unaffected, proven and ready paths
/// all read.
macro_rules! input_files_current {
    ($selected_files:literal, $binding:literal, $visible:literal, $surface_list:literal) => {
        concat!(
            "NOT EXISTS(
  SELECT 1 FROM resolution_unit_summary_input_files recorded
  WHERE recorded.summary_id=candidate.summary_id AND NOT (CASE recorded.input_value_kind
    WHEN 'absent' THEN NOT EXISTS(SELECT 1 FROM ",
            $selected_files,
            " cur
      WHERE ",
            $binding,
            "
        AND cur.rel_path=recorded.rel_path AND ",
            $visible,
            ")
    WHEN 'no_facts_oid' THEN EXISTS(SELECT 1 FROM ",
            $selected_files,
            " cur
      WHERE ",
            $binding,
            "
        AND cur.rel_path=recorded.rel_path AND ",
            $visible,
            "
        AND cur.blob_oid=recorded.input_value
        AND NOT EXISTS(SELECT 1 FROM main.blobs no_facts_blob
          JOIN main.source_fact_manifests no_facts_manifest ON no_facts_manifest.blob_id=no_facts_blob.id
          WHERE no_facts_blob.blob_oid=cur.blob_oid AND no_facts_blob.lang='rust'
            AND no_facts_blob.parse_variant=x'' AND no_facts_blob.generation=cur.generation))
    WHEN 'fingerprint' THEN EXISTS(SELECT 1 FROM ",
            $selected_files,
            " cur
      JOIN main.blobs b ON b.blob_oid=cur.blob_oid AND b.lang='rust' AND b.parse_variant=x''
      JOIN :admitted_surface_sets s ON s.blob_id=b.id AND s.list_digest=",
            $surface_list,
            "
      WHERE ",
            $binding,
            "
        AND cur.rel_path=recorded.rel_path AND ",
            $visible,
            "
        AND b.generation=cur.generation AND s.fingerprint=recorded.input_value)
    ELSE 0 END))"
        )
    };
}

macro_rules! workspace_inventory_matches {
    ($edges:literal) => {
        concat!("NOT EXISTS (SELECT 1 FROM ", $edges, " edge
          WHERE edge.unit_key=units.crate_key AND NOT EXISTS (
            SELECT 1 FROM resolution_unit_summary_dependencies recorded
            WHERE recorded.summary_id=candidate.summary_id AND recorded.boundary='workspace'
              AND recorded.dependency_unit_key=edge.dependency_key))
        AND NOT EXISTS (SELECT 1 FROM resolution_unit_summary_dependencies recorded
          WHERE recorded.summary_id=candidate.summary_id AND recorded.boundary='workspace'
            AND NOT EXISTS (SELECT 1 FROM ", $edges, " edge
              WHERE edge.unit_key=units.crate_key AND edge.dependency_key=recorded.dependency_unit_key))")
    };
}

pub(in crate::analyzer::store) use workspace_inventory_matches;

/// Exact declared-read equality for `candidate` and `units.crate_key`.
/// The caller supplies the current read relation and a scalar count
/// query for the shared reads, whose unit key is NULL.
macro_rules! declared_reads_current {
    ($current_reads:literal, $shared_count:literal) => {
        concat!("(SELECT count(*) FROM resolution_unit_summary_reads reads
          WHERE reads.summary_id=candidate.summary_id AND reads.kind<>'context_publication')
          =(", $shared_count, ")
           +(SELECT count(*) FROM ", $current_reads, " WHERE unit_key=units.crate_key)
        AND NOT EXISTS(SELECT 1 FROM resolution_unit_summary_reads reads
          WHERE reads.summary_id=candidate.summary_id AND reads.kind<>'context_publication'
          AND NOT EXISTS(SELECT 1 FROM ", $current_reads, " current
            WHERE (current.unit_key IS NULL OR current.unit_key=units.crate_key) AND current.kind=reads.kind AND current.key_digest=reads.key_digest AND current.digest=reads.digest))")
    };
}

pub(in crate::analyzer::store) use declared_reads_current;
pub(in crate::analyzer::store) use input_files_current;

/// Local eligibility for aliases `versions`, `candidate` and `units`
/// (crate_key, pass_unit_id, selected_digest). The caller supplies the selected
/// inventory edge, input file and declared-read relations. Their coverage
/// must already be proved before a match can attest to currentness.
macro_rules! local_candidate_current {
    (
        $edges:literal,
        $selected_files:literal,
        $binding:literal,
        $visible:literal,
        $current_reads:literal,
        $shared_count:literal $(,)?
    ) => {
        concat!(
            $crate::analyzer::store::rust_unit_summaries::currentness::selected_attachment!(
                "units.selected_unit_id"
            ),
            "
        AND ",
            $crate::analyzer::store::rust_unit_summaries::currentness::workspace_inventory_matches!(
                $edges
            ),
            "
        AND candidate.producer_epoch=?6
        AND candidate.derivation_identity=?7
        AND ",
            $crate::analyzer::store::rust_unit_summaries::currentness::input_files_current!(
                $selected_files,
                $binding,
                $visible,
                "?9"
            ),
            "
        AND ",
            $crate::analyzer::store::rust_unit_summaries::currentness::declared_reads_current!(
                $current_reads,
                $shared_count
            ),
            "
        AND ",
            $crate::analyzer::store::unit_summaries::summary_intact!(),
            "
        AND EXISTS (SELECT 1 FROM resolution_unit_summary_reads reads
          WHERE reads.summary_id=candidate.summary_id AND reads.kind='context_publication'
            AND reads.key_digest=?10 AND reads.digest=units.selected_digest)"
        )
    };
}

#[allow(unused_imports, reason = "B4b reuses the local eligibility predicate")]
pub(in crate::analyzer::store) use local_candidate_current;

// Reads shared by every unit (no unit_key) are counted once. A candidate's
// own reads seek rust_unit_summary_pass_reads_unit.
const STAGE_CARRIED_CANDIDATES_TEMPLATE: &str = concat!(
    "WITH shared_pass_reads AS MATERIALIZED (
        SELECT count(*) AS shared FROM temp.rust_unit_summary_pass_reads WHERE unit_key IS NULL)
      INSERT INTO temp.rust_unit_summary_carried
      SELECT units.unit_id,candidate.summary_id,units.selected_digest,units.selected_unit_id
      FROM temp.rust_unit_summary_units units
      JOIN temp.unit_summary_order ordered USING(unit_id)
      JOIN main.resolution_unit_summary_versions versions ON versions.unit_key=units.crate_key
      JOIN main.resolution_unit_summaries candidate USING(summary_id)
      JOIN main.rust_resolution_unit_summary_contexts context USING(summary_id)
      WHERE ordered.unit_key IS NULL
        AND versions.workspace_id=?1 AND versions.lang='rust' AND versions.generation=?3
        AND versions.profile_digest=?8 AND versions.valid_from<=?5
        AND (versions.valid_until IS NULL OR ?5<versions.valid_until)
        AND ",
    local_candidate_current!(
        "temp.rust_unit_summary_inventory_edges",
        "workspace_file_versions",
        "cur.workspace_id=?1 AND cur.lang='rust' AND cur.generation=?3",
        "COALESCE(cur.file_present,1)=1
        AND cur.valid_from<=?5 AND (cur.valid_until IS NULL OR ?5<cur.valid_until)",
        "temp.rust_unit_summary_pass_reads",
        "SELECT shared FROM shared_pass_reads",
    )
);

// Expand at each call because producer epoch overrides can change during a process.
fn with_admitted_surface_sets(template: &str) -> String {
    const MARKER: &str = ":admitted_surface_sets";
    assert_eq!(template.matches(MARKER).count(), 1);
    let admitted = super::super::surface_relations::admitted_summary_surface_sets_sql();
    template.replace(MARKER, &format!("({admitted})"))
}

pub(in crate::analyzer::store) fn stage_carried_candidates_sql() -> String {
    with_admitted_surface_sets(STAGE_CARRIED_CANDIDATES_TEMPLATE)
}

pub(in crate::analyzer::store) fn selected_publication_sql() -> String {
    with_admitted_surface_sets(SELECTED_PUBLICATION_TEMPLATE)
}

// Rust non-workspace provider identity is fixed by topology and producer epoch.
pub(super) const BULK_DEPENDENCIES_CURRENT_SQL: &str =
    unit_summaries::bulk_dependencies_current_sql!("1");

macro_rules! carried_attachment_current {
    () => {
        concat!(
            "units.selected_unit_id=carried.selected_unit_id AND EXISTS (",
            unit_summaries::live_summary_select!("?8", "units.crate_key"),
            " AND versions.summary_id=carried.summary_id AND ",
            selected_attachment!("carried.selected_unit_id"),
            ")"
        )
    };
}

pub(super) const CARRIED_ATTACHMENT_CURRENT_SQL: &str = carried_attachment_current!();

/// Each recorded workspace dependency must have a current provider at its
/// recorded interface. The provider query is correlated over `dependency`.
macro_rules! direct_dependencies_current {
    ($summary:literal, $provider_query:expr) => {
        concat!(
            "NOT EXISTS(SELECT 1 FROM resolution_unit_summary_dependencies dependency
        WHERE dependency.summary_id=",
            $summary,
            " AND dependency.boundary='workspace'
        AND NOT EXISTS (",
            $provider_query,
            "))"
        )
    };
}

#[allow(
    unused_imports,
    reason = "B4b supplies a read-selection provider query"
)]
pub(in crate::analyzer::store) use direct_dependencies_current;

macro_rules! carried_direct_current_sql {
    () => {
        direct_dependencies_current!(
            "carried.summary_id",
            concat!(
                unit_summaries::live_summary_select!("?8","dependency.dependency_unit_key"),
                " AND summaries.interface_digest=dependency.consumed_interface_digest
          AND EXISTS(SELECT 1 FROM temp.unit_summary_order settled WHERE settled.unit_key=dependency.dependency_unit_key)"
            )
        )
    };
}

#[cfg(any(test, feature = "test-support"))]
#[allow(dead_code, reason = "used by the private carried-eligibility trace")]
pub(super) const CARRIED_DIRECT_CURRENT_SQL: &str = carried_direct_current_sql!();
#[cfg(any(test, feature = "test-support"))]
#[allow(dead_code, reason = "used by the private carried-eligibility trace")]
pub(super) const CARRIED_CONSUMED_CURRENT_SQL: &str =
    unit_summaries::settled_consumed_units_current_sql!("carried.summary_id");

/// The complete dependency-currency check shared by proof transfer and
/// batched carry. Local eligibility is established by the carried relation.
pub(in crate::analyzer::store) const CARRIED_SUMMARY_DEPENDENCIES_CURRENT_SQL: &str = concat!(
    "(",
    unit_summaries::settled_consumed_units_current_sql!("carried.summary_id"),
    ") AND (",
    carried_direct_current_sql!(),
    ")"
);

pub(in crate::analyzer::store) const SQL_ORDERED_CARRIED_CANDIDATE: &str = concat!(
    "SELECT carried.summary_id,units.crate_key,carried.topology_digest
     FROM temp.rust_unit_summary_units units
     JOIN temp.rust_unit_summary_carried carried USING(unit_id)
     WHERE units.unit_id=?4 AND ",
    carried_attachment_current!()
);

/// The current summary can stay bound while every recorded dependency remains
/// settled at the same interface and its extra consumed reads are still current.
pub(in crate::analyzer::store) fn ready_carried_dependencies(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    epoch: &str,
    summary_id: i64,
) -> Result<Option<Vec<ConsumedDependency>>> {
    let dependencies = conn
        .prepare_cached(
            "SELECT dependency_ordinal,dependency_unit_key,consumed_interface_digest,boundary
        FROM resolution_unit_summary_dependencies WHERE summary_id=?1 ORDER BY dependency_ordinal",
        )?
        .query_map([summary_id], |row| {
            Ok((
                row.get::<_, usize>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?
        .map(|row| {
            let (ordinal, key, digest, boundary) = row?;
            Ok(ConsumedDependency {
                ordinal,
                unit_key: digest_from_row(key)?,
                label: String::new(),
                consumed_interface_digest: digest_from_row(digest)?,
                boundary: match boundary.as_str() {
                    "workspace" => "workspace",
                    "standard" => "standard",
                    "external" => "external",
                    _ => unreachable!(),
                },
                available: true,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    for dependency in &dependencies {
        if dependency.boundary == "workspace" {
            let settled: bool = conn
                .prepare_cached(unit_summaries::SETTLED_KEY_SQL)?
                .query_row([dependency.unit_key.as_slice()], |row| row.get(0))?;
            if !settled {
                return Ok(None);
            }
            let live =
                language.dependency_live_summary(conn, snapshot, epoch, &dependency.unit_key)?;
            if live
                .is_none_or(|(_, digest)| digest.as_slice() != dependency.consumed_interface_digest)
            {
                return Ok(None);
            }
        }
    }
    // Includes summary-producer reads beyond the topology witness, and treats
    // an old absent read as stale even when its new owner is not settled yet.
    let selection = unit_summaries::Selection::of(snapshot, language, epoch);
    if unit_summaries::summary_valid_now(conn, summary_id, &selection)?
        != unit_summaries::SummaryValidity::Valid
    {
        return Ok(None);
    }
    Ok(Some(dependencies))
}

pub(super) const RETAINED_MANIFEST_READ: &str = "rust-retained-manifest-source";

type ReadDigest = (&'static str, [u8; 32]);

pub(super) fn read_rows(producer_epoch: &str) -> Vec<UnitRead> {
    vec![
        UnitRead {
            kind: "epoch",
            key_digest: read_key("rust-producer-epoch", None),
            digest: value_digest("rust-producer-epoch", producer_epoch.as_bytes()),
        },
        UnitRead {
            kind: "derivation",
            key_digest: read_key("rust-unit-summary-derivation", None),
            digest: value_digest(
                "rust-unit-summary-derivation",
                &rust_unit_summary_derivation_identity(),
            ),
        },
    ]
}

pub(super) fn walk_reads(state: super::declared_inputs::WalkState) -> [ReadDigest; 3] {
    [
        ("rust-scheduler-forced", state.forced),
        ("rust-walk-unbounded", state.unbounded),
        ("rust-walk-depth-capped", state.capped),
    ]
    .map(|(name, value)| (name, value_digest(name, &[u8::from(value)])))
}

/// The writer streams probe hits and fact publications as it acquires them.
pub(super) struct ProbeFolds {
    candidates: CanonicalHasher,
    hits: CanonicalHasher,
    publications: CanonicalHasher,
}

pub(super) enum CandidatePublication<'a> {
    Published(&'a str),
    ManifestMissing,
    BlobMissing,
}

impl ProbeFolds {
    pub(super) fn new() -> Self {
        Self {
            candidates: CanonicalHasher::new(b"rust-summary-probe-set:v1"),
            hits: CanonicalHasher::new(b"rust-summary-fold-hits:v1"),
            publications: CanonicalHasher::new(b"rust-summary-fact-publications:v1"),
        }
    }

    pub(super) fn candidate(&mut self, probe: &str) {
        self.candidates.field("candidate", probe.as_bytes());
        self.hits.field("candidate", probe.as_bytes());
    }

    pub(super) fn hit(&mut self, path: &str, oid: &str, publication: CandidatePublication<'_>) {
        self.hits.field("exact-path", path.as_bytes());
        self.hits.field("oid", oid.as_bytes());
        self.publications.field("candidate-path", path.as_bytes());
        self.publications.field("candidate-oid", oid.as_bytes());
        match publication {
            CandidatePublication::Published(value) => {
                self.publications.field("candidate-state", value.as_bytes());
            }
            CandidatePublication::ManifestMissing => {
                self.publications.field("candidate-manifest-missing", &[]);
            }
            CandidatePublication::BlobMissing => {
                self.publications.field("candidate-blob-missing", &[]);
            }
        }
    }

    pub(super) fn finish_probes(self) -> ([ReadDigest; 2], PublicationFold) {
        (
            [
                ("rust-probe-candidates", self.candidates.finish()),
                ("rust-case-fold-candidates", self.hits.finish()),
            ],
            PublicationFold(self.publications),
        )
    }
}

pub(super) struct PublicationFold(CanonicalHasher);

impl PublicationFold {
    pub(super) fn publication(
        &mut self,
        path: &str,
        oid: &str,
        variant: &[u8],
        state: Option<&str>,
    ) {
        self.0.field("path", path.as_bytes());
        self.0.field("oid", oid.as_bytes());
        self.0.field("parse-variant", variant);
        match state {
            Some(value) => self.0.field("state", value.as_bytes()),
            None => self.0.field("missing", &[]),
        }
    }

    pub(super) fn finish(self) -> [u8; 32] {
        self.0.finish()
    }
}

pub(super) fn listing_digest(
    failures: Option<&[(String, String)]>,
    admits: impl Fn(&str, &str) -> bool,
) -> [u8; 32] {
    let mut listing = CanonicalHasher::new(b"rust-summary-legacy-listing:v1");
    match failures {
        None => listing.field("missing-certificate", &[]),
        Some(failures) => {
            listing.field("certificate-present", &[]);
            for (prefix, reason) in failures {
                if admits(prefix, reason) {
                    listing.field("path", prefix.as_bytes());
                    listing.field("reason", reason.as_bytes());
                }
            }
        }
    }
    listing.finish()
}

pub(super) fn retained_manifest_fold() -> CanonicalHasher {
    CanonicalHasher::new(b"rust-summary-retained-manifest-sources:v1")
}

pub(super) fn fold_retained_manifest(hash: &mut CanonicalHasher, path: &str, retained: bool) {
    hash.field("path", path.as_bytes());
    hash.field("retained", &[u8::from(retained)]);
}

pub(super) fn fold_host_cfg(configuration: Option<(BTreeSet<String>, bool)>) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"rust-summary-acquired-host-cfg:v1");
    match configuration {
        None => hash.field("missing-acquisition", &[]),
        Some((atoms, admitted)) => {
            hash.field("acquisition-present", &[]);
            hash.field("admitted", &[u8::from(admitted)]);
            for atom in atoms {
                hash.field("atom", atom.as_bytes());
            }
        }
    }
    hash.finish()
}

// The version seek precedes producer checks so an old producer is distinguishable
// from an absent publication. A two-row bound detects overlapping versions even
// when only one is intact. The pinned file view exposes sources only, so the
// declared-file predicate seeks both input kinds at the pinned Rust revision.
// Bindings are the unit key, then the surface list.
const SELECTED_PUBLICATION_TEMPLATE: &str = concat!(
    "WITH versions AS MATERIALIZED (
       SELECT version.* FROM temp.selected_workspace_revisions selected
       JOIN main.resolution_unit_summary_versions version
         ON version.workspace_id=selected.workspace_id AND version.lang=selected.lang
        AND version.generation=selected.generation AND version.unit_key=?1
        AND version.profile_digest=zeroblob(32) AND version.valid_from<=selected.revision
        AND (version.valid_until IS NULL OR selected.revision<version.valid_until)
       WHERE selected.lang='rust' LIMIT 2
     )
     SELECT versions.valid_from,candidate.summary_id,candidate.summary_digest,
       candidate.interface_digest,candidate.producer_epoch,epoch.producer_epoch,
       candidate.derivation_identity,walk.forced,walk.walk_unbounded,walk.depth_capped,
       published.digest,
       NOT EXISTS(SELECT 1 FROM main.resolution_unit_summary_input_files recorded
         WHERE recorded.summary_id=candidate.summary_id AND recorded.input_value_kind IS NULL),
       ", input_files_current!(
           "main.workspace_file_versions",
           "cur.workspace_id=selected.workspace_id AND cur.lang='rust' AND cur.generation=selected.generation",
           "COALESCE(cur.file_present,1)=1 AND cur.valid_from<=selected.revision
             AND (cur.valid_until IS NULL OR selected.revision<cur.valid_until)", "?2"
       ), "
     FROM temp.selected_workspace_revisions selected
     CROSS JOIN versions
     JOIN main.rust_resolution_unit_summary_versions rust_versions
       ON rust_versions.workspace_id=versions.workspace_id AND rust_versions.lang=versions.lang
      AND rust_versions.generation=versions.generation AND rust_versions.unit_key=versions.unit_key
      AND rust_versions.profile_digest=versions.profile_digest AND rust_versions.valid_from=versions.valid_from
     JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=versions.summary_id
     JOIN main.rust_resolution_unit_summary_contexts contexts ON contexts.summary_id=candidate.summary_id
     JOIN main.resolution_producer_epochs epoch ON epoch.lang=selected.lang
     JOIN main.rust_resolution_unit_summary_walk_state walk ON walk.summary_id=candidate.summary_id
     JOIN main.resolution_unit_summary_reads published
       ON published.summary_id=candidate.summary_id AND published.kind='context_publication'
     WHERE selected.lang='rust' AND ", selected_publication_rows_sql!(@integrity
          "rust_versions", "versions", "candidate", "versions.unit_key"
     ), " AND ", unit_summaries::summary_intact!(), "
     AND length(epoch.producer_epoch)>0
     AND walk.forced IN (0,1) AND walk.walk_unbounded IN (0,1) AND walk.depth_capped IN (0,1)
     AND (SELECT count(*) FROM versions)=1",
);

const SELECTED_VERSION_EXISTS_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM temp.selected_workspace_revisions selected
     JOIN main.resolution_unit_summary_versions versions
       ON versions.workspace_id=selected.workspace_id AND versions.lang=selected.lang
      AND versions.generation=selected.generation AND versions.unit_key=?1
      AND versions.profile_digest=zeroblob(32) AND versions.valid_from<=selected.revision
      AND (versions.valid_until IS NULL OR selected.revision<versions.valid_until)
     WHERE selected.lang='rust')";

const SELECTED_MEMBERS_SQL: &str = "SELECT member.member_ordinal,blob.blob_oid,
       (SELECT CASE count(*) WHEN 0 THEN 0 WHEN 1 THEN
         min(CASE WHEN length(cur.blob_oid)=40 AND cur.blob_oid NOT GLOB '*[^0-9a-f]*'
                    AND cur.generation=blob.generation AND cur.parse_variant=blob.parse_variant
                  THEN cur.blob_oid=blob.blob_oid END) END
         FROM temp.selected_workspace_file_versions cur
         WHERE cur.lang='rust' AND cur.rel_path=member.rel_path),
       blob.lang='rust' AND blob.generation=selected.generation AND blob.parse_variant=x''
       AND (SELECT count(*)=1 AND min(original.blob_oid)=blob.blob_oid
         FROM main.workspace_file_versions original
         WHERE original.workspace_id=selected.workspace_id AND original.lang='rust'
           AND original.generation=selected.generation AND original.rel_path=member.rel_path
           AND original.input_kind='source' AND original.valid_from<=?2
           AND (original.valid_until IS NULL OR ?2<original.valid_until))
     FROM temp.selected_workspace_revisions selected
     CROSS JOIN main.resolution_unit_summary_members member ON member.summary_id=?1
     LEFT JOIN main.blobs blob ON blob.id=member.blob_id
     WHERE selected.lang='rust' ORDER BY member.member_ordinal";

// Certify the discovery input digest for this exact pinned revision without
// scanning unrelated workspace summaries. Each checked unit validates its own
// rust_feature_projections row and recorded read against this digest.
const SELECTED_FEATURE_INPUT_SQL: &str = "SELECT discovery.input_digest
 FROM main.rust_crate_reconciliations publication
 JOIN main.rust_feature_discoveries discovery
   ON discovery.workspace_id=publication.workspace_id
  AND discovery.generation=publication.generation
  AND discovery.publication_revision=publication.revision
 WHERE publication.workspace_id=?1
   AND publication.generation=?2
   AND publication.revision=?3
   AND publication.derivation_identity=?4
 LIMIT 2";

const SELECTED_PROJECTION_SQL: &str =
    "SELECT projection.projection_digest,projection.configuration_directory
     FROM main.rust_feature_projections projection
     WHERE projection.workspace_id=?1 AND projection.generation=?2
       AND projection.input_digest=?3 AND projection.unit_key=?4";

pub(super) const SELECTED_SOURCE_PATHS_SQL: &str =
    "SELECT rel_path,blob_oid FROM temp.selected_workspace_file_versions
     WHERE lang='rust' ORDER BY rel_path";

pub(in crate::analyzer::store) const SELECTED_OVERLAY_SOURCE_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM temp.selected_workspace_file_versions
     WHERE lang='rust' AND rel_path=?1 AND blob_oid=?2)";

pub(in crate::analyzer::store) const SELECTED_OVERLAY_UNIT_INPUT_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM main.resolution_unit_summary_members member
                   WHERE member.summary_id=?1 AND member.rel_path=?2
                   UNION ALL
                   SELECT 1 FROM main.resolution_unit_summary_input_files input
                   WHERE input.summary_id=?1 AND input.rel_path=?2)";

const SELECTED_DEPENDENCIES_SQL: &str = "SELECT consumed_unit_key,consumed_interface_digest,1
       FROM main.resolution_unit_summary_consumed_units WHERE summary_id=?1
     UNION ALL
     SELECT dependency_unit_key,consumed_interface_digest,0
       FROM main.resolution_unit_summary_dependencies WHERE summary_id=?1 AND boundary='workspace'";

struct SelectedPublication {
    valid_from: i64,
    summary_id: i64,
    summary_digest: [u8; 32],
    interface_digest: [u8; 32],
    producer_epoch: String,
    epoch: String,
    derivation_identity: [u8; 32],
    walk: WalkState,
    topology_digest: [u8; 32],
    inputs_intact: bool,
    inputs_current: bool,
}

fn selected_publication(conn: &Connection, key: &[u8; 32]) -> Result<Option<SelectedPublication>> {
    let sql = selected_publication_sql();
    let mut statement = conn.prepare_cached(&sql)?;
    let mut rows = statement.query(params![
        key.as_slice(),
        surface_list_digest("rust").as_slice(),
    ])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let publication = SelectedPublication {
        valid_from: row.get(0)?,
        summary_id: row.get(1)?,
        summary_digest: digest_from_row(row.get(2)?)?,
        interface_digest: digest_from_row(row.get(3)?)?,
        producer_epoch: row.get(4)?,
        epoch: row.get(5)?,
        derivation_identity: digest_from_row(row.get(6)?)?,
        walk: WalkState {
            forced: row.get(7)?,
            unbounded: row.get(8)?,
            capped: row.get(9)?,
        },
        topology_digest: digest_from_row(row.get(10)?)?,
        inputs_intact: row.get(11)?,
        inputs_current: row.get(12)?,
    };
    Ok(rows.next()?.is_none().then_some(publication))
}

type ReadKey = (String, [u8; 32]);
type RecordedReads = BTreeMap<ReadKey, [u8; 32]>;

fn compare_reads(recorded: &RecordedReads, expected: &[UnitRead]) -> Option<bool> {
    if recorded.len() != expected.len() {
        return None;
    }
    let mut current = true;
    for read in expected {
        let digest = recorded.get(&(read.kind.into(), read.key_digest))?;
        current &= *digest == read.digest;
    }
    Some(current)
}

fn selected_members_current(
    conn: &Connection,
    publication: &SelectedPublication,
    check_cancel: impl Fn() -> Result<()>,
) -> Result<Option<bool>> {
    let mut statement = conn.prepare_cached(SELECTED_MEMBERS_SQL)?;
    let mut rows = statement.query(params![publication.summary_id, publication.valid_from])?;
    let mut ordinal = 0;
    let mut current = true;
    while let Some(row) = rows.next()? {
        check_cancel()?;
        if row.get::<_, i64>(0)? != ordinal || row.get::<_, Option<bool>>(3)? != Some(true) {
            return Ok(None);
        }
        ordinal += 1;
        if git2::Oid::from_str(&row.get::<_, String>(1)?).is_err() {
            return Ok(None);
        }
        let Some(matches) = row.get::<_, Option<bool>>(2)? else {
            return Ok(None);
        };
        current &= matches;
    }
    Ok(Some(current))
}

struct SelectedRustInputAuthority<'request, 'store> {
    selection: &'request SelectedResolutionMountInventory<'store>,
    binding: ReaderBinding,
}

impl<'request, 'store> SelectedRustInputAuthority<'request, 'store> {
    fn bind(
        selection: &'request SelectedResolutionMountInventory<'store>,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        let operation_cancel = selection.selected_read_cancellation();
        check_cancel(cancel, &operation_cancel)?;
        let binding = selection.derivation_reader_binding()?;
        check_cancel(cancel, &operation_cancel)?;
        Ok(Self { selection, binding })
    }

    fn is_current(&self, cancel: &CancellationToken) -> Result<bool> {
        check_cancel(cancel, &self.selection.selected_read_cancellation())?;
        Ok(self.selection.derivation_read_still_bound(&self.binding))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "reads the pinned Rust selection under the bound lease"
    )]
    fn read<T>(
        &self,
        cancel: &CancellationToken,
        query: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let operation_cancel = self.selection.selected_read_cancellation();
        check_cancel(cancel, &operation_cancel)?;
        let result = with_resolution_read_progress_handler(
            self.selection.connection(),
            &operation_cancel,
            |conn| with_resolution_read_progress_handler(conn, cancel, query),
        );
        check_cancel(cancel, &operation_cancel)?;
        result
    }
}

fn check_cancel(cancel: &CancellationToken, operation_cancel: &CancellationToken) -> Result<()> {
    if cancel.is_cancelled() || operation_cancel.is_cancelled() {
        return Err(StoreError::cancelled("Rust summary currentness cancelled"));
    }
    Ok(())
}

struct SelectedCurrentness<'a> {
    conn: &'a Connection,
    snapshot: WorkspaceSnapshotId,
    retained: [u8; 32],
    // These are replacements of existing published source paths only. Every
    // unit in the closure must prove it did not read any of them.
    overlays: BTreeSet<String>,
    cancel: &'a CancellationToken,
    operation_cancel: CancellationToken,
    batch_allowed: bool,
    feature_input: Option<Option<[u8; 32]>>,
    folded_paths: Option<BTreeMap<String, Vec<(String, String)>>>,
    // Keep the interface from the same publication we validated. Re-reading it
    // as a separate selection would not attest which publication was current.
    memo: HashMap<[u8; 32], (RustSummaryCurrentness, Option<[u8; 32]>)>,
    in_progress: HashSet<[u8; 32]>,
}

impl SelectedCurrentness<'_> {
    fn check_cancel(&self) -> Result<()> {
        check_cancel(self.cancel, &self.operation_cancel)
    }

    fn feature_input(&mut self) -> Result<Option<[u8; 32]>> {
        if let Some(cached) = self.feature_input {
            return Ok(cached);
        }
        let mut statement = self.conn.prepare_cached(SELECTED_FEATURE_INPUT_SQL)?;
        let rows = statement
            .query_map(
                params![
                    self.snapshot.workspace_id.as_str(),
                    self.snapshot.generation.get(),
                    self.snapshot.revision,
                    rust_unit_summary_derivation_identity().as_slice(),
                ],
                |row| row.get::<_, Vec<u8>>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let input = match rows.as_slice() {
            [digest] => Some(digest_from_row(digest.clone())?),
            _ => None,
        };
        self.feature_input = Some(input);
        Ok(input)
    }

    fn projection(&self, key: &[u8; 32], input: &[u8; 32]) -> Result<Option<([u8; 32], String)>> {
        let row = self
            .conn
            .prepare_cached(SELECTED_PROJECTION_SQL)?
            .query_row(
                params![
                    self.snapshot.workspace_id.as_str(),
                    self.snapshot.generation.get(),
                    input.as_slice(),
                    key.as_slice()
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(digest, directory)| Ok((digest_from_row(digest)?, directory)))
            .transpose()
    }

    fn check_selected_publication(&mut self, key: &[u8; 32]) -> Result<RustSummaryCurrentness> {
        self.check_cancel()?;
        if let Some((verdict, _)) = self.memo.get(key) {
            return Ok(*verdict);
        }
        if !self.in_progress.insert(*key) {
            return Ok(RustSummaryCurrentness::Unavailable);
        }
        let result = self.evaluate(key);
        self.in_progress.remove(key);
        let entry = match result {
            Err(error) if error.is_corrupt() => (RustSummaryCurrentness::Unavailable, None),
            other => other?,
        };
        self.memo.insert(*key, entry);
        Ok(entry.0)
    }

    fn evaluate(&mut self, key: &[u8; 32]) -> Result<(RustSummaryCurrentness, Option<[u8; 32]>)> {
        use RustSummaryCurrentness::{Current, Stale, Unavailable};
        let Some(publication) = selected_publication(self.conn, key)? else {
            return Ok((Unavailable, None));
        };
        let mut statement = self.conn.prepare_cached(
            "SELECT kind,key_digest,digest FROM main.resolution_unit_summary_reads WHERE summary_id=?1",
        )?;
        let mut rows = statement.query([publication.summary_id])?;
        let mut recorded = BTreeMap::new();
        while let Some(row) = rows.next()? {
            self.check_cancel()?;
            let kind: String = row.get(0)?;
            if !matches!(
                kind.as_str(),
                "configuration" | "epoch" | "derivation" | "context_publication"
            ) {
                return Ok((Unavailable, None));
            }
            let key = digest_from_row(row.get(1)?)?;
            let digest = digest_from_row(row.get(2)?)?;
            if recorded.insert((kind, key), digest).is_some() {
                return Ok((Unavailable, None));
            }
        }
        drop(rows);
        drop(statement);
        let hex = lower_hex_string(key);
        // The writer declares this snapshot-wide value as a unit-scoped read.
        let retained_key = (
            "configuration".into(),
            read_key(RETAINED_MANIFEST_READ, Some(&hex)),
        );
        let Some(retained) = recorded.get(&retained_key) else {
            return Ok((Unavailable, None));
        };
        if !publication.inputs_intact {
            return Ok((Unavailable, None));
        }
        if !self.overlays.is_empty() {
            let mut input = self.conn.prepare_cached(SELECTED_OVERLAY_UNIT_INPUT_SQL)?;
            for path in &self.overlays {
                self.check_cancel()?;
                if input.query_row(params![publication.summary_id, path], |row| row.get(0))? {
                    return Ok((Stale, None));
                }
            }
        }
        let Some(members_current) =
            selected_members_current(self.conn, &publication, || self.check_cancel())?
        else {
            return Ok((Unavailable, None));
        };
        if *retained != self.retained
            || publication.producer_epoch != publication.epoch
            || publication.derivation_identity != rust_unit_summary_derivation_identity()
            || !members_current
            || !publication.inputs_current
        {
            return Ok((Stale, None));
        }
        // Positive dependencies can prove drift even between input publication
        // and the next feature discovery, when no new certificate exists yet.
        match self.dependencies_current(publication.summary_id)? {
            Some(true) => (),
            Some(false) => return Ok((Stale, None)),
            None => return Ok((Unavailable, None)),
        }
        let Some(input) = self.feature_input()? else {
            return Ok((Unavailable, None));
        };
        let Some((projection, directory)) = self.projection(key, &input)? else {
            return Ok((Unavailable, None));
        };
        let Some(mut expected) = self.declared_reads(key, &publication, &directory)? else {
            return Ok((Unavailable, None));
        };
        expected.extend(read_rows(&publication.epoch));
        expected.extend([
            UnitRead {
                kind: "configuration",
                key_digest: read_key("rust-feature-projection", Some(&hex)),
                digest: projection,
            },
            UnitRead {
                kind: "context_publication",
                key_digest: read_key("rust-crate-topology", None),
                digest: publication.topology_digest,
            },
        ]);
        Ok(match compare_reads(&recorded, &expected) {
            Some(true) => (
                Current {
                    summary_digest: publication.summary_digest,
                },
                Some(publication.interface_digest),
            ),
            Some(false) => (Stale, None),
            None => (Unavailable, None),
        })
    }

    fn dependencies_current(&mut self, summary_id: i64) -> Result<Option<bool>> {
        let mut statement = self.conn.prepare_cached(SELECTED_DEPENDENCIES_SQL)?;
        let edges = statement
            .query_map([summary_id], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        for (key, interface, allow_absent) in edges {
            self.check_cancel()?;
            let key = digest_from_row(key)?;
            let interface = digest_from_row(interface)?;
            if allow_absent && interface == [0; 32] {
                let selected: bool = self
                    .conn
                    .prepare_cached(SELECTED_VERSION_EXISTS_SQL)?
                    .query_row([key.as_slice()], |row| row.get(0))?;
                if selected {
                    return Ok(Some(false));
                }
                let Some(input) = self.feature_input()? else {
                    return Ok(None);
                };
                if self.projection(&key, &input)?.is_some() {
                    return Ok(Some(false));
                }
                continue;
            }
            match self.check_selected_publication(&key)? {
                RustSummaryCurrentness::Current { .. } if self.memo[&key].1 == Some(interface) => {}
                RustSummaryCurrentness::Current { .. } | RustSummaryCurrentness::Stale => {
                    return Ok(Some(false));
                }
                RustSummaryCurrentness::Unavailable => return Ok(None),
            }
        }
        Ok(Some(true))
    }

    fn declared_reads(
        &mut self,
        key: &[u8; 32],
        publication: &SelectedPublication,
        directory: &str,
    ) -> Result<Option<Vec<UnitRead>>> {
        let conn = self.conn;
        let mut probes = conn.prepare_cached(
            "SELECT rel_path FROM main.resolution_unit_summary_input_files
             WHERE summary_id=?1 AND source_role='path_probe' ORDER BY rel_path",
        )?;
        let probes = probes
            .query_map([publication.summary_id], |row| row.get::<_, String>(0))?
            .map(|path| Ok((rust_case_fold_key(&path?), true)))
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        if self
            .overlays
            .iter()
            .any(|path| probes.contains_key(&rust_case_fold_key(path)))
        {
            return Ok(None);
        }
        let Some(placed) =
            declared_inputs::summary_placed(conn, &self.snapshot, publication.summary_id)?
        else {
            return Ok(None);
        };
        let declaration = Declaration {
            state: publication.walk,
            probes,
            placed,
        };
        let Some(failures) = AnalyzerStore::rust_source_listing_failures_on(
            conn,
            &self.snapshot,
            super::super::rust_source_listing_derivation_identity(),
        )?
        else {
            return Ok(None);
        };
        let inputs = declared_inputs::snapshot_inputs_with_retained(self.retained, Some(failures));
        if self.folded_paths.is_none() && !declaration.probes.is_empty() {
            // The Unicode fold has no persisted path index. Read the Rust
            // source partition once for the whole dependency closure.
            self.folded_paths = Some(declared_inputs::selected_folded_paths(conn, || {
                self.check_cancel()
            })?);
        }
        let probe_inputs = if self.batch_allowed {
            let cancel = self.cancel;
            let operation_cancel = &self.operation_cancel;
            Some(declared_inputs::SelectedProbeInputs::load(
                conn,
                &self.snapshot,
                &declaration,
                self.folded_paths.as_ref(),
                || check_cancel(cancel, operation_cancel),
            )?)
        } else {
            None
        };
        let buckets = declaration
            .probes
            .keys()
            .filter_map(|probe| {
                let bucket = self.folded_paths.as_ref()?.get(probe)?;
                Some((
                    probe.clone(),
                    bucket
                        .iter()
                        .map(|(path, oid)| (path.as_str(), oid.as_str()))
                        .collect(),
                ))
            })
            .collect();
        let selection = SelectedDeclarations::from_folded(inputs, buckets);
        let mut files = Vec::new();
        let reads = declared_inputs::collect_selected_reads(
            conn,
            &self.snapshot,
            key,
            &declaration,
            &selection,
            directory,
            &mut files,
            probe_inputs.as_ref(),
        );
        #[cfg(any(test, feature = "test-support"))]
        if let Ok(reads) = &reads {
            DECLARED_RECEIPTS.with(|receipts| {
                if let Some(receipts) = receipts.borrow_mut().as_mut() {
                    receipts.push(DeclaredReceiptForTest {
                        unit: *key,
                        reads: reads.clone(),
                        files,
                    });
                }
            });
        }
        reads
    }
}

impl SelectedResolutionMountInventory<'_> {
    pub(in crate::analyzer::store) fn rust_summary_currentness(
        &self,
        key: &[u8; 32],
        cancel: &CancellationToken,
    ) -> Result<RustSummaryCurrentness> {
        use RustSummaryCurrentness::Unavailable;
        let operation_cancel = self.selected_read_cancellation();
        check_cancel(cancel, &operation_cancel)?;
        let _lease = self.derivation_read()?;
        let authority = SelectedRustInputAuthority::bind(self, cancel)?;
        if !authority.binding.is_established() || !authority.is_current(cancel)? {
            return Ok(Unavailable);
        }
        let verdict = authority.read(cancel, |conn| {
            let Some(snapshot) = conn.prepare_cached(
                "SELECT workspace_id,generation,revision FROM temp.selected_workspace_revisions WHERE lang='rust'",
            )?.query_row([], |row| {
                Ok(WorkspaceSnapshotId { workspace_id: WorkspaceId(row.get(0)?), lang: "rust".into(),
                    generation: GenerationId::from_persisted(row.get(1)?), revision: row.get(2)? })
            }).optional()? else {
                return Ok(Unavailable);
            };
            let RetainedManifestSet::Recorded(retained) =
                workspace_inputs::read_rust_snapshot_manifest_set_digest(conn, &snapshot)?
            else {
                return Ok(Unavailable);
            };
            // This proof reads the selected published input image. Operation
            // scope and stage epochs remain part of the lease, but do not
            // limit these main publication rows. A changed stage or overlay
            // needs a known, already-indexed source path before any unit can
            // prove it irrelevant.
            let mut overlays = BTreeSet::new();
            if !authority.binding.proves_main_selection() {
                let mut source = conn.prepare_cached(SELECTED_OVERLAY_SOURCE_SQL)?;
                for overlay in self.selected_content_comparisons(&[], |_| true)? {
                    check_cancel(cancel, &operation_cancel)?;
                    if overlay.unchanged() {
                        continue;
                    }
                    let (Some(path), Some(main), Some(selected)) =
                        (overlay.path, overlay.main_oid, overlay.selected_oid)
                    else {
                        return Ok(Unavailable);
                    };
                    let rel_path = std::path::Path::new(&path);
                    if overlay.removed
                        || git2::Oid::from_str(&selected).is_err()
                        || git2::Oid::from_str(&main).is_err()
                        || matches!(rel_path.file_name().and_then(|name| name.to_str()),
                            Some(".gitignore" | ".bifrostignore"))
                        || workspace_inputs::WorkspaceConfigurationInput::is_native_input(
                            crate::analyzer::Language::Rust, rel_path,
                        )
                        || !source.query_row(params![path, main], |row| row.get::<_, bool>(0))?
                    {
                        return Ok(Unavailable);
                    }
                    overlays.insert(path);
                }
            }
            let batch_allowed = !brokk_bifrost_core::attribution::captures_unattributed_statements();
            #[cfg(any(test, feature = "test-support"))]
            let batch_allowed = batch_allowed
                && !super::super::rust_crates::missing_fact_publication_is_forced()
                && !FORCE_POINT_CURRENTNESS.with(std::cell::Cell::get);
            SelectedCurrentness {
                conn, snapshot, retained, overlays, cancel, operation_cancel,
                batch_allowed,
                feature_input: None, folded_paths: None,
                memo: HashMap::new(), in_progress: HashSet::new(),
            }.check_selected_publication(key)
        });
        let verdict = match verdict {
            Err(error) if error.is_corrupt() => Unavailable,
            other => other?,
        };
        if !authority.is_current(cancel)? {
            return Ok(Unavailable);
        }
        Ok(verdict)
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn rust_summary_currentness_for_test(
        &self,
        key: &[u8; 32],
        cancel: &CancellationToken,
    ) -> Result<RustSummaryCurrentness> {
        self.rust_summary_currentness(key, cancel)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn declared_surface_input_rejects_withdrawn_source() {
        use rusqlite::{Connection, params};
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE blobs(id INTEGER PRIMARY KEY, blob_oid TEXT, lang TEXT, parse_variant BLOB, generation INTEGER);
            CREATE TABLE analysis_epochs(lang TEXT PRIMARY KEY, generation INTEGER);
            CREATE TABLE source_fact_manifests(blob_id INTEGER PRIMARY KEY, facts_version INTEGER, structural_format_identity BLOB, publication_state TEXT);
            CREATE TABLE blob_meta(blob_id INTEGER PRIMARY KEY, is_complete INTEGER, source_facts_version INTEGER, publication_witness INTEGER);
            CREATE TABLE source_fact_readiness(blob_id INTEGER PRIMARY KEY, available INTEGER);
            CREATE TABLE resolution_fragment_interiors(blob_id INTEGER PRIMARY KEY, producer_epoch TEXT, publication_state TEXT);
            CREATE TABLE resolution_producer_epochs(lang TEXT PRIMARY KEY, producer_epoch TEXT);
            CREATE TABLE surface_sets(set_id INTEGER, blob_id INTEGER, list_digest BLOB, generation INTEGER, source_facts_version INTEGER, go_source_version INTEGER, producer_epoch TEXT, publication_witness INTEGER, fingerprint BLOB, admitted INTEGER NOT NULL DEFAULT 1, format_tag BLOB, PRIMARY KEY(blob_id,list_digest));
            CREATE TABLE resolution_unit_summary_input_files(summary_id INTEGER, rel_path TEXT, input_value_kind TEXT, input_value BLOB);
            CREATE TABLE workspace_file_versions(workspace_id TEXT, lang TEXT, generation INTEGER, rel_path TEXT, blob_oid TEXT);
            INSERT INTO blobs VALUES(1,'oid','rust',x'',1);
            INSERT INTO analysis_epochs VALUES('rust',1);
            INSERT INTO source_fact_readiness VALUES(1,1);
            INSERT INTO workspace_file_versions VALUES('workspace','rust',1,'probe.rs','oid');").unwrap();
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            crate::analyzer::Language::Rust,
        );
        let epoch = crate::analyzer::store::resolution::resolution_bundle_epoch(
            crate::analyzer::Language::Rust,
        );
        let list = [1u8; 32];
        let fingerprint = [2u8; 32];
        conn.execute(
            "INSERT INTO source_fact_manifests VALUES(1,?1,?2,'complete')",
            params![
                identity.facts_version,
                identity.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_meta VALUES(1,1,?1,7)",
            [identity.facts_version],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors VALUES(1,?1,'complete')",
            [epoch],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_producer_epochs VALUES('rust',?1)",
            [epoch],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,list_digest,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,fingerprint,format_tag) VALUES(1,1,?1,1,?2,NULL,?3,7,?4,?5)",
            params![
                list.as_slice(),
                identity.facts_version,
                epoch,
                fingerprint.as_slice(),
                identity.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_input_files VALUES(1,'probe.rs','fingerprint',?1)",
            [fingerprint.as_slice()],
        )
        .unwrap();
        let sql = with_admitted_surface_sets(concat!(
            "SELECT ",
            super::input_files_current!(
                "workspace_file_versions",
                "cur.workspace_id='workspace' AND cur.lang='rust' AND cur.generation=1",
                "1",
                "?1"
            ),
            " FROM (SELECT 1 AS summary_id) candidate"
        ));
        let current = || {
            conn.query_row(&sql, [list.as_slice()], |row| row.get::<_, bool>(0))
                .unwrap()
        };
        assert!(current());
        // SourceReadPublication::withdraw commits this update without removing the surface.
        conn.execute("UPDATE blob_meta SET is_complete=0 WHERE blob_id=1", [])
            .unwrap();
        conn.execute("UPDATE surface_sets SET admitted=0 WHERE blob_id=1", [])
            .unwrap();
        assert!(!current());
        conn.execute("UPDATE resolution_unit_summary_input_files SET input_value_kind='no_facts_oid', input_value='oid'", []).unwrap();
        assert!(!current());
        conn.execute("DELETE FROM source_fact_manifests WHERE blob_id=1", [])
            .unwrap();
        assert!(current());
        conn.execute("DELETE FROM blobs WHERE id=1", []).unwrap();
        assert!(
            current(),
            "a selected path without a blob is a no-facts input"
        );
    }
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn batched_currentness_queries_seek_their_inputs() {
        use crate::analyzer::store::planner_statistics::pinned_plans::{
            pinned_queries, plan_rows_for_sql,
        };
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&conn, &HashMap::default())
            .unwrap();
        let queries = pinned_queries();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, aliases) in [
                (
                    "rust_currentness_probe_inputs",
                    &["blob", "manifest", "surface"][..],
                ),
                ("rust_currentness_placed_publications", &["manifest"][..]),
            ] {
                let query = queries.iter().find(|query| query.name == name).unwrap();
                let plan = plan_rows_for_sql(&conn, &query.sql, &query.params).unwrap();
                for alias in aliases {
                    assert!(
                        plan.iter()
                            .any(|row| row.starts_with(&format!("SEARCH {alias} "))),
                        "{state:?} {name}: missing seek for {alias}: {plan:?}"
                    );
                    assert!(
                        !plan
                            .iter()
                            .any(|row| row.starts_with(&format!("SCAN {alias} "))),
                        "{state:?} {name}: scans {alias}: {plan:?}"
                    );
                }
                assert!(
                    !plan.iter().any(|row| row.contains("AUTOMATIC")),
                    "{state:?} {name}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|row| row.starts_with("SCAN ")
                        && !row.contains("VIRTUAL TABLE INDEX")
                        && !row.contains("CONSTANT ROW")),
                    "{state:?} {name}: unexpected table scan: {plan:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#11173: a summary proof must account for every persisted read key")]
    fn selected_publication_requires_exact_read_coverage() {
        let expected = read_rows("test-epoch");
        let mut recorded: RecordedReads = expected
            .iter()
            .map(|read| ((read.kind.to_owned(), read.key_digest), read.digest))
            .collect();
        assert_eq!(compare_reads(&recorded, &expected), Some(true));

        let key = (expected[0].kind.to_owned(), expected[0].key_digest);
        recorded.insert(key.clone(), [19; 32]);
        assert_eq!(compare_reads(&recorded, &expected), Some(false));

        recorded.remove(&key);
        assert_eq!(compare_reads(&recorded, &expected), None);
        recorded.insert(("unknown".to_owned(), key.1), expected[0].digest);
        assert_eq!(compare_reads(&recorded, &expected), None);
    }

    #[test]
    #[hardwon(
        "#11173: selected currentness must seek individual summaries and exact file versions"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "fixture inspects query plans on an empty migrated database"
    )]
    fn selected_publication_queries_seek_the_pinned_selection() {
        use crate::analyzer::store::{
            ensure_revisioned_workspace_views, planner_statistics::pinned_plans::plan_rows_for_sql,
        };
        use rusqlite::types::Value;

        let dir = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&dir.path().join("store.sqlite")).unwrap();
        let conn = store.read_conn().unwrap();
        ensure_revisioned_workspace_views(&conn).unwrap();
        let key = Value::Blob(vec![0; 32]);
        let publication_sql = selected_publication_sql();
        for (label, sql, bindings, seeks) in [
            (
                "publication",
                publication_sql.as_ref(),
                vec![key.clone(), key.clone()],
                &[
                    "version USING",
                    "candidate USING INTEGER PRIMARY KEY",
                    "cur USING",
                ][..],
            ),
            (
                "members",
                SELECTED_MEMBERS_SQL,
                vec![Value::Integer(1), Value::Integer(1)],
                &[
                    "member USING PRIMARY KEY",
                    "original USING",
                    "versions USING",
                ][..],
            ),
            (
                "feature input",
                SELECTED_FEATURE_INPUT_SQL,
                vec![
                    Value::Text("a".repeat(64)),
                    Value::Integer(0),
                    Value::Integer(1),
                    key.clone(),
                ],
                &[
                    "publication USING PRIMARY KEY",
                    "discovery USING PRIMARY KEY",
                ][..],
            ),
            (
                "absence",
                SELECTED_VERSION_EXISTS_SQL,
                vec![key],
                &["versions USING"][..],
            ),
            (
                "source partition",
                SELECTED_SOURCE_PATHS_SQL,
                vec![],
                &["versions USING", "input_kind=?"][..],
            ),
            (
                "overlay source",
                SELECTED_OVERLAY_SOURCE_SQL,
                vec![
                    Value::Text("src/other.rs".into()),
                    Value::Text("0".repeat(40)),
                ],
                &["versions USING"][..],
            ),
            (
                "overlay unit input",
                SELECTED_OVERLAY_UNIT_INPUT_SQL,
                vec![Value::Integer(1), Value::Text("src/other.rs".into())],
                &["member USING", "input USING"][..],
            ),
        ] {
            let plan = plan_rows_for_sql(&conn, sql, &bindings).unwrap();
            eprintln!("{label}: {plan:#?}");
            for seek in seeks {
                assert!(
                    plan.iter()
                        .any(|step| step.starts_with("SEARCH ") && step.contains(seek)),
                    "{label} does not use {seek}: {plan:#?}"
                );
            }
            assert!(
                plan.iter().all(|step| !step.contains("AUTOMATIC")
                    && ![
                        "candidate",
                        "cur",
                        "original",
                        "version",
                        "workspace_file_versions",
                        "resolution_unit_summaries"
                    ]
                    .iter()
                    .any(|table| step == &format!("SCAN {table}")
                        || step.starts_with(&format!("SCAN {table} ")))),
                "{label}: {plan:#?}"
            );
        }
    }

    fn legacy_digest(domain: &[u8], fields: &[(&str, &[u8])]) -> [u8; 32] {
        let mut hash = CanonicalHasher::new(domain);
        for (tag, bytes) in fields {
            hash.field(tag, bytes);
        }
        hash.finish()
    }

    #[test]
    #[hardwon(
        "#11173: writer and selected readers must agree with persisted declared read digests"
    )]
    fn declared_input_folds_keep_the_legacy_field_streams() {
        let mut probes = ProbeFolds::new();
        probes.candidate("missing.rs");
        probes.candidate("mod.rs");
        probes.hit("MOD.rs", "one", CandidatePublication::Published("complete"));
        probes.hit("Mod.rs", "two", CandidatePublication::ManifestMissing);
        probes.hit("mod.rs", "three", CandidatePublication::BlobMissing);
        let (reads, mut publications) = probes.finish_probes();
        assert_eq!(
            reads,
            [
                (
                    "rust-probe-candidates",
                    legacy_digest(
                        b"rust-summary-probe-set:v1",
                        &[("candidate", b"missing.rs"), ("candidate", b"mod.rs")],
                    ),
                ),
                (
                    "rust-case-fold-candidates",
                    legacy_digest(
                        b"rust-summary-fold-hits:v1",
                        &[
                            ("candidate", b"missing.rs"),
                            ("candidate", b"mod.rs"),
                            ("exact-path", b"MOD.rs"),
                            ("oid", b"one"),
                            ("exact-path", b"Mod.rs"),
                            ("oid", b"two"),
                            ("exact-path", b"mod.rs"),
                            ("oid", b"three"),
                        ],
                    ),
                ),
            ],
        );

        publications.publication("root.rs", "four", &[5], Some("complete"));
        publications.publication("root.rs", "five", &[], None);
        assert_eq!(
            publications.finish(),
            legacy_digest(
                b"rust-summary-fact-publications:v1",
                &[
                    ("candidate-path", b"MOD.rs"),
                    ("candidate-oid", b"one"),
                    ("candidate-state", b"complete"),
                    ("candidate-path", b"Mod.rs"),
                    ("candidate-oid", b"two"),
                    ("candidate-manifest-missing", b""),
                    ("candidate-path", b"mod.rs"),
                    ("candidate-oid", b"three"),
                    ("candidate-blob-missing", b""),
                    ("path", b"root.rs"),
                    ("oid", b"four"),
                    ("parse-variant", &[5]),
                    ("state", b"complete"),
                    ("path", b"root.rs"),
                    ("oid", b"five"),
                    ("parse-variant", b""),
                    ("missing", b""),
                ],
            ),
        );

        let failures = [
            ("excluded".into(), "omission: SymlinkToDirectory".into()),
            ("src".into(), "unreadable".into()),
        ];
        let listing_domain = b"rust-summary-legacy-listing:v1";
        assert_eq!(
            listing_digest(Some(&failures), |prefix, _| prefix == "src"),
            legacy_digest(
                listing_domain,
                &[
                    ("certificate-present", b""),
                    ("path", b"src"),
                    ("reason", b"unreadable"),
                ],
            ),
        );
        assert_eq!(
            listing_digest(None, |_, _| true),
            legacy_digest(listing_domain, &[("missing-certificate", b"")]),
        );

        let mut retained = retained_manifest_fold();
        fold_retained_manifest(&mut retained, "Cargo.toml", true);
        fold_retained_manifest(&mut retained, "member/Cargo.toml", false);
        assert_eq!(
            retained.finish(),
            legacy_digest(
                b"rust-summary-retained-manifest-sources:v1",
                &[
                    ("path", b"Cargo.toml"),
                    ("retained", &[1]),
                    ("path", b"member/Cargo.toml"),
                    ("retained", &[0]),
                ],
            ),
        );

        let host_domain = b"rust-summary-acquired-host-cfg:v1";
        assert_eq!(
            fold_host_cfg(Some((
                BTreeSet::from(["unix".into(), "debug_assertions".into()]),
                false
            ))),
            legacy_digest(
                host_domain,
                &[
                    ("acquisition-present", b""),
                    ("admitted", &[0]),
                    ("atom", b"debug_assertions"),
                    ("atom", b"unix"),
                ],
            ),
        );
        assert_eq!(
            fold_host_cfg(None),
            legacy_digest(host_domain, &[("missing-acquisition", b"")]),
        );

        let value_domain = b"bifrost-rust-unit-summary-input:v1";
        let walk = super::super::declared_inputs::WalkState {
            forced: true,
            unbounded: false,
            capped: true,
        };
        assert_eq!(
            walk_reads(walk),
            [
                ("rust-scheduler-forced", &[1][..]),
                ("rust-walk-unbounded", &[0][..]),
                ("rust-walk-depth-capped", &[1][..]),
            ]
            .map(|(name, value)| (
                name,
                legacy_digest(value_domain, &[("kind", name.as_bytes()), ("value", value)])
            )),
        );
        let identity = rust_unit_summary_derivation_identity();
        let reads = read_rows("test-epoch");
        assert_eq!(reads.len(), 2);
        for (read, (kind, key, value)) in reads.iter().zip([
            ("epoch", "rust-producer-epoch", &b"test-epoch"[..]),
            (
                "derivation",
                "rust-unit-summary-derivation",
                identity.as_slice(),
            ),
        ]) {
            assert_eq!(read.kind, kind);
            assert_eq!(
                read.key_digest,
                legacy_digest(
                    b"bifrost-unit-summary-read-key:v1",
                    &[("name", key.as_bytes())]
                )
            );
            assert_eq!(
                read.digest,
                legacy_digest(value_domain, &[("kind", key.as_bytes()), ("value", value)])
            );
        }
    }
}
