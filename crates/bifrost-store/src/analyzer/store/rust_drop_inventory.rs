//! A non-workspace trait impl may be Drop only when its structural body has a
//! method named `drop`. Workspace trait endpoints exclude local lookalikes.
//! Closed census boundaries block absence, including impl-item macros.
//! Workspaces defining core themselves (no_core or lang items) are out of scope.

use super::resolution::with_resolution_read_progress_handler;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest;
use rusqlite::{Connection, OptionalExtension, params, types::ValueRef};

use super::resolution_selection::SelectedResolutionMountInventory;
use super::rust_unit_summaries::RustSummaryCurrentness;
use super::{AnalyzerStore, Result, StoreError, WorkspaceSnapshotId, WorkspaceSnapshots};
use crate::analyzer::canonical_hash::CanonicalHasher;

/// Selected nominal identity, independent of summary content and source offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustDropInventorySubject {
    pub owning_unit: StableDigest,
    pub module_path: Box<str>,
    pub identity_digest: StableDigest,
    pub config_digest: StableDigest,
}

/// Failure to form a question must never be interpreted as proven absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustDropInventoryReason {
    OwnerMissing,
    OwnerAmbiguous,
    CensusMissing,
    CensusCorrupt,
    Boundary(u8),
    ModuleUniverseOpen,
    UnresolvedDropSubject,
    AliasSubject,
    UnpairedImpl,
    UnverifiedImplItems,
    NegatedImpl,
    PublicationIncomplete,
    Budget,
    Cancelled,
}

/// One census macro boundary as the answer queries emit it (columns 6 to 9 of a
/// kind 2 row). `None` for any column means the file was extracted before the
/// path was recorded, and nothing about it can be certified.
struct RustCensusMacroBoundary {
    absolute: Option<bool>,
    shadow_possible: Option<bool>,
    path: Option<Vec<String>>,
    environment_open: Option<bool>,
}

impl RustCensusMacroBoundary {
    fn from_row(row: &rusqlite::Row<'_>) -> Result<Self> {
        Ok(Self {
            absolute: row.get(6)?,
            shadow_possible: row.get(7)?,
            path: row
                .get::<_, Option<String>>(8)?
                .map(|json| serde_json::from_str(&json))
                .transpose()
                .map_err(|error| {
                    StoreError::corrupt(format!("invalid Rust census macro path: {error}"))
                })?,
            environment_open: row.get(9)?,
        })
    }

    /// Whether this invocation is a standard macro that the shared owner
    /// certifies as introducing no items, so it need not keep the crate's
    /// census open. Without a selected standard library the audit does not
    /// apply, and every other shape (absolute path, possible import shadow,
    /// open crate environment, unknown path) fails closed.
    fn is_item_free(&self, selected_stdlib_revision: Option<&str>) -> bool {
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroAuthority, StandardMacroIdentity, StandardMacroResolution,
            certify_standard_macro,
        };
        /// The structured census queries already exclude source shadows, open
        /// environments and qualified roots owned by selected Cargo dependencies.
        /// The caller separately checks the selected Cargo configuration.
        struct ClosedCrate;
        impl StandardMacroAuthority for ClosedCrate {
            fn resolution(&self) -> StandardMacroResolution<'_> {
                StandardMacroResolution::Unresolved
            }
            fn exact_is_locally_bound(&self) -> bool {
                false
            }
            fn lexical_shadow(&self, _: &str) -> Option<StandardMacroIdentity> {
                None
            }
            fn prelude_shadow(&self, _: &str) -> Option<StandardMacroIdentity> {
                None
            }
            fn root_shadow(&self, _: &str) -> Option<StandardMacroIdentity> {
                None
            }
        }
        let (Some(revision), Some(false), Some(false), Some(path), Some(false)) = (
            selected_stdlib_revision,
            self.absolute,
            self.shadow_possible,
            self.path.as_ref(),
            self.environment_open,
        ) else {
            return false;
        };
        let names = path.iter().map(String::as_str).collect::<Vec<_>>();
        let identity = certify_standard_macro(&names, &ClosedCrate);
        brokk_bifrost_rust::format_args::rust_std_macro_expands_to_no_items(&identity, revision)
    }
}

const CONFIGURATION_DIRECTORY_SQL: &str =
    "SELECT walk.configuration_directory FROM selected_rust_unit_summaries AS unit
     CROSS JOIN rust_resolution_unit_summary_walk_receipts AS walk
       ON walk.summary_id = unit.summary_id
     WHERE unit.unit_key = ?1";

/// Only consult the crate's selected Cargo configuration if a macro
/// otherwise qualifies for the item-free audit. An open or unproven extern
/// prelude can rebind both a qualified root and the implicit std prelude
/// (#14451). Feature completeness cannot introduce new extern names.
pub(super) fn census_item_free_macro<'a>(
    conn: &'a Connection,
    snapshot: Option<&'a WorkspaceSnapshotId>,
    owning_unit: StableDigest,
    stdlib_revision: Option<&'a str>,
) -> impl FnMut(&rusqlite::Row<'_>) -> Result<bool> + 'a {
    let mut extern_prelude_closed = None;
    move |row| {
        if !RustCensusMacroBoundary::from_row(row)?.is_item_free(stdlib_revision) {
            return Ok(false);
        }
        if let Some(closed) = extern_prelude_closed {
            return Ok(closed);
        }
        let closed = if let Some(snapshot) = snapshot {
            let directory: Option<String> = conn
                .prepare_cached(CONFIGURATION_DIRECTORY_SQL)?
                .query_row([owning_unit.as_bytes().as_slice()], |row| row.get(0))
                .optional()?;
            if let Some(directory) = directory {
                let directory = std::path::Path::new(&directory);
                super::rust_acquired_cargo_config::configuration_at_directory(
                    conn,
                    snapshot,
                    &super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
                    directory,
                )?
                .is_some_and(|configuration| !configuration.has_extern_flags(directory))
            } else {
                false
            }
        } else {
            false
        };
        extern_prelude_closed = Some(closed);
        Ok(closed)
    }
}

/// Whether a changed path is an input of the selected unit: an active member,
/// any recorded input file (inactive placements and probe paths included), its
/// manifest, or a non-source configuration file, unless the overlay matches
/// the selected bytes.
const OVERLAY_AFFECTS_SQL: &str = "SELECT EXISTS(
               SELECT 1 FROM selected_rust_unit_summaries u
               WHERE u.unit_key=?1
                 AND NOT EXISTS(SELECT 1 FROM workspace_file_versions live
                     WHERE live.workspace_id=u.workspace_id AND live.lang=u.lang
                       AND live.generation=u.generation AND live.rel_path=?2
                       AND live.valid_from<=u.revision
                       AND (live.valid_until IS NULL OR u.revision<live.valid_until)
                       AND live.blob_oid=?3)
                 AND (EXISTS(SELECT 1 FROM resolution_unit_summary_members m
                              WHERE m.summary_id=u.summary_id AND m.rel_path=?2)
                   OR EXISTS(SELECT 1 FROM resolution_unit_summary_input_files f
                              WHERE f.summary_id=u.summary_id AND f.rel_path=?2)
                   OR EXISTS(SELECT 1 FROM workspace_file_versions manifest
                              WHERE manifest.file_version_id=u.manifest_file_version_id
                                AND manifest.rel_path=?2)
                   OR EXISTS(SELECT 1 FROM workspace_file_versions configuration
                              WHERE configuration.workspace_id=u.workspace_id
                                AND configuration.lang=u.lang
                                AND configuration.generation=u.generation
                                AND configuration.rel_path=?2
                                AND configuration.valid_from<=u.revision
                                AND (configuration.valid_until IS NULL OR u.revision<configuration.valid_until)
                                AND configuration.input_kind<>'source')))";

fn digest(bytes: Vec<u8>) -> Result<StableDigest> {
    Ok(StableDigest::from_array(bytes.try_into().map_err(
        |_| StoreError::corrupt("Rust Drop inventory identity is not a 32-byte digest"),
    )?))
}

impl AnalyzerStore {
    /// Whether one changed overlay path is an input to this canonical crate.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_drop_inventory_overlay_affects(
        &self,
        snapshots: &WorkspaceSnapshots,
        owning_unit: StableDigest,
        rel_path: &str,
        overlay_oid: &git2::Oid,
    ) -> Result<bool> {
        let conn = self.read_conn_for_workspace(snapshots)?;
        conn.prepare_cached(OVERLAY_AFFECTS_SQL)?
            .query_row(
                params![
                    owning_unit.as_bytes().as_slice(),
                    rel_path,
                    overlay_oid.to_string()
                ],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    /// Select one owning unit and nominal placement. The configuration digest
    /// hashes scalar selection context, never topology or summary content.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_drop_inventory_subject(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_path: &str,
        blob_oid: &git2::Oid,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<std::result::Result<RustDropInventorySubject, RustDropInventoryReason>> {
        let conn = self.read_conn_for_workspace(snapshots)?;
        let mut statement =
            conn.prepare_cached(include_str!("rust_drop_inventory_question.sql"))?;
        let mut rows = statement.query(params![
            rel_path,
            blob_oid.to_string(),
            start_byte as i64,
            end_byte as i64,
        ])?;
        let Some(row) = rows.next()? else {
            return Ok(Err(RustDropInventoryReason::OwnerMissing));
        };
        let owning_unit = digest(row.get(0)?)?;
        let module_path: String = row.get(1)?;
        let identity_digest = digest(row.get(2)?)?;
        let mut config = CanonicalHasher::new(b"bifrost:rust-drop-selection:v1");
        for column in 3..8 {
            let value: String = row.get(column)?;
            config.value(value.as_bytes());
        }
        config.value(&row.get::<_, i64>(8)?.to_be_bytes());
        let subject = RustDropInventorySubject {
            owning_unit,
            module_path: module_path.into_boxed_str(),
            identity_digest,
            config_digest: StableDigest::from_array(config.finish()),
        };
        if rows.next()?.is_some() {
            return Ok(Err(RustDropInventoryReason::OwnerAmbiguous));
        }
        Ok(Ok(subject))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustDropInventory {
    Present {
        witness: StableDigest,
        digest: StableDigest,
    },
    Absent {
        digest: StableDigest,
    },
    Unknown {
        reason: RustDropInventoryReason,
        digest: StableDigest,
    },
}

/// Compact crate evidence held by the per-request memo, keyed by selected
/// snapshot, owning unit and configuration. Contains no source text and no
/// currentness verdict: each answer takes the verdict of its own selection.
#[derive(Debug, Clone)]
pub struct RustDropCrateInventory {
    owning_unit: StableDigest,
    config_digest: StableDigest,
    reason: Option<RustDropInventoryReason>,
    /// The scanned summary's digest. An answer certifies absence only under a
    /// Current verdict for exactly this publication.
    summary_digest: StableDigest,
    crate_digest: StableDigest,
    subjects: std::collections::HashSet<(Box<str>, StableDigest)>,
    witnesses: std::collections::HashMap<(StableDigest, Box<str>, StableDigest), StableDigest>,
    unverified_subjects: std::collections::HashSet<(StableDigest, Box<str>, StableDigest)>,
    stopped: bool,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RustDropCrateInventory {
    fn retained_bytes(&self) -> usize {
        RustDropCrateInventory::retained_bytes(self)
    }
}

impl RustDropCrateInventory {
    /// The scanned summary's digest, which a Current verdict must certify.
    pub fn summary_digest(&self) -> StableDigest {
        self.summary_digest
    }

    /// Rows retained after the streamed crate scan has finished.
    pub fn retained_rows(&self) -> usize {
        1 + self.subjects.len() + self.witnesses.len() + self.unverified_subjects.len()
    }

    /// Charge the inventory and all allocations retained by its request memo.
    pub fn retained_bytes(&self) -> usize {
        let mut heap = super::cache_budget::RetainedHeap::default();
        heap.add(std::mem::size_of::<Self>());
        heap.hash_set(&self.subjects);
        heap.map(&self.witnesses);
        heap.hash_set(&self.unverified_subjects);
        for (_, module, _) in &self.unverified_subjects {
            heap.add(module.len());
        }
        for (module, _) in &self.subjects {
            heap.add(module.len());
        }
        for (_, module, _) in self.witnesses.keys() {
            heap.add(module.len());
        }
        heap.total()
    }

    /// Assemble a subject-bound answer without reading the store. `current`
    /// is the caller's verdict now ([`rust_summary_current_digest`]); without
    /// one for the scanned summary only positive witnesses and content
    /// reasons stand, and absence stays Unknown.
    pub fn answer_for(
        &self,
        subject: &RustDropInventorySubject,
        current: Option<StableDigest>,
    ) -> RustDropInventory {
        self.answer_with(subject, current != Some(self.summary_digest))
    }

    /// Whether this subject's answer depends on a verdict at all: only an
    /// otherwise certified absence does. A positive witness and every content
    /// or subject reason stand without one.
    pub fn absence_needs_verdict(&self, subject: &RustDropInventorySubject) -> bool {
        matches!(
            self.answer_with(subject, false),
            RustDropInventory::Absent { .. }
        )
    }

    /// Whether only the missing Current verdict turned this subject's
    /// absence into Unknown. Measures what the full-unit gate withholds.
    pub fn negative_withheld_by_currentness(
        &self,
        subject: &RustDropInventorySubject,
        current: Option<StableDigest>,
    ) -> bool {
        current != Some(self.summary_digest) && self.absence_needs_verdict(subject)
    }

    fn answer_with(
        &self,
        subject: &RustDropInventorySubject,
        currentness_refused: bool,
    ) -> RustDropInventory {
        assert_eq!(self.owning_unit, subject.owning_unit);
        assert_eq!(self.config_digest, subject.config_digest);
        let mut hasher = CanonicalHasher::new(b"bifrost:rust-drop-impl-inventory:v1");
        hasher.field("owning_unit", subject.owning_unit.as_bytes());
        hasher.field("target_unit", subject.owning_unit.as_bytes());
        hasher.field("module_path", subject.module_path.as_bytes());
        hasher.field("target_identity", subject.identity_digest.as_bytes());
        hasher.field("config", subject.config_digest.as_bytes());
        hasher.field("crate", self.crate_digest.as_bytes());
        let witness = self.witnesses.get(&(
            subject.owning_unit,
            subject.module_path.clone(),
            subject.identity_digest,
        ));
        if !self.stopped
            && let Some(&witness) = witness
        {
            hasher.field("present", witness.as_bytes());
            RustDropInventory::Present {
                witness,
                digest: StableDigest::from_array(hasher.finish()),
            }
        } else if let Some(reason) = self
            .reason
            .or_else(|| {
                self.unverified_subjects
                    .contains(&(
                        subject.owning_unit,
                        subject.module_path.clone(),
                        subject.identity_digest,
                    ))
                    .then_some(RustDropInventoryReason::UnverifiedImplItems)
            })
            .or_else(|| {
                (!self
                    .subjects
                    .contains(&(subject.module_path.clone(), subject.identity_digest)))
                .then_some(RustDropInventoryReason::OwnerMissing)
            })
            // The verdict only withholds an absence: every content and
            // subject-specific reason above keeps its own label and digest.
            .or_else(|| {
                currentness_refused.then_some(RustDropInventoryReason::PublicationIncomplete)
            })
        {
            hasher.field("unknown", format!("{reason:?}").as_bytes());
            RustDropInventory::Unknown {
                reason,
                digest: StableDigest::from_array(hasher.finish()),
            }
        } else {
            hasher.field("absent", &[]);
            RustDropInventory::Absent {
                digest: StableDigest::from_array(hasher.finish()),
            }
        }
    }
}

/// The owning unit's Current verdict on `selection`, as the summary digest it
/// certifies, or None when it is Stale or Unavailable or no selection could be
/// borrowed. The census readers scan on the snapshot reader; both connections
/// read the same integrity-filtered selected publication, and a reader accepts
/// the verdict only when this digest equals the summary it scanned, so a
/// verdict for any other publication withholds absence instead of
/// certifying it. Cancellation is an error.
pub fn rust_summary_current_digest(
    selection: Option<&SelectedResolutionMountInventory<'_>>,
    owning_unit: StableDigest,
    cancellation: &CancellationToken,
) -> Result<Option<StableDigest>> {
    let Some(selection) = selection else {
        return Ok(None);
    };
    Ok(
        match selection.rust_summary_currentness(owning_unit.as_bytes(), cancellation)? {
            RustSummaryCurrentness::Current { summary_digest } => {
                Some(StableDigest::from_array(summary_digest))
            }
            RustSummaryCurrentness::Stale | RustSummaryCurrentness::Unavailable => None,
        },
    )
}

/// Whether a verdict may still be returned on `selection`: neither its own
/// selected read nor the caller has been cancelled. A verdict reused from a
/// memo must pass the same check a fresh one makes, so warm and cold answers
/// both stop. Cancellation is an error.
pub fn check_selected_verdict_read(
    selection: &SelectedResolutionMountInventory<'_>,
    cancellation: &CancellationToken,
) -> Result<()> {
    if cancellation.is_cancelled() || selection.selected_read_cancellation().is_cancelled() {
        return Err(StoreError::cancelled("Rust summary verdict read cancelled"));
    }
    Ok(())
}

impl AnalyzerStore {
    /// Scan one selected owning crate. The census holds no verdict: each
    /// answer certifies absence only under its caller's Current verdict for
    /// the scanned summary digest (see [`RustDropCrateInventory::answer_for`]).
    #[allow(clippy::too_many_arguments)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_drop_inventory_crate(
        &self,
        snapshots: &WorkspaceSnapshots,
        owning_unit: StableDigest,
        config_digest: StableDigest,
        selected_stdlib_revision: Option<&str>,
        cancellation: &CancellationToken,
        mut charge_row: impl FnMut(),
    ) -> Result<Option<(RustDropCrateInventory, usize)>> {
        let mut inventory = RustDropCrateInventory {
            owning_unit,
            config_digest,
            reason: None,
            summary_digest: StableDigest::from_array([0; 32]),
            crate_digest: StableDigest::from_array([0; 32]),
            subjects: std::collections::HashSet::new(),
            witnesses: std::collections::HashMap::new(),
            unverified_subjects: std::collections::HashSet::new(),
            stopped: false,
        };
        let conn = self.read_conn_for_workspace(snapshots)?;
        let mut charged = 0;
        let mut placement_digests = Vec::new();
        let result = with_resolution_read_progress_handler(&conn, cancellation, |conn| {
            let mut statement =
                conn.prepare_cached(include_str!("rust_drop_inventory_answer.sql"))?;
            let mut rows = statement.query(params![owning_unit.as_bytes().as_slice()])?;
            let mut item_free_macro = census_item_free_macro(
                conn,
                snapshots.get("rust"),
                owning_unit,
                selected_stdlib_revision,
            );
            let mut semantic_rows: Vec<[u8; 32]> = Vec::new();
            let mut placement = Vec::new();
            let mut header = 0;
            let mut row_count = 0usize;
            let mut reason: Option<(u8, RustDropInventoryReason)> = None;
            let mut put = |rank, next| {
                if reason.is_none_or(|(old, _)| rank < old) {
                    reason = Some((rank, next));
                }
            };
            loop {
                if cancellation.is_cancelled() {
                    inventory.reason = Some(RustDropInventoryReason::Cancelled);
                    inventory.stopped = true;
                    return Ok(Some(row_count));
                }
                // SemanticBudget::charge_work records telemetry; only retained
                // admissions refuse (semantic/provider.rs). SQL scan rows are
                // work, not residency. Cancellation is the operational stop.
                let Some(row) = rows.next()? else { break };
                charge_row();
                charged += 1;
                row_count += 1;
                let row_kind: i64 = row.get(0)?;
                let mut semantic = CanonicalHasher::new(b"bifrost:rust-drop-placement-row:v1");
                semantic.value(&row_kind.to_be_bytes());
                let columns: &[usize] = match row_kind {
                    0 => &[],
                    1 => &[1, 3, 4, 5, 6, 7, 8, 9, 10, 11],
                    2 => &[1, 4, 6, 7, 8, 9],
                    3 => &[1, 4, 5, 8],
                    4 => &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
                    5 => &[1, 2],
                    7 => &[1],
                    8 => &[1, 4],
                    10 => &[1, 2],
                    _ => &[],
                };
                for &column in columns {
                    match row.get_ref(column)? {
                        ValueRef::Null => semantic.field("null", &[]),
                        ValueRef::Integer(v) => semantic.field("integer", &v.to_be_bytes()),
                        ValueRef::Real(v) => semantic.field("real", &v.to_be_bytes()),
                        ValueRef::Text(v) => semantic.field("text", v),
                        ValueRef::Blob(v) => semantic.field("blob", v),
                    }
                }
                let row_digest = semantic.finish();
                let key = match row.get_ref(1)? {
                    ValueRef::Text(v) | ValueRef::Blob(v) => v.to_vec(),
                    _ => Vec::new(),
                };
                if key != placement {
                    semantic_rows.sort_unstable();
                    let mut folded = CanonicalHasher::new(b"bifrost:rust-drop-placement:v1");
                    folded.value(&placement);
                    for value in semantic_rows.drain(..) {
                        folded.value(&value);
                    }
                    placement_digests.push(folded.finish());
                    placement = key;
                }
                semantic_rows.push(row_digest);
                match row_kind {
                    0 => {
                        header += 1;
                        inventory.summary_digest = digest(row.get(2)?)?;
                        let subjects: Vec<(Box<str>, String)> =
                            serde_json::from_str(&row.get::<_, String>(9)?).map_err(|error| {
                                StoreError::corrupt(format!(
                                    "invalid Drop subject inventory: {error}"
                                ))
                            })?;
                        for (module, hex) in subjects {
                            let mut bytes = [0; 32];
                            if hex.len() != 64 {
                                return Err(StoreError::corrupt(
                                    "invalid Drop subject digest length",
                                ));
                            }
                            for (byte, pair) in
                                bytes.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0)
                            {
                                let value = std::str::from_utf8(pair)
                                    .map_err(|error| StoreError::corrupt(error.to_string()))?;
                                *byte = u8::from_str_radix(value, 16)
                                    .map_err(|error| StoreError::corrupt(error.to_string()))?;
                            }
                            inventory
                                .subjects
                                .insert((module, StableDigest::from_array(bytes)));
                        }
                        // The summary's `complete` flag (column 4) is not a gate:
                        // it folds unresolved imports, re-exports, open
                        // export inventories, visibility and unavailable
                        // dependency summaries. Impls are enumerated from each
                        // member's census and every impl's subject and trait
                        // endpoints are checked one by one, so those gaps can
                        // only matter through an impl header, where they show up
                        // as an unresolved endpoint.
                        // `topology_complete` and `context_complete` fold the
                        // whole feature inventory, including unretained external
                        // dependencies. Such a dependency cannot implement Drop
                        // for this crate's types (E0117/E0120), and a feature
                        // that could change this crate's module set appears
                        // below as an `unknown_activation` gap. Gating absence
                        // on the aggregate flag would therefore withhold every
                        // local Drop proof when an unrelated dependency is
                        // unavailable.
                        if row.get::<_, String>(5)? != "complete" {
                            put(6, RustDropInventoryReason::PublicationIncomplete);
                        }
                    }
                    1 => {
                        if row.get::<_, Option<i64>>(5)? != Some(1) {
                            put(1, RustDropInventoryReason::CensusMissing);
                        } else if row.get::<_, Option<i64>>(6)? != row.get::<_, Option<i64>>(7)?
                            || row.get::<_, Option<i64>>(8)? != row.get::<_, Option<i64>>(10)?
                        {
                            put(1, RustDropInventoryReason::CensusCorrupt);
                        }
                        // A member's incomplete import bindings (column 9) are
                        // not a gate, for the same reason as the summary flag.
                        if row.get::<_, Option<String>>(3)?.as_deref() != Some("complete")
                            || row.get::<_, Option<i64>>(4)? != Some(2)
                        {
                            put(6, RustDropInventoryReason::PublicationIncomplete);
                        }
                        if row.get::<_, i64>(11)? != 0 {
                            put(3, RustDropInventoryReason::ModuleUniverseOpen);
                        }
                    }
                    2 => {
                        let kind = row.get::<_, i64>(4)?;
                        // Only a macro boundary (kind 0) can be certified item-free.
                        if kind != 0 || !item_free_macro(row)? {
                            put(2, RustDropInventoryReason::Boundary(kind as u8));
                        }
                    }
                    3 => {
                        if row.get::<_, i64>(8)? != 0 {
                            put(0, RustDropInventoryReason::NegatedImpl);
                        }
                        if row.get::<_, i64>(4)? != 0 && row.get::<_, i64>(5)? != 1 {
                            put(4, RustDropInventoryReason::UnpairedImpl);
                        }
                    }
                    4 => {
                        if row.get::<_, Option<String>>(11)?.is_none() {
                            put(4, RustDropInventoryReason::UnpairedImpl);
                            continue;
                        }
                        let state: String = row.get(6)?;
                        if row.get::<_, i64>(5)? == 0 {
                            continue;
                        }
                        if row.get::<_, i64>(13)? != 1
                            || row.get::<_, Option<String>>(11)?.is_none()
                        {
                            put(4, RustDropInventoryReason::UnpairedImpl);
                        } else if state != "resolved"
                            || row.get::<_, Option<Vec<u8>>>(9)?.is_none()
                            || row.get::<_, Option<i64>>(10)?.is_none()
                        {
                            put(4, RustDropInventoryReason::UnresolvedDropSubject);
                        } else if row.get::<_, Option<i64>>(10)? == Some(13) {
                            put(4, RustDropInventoryReason::AliasSubject);
                        } else if row.get::<_, Option<i64>>(10)?.is_none() {
                            put(4, RustDropInventoryReason::UnresolvedDropSubject);
                        } else {
                            let key = (
                                digest(row.get(7)?)?,
                                row.get::<_, String>(8)?.into_boxed_str(),
                                digest(row.get(9)?)?,
                            );
                            if row.get::<_, i64>(5)? == 2 {
                                inventory.unverified_subjects.insert(key);
                                continue;
                            }
                            let witness = StableDigest::from_array(row_digest);
                            inventory
                                .witnesses
                                .entry(key)
                                .and_modify(|old| *old = (*old).min(witness))
                                .or_insert(witness);
                        }
                    }
                    5 => {
                        // Inactive placements are outside the selected crate. External
                        // dependencies cannot implement Drop for its types (E0117/E0120).
                        // Import/export/visibility/trait gaps add no missing evidence:
                        // every member's impl census and each impl's endpoints are checked
                        // separately, including unpaired impls and unresolved drop methods.
                        let kind: String = row.get(1)?;
                        if matches!(
                            kind.as_str(),
                            "unsupported_manifest"
                                | "unknown_activation"
                                | "unplaced_module"
                                | "duplicate_placement"
                        ) {
                            put(3, RustDropInventoryReason::ModuleUniverseOpen);
                        }
                    }
                    8 => put(4, RustDropInventoryReason::UnpairedImpl),
                    10 => {}
                    11 => {
                        let mut config = CanonicalHasher::new(b"bifrost:rust-drop-selection:v1");
                        for column in 1..6 {
                            config.value(row.get::<_, String>(column)?.as_bytes());
                        }
                        config.value(&row.get::<_, i64>(6)?.to_be_bytes());
                        if config.finish() != *config_digest.as_bytes() {
                            return Ok(None);
                        }
                    }
                    _ => return Err(StoreError::corrupt("unknown Rust Drop inventory row kind")),
                }
            }
            if header != 1 {
                return Ok(None);
            }
            if cancellation.is_cancelled() {
                inventory.reason = Some(RustDropInventoryReason::Cancelled);
                inventory.stopped = true;
                return Ok(Some(row_count));
            }
            semantic_rows.sort_unstable();
            let mut folded = CanonicalHasher::new(b"bifrost:rust-drop-placement:v1");
            folded.value(&placement);
            for row in semantic_rows {
                folded.value(&row);
            }
            placement_digests.push(folded.finish());
            inventory.reason = reason.map(|(_, reason)| reason);
            Ok(Some(row_count))
        });
        let mut crate_hash = CanonicalHasher::new(b"bifrost:rust-drop-crate-inventory:v1");
        // The certification depends on the audited standard library, so the
        // answer's identity binds the revision it was computed under.
        crate_hash.field(
            "selected_stdlib_revision",
            selected_stdlib_revision.unwrap_or_default().as_bytes(),
        );
        for digest in placement_digests {
            crate_hash.value(&digest);
        }
        let mut subjects: Vec<_> = inventory.subjects.iter().collect();
        subjects.sort_unstable();
        for (module, identity) in subjects {
            crate_hash.value(module.as_bytes());
            crate_hash.value(identity.as_bytes());
        }
        inventory.crate_digest = StableDigest::from_array(crate_hash.finish());
        match result {
            Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                inventory.reason = Some(RustDropInventoryReason::Cancelled);
                inventory.stopped = true;
                Ok(Some((inventory, charged)))
            }
            other => other.map(|result| result.map(|rows| (inventory, rows))),
        }
    }
}

#[cfg(test)]
mod macro_boundary_tests {
    use super::RustCensusMacroBoundary;
    use brokk_bifrost_rust::macro_matcher::ITEM_FREE_MACRO_STDLIB_REVISION as AUDITED;

    fn boundary(path: &[&str]) -> RustCensusMacroBoundary {
        RustCensusMacroBoundary {
            absolute: Some(false),
            shadow_possible: Some(false),
            path: Some(path.iter().map(|segment| (*segment).to_owned()).collect()),
            environment_open: Some(false),
        }
    }

    /// One table for the decision both census readers share: only a syntactic
    /// standard macro path, with no possible shadow and an open-free crate
    /// environment, under the audited standard library, leaves the census.
    #[test]
    fn only_certified_standard_macros_leave_the_census() {
        for path in [
            &["format"][..],
            &["vec"],
            &["println"],
            &["std", "format"],
            &["alloc", "vec"],
            &["core", "write"],
        ] {
            assert!(boundary(path).is_item_free(Some(AUDITED)), "{path:?}");
        }
        for path in [
            &["log", "warn"][..],
            &["include"],
            &["matches"],
            &["concat"],
            &["cfg_if"],
            &["v"],
            &["crate", "format"],
            &["std", "collections", "format"],
            &[],
        ] {
            assert!(!boundary(path).is_item_free(Some(AUDITED)), "{path:?}");
        }
        let std_format = &["std", "format"][..];
        assert!(!boundary(std_format).is_item_free(None));
        assert!(!boundary(std_format).is_item_free(Some("another-revision")));
        let mut open = boundary(std_format);
        open.absolute = Some(true);
        assert!(!open.is_item_free(Some(AUDITED)));
        for field in 0..4 {
            let mut open = boundary(std_format);
            match field {
                0 => open.absolute = None,
                1 => open.shadow_possible = Some(true),
                2 => open.path = None,
                _ => open.environment_open = Some(true),
            }
            assert!(!open.is_item_free(Some(AUDITED)), "field {field}");
        }
    }
}

#[cfg(feature = "test-support")]
impl AnalyzerStore {
    /// Temporary oracle while topologies are still written: for every selected
    /// unit, the topology values the Drop and Copy readers stop reading against
    /// the summary values that replace them. Gap rows keep their multiplicity
    /// because each one enters the Drop crate digest; the Copy header hashes the
    /// topology digest and inventory flag, so the summary's one
    /// context-publication read and its context inventory flag must carry the
    /// same values. Returns the units and topology gap rows checked and a
    /// description of each mismatch.
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "test-only frozen topology comparison"
    )]
    pub fn rust_summary_topology_parity_for_test(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<(usize, usize, Vec<String>)> {
        let conn = self.read_conn_for_workspace(snapshots)?;
        let mut statement = conn.prepare_cached(
            "SELECT hex(u.unit_key), t.publication_state,
               (SELECT json_group_array(json_array(gap_kind, subject)) FROM (
                  SELECT gap_kind, subject FROM rust_crate_gaps AS g
                  WHERE g.topology_id = u.topology_id ORDER BY 1, 2)),
               (SELECT json_group_array(json_array(gap_kind, subject)) FROM (
                  SELECT gap_kind, subject FROM rust_resolution_unit_summary_all_gaps AS g
                  WHERE g.summary_id = u.summary_id AND g.gap_kind <> 'conditional_binding'
                  ORDER BY 1, 2)),
               (SELECT json_group_array(source.rel_path)
                FROM rust_crate_container_sources AS source
                WHERE source.topology_id = u.topology_id AND NOT EXISTS (
                  SELECT 1 FROM resolution_unit_summary_members AS m
                  WHERE m.summary_id = u.summary_id AND m.blob_id = source.blob_id
                    AND m.rel_path = source.rel_path)),
               (SELECT json_group_array(hex(r.digest))
                FROM resolution_unit_summary_reads AS r
                WHERE r.summary_id = u.summary_id AND r.kind = 'context_publication'),
               hex(t.topology_digest), t.inventory_complete, c.inventory_complete
             FROM selected_rust_unit_summaries AS u
             LEFT JOIN rust_crate_topologies AS t ON t.topology_id = u.topology_id
             LEFT JOIN rust_resolution_unit_summary_contexts AS c ON c.summary_id = u.summary_id
             ORDER BY u.unit_key",
        )?;
        let mut units = 0;
        let mut gap_rows = 0;
        let mut mismatches = Vec::new();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            units += 1;
            let unit: String = row.get(0)?;
            let state: Option<String> = row.get(1)?;
            let (topology_gaps, summary_gaps): (String, String) = (row.get(2)?, row.get(3)?);
            let omitted: String = row.get(4)?;
            gap_rows += serde_json::from_str::<Vec<serde_json::Value>>(&topology_gaps)
                .map_err(|error| StoreError::corrupt(error.to_string()))?
                .len();
            if state.as_deref() != Some("complete") {
                mismatches.push(format!("{unit}: topology state {state:?}"));
            }
            if topology_gaps != summary_gaps {
                mismatches.push(format!(
                    "{unit}: topology gaps {topology_gaps} != summary gaps {summary_gaps}"
                ));
            }
            if omitted != "[]" {
                mismatches.push(format!("{unit}: container sources omitted {omitted}"));
            }
            let publications: String = row.get(5)?;
            let topology_digest: Option<String> = row.get(6)?;
            if topology_digest
                .as_ref()
                .is_none_or(|digest| publications != format!("[\"{digest}\"]"))
            {
                mismatches.push(format!(
                    "{unit}: context publication reads {publications} != topology digest {topology_digest:?}"
                ));
            }
            let (topology_inventory, context_inventory): (Option<i64>, Option<i64>) =
                (row.get(7)?, row.get(8)?);
            if topology_inventory != context_inventory {
                mismatches.push(format!(
                    "{unit}: topology inventory {topology_inventory:?} != context inventory {context_inventory:?}"
                ));
            }
        }
        Ok((units, gap_rows, mismatches))
    }
}

/// Every topology-owned table a statement reads, through views included, as
/// SQLite's authorizer reports them while preparing it. A query plan names
/// tables by alias, so plan text alone cannot rule out a topology read.
#[cfg(test)]
pub(in crate::analyzer::store) fn topology_tables_read(
    conn: &rusqlite::Connection,
    sql: &str,
) -> std::collections::BTreeSet<String> {
    use rusqlite::hooks::{AuthAction, Authorization};
    let reads = std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
    let sink = std::sync::Arc::clone(&reads);
    super::connection_authorizer::compose_guard(conn, move |ctx| {
        if let AuthAction::Read { table_name, .. } = ctx.action
            && table_name.starts_with("rust_crate_")
        {
            sink.lock().unwrap().insert(table_name.to_owned());
        }
        Authorization::Allow
    })
    .unwrap();
    conn.prepare(sql)
        .unwrap_or_else(|error| panic!("prepare {sql}: {error}"));
    conn.authorizer(None::<fn(rusqlite::hooks::AuthContext<'_>) -> Authorization>)
        .unwrap();
    std::mem::take(&mut *reads.lock().unwrap())
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest;
    use brokk_bifrost_test_macros::hardwon;

    use super::super::AnalyzerStore;
    use super::{
        RustDropCrateInventory, RustDropInventory, RustDropInventoryReason,
        RustDropInventorySubject,
    };

    #[test]
    #[hardwon(
        "#11173: a refused Current verdict replaced the subject's UnverifiedImplItems reason"
    )]
    fn refused_verdict_withholds_only_an_absence() {
        let subject = |identity: u8| RustDropInventorySubject {
            owning_unit: StableDigest::from_array([1; 32]),
            module_path: "crate".into(),
            identity_digest: StableDigest::from_array([identity; 32]),
            config_digest: StableDigest::from_array([3; 32]),
        };
        let (clean, unverified, missing) = (subject(10), subject(11), subject(12));
        let scanned = StableDigest::from_array([5; 32]);
        let inventory = RustDropCrateInventory {
            owning_unit: clean.owning_unit,
            config_digest: clean.config_digest,
            reason: None,
            summary_digest: scanned,
            crate_digest: StableDigest::from_array([4; 32]),
            subjects: [clean.clone(), unverified.clone()]
                .into_iter()
                .map(|subject| (subject.module_path, subject.identity_digest))
                .collect(),
            witnesses: Default::default(),
            unverified_subjects: [(
                unverified.owning_unit,
                unverified.module_path.clone(),
                unverified.identity_digest,
            )]
            .into(),
            stopped: false,
        };
        let reason = |answer| match answer {
            RustDropInventory::Unknown { reason, .. } => Some(reason),
            RustDropInventory::Absent { .. } => None,
            RustDropInventory::Present { .. } => panic!("no witness: {answer:?}"),
        };
        // One census answered under each verdict in turn, as memo hits are:
        // Current for the scanned summary, no verdict, and a verdict for
        // another publication. The census itself carries no verdict.
        let other = StableDigest::from_array([6; 32]);
        for (current, refused) in [(Some(scanned), false), (None, true), (Some(other), true)] {
            // Subject-specific reasons the scan proved are kept either way.
            assert_eq!(
                reason(inventory.answer_for(&unverified, current)),
                Some(RustDropInventoryReason::UnverifiedImplItems)
            );
            assert_eq!(
                reason(inventory.answer_for(&missing, current)),
                Some(RustDropInventoryReason::OwnerMissing)
            );
            assert!(!inventory.negative_withheld_by_currentness(&unverified, current));
            // Only the otherwise certified absence is withheld.
            assert_eq!(
                reason(inventory.answer_for(&clean, current)),
                refused.then_some(RustDropInventoryReason::PublicationIncomplete),
                "{current:?}"
            );
            assert_eq!(
                inventory.negative_withheld_by_currentness(&clean, current),
                refused
            );
        }
    }

    /// Drop's question, answer and overlay statements read only selected
    /// summary rows: no topology table (directly or through a view) and no
    /// scan of every unit's summary rows, under both statistics states.
    #[test]
    fn drop_inventory_statements_read_no_topology_rows() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&conn, &Default::default())
            .unwrap();
        let statements = [
            ("answer", include_str!("rust_drop_inventory_answer.sql")),
            ("question", include_str!("rust_drop_inventory_question.sql")),
            ("overlay", super::OVERLAY_AFFECTS_SQL),
            (
                "configuration directory",
                super::CONFIGURATION_DIRECTORY_SQL,
            ),
        ];
        for (name, sql) in statements {
            let tables = super::topology_tables_read(&conn, sql);
            assert!(tables.is_empty(), "{name} reads topology tables {tables:?}");
        }
        // The statistics-free state must be installed before ANALYZE runs.
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, sql) in statements {
                let mut explain = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                let unbound = explain.parameter_count();
                let plan = explain
                    .query_map(
                        rusqlite::params_from_iter(std::iter::repeat_n(
                            rusqlite::types::Null,
                            unbound,
                        )),
                        |row| row.get::<_, String>(3),
                    )
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                for step in &plan {
                    assert!(
                        !(step.starts_with("SCAN")
                            && (step.contains("rust_resolution_unit_summary_")
                                || step.contains("resolution_unit_summary_"))),
                        "{name} {state:?}: {step}: {plan:?}"
                    );
                }
            }
        }
    }
}
