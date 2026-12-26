//! Recorded walk recipes and current declarations, independent of topology digests.
use super::currentness::{
    CandidatePublication, ProbeFolds, RETAINED_MANIFEST_READ, fold_host_cfg,
    fold_retained_manifest, listing_digest, retained_manifest_fold, walk_reads,
};
use super::*;
use brokk_bifrost_rust::cargo_routes::{rust_case_fold_key, rust_omission_path_key};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) struct WalkState {
    pub forced: bool,
    pub unbounded: bool,
    pub capped: bool,
}

// True for a module-walk probe. Naming probes also contribute folded hits.
pub(in crate::analyzer::store) type Probes = BTreeMap<String, bool>;

pub(in crate::analyzer::store) struct Declaration {
    pub state: WalkState,
    pub probes: Probes,
    pub placed: BTreeSet<(String, i64)>,
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct DeclarationRef<'a> {
    pub state: WalkState,
    pub probes: &'a Probes,
    pub placed: &'a BTreeSet<(String, i64)>,
}

impl Declaration {
    fn as_ref(&self) -> DeclarationRef<'_> {
        DeclarationRef {
            state: self.state,
            probes: &self.probes,
            placed: &self.placed,
        }
    }

    fn staged(conn: &Connection, key: &[u8; 32]) -> Result<Self> {
        let state = state(conn, key)?;
        let probes = conn.prepare_cached(
            "SELECT probe_key,walk FROM temp.rust_summary_probe_inputs WHERE unit_key=?1 ORDER BY probe_key",
        )?.query_map([key.as_slice()], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let recorded: bool = conn
            .prepare_cached(
                "SELECT placements_recorded FROM temp.rust_summary_walk_inputs WHERE unit_key=?1",
            )?
            .query_row([key.as_slice()], |row| row.get(0))?;
        if !recorded {
            return Err(StoreError::stale_resolution(
                "Rust worker did not stage its placement witness",
            ));
        }
        let placed = conn
            .prepare_cached(
                "SELECT rel_path,blob_id FROM temp.rust_summary_placed_inputs WHERE unit_key=?1",
            )?
            .query_map([key.as_slice()], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Self {
            state,
            probes,
            placed,
        })
    }
}

/// Read the active and inactive source witnesses of an admitted summary.
/// An inactive input without an available selected blob cannot certify the
/// original placement set, so callers must treat it as unavailable.
pub(in crate::analyzer::store) fn summary_placed(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    summary: i64,
) -> Result<Option<BTreeSet<(String, i64)>>> {
    let mut statement = conn.prepare_cached(
        "SELECT member.rel_path,member.blob_id
         FROM main.resolution_unit_summary_members member
         JOIN main.resolution_unit_summary_placements placement
           USING(summary_id,member_ordinal)
         WHERE member.summary_id=?1
         UNION
         SELECT input.rel_path,blob.id
         FROM main.rust_resolution_unit_summary_inactive_placements placement
         JOIN main.resolution_unit_summary_input_files input
           ON input.summary_id=placement.summary_id AND input.input_ordinal=placement.input_file_ordinal
         LEFT JOIN main.workspace_file_versions selected
           ON selected.workspace_id=?2 AND selected.lang='rust' AND selected.generation=?3
          AND selected.rel_path=input.rel_path AND selected.input_kind='source'
          AND selected.valid_from<=?4 AND (selected.valid_until IS NULL OR ?4<selected.valid_until)
          AND COALESCE(selected.file_present,1)=1
         LEFT JOIN main.blobs blob ON blob.blob_oid=selected.blob_oid AND blob.lang='rust'
          AND blob.generation=selected.generation AND blob.parse_variant=x''
         WHERE placement.summary_id=?1",
    )?;
    let mut rows = statement.query(params![
        summary,
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        snapshot.revision,
    ])?;
    let mut placed = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let Some(blob) = row.get::<_, Option<i64>>(1)? else {
            return Ok(None);
        };
        placed.insert((row.get(0)?, blob));
    }
    Ok(Some(placed))
}

pub(in crate::analyzer::store) fn prepare(conn: &Connection) -> Result<()> {
    conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS rust_summary_walk_inputs(
        unit_key BLOB PRIMARY KEY,forced INTEGER NOT NULL,walk_unbounded INTEGER NOT NULL,
        depth_capped INTEGER NOT NULL,placements_recorded INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_placed_inputs(
        unit_key BLOB NOT NULL,rel_path TEXT NOT NULL,blob_id INTEGER NOT NULL,
        PRIMARY KEY(unit_key,rel_path,blob_id)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_probe_inputs(
        unit_key BLOB NOT NULL,probe_key TEXT NOT NULL,walk INTEGER NOT NULL,PRIMARY KEY(unit_key,probe_key)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_selected_folded(
        fold_key TEXT NOT NULL,rel_path TEXT NOT NULL,oid TEXT NOT NULL,
        PRIMARY KEY(fold_key,rel_path)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS temp.rust_summary_selected_exact
        ON rust_summary_selected_folded(rel_path,oid);
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_expected_reads(
        unit_key BLOB NOT NULL,key_digest BLOB NOT NULL,digest BLOB NOT NULL,
        PRIMARY KEY(unit_key,key_digest)) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_snapshot_inputs(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),workspace_id TEXT NOT NULL,
        generation INTEGER NOT NULL,revision INTEGER NOT NULL,retained BLOB NOT NULL,
        listing BLOB NOT NULL,listing_conditional INTEGER NOT NULL);
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_listing_failures(
        ordinal INTEGER PRIMARY KEY,prefix TEXT NOT NULL,reason TEXT NOT NULL);
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_host_inputs(
        directory TEXT PRIMARY KEY,digest BLOB NOT NULL) WITHOUT ROWID;")?;
    super::walk_receipt::prepare(conn)?;
    clear(conn)
}

pub(super) fn clear(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "DELETE FROM temp.rust_summary_snapshot_inputs;
        DELETE FROM temp.rust_summary_listing_failures;
        DELETE FROM temp.rust_summary_host_inputs;
        DELETE FROM temp.rust_summary_expected_reads;
        DELETE FROM temp.rust_summary_walk_inputs;
        DELETE FROM temp.rust_summary_placed_inputs;
        DELETE FROM temp.rust_summary_probe_inputs;
        DELETE FROM temp.rust_summary_selected_folded;",
    )?;
    super::walk_receipt::clear(conn)
}

pub(in crate::analyzer::store) fn stage(
    conn: &Connection,
    key: &[u8; 32],
    state: WalkState,
    probes: Probes,
) -> Result<()> {
    conn.prepare_cached(
        "INSERT OR REPLACE INTO temp.rust_summary_walk_inputs(unit_key,forced,walk_unbounded,depth_capped) VALUES(?1,?2,?3,?4)",
    )?
    .execute(params![
        key.as_slice(),
        state.forced,
        state.unbounded,
        state.capped
    ])?;
    conn.prepare_cached("DELETE FROM temp.rust_summary_expected_reads WHERE unit_key=?1")?
        .execute([key.as_slice()])?;
    conn.prepare_cached("DELETE FROM temp.rust_summary_probe_inputs WHERE unit_key=?1")?
        .execute([key.as_slice()])?;
    for (probe, walk) in override_probes(probes) {
        conn.prepare_cached("INSERT INTO temp.rust_summary_probe_inputs VALUES(?1,?2,?3)")?
            .execute(params![key.as_slice(), probe, walk])?;
    }
    Ok(())
}

/// Hand the producing walk's exact active and inactive source set to the
/// summary writer, including an explicit marker for an empty set.
pub(in crate::analyzer::store) fn stage_placed(
    conn: &Connection,
    key: &[u8; 32],
    placed: &BTreeSet<(String, i64)>,
) -> Result<()> {
    conn.prepare_cached("DELETE FROM temp.rust_summary_placed_inputs WHERE unit_key=?1")?
        .execute([key.as_slice()])?;
    let mut insert = conn.prepare_cached(
        "INSERT INTO temp.rust_summary_placed_inputs(unit_key,rel_path,blob_id) VALUES(?1,?2,?3)",
    )?;
    for (path, blob) in placed {
        insert.execute(params![key.as_slice(), path, blob])?;
    }
    let updated = conn
        .prepare_cached(
            "UPDATE temp.rust_summary_walk_inputs SET placements_recorded=1 WHERE unit_key=?1",
        )?
        .execute([key.as_slice()])?;
    assert_eq!(updated, 1, "placement handoff needs a staged walk");
    Ok(())
}

pub(in crate::analyzer::store) fn override_probes(probes: Probes) -> Probes {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(probe) = super::PATH_PROBE_OVERRIDE
        .lock()
        .expect("path probe override lock")
        .as_ref()
    {
        return [(probe.clone(), true)].into();
    }
    probes
}

/// Record the unit's verified walk recipe for `summary`, and report whether
/// this pass staged walk evidence for the unit, so that only a publication
/// with evidence pays for the receipt writer. An attested hit stages none.
pub(in crate::analyzer::store) fn write_state(
    conn: &Connection,
    key: &[u8; 32],
    summary: i64,
) -> Result<(usize, bool)> {
    // The shared header has already been sealed. Its UPDATE trigger invalidates
    // the old recipe; only this producer can restore a recorded state afterward.
    let staged_evidence = conn
        .prepare_cached(
            "INSERT OR REPLACE INTO rust_resolution_unit_summary_walk_state
        SELECT ?2,forced,walk_unbounded,depth_capped
        FROM temp.rust_summary_walk_inputs WHERE unit_key=?1
        RETURNING EXISTS(SELECT 1 FROM temp.rust_summary_walk_evidence
                         WHERE unit_key=?1 AND backfill_summary IS NULL)",
        )?
        .query_row(params![key.as_slice(), summary], |row| {
            row.get::<_, bool>(0)
        })
        .optional()?;
    let staged_evidence = staged_evidence.ok_or_else(|| {
        StoreError::new(format!(
            "a Rust publication requires its current verified walk recipe in temp.rust_summary_walk_inputs: {key:?}"
        ))
    })?;
    Ok((1, staged_evidence))
}

#[cfg_attr(test, allow(dead_code))]
pub(in crate::analyzer::store) fn state(conn: &Connection, key: &[u8; 32]) -> Result<WalkState> {
    let state=conn.prepare_cached("SELECT forced,walk_unbounded,depth_capped FROM temp.rust_summary_walk_inputs WHERE unit_key=?1")?
        .query_row([key.as_slice()],|row|Ok(WalkState {
            forced:row.get(0)?,unbounded:row.get(1)?,capped:row.get(2)?,
        })).optional()?;
    state.ok_or_else(|| {
        StoreError::new(format!(
            "missing verified walk declaration in temp.rust_summary_walk_inputs for {key:?}"
        ))
    })
}

const DECLARED_SOURCE_PATHS_SQL: &str = "SELECT files.rel_path,files.blob_oid
        FROM workspace_file_versions files
        WHERE files.workspace_id=?1 AND files.lang='rust' AND files.input_kind='source' AND files.generation=?2
          AND files.valid_from<=?3 AND (files.valid_until IS NULL OR ?3<files.valid_until)
          AND COALESCE(files.file_present,1)=1 ORDER BY files.rel_path";

pub(in crate::analyzer::store) fn select_paths(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<()> {
    // Once per pass, not once per unit. Exact spellings survive the fold bucket.
    conn.execute_batch("DELETE FROM temp.rust_summary_selected_folded;")?;
    let mut stmt = conn.prepare_cached(DECLARED_SOURCE_PATHS_SQL)?;
    let mut rows = stmt.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        snapshot.revision
    ])?;
    let cancellation = crate::CancellationToken::default();
    let mut batch = Vec::with_capacity(64);
    loop {
        for _ in 0..64 {
            let Some(row) = rows.next()? else {
                break;
            };
            let path: String = row.get(0)?;
            batch.push((rust_case_fold_key(&path), path, row.get::<_, String>(1)?));
        }
        if batch.is_empty() {
            break;
        }
        assert!(super::super::row_batch::insert_typed_rows(
            conn,
            "INSERT INTO temp.rust_summary_selected_folded VALUES",
            "(?, ?, ?)",
            &batch,
            &cancellation,
        )?);
        batch.clear();
    }
    snapshot_inputs(conn, snapshot)?;
    Ok(())
}

struct ProbeFile {
    path: String,
    selected: Option<(String, Option<i64>)>,
}

fn collect_reads(
    conn: &Connection,
    key: &[u8; 32],
    declaration: DeclarationRef<'_>,
    inputs: &SnapshotInputs,
    host: [u8; 32],
    mut hits: impl FnMut(&str) -> Result<Vec<(String, String, Option<i64>)>>,
    mut publication_state: impl FnMut(i64) -> Result<Option<String>>,
) -> Result<(Vec<UnitRead>, Vec<ProbeFile>)> {
    let DeclarationRef {
        state,
        probes,
        placed,
    } = declaration;
    let mut reads = Vec::new();
    let mut record = |name: &str, digest: [u8; 32]| {
        reads.push(UnitRead {
            kind: "configuration",
            key_digest: read_key(name, Some(&lower_hex_string(key))),
            digest,
        });
    };
    for (name, digest) in walk_reads(state) {
        record(name, digest);
    }
    let mut folds = ProbeFolds::new();
    let mut files = Vec::new();
    let mut placed_paths = BTreeSet::new();
    for probe in probes.keys() {
        folds.candidate(probe);
        let hits = hits(probe)?;
        if hits.is_empty() {
            files.push(ProbeFile {
                path: probe.clone(),
                selected: None,
            });
        }
        for (path, oid, blob) in hits {
            let published = blob.map(&mut publication_state).transpose()?.flatten();
            let publication = match (blob, published.as_deref()) {
                (_, Some(value)) => CandidatePublication::Published(value),
                (Some(_), None) => CandidatePublication::ManifestMissing,
                (None, None) => CandidatePublication::BlobMissing,
            };
            folds.hit(&path, &oid, publication);
            if placed_paths.insert(path.clone()) {
                files.push(ProbeFile {
                    path,
                    selected: Some((oid, blob)),
                });
            }
        }
    }
    let (probe_reads, mut publication) = folds.finish_probes();
    for (name, digest) in probe_reads {
        record(name, digest);
    }
    let listing = match &inputs.conditional_failures {
        Some(failures) if !state.unbounded => listing_digest(Some(failures), |prefix, reason| {
            let omitted = PathBuf::from(rust_omission_path_key(prefix));
            reason != "omission: SymlinkToDirectory"
                || probes.iter().any(|(probe, _walk)| {
                    Path::new(&rust_omission_path_key(probe)).starts_with(&omitted)
                })
        }),
        _ => inputs.listing,
    };
    record("rust-legacy-listing", listing);

    // Preserve the topology query's path/OID/parse-variant ordering. A
    // source mounted more than once contributes one record for each path/blob.
    let encoded = serde_json::to_string(placed).expect("paths and blob IDs serialize");
    let mut statement = conn.prepare_cached(
        "SELECT entry.value->>0 AS path, blob.blob_oid, blob.parse_variant, blob.id
         FROM json_each(?1) entry JOIN blobs blob ON blob.id=entry.value->>1
         ORDER BY path,blob.blob_oid,blob.parse_variant,blob.id",
    )?;
    let mut rows = statement.query([encoded])?;
    while let Some(row) = rows.next()? {
        let path: String = row.get(0)?;
        let oid: String = row.get(1)?;
        let variant: Vec<u8> = row.get(2)?;
        let state = publication_state(row.get(3)?)?;
        publication.publication(&path, &oid, &variant, state.as_deref());
    }
    record("rust-source-fact-publication", publication.finish());
    record(RETAINED_MANIFEST_READ, inputs.retained);
    record("rust-acquired-host-cfg", host);
    Ok((reads, files))
}

// Receipt collection can run within an existing writer transaction. Only
// summary-key construction needs a probe's persisted surface value.
fn collect_probe_files(
    conn: &Connection,
    probes: Vec<ProbeFile>,
    files: &mut Vec<UnitInputFile>,
    member_input: impl Fn(&Connection, i64, &str) -> Result<Option<MemberInput>>,
) -> Result<Option<()>> {
    for ProbeFile { path, selected } in probes {
        let value = match selected {
            Some((oid, Some(blob))) => match member_input(conn, blob, &oid)? {
                Some(MemberInput::Surface(value)) => InputFileValue::Fingerprint(value),
                Some(MemberInput::NoFactsOid(oid)) => InputFileValue::NoFactsOid(oid),
                None => return Ok(None),
            },
            Some((oid, None)) => InputFileValue::NoFactsOid(oid),
            None => InputFileValue::Absent,
        };
        files.push(UnitInputFile {
            role: UnitSummaryInputRole::PathProbe,
            rel_path: path,
            value,
        });
    }
    Ok(Some(()))
}

/// Publish the missing surface set of a Rust input that has admitted facts.
pub(super) fn materialized_fingerprint(conn: &Connection, blob: i64) -> Result<[u8; 32]> {
    super::super::unit_summaries::member_surface_fingerprint(conn, "rust", blob)?.ok_or_else(|| {
        StoreError::missing_required_source_facts(format!(
            "Rust admitted input has no current surface fingerprint: blob={blob}"
        ))
    })
}

/// Only the writer can publish a missing surface fingerprint. Retry the summary
/// turn there without repeating native production.
pub(super) fn needs_writer_materialization() -> StoreError {
    StoreError::stale_resolution(
        "Rust worker input needs a writer-materialized surface fingerprint",
    )
}

fn materialize_probe_files(
    conn: &Connection,
    probes: Vec<ProbeFile>,
    files: &mut Vec<UnitInputFile>,
) -> Result<()> {
    collect_probe_files(conn, probes, files, |conn, blob, oid| {
        if let Some(input) =
            super::super::unit_summaries::member_input_selected(conn, "rust", blob, oid)?
        {
            return Ok(Some(input));
        }
        materialized_fingerprint(conn, blob).map(|value| Some(MemberInput::Surface(value)))
    })?
    .ok_or_else(|| StoreError::new("the writer failed to materialize missing member inputs"))?;
    Ok(())
}

fn collect_staged_reads(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    key: &[u8; 32],
) -> Result<(Vec<UnitRead>, Vec<ProbeFile>)> {
    let declaration = Declaration::staged(conn, key)?;
    let inputs = cached_snapshot_inputs(conn, snapshot)?;
    let directory: String = conn
        .prepare_cached(
            "SELECT configuration_directory FROM temp.rust_discovery_features WHERE unit_key=?1",
        )?
        .query_row([key.as_slice()], |row| row.get(0))?;
    let host = host_digest(conn, snapshot, &directory)?;
    let mut hits_statement = conn.prepare_cached(
        "SELECT selected.rel_path,selected.oid,blobs.id FROM temp.rust_summary_selected_folded selected
         LEFT JOIN blobs ON blobs.blob_oid=selected.oid AND blobs.lang='rust' AND blobs.generation=?2 AND blobs.parse_variant=x''
         WHERE selected.fold_key=?1 ORDER BY selected.rel_path",
    )?;
    collect_reads(
        conn,
        key,
        declaration.as_ref(),
        &inputs,
        host,
        |probe| {
            Ok(hits_statement
                .query_map(params![probe, snapshot.generation.get()], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?
                .collect::<rusqlite::Result<_>>()?)
        },
        |blob| super::super::rust_crates::source_fact_publication(conn, blob),
    )
}

pub(in crate::analyzer::store) struct SelectedDeclarations<'a> {
    inputs: SnapshotInputs,
    folded: BTreeMap<String, Vec<(&'a str, &'a str)>>,
}

impl<'a> SelectedDeclarations<'a> {
    pub fn new(inputs: SnapshotInputs, paths: &'a [(String, String)]) -> Self {
        let mut folded: BTreeMap<_, Vec<_>> = BTreeMap::new();
        // These are the selected source rows in exact-path order. The schema
        // permits a file_present marker only on configuration inputs.
        for (path, oid) in paths {
            folded
                .entry(rust_case_fold_key(path))
                .or_default()
                .push((path.as_str(), oid.as_str()));
        }
        Self::from_folded(inputs, folded)
    }

    pub(super) fn from_folded(
        inputs: SnapshotInputs,
        folded: BTreeMap<String, Vec<(&'a str, &'a str)>>,
    ) -> Self {
        Self { inputs, folded }
    }

    pub fn contains_folded_path(&self, path: &str) -> bool {
        self.folded.contains_key(path)
    }

    /// The selected paths whose case-fold key is `key`, in exact-path order,
    /// with their OIDs.
    pub fn folded_bucket(&self, key: &str) -> &[(&'a str, &'a str)] {
        self.folded.get(key).map_or(&[], Vec::as_slice)
    }
}

pub(in crate::analyzer::store) static SELECTED_PROBE_INPUTS_SQL: LazyLock<String> = LazyLock::new(
    || {
        let admission = super::super::surface_relations::admitted_surface_identity_sql(
            super::super::surface_relations::RUST_BATCH_SOURCE_HEADER,
            "blob.id",
            "?5",
            "?6",
        );
        format!("SELECT requested.value, blob.id, manifest.publication_state, surface.fingerprint,
       CASE WHEN blob.id IS NOT NULL AND surface.fingerprint IS NULL THEN
         (EXISTS({admission}) OR EXISTS(SELECT 1 FROM source_fact_manifests any_manifest WHERE any_manifest.blob_id=blob.id)) ELSE 0 END
     FROM json_each(?1) requested
     LEFT JOIN blobs blob ON blob.blob_oid=requested.value AND blob.lang='rust'
       AND blob.generation=?2 AND blob.parse_variant=x''
     LEFT JOIN source_fact_manifests manifest ON manifest.blob_id=blob.id
       AND manifest.facts_version=?4 AND manifest.structural_format_identity IS ?6
     LEFT JOIN surface_sets surface ON surface.blob_id=blob.id AND surface.list_digest=?3
       AND surface.generation=blob.generation AND surface.source_facts_version=?4
       AND surface.go_source_version IS NULL AND surface.producer_epoch=?5
       AND surface.publication_witness=(SELECT publication_witness FROM blob_meta WHERE blob_id=blob.id)
       AND EXISTS({admission})")
    },
);

pub(in crate::analyzer::store) static SELECTED_PLACED_PUBLICATIONS_SQL: LazyLock<String> =
    LazyLock::new(|| {
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            crate::analyzer::Language::Rust,
        );
        let witness = identity
            .witness
            .map(|w| {
                format!(
                    "x'{}'",
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&w)
                )
            })
            .unwrap_or_else(|| "NULL".to_owned());
        format!(
            "SELECT requested.value, manifest.publication_state FROM json_each(?1) requested
     LEFT JOIN source_fact_manifests manifest ON manifest.blob_id=requested.value
       AND manifest.facts_version={} AND manifest.structural_format_identity IS {witness}",
            identity.facts_version
        )
    });

struct ProbeInput {
    blob: Option<i64>,
    fingerprint: Option<Vec<u8>>,
    admitted: bool,
}

pub(super) fn selected_folded_paths(
    conn: &Connection,
    mut check_cancel: impl FnMut() -> Result<()>,
) -> Result<BTreeMap<String, Vec<(String, String)>>> {
    let mut statement = conn.prepare_cached(super::currentness::SELECTED_SOURCE_PATHS_SQL)?;
    let mut rows = statement.query([])?;
    let mut folded: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        check_cancel()?;
        let path: String = row.get(0)?;
        folded
            .entry(rust_case_fold_key(&path))
            .or_default()
            .push((path, row.get(1)?));
    }
    Ok(folded)
}

/// Inputs for one visited unit, read in the walk's existing transaction.
/// The maps never outlive that unit's read or authorize a later selection.
pub(in crate::analyzer::store) struct SelectedProbeInputs {
    probes: HashMap<String, ProbeInput>,
    publications: HashMap<i64, Option<String>>,
}

impl SelectedProbeInputs {
    pub(super) fn load(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        declaration: &Declaration,
        folded_paths: Option<&BTreeMap<String, Vec<(String, String)>>>,
        mut check_cancel: impl FnMut() -> Result<()>,
    ) -> Result<Self> {
        let placed: BTreeSet<i64> = declaration.placed.iter().map(|(_, blob)| *blob).collect();
        let oids: BTreeSet<&str> = declaration
            .probes
            .keys()
            .filter_map(|fold| folded_paths?.get(fold))
            .flatten()
            .map(|(_, oid)| oid.as_str())
            .collect();
        let mut probes = HashMap::new();
        let mut publications = HashMap::new();
        if !oids.is_empty() {
            let encoded = serde_json::to_string(&oids).expect("OIDs serialize");
            let list = super::super::surface_relations::surface_list_digest("rust");
            let mut statement = conn.prepare_cached(&SELECTED_PROBE_INPUTS_SQL)?;
            let mut rows = statement.query(params![
                encoded,
                snapshot.generation.get(),
                list.as_slice(),
                brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                    crate::analyzer::Language::Rust
                )
                .facts_version,
                super::super::resolution::resolution_bundle_epoch(crate::analyzer::Language::Rust),
                brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                    crate::analyzer::Language::Rust
                )
                .witness
                .as_ref()
                .map(|w| w.as_slice()),
            ])?;
            while let Some(row) = rows.next()? {
                check_cancel()?;
                let oid: String = row.get(0)?;
                let blob: Option<i64> = row.get(1)?;
                if let Some(blob) = blob {
                    publications.insert(blob, row.get(2)?);
                }
                probes.insert(
                    oid,
                    ProbeInput {
                        blob,
                        fingerprint: row.get(3)?,
                        admitted: row.get(4)?,
                    },
                );
            }
        }
        if !placed.is_empty() {
            let encoded = serde_json::to_string(&placed).expect("blob IDs serialize");
            let mut statement = conn.prepare_cached(&SELECTED_PLACED_PUBLICATIONS_SQL)?;
            let mut rows = statement.query([encoded])?;
            while let Some(row) = rows.next()? {
                check_cancel()?;
                publications.insert(row.get(0)?, row.get(1)?);
            }
        }
        Ok(Self {
            probes,
            publications,
        })
    }

    fn publication(&self, conn: &Connection, blob: i64) -> Result<Option<String>> {
        #[cfg(any(test, feature = "test-support"))]
        if super::super::rust_crates::missing_fact_publication_is_forced() {
            return Ok(None);
        }
        match self.publications.get(&blob) {
            Some(publication) => Ok(publication.clone()),
            None => super::super::rust_crates::source_fact_publication(conn, blob),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::analyzer::store) fn collect_selected_reads(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    key: &[u8; 32],
    declaration: &Declaration,
    selection: &SelectedDeclarations<'_>,
    directory: &str,
    files: &mut Vec<UnitInputFile>,
    batch: Option<&SelectedProbeInputs>,
) -> Result<Option<Vec<UnitRead>>> {
    let (reads, probes) = collect_selected_probe_reads(
        conn,
        snapshot,
        key,
        declaration.as_ref(),
        selection,
        directory,
        batch,
    )?;
    let complete = collect_probe_files(conn, probes, files, |conn, blob, oid| {
        if let Some(input) = batch.and_then(|batch| batch.probes.get(oid))
            && input.blob == Some(blob)
        {
            if let Some(fingerprint) = &input.fingerprint {
                return Ok(Some(MemberInput::Surface(digest_from_row(
                    fingerprint.clone(),
                )?)));
            }
            return Ok((!input.admitted).then(|| MemberInput::NoFactsOid(oid.to_owned())));
        }
        super::super::unit_summaries::member_input_selected(conn, "rust", blob, oid)
    })?;
    Ok(complete.map(|()| reads))
}

/// Assemble the worker's declaration inputs using the writer's materialization
/// contract, while reading only its frozen selection and pinned main snapshot.
pub(in crate::analyzer::store) fn selected_derivation_reads(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    key: &[u8; 32],
    declaration: DeclarationRef<'_>,
    selection: &SelectedDeclarations<'_>,
    directory: &str,
    files: &mut Vec<UnitInputFile>,
) -> Result<Vec<UnitRead>> {
    let (reads, probes) =
        collect_selected_probe_reads(conn, snapshot, key, declaration, selection, directory, None)?;
    if collect_probe_files(conn, probes, files, |conn, blob, oid| {
        super::super::unit_summaries::member_input_selected(conn, "rust", blob, oid)
    })?
    .is_none()
    {
        return Err(needs_writer_materialization());
    }
    Ok(reads)
}

#[allow(clippy::too_many_arguments)]
fn collect_selected_probe_reads(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    key: &[u8; 32],
    declaration: DeclarationRef<'_>,
    selection: &SelectedDeclarations<'_>,
    directory: &str,
    batch: Option<&SelectedProbeInputs>,
) -> Result<(Vec<UnitRead>, Vec<ProbeFile>)> {
    let host = selected_host_digest(conn, snapshot, directory)?;
    let mut selected_blob = conn.prepare_cached(
        "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust' AND generation=?2 AND parse_variant=x''",
    )?;
    collect_reads(
        conn,
        key,
        declaration,
        &selection.inputs,
        host,
        |probe| {
            selection
                .folded
                .get(probe)
                .into_iter()
                .flatten()
                .map(|&(path, oid)| {
                    let blob = match batch.and_then(|batch| batch.probes.get(oid)) {
                        Some(input) => input.blob,
                        None => selected_blob
                            .query_row(params![oid, snapshot.generation.get()], |row| row.get(0))
                            .optional()?,
                    };
                    Ok((path.to_owned(), oid.to_owned(), blob))
                })
                .collect()
        },
        |blob| match batch {
            Some(batch) => batch.publication(conn, blob),
            None => super::super::rust_crates::source_fact_publication(conn, blob),
        },
    )
}

pub(in crate::analyzer::store) struct SnapshotInputs {
    retained: [u8; 32],
    listing: [u8; 32],
    conditional_failures: Option<Vec<(String, String)>>,
}

fn cached_snapshot_inputs(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<SnapshotInputs> {
    let (workspace, generation, revision, retained, listing, conditional): (
        String,
        i64,
        i64,
        _,
        _,
        bool,
    ) = conn
        .prepare_cached(
            "SELECT workspace_id,generation,revision,retained,listing,listing_conditional
             FROM temp.rust_summary_snapshot_inputs WHERE singleton=1",
        )?
        .query_row([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })?;
    assert_eq!(
        (workspace.as_str(), generation, revision),
        (
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision
        ),
        "declared inputs belong to one selected snapshot per pass",
    );
    let conditional_failures = if conditional {
        Some(
            conn.prepare_cached(
                "SELECT prefix,reason FROM temp.rust_summary_listing_failures ORDER BY ordinal",
            )?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?,
        )
    } else {
        None
    };
    Ok(SnapshotInputs {
        retained,
        listing,
        conditional_failures,
    })
}

pub(in crate::analyzer::store) fn selected_snapshot_inputs(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    failures: Option<Vec<(String, String)>>,
) -> Result<SnapshotInputs> {
    let retained = match super::super::workspace_inputs::read_rust_snapshot_manifest_set_digest(
        conn, snapshot,
    )? {
        super::super::workspace_inputs::RetainedManifestSet::Recorded(digest) => digest,
        super::super::workspace_inputs::RetainedManifestSet::Unavailable => {
            let mut retained = retained_manifest_fold();
            let mut statement = conn.prepare_cached(
                "SELECT files.rel_path,source.content_oid IS NOT NULL
                FROM workspace_file_versions files LEFT JOIN workspace_input_sources source
                  ON source.content_oid=files.blob_oid
                WHERE files.workspace_id=?1 AND files.lang='rust' AND files.generation=?2
                  AND files.valid_from<=?3 AND (files.valid_until IS NULL OR ?3<files.valid_until)
                  AND COALESCE(files.file_present,1)=1
                  AND (files.rel_path='Cargo.toml' OR files.rel_path LIKE '%/Cargo.toml')
                ORDER BY files.rel_path",
            )?;
            let mut rows = statement.query(params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision
            ])?;
            while let Some(row) = rows.next()? {
                fold_retained_manifest(&mut retained, &row.get::<_, String>(0)?, row.get(1)?);
            }
            retained.finish()
        }
    };
    Ok(snapshot_inputs_with_retained(retained, failures))
}

pub(super) fn snapshot_inputs_with_retained(
    retained: [u8; 32],
    mut failures: Option<Vec<(String, String)>>,
) -> SnapshotInputs {
    if let Some(failures) = &mut failures {
        failures.sort();
    }
    let listing = listing_digest(failures.as_deref(), |_, _| true);
    let conditional_failures = failures.filter(|failures| {
        failures
            .iter()
            .any(|(_, reason)| reason == "omission: SymlinkToDirectory")
    });
    SnapshotInputs {
        retained,
        listing,
        conditional_failures,
    }
}

fn snapshot_inputs(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
    let failures = AnalyzerStore::rust_source_listing_failures_on(
        conn,
        snapshot,
        super::super::rust_source_listing_derivation_identity(),
    )?;
    let inputs = selected_snapshot_inputs(conn, snapshot, failures)?;
    if let Some(failures) = &inputs.conditional_failures {
        let mut statement =
            conn.prepare_cached("INSERT INTO temp.rust_summary_listing_failures VALUES(?1,?2,?3)")?;
        for (ordinal, (prefix, reason)) in failures.iter().enumerate() {
            statement.execute(params![ordinal, prefix, reason])?;
        }
    }
    conn.prepare_cached(
        "INSERT INTO temp.rust_summary_snapshot_inputs VALUES(1,?1,?2,?3,?4,?5,?6)",
    )?
    .execute(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        snapshot.revision,
        inputs.retained.as_slice(),
        inputs.listing.as_slice(),
        inputs.conditional_failures.is_some()
    ])?;
    Ok(())
}

fn host_digest(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    directory: &str,
) -> Result<[u8; 32]> {
    if let Some(digest) = conn
        .prepare_cached("SELECT digest FROM temp.rust_summary_host_inputs WHERE directory=?1")?
        .query_row([directory], |row| row.get(0))
        .optional()?
    {
        return Ok(digest);
    }
    let digest = selected_host_digest(conn, snapshot, directory)?;
    conn.prepare_cached("INSERT INTO temp.rust_summary_host_inputs VALUES(?1,?2)")?
        .execute(params![directory, digest.as_slice()])?;
    Ok(digest)
}

fn selected_host_digest(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    directory: &str,
) -> Result<[u8; 32]> {
    // Read host facts only from the exact acquired Cargo view selected for this
    // snapshot. Re-acquiring process/host configuration here would mix owners.
    let configuration = super::super::rust_acquired_cargo_config::host_cfg_atoms_at_directory(
        conn,
        snapshot,
        Path::new(directory),
    )?;
    Ok(fold_host_cfg(configuration))
}

const HYDRATE_UNITS_SQL: &str = "SELECT units.crate_key,rust_version.summary_id,
                    walk.forced,walk.walk_unbounded,walk.depth_capped,
                    features.unit_key IS NOT NULL
             FROM temp.rust_unit_summary_units units
             LEFT JOIN temp.rust_unit_summary_scheduler_slots slot ON slot.crate_key=units.crate_key
             LEFT JOIN main.resolution_unit_summary_versions version ON version.unit_key=units.crate_key
               AND version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
               AND version.profile_digest=zeroblob(32)
               AND version.valid_from<=?3 AND (version.valid_until IS NULL OR ?3<version.valid_until)
             LEFT JOIN main.rust_resolution_unit_summary_versions rust_version
               ON rust_version.workspace_id=version.workspace_id AND rust_version.lang=version.lang
               AND rust_version.generation=version.generation AND rust_version.unit_key=version.unit_key
               AND rust_version.profile_digest=version.profile_digest
               AND rust_version.valid_from=version.valid_from AND rust_version.summary_id=version.summary_id
               AND (slot.crate_key IS NULL OR slot.summary_id=rust_version.summary_id)
             LEFT JOIN main.rust_resolution_unit_summary_walk_state walk
               ON walk.summary_id=rust_version.summary_id
             LEFT JOIN temp.rust_discovery_features features ON features.unit_key=units.crate_key
             WHERE units.pending=0 AND units.selected_unit_id IS NOT NULL ORDER BY units.unit_id";

/// Retained recipes are admissible only for an owner the scoped topology pass
/// proved unchanged, with unchanged sources, candidate selection, publications
/// and feature projection. Manifest/configuration edits schedule a full walk.
/// The role is always recomputed from current retained manifest bytes.
pub(in crate::analyzer::store) fn hydrate(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Vec<[u8; 32]>> {
    select_paths(conn, snapshot)?;
    let units = conn
        .prepare_cached(HYDRATE_UNITS_SQL)?
        .query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision
            ],
            |row| {
                Ok((
                    row.get::<_, [u8; 32]>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<bool>>(2)?,
                    row.get::<_, Option<bool>>(3)?,
                    row.get::<_, Option<bool>>(4)?,
                    row.get::<_, bool>(5)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut unknown = Vec::new();
    for (key, summary, forced, unbounded, capped, has_features) in units {
        let (Some(summary), Some(forced), Some(unbounded), Some(capped), true) =
            (summary, forced, unbounded, capped, has_features)
        else {
            unknown.push(key);
            continue;
        };
        if super::super::rust_crates::declared_forced_value(forced) != forced {
            unknown.push(key);
            continue;
        }
        let source_changed:bool=conn.prepare_cached("SELECT EXISTS(
            SELECT 1 FROM resolution_unit_summary_members member JOIN blobs blob ON blob.id=member.blob_id
            WHERE member.summary_id=?1 AND NOT EXISTS(SELECT 1 FROM temp.rust_summary_selected_folded selected
                WHERE selected.rel_path=member.rel_path AND selected.oid=blob.blob_oid))")?
            .query_row([summary],|row|row.get(0))?;
        if source_changed {
            unknown.push(key);
            continue;
        }
        // Retained input files record the union. If a naming-only probe
        // changes the conditional listing digest, the receipt comparison
        // below requests a fresh walk.
        let probes=conn.prepare_cached("SELECT rel_path FROM resolution_unit_summary_input_files WHERE summary_id=?1 AND source_role='path_probe' ORDER BY rel_path")?
            .query_map([summary],|row|row.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter().map(|path|(rust_case_fold_key(&path), true)).collect();
        let Some(placed) = summary_placed(conn, snapshot, summary)? else {
            unknown.push(key);
            continue;
        };
        stage(
            conn,
            &key,
            WalkState {
                forced,
                unbounded,
                capped,
            },
            probes,
        )?;
        stage_placed(conn, &key, &placed)?;
        let (current, probes) = collect_staged_reads(conn, snapshot, &key)?;
        materialize_probe_files(conn, probes, &mut Vec::new())?;
        let mut same = true;
        for read in &current {
            same &= conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM resolution_unit_summary_reads WHERE summary_id=?1 AND kind=?2 AND key_digest=?3 AND digest=?4)")?
                .query_row(params![summary,read.kind,read.key_digest.as_slice(),read.digest.as_slice()],|row|row.get::<_,bool>(0))?;
        }
        // Feature activation changes can alter the walked frontier too.
        same &= conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM resolution_unit_summary_reads read
            JOIN temp.rust_discovery_features feature ON feature.unit_key=?2
            WHERE read.summary_id=?1 AND read.key_digest=?3 AND read.digest=feature.projection_digest)")?
            .query_row(params![summary,key.as_slice(),read_key("rust-feature-projection",Some(&lower_hex_string(&key))).as_slice()],|row|row.get::<_,bool>(0))?;
        if !same {
            conn.prepare_cached("DELETE FROM temp.rust_summary_walk_inputs WHERE unit_key=?1")?
                .execute([key.as_slice()])?;
            conn.prepare_cached("DELETE FROM temp.rust_summary_placed_inputs WHERE unit_key=?1")?
                .execute([key.as_slice()])?;
            unknown.push(key);
        } else {
            note_reads(conn, &key, &current)?;
        }
    }
    Ok(unknown)
}

fn note_reads(conn: &Connection, key: &[u8; 32], reads: &[UnitRead]) -> Result<()> {
    for read in reads {
        conn.prepare_cached(
            "INSERT OR REPLACE INTO temp.rust_summary_expected_reads VALUES(?1,?2,?3)",
        )?
        .execute(params![
            key.as_slice(),
            read.key_digest.as_slice(),
            read.digest.as_slice()
        ])?;
    }
    Ok(())
}

pub(in crate::analyzer::store) fn note_worker_reads(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    key: &[u8; 32],
) -> Result<()> {
    let (reads, _) = collect_staged_reads(conn, snapshot, key)?;
    note_reads(conn, key, &reads)
}

pub(in crate::analyzer::store) fn reads(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    key: &[u8; 32],
    files: &mut Vec<UnitInputFile>,
) -> Result<Vec<UnitRead>> {
    let (reads, probes) = collect_staged_reads(conn, snapshot, key)?;
    let count: i64 = conn
        .prepare_cached("SELECT count(*) FROM temp.rust_summary_expected_reads WHERE unit_key=?1")?
        .query_row([key.as_slice()], |row| row.get(0))?;
    assert_eq!(
        count as usize,
        reads.len(),
        "every declared input requires a verified handoff: {key:?}"
    );
    for read in &reads {
        let same:bool=conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM temp.rust_summary_expected_reads WHERE unit_key=?1 AND key_digest=?2 AND digest=?3)")?
            .query_row(params![key.as_slice(),read.key_digest.as_slice(),read.digest.as_slice()],|row|row.get(0))?;
        if !same {
            return Err(StoreError::missing_required_source_facts(format!(
                "Rust declared input changed before publication: unit={key:?}, read={:?}",
                read.key_digest
            )));
        }
    }
    materialize_probe_files(conn, probes, files)?;
    Ok(reads)
}
#[cfg(test)]
mod batch_tests {
    use super::*;
    use crate::analyzer::store::{GenerationId, WorkspaceId};

    #[test]
    fn hydration_does_not_fall_back_from_an_unavailable_scheduler_slot() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TEMP TABLE rust_unit_summary_units(crate_key BLOB,selected_unit_id INTEGER,pending INTEGER,unit_id INTEGER);
             CREATE TEMP TABLE rust_unit_summary_scheduler_slots(crate_key BLOB,summary_id INTEGER);
             CREATE TEMP TABLE rust_discovery_features(unit_key BLOB);
             CREATE TABLE resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,valid_until INTEGER,summary_id INTEGER);
             CREATE TABLE rust_resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,summary_id INTEGER);
             CREATE TABLE rust_resolution_unit_summary_walk_state(summary_id INTEGER,forced INTEGER,walk_unbounded INTEGER,depth_capped INTEGER);
             INSERT INTO rust_unit_summary_units VALUES(zeroblob(32),7,0,1);
             INSERT INTO rust_discovery_features VALUES(zeroblob(32));
             INSERT INTO resolution_unit_summary_versions VALUES('w','rust',1,zeroblob(32),zeroblob(32),1,NULL,42);
             INSERT INTO rust_resolution_unit_summary_versions VALUES('w','rust',1,zeroblob(32),zeroblob(32),1,42);
             INSERT INTO rust_resolution_unit_summary_walk_state VALUES(42,0,0,0);",
        )
        .unwrap();
        let selected = || {
            conn.query_row(HYDRATE_UNITS_SQL, params!["w", 1, 1], |row| {
                row.get::<_, Option<i64>>(1)
            })
            .unwrap()
        };
        assert_eq!(selected(), Some(42));
        conn.execute(
            "INSERT INTO rust_unit_summary_scheduler_slots VALUES(zeroblob(32),NULL)",
            [],
        )
        .unwrap();
        assert_eq!(selected(), None);
        conn.execute(
            "UPDATE rust_unit_summary_scheduler_slots SET summary_id=42",
            [],
        )
        .unwrap();
        assert_eq!(selected(), Some(42));
        conn.execute(
            "UPDATE rust_unit_summary_scheduler_slots SET summary_id=43",
            [],
        )
        .unwrap();
        assert_eq!(selected(), None);
    }

    #[test]
    fn restaging_a_walk_replaces_its_placement_handoff_even_when_empty() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare(&conn).unwrap();
        let key = [7; 32];
        let state = WalkState {
            forced: false,
            unbounded: false,
            capped: false,
        };
        stage(&conn, &key, state, Probes::new()).unwrap();
        assert!(
            Declaration::staged(&conn, &key).is_err(),
            "an unstaged placement witness must not fall back to topology"
        );
        let first = BTreeSet::from([("one.rs".to_owned(), 1)]);
        stage_placed(&conn, &key, &first).unwrap();
        assert_eq!(Declaration::staged(&conn, &key).unwrap().placed, first);
        stage(&conn, &key, state, Probes::new()).unwrap();
        stage_placed(&conn, &key, &BTreeSet::new()).unwrap();
        assert!(Declaration::staged(&conn, &key).unwrap().placed.is_empty());
    }

    #[test]
    fn batched_declared_reads_match_point_reads_for_empty_duplicate_and_missing_inputs() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::super::sealed_families::Fixture::new(&conn);
        let present = "1".repeat(40);
        let with_surface = "2".repeat(40);
        let missing = "3".repeat(40);
        conn.execute(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,?1,'rust'),(2,?2,'rust')",
            params![present, with_surface],
        )
        .unwrap();
        let surface_list = super::super::super::surface_relations::surface_list_digest("rust");
        conn.execute("INSERT INTO surface_sets(blob_id,generation,source_facts_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(2,0,1,'test',1,?1,?2)", params![surface_list.as_slice(), [7u8; 32].as_slice()]).unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("test".into()),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 0,
        };
        let key = [9u8; 32];
        let paths = vec![
            ("a.rs".into(), present.clone()),
            ("b.rs".into(), present.clone()),
            ("c.rs".into(), with_surface.clone()),
            ("missing-blob.rs".into(), missing.clone()),
        ];
        let mut batch = SelectedProbeInputs {
            probes: HashMap::new(),
            publications: HashMap::new(),
        };
        let encoded =
            serde_json::to_string(&[&present, &present, &with_surface, &missing]).unwrap();
        let mut statement = conn.prepare_cached(&SELECTED_PROBE_INPUTS_SQL).unwrap();
        let rows = statement
            .query_map(
                params![
                    encoded,
                    0,
                    surface_list.as_slice(),
                    brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                        crate::analyzer::Language::Rust
                    )
                    .facts_version,
                    super::super::super::resolution::resolution_bundle_epoch(
                        crate::analyzer::Language::Rust
                    ),
                    brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                        crate::analyzer::Language::Rust
                    )
                    .witness
                    .as_ref()
                    .map(|w| w.as_slice())
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                        row.get::<_, bool>(4)?,
                    ))
                },
            )
            .unwrap();
        for row in rows {
            let (oid, blob, publication, fingerprint, admitted) = row.unwrap();
            if let Some(blob) = blob {
                batch.publications.insert(blob, publication);
            }
            batch.probes.insert(
                oid,
                ProbeInput {
                    blob,
                    fingerprint,
                    admitted,
                },
            );
        }
        drop(statement);
        for (name, probes, selected_paths, placed) in [
            ("empty", vec![], vec![], BTreeSet::new()),
            (
                "duplicates and missing",
                vec!["a.rs", "b.rs", "c.rs", "missing-blob.rs", "absent.rs"],
                paths.clone(),
                BTreeSet::from([("a.rs".to_owned(), 1), ("c.rs".to_owned(), 2)]),
            ),
        ] {
            let declaration = Declaration {
                state: WalkState {
                    forced: false,
                    unbounded: false,
                    capped: false,
                },
                probes: probes
                    .into_iter()
                    .map(|path| (path.to_owned(), true))
                    .collect(),
                placed,
            };
            let selection = SelectedDeclarations::new(
                snapshot_inputs_with_retained([1; 32], None),
                &selected_paths,
            );
            let run = |batch| {
                let mut files = Vec::new();
                let result = collect_selected_reads(
                    &conn,
                    &snapshot,
                    &key,
                    &declaration,
                    &selection,
                    ".",
                    &mut files,
                    batch,
                )
                .unwrap();
                (result, files)
            };
            let point = run(None);
            let batched = run(Some(&batch));
            assert_eq!(batched, point, "{name}");
            if name == "duplicates and missing" {
                assert!(
                    point
                        .1
                        .iter()
                        .any(|file| matches!(&file.value, InputFileValue::Absent))
                );
                assert!(point.1.iter().any(
                    |file| matches!(&file.value, InputFileValue::NoFactsOid(oid) if oid == &missing)
                ));
                assert!(point.1.iter().any(
                    |file| matches!(&file.value, InputFileValue::NoFactsOid(oid) if oid == &with_surface)
                ));
            }
        }

        // A missing surface with admitted source facts refuses currentness;
        // it must not turn into the no-facts OID case. These TEMP fixtures
        // exercise the same admission query used by the production reader.
        conn.execute_batch(
            "CREATE TEMP TABLE blob_meta(blob_id INTEGER, is_complete INTEGER, publication_witness INTEGER, source_facts_version INTEGER);
             CREATE TEMP TABLE source_fact_manifests(blob_id INTEGER, facts_version INTEGER, publication_state TEXT, structural_format_identity BLOB);
             CREATE TEMP TABLE source_fact_readiness(blob_id INTEGER, available INTEGER);
             INSERT INTO temp.source_fact_readiness VALUES(1,1);
             CREATE TEMP TABLE resolution_fragment_interiors(blob_id INTEGER, producer_epoch TEXT, publication_state TEXT);
             CREATE TEMP TABLE resolution_producer_epochs(lang TEXT, producer_epoch TEXT);",
        ).unwrap();
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            crate::analyzer::Language::Rust,
        );
        let version = identity.facts_version;
        conn.execute("INSERT INTO temp.blob_meta VALUES(1,1,1,?1)", [version])
            .unwrap();
        let epoch = super::super::super::resolution::resolution_bundle_epoch(
            crate::analyzer::Language::Rust,
        );
        conn.execute(
            "INSERT INTO temp.source_fact_manifests VALUES(1,?1,'complete',?2)",
            params![version, identity.witness.as_ref().map(|w| w.as_slice())],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.resolution_fragment_interiors VALUES(1,?1,'complete')",
            [epoch],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.resolution_producer_epochs VALUES('rust',?1)",
            [epoch],
        )
        .unwrap();
        let encoded = serde_json::to_string(&[&present]).unwrap();
        let (publication, admitted): (Option<String>, bool) = conn
            .query_row(
                &SELECTED_PROBE_INPUTS_SQL,
                params![
                    encoded,
                    0,
                    surface_list.as_slice(),
                    version,
                    epoch,
                    identity.witness.as_ref().map(|w| w.as_slice())
                ],
                |row| Ok((row.get(2)?, row.get(4)?)),
            )
            .unwrap();
        assert!(
            admitted,
            "fixture must have admitted facts and no surface set"
        );
        conn.execute(
            "UPDATE temp.source_fact_manifests SET structural_format_identity=?1 WHERE blob_id=1",
            [if identity.witness.is_some() {
                None
            } else {
                Some(vec![0_u8; 32])
            }],
        )
        .unwrap();
        let (mismatched_publication, mismatched_admitted): (Option<String>, bool) = conn
            .query_row(
                &SELECTED_PROBE_INPUTS_SQL,
                params![
                    serde_json::to_string(&[&present]).unwrap(),
                    0,
                    surface_list.as_slice(),
                    version,
                    epoch,
                    identity.witness.as_ref().map(|w| w.as_slice())
                ],
                |row| Ok((row.get(2)?, row.get(4)?)),
            )
            .unwrap();
        assert_eq!(mismatched_publication, None);
        assert!(
            mismatched_admitted,
            "a different witness must block the no-facts fallback"
        );
        conn.execute(
            "UPDATE temp.source_fact_manifests SET structural_format_identity=?1 WHERE blob_id=1",
            [identity.witness.as_ref().map(|w| w.as_slice())],
        )
        .unwrap();
        batch.publications.insert(1, publication);
        batch.probes.get_mut(&present).unwrap().admitted = admitted;
        let declaration = Declaration {
            state: WalkState {
                forced: false,
                unbounded: false,
                capped: false,
            },
            probes: [("a.rs".to_owned(), true)].into(),
            placed: BTreeSet::new(),
        };
        let selection =
            SelectedDeclarations::new(snapshot_inputs_with_retained([1; 32], None), &paths);
        let run = |batch| {
            let mut files = Vec::new();
            let reads = collect_selected_reads(
                &conn,
                &snapshot,
                &key,
                &declaration,
                &selection,
                ".",
                &mut files,
                batch,
            )
            .unwrap();
            (reads, files)
        };
        let point = run(None);
        assert_eq!(point.0, None);
        assert_eq!(run(Some(&batch)), point);
    }
}
