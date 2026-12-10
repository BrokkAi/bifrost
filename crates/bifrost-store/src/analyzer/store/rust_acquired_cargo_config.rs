//! The one acquired Cargo configuration input set (#12398).
//! Rows are unselected inputs, keyed by the acquired digest. Derived evidence
//! names that exact digest in its input identity; no mutable-head lookup or
//! query-time filesystem acquisition is permitted.
use std::collections::BTreeSet;
use std::path::PathBuf;

use brokk_bifrost_core::analyzer::canonical_hash::{lower_hex_string, parse_lower_sha256};
use brokk_bifrost_rust::cargo_config::acquired::*;
use brokk_bifrost_rust::cargo_config::{RustCargoConfigSourceEffect, RustStdlibBuildMode};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::dependency_file_evidence::{
    EvidenceReadRecorder, NonQueryEvidenceReadRecorder, selected_set,
};
use super::{Result, StoreError, WorkspaceSnapshotId};

use brokk_bifrost_core::cache_gc::{
    RUST_ACQUIRED_CARGO_CONFIG_FAMILY as FAMILY, RUST_CARGO_BOUND_EVIDENCE_FAMILY as DERIVED,
};

fn path_row_id(kind: &str, path: &std::path::Path) -> String {
    format!(
        "{kind}/{}",
        brokk_bifrost_core::path_utils::workspace_relative_slash_path(path)
    )
}

fn invalid() -> StoreError {
    StoreError::new("invalid recorded Cargo configuration input")
}
fn value<T: DeserializeOwned>(row: &Value, key: &str) -> Result<T> {
    serde_json::from_value(row.get(key).cloned().ok_or_else(invalid)?).map_err(|_| invalid())
}
fn mode(label: &str) -> Result<RustStdlibBuildMode> {
    match label {
        "prebuilt" => Ok(RustStdlibBuildMode::Prebuilt),
        "build_std" => Ok(RustStdlibBuildMode::BuildStd),
        "unknown" => Ok(RustStdlibBuildMode::Unknown),
        _ => Err(invalid()),
    }
}
fn effect(label: &str) -> Result<RustCargoConfigSourceEffect> {
    match label {
        "preserves" => Ok(RustCargoConfigSourceEffect::Preserves),
        "changes" => Ok(RustCargoConfigSourceEffect::Changes),
        "unknown" => Ok(RustCargoConfigSourceEffect::Unknown),
        _ => Err(invalid()),
    }
}
fn failure(label: &str) -> Result<RustCargoConfigReadFailure> {
    [
        RustCargoConfigReadFailure::Unreadable,
        RustCargoConfigReadFailure::Malformed,
        RustCargoConfigReadFailure::OutsideInclude,
        RustCargoConfigReadFailure::CyclicInclude,
        RustCargoConfigReadFailure::SourceFilesLimit,
        RustCargoConfigReadFailure::TotalBytesLimit,
        RustCargoConfigReadFailure::FileBytesLimit,
        RustCargoConfigReadFailure::MissingRequiredInclude,
        RustCargoConfigReadFailure::Unclassifiable,
        RustCargoConfigReadFailure::UnknownHome,
        RustCargoConfigReadFailure::ChangedDuringAcquisition,
    ]
    .into_iter()
    .find(|reason| reason.label() == label)
    .ok_or_else(invalid)
}

pub(super) fn bound_digest(derived: &str, acquired: &[u8; 32]) -> String {
    format!("{DERIVED}:{derived}:{}", lower_hex_string(acquired))
}
pub(super) fn acquired_digest(identity: &str) -> Option<[u8; 32]> {
    let suffix = identity.strip_prefix(DERIVED)?.strip_prefix(':')?;
    let (derived, acquired) = suffix.split_once(':')?;
    parse_lower_sha256(derived)?;
    parse_lower_sha256(acquired)
}

pub(super) fn selected_digest(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    recorder: &dyn EvidenceReadRecorder,
) -> Result<Option<[u8; 32]>> {
    Ok(
        selected_set(conn, snapshot, recorder)?
            .and_then(|(_, identity)| acquired_digest(&identity)),
    )
}

pub(super) fn persist(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    view: &RustCargoAcquiredConfigView,
) -> Result<[u8; 32]> {
    let digest = view.digest();
    let identity = format!("{FAMILY}:{}", lower_hex_string(&digest));
    let existing:Option<i64>=tx.prepare_cached("SELECT set_id FROM dependency_evidence_sets WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND input_digest=?3 AND reclaiming=0")?.query_row(params![snapshot.workspace_id.as_str(),snapshot.generation.get(),identity],|row|row.get(0)).optional()?;
    if existing.is_some() {
        return Ok(digest);
    }
    tx.prepare_cached("INSERT INTO dependency_evidence_sets(workspace_id,lang,generation,input_digest,ownership_kind) VALUES(?1,'rust',?2,?3,'separately_owned')")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.get(),identity])?;
    let set = tx.last_insert_rowid();
    let mut insert=tx.prepare_cached("INSERT INTO dependency_file_evidence(set_id,id,ecosystem,package,kind,scope,conditions,build_file,source_digest,start_byte,end_byte,complete) VALUES(?1,?2,?3,'','declared','acquired-input',?4,?5,?6,0,0,?7)")?;
    let mut row = |id: String, path: &str, body: Value| -> Result<()> {
        insert.execute(params![
            set,
            id,
            FAMILY,
            body.to_string(),
            path,
            lower_hex_string(&digest),
            view.complete
        ])?;
        Ok(())
    };
    row(
        "header".into(),
        "",
        json!({"complete":view.complete,"host_triple":view.host_triple}),
    )?;
    for (path, input) in &view.local_inputs {
        row(
            path_row_id("local", path),
            &path.to_string_lossy(),
            json!({"path":path,"oid":input.oid.to_string(),"present":input.present}),
        )?;
    }
    for (index, read) in view.reads.iter().enumerate() {
        let state = match &read.state {
            RustCargoConfigReadState::Absent => json!({"kind":"absent"}),
            RustCargoConfigReadState::File { sha256, bytes } => {
                json!({"kind":"file","sha256":lower_hex_string(sha256),"bytes":bytes})
            }
            RustCargoConfigReadState::Environment {
                value_sha256,
                working_directory_sha256,
            } => {
                let mut state = json!({"kind":"environment","value_sha256":value_sha256.as_ref().map(lower_hex_string)});
                if let Some(digest) = working_directory_sha256 {
                    state["working_directory_sha256"] = json!(lower_hex_string(digest));
                }
                state
            }
            RustCargoConfigReadState::Unavailable { reason } => {
                json!({"kind":"unavailable","reason":reason.label()})
            }
        };
        row(
            format!("read/{index}"),
            "",
            json!({"label":read.label,"state":state}),
        )?;
    }
    for (owner, facts) in &view.owners {
        row(
            path_row_id("owner", owner),
            &owner.to_string_lossy(),
            json!({
                "owner":owner,"workspace":facts.workspace,"targets":facts.targets,"target_configured":facts.target_configured,
                "target_unsupported":facts.target_unsupported,"target_defining":facts.target_defining,"build_mode":build_mode_label(facts.build_mode),
                "cfg_atoms":facts.cfg_atoms,"host_cfg_atoms":facts.host_cfg_atoms,"has_extern_flags":facts.has_extern_flags,
                "source_effect":source_effect_label(facts.source_effect),"complete":facts.complete,
                "external_source_unresolved":facts.external_source_unresolved,
                "local_layers":facts.local_layers.iter().map(|layer|(&layer.path,&layer.base)).collect::<Vec<_>>()
            }),
        )?;
    }
    Ok(digest)
}

fn read_facts(body: &Value) -> Result<RustCargoConfigRead> {
    let state = body.get("state").ok_or_else(invalid)?;
    let kind: String = value(state, "kind")?;
    let state = match kind.as_str() {
        "absent" => RustCargoConfigReadState::Absent,
        "file" => {
            let digest: String = value(state, "sha256")?;
            RustCargoConfigReadState::File {
                sha256: parse_lower_sha256(&digest).ok_or_else(invalid)?,
                bytes: value(state, "bytes")?,
            }
        }
        "environment" => {
            let digest: Option<String> = value(state, "value_sha256")?;
            RustCargoConfigReadState::Environment {
                working_directory_sha256: state
                    .get("working_directory_sha256")
                    .map(|digest| {
                        digest
                            .as_str()
                            .and_then(parse_lower_sha256)
                            .ok_or_else(invalid)
                    })
                    .transpose()?,
                value_sha256: digest
                    .map(|digest| parse_lower_sha256(&digest).ok_or_else(invalid))
                    .transpose()?,
            }
        }
        "unavailable" => RustCargoConfigReadState::Unavailable {
            reason: failure(&value::<String>(state, "reason")?)?,
        },
        _ => return Err(invalid()),
    };
    Ok(RustCargoConfigRead {
        label: value(body, "label")?,
        state,
    })
}

pub(super) fn load(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    expected: &[u8; 32],
) -> Result<Option<RustCargoAcquiredConfigView>> {
    let identity = format!("{FAMILY}:{}", lower_hex_string(expected));
    let set:Option<i64>=conn.prepare_cached("SELECT set_id FROM dependency_evidence_sets WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND input_digest=?3 AND reclaiming=0")?.query_row(params![snapshot.workspace_id.as_str(),snapshot.generation.get(),identity],|row|row.get(0)).optional()?;
    let Some(set) = set else {
        return Ok(None);
    };
    let mut statement = conn.prepare_cached(
        "SELECT id,conditions FROM dependency_file_evidence WHERE set_id=?1 ORDER BY id",
    )?;
    let mut rows = statement.query([set])?;
    let mut view = RustCargoAcquiredConfigView::default();
    let mut header = false;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let text: String = row.get(1)?;
        let body: Value = serde_json::from_str(&text).map_err(|_| invalid())?;
        if id == "header" {
            let Some(host_triple) = body.get("host_triple") else {
                // Recorded before the host triple was part of the view (#12604):
                // its digest cannot be reproduced, so it is a missing legacy
                // acquisition, as for a store that never recorded one.
                return Ok(None);
            };
            header = true;
            view.complete = value(&body, "complete")?;
            view.host_triple =
                serde_json::from_value(host_triple.clone()).map_err(|_| invalid())?;
        } else if id.starts_with("local/") {
            let path: PathBuf = value(&body, "path")?;
            let oid: String = value(&body, "oid")?;
            view.local_inputs.insert(
                path,
                RustCargoLocalInputRef {
                    oid: git2::Oid::from_str(&oid).map_err(|_| invalid())?,
                    present: value(&body, "present")?,
                },
            );
        } else if id.starts_with("read/") {
            view.reads.push(read_facts(&body)?);
        } else if id.starts_with("owner/") {
            let (owner, facts) = owner_facts(&body)?;
            view.owners.insert(owner, facts);
        } else {
            return Err(invalid());
        }
    }
    if !header || view.digest() != *expected {
        return Err(invalid());
    }
    Ok(Some(view))
}

pub(super) fn selected(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    recorder: &dyn EvidenceReadRecorder,
) -> Result<Option<RustCargoAcquiredConfigView>> {
    selected_digest(conn, snapshot, recorder)?
        .map(|digest| load(conn, snapshot, &digest))
        .transpose()
        .map(Option::flatten)
}

/// Reconciliation consumes the same acquired record and retained local bytes
/// as pure evidence, including arbitrary contained include filenames.
pub(super) fn configuration(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    recorder: &dyn EvidenceReadRecorder,
) -> Result<Option<brokk_bifrost_rust::cargo_config::RustCargoConfiguration>> {
    let Some(view) = selected(conn, snapshot, recorder)? else {
        return Ok(None);
    };
    let mut statement=conn.prepare_cached("SELECT files.rel_path,files.blob_oid,files.file_present,retained.source_bytes FROM workspace_file_versions AS files JOIN workspace_input_sources AS retained ON retained.content_oid=files.blob_oid WHERE files.workspace_id=?1 AND files.lang='rust' AND files.generation=?2 AND files.input_kind='configuration' AND files.valid_from<=?3 AND (files.valid_until IS NULL OR ?3<files.valid_until) ORDER BY files.rel_path")?;
    let rows = statement
        .query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<bool>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            },
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let inputs = rows
        .iter()
        .map(|(path, oid, present, bytes)| {
            Ok((
                PathBuf::from(path),
                git2::Oid::from_str(oid).map_err(|_| invalid())?,
                *present,
                bytes,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(
        brokk_bifrost_rust::cargo_config::RustCargoConfiguration::from_acquired_view(
            &view,
            inputs.iter().map(|(path, oid, present, bytes)| {
                (path.as_path(), *oid, *present, bytes.as_slice())
            }),
        ),
    ))
}

impl super::AnalyzerStore {
    /// The reader is bound to the selected immutable snapshot and exact input
    /// record identity. Missing legacy acquisition is explicitly partial.
    #[doc(hidden)]
    pub fn selected_rust_cargo_configuration(
        &self,
        snapshot: &WorkspaceSnapshotId,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<brokk_bifrost_rust::cargo_config::RustCargoConfiguration> {
        let mut conn = self.revision_read(&super::WorkspaceSnapshots::from_iter([(
            snapshot.lang.clone(),
            snapshot.clone(),
        )]))?;
        conn.with_read_transaction(|conn| {
            Ok(configuration(conn, snapshot, recorder)?.unwrap_or_else(
                brokk_bifrost_rust::cargo_config::RustCargoConfiguration::unknown_acquired,
            ))
        })
    }
}

pub(super) fn load_for_set(
    conn: &Connection,
    set_id: i64,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Option<RustCargoAcquiredConfigView>> {
    let identity: String = conn
        .prepare_cached("SELECT input_digest FROM dependency_evidence_sets WHERE set_id=?1")?
        .query_row([set_id], |row| row.get(0))?;
    acquired_digest(&identity)
        .map(|digest| load(conn, snapshot, &digest))
        .transpose()
        .map(Option::flatten)
}

fn owner_facts(body: &Value) -> Result<(PathBuf, RustCargoConfigOwnerFacts)> {
    let owner: PathBuf = value(body, "owner")?;
    let layers: Vec<(PathBuf, PathBuf)> = value(body, "local_layers")?;
    let facts = RustCargoConfigOwnerFacts {
        workspace: value(body, "workspace")?,
        targets: value(body, "targets")?,
        target_configured: value(body, "target_configured")?,
        target_defining: value(body, "target_defining")?,
        target_unsupported: value(body, "target_unsupported")?,
        build_mode: mode(&value::<String>(body, "build_mode")?)?,
        cfg_atoms: value::<BTreeSet<String>>(body, "cfg_atoms")?,
        host_cfg_atoms: value(body, "host_cfg_atoms")?,
        has_extern_flags: value(body, "has_extern_flags")?,
        source_effect: effect(&value::<String>(body, "source_effect")?)?,
        complete: value(body, "complete")?,
        external_source_unresolved: value(body, "external_source_unresolved")?,
        local_layers: layers
            .into_iter()
            .map(|(path, base)| RustCargoLocalLayerRef { path, base })
            .collect(),
    };
    Ok((owner, facts))
}

/// The host facts in the exact acquired view; no process-host fallback.
pub(super) fn host_cfg_atoms_at_directory(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    directory: &std::path::Path,
) -> Result<Option<(BTreeSet<String>, bool)>> {
    let Some(expected) = selected_digest(
        conn,
        snapshot,
        &super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
    )?
    else {
        return Ok(None);
    };
    let identity = format!("{FAMILY}:{}", lower_hex_string(&expected));
    let body: Option<String> = conn
        .prepare_cached(
            "SELECT evidence.conditions FROM dependency_evidence_sets AS sets
         JOIN dependency_file_evidence AS evidence USING(set_id)
         WHERE sets.workspace_id=?1 AND sets.lang='rust' AND sets.generation=?2
           AND sets.input_digest=?3 AND evidence.id=?4",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                identity,
                path_row_id("owner", directory)
            ],
            |row| row.get(0),
        )
        .optional()?;
    let atoms = body
        .map(|body| {
            let body: Value = serde_json::from_str(&body).map_err(|_| invalid())?;
            let (owner, facts) = owner_facts(&body)?;
            if owner != directory {
                return Err(invalid());
            }
            Ok(facts.host_cfg_atoms)
        })
        .transpose()?;
    let Some(atoms) = atoms else {
        return Ok(None);
    };
    // The existing acquired-only loader owns local-layer admission. Raw host
    // atoms together with this gate determine the worker's effective host cfg;
    // incomplete acquisition must not look like admitted atoms in an input key.
    let admitted =
        configuration_at_directory(conn, snapshot, &NonQueryEvidenceReadRecorder, directory)?
            .is_some_and(|configuration| configuration.acquisition_is_complete(directory));
    Ok(Some((atoms, admitted)))
}

/// Point lookup by selected set + owner + local layer. The publisher validated
/// the entire acquired view against this revision; no full-workspace hydration
/// or filesystem acquisition belongs in this query-facing accessor.
pub(super) fn configuration_at_directory(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    recorder: &dyn EvidenceReadRecorder,
    directory: &std::path::Path,
) -> Result<Option<brokk_bifrost_rust::cargo_config::RustCargoConfiguration>> {
    let Some((view, snapshots, _)) =
        configuration_parts_at_directory(conn, snapshot, recorder, directory)?
    else {
        return Ok(None);
    };
    Ok(Some(reconstruct_configuration(&view, &snapshots)))
}

/// The standard-root proof also needs read states (including absent external
/// documents); keep the common point reconstruction without burdening callers.
#[cfg(test)]
pub(super) fn configuration_with_reads_at_directory(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    recorder: &dyn EvidenceReadRecorder,
    directory: &std::path::Path,
) -> Result<Option<brokk_bifrost_rust::cargo_config::RustCargoConfiguration>> {
    let Some((mut view, snapshots, set)) =
        configuration_parts_at_directory(conn, snapshot, recorder, directory)?
    else {
        return Ok(None);
    };
    view.reads = point_read_rows(conn, set)?;
    Ok(Some(reconstruct_configuration(&view, &snapshots)))
}

/// Selected-operation variant: reuse the immutable read rows only while the
/// selected reader remains bound to the same operation and evidence set.
pub(super) fn selected_configuration_with_reads_at_directory(
    conn: &Connection,
    inventory: &super::resolution_selection::SelectedResolutionMountInventory<'_>,
    snapshot: &WorkspaceSnapshotId,
    recorder: &dyn EvidenceReadRecorder,
    directory: &std::path::Path,
) -> Result<Option<brokk_bifrost_rust::cargo_config::RustCargoConfiguration>> {
    let Some((mut view, snapshots, set)) =
        configuration_parts_at_directory(conn, snapshot, recorder, directory)?
    else {
        return Ok(None);
    };
    let Some(reads) = inventory.shared_rust_config_reads(set, || point_read_rows(conn, set))?
    else {
        view.reads = point_read_rows(conn, set)?;
        return Ok(Some(reconstruct_configuration(&view, &snapshots)));
    };
    Ok(Some(brokk_bifrost_rust::cargo_config::RustCargoConfiguration::from_acquired_view_with_shared_reads(
        &view,
        snapshots.iter().map(|(path, oid, present, bytes)| (path.as_path(), *oid, *present, bytes.as_slice())),
        reads,
    )))
}

#[cfg(test)]
thread_local! { static POINT_READ_DECODE_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
pub(super) fn reset_point_read_decode_count() {
    POINT_READ_DECODE_COUNT.with(|count| count.set(0));
}
#[cfg(test)]
pub(super) fn point_read_decode_count() -> usize {
    POINT_READ_DECODE_COUNT.with(|count| count.get())
}

fn point_read_rows(conn: &Connection, set: i64) -> Result<Vec<RustCargoConfigRead>> {
    let mut statement = conn.prepare_cached("SELECT id,conditions FROM dependency_file_evidence WHERE set_id=?1 AND id>='read/' AND id<'read0' ORDER BY id")?;
    let mut rows = statement.query([set])?;
    let mut ordered = Vec::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let suffix = id.strip_prefix("read/").ok_or_else(invalid)?;
        let index = suffix.parse::<usize>().map_err(|_| invalid())?;
        if index.to_string() != suffix {
            return Err(invalid());
        }
        let text: String = row.get(1)?;
        let read = read_facts(&serde_json::from_str(&text).map_err(|_| invalid())?)?;
        #[cfg(test)]
        POINT_READ_DECODE_COUNT.with(|count| count.set(count.get() + 1));
        ordered.push((index, read));
    }
    ordered.sort_by_key(|(index, _)| *index);
    Ok(ordered.into_iter().map(|(_, read)| read).collect())
}

type ConfigurationSnapshots = Vec<(PathBuf, git2::Oid, Option<bool>, Vec<u8>)>;
fn reconstruct_configuration(
    view: &RustCargoAcquiredConfigView,
    snapshots: &ConfigurationSnapshots,
) -> brokk_bifrost_rust::cargo_config::RustCargoConfiguration {
    brokk_bifrost_rust::cargo_config::RustCargoConfiguration::from_acquired_view(
        view,
        snapshots
            .iter()
            .map(|(path, oid, present, bytes)| (path.as_path(), *oid, *present, bytes.as_slice())),
    )
}

fn configuration_parts_at_directory(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    recorder: &dyn EvidenceReadRecorder,
    directory: &std::path::Path,
) -> Result<Option<(RustCargoAcquiredConfigView, ConfigurationSnapshots, i64)>> {
    let Some(expected) = selected_digest(conn, snapshot, recorder)? else {
        return Ok(None);
    };
    let identity = format!("{FAMILY}:{}", lower_hex_string(&expected));
    let set:Option<i64>=conn.prepare_cached("SELECT set_id FROM dependency_evidence_sets WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND input_digest=?3 AND reclaiming=0")?.query_row(params![snapshot.workspace_id.as_str(),snapshot.generation.get(),identity],|row|row.get(0)).optional()?;
    let Some(set) = set else {
        return Ok(None);
    };
    let read = |id: &str| -> Result<Option<Value>> {
        let text: Option<String> = conn
            .prepare_cached(
                "SELECT conditions FROM dependency_file_evidence WHERE set_id=?1 AND id=?2",
            )?
            .query_row(params![set, id], |row| row.get(0))
            .optional()?;
        text.map(|text| serde_json::from_str(&text).map_err(|_| invalid()))
            .transpose()
    };
    let Some(header) = read("header")? else {
        return Err(invalid());
    };
    let Some(body) = read(&path_row_id("owner", directory))? else {
        return Ok(Some((
            RustCargoAcquiredConfigView::default(),
            Vec::new(),
            set,
        )));
    };
    let (owner, facts) = owner_facts(&body)?;
    if owner != directory {
        return Err(invalid());
    }
    // A header recorded before the host triple was part of the view cannot
    // reproduce the view's identity; use the file-reading path instead.
    let Some(host_triple) = header.get("host_triple") else {
        return Ok(None);
    };
    let mut view = RustCargoAcquiredConfigView {
        complete: value(&header, "complete")?,
        host_triple: serde_json::from_value(host_triple.clone()).map_err(|_| invalid())?,
        ..Default::default()
    };
    let mut snapshots = Vec::new();
    for layer in &facts.local_layers {
        let Some(body) = read(&path_row_id("local", &layer.path))? else {
            return Err(invalid());
        };
        let oid: String = value(&body, "oid")?;
        let present: Option<bool> = value(&body, "present")?;
        let oid = git2::Oid::from_str(&oid).map_err(|_| invalid())?;
        view.local_inputs
            .insert(layer.path.clone(), RustCargoLocalInputRef { oid, present });
        let input:Option<(String,Option<bool>,Vec<u8>)>=conn.prepare_cached("SELECT files.blob_oid,files.file_present,retained.source_bytes FROM workspace_file_versions AS files JOIN workspace_input_sources AS retained ON retained.content_oid=files.blob_oid WHERE files.workspace_id=?1 AND files.lang='rust' AND files.generation=?2 AND files.input_kind='configuration' AND files.rel_path=?3 AND files.valid_from<=?4 AND (files.valid_until IS NULL OR ?4<files.valid_until)")?.query_row(params![snapshot.workspace_id.as_str(),snapshot.generation.get(),brokk_bifrost_core::path_utils::workspace_relative_slash_path(&layer.path),snapshot.revision],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?;
        if let Some((oid, present, bytes)) = input {
            snapshots.push((
                layer.path.clone(),
                git2::Oid::from_str(&oid).map_err(|_| invalid())?,
                present,
                bytes,
            ));
        }
    }
    view.owners.insert(owner, facts);
    Ok(Some((view, snapshots, set)))
}

#[cfg(any(test, feature = "test-support"))]
impl super::AnalyzerStore {
    /// Isolate the acquired host fact input without changing configuration files
    /// or the target cfg projection. Old immutable input sets remain untouched.
    #[doc(hidden)]
    pub fn replace_rust_acquired_host_cfg_for_test(
        &self,
        atoms: BTreeSet<String>,
        acquisition_complete: bool,
    ) -> Result<()> {
        self.conn.execute_fixture(move |conn| -> Result<()> {
            let snapshot = conn.prepare_cached("SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'")?.query_row([],|row|Ok(WorkspaceSnapshotId {
                workspace_id: super::WorkspaceId(row.get(0)?),lang:"rust".into(),
                generation: super::GenerationId::from_persisted(row.get(1)?),revision:row.get(2)?,
            }))?;
            let mut view = selected(conn, &snapshot, &super::dependency_file_evidence::NonQueryEvidenceReadRecorder)?.expect("fixture has acquired Cargo view");
            view.complete = acquisition_complete;
            for facts in view.owners.values_mut() {
                facts.host_cfg_atoms = atoms.clone();
            }
            let tx = conn.transaction()?;
            // Test input seam: replace only this fixture's current selection.
            tx.prepare_cached("DELETE FROM dependency_evidence_selections WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.get(),snapshot.revision])?;
            super::dependency_file_evidence::publish_with_acquired(&tx, &snapshot, &view)?;
            tx.commit()?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod point_reader_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#16133: point hydration must preserve the acquisition order of equal-label reads")]
    fn point_reads_follow_numeric_acquisition_order() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE dependency_file_evidence (set_id INTEGER, id TEXT, conditions TEXT)",
        )
        .unwrap();
        for index in 0..23 {
            let (label, state) = match index {
                9 => (
                    "duplicate".to_owned(),
                    json!({"kind":"file", "sha256":"00".repeat(32), "bytes":7}),
                ),
                10 => (
                    "duplicate".to_owned(),
                    json!({"kind":"unavailable", "reason":"malformed"}),
                ),
                _ => (format!("distinct/{index}"), json!({"kind":"absent"})),
            };
            conn.execute(
                "INSERT INTO dependency_file_evidence VALUES (?1,?2,?3)",
                params![
                    1,
                    format!("read/{index}"),
                    json!({"label":label,"state":state}).to_string()
                ],
            )
            .unwrap();
        }
        let reads = point_read_rows(&conn, 1).unwrap();
        assert_eq!(reads.len(), 23);
        assert_eq!(reads[9].label, "duplicate");
        assert!(matches!(
            reads[9].state,
            RustCargoConfigReadState::File { .. }
        ));
        assert_eq!(reads[10].label, "duplicate");
        assert!(matches!(
            reads[10].state,
            RustCargoConfigReadState::Unavailable {
                reason: RustCargoConfigReadFailure::Malformed
            }
        ));
        for (index, read) in reads
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 9 && *i != 10)
        {
            assert_eq!(read.label, format!("distinct/{index}"));
        }
    }
}
