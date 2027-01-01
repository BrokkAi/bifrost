//! Bounded static evidence derived once per selected configuration content.
//! Only SQL rows survive publication; a read never discovers dependency files.
use super::{AnalyzerStore, Result, WorkspaceSnapshotId, WorkspaceSnapshots};
use crate::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};
use crate::analyzer::semantic_model::{
    DependencyCondition, DependencyEvidence, DependencyEvidenceGap, DependencyEvidenceGapKind,
    DependencyEvidenceKind, DependencyFileEvidence, DependencyFileEvidenceLimits,
};
use crate::analyzer::topology::DependencyScope;
use crate::analyzer::{Project, ProjectFile, ProjectSourceSnapshot};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::path::PathBuf;
use std::sync::Arc;

// Seeds every evidence set's input digest, so a stored set is reused only for
// the producer that wrote it. v4: Cargo owned lock rows cover each member's
// transitive lock closure (#9055). v6: absent configuration candidates no
// longer count toward the input file cap (#8780).
// v7: complete acquired Cargo configuration retires unchanged-source rows
// produced before configuration classification (#12398).
// v8: `[env]` and other source-neutral Cargo sections no longer count as an
// unresolved package-source override (#12600).
// v9: Cargo workspace pointers use selected-root containment and require a
// workspace owner (#17095).
// v10: workspace dependency evidence follows Cargo root and inheritance validation (#17094).
// v11: #17978 composer project identity keeps literal Unix backslashes
// v12: #17950 Composer dependency evidence excludes configured vendor roots.
// v15: #21267 dependency evidence names exact build-project identities.
// v16: #21267 withhold Gradle owners when settings are unsafe or unacquired.
// v17: #21446 Go vendor listings validate against prerelease and omitted `go`
// lines and verbatim local replacement paths, and report one gap per listing.
// v18: #22918 recognize Go build directives and refresh vendor consistency.
// v19: #21528 a go.mod `ignore` directive no longer leaves Go evidence
// incomplete or its vendor listing unvalidated.
// v20: #23135 Go vendor listings the go command rejects or ignores (unrequired
// packaged modules under go 1.17+, wildcard replaces without their
// version-less header, no `go` line) stay unvalidated.
// v21: #23140 Go module vendor listings stay unvalidated under or used by a
// go.work, where the go command ignores them.
// v22: #23169 inputs a selection cap or decode failure leaves unread reach the
// producer as unavailable paths, so an unread go.work unvalidates module
// vendor listings.
// v23: #23185 listing omissions may hide a go.work.
// v24: #23472 #23102 #23113 Go local replacements, module major versions and
// lexical rules follow modfile, so such go.mod and go.work files are no longer
// read as complete.
// v25: #23103 Go release ordering changes vendor validation and godebug admission.
// v26: #22530 retain unowned Gradle catalog constraints when the list of
// unavailable inputs is truncated even if a build script was selected.
const PRODUCER: &[u8] = b"bifrost.static-dependency-evidence.v26";
pub(super) const READ_ROWS_SQL: &str = "SELECT ecosystem,package,kind,version_requirement,exact_version,source,locator,declared_by,scope,conditions,build_file,source_digest,start_byte,end_byte,complete FROM dependency_file_evidence WHERE set_id = ?1 ORDER BY id";

pub use brokk_bifrost_resolution::store_dependency_evidence_api::{
    PUBLISHING_LANGUAGES, publishes_dependency_evidence,
};

/// The caller declares how a selected evidence read reaches its capture.
pub use brokk_bifrost_resolution::store_residual_api::EvidenceReadRecorder;

/// Admission and reconciliation publish their own certified products; they
/// are not query reads and must not attribute publication inputs to a query.
pub struct NonQueryEvidenceReadRecorder;
impl EvidenceReadRecorder for NonQueryEvidenceReadRecorder {
    fn record(&self, _key: crate::analyzer::read_ledger::ReadKey) {}
    fn refuse_reuse(&self) {}
}

// Rust binds the derived and acquired digests in one versioned string. Hash
// that whole content identity so neither component, nor presence, is lost.
pub(super) fn evidence_digest(identity: &str) -> crate::analyzer::semantic::ids::StableDigest {
    crate::analyzer::semantic::ids::StableDigest::sha256(identity.as_bytes())
}

/// Resolve the rows and their content identity in the same selection read.
pub(super) fn selected_set(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    recorder: &dyn EvidenceReadRecorder,
) -> Result<Option<(i64, String)>> {
    use crate::analyzer::read_ledger::{
        FactSubject, LookupKind, LookupQuestion, ReadKey, WorkspaceFactFamily,
    };
    let selected = {
        let mut statement = conn.prepare_cached(SELECTED_SET_SQL)?;
        read_selected_set(&mut statement, snapshot)?
    };
    if let Some((_, identity)) = &selected {
        let language = PUBLISHING_LANGUAGES
            .iter()
            .find(|(key, _)| *key == snapshot.lang)
            .expect("selected dependency evidence has a publishing language")
            .1;
        recorder.record(ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::SelectedDependencyEvidence,
                language,
                subject: FactSubject::Whole,
            },
            evidence_digest(identity),
        ));
    } else {
        recorder.refuse_reuse();
    }
    Ok(selected)
}

pub(super) const SELECTED_SET_SQL: &str = "SELECT selection.set_id, inputs.input_digest FROM dependency_evidence_selections AS selection JOIN dependency_evidence_sets AS inputs USING(set_id) WHERE selection.workspace_id=?1 AND selection.lang=?2 AND selection.generation=?3 AND selection.revision=?4 AND inputs.reclaiming=0";

pub(super) fn read_selected_set(
    statement: &mut rusqlite::Statement<'_>,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Option<(i64, String)>> {
    statement
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.get(),
                snapshot.revision
            ],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(Into::into)
}

/// Verify the published evidence identity on the inventory's own pinned reader.
pub(super) fn selected_inventory_digest(
    inventory: &super::resolution_selection::SelectedResolutionMountInventory<'_>,
    language: crate::analyzer::Language,
) -> Result<Option<crate::analyzer::semantic::ids::StableDigest>> {
    super::selected_read::selected_dependency_evidence_digest(inventory, language)
}

fn supports_language(language: &str) -> bool {
    PUBLISHING_LANGUAGES.iter().any(|(key, _)| *key == language)
}

fn prepare_selected(
    language: &str,
    root: &std::path::Path,
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
    presence: &[Option<bool>],
    unavailable: brokk_bifrost_resolution::language_support::SelectedUnavailableDependencyInputs<
        '_,
    >,
    limits: &DependencyFileEvidenceLimits,
    acquired: Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
) -> DependencyFileEvidence {
    assert_eq!(selected.len(), presence.len());
    let language = PUBLISHING_LANGUAGES
        .iter()
        .find(|(key, _)| *key == language)
        .unwrap_or_else(|| unreachable!("unsupported dependency evidence language: {language}"))
        .1;
    crate::analyzer::store::store_language_support_for_hook(
        language,
        "selected_dependency_file_evidence",
    )
    .expect("selected dependency evidence language has a support")
    .selected_dependency_file_evidence_with_rust_config(
        root,
        &selected
            .iter()
            .zip(presence)
            .map(|((file, source), presence)| (file.clone(), source.clone(), *presence))
            .collect::<Vec<_>>(),
        acquired,
        unavailable,
        limits,
    )
}

fn is_overlay_identity(identity: &str) -> bool {
    identity.starts_with("overlay:")
}

struct PreparedDiskIdentity {
    has_unavailable: bool,
    digest: String,
    incomplete: Option<brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
}

fn prepare_disk_input_identity(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    acquired: Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
) -> Result<PreparedDiskIdentity> {
    let mut hash = CanonicalHasher::new(PRODUCER);
    let mut acquired_valid = true;
    let mut acquired_refs = 0usize;

    // The indexed, ordered metadata cursor has constant memory even when the
    // workspace exceeds the acquisition cap. Include omitted identities in the
    // digest so a relevant edit cannot reuse a stale limit result.
    let mut metadata = tx.prepare_cached("SELECT rel_path,blob_oid,file_present FROM workspace_file_versions WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND input_kind='configuration' AND valid_from<=?4 AND (valid_until IS NULL OR valid_until>?4) ORDER BY rel_path")?;
    let mut cursor = metadata.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.lang,
        snapshot.generation.0,
        snapshot.revision
    ])?;
    while let Some(row) = cursor.next()? {
        let path: String = row.get(0)?;
        if let Some(input) =
            acquired.and_then(|view| view.local_inputs.get(std::path::Path::new(&path)))
        {
            acquired_refs += 1;
            acquired_valid &= row.get::<_, String>(1)? == input.oid.to_string()
                && row.get::<_, Option<bool>>(2)? == input.present
                && input.present.is_some();
        }
        hash.field("path", path.as_bytes());
        hash.field("oid", row.get::<_, String>(1)?.as_bytes());
        hash.field(
            "presence",
            &[match row.get::<_, Option<bool>>(2)? {
                Some(true) => 1,
                Some(false) => 0,
                None => 2,
            }],
        );
    }
    let mut has_unavailable = false;
    if super::workspace_inputs::tracks_unavailable_configuration(&snapshot.lang) {
        super::workspace_inputs::visit_selected_unavailable_configuration(
            tx,
            snapshot,
            |path, cause| {
                has_unavailable = true;
                hash.field("unavailable_path", path.as_bytes());
                hash.field("unavailable_cause", cause.as_str().as_bytes());
            },
        )?;
    }
    for (path, reason) in super::workspace_inputs::listing_omissions(
        tx,
        &snapshot.workspace_id,
        &snapshot.lang,
        snapshot.generation,
        Some(snapshot.revision),
    )? {
        hash.field("listing_omission_path", path.as_bytes());
        hash.field("listing_omission_reason", reason.as_bytes());
    }
    let digest = lower_hex_string(&hash.finish());
    // The selected input record is an admission certificate. Verify all local
    // references against this immutable revision once here, so hot owner reads
    // can project its indexed facts without scanning the whole workspace.
    let mut incomplete = None;
    if let Some(view) = acquired
        && (!acquired_valid || acquired_refs != view.local_inputs.len())
    {
        let mut view = view.clone();
        view.complete = false;
        if !view
            .reads
            .iter()
            .any(|read| read.label == "selected-local-inputs")
        {
            view.reads.push(brokk_bifrost_rust::cargo_config::acquired::RustCargoConfigRead {
            label:"selected-local-inputs".into(),state:brokk_bifrost_rust::cargo_config::acquired::RustCargoConfigReadState::Unavailable {
                reason:brokk_bifrost_rust::cargo_config::acquired::RustCargoConfigReadFailure::Unclassifiable,
            },
        });
        }
        incomplete = Some(view);
    }
    let effective = incomplete.as_ref().or(acquired);
    let digest = if let Some(view) = effective {
        let acquired_digest = view.digest();
        super::rust_acquired_cargo_config::bound_digest(&digest, &acquired_digest)
    } else {
        digest
    };
    Ok(PreparedDiskIdentity {
        has_unavailable,
        digest,
        incomplete,
    })
}

pub(super) fn disk_evidence_identity_matches(
    tx: &Transaction<'_>,
    previous: &WorkspaceSnapshotId,
    acquired: &brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView,
) -> Result<bool> {
    if !supports_language(&previous.lang) {
        return Ok(true);
    }
    let Some((_, prev_identity)) = selected_set(tx, previous, &NonQueryEvidenceReadRecorder)?
    else {
        return Ok(false);
    };
    if is_overlay_identity(&prev_identity) {
        return Ok(false);
    }
    let next =
        prepare_disk_input_identity(tx, previous, (previous.lang == "rust").then_some(acquired))?;
    Ok(prev_identity == next.digest)
}

pub(super) fn publish_with_acquired(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    acquired: &brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView,
) -> Result<()> {
    if !supports_language(&snapshot.lang) {
        return Ok(());
    }
    let acquired_opt = (snapshot.lang == "rust").then_some(acquired);
    let limits = DependencyFileEvidenceLimits::default();
    let prepared = prepare_disk_input_identity(tx, snapshot, acquired_opt)?;
    let effective_acquired = prepared.incomplete.as_ref().or(acquired_opt);
    if let Some(view) = effective_acquired {
        let persisted_digest = super::rust_acquired_cargo_config::persist(tx, snapshot, view)?;
        debug_assert_eq!(persisted_digest, view.digest());
    }
    let digest = prepared.digest;
    let existing = tx.query_row("SELECT set_id FROM dependency_evidence_sets WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND input_digest=?4 AND reclaiming=0", params![snapshot.workspace_id.as_str(),snapshot.lang,snapshot.generation.0,digest], |r| r.get::<_,i64>(0)).optional()?;
    let set_id = if let Some(id) = existing {
        id
    } else {
        // This is only a lexical anchor for the existing selected-file reader.
        // All paths, source identities and ownership are workspace relative;
        // no file under this synthetic absolute root is opened. It is a fixed
        // absolute path, not one under `std::env::temp_dir()`, which follows
        // TMPDIR and may be relative or non-normalized (#23311). It is already
        // in normalized form, so the interned `ProjectFile` root equals it.
        let root = std::path::PathBuf::from(if cfg!(windows) {
            r"C:\bifrost-selected-dependency-inputs"
        } else {
            "/bifrost-selected-dependency-inputs"
        });
        let SelectedInputs {
            selected,
            presence,
            gaps,
            unread_settings,
            unavailable,
            unavailable_truncated,
        } = selected_inputs(tx, snapshot, &root, &limits, prepared.has_unavailable)?;
        let mut evidence = if let Some(settings_path) = unread_settings {
            let mut filtered = Vec::new();
            let mut filtered_presence = Vec::new();
            for (entry, present) in selected.iter().zip(&presence) {
                let is_gradle_project = entry
                    .0
                    .rel_path()
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        matches!(
                            name,
                            "settings.gradle"
                                | "settings.gradle.kts"
                                | "build.gradle"
                                | "build.gradle.kts"
                                | "gradle.lockfile"
                        )
                    });
                if !is_gradle_project {
                    filtered.push(entry.clone());
                    filtered_presence.push(*present);
                }
            }
            let mut evidence = prepare_selected(
                &snapshot.lang,
                &root,
                &filtered,
                &filtered_presence,
                brokk_bifrost_resolution::language_support::SelectedUnavailableDependencyInputs {
                    paths: &unavailable,
                    truncated: unavailable_truncated,
                },
                &limits,
                effective_acquired,
            );
            evidence.gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Unresolved,
                build_file: settings_path,
                byte_range: 0..0,
                message: "Gradle project ownership withheld because settings could not be acquired"
                    .into(),
            });
            evidence
        } else {
            prepare_selected(
                &snapshot.lang,
                &root,
                &selected,
                &presence,
                brokk_bifrost_resolution::language_support::SelectedUnavailableDependencyInputs {
                    paths: &unavailable,
                    truncated: unavailable_truncated,
                },
                &limits,
                effective_acquired,
            )
        };
        evidence.gaps.extend(gaps);
        insert_set(tx, snapshot, &digest, &evidence, &selected)?
    };
    let inserted = tx.execute(
        "INSERT INTO dependency_evidence_selections(workspace_id,lang,generation,revision,set_id) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(workspace_id,lang,generation,revision) DO NOTHING",
        params![
            snapshot.workspace_id.as_str(),
            snapshot.lang,
            snapshot.generation.0,
            snapshot.revision,
            set_id
        ],
    )?;
    if inserted == 0 {
        let existing_identity: String = tx.query_row(
            "SELECT inputs.input_digest FROM dependency_evidence_selections AS selection JOIN dependency_evidence_sets AS inputs USING(set_id) WHERE selection.workspace_id=?1 AND selection.lang=?2 AND selection.generation=?3 AND selection.revision=?4 AND inputs.reclaiming=0",
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.0,
                snapshot.revision
            ],
            |row| row.get(0),
        )?;
        assert_eq!(
            existing_identity, digest,
            "dependency evidence selection for {snapshot:?} already exists with different content identity"
        );
    }
    Ok(())
}

struct SelectedInputs {
    selected: Vec<(ProjectFile, ProjectSourceSnapshot)>,
    presence: Vec<Option<bool>>,
    gaps: Vec<DependencyEvidenceGap>,
    unread_settings: Option<PathBuf>,
    unavailable: Vec<(PathBuf, DependencyEvidenceGapKind)>,
    unavailable_truncated: bool,
}

fn is_gradle_settings(path: &std::path::Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| matches!(name, "settings.gradle" | "settings.gradle.kts"))
}

fn selected_inputs(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    root: &std::path::Path,
    limits: &DependencyFileEvidenceLimits,
    has_unavailable: bool,
) -> Result<SelectedInputs> {
    let mut selected = Vec::new();
    let mut presence = Vec::new();
    let mut gaps = Vec::new();
    let mut unread_settings = None;
    let mut unavailable = Vec::new();
    let mut unavailable_truncated = false;
    let is_jvm = matches!(snapshot.lang.as_str(), "java" | "kotlin" | "scala");
    let support = PUBLISHING_LANGUAGES
        .iter()
        .find(|(key, _)| *key == snapshot.lang)
        .and_then(|(_, lang)| {
            crate::analyzer::store::store_language_support_for_hook(
                *lang,
                "selected_dependency_file_evidence",
            )
        });
    // Every input the producer uses as a barrier and that capture, decoding or
    // a selection cap left unread reaches it as an unavailable path, so it is
    // never mistaken for an absent file (#23169). Past `max_files` paths only
    // truncation is kept.
    let record_unavailable = |unavailable: &mut Vec<(PathBuf, DependencyEvidenceGapKind)>,
                              truncated: &mut bool,
                              path: &str,
                              kind: DependencyEvidenceGapKind| {
        if support.is_some_and(|s| {
            s.tracks_dependency_evidence_unavailable_path(std::path::Path::new(path))
        }) {
            if unavailable.len() < limits.max_files {
                unavailable.push((PathBuf::from(path), kind));
            } else {
                *truncated = true;
            }
        }
    };
    // The first input a selection cap left unread; it and every later path
    // were not selected.
    let mut unread_from = None;
    let settings_after = |rel_path: &str| -> Result<Option<PathBuf>> {
        if !is_jvm {
            return Ok(None);
        }
        conn.query_row("SELECT versions.rel_path FROM workspace_file_versions AS versions WHERE versions.workspace_id=?1 AND versions.lang=?2 AND versions.generation=?3 AND versions.input_kind='configuration' AND versions.valid_from<=?4 AND (versions.valid_until IS NULL OR versions.valid_until>?4) AND (versions.file_present IS NULL OR versions.file_present != 0) AND versions.rel_path >= ?5 AND (versions.rel_path IN ('settings.gradle','settings.gradle.kts') OR versions.rel_path GLOB '*/settings.gradle' OR versions.rel_path GLOB '*/settings.gradle.kts') ORDER BY versions.rel_path LIMIT 1", params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.0, snapshot.revision, rel_path], |row| row.get::<_, String>(0)).optional().map(|path| path.map(PathBuf::from)).map_err(Into::into)
    };
    let mut bytes = 0_usize;
    // Only inputs that may exist count toward `max_files`. C# records every
    // candidate a project could import (`Directory.Build.props`,
    // `obj/*.nuget.g.props`, ...) as an absent input; they carry no bytes and
    // grow with the present project files, so counting them made a few dozen
    // projects exhaust the cap (#8780).
    let mut counted = 0_usize;
    // C# retains an absent input as an empty blob, and SQLite's substr of a
    // zero-length blob is NULL rather than an empty blob.
    let mut statement = conn.prepare_cached("SELECT versions.rel_path, length(retained.source_bytes), ifnull(substr(retained.source_bytes,1,?5),x''), versions.file_present FROM workspace_file_versions AS versions JOIN workspace_input_sources AS retained ON retained.content_oid=versions.blob_oid WHERE versions.workspace_id=?1 AND versions.lang=?2 AND versions.generation=?3 AND versions.input_kind='configuration' AND versions.valid_from<=?4 AND (versions.valid_until IS NULL OR versions.valid_until>?4) ORDER BY versions.rel_path")?;
    let mut rows = statement.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.lang,
        snapshot.generation.0,
        snapshot.revision,
        limits.max_file_bytes
    ])?;
    while let Some(row) = rows.next()? {
        let rel_path = row.get::<_, String>(0)?;
        let path = PathBuf::from(&rel_path);
        let input_presence = row.get::<_, Option<bool>>(3)?;
        let counts = input_presence != Some(false);
        if counts && counted >= limits.max_files {
            let later_settings = settings_after(&rel_path)?;
            if unread_settings.is_none() {
                unread_settings = later_settings;
            }
            gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Limit,
                build_file: path,
                byte_range: 0..0,
                message: "dependency input file cap exceeded".into(),
            });
            unread_from = Some(rel_path);
            break;
        }
        let length = row.get::<_, usize>(1)?;
        let gap = if length > limits.max_file_bytes {
            Some("dependency input file byte cap exceeded")
        } else if bytes.saturating_add(length) > limits.max_total_bytes {
            Some("dependency input total byte cap exceeded")
        } else {
            None
        };
        if let Some(message) = gap {
            let later_settings = settings_after(&rel_path)?;
            if unread_settings.is_none() {
                unread_settings = later_settings;
            }
            gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Limit,
                build_file: path,
                byte_range: 0..0,
                message: message.into(),
            });
            unread_from = Some(rel_path);
            break;
        }
        bytes += length;
        counted += usize::from(counts);
        let source_bytes = row.get::<_, Vec<u8>>(2)?;
        if is_jvm && is_gradle_settings(&path) && std::str::from_utf8(&source_bytes).is_err() {
            unread_settings.get_or_insert_with(|| path.clone());
            record_unavailable(
                &mut unavailable,
                &mut unavailable_truncated,
                &rel_path,
                DependencyEvidenceGapKind::Malformed,
            );
            gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Malformed,
                build_file: path,
                byte_range: 0..0,
                message: "Gradle settings input is not UTF-8".into(),
            });
            continue;
        }
        match ProjectSourceSnapshot::disk_bytes(source_bytes) {
            Ok(source) => {
                presence.push(input_presence);
                selected.push((ProjectFile::new(root, path), source));
            }
            Err(error) => {
                if is_jvm && is_gradle_settings(&path) {
                    unread_settings.get_or_insert_with(|| path.clone());
                }
                record_unavailable(
                    &mut unavailable,
                    &mut unavailable_truncated,
                    &rel_path,
                    DependencyEvidenceGapKind::Malformed,
                );
                gaps.push(DependencyEvidenceGap {
                    kind: DependencyEvidenceGapKind::Malformed,
                    build_file: path,
                    byte_range: 0..0,
                    message: format!("dependency input decoding failed: {error}"),
                });
            }
        }
    }
    drop(rows);
    if let Some(start) = unread_from
        && support.is_some()
    {
        // A metadata-only scan of the present paths the cap left unread.
        let mut statement = conn.prepare_cached("SELECT versions.rel_path FROM workspace_file_versions AS versions WHERE versions.workspace_id=?1 AND versions.lang=?2 AND versions.generation=?3 AND versions.input_kind='configuration' AND versions.valid_from<=?4 AND (versions.valid_until IS NULL OR versions.valid_until>?4) AND (versions.file_present IS NULL OR versions.file_present != 0) AND versions.rel_path >= ?5 ORDER BY versions.rel_path")?;
        let mut rows = statement.query(params![
            snapshot.workspace_id.as_str(),
            snapshot.lang,
            snapshot.generation.0,
            snapshot.revision,
            start
        ])?;
        while !unavailable_truncated && let Some(row) = rows.next()? {
            record_unavailable(
                &mut unavailable,
                &mut unavailable_truncated,
                &row.get::<_, String>(0)?,
                DependencyEvidenceGapKind::Limit,
            );
        }
    }
    for (path, reason) in super::workspace_inputs::listing_omissions(
        conn,
        &snapshot.workspace_id,
        &snapshot.lang,
        snapshot.generation,
        Some(snapshot.revision),
    )? {
        unavailable_truncated = true;
        if gaps.len() < limits.max_files {
            gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Unresolved,
                build_file: PathBuf::from(&path),
                byte_range: 0..0,
                message: format!("configuration listing omitted {path:?}: {reason}"),
            });
        }
    }
    if has_unavailable {
        use super::workspace_inputs::UnavailableConfigurationCause as Cause;
        let mut unavailable_count = 0usize;
        super::workspace_inputs::visit_selected_unavailable_configuration(
            conn,
            snapshot,
            |path, cause| {
                if is_jvm
                    && unread_settings.is_none()
                    && is_gradle_settings(std::path::Path::new(&path))
                {
                    unread_settings = Some(PathBuf::from(&path));
                }
                let (kind, message) = match cause {
                    Cause::Oversized => (
                        DependencyEvidenceGapKind::Limit,
                        "configuration input exceeds capture byte limit",
                    ),
                    Cause::ReadUnavailable => (
                        DependencyEvidenceGapKind::Unresolved,
                        "configuration input could not be read during capture",
                    ),
                    Cause::Refused => (
                        DependencyEvidenceGapKind::Unresolved,
                        "configuration input was refused during capture",
                    ),
                    Cause::NonRegular => (
                        DependencyEvidenceGapKind::Unresolved,
                        "configuration input is not a regular file",
                    ),
                    Cause::Indeterminate => (
                        DependencyEvidenceGapKind::Unresolved,
                        "configuration input is indeterminate",
                    ),
                };
                record_unavailable(&mut unavailable, &mut unavailable_truncated, &path, kind);
                if unavailable_count < limits.max_files {
                    gaps.push(DependencyEvidenceGap {
                        kind,
                        build_file: PathBuf::from(&path),
                        byte_range: 0..0,
                        message: message.into(),
                    });
                } else if unavailable_count == limits.max_files {
                    gaps.push(DependencyEvidenceGap {
                        kind: DependencyEvidenceGapKind::Limit,
                        build_file: PathBuf::from(&path),
                        byte_range: 0..0,
                        message: "unavailable configuration input gap cap exceeded".into(),
                    });
                }
                unavailable_count = unavailable_count.saturating_add(1);
            },
        )?;
    }
    Ok(SelectedInputs {
        selected,
        presence,
        gaps,
        unread_settings,
        unavailable,
        unavailable_truncated,
    })
}

fn insert_set(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    digest: &str,
    evidence: &DependencyFileEvidence,
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
) -> Result<i64> {
    tx.execute("INSERT INTO dependency_evidence_sets(workspace_id,lang,generation,input_digest,ownership_kind) VALUES(?1,?2,?3,?4,'selection_owned')", params![snapshot.workspace_id.as_str(),snapshot.lang,snapshot.generation.0,digest])?;
    let id = tx.last_insert_rowid();
    // This bounded map exists only during publication, not across queries.
    let sources = selected
        .iter()
        .map(|(file, source)| {
            (
                file.rel_path(),
                (
                    source,
                    brokk_bifrost_core::text_utils::compute_line_starts(source.source()),
                ),
            )
        })
        .collect::<std::collections::HashMap<_, _>>();
    let mut insert = tx.prepare_cached("INSERT INTO dependency_file_evidence VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)")?;
    for row in &evidence.rows {
        let conditions = serde_json::to_string(
            &row.conditions
                .iter()
                .map(|c| (&c.kind, &c.value))
                .collect::<Vec<_>>(),
        )
        .expect("string pairs serialize");
        let (source, starts) = sources
            .get(row.build_file.as_path())
            .ok_or_else(|| super::StoreError::new("dependency evidence has no selected source"))?;
        if source.oid().to_string() != row.source_digest {
            return Err(super::StoreError::new(
                "dependency evidence source identity mismatch",
            ));
        }
        let slice = source.source().get(row.byte_range.clone()).ok_or_else(|| {
            super::StoreError::new("dependency evidence span is outside selected source")
        })?;
        let (sl, sc) = brokk_bifrost_core::text_utils::line_column_for_offset(
            source.source(),
            starts,
            row.byte_range.start,
        );
        let (el, ec) = brokk_bifrost_core::text_utils::line_column_for_offset(
            source.source(),
            starts,
            row.byte_range.end,
        );
        let hash = crate::analyzer::canonical_hash::sha256_bytes(slice.as_bytes());
        insert.execute(params![
            id,
            row.id(),
            row.ecosystem,
            row.package,
            row.kind.label(),
            row.version_requirement,
            row.exact_version,
            row.source,
            row.locator,
            row.declared_by,
            row.scope.label(),
            conditions,
            row.build_file.to_string_lossy(),
            row.source_digest,
            row.byte_range.start,
            row.byte_range.end,
            row.complete,
            sl,
            sc,
            el,
            ec,
            hash.as_slice()
        ])?;
    }
    let mut insert_gap =
        tx.prepare_cached("INSERT INTO dependency_file_gaps VALUES(?1,?2,?3,?4,?5,?6,?7)")?;
    for (index, gap) in evidence.gaps.iter().enumerate() {
        insert_gap.execute(params![
            id,
            index,
            gap_label(gap.kind),
            gap.build_file.to_string_lossy(),
            gap.byte_range.start,
            gap.byte_range.end,
            gap.message
        ])?;
    }
    Ok(id)
}

fn read_set(conn: &Connection, set: i64) -> Result<DependencyFileEvidence> {
    let mut result = DependencyFileEvidence::default();
    let mut statement = conn.prepare_cached(READ_ROWS_SQL)?;
    let rows = statement.query_map([set], |r| {
        let conditions: String = r.get(9)?;
        let conditions: Vec<(String, String)> = serde_json::from_str(&conditions).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Text, Box::new(e))
        })?;
        Ok(DependencyEvidence {
            ecosystem: r.get(0)?,
            package: r.get(1)?,
            kind: evidence_kind(&r.get::<_, String>(2)?)?,
            version_requirement: r.get(3)?,
            exact_version: r.get(4)?,
            source: r.get(5)?,
            locator: r.get(6)?,
            declared_by: r.get(7)?,
            scope: scope(&r.get::<_, String>(8)?)?,
            conditions: conditions
                .into_iter()
                .map(|(kind, value)| DependencyCondition { kind, value })
                .collect(),
            build_file: PathBuf::from(r.get::<_, String>(10)?),
            source_digest: r.get(11)?,
            byte_range: r.get(12)?..r.get(13)?,
            complete: r.get(14)?,
        })
    })?;
    result
        .rows
        .extend(rows.collect::<std::result::Result<Vec<_>, _>>()?);
    let mut statement = conn.prepare_cached("SELECT kind,build_file,start_byte,end_byte,message FROM dependency_file_gaps WHERE set_id=?1 ORDER BY ordinal")?;
    result.gaps.extend(
        statement
            .query_map([set], |r| {
                Ok(DependencyEvidenceGap {
                    kind: gap_kind(&r.get::<_, String>(0)?)?,
                    build_file: PathBuf::from(r.get::<_, String>(1)?),
                    byte_range: r.get(2)?..r.get(3)?,
                    message: r.get(4)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?,
    );
    Ok(result)
}

/// An overlay analysis owns only a scalar SQL publication lease. Its facts do
/// not replace the disk-native configuration authority or another request.
#[doc(hidden)]
pub struct ScopedDependencyEvidence {
    store: Arc<AnalyzerStore>,
    set_id: i64,
    cargo: Option<CargoOverlayInputs>,
}
struct CargoOverlayInputs {
    snapshot: WorkspaceSnapshotId,
    selected: Vec<(ProjectFile, ProjectSourceSnapshot, Option<bool>)>,
    external_reads: Arc<[crate::analyzer::semantic_model::ExternalDiscoveryRead]>,
    complete: bool,
    _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}
impl ScopedDependencyEvidence {
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn acquired_rust_configuration(
        &self,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<Option<brokk_bifrost_rust::cargo_config::RustCargoConfiguration>> {
        recorder.refuse_reuse();
        let Some(cargo) = &self.cargo else {
            return Ok(None);
        };
        let conn = self.store.read_conn()?;
        let Some(view) =
            super::rust_acquired_cargo_config::load_for_set(&conn, self.set_id, &cargo.snapshot)?
        else {
            return Ok(None);
        };
        Ok(Some(
            brokk_bifrost_rust::cargo_config::RustCargoConfiguration::from_acquired_view(
                &view,
                cargo.selected.iter().map(|(file, source, present)| {
                    (
                        file.rel_path(),
                        source.oid(),
                        *present,
                        source.source().as_bytes(),
                    )
                }),
            ),
        ))
    }
    #[doc(hidden)]
    pub fn cargo_acquisition_inputs_complete(&self) -> bool {
        self.cargo.as_ref().is_none_or(|cargo| cargo.complete)
    }
    #[doc(hidden)]
    pub fn cargo_external_reads(
        &self,
    ) -> &[crate::analyzer::semantic_model::ExternalDiscoveryRead] {
        self.cargo
            .as_ref()
            .map_or(&[], |cargo| cargo.external_reads.as_ref())
    }
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn locations(
        &self,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<
        Vec<(
            String,
            crate::analyzer::semantic_model::DependencyEvidenceLocation,
        )>,
    > {
        recorder.refuse_reuse();
        let conn = self.store.read_conn()?;
        read_locations(&conn, self.set_id)
    }
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read(&self, recorder: &dyn EvidenceReadRecorder) -> Result<DependencyFileEvidence> {
        recorder.refuse_reuse();
        let conn = self.store.read_conn()?;
        read_set(&conn, self.set_id)
    }
}
impl std::fmt::Debug for ScopedDependencyEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopedDependencyEvidence")
            .field("set_id", &self.set_id)
            .field("cargo", &self.cargo.is_some())
            .finish()
    }
}
impl Drop for ScopedDependencyEvidence {
    fn drop(&mut self) {
        let id = self.set_id;
        if let Err(error) = self.store.conn.execute(move |conn| -> Result<()> {
            conn.execute("DELETE FROM dependency_evidence_sets WHERE set_id=?1", [id])?;
            Ok(())
        }) {
            eprintln!("reclaiming scoped dependency evidence {id} failed: {error}");
        }
    }
}

/// Called during analyzer admission/update, never during seed execution.
///
/// Publication is admission work, so its reads are not project reads of any
/// query: a request clone built inside an active capture must not attribute
/// them to the enclosing query (#2445). Unsaved-buffer overlay publication is
/// deleted, so this always reports no publication.
#[doc(hidden)]
pub fn publish_overlay(
    store: &Arc<AnalyzerStore>,
    snapshots: &WorkspaceSnapshots,
    project: &dyn Project,
    language: crate::analyzer::Language,
) -> Result<Option<Arc<ScopedDependencyEvidence>>> {
    publish_overlay_with_rust_refresh(store, snapshots, project, language, false)
}

#[doc(hidden)]
pub fn publish_overlay_with_rust_refresh(
    _store: &Arc<AnalyzerStore>,
    _snapshots: &WorkspaceSnapshots,
    _project: &dyn Project,
    _language: crate::analyzer::Language,
    _force_rust_refresh: bool,
) -> Result<Option<Arc<ScopedDependencyEvidence>>> {
    // Unsaved-buffer overlay publication is deleted. Dependency evidence is
    // published from the selected disk inputs by `publish_with_acquired`.
    Ok(None)
}

fn read_locations(
    conn: &Connection,
    set: i64,
) -> Result<
    Vec<(
        String,
        crate::analyzer::semantic_model::DependencyEvidenceLocation,
    )>,
> {
    let mut statement = conn.prepare_cached("SELECT id,start_line,start_column,end_line,end_column,slice_sha256 FROM dependency_file_evidence WHERE set_id=?1 AND start_line IS NOT NULL ORDER BY id")?;
    Ok(statement
        .query_map([set], |r| {
            Ok((
                r.get(0)?,
                crate::analyzer::semantic_model::DependencyEvidenceLocation {
                    start_line: r.get(1)?,
                    start_column: r.get(2)?,
                    end_line: r.get(3)?,
                    end_column: r.get(4)?,
                    slice_sha256: r.get(5)?,
                },
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?)
}
impl AnalyzerStore {
    /// Read locations from one language's selected publication.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn dependency_file_locations(
        &self,
        snapshots: &WorkspaceSnapshots,
        language: crate::analyzer::Language,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<
        Vec<(
            String,
            crate::analyzer::semantic_model::DependencyEvidenceLocation,
        )>,
    > {
        let Some((key, _)) = PUBLISHING_LANGUAGES
            .iter()
            .find(|(_, candidate)| *candidate == language)
        else {
            return Ok(Vec::new());
        };
        let Some(snapshot) = snapshots.get(*key) else {
            recorder.refuse_reuse();
            return Ok(Vec::new());
        };
        let conn = self.read_conn_for_workspace(snapshots)?;
        match selected_set(&conn, snapshot, recorder)? {
            Some((set, _)) => read_locations(&conn, set),
            None => Ok(Vec::new()),
        }
    }
    /// Current selected evidence content, for receipt verification.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_dependency_evidence_digest(
        &self,
        snapshots: &WorkspaceSnapshots,
        language: crate::analyzer::Language,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<Option<crate::analyzer::semantic::ids::StableDigest>> {
        let Some((key, _)) = PUBLISHING_LANGUAGES
            .iter()
            .find(|(_, lang)| *lang == language)
        else {
            return Ok(None);
        };
        let Some(snapshot) = snapshots.get(*key) else {
            return Ok(None);
        };
        let conn = self.read_conn_for_workspace(snapshots)?;
        Ok(
            selected_set(&conn, snapshot, recorder)?
                .map(|(_, identity)| evidence_digest(&identity)),
        )
    }
    /// Read `language`'s selected static dependency evidence.
    ///
    /// The selection is keyed by the language, not by the snapshots that
    /// happen to be selected: a language whose workspace inputs never
    /// published has no snapshot at all, and skipping it reported a complete
    /// empty answer (#8357).
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn dependency_file_evidence(
        &self,
        snapshots: &WorkspaceSnapshots,
        language: crate::analyzer::Language,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<DependencyFileEvidence> {
        let (key, _) = PUBLISHING_LANGUAGES
            .iter()
            .find(|(_, publishing)| *publishing == language)
            .ok_or_else(|| {
                super::StoreError::new(format!(
                    "{language:?} does not publish static dependency evidence"
                ))
            })?;
        let missing = |message: String| DependencyFileEvidence {
            gaps: vec![DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Missing,
                build_file: PathBuf::new(),
                byte_range: 0..0,
                message,
            }],
            ..DependencyFileEvidence::default()
        };
        let Some(snapshot) = snapshots.get(*key) else {
            recorder.refuse_reuse();
            return Ok(missing(format!(
                "no {key} workspace input revision is selected"
            )));
        };
        let conn = self.read_conn_for_workspace(snapshots)?;
        let set = selected_set(&conn, snapshot, recorder)?.map(|(set, _)| set);
        let Some(set) = set else {
            return Ok(missing(
                "selected revision has no static dependency publication".into(),
            ));
        };
        read_set(&conn, set)
    }
}
fn invalid(label: &str) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(format!("invalid persisted dependency label {label}"))
}
fn evidence_kind(label: &str) -> rusqlite::Result<DependencyEvidenceKind> {
    DependencyEvidenceKind::from_label(label).ok_or_else(|| invalid(label))
}
fn scope(label: &str) -> rusqlite::Result<DependencyScope> {
    Ok(match label {
        "compile" => DependencyScope::Compile,
        "runtime" => DependencyScope::Runtime,
        "test" => DependencyScope::Test,
        "provided" => DependencyScope::Provided,
        "optional" => DependencyScope::Optional,
        "feature_gated" => DependencyScope::FeatureGated,
        "unknown" => DependencyScope::Unknown,
        _ => return Err(invalid(label)),
    })
}
fn gap_label(kind: DependencyEvidenceGapKind) -> &'static str {
    match kind {
        DependencyEvidenceGapKind::Malformed => "malformed",
        DependencyEvidenceGapKind::Unsupported => "unsupported",
        DependencyEvidenceGapKind::Unresolved => "unresolved",
        DependencyEvidenceGapKind::Conflict => "conflict",
        DependencyEvidenceGapKind::UnsafePath => "unsafe_path",
        DependencyEvidenceGapKind::Cycle => "cycle",
        DependencyEvidenceGapKind::Missing => "missing",
        DependencyEvidenceGapKind::Limit => "limit",
        DependencyEvidenceGapKind::Cancelled => "cancelled",
    }
}
fn gap_kind(label: &str) -> rusqlite::Result<DependencyEvidenceGapKind> {
    Ok(match label {
        "malformed" => DependencyEvidenceGapKind::Malformed,
        "unsupported" => DependencyEvidenceGapKind::Unsupported,
        "unresolved" => DependencyEvidenceGapKind::Unresolved,
        "conflict" => DependencyEvidenceGapKind::Conflict,
        "unsafe_path" => DependencyEvidenceGapKind::UnsafePath,
        "cycle" => DependencyEvidenceGapKind::Cycle,
        "missing" => DependencyEvidenceGapKind::Missing,
        "limit" => DependencyEvidenceGapKind::Limit,
        "cancelled" => DependencyEvidenceGapKind::Cancelled,
        _ => return Err(invalid(label)),
    })
}

#[cfg(test)]
mod tests {
    use super::super::workspace_inputs::tracks_unavailable_configuration;
    use super::*;
    use crate::analyzer::Language;
    use crate::analyzer::store::{WorkspaceConfigurationInput, WorkspaceId};
    use brokk_bifrost_core::attribution::{StatementObserver, observe_statements};
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Mutex;

    struct Seen(Mutex<Vec<String>>);

    impl StatementObserver for Seen {
        fn statement(&self, sql: &str) {
            self.0.lock().unwrap().push(sql.to_owned());
        }
    }

    fn observe_statements_for<T>(run: impl FnOnce() -> T) -> (T, Vec<String>) {
        let seen = Arc::new(Seen(Mutex::new(Vec::new())));
        let guard = observe_statements(seen.clone());
        let value = run();
        drop(guard);
        let statements = seen.0.lock().unwrap().clone();
        (value, statements)
    }

    fn assert_observed_without_unavailable<T>(expected: &str, run: impl FnOnce() -> T) -> T {
        let (value, statements) = observe_statements_for(run);
        assert!(
            statements.iter().any(|sql| sql.contains(expected)),
            "{statements:?}"
        );
        assert!(
            statements.iter().all(|sql| !sql
                .to_ascii_lowercase()
                .contains("workspace_unavailable_configuration_inputs")),
            "{statements:?}"
        );
        value
    }

    fn insert_unavailable(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        path: &str,
        cause: &str,
    ) {
        conn.execute(
            "INSERT INTO workspace_unavailable_configuration_inputs \
             (workspace_id,lang,generation,rel_path,cause,valid_from) \
             VALUES(?1,?2,?3,?4,?5,1)",
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.0,
                path,
                cause
            ],
        )
        .unwrap();
    }

    fn update_unavailable_cause(conn: &Connection, path: &str, cause: &str) {
        conn.execute(
            "UPDATE workspace_unavailable_configuration_inputs SET cause=?1 WHERE rel_path=?2",
            params![cause, path],
        )
        .unwrap();
    }

    #[test]
    #[hardwon("#22308: unavailable inputs must change evidence identity and remain bounded gaps")]
    fn unavailable_configuration_evidence_identity_and_gaps() {
        use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
        struct OptIn;
        impl StoreLanguageSupport for OptIn {
            fn captures_unavailable_configuration_inputs(&self) -> bool {
                true
            }
        }
        let _rules = neutral_fixture::demand_installer_fixture(Language::TypeScript, &OptIn);
        assert!(tracks_unavailable_configuration("typescript:ts"));
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.execute_selection_publication(|conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let snapshot = WorkspaceSnapshotId {
                workspace_id: WorkspaceId("a".repeat(64)),
                lang: "typescript:ts".into(),
                generation: super::super::GenerationId(0),
                revision: 1,
            };
            let tx = conn.transaction().unwrap();
            let initial = prepare_disk_input_identity(&tx, &snapshot, None).unwrap();
            assert!(!initial.has_unavailable);
            assert_eq!(
                initial.digest,
                lower_hex_string(&CanonicalHasher::new(PRODUCER).finish())
            );
            for (path, cause) in [
                ("a", "oversized"),
                ("b", "read_unavailable"),
                ("c", "refused"),
                ("d", "non_regular"),
                ("settings.gradle", "indeterminate"),
            ] {
                insert_unavailable(&tx, &snapshot, path, cause);
            }
            let (uncaptured, statements) = observe_statements_for(|| {
                selected_inputs(
                    &tx,
                    &snapshot,
                    &brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                    &DependencyFileEvidenceLimits::default(),
                    false,
                )
                .unwrap()
            });
            assert!(uncaptured.unavailable.is_empty());
            assert!(
                statements
                    .iter()
                    .all(|sql| !sql.contains("workspace_unavailable_configuration_inputs")),
                "{statements:?}"
            );
            let (changed, statements) = observe_statements_for(|| {
                prepare_disk_input_identity(&tx, &snapshot, None).unwrap()
            });
            assert!(
                statements
                    .iter()
                    .any(|sql| sql.contains("workspace_unavailable_configuration_inputs")),
                "{statements:?}"
            );
            assert!(changed.has_unavailable);
            assert_ne!(changed.digest, initial.digest);
            let limits = DependencyFileEvidenceLimits {
                max_files: 2,
                ..Default::default()
            };
            let SelectedInputs {
                gaps,
                unavailable,
                unavailable_truncated,
                ..
            } = selected_inputs(
                &tx,
                &snapshot,
                &brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                &limits,
                true,
            )
            .unwrap();
            assert_eq!(gaps.len(), 3);
            assert!(unavailable.is_empty());
            assert!(!unavailable_truncated);
            assert_eq!(gaps[0].kind, DependencyEvidenceGapKind::Limit);
            assert_eq!(
                gaps[0].message,
                "configuration input exceeds capture byte limit"
            );
            assert_eq!(gaps[1].kind, DependencyEvidenceGapKind::Unresolved);
            assert_eq!(
                gaps[1].message,
                "configuration input could not be read during capture"
            );
            assert_eq!(
                gaps[2].message,
                "unavailable configuration input gap cap exceeded"
            );
            assert!(gaps.iter().all(|gap| gap.byte_range == (0..0)));
            assert!(
                !DependencyFileEvidence {
                    gaps,
                    ..Default::default()
                }
                .complete()
            );
            update_unavailable_cause(&tx, "settings.gradle", "refused");
            assert_ne!(
                prepare_disk_input_identity(&tx, &snapshot, None)
                    .unwrap()
                    .digest,
                changed.digest
            );
            update_unavailable_cause(&tx, "d", "invalid");
            assert!(prepare_disk_input_identity(&tx, &snapshot, None).is_err());
        });
    }

    #[test]
    #[hardwon("#22308: unavailable Gradle settings beyond the gap cap withhold ownership")]
    fn unavailable_gradle_settings_are_not_hidden_by_gap_cap() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.execute_selection_publication(|conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let snapshot = WorkspaceSnapshotId {
                workspace_id: WorkspaceId("b".repeat(64)),
                lang: "java".into(),
                generation: super::super::GenerationId(0),
                revision: 1,
            };
            for path in ["a", "nested/settings.gradle"] {
                insert_unavailable(conn, &snapshot, path, "refused");
            }
            let limits = DependencyFileEvidenceLimits {
                max_files: 1,
                ..Default::default()
            };
            let SelectedInputs {
                gaps,
                unread_settings: settings,
                ..
            } = selected_inputs(
                conn,
                &snapshot,
                &brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                &limits,
                true,
            )
            .unwrap();
            assert_eq!(gaps.len(), 2);
            assert_eq!(settings, Some(PathBuf::from("nested/settings.gradle")));
        });
    }

    #[test]
    #[hardwon("#22308: unavailable barrier collection is filtered and bounded")]
    fn unavailable_barriers_only_retain_relevant_paths_up_to_cap() {
        use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
        struct Relevant;
        impl StoreLanguageSupport for Relevant {
            fn tracks_dependency_evidence_unavailable_path(&self, path: &std::path::Path) -> bool {
                path.to_str().is_some_and(|name| name.starts_with('z'))
            }
        }
        let _rules = neutral_fixture::demand_installer_fixture(Language::TypeScript, &Relevant);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.execute_selection_publication(|conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let snapshot = WorkspaceSnapshotId {
                workspace_id: WorkspaceId("b".repeat(64)),
                lang: "typescript:ts".into(),
                generation: super::super::GenerationId(0),
                revision: 1,
            };
            for path in ["a", "b", "z1", "z2", "z3", "z4", "z5"] {
                insert_unavailable(conn, &snapshot, path, "refused");
            }
            let limits = DependencyFileEvidenceLimits {
                max_files: 2,
                ..Default::default()
            };
            let result = selected_inputs(
                conn,
                &snapshot,
                &brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                &limits,
                true,
            )
            .unwrap();
            assert_eq!(result.unavailable.len(), 2);
            assert_eq!(result.unavailable[0].0, PathBuf::from("z1"));
            assert_eq!(result.unavailable[1].0, PathBuf::from("z2"));
            assert!(result.unavailable_truncated);
            assert_eq!(result.gaps.len(), 3);
        });
    }

    /// Selection caps and decoding drop inputs without capture marking them
    /// unavailable. A dropped barrier read as absent let a Go module vendor
    /// listing validate under an unread go.work.
    #[test]
    #[hardwon(
        "#23169: inputs a selection cap or decode failure left unread reached the producer as absent, so an unread go.work let module vendor listings publish Locked rows"
    )]
    fn selection_drops_reach_the_producer_as_unavailable_barriers() {
        use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
        use DependencyEvidenceGapKind::{Limit, Malformed};
        struct Relevant;
        impl StoreLanguageSupport for Relevant {
            fn tracks_dependency_evidence_unavailable_path(&self, path: &std::path::Path) -> bool {
                path.to_str().is_some_and(|name| name.starts_with('z'))
            }
        }
        let _rules = neutral_fixture::demand_installer_fixture(Language::TypeScript, &Relevant);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.execute_selection_publication(|conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let mut workspace = 'a';
            let mut select = |files: &[(&str, &[u8], bool)], max_files: usize| {
                workspace = char::from(workspace as u8 + 1);
                let snapshot = WorkspaceSnapshotId {
                    workspace_id: WorkspaceId(workspace.to_string().repeat(64)),
                    lang: "typescript:ts".into(),
                    generation: super::super::GenerationId(0),
                    revision: 1,
                };
                for (path, source, present) in files {
                    let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source)
                        .unwrap()
                        .to_string();
                    conn.execute(
                        "INSERT OR IGNORE INTO workspace_input_sources(content_oid,source_bytes) VALUES(?1,?2)",
                        params![oid, source],
                    )
                    .unwrap();
                    conn.execute(
                        "INSERT INTO workspace_file_versions(\
                         workspace_id,lang,generation,rel_path,blob_oid,input_kind,\
                         valid_from,file_present) \
                         VALUES(?1,?2,0,?3,?4,'configuration',1,?5)",
                        params![
                            snapshot.workspace_id.as_str(),
                            snapshot.lang,
                            path,
                            oid,
                            present
                        ],
                    )
                    .unwrap();
                }
                let limits = DependencyFileEvidenceLimits {
                    max_files,
                    ..Default::default()
                };
                let root = brokk_bifrost_core::test_support::absolute_test_root("workspace");
                let result = selected_inputs(conn, &snapshot, &root, &limits, false).unwrap();
                let selected = result
                    .selected
                    .iter()
                    .map(|(file, _)| file.rel_path().to_path_buf())
                    .collect::<Vec<_>>();
                (selected, result.unavailable, result.unavailable_truncated)
            };
            let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
            // An undecodable barrier is unavailable, not absent.
            let (selected, unavailable, truncated) =
                select(&[("a", b"x", true), ("zbin", b"\0\xff", true)], 8);
            assert_eq!(selected, paths(&["a"]));
            assert_eq!(unavailable, vec![(PathBuf::from("zbin"), Malformed)]);
            assert!(!truncated);
            // Every present barrier at or after the capped input is unread.
            // Absent inputs and untracked paths are not barriers.
            let capped = [
                ("a", b"x".as_slice(), true),
                ("b", b"x", true),
                ("y", b"x", true),
                ("z0", b"", false),
                ("z1", b"x", true),
                ("z2", b"x", true),
            ];
            let (selected, unavailable, truncated) = select(&capped, 2);
            assert_eq!(selected, paths(&["a", "b"]));
            assert_eq!(
                unavailable,
                vec![(PathBuf::from("z1"), Limit), (PathBuf::from("z2"), Limit)]
            );
            // Truncation means more barriers than the cap, not merely a cap.
            assert!(!truncated);
            let mut overflowing = capped.to_vec();
            overflowing.push(("z3", b"x", true));
            let (_, unavailable, truncated) = select(&overflowing, 2);
            assert_eq!(unavailable.len(), 2);
            assert!(truncated);
            // The capped input itself is a barrier when tracked.
            let (selected, unavailable, truncated) =
                select(&[("a", b"x", true), ("b", b"x", true), ("z1", b"x", true)], 2);
            assert_eq!(selected, paths(&["a", "b"]));
            assert_eq!(unavailable, vec![(PathBuf::from("z1"), Limit)]);
            assert!(!truncated);
        });
    }

    #[test]
    #[hardwon("#22308: non-opted-in publisher identities ignore unavailable rows")]
    fn unavailable_rows_preserve_non_opted_in_publisher_digests() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.execute_selection_publication(|conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let tx = conn.transaction().unwrap();
            for (key, _) in PUBLISHING_LANGUAGES {
                assert!(!tracks_unavailable_configuration(key), "{key}");
                let snapshot = WorkspaceSnapshotId {
                    workspace_id: WorkspaceId("c".repeat(64)),
                    lang: key.into(),
                    generation: super::super::GenerationId(0),
                    revision: 1,
                };
                let before = prepare_disk_input_identity(&tx, &snapshot, None).unwrap();
                assert_eq!(
                    before.digest,
                    lower_hex_string(&CanonicalHasher::new(PRODUCER).finish())
                );
                insert_unavailable(&tx, &snapshot, "x", "oversized");
                let after = prepare_disk_input_identity(&tx, &snapshot, None).unwrap();
                assert!(!after.has_unavailable);
                assert_eq!(after.digest, before.digest, "{key}");
            }
        });
    }

    #[test]
    #[hardwon("#22308: unavailable causes must persist as distinct evidence gaps")]
    fn unavailable_configuration_all_causes_emit_gaps() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.execute_selection_publication(|conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let snapshot = WorkspaceSnapshotId {
                workspace_id: WorkspaceId("d".repeat(64)),
                lang: "javascript".into(),
                generation: super::super::GenerationId(0),
                revision: 1,
            };
            for (path, cause) in [
                ("a", "oversized"),
                ("b", "read_unavailable"),
                ("c", "refused"),
                ("d", "non_regular"),
                ("e", "indeterminate"),
            ] {
                insert_unavailable(conn, &snapshot, path, cause);
            }
            let SelectedInputs { gaps, .. } = selected_inputs(
                conn,
                &snapshot,
                &brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                &Default::default(),
                true,
            )
            .unwrap();
            let expected = [
                (
                    DependencyEvidenceGapKind::Limit,
                    "configuration input exceeds capture byte limit",
                ),
                (
                    DependencyEvidenceGapKind::Unresolved,
                    "configuration input could not be read during capture",
                ),
                (
                    DependencyEvidenceGapKind::Unresolved,
                    "configuration input was refused during capture",
                ),
                (
                    DependencyEvidenceGapKind::Unresolved,
                    "configuration input is not a regular file",
                ),
                (
                    DependencyEvidenceGapKind::Unresolved,
                    "configuration input is indeterminate",
                ),
            ];
            assert_eq!(gaps.len(), expected.len());
            for (gap, (kind, message)) in gaps.iter().zip(expected) {
                assert_eq!(gap.kind, kind);
                assert_eq!(gap.message, message);
                assert_eq!(gap.byte_range, 0..0);
            }
        });
    }

    #[test]
    #[hardwon("#22308: evidence publication must rekey on unavailable inputs and recover")]
    fn unavailable_evidence_publication_reopens_and_recovers() {
        use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
        struct OptIn;
        impl StoreLanguageSupport for OptIn {
            fn captures_unavailable_configuration_inputs(&self) -> bool {
                true
            }
            fn selected_dependency_file_evidence(
                &self,
                _root: &std::path::Path,
                selected: &[(ProjectFile, ProjectSourceSnapshot, Option<bool>)],
                _limits: &DependencyFileEvidenceLimits,
            ) -> DependencyFileEvidence {
                let rows = selected
                    .iter()
                    .map(|(file, source, _)| DependencyEvidence {
                        ecosystem: "test".into(),
                        package: file.rel_path().display().to_string(),
                        kind: DependencyEvidenceKind::Declared,
                        version_requirement: None,
                        exact_version: None,
                        source: None,
                        locator: None,
                        declared_by: None,
                        scope: crate::analyzer::topology::DependencyScope::Compile,
                        conditions: Vec::new(),
                        build_file: file.rel_path().to_path_buf(),
                        source_digest: source.oid().to_string(),
                        byte_range: 0..1,
                        complete: true,
                    })
                    .collect();
                DependencyFileEvidence {
                    rows,
                    ..Default::default()
                }
            }
        }
        let _rules = neutral_fixture::demand_installer_fixture(Language::Java, &OptIn);
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.db");
        let _store = AnalyzerStore::open_persistent(&db).unwrap();
        let mut conn = Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        let snapshot = |revision| WorkspaceSnapshotId {
            workspace_id: WorkspaceId("e".repeat(64)),
            lang: "java".into(),
            generation: super::super::GenerationId(0),
            revision,
        };
        let tx = conn.transaction().unwrap();
        let acquired = Default::default();
        let source = b"x";
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source)
            .unwrap()
            .to_string();
        tx.execute(
            "INSERT INTO workspace_input_sources(content_oid,source_bytes) VALUES(?1,?2)",
            params![oid, source.as_slice()],
        )
        .unwrap();
        for path in ["pom.xml", "build.gradle"] {
            tx.execute(
                "INSERT INTO workspace_file_versions(\
                 workspace_id,lang,generation,rel_path,blob_oid,input_kind,\
                 valid_from,file_present) \
                 VALUES(?1,'java',0,?2,?3,'configuration',1,1)",
                params![snapshot(1).workspace_id.as_str(), path, oid],
            )
            .unwrap();
        }
        publish_with_acquired(&tx, &snapshot(1), &acquired).unwrap();
        let initial = selected_set(&tx, &snapshot(1), &NonQueryEvidenceReadRecorder)
            .unwrap()
            .unwrap();
        tx.execute(
            "INSERT INTO workspace_unavailable_configuration_inputs \
             (workspace_id,lang,generation,rel_path,cause,valid_from,valid_until) \
             VALUES(?1,'java',0,'settings.gradle','oversized',2,3)",
            [snapshot(1).workspace_id.as_str()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO workspace_unavailable_configuration_inputs \
             (workspace_id,lang,generation,rel_path,cause,valid_from,valid_until) \
             VALUES(?1,'java',0,'settings.gradle','refused',3,4)",
            [snapshot(1).workspace_id.as_str()],
        )
        .unwrap();
        for revision in 2..=4 {
            publish_with_acquired(&tx, &snapshot(revision), &acquired).unwrap();
        }
        let oversized = selected_set(&tx, &snapshot(2), &NonQueryEvidenceReadRecorder)
            .unwrap()
            .unwrap();
        publish_with_acquired(&tx, &snapshot(2), &acquired).unwrap();
        assert_eq!(
            selected_set(&tx, &snapshot(2), &NonQueryEvidenceReadRecorder)
                .unwrap()
                .unwrap(),
            oversized
        );
        tx.execute(
            "UPDATE workspace_unavailable_configuration_inputs \
             SET cause='refused' WHERE valid_from=2",
            [],
        )
        .unwrap();
        assert!(!disk_evidence_identity_matches(&tx, &snapshot(2), &acquired).unwrap());
        tx.execute(
            "UPDATE workspace_unavailable_configuration_inputs \
             SET cause='invalid' WHERE valid_from=2",
            [],
        )
        .unwrap();
        assert!(publish_with_acquired(&tx, &snapshot(2), &acquired).is_err());
        assert!(disk_evidence_identity_matches(&tx, &snapshot(2), &acquired).is_err());
        tx.execute(
            "UPDATE workspace_unavailable_configuration_inputs \
             SET cause='oversized' WHERE valid_from=2",
            [],
        )
        .unwrap();
        let refused = selected_set(&tx, &snapshot(3), &NonQueryEvidenceReadRecorder)
            .unwrap()
            .unwrap();
        let recovered = selected_set(&tx, &snapshot(4), &NonQueryEvidenceReadRecorder)
            .unwrap()
            .unwrap();
        assert_ne!(initial.1, oversized.1);
        assert_ne!(oversized.1, refused.1);
        assert_eq!(initial.1, recovered.1);
        assert_eq!(initial.0, recovered.0);
        let limited = read_set(&tx, oversized.0).unwrap();
        assert!(!limited.complete());
        assert!(
            limited
                .rows
                .iter()
                .any(|row| row.build_file == std::path::Path::new("pom.xml"))
        );
        assert!(
            !limited
                .rows
                .iter()
                .any(|row| row.build_file == std::path::Path::new("build.gradle"))
        );
        assert!(
            limited
                .gaps
                .iter()
                .any(|gap| gap.message.contains("Gradle project ownership withheld"))
        );
        assert!(
            read_set(&tx, refused.0)
                .unwrap()
                .gaps
                .iter()
                .any(|gap| gap.message == "configuration input was refused during capture")
        );
        tx.commit().unwrap();
        drop(conn);
        let reopened = Connection::open(&db).unwrap();
        let selected = selected_set(&reopened, &snapshot(2), &NonQueryEvidenceReadRecorder)
            .unwrap()
            .unwrap();
        assert_eq!(selected, oversized);
        assert_eq!(
            read_set(&reopened, selected.0)
                .unwrap()
                .gaps
                .iter()
                .find(
                    |gap| gap.build_file == std::path::Path::new("settings.gradle")
                        && gap.kind == DependencyEvidenceGapKind::Limit
                )
                .map(|gap| gap.kind),
            Some(DependencyEvidenceGapKind::Limit)
        );
    }

    #[test]
    #[hardwon("#22308: Rust evidence operations must not query unavailable configuration")]
    fn rust_evidence_operations_do_not_query_unavailable_configuration() {
        use super::super::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store
            .ensure_resolution_producer_epoch("rust", Language::Rust)
            .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("f".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId(0),
            revision: 1,
        };
        let published = snapshot.clone();
        store.execute_selection_publication(move |conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            conn.execute(
                "INSERT INTO workspace_revisions \
                 (workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1)",
                [published.workspace_id.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_heads \
                 (workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1)",
                [published.workspace_id.as_str()],
            )
            .unwrap();
            let tx = conn.transaction().unwrap();
            let acquired = Default::default();
            assert_observed_without_unavailable("workspace_file_versions", || {
                publish_with_acquired(&tx, &published, &acquired).unwrap()
            });
            assert!(assert_observed_without_unavailable(
                "workspace_file_versions",
                || { disk_evidence_identity_matches(&tx, &published, &acquired).unwrap() }
            ));
            tx.commit().unwrap();
        });
        let workspace_id = snapshot.workspace_id.clone();
        let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot)]);
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        assert_observed_without_unavailable("dependency_evidence_selections", || {
            let SelectedResolutionMountInventoryOutcome::Ready(inventory) = store
                .open_selected_resolution_mount_inventory(
                    &workspace_id,
                    &snapshots,
                    &languages,
                    &[],
                    &crate::CancellationToken::new(),
                )
                .unwrap()
            else {
                panic!("expected ready selected resolution mount inventory");
            };
            assert!(
                selected_inventory_digest(&inventory, Language::Rust)
                    .unwrap()
                    .is_some()
            );
        });
        assert_observed_without_unavailable("dependency_file_evidence", || {
            store
                .dependency_file_evidence(&snapshots, Language::Rust, &NonQueryEvidenceReadRecorder)
                .unwrap()
        });
    }

    #[test]
    #[hardwon("#21506: location reads must not attribute unrelated or absent publisher selections")]
    fn dependency_file_locations_21506_missing_language() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Recorder(AtomicUsize);
        impl EvidenceReadRecorder for Recorder {
            fn record(&self, _: crate::analyzer::read_ledger::ReadKey) {
                panic!("unexpected read")
            }
            fn refuse_reuse(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&dir.path().join("cache.db")).unwrap();
        let recorder = Recorder(AtomicUsize::new(0));
        let snapshots = WorkspaceSnapshots::default();
        assert!(
            store
                .dependency_file_locations(&snapshots, Language::Python, &recorder)
                .unwrap()
                .is_empty()
        );
        assert_eq!(recorder.0.load(Ordering::SeqCst), 0);
        assert!(
            store
                .dependency_file_locations(&snapshots, Language::Rust, &recorder)
                .unwrap()
                .is_empty()
        );
        assert_eq!(recorder.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    #[hardwon(
        "#21506: unrelated missing publication must not taint scoped persistent location reads"
    )]
    fn dependency_file_locations_21506_isolate_missing_snapshot_selection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Recorder {
            reads: AtomicUsize,
            refusals: AtomicUsize,
        }
        impl EvidenceReadRecorder for Recorder {
            fn record(&self, _: crate::analyzer::read_ledger::ReadKey) {
                self.reads.fetch_add(1, Ordering::SeqCst);
            }
            fn refuse_reuse(&self) {
                self.refusals.fetch_add(1, Ordering::SeqCst);
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.db");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        let rust = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("e".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId(0),
            revision: 1,
        };
        let mut js = rust.clone();
        js.lang = "javascript".into();
        let mut conn = Connection::open(&db).unwrap();
        conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1)", [rust.workspace_id.as_str()]).unwrap();
        conn.execute(
            "INSERT INTO workspace_heads VALUES(?1,'rust',0,1)",
            [rust.workspace_id.as_str()],
        )
        .unwrap();
        conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'javascript',0,1)", [rust.workspace_id.as_str()]).unwrap();
        conn.execute(
            "INSERT INTO workspace_heads VALUES(?1,'javascript',0,1)",
            [rust.workspace_id.as_str()],
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        let identity = prepare_disk_input_identity(&tx, &rust, None)
            .unwrap()
            .digest;
        let set = insert_set(
            &tx,
            &rust,
            &identity,
            &DependencyFileEvidence::default(),
            &[],
        )
        .unwrap();
        tx.execute("INSERT INTO dependency_evidence_selections(workspace_id,lang,generation,revision,set_id) VALUES(?1,'rust',0,1,?2)", params![rust.workspace_id.as_str(), set]).unwrap();
        tx.commit().unwrap();
        let snapshots =
            WorkspaceSnapshots::from_iter([("rust".into(), rust), ("javascript".into(), js)]);
        let recorder = Recorder {
            reads: AtomicUsize::new(0),
            refusals: AtomicUsize::new(0),
        };
        assert!(
            store
                .dependency_file_locations(&snapshots, Language::Rust, &recorder)
                .unwrap()
                .is_empty()
        );
        assert_eq!(recorder.reads.load(Ordering::SeqCst), 1);
        assert_eq!(recorder.refusals.load(Ordering::SeqCst), 0);
        store
            .dependency_file_locations(&snapshots, Language::JavaScript, &recorder)
            .unwrap();
        assert_eq!(recorder.refusals.load(Ordering::SeqCst), 1);
    }

    #[test]
    #[hardwon("#14438: a published empty dependency set has an identity")]
    fn published_empty_dependency_evidence_has_a_digest() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.db");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("e".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId(0),
            revision: 1,
        };
        let mut conn = Connection::open(&db).unwrap();
        conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1)", [snapshot.workspace_id.as_str()]).unwrap();
        conn.execute(
            "INSERT INTO workspace_heads VALUES(?1,'rust',0,1)",
            [snapshot.workspace_id.as_str()],
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        let identity = prepare_disk_input_identity(&tx, &snapshot, None)
            .unwrap()
            .digest;
        let set_id = insert_set(
            &tx,
            &snapshot,
            &identity,
            &DependencyFileEvidence::default(),
            &[],
        )
        .unwrap();
        tx.execute("INSERT INTO dependency_evidence_selections(workspace_id,lang,generation,revision,set_id) VALUES(?1,'rust',0,1,?2)", params![snapshot.workspace_id.as_str(), set_id]).unwrap();
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM dependency_file_evidence WHERE set_id=?1",
                [set_id],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        tx.commit().unwrap();
        let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot)]);
        assert_eq!(
            store
                .selected_dependency_evidence_digest(
                    &snapshots,
                    Language::Rust,
                    &NonQueryEvidenceReadRecorder
                )
                .unwrap(),
            Some(evidence_digest(&identity))
        );
    }

    const CONFIGURATION: &str = "[package]\nname='demo'\nversion='0.1.0'\n";

    #[cfg(unix)]
    #[test]
    #[hardwon("#23311: publication anchored selected inputs under a relative TMPDIR and panicked")]
    fn publication_does_not_depend_on_a_relative_temp_dir() {
        // TMPDIR is process-global, so run a publishing test in a child test
        // process whose TMPDIR is relative to a private working directory.
        let cwd = tempfile::tempdir().unwrap();
        std::fs::create_dir(cwd.path().join("relative-tmp")).unwrap();
        let module = module_path!().split_once("::").unwrap().1;
        let name = format!(
            "{module}::old_producer_evidence_is_replaced_and_current_set_reused_across_reopen"
        );
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--test-threads=1"])
            .current_dir(cwd.path())
            .env("TMPDIR", "relative-tmp")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed"),
            "child publication failed under a relative TMPDIR: {}\nstdout:\n{stdout}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[hardwon("#17095: retire stale dependency evidence after Cargo workspace pointer changes")]
    fn old_producer_evidence_is_replaced_and_current_set_reused_across_reopen() {
        for old_producer in [
            b"bifrost.static-dependency-evidence.v6".as_slice(),
            b"bifrost.static-dependency-evidence.v8".as_slice(),
            b"bifrost.static-dependency-evidence.v9".as_slice(),
            b"bifrost.static-dependency-evidence.v10".as_slice(),
            b"bifrost.static-dependency-evidence.v11".as_slice(),
            b"bifrost.static-dependency-evidence.v12".as_slice(),
            b"bifrost.static-dependency-evidence.v15".as_slice(),
            b"bifrost.static-dependency-evidence.v16".as_slice(),
            b"bifrost.static-dependency-evidence.v17".as_slice(),
            b"bifrost.static-dependency-evidence.v18".as_slice(),
            b"bifrost.static-dependency-evidence.v19".as_slice(),
            b"bifrost.static-dependency-evidence.v20".as_slice(),
            b"bifrost.static-dependency-evidence.v21".as_slice(),
            b"bifrost.static-dependency-evidence.v22".as_slice(),
            b"bifrost.static-dependency-evidence.v23".as_slice(),
            b"bifrost.static-dependency-evidence.v24".as_slice(),
            b"bifrost.static-dependency-evidence.v25".as_slice(),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("cache.db");
            let store = AnalyzerStore::open_persistent(&db).unwrap();
            let generation = store
                .ensure_language_epoch_value("rust", "producer-retirement-test")
                .unwrap();
            let sync = |store: &AnalyzerStore| {
                store
                    .sync_workspace_inputs_for_workspace(
                        &WorkspaceId("b".repeat(64)),
                        "rust",
                        generation,
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[WorkspaceConfigurationInput::new(
                            "Cargo.toml".into(),
                            CONFIGURATION.as_bytes().into(),
                        )],
                        &[],
                        &[],
                    )
                    .unwrap()
            };
            let selection = |store: &AnalyzerStore, snapshot: &WorkspaceSnapshotId| {
                let snapshot = snapshot.clone();
                store
                    .conn
                    .execute(move |conn| -> Result<(i64, String)> {
                        Ok(
                            selected_set(conn, &snapshot, &NonQueryEvidenceReadRecorder)?
                                .expect("published evidence selection"),
                        )
                    })
                    .unwrap()
            };
            let set_count = |store: &AnalyzerStore| {
                store.conn.execute(|conn| -> Result<i64> {
                    conn.query_row(
                        "SELECT count(*) FROM dependency_evidence_sets WHERE ownership_kind='selection_owned'",
                        [],
                        |row| row.get(0),
                    ).map_err(Into::into)
                }).unwrap()
            };
            let snapshot = sync(&store);
            let (old_id, current_identity) = selection(&store, &snapshot);
            assert_eq!(set_count(&store), 1);
            store
                .conn
                .execute(move |conn| -> Result<()> {
                    let input_digest = |producer: &[u8]| {
                        let mut hash = CanonicalHasher::new(producer);
                        hash.field("path", b"Cargo.toml");
                        hash.field(
                            "oid",
                            git2::Oid::hash_object(
                                git2::ObjectType::Blob,
                                CONFIGURATION.as_bytes(),
                            )
                            .unwrap()
                            .to_string()
                            .as_bytes(),
                        );
                        hash.field("presence", &[1]);
                        lower_hex_string(&hash.finish())
                    };
                    let current_identity: String = conn.query_row(
                        "SELECT input_digest FROM dependency_evidence_sets WHERE set_id=?1",
                        [old_id],
                        |row| row.get(0),
                    )?;
                    let acquired = super::super::rust_acquired_cargo_config::acquired_digest(
                        &current_identity,
                    )
                    .expect("Rust evidence binds its acquired configuration");
                    let bind = |producer: &[u8]| {
                        super::super::rust_acquired_cargo_config::bound_digest(
                            &input_digest(producer),
                            &acquired,
                        )
                    };
                    assert_eq!(
                        current_identity,
                        bind(b"bifrost.static-dependency-evidence.v26")
                    );
                    let old_identity = bind(old_producer);
                    assert_ne!(old_identity, current_identity);
                    conn.execute(
                        "UPDATE dependency_evidence_sets SET input_digest=?1 WHERE set_id=?2",
                        params![old_identity, old_id],
                    )?;
                    Ok(())
                })
                .unwrap();

            // Reopen with identical input: the old set must not be reused.
            drop(store);
            let store = AnalyzerStore::open_persistent(&db).unwrap();
            let fresh_snapshot = sync(&store);
            let (fresh_id, fresh_identity) = selection(&store, &fresh_snapshot);
            assert_ne!(fresh_snapshot.revision, snapshot.revision);
            assert_ne!(fresh_id, old_id);
            assert_eq!(fresh_identity, current_identity);
            assert_eq!(set_count(&store), 2);

            // Another reopen and sync reuses the v26 selection and creates no set.
            drop(store);
            let store = AnalyzerStore::open_persistent(&db).unwrap();
            let reused_snapshot = sync(&store);
            assert_eq!(reused_snapshot.revision, fresh_snapshot.revision);
            assert_eq!(
                selection(&store, &reused_snapshot),
                (fresh_id, fresh_identity)
            );
            assert_eq!(set_count(&store), 2);
        }
    }

    #[test]
    #[hardwon("#13570: a dependency publisher reused a set while GC was draining its evidence")]
    fn reclaiming_set_writer_creates_same_digest_while_gc_drains() {
        use brokk_bifrost_core::cache_gc::{after_batch_commit_for_test, force_gc};
        use std::{cell::Cell, rc::Rc};
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.db");
        let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let workspace = WorkspaceId("d".repeat(64));
        let old = WorkspaceSnapshotId {
            workspace_id: workspace.clone(),
            lang: "go".into(),
            generation: super::super::GenerationId(0),
            revision: 1,
        };
        let current = WorkspaceSnapshotId {
            revision: 2,
            ..old.clone()
        };
        let mut conn = Connection::open(&db).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'go',0,1),(?1,'go',0,2)",[workspace.as_str()]).unwrap();
        conn.execute(
            "INSERT INTO workspace_heads VALUES(?1,'go',0,2)",
            [workspace.as_str()],
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        publish_with_acquired(&tx, &old, &Default::default()).unwrap();
        let old_id = selected_set(&tx, &old, &NonQueryEvidenceReadRecorder)
            .unwrap()
            .unwrap()
            .0;
        tx.execute("WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000) INSERT INTO dependency_file_gaps SELECT ?1,x,'missing','go.mod',0,0,'old' FROM n",[old_id]).unwrap();
        tx.commit().unwrap();
        let fresh = Rc::new(Cell::new(0));
        let result = fresh.clone();
        let writer = store.clone();
        let selected = current.clone();
        after_batch_commit_for_test(move || {
            let id=writer.conn.execute(move |conn| -> Result<i64> {
                let tx=conn.transaction()?;
                assert!(tx.query_row("SELECT count(*) FROM dependency_file_gaps WHERE set_id=?1",[old_id],|row|row.get::<_,i64>(0))? >0,"writer must interleave with an unfinished drain");
                publish_with_acquired(&tx,&selected,&Default::default())?;
                let id=selected_set(&tx,&selected,&NonQueryEvidenceReadRecorder)?.unwrap().0;
                assert_ne!(id,old_id);
                tx.execute("INSERT INTO dependency_file_gaps VALUES(?1,99999,'missing','go.mod',0,0,'fresh')",[id])?;
                tx.commit()?; Ok(id)
            }).unwrap();
            result.set(id);
        });
        let repo = git2::Repository::init(dir.path()).unwrap();
        force_gc(&db, &repo, dir.path()).unwrap();
        assert!(fresh.get() > old_id);
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM dependency_evidence_sets WHERE set_id=?1",
                [old_id],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM dependency_file_gaps WHERE set_id=?1 AND message='fresh'",
                [fresh.get()],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        let old_digest: String = conn
            .query_row(
                "SELECT input_digest FROM dependency_evidence_sets WHERE set_id=?1",
                [fresh.get()],
                |row| row.get(0),
            )
            .unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(
            prepare_disk_input_identity(&tx, &current, None)
                .unwrap()
                .digest,
            old_digest
        );
    }

    #[test]
    #[hardwon("#23185: omitted workfiles were absent from selected input identity and evidence")]
    fn listing_omission_intervals_bind_selected_evidence() {
        use super::super::language_support::{StoreLanguageSupport, neutral_fixture};
        struct OptIn;
        impl StoreLanguageSupport for OptIn {
            fn configuration_listing_selector(
                &self,
            ) -> Option<brokk_bifrost_resolution::workspace_inputs::ConfigurationListingSelector>
            {
                Some(|_, _| Vec::new())
            }
        }
        let _rules = neutral_fixture::demand_installer_fixture(Language::Go, &OptIn);
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.db");
        let _store = AnalyzerStore::open_persistent(&db).unwrap();
        let mut conn = Connection::open(&db).unwrap();
        let tx = conn.transaction().unwrap();
        let mut snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "go".into(),
            generation: super::super::GenerationId(0),
            revision: 1,
        };
        let id = snapshot.workspace_id.as_str();
        tx.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'go',0,1),(?1,'go',0,2),(?1,'go',0,3),(?1,'go',0,4)",[id]).unwrap();
        tx.execute("INSERT INTO workspace_configuration_listing_omissions(workspace_id,lang,generation,rel_path,reason,valid_from,valid_until) VALUES(?1,'go',0,'link','symlink_to_directory',2,4)",[id]).unwrap();
        let mut sets = Vec::new();
        for revision in 1..=4 {
            snapshot.revision = revision;
            publish_with_acquired(&tx, &snapshot, &Default::default()).unwrap();
            sets.push(tx.query_row("SELECT set_id FROM dependency_evidence_selections WHERE workspace_id=?1 AND revision=?2",params![id,revision],|row|row.get::<_,i64>(0)).unwrap());
            let inputs =
                selected_inputs(&tx, &snapshot, dir.path(), &Default::default(), false).unwrap();
            assert_eq!(inputs.unavailable_truncated, matches!(revision, 2 | 3));
            assert_eq!(
                inputs
                    .gaps
                    .iter()
                    .any(|gap| gap.kind == DependencyEvidenceGapKind::Unresolved
                        && gap.build_file == std::path::Path::new("link")
                        && gap.message.contains("symlink_to_directory")),
                inputs.unavailable_truncated
            );
        }
        assert_ne!(sets[0], sets[1]);
        assert_eq!(sets[1], sets[2]);
        assert_eq!(sets[0], sets[3]);
        // The writer's current-state read must not scan closed intervals.
        let sql = super::super::workspace_inputs::OPEN_LISTING_OMISSIONS_SQL;
        let plan: Vec<String> = tx
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map(params![id, "go", 0], |row| row.get(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            plan.iter()
                .any(|step| step.contains("idx_workspace_configuration_listing_omissions_open")),
            "{plan:?}"
        );
    }
}
