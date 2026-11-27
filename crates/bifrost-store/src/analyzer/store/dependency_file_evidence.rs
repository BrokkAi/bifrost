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
const PRODUCER: &[u8] = b"bifrost.static-dependency-evidence.v8";
pub(super) const READ_ROWS_SQL: &str = "SELECT ecosystem,package,kind,version_requirement,exact_version,source,locator,declared_by,scope,conditions,build_file,source_digest,start_byte,end_byte,complete FROM dependency_file_evidence WHERE set_id = ?1 ORDER BY id";

/// Each language that publishes static dependency evidence, by the snapshot
/// key its revisions are stored under. Java, Kotlin and Scala publish the
/// same JVM rows, as JavaScript and TypeScript publish the same npm rows; the
/// multi-language reader keeps one row per identity.
const PUBLISHING_LANGUAGES: [(&str, crate::analyzer::Language); 10] = [
    ("rust", crate::analyzer::Language::Rust),
    ("javascript", crate::analyzer::Language::JavaScript),
    ("typescript:ts", crate::analyzer::Language::TypeScript),
    ("csharp", crate::analyzer::Language::CSharp),
    ("go", crate::analyzer::Language::Go),
    ("ruby", crate::analyzer::Language::Ruby),
    ("php", crate::analyzer::Language::Php),
    ("java", crate::analyzer::Language::Java),
    ("kotlin", crate::analyzer::Language::Kotlin),
    ("scala", crate::analyzer::Language::Scala),
];

/// Whether `language` publishes static dependency evidence.
pub fn publishes_dependency_evidence(language: crate::analyzer::Language) -> bool {
    PUBLISHING_LANGUAGES
        .iter()
        .any(|(_, publishing)| *publishing == language)
}

/// The caller declares how a selected evidence read reaches its capture.
pub trait EvidenceReadRecorder {
    fn record(&self, key: crate::analyzer::read_ledger::ReadKey);
    fn refuse_reuse(&self);
}

/// Admission and reconciliation publish their own certified products; they
/// are not query reads and must not attribute publication inputs to a query.
pub struct NonQueryEvidenceReadRecorder;
impl EvidenceReadRecorder for NonQueryEvidenceReadRecorder {
    fn record(&self, _key: crate::analyzer::read_ledger::ReadKey) {}
    fn refuse_reuse(&self) {}
}

// Rust binds the derived and acquired digests in one versioned string. Hash
// that whole content identity so neither component, nor presence, is lost.
fn evidence_digest(identity: &str) -> crate::analyzer::semantic::ids::StableDigest {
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
    let selected = conn.prepare_cached(
        "SELECT selection.set_id, inputs.input_digest FROM dependency_evidence_selections AS selection JOIN dependency_evidence_sets AS inputs USING(set_id) WHERE selection.workspace_id=?1 AND selection.lang=?2 AND selection.generation=?3 AND selection.revision=?4 AND inputs.reclaiming=0",
    )?.query_row(
        params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.get(), snapshot.revision],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
    ).optional()?;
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

fn supports_language(language: &str) -> bool {
    PUBLISHING_LANGUAGES.iter().any(|(key, _)| *key == language)
}

fn prepare_selected(
    language: &str,
    root: &std::path::Path,
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
    presence: &[Option<bool>],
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
        limits,
    )
}

fn is_overlay_identity(identity: &str) -> bool {
    identity.starts_with("overlay:")
}

struct PreparedDiskIdentity {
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
    Ok(PreparedDiskIdentity { digest, incomplete })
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
        // no file under this synthetic absolute root is opened.
        let root = std::env::temp_dir().join("bifrost-selected-dependency-inputs");
        let (selected, presence, gaps) =
            selected_inputs(tx, snapshot, &root, &limits, std::iter::empty(), |_, _| {
                unreachable!("disk publication has no overlay inputs")
            })?;
        let mut evidence = prepare_selected(
            &snapshot.lang,
            &root,
            &selected,
            &presence,
            &limits,
            effective_acquired,
        );
        evidence.gaps.extend(gaps);
        insert_set(
            tx,
            snapshot,
            &digest,
            EvidenceOwnership::SelectionOwned,
            &evidence,
            &selected,
        )?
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

type SelectedInputs = (
    Vec<(ProjectFile, ProjectSourceSnapshot)>,
    Vec<Option<bool>>,
    Vec<DependencyEvidenceGap>,
);

fn selected_inputs<'a>(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    root: &std::path::Path,
    limits: &DependencyFileEvidenceLimits,
    overlays: impl Iterator<Item = (&'a ProjectFile, &'a [u8; 32])>,
    mut read_overlay: impl FnMut(&ProjectFile, usize) -> Result<Option<ProjectSourceSnapshot>>,
) -> Result<SelectedInputs> {
    let mut selected = Vec::new();
    let mut presence = Vec::new();
    let mut gaps = Vec::new();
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
    // Merge the ordered overlay identities into the SQL cursor before applying
    // limits. Replaced disk bytes must neither exhaust the budget nor prevent
    // later inputs from being considered. Only capped sources survive this call.
    let mut overlays = overlays.peekable();
    let mut disk = rows.next()?;
    while disk.is_some() || overlays.peek().is_some() {
        let disk_path = disk.map(|row| row.get::<_, String>(0)).transpose()?;
        let overlay_path = overlays
            .peek()
            .map(|(file, _)| brokk_bifrost_core::path_utils::rel_path_string(file));
        let take_overlay = overlay_path
            .as_ref()
            .is_some_and(|path| disk_path.as_ref().is_none_or(|disk| path <= disk));
        let advance_disk = !take_overlay || disk_path == overlay_path;
        let path = PathBuf::from(if take_overlay {
            overlay_path.unwrap()
        } else {
            disk_path.unwrap()
        });
        let input_presence = if take_overlay {
            Some(true)
        } else {
            disk.expect("selected disk input")
                .get::<_, Option<bool>>(3)?
        };
        let counts = input_presence != Some(false);
        if counts && counted >= limits.max_files {
            gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Limit,
                build_file: path,
                byte_range: 0..0,
                message: "dependency input file cap exceeded".into(),
            });
            break;
        }
        let mut overlay_source = None;
        let mut overlay_digest = None;
        let length = if take_overlay {
            let (file, digest) = overlays.next().expect("selected overlay input");
            overlay_digest = Some(digest);
            let Some(source) = read_overlay(
                file,
                limits
                    .max_file_bytes
                    .min(limits.max_total_bytes.saturating_sub(bytes)),
            )?
            else {
                gaps.push(DependencyEvidenceGap {
                    kind: DependencyEvidenceGapKind::Limit,
                    build_file: path,
                    byte_range: 0..0,
                    message: "dependency overlay byte cap exceeded".into(),
                });
                break;
            };
            let length = source.source().len();
            overlay_source = Some(source);
            length
        } else {
            disk.expect("selected disk input").get::<_, usize>(1)?
        };
        let gap = if length > limits.max_file_bytes {
            Some("dependency input file byte cap exceeded")
        } else if bytes.saturating_add(length) > limits.max_total_bytes {
            Some("dependency input total byte cap exceeded")
        } else {
            None
        };
        if let Some(message) = gap {
            gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Limit,
                build_file: path,
                byte_range: 0..0,
                message: message.into(),
            });
            break;
        }
        bytes += length;
        let source = if let Some(source) = overlay_source {
            Ok(source)
        } else {
            ProjectSourceSnapshot::disk_bytes(
                disk.expect("selected disk input").get::<_, Vec<u8>>(2)?,
            )
        };
        match source {
            Ok(source)
                if overlay_digest.is_some_and(|digest| {
                    &crate::analyzer::canonical_hash::sha256_bytes(source.source().as_bytes())
                        != digest
                }) =>
            {
                gaps.push(DependencyEvidenceGap {
                    kind: DependencyEvidenceGapKind::Conflict,
                    build_file: path,
                    byte_range: 0..0,
                    message: "dependency overlay changed during admission".into(),
                })
            }
            Ok(source) => {
                counted += usize::from(counts);
                presence.push(input_presence);
                selected.push((ProjectFile::new(root, path), source));
            }
            Err(error) => gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Malformed,
                build_file: path,
                byte_range: 0..0,
                message: format!("dependency input decoding failed: {error}"),
            }),
        }
        if advance_disk {
            disk = rows.next()?;
        }
    }
    Ok((selected, presence, gaps))
}

enum EvidenceOwnership {
    SelectionOwned,
    SeparatelyOwned,
}

fn insert_set(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    digest: &str,
    ownership: EvidenceOwnership,
    evidence: &DependencyFileEvidence,
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
) -> Result<i64> {
    let ownership = match ownership {
        EvidenceOwnership::SelectionOwned => "selection_owned",
        EvidenceOwnership::SeparatelyOwned => "separately_owned",
    };
    tx.execute("INSERT INTO dependency_evidence_sets(workspace_id,lang,generation,input_digest,ownership_kind) VALUES(?1,?2,?3,?4,?5)", params![snapshot.workspace_id.as_str(),snapshot.lang,snapshot.generation.0,digest,ownership])?;
    let id = tx.last_insert_rowid();
    let mut insert = tx.prepare_cached("INSERT INTO dependency_file_evidence VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)")?;
    for row in &evidence.rows {
        let conditions = serde_json::to_string(
            &row.conditions
                .iter()
                .map(|c| (&c.kind, &c.value))
                .collect::<Vec<_>>(),
        )
        .expect("string pairs serialize");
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
            row.complete
        ])?;
    }
    let mut insert_location =
        tx.prepare_cached("INSERT INTO dependency_file_locations VALUES(?1,?2,?3,?4,?5,?6,?7)")?;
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
    for row in &evidence.rows {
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
        insert_location.execute(params![id, row.id(), sl, sc, el, ec, hash.as_slice()])?;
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
/// Publication is admission work, so its overlay and source reads are not
/// project reads of any query: a request clone built inside an active capture
/// must not attribute them to the enclosing query (#2445).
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
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
pub fn publish_overlay_with_rust_refresh(
    store: &Arc<AnalyzerStore>,
    snapshots: &WorkspaceSnapshots,
    project: &dyn Project,
    language: crate::analyzer::Language,
    force_rust_refresh: bool,
) -> Result<Option<Arc<ScopedDependencyEvidence>>> {
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        let Some(overlay) = project.overlay_content() else {
            return Ok(None);
        };
        let entries = overlay.entries();
        if !(language == crate::analyzer::Language::Rust && force_rust_refresh)
            && !entries.iter().any(|(file, _)| {
                super::WorkspaceConfigurationInput::is_native_input(language, file.rel_path())
            })
        {
            return Ok(None);
        }
        let Some(&(key, _)) = PUBLISHING_LANGUAGES
            .iter()
            .find(|(_, publishing)| *publishing == language)
        else {
            return Ok(None);
        };
        let snapshot = snapshots.get(key).ok_or_else(|| {
            super::StoreError::new("dependency overlay has no selected input revision")
        })?;
        let limits = DependencyFileEvidenceLimits::default();
        let (mut selected, mut presence, gaps) = {
            let conn = store.read_conn_for_workspace(snapshots)?;
            selected_inputs(
                &conn,
                snapshot,
                project.root(),
                &limits,
                entries
                    .iter()
                    .filter(|(file, _)| {
                        super::WorkspaceConfigurationInput::is_native_input(
                            language,
                            file.rel_path(),
                        )
                    })
                    .map(|(file, digest)| (file, digest)),
                |file, limit| {
                    project
                        .read_source_snapshot_limited(file, limit)
                        .map_err(|error| {
                            super::StoreError::new(format!(
                                "reading selected dependency overlay {file}: {error}"
                            ))
                        })
                },
            )?
        };
        let legacy_presence = presence.iter().any(Option::is_none);
        let mut acquired = None;
        let mut external_reads = Arc::default();
        if language == crate::analyzer::Language::Rust {
            let mut capture = selected
                .iter()
                .zip(&presence)
                .map(|((file, source), present)| {
                    let path = brokk_bifrost_core::path_utils::rel_path_string(file);
                    if *present == Some(false) {
                        super::WorkspaceConfigurationInput::absent(path)
                    } else {
                        super::WorkspaceConfigurationInput::new(
                            path,
                            source.source().as_bytes().into(),
                        )
                    }
                })
                .collect::<Vec<_>>();
            super::store_language_support_for_hook(language, "acquire_configuration_inputs")
                .expect("Rust configuration support")
                .acquire_configuration_inputs(project, &mut capture)
                .map_err(|_| {
                    super::StoreError::new("cannot acquire overlay Cargo configuration")
                })?;
            acquired =
                super::WorkspaceConfigurationInput::rust_cargo_acquisition(&capture).cloned();
            external_reads =
                super::WorkspaceConfigurationInput::rust_cargo_external_reads(&capture);
            if legacy_presence && let Some(view) = &mut acquired {
                view.complete = false;
                view.reads.push(brokk_bifrost_rust::cargo_config::acquired::RustCargoConfigRead {
                    label:"overlay/legacy-input-presence".into(),
                    state:brokk_bifrost_rust::cargo_config::acquired::RustCargoConfigReadState::Unavailable {reason:brokk_bifrost_rust::cargo_config::acquired::RustCargoConfigReadFailure::Unclassifiable},
                });
            }
            if acquired.is_some() {
                let mut inputs = selected
                    .into_iter()
                    .zip(presence)
                    .map(|((file, source), present)| {
                        (file.rel_path().to_path_buf(), (file, source, present))
                    })
                    .collect::<std::collections::BTreeMap<_, _>>();
                for input in capture {
                    let path = PathBuf::from(input.relative_path());
                    let existing = inputs.get(&path);
                    if existing.is_some_and(|(_, source, present)| {
                        source.oid() == input.content_oid() && *present == Some(input.file_present)
                    }) {
                        continue;
                    }
                    let source = std::str::from_utf8(input.source_bytes()).map_err(|_| {
                        super::StoreError::new("invalid acquired local Cargo input")
                    })?;
                    inputs.insert(
                        path.clone(),
                        (
                            ProjectFile::new(project.root(), path),
                            ProjectSourceSnapshot::disk(source),
                            Some(input.file_present),
                        ),
                    );
                }
                selected = Vec::new();
                presence = Vec::new();
                let mut bytes = 0usize;
                let mut files = 0usize;
                for (_, (file, source, present)) in inputs {
                    let fits = source.source().len() <= limits.max_file_bytes
                        && bytes.saturating_add(source.source().len()) <= limits.max_total_bytes
                        && (present == Some(false) || files < limits.max_files);
                    if !fits {
                        if let Some(view) = &mut acquired {
                            use brokk_bifrost_rust::cargo_config::acquired::{
                                RustCargoConfigRead, RustCargoConfigReadFailure,
                                RustCargoConfigReadState,
                            };
                            view.complete = false;
                            let (name, reason) = if source.source().len() > limits.max_file_bytes {
                                (
                                    "DependencyFileEvidenceLimits.max_file_bytes",
                                    RustCargoConfigReadFailure::FileBytesLimit,
                                )
                            } else if bytes.saturating_add(source.source().len())
                                > limits.max_total_bytes
                            {
                                (
                                    "DependencyFileEvidenceLimits.max_total_bytes",
                                    RustCargoConfigReadFailure::TotalBytesLimit,
                                )
                            } else {
                                (
                                    "DependencyFileEvidenceLimits.max_files",
                                    RustCargoConfigReadFailure::SourceFilesLimit,
                                )
                            };
                            view.reads.push(RustCargoConfigRead {
                                label: format!("overlay/{name}"),
                                state: RustCargoConfigReadState::Unavailable { reason },
                            });
                        }
                        continue;
                    }
                    bytes = bytes.saturating_add(source.source().len());
                    files += usize::from(present != Some(false));
                    selected.push((file, source));
                    presence.push(present);
                }
            }
        }
        let mut evidence = prepare_selected(
            &snapshot.lang,
            project.root(),
            &selected,
            &presence,
            &limits,
            acquired.as_ref(),
        );
        evidence.gaps.extend(gaps);
        // A private set has one Arc lease. UUID ownership prevents a drop from
        // deleting an identical publication still owned by another analyzer.
        let digest = format!("overlay:{}", uuid::Uuid::new_v4());
        let snapshot = snapshot.clone();
        let retained=acquired.as_ref().map(|view| {
            let retained=selected.iter().zip(&presence).map(|((file,source),present)|(file.clone(),source.clone(),*present)).collect::<Vec<_>>();
            let bytes=retained.iter().map(|(file,source,_)|std::mem::size_of_val(file)+std::mem::size_of_val(source)+file.rel_path().as_os_str().len()+source.source().len()).sum::<usize>()
                + external_reads.iter().map(|read|std::mem::size_of_val(read)+match read {
                    crate::analyzer::semantic_model::ExternalDiscoveryRead::File {absolute_path,..} | crate::analyzer::semantic_model::ExternalDiscoveryRead::AbsentFile {absolute_path} | crate::analyzer::semantic_model::ExternalDiscoveryRead::OverBudgetFile {absolute_path,..}=>absolute_path.capacity(),
                    crate::analyzer::semantic_model::ExternalDiscoveryRead::Environment {name,value,working_directory}=>name.len()+value.as_ref().map_or(0,|value|value.as_encoded_bytes().len())+working_directory.as_ref().map_or(0,|path|path.capacity()),
                    _=>0,
                }).sum::<usize>();
            CargoOverlayInputs {snapshot:snapshot.clone(),selected:retained,external_reads,complete:view.complete,
                _charge:brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(store.retention_budget(),bytes)}
        });
        let set_id = store.conn.execute(move |conn| -> Result<i64> {
            let tx = conn.transaction()?;
            let digest = if let Some(view) = &acquired {
                let acquired = super::rust_acquired_cargo_config::persist(&tx, &snapshot, view)?;
                super::rust_acquired_cargo_config::bound_digest(
                    &lower_hex_string(&brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(
                        digest.as_bytes(),
                    )),
                    &acquired,
                )
            } else {
                digest
            };
            let id = insert_set(
                &tx,
                &snapshot,
                &digest,
                EvidenceOwnership::SeparatelyOwned,
                &evidence,
                &selected,
            )?;
            tx.commit()?;
            Ok(id)
        })?;
        Ok(Some(Arc::new(ScopedDependencyEvidence {
            store: Arc::clone(store),
            set_id,
            cargo: retained,
        })))
    })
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
    let mut statement = conn.prepare_cached("SELECT id,start_line,start_column,end_line,end_column,slice_sha256 FROM dependency_file_locations WHERE set_id=?1 ORDER BY id")?;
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
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn dependency_file_locations(
        &self,
        snapshots: &WorkspaceSnapshots,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<
        Vec<(
            String,
            crate::analyzer::semantic_model::DependencyEvidenceLocation,
        )>,
    > {
        let conn = self.read_conn_for_workspace(snapshots)?;
        let mut result = Vec::new();
        if !snapshots
            .values()
            .any(|snapshot| supports_language(&snapshot.lang))
        {
            recorder.refuse_reuse();
        }
        for snapshot in snapshots.values().filter(|s| supports_language(&s.lang)) {
            let set = selected_set(&conn, snapshot, recorder)?.map(|(set, _)| set);
            if let Some(set) = set {
                result.extend(read_locations(&conn, set)?);
            }
        }
        Ok(result)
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
    use super::*;
    use crate::analyzer::store::{StoreLanguageSupport, WorkspaceConfigurationInput, WorkspaceId};
    use crate::analyzer::{FilesystemProject, Language, OverlayProject};
    use brokk_bifrost_test_macros::hardwon;

    const OVERLAY: &str = "[package]\nname='demo'\nversion='0.1.0'\n";

    struct OverlayEvidenceSupport(std::sync::atomic::AtomicUsize);
    impl StoreLanguageSupport for OverlayEvidenceSupport {
        fn is_configuration_input_path(&self, path: &std::path::Path) -> bool {
            path == std::path::Path::new("Cargo.toml")
        }

        fn selected_dependency_file_evidence(
            &self,
            _root: &std::path::Path,
            selected: &[(ProjectFile, ProjectSourceSnapshot, Option<bool>)],
            _limits: &DependencyFileEvidenceLimits,
        ) -> DependencyFileEvidence {
            // This test concerns store acquisition, not language parsing. Prove
            // that the real publisher admitted the replacement buffer.
            if let Some((file, source, _)) = selected.first() {
                assert!(selected.len() <= 2);
                assert_eq!(file.rel_path(), std::path::Path::new("Cargo.toml"));
                assert_eq!(source.source(), OVERLAY);
                assert!(matches!(
                    source.origin(),
                    crate::analyzer::ProjectSourceOrigin::Overlay(_)
                ));
                if let Some((file, source, _)) = selected.get(1) {
                    assert_eq!(file.rel_path(), std::path::Path::new("member/Cargo.toml"));
                    assert_eq!(source.source(), OVERLAY);
                    assert_eq!(source.origin(), crate::analyzer::ProjectSourceOrigin::Disk);
                }
                self.0
                    .fetch_add(selected.len(), std::sync::atomic::Ordering::Relaxed);
            }
            DependencyFileEvidence::default()
        }
    }

    #[test]
    fn pre_12398_producer_is_not_reused_for_unchanged_inputs() {
        struct PublicationCounter(std::sync::atomic::AtomicUsize);
        impl StoreLanguageSupport for PublicationCounter {
            fn is_configuration_input_path(&self, path: &std::path::Path) -> bool {
                path == std::path::Path::new("Cargo.toml")
            }
            fn selected_dependency_file_evidence(
                &self,
                _root: &std::path::Path,
                selected: &[(ProjectFile, ProjectSourceSnapshot, Option<bool>)],
                _limits: &DependencyFileEvidenceLimits,
            ) -> DependencyFileEvidence {
                assert_eq!(selected.len(), 1);
                assert_eq!(selected[0].1.source(), OVERLAY);
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                DependencyFileEvidence::default()
            }
        }
        static SUPPORT: PublicationCounter =
            PublicationCounter(std::sync::atomic::AtomicUsize::new(0));
        let _support =
            super::super::language_support::neutral_fixture::dependency_overlay_fixture(&SUPPORT);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "producer-retirement-test")
            .unwrap();
        let snapshot = store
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
                    OVERLAY.as_bytes().into(),
                )],
                &[],
                &[],
            )
            .unwrap();
        assert_eq!(SUPPORT.0.load(std::sync::atomic::Ordering::Relaxed), 1);
        let old_id = store
            .conn
            .execute(move |conn| -> Result<i64> {
                let tx = conn.transaction()?;
                let old_id: i64 = tx.query_row(
                    "SELECT set_id FROM dependency_evidence_selections WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3",
                    params![snapshot.workspace_id.as_str(), snapshot.generation.0, snapshot.revision],
                    |row| row.get(0),
                )?;
                let mut old = CanonicalHasher::new(b"bifrost.static-dependency-evidence.v6");
                old.field("path", b"Cargo.toml");
                old.field(
                    "oid",
                    git2::Oid::hash_object(git2::ObjectType::Blob, OVERLAY.as_bytes())
                        .unwrap()
                        .to_string()
                        .as_bytes(),
                );
                old.field("presence", &[1]);
                tx.execute(
                    "UPDATE dependency_evidence_sets SET input_digest=?1 WHERE set_id=?2",
                    params![lower_hex_string(&old.finish()), old_id],
                )?;
                tx.commit()?;
                Ok(old_id)
            })
            .unwrap();
        // The source inputs are identical. Only the current producer differs,
        // so the publisher allocates a new revision rather than rewriting the old one.
        let fresh_snapshot = store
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
                    OVERLAY.as_bytes().into(),
                )],
                &[],
                &[],
            )
            .unwrap();
        assert_ne!(fresh_snapshot.revision, snapshot.revision);
        let fresh_id = store
            .conn
            .execute(move |conn| -> Result<i64> {
                conn.query_row(
                    "SELECT set_id FROM dependency_evidence_selections WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3",
                    params![
                        fresh_snapshot.workspace_id.as_str(),
                        fresh_snapshot.generation.0,
                        fresh_snapshot.revision
                    ],
                    |row| row.get(0),
                )
                .map_err(Into::into)
            })
            .unwrap();
        assert_ne!(old_id, fresh_id);
        assert_eq!(SUPPORT.0.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[test]
    #[hardwon("4fe7c7de1924: a small overlay retains the replaced disk file's byte-cap gap")]
    fn small_overlay_clears_replaced_disk_acquisition_limit_gap() {
        struct OverlayReadRecorder(std::cell::Cell<usize>);
        impl EvidenceReadRecorder for OverlayReadRecorder {
            fn record(&self, key: crate::analyzer::read_ledger::ReadKey) {
                panic!("overlay lease identity must not become a read key: {key:?}");
            }
            fn refuse_reuse(&self) {
                self.0.set(self.0.get() + 1);
            }
        }
        static SUPPORT: OverlayEvidenceSupport =
            OverlayEvidenceSupport(std::sync::atomic::AtomicUsize::new(0));
        let _support =
            super::super::language_support::neutral_fixture::dependency_overlay_fixture(&SUPPORT);
        let mut admitted = 0;
        // The second case pins the suffix the old disk acquisition abandoned:
        // a replacement must reconsider that retained source, not just its gap.
        for paths in [vec!["Cargo.toml"], vec!["Cargo.toml", "member/Cargo.toml"]] {
            let root = tempfile::tempdir().unwrap();
            let disk = vec![b' '; DependencyFileEvidenceLimits::default().max_file_bytes + 1];
            std::fs::write(root.path().join("Cargo.toml"), &disk).unwrap();
            let store = Arc::new(AnalyzerStore::open_ephemeral().unwrap());
            let generation = store
                .ensure_language_epoch_value("rust", "overlay-acquisition-gap-test")
                .unwrap();
            let snapshot = store
                .sync_workspace_inputs_for_workspace(
                    &WorkspaceId("a".repeat(64)),
                    "rust",
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &paths
                        .iter()
                        .map(|path| {
                            WorkspaceConfigurationInput::new(
                                (*path).into(),
                                if *path == "Cargo.toml" {
                                    disk.clone().into_boxed_slice()
                                } else {
                                    OVERLAY.as_bytes().into()
                                },
                            )
                        })
                        .collect::<Vec<_>>(),
                    &[],
                    &[],
                )
                .unwrap();
            let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot)]);
            let before = store
                .dependency_file_evidence(&snapshots, Language::Rust, &NonQueryEvidenceReadRecorder)
                .unwrap();
            assert_eq!(before.gaps.len(), 1);
            assert_eq!(before.gaps[0].kind, DependencyEvidenceGapKind::Limit);
            assert_eq!(
                before.gaps[0].message,
                "dependency input file byte cap exceeded"
            );
            let project =
                OverlayProject::new(Arc::new(FilesystemProject::new(root.path()).unwrap()));
            // Key the overlay by the project's canonical root, as an editor
            // resolving through the project would. The raw temp path can be a
            // Windows 8.3 short name that never prefixes the canonical root.
            assert!(project.set(project.root().join("Cargo.toml"), OVERLAY.into()));
            let publication = publish_overlay(&store, &snapshots, &project, Language::Rust)
                .unwrap()
                .expect("configuration overlay must publish evidence");
            let recorder = OverlayReadRecorder(std::cell::Cell::new(0));
            let after = publication.read(&recorder).unwrap();
            assert_eq!(recorder.0.get(), 1, "overlay evidence must refuse reuse");
            admitted += paths.len();
            assert_eq!(
                SUPPORT.0.load(std::sync::atomic::Ordering::Relaxed),
                admitted
            );
            assert_eq!(
                after.gaps,
                Vec::new(),
                "replacement overlay must clear the disk acquisition gap"
            );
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
}
