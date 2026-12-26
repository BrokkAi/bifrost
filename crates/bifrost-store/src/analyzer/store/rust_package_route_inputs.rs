//! Complete per-package inputs prepared before ownership payload loading.
use super::*;

pub(crate) struct PreparedPackageInputs {
    manifest: PathBuf,
    pub(super) digest: [u8; 32],
    units: BTreeMap<CrateKey, PreparedUnitInput>,
}

pub(crate) struct PreparedUnitInput {
    pub configuration: [u8; 32],
    pub value: PreparedUnitValue,
}

pub(crate) enum PreparedUnitValue {
    Healthy {
        summary: i64,
    },
    Unavailable {
        target: brokk_bifrost_rust::selected_context::RustUnavailableTargetRoot,
        name: String,
        walk_digest: [u8; 32],
    },
}

pub(crate) struct PreparedInputRead {
    pub path: String,
    pub kind: &'static str,
    pub probe: String,
    // One row per selected case match; None records the empty set.
    pub selected: Option<(String, Oid)>,
}

/// Private SQLite staging for variable-size witnesses that would otherwise
/// accumulate in Rust across all packages. The empty filename lets SQLite
/// spill its page cache to a temporary file, which closes with the connection.
pub(in crate::analyzer::store::rust_crates) fn open_witness_spool() -> Result<Connection> {
    let conn = Connection::open("")?;
    conn.execute_batch(
        "CREATE TABLE boundary_inputs(
            owner_manifest TEXT NOT NULL,
            path TEXT NOT NULL,
            oid TEXT NOT NULL,
            PRIMARY KEY(owner_manifest,path)
         ) WITHOUT ROWID;
         CREATE TABLE unavailable_reads(
            unit_key BLOB NOT NULL,
            ordinal INTEGER NOT NULL,
            path TEXT NOT NULL,
            kind TEXT NOT NULL,
            probe TEXT NOT NULL,
            selected_path TEXT,
            oid TEXT,
            PRIMARY KEY(unit_key,ordinal)
         ) WITHOUT ROWID;",
    )?;
    Ok(conn)
}

fn boundary_inputs(spool: &Connection, manifest: &str) -> Result<Vec<(String, Oid)>> {
    let mut statement = spool.prepare_cached(
        "SELECT path,oid FROM boundary_inputs WHERE owner_manifest=?1 ORDER BY path",
    )?;
    statement
        .query_map([manifest], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .map(|row| {
            let (path, oid) = row?;
            Ok((path, Oid::from_str(&oid)?))
        })
        .collect()
}

fn unavailable_reads(spool: &Connection, key: &CrateKey) -> Result<Vec<PreparedInputRead>> {
    let mut statement = spool.prepare_cached(
        "SELECT path,kind,probe,selected_path,oid FROM unavailable_reads
         WHERE unit_key=?1 ORDER BY ordinal",
    )?;
    let mut rows = statement.query([key])?;
    let mut reads = Vec::new();
    while let Some(row) = rows.next()? {
        let kind: String = row.get(1)?;
        let kind = match kind.as_str() {
            "source" => "source",
            "candidate" => "candidate",
            _ => unreachable!("staged Rust walk read kind {kind}"),
        };
        let selected = if let Some(path) = row.get::<_, Option<String>>(3)? {
            let oid: String = row.get(4)?;
            Some((path, Oid::from_str(&oid)?))
        } else {
            None
        };
        reads.push(PreparedInputRead {
            path: row.get(0)?,
            kind,
            probe: row.get(2)?,
            selected,
        });
    }
    Ok(reads)
}

impl PreparedPackageInputs {
    pub(super) fn new(
        manifest: PathBuf,
        manifest_oid: Oid,
        units: BTreeMap<CrateKey, PreparedUnitInput>,
        sources: &[(&str, Oid)],
        unavailable: &[(String, &'static str)],
        spool: &Connection,
    ) -> Result<Self> {
        assert!(sources.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(unavailable.windows(2).all(|pair| pair[0] < pair[1]));
        let mut digest = Sha256::new();
        hash_cell(&mut digest, b"rust-package-route-input:v4");
        hash_cell(&mut digest, &derivation_identity());
        hash_cell(&mut digest, manifest_oid.as_bytes());
        hash_cell(&mut digest, &(units.len() as u64).to_le_bytes());
        for (key, unit) in &units {
            hash_cell(&mut digest, key);
            hash_cell(&mut digest, &unit.configuration);
            match &unit.value {
                PreparedUnitValue::Healthy { summary } => {
                    assert!(*summary > 0);
                    hash_cell(&mut digest, b"healthy");
                    hash_cell(&mut digest, &summary.to_le_bytes());
                }
                PreparedUnitValue::Unavailable {
                    target,
                    name,
                    walk_digest,
                } => {
                    assert_eq!(target.manifest_path, manifest);
                    hash_cell(&mut digest, stable_path(&target.manifest_path).as_bytes());
                    hash_cell(&mut digest, target_kind(target.target_kind).as_bytes());
                    hash_cell(&mut digest, name.as_bytes());
                    hash_cell(&mut digest, stable_path(&target.declared_root).as_bytes());
                    hash_cell(&mut digest, target.reason.label().as_bytes());
                    hash_cell(&mut digest, &[u8::from(target.normalized_root.is_some())]);
                    if let Some(root) = &target.normalized_root {
                        hash_cell(&mut digest, stable_path(root).as_bytes());
                    }
                    let reads = unavailable_reads(spool, key)?;
                    assert!(reads.windows(2).all(|pair| (
                        &pair[0].path,
                        pair[0].kind,
                        &pair[0].selected
                    ) < (
                        &pair[1].path,
                        pair[1].kind,
                        &pair[1].selected
                    )));
                    hash_cell(&mut digest, b"unavailable");
                    hash_cell(&mut digest, walk_digest);
                    hash_cell(&mut digest, &(reads.len() as u64).to_le_bytes());
                    // Producer canonicalizes paths/kinds/selected paths; digest
                    // includes every typed witness, not just its accelerator.
                    for read in &reads {
                        assert!(matches!(read.kind, "source" | "candidate"));
                        assert!(!read.path.is_empty());
                        hash_cell(&mut digest, read.path.as_bytes());
                        hash_cell(&mut digest, read.kind.as_bytes());
                        hash_cell(&mut digest, read.probe.as_bytes());
                        match &read.selected {
                            Some((path, oid)) => {
                                hash_cell(&mut digest, b"present");
                                hash_cell(&mut digest, path.as_bytes());
                                hash_cell(&mut digest, oid.as_bytes());
                            }
                            None => hash_cell(&mut digest, b"absent"),
                        }
                    }
                }
            }
        }
        let boundaries = boundary_inputs(spool, &stable_path(&manifest))?;
        let boundaries = boundaries
            .iter()
            .map(|(path, oid)| (path.as_str(), *oid))
            .collect::<Vec<_>>();
        for (kind, paths) in [
            (b"source".as_slice(), sources),
            (b"boundary".as_slice(), boundaries.as_slice()),
        ] {
            hash_cell(&mut digest, kind);
            hash_cell(&mut digest, &(paths.len() as u64).to_le_bytes());
            for (path, oid) in paths {
                hash_cell(&mut digest, path.as_bytes());
                hash_cell(&mut digest, oid.as_bytes());
            }
        }
        if !unavailable.is_empty() {
            hash_cell(&mut digest, b"unavailable");
            hash_cell(&mut digest, &(unavailable.len() as u64).to_le_bytes());
            for (path, cause) in unavailable {
                hash_cell(&mut digest, path.as_bytes());
                hash_cell(&mut digest, cause.as_bytes());
            }
        }
        Ok(Self {
            manifest,
            digest: digest.finalize().into(),
            units,
        })
    }

    pub(super) fn carries(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        version: i64,
    ) -> Result<bool> {
        Ok(conn.prepare_cached(INPUT_CARRY_SQL)?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                stable_path(&self.manifest),
                snapshot.revision,
                derivation_identity(),
                version,
                self.digest
            ],
            |row| row.get(0),
        )?)
    }

    pub(super) fn publish<'a>(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        version: i64,
        spool: &Connection,
        sources: impl FnOnce() -> Result<Vec<(&'a str, Oid)>>,
    ) -> Result<()> {
        let workspace = snapshot.workspace_id.as_str();
        let generation = snapshot.generation.0;
        if self.carries(conn, snapshot, version)? {
            return Ok(());
        }
        let path = stable_path(&self.manifest);
        let interval = params![workspace, generation, snapshot.revision, path];
        conn.prepare_cached(DELETE_INPUT_SQL)?.execute(interval)?;
        conn.prepare_cached(CLOSE_INPUT_SQL)?.execute(interval)?;
        conn.prepare_cached(INSERT_INPUT_SQL)?.execute(params![
            workspace,
            generation,
            snapshot.revision,
            path,
            version,
            derivation_identity(),
            self.digest,
        ])?;
        let input = conn.last_insert_rowid();
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        for (key, unit) in &self.units {
            let (summary, walk) = match &unit.value {
                PreparedUnitValue::Healthy { summary } => (Some(*summary), None),
                PreparedUnitValue::Unavailable { walk_digest, .. } => {
                    (None, Some(walk_digest.as_slice()))
                }
            };
            conn.prepare_cached("INSERT INTO rust_package_route_unit_inputs(input_set_id,workspace_id,generation,unit_key,configuration_digest,summary_id,walk_input_digest) VALUES(?1,?2,?3,?4,?5,?6,?7)")?.execute(params![input,workspace,generation,key,unit.configuration,summary,walk])?;
            let id = conn.last_insert_rowid();
            if walk.is_none() {
                continue;
            }
            for chunk in unavailable_reads(spool, key)?.chunks(64) {
                let rows = chunk
                    .iter()
                    .map(|read| {
                        let (path, oid) = read
                            .selected
                            .as_ref()
                            .map_or((String::new(), None), |(path, oid)| {
                                (path.clone(), Some(oid.to_string()))
                            });
                        (
                            id,
                            workspace,
                            generation,
                            &read.path,
                            read.kind,
                            &read.probe,
                            path,
                            oid,
                            i64::from(read.selected.is_some()),
                        )
                    })
                    .collect::<Vec<_>>();
                assert!(super::super::super::row_batch::insert_typed_rows(
                    conn,
                    "INSERT INTO rust_package_route_input_reads(unit_input_id,workspace_id,generation,rel_path,read_kind,probe_key,selected_path,content_oid,present) VALUES",
                    "(?,?,?,?,?,?,?,?,?)",
                    &rows,
                    &cancellation
                )?);
            }
        }
        let sources = sources()?;
        let boundaries = boundary_inputs(spool, &path)?;
        let boundaries = boundaries
            .iter()
            .map(|(path, oid)| (path.as_str(), *oid))
            .collect::<Vec<_>>();
        for (kind, paths) in [
            ("source", sources.as_slice()),
            ("boundary", boundaries.as_slice()),
        ] {
            for chunk in paths.chunks(64) {
                let rows = chunk
                    .iter()
                    .map(|(rel_path, oid)| (input, rel_path, oid.to_string(), kind, &path))
                    .collect::<Vec<_>>();
                assert!(super::super::super::row_batch::insert_typed_rows(
                    conn,
                    "INSERT INTO rust_package_route_source_inputs(input_set_id,rel_path,content_oid,input_kind,owner_manifest) VALUES",
                    "(?,?,?,?,?)",
                    &rows,
                    &cancellation
                )?);
            }
        }
        Ok(())
    }
}

pub(super) const INPUT_CARRY_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM rust_package_route_input_versions p INDEXED BY rust_route_input_selection
 WHERE p.workspace_id=?1 AND p.generation=?2 AND p.manifest_path=?3
 AND p.valid_from<=?4 AND (p.valid_until IS NULL OR ?4<p.valid_until)
 AND p.derivation_identity=?5 AND p.manifest_file_version_id=?6 AND p.input_digest=?7)";

pub(super) const DELETE_INPUT_SQL: &str = "DELETE FROM rust_package_route_input_versions
     WHERE workspace_id=?1 AND generation=?2 AND valid_from=?3 AND manifest_path=?4";
pub(super) const CLOSE_INPUT_SQL: &str =
    "UPDATE rust_package_route_input_versions SET valid_until=?3
     WHERE workspace_id=?1 AND generation=?2 AND valid_from<?3
       AND (valid_until IS NULL OR ?3<valid_until) AND manifest_path=?4";
pub(super) const INSERT_INPUT_SQL: &str =
    "INSERT INTO rust_package_route_input_versions(workspace_id,generation,valid_from,manifest_path,manifest_file_version_id,derivation_identity,input_digest)
     VALUES(?1,?2,?3,?4,?5,?6,?7)";
pub(super) const RETIRE_INPUT_ATTEMPT_SQL: &str = "DELETE FROM rust_package_route_input_versions
     WHERE workspace_id=?1 AND generation=?2 AND valid_from=?3
       AND manifest_path NOT IN (SELECT value FROM json_each(?4))";
pub(super) const RETIRE_INPUT_HISTORY_SQL: &str =
    "UPDATE rust_package_route_input_versions SET valid_until=?3
     WHERE workspace_id=?1 AND generation=?2 AND valid_from<?3 AND (valid_until IS NULL OR ?3<valid_until)
       AND manifest_path NOT IN (SELECT value FROM json_each(?4))";

/// Collect every selected source and candidate question encountered by the
/// same walk that supplies authoritative claims, including earlier macro rounds.
pub(super) fn unavailable_input(
    store: &AnalyzerStore,
    conn: &Connection,
    item: &PreparedCrate,
    configuration: [u8; 32],
    spool: &Connection,
    sources: &BTreeMap<&str, Oid>,
    folded: &BTreeMap<String, Vec<(&str, Oid)>>,
) -> Result<(PreparedUnitInput, BTreeSet<PathBuf>, bool)> {
    use brokk_bifrost_rust::cargo_routes::rust_case_fold_key;

    let gap = item
        .target
        .root_unavailable
        .as_ref()
        .expect("unavailable target");
    let mut questions = BTreeSet::new();
    let mut claims = BTreeSet::new();
    let mut read_blobs = BTreeSet::new();
    let mut complete = true;
    // The empty normalized root names the workspace directory, which has
    // no selected file row. The typed unavailable target still carries it.
    if let Some(root) = gap
        .normalized_root
        .as_deref()
        .filter(|root| !root.as_os_str().is_empty())
    {
        let root = stable_path(root);
        if !sources.contains_key(root.as_str()) {
            complete &= rust_listing_covers_walk_path(&root)
                && !WalkRow::candidate_needs_exact_check(None, &root, |probe| {
                    folded.contains_key(probe)
                });
        }
        questions.insert((root.clone(), "candidate"));
        let atoms = brokk_bifrost_rust::selected_context::merge_rust_configuration_atoms(
            &item.target.cfg_atoms,
            &item.target.features,
        );
        let cfg = serde_json::to_string(&atoms).expect("cfg atoms serialize");
        // The walk reads this view for enum claims. This connection has not
        // prepared the derivation tables.
        conn.execute_batch(derivation::source_declaration_scopes_schema_sql())?;
        let walk = store.walk_crate_modules_observing(conn, root, &cfg, |round| {
            for row in round {
                read_blobs.extend(row.blob);
                complete &= !row.depth_capped
                    && !row.cycle
                    && (row.blob.is_some()
                        || (row.path.is_none() && row.missing_path_covered_by_listing()));
                questions.extend(row.path.iter().cloned().map(|path| (path, "source")));
                // An empty normalized path names the workspace directory.
                for candidate in row.path_candidates.iter().filter(|path| !path.is_empty()) {
                    complete &= !WalkRow::candidate_needs_exact_check(
                        row.path.as_deref(),
                        candidate,
                        |probe| folded.contains_key(probe),
                    ) || sources.contains_key(candidate.as_str());
                    questions.insert((candidate.clone(), "candidate"));
                }
            }
        })?;
        for row in walk.rows {
            claims.extend(row.path.into_iter().map(PathBuf::from));
            claims.extend(
                row.path_candidates
                    .into_iter()
                    .filter(|path| !path.is_empty())
                    .map(PathBuf::from),
            );
        }
    }
    for blob in read_blobs {
        complete &= walk_source_facts_complete(conn, blob)?;
    }
    let mut reads = Vec::new();
    for (path, kind) in questions {
        let probe = rust_case_fold_key(&path);
        let matches = if kind == "source" {
            vec![(path.as_str(), sources[path.as_str()])]
        } else {
            folded.get(&probe).cloned().unwrap_or_default()
        };
        if matches.is_empty() {
            reads.push(PreparedInputRead {
                path,
                kind,
                probe,
                selected: None,
            });
        } else {
            for (actual, oid) in matches {
                reads.push(PreparedInputRead {
                    path: path.clone(),
                    kind,
                    probe: probe.clone(),
                    selected: Some((actual.to_owned(), oid)),
                });
            }
        }
    }
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
    for (batch, chunk) in reads.chunks(64).enumerate() {
        let rows = chunk
            .iter()
            .enumerate()
            .map(|(index, read)| {
                let (path, oid) = read.selected.as_ref().map_or((None, None), |(path, oid)| {
                    (Some(path.as_str()), Some(oid.to_string()))
                });
                (
                    &item.key,
                    i64::try_from(batch * 64 + index).expect("walk read ordinal fits i64"),
                    &read.path,
                    read.kind,
                    &read.probe,
                    path,
                    oid,
                )
            })
            .collect::<Vec<_>>();
        assert!(super::super::super::row_batch::insert_typed_rows(
            spool,
            "INSERT INTO unavailable_reads(unit_key,ordinal,path,kind,probe,selected_path,oid) VALUES",
            "(?,?,?,?,?,?,?)",
            &rows,
            &cancellation
        )?);
    }
    let mut walk = Sha256::new();
    hash_cell(&mut walk, b"rust-package-unavailable-walk:v1");
    hash_cell(&mut walk, &configuration);
    for claim in &claims {
        hash_cell(&mut walk, stable_path(claim).as_bytes());
    }
    let inputs = PreparedUnitInput {
        configuration,
        value: PreparedUnitValue::Unavailable {
            target: gap.clone(),
            name: item.target.name.clone(),
            walk_digest: walk.finalize().into(),
        },
    };
    Ok((inputs, claims, complete))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable package inputs must change only nonempty identities"
    )]
    fn unavailable_inputs_change_digest_without_changing_empty_baseline() {
        let spool = open_witness_spool().unwrap();
        let oid = Oid::from_str(&"b".repeat(40)).unwrap();
        let digest = |unavailable: &[(String, &'static str)]| {
            PreparedPackageInputs::new(
                PathBuf::from("Cargo.toml"),
                oid,
                BTreeMap::new(),
                &[],
                unavailable,
                &spool,
            )
            .unwrap()
            .digest
        };
        let baseline = digest(&[]);
        let oversized = digest(&[("src/main.rs".into(), "oversized")]);
        assert_ne!(baseline, oversized);
        assert_ne!(
            oversized,
            digest(&[("src/main.rs".into(), "read_unavailable")])
        );
        assert_eq!(baseline, digest(&[]));
    }

    #[test]
    fn input_rows_carry_empty_claim_units_and_preserve_output() {
        let store = super::super::super::super::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::super::super::sealed_families::Fixture::new(&conn);
        let workspace = "a".repeat(64);
        let oid = Oid::from_str(&"b".repeat(40)).unwrap();
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'rust',0,1)",
            [&workspace],
        )
        .unwrap();
        conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,file_present) VALUES(1,?1,'rust',0,'p/Cargo.toml',?2,'configuration',1,1)",params![workspace,oid.to_string()]).unwrap();
        conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'rust','rust_crate',?1,?2,'test',zeroblob(32),1,zeroblob(32),'complete')",params![vec![2_u8;32],vec![1_u8;32]]).unwrap();
        conn.execute("INSERT INTO rust_package_route_versions(route_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,derivation_identity,input_digest,output_digest) VALUES(1,?1,0,'p/Cargo.toml',1,1,?2,zeroblob(32),?3)",params![workspace,derivation_identity(),vec![9_u8;32]]).unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::super::super::WorkspaceId(workspace),
            lang: "rust".into(),
            generation: super::super::super::super::GenerationId(0),
            revision: 1,
        };
        let spool = open_witness_spool().unwrap();
        let prepare = |configuration| {
            PreparedPackageInputs::new(
                PathBuf::from("p/Cargo.toml"),
                oid,
                BTreeMap::from([(
                    [2; 32],
                    PreparedUnitInput {
                        configuration: [configuration; 32],
                        value: PreparedUnitValue::Healthy { summary: 1 },
                    },
                )]),
                &[],
                &[],
                &spool,
            )
            .unwrap()
        };
        let inputs = prepare(3);
        assert!(!inputs.carries(&conn, &snapshot, 1).unwrap());
        inputs
            .publish(&conn, &snapshot, 1, &spool, || Ok(Vec::new()))
            .unwrap();
        assert!(
            inputs.carries(&conn, &snapshot, 1).unwrap(),
            "a present unit with zero claims is a complete input"
        );
        assert!(
            !inputs.carries(&conn, &snapshot, 2).unwrap(),
            "manifest version binding must match"
        );
        let changed = prepare(4);
        assert!(!changed.carries(&conn, &snapshot, 1).unwrap());
        changed
            .publish(&conn, &snapshot, 1, &spool, || Ok(Vec::new()))
            .unwrap();
        assert!(!inputs.carries(&conn, &snapshot, 1).unwrap());
        assert!(changed.carries(&conn, &snapshot, 1).unwrap());
        assert_eq!(
            conn.query_row(
                "SELECT output_digest FROM rust_package_route_versions WHERE route_set_id=1",
                [],
                |row| row.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
            vec![9; 32],
            "equal-output input refresh must leave caller-visible output unchanged"
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM rust_package_target_claims",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert!(
            conn.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .query([])
                .unwrap()
                .next()
                .unwrap()
                .is_none()
        );
    }
}
