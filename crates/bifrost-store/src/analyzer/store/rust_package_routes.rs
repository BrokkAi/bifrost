//! Package-owned route evidence for targets that cannot publish a topology.
use super::super::rust_unit_summaries::LiveSummarySlot;
use super::*;
use std::collections::BTreeMap;

/// Request-local ownership. Healthy members come from the published module
/// walk; rejected targets run that same walk without publishing a topology.
#[derive(Default)]
pub(super) struct TargetMap {
    pub unavailable: Vec<PreparedCrate>,
    pub(super) unavailable_configuration:
        BTreeMap<PathBuf, super::super::workspace_inputs::UnavailableConfigurationCause>,
    pub claims: BTreeMap<CrateKey, BTreeSet<PathBuf>>,
    pub manifests: BTreeMap<PathBuf, (i64, Oid)>,
    pub boundaries: BTreeSet<PathBuf>,
    pub(super) explicit_target_paths: BTreeMap<PathBuf, PackageLayoutInfo>,
    pub owners: BTreeMap<CrateKey, PathBuf>,
    pub claimed_paths: BTreeSet<PathBuf>,
    pub configurations: BTreeMap<CrateKey, [u8; 32]>,
    pub(super) unknown_owner_directories: BTreeSet<PathBuf>,
    pub(super) unknown_owner_global: bool,
}

impl TargetMap {
    pub(super) fn with_unavailable_configuration_entries(
        mut self,
        entries: impl IntoIterator<Item = super::super::UnavailableConfigurationInput>,
    ) -> Self {
        for input in entries {
            let path = PathBuf::from(input.rel_path);
            if path.file_name().is_some_and(|name| name == "Cargo.toml") {
                self.boundaries.insert(path.clone());
                self.unknown_owner_directories
                    .insert(path.parent().unwrap_or_else(|| Path::new("")).to_path_buf());
            }
            self.unavailable_configuration.insert(path, input.cause);
        }
        self
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn with_unavailable_configuration(
        self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Self> {
        if !super::super::workspace_inputs::tracks_unavailable_configuration(&snapshot.lang) {
            return Ok(self);
        }
        let entries = super::super::workspace_inputs::read_selected_unavailable_configuration(
            conn, snapshot,
        )?;
        Ok(self.with_unavailable_configuration_entries(entries))
    }

    /// A missing eligible summary cannot prove that any path in its package
    /// is unclaimed. An unknown owner makes all detached ownership uncertain.
    pub fn note_unknown_owner(&mut self, unit: &CrateKey) {
        match self.owners.get(unit).and_then(|manifest| manifest.parent()) {
            Some(directory) => {
                self.unknown_owner_directories
                    .insert(directory.to_path_buf());
            }
            None => self.unknown_owner_global = true,
        }
    }

    pub fn suppresses_detached(&self, path: &Path) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        super::super::rust_claim_work::observe("membership", |work| work.membership_probes += 1);
        if self.unknown_owner_global
            || (!self.unknown_owner_directories.is_empty()
                && path
                    .ancestors()
                    .any(|directory| self.unknown_owner_directories.contains(directory)))
            || self.claimed_paths.contains(path)
        {
            return true;
        }
        Self::admitted_by_package(
            path,
            &self.boundaries,
            self.unavailable
                .iter()
                .map(|unit| unit.target.manifest_path.as_path()),
        )
    }

    fn package_owner(path: &Path, boundaries: &BTreeSet<PathBuf>) -> Option<PathBuf> {
        path.parent()
            .into_iter()
            .flat_map(Path::ancestors)
            .map(|directory| directory.join("Cargo.toml"))
            .find(|manifest| boundaries.contains(manifest))
    }

    fn admitted_by_package<'a>(
        path: &Path,
        boundaries: &BTreeSet<PathBuf>,
        mut unavailable: impl Iterator<Item = &'a Path>,
    ) -> bool {
        Self::package_owner(path, boundaries)
            .is_some_and(|owner| unavailable.any(|manifest| manifest == owner.as_path()))
    }

    // Lexical bounds only seek normalized directory paths in the sorted input.
    // Ownership itself always uses Path components and manifest boundaries.
    fn directory_bounds(directory: &Path) -> (String, Option<String>) {
        if directory.as_os_str().is_empty() {
            (String::new(), None)
        } else {
            let directory = stable_path(directory);
            (format!("{directory}/"), Some(format!("{directory}0")))
        }
    }

    fn directory_sources<'a>(
        sources: &'a [(String, String)],
        directory: &Path,
    ) -> &'a [(String, String)] {
        let (lower, upper) = Self::directory_bounds(directory);
        let start = sources.partition_point(|(path, _)| path < &lower);
        let end = upper.map_or(sources.len(), |upper| {
            sources.partition_point(|(path, _)| path < &upper)
        });
        &sources[start..end]
    }

    fn package_sources<'a>(
        sources: &'a [(String, String)],
        manifest: &Path,
        boundaries: &BTreeSet<PathBuf>,
    ) -> impl Iterator<Item = &'a (String, String)> {
        let mut remaining =
            Self::directory_sources(sources, manifest.parent().expect("manifest directory"));
        std::iter::from_fn(move || {
            loop {
                let first = remaining.first()?;
                let owner = Self::package_owner(Path::new(&first.0), boundaries)
                    .expect("the package manifest bounds its directory");
                if owner == manifest {
                    remaining = &remaining[1..];
                    return Some(first);
                }
                // Jump over a nested package's entire indexed directory, rather
                // than visiting its sources while processing the outer package.
                let skipped =
                    Self::directory_sources(remaining, owner.parent().expect("manifest directory"))
                        .len();
                assert!(skipped > 0, "a nested package owns the first source");
                remaining = &remaining[skipped..];
            }
        })
    }

    pub fn reseed_released_admissions(
        &self,
        source: &Connection,
        schedule: &Connection,
        snapshot: &WorkspaceSnapshotId,
        previous_revision: i64,
        sources: &[(String, String)],
    ) -> Result<()> {
        let mut previous: BTreeMap<PathBuf, BTreeSet<CrateKey>> = BTreeMap::new();
        let mut old = source.prepare_cached(
            "SELECT package.manifest_path,target.unit_key
             FROM rust_package_route_versions package
             JOIN rust_package_unavailable_targets target USING(route_set_id)
             WHERE package.workspace_id=?1 AND package.generation=?2
               AND package.derivation_identity=?4 AND package.valid_from<=?3
               AND (package.valid_until IS NULL OR ?3<package.valid_until)",
        )?;
        for row in old.query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                previous_revision,
                derivation_identity()
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, CrateKey>(1)?)),
        )? {
            let (manifest, key) = row?;
            previous
                .entry(PathBuf::from(manifest))
                .or_default()
                .insert(key);
        }
        let mut current: BTreeMap<&Path, BTreeSet<CrateKey>> = BTreeMap::new();
        for unit in &self.unavailable {
            current
                .entry(&unit.target.manifest_path)
                .or_default()
                .insert(unit.key);
        }
        for (manifest, old_targets) in previous {
            if current.get(manifest.as_path()) == Some(&old_targets) {
                continue;
            }
            let directory = manifest.parent().expect("manifest directory");
            let (lower, upper) = Self::directory_bounds(directory);
            let mut boundaries = BTreeSet::from([manifest.clone()]);
            let mut selected = source.prepare_cached(
                "SELECT rel_path FROM workspace_file_versions
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2
                   AND input_kind='configuration' AND file_present=1
                   AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until)
                   AND rel_path>=?4 AND (?5 IS NULL OR rel_path<?5)",
            )?;
            for path in selected.query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    previous_revision,
                    lower,
                    upper
                ],
                |row| row.get::<_, String>(0),
            )? {
                let path = PathBuf::from(path?);
                if path.starts_with(directory)
                    && path.file_name().is_some_and(|name| name == "Cargo.toml")
                {
                    boundaries.insert(path);
                }
            }
            let released = Self::package_sources(sources, &manifest, &boundaries)
                .filter(|(path, _)| {
                    Self::admitted_by_package(
                        Path::new(path),
                        &boundaries,
                        std::iter::once(manifest.as_path()),
                    ) && !self.suppresses_detached(Path::new(path))
                })
                .map(|(path, _)| path)
                .collect::<Vec<_>>();
            schedule.prepare_cached("INSERT OR IGNORE INTO temp.rust_schedule_paths SELECT value FROM json_each(?1)")?.execute([serde_json::to_string(&released).expect("source paths serialize")],
            )?;
        }
        Ok(())
    }

    /// The legacy scheduler still evaluates claims across the whole selection.
    /// Stage witnesses from that same evaluation and its final healthy topologies.
    pub(super) fn prepare_inputs(
        &mut self,
        store: &AnalyzerStore,
        source: &Connection,
        snapshot: &WorkspaceSnapshotId,
        selected_sources: &[(String, String)],
        witnesses: &Connection,
    ) -> Result<(BTreeMap<CrateKey, route_inputs::PreparedUnitInput>, bool)> {
        // A refused source could satisfy a missing walk question. Retain the
        // selected witnesses but withhold the workspace's negative certificate.
        let refused: bool = source.prepare_cached(REFUSED_INPUTS_SQL)?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
            ],
            |row| row.get(0),
        )?;
        if self.unavailable.is_empty() {
            return Ok((BTreeMap::new(), !refused));
        }
        let sources = selected_sources
            .iter()
            .map(|(path, oid)| Ok((path.as_str(), Oid::from_str(oid)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut folded = BTreeMap::<_, Vec<_>>::new();
        for (path, oid) in &sources {
            let key = brokk_bifrost_rust::cargo_routes::rust_case_fold_key(path);
            folded.entry(key).or_default().push((*path, *oid));
        }
        let tx = witnesses.unchecked_transaction()?;
        let mut inputs = BTreeMap::new();
        let mut complete = true;
        for unit in &self.unavailable {
            let (witness, claims, walked) = route_inputs::unavailable_input(
                store,
                source,
                unit,
                self.configurations[&unit.key],
                &tx,
                &sources,
                &folded,
            )?;
            complete &= walked;
            inputs.insert(unit.key, witness);
            self.claims.insert(unit.key, claims);
        }
        tx.commit()?;
        Ok((inputs, complete && !refused))
    }

    /// `live` yields the scheduler's live summary selection at this boundary.
    /// An unavailable or missing slot both withhold health; only an admitted
    /// summary is admitted.
    pub(super) fn finish_inputs(
        &self,
        live: impl IntoIterator<Item = Result<(CrateKey, LiveSummarySlot)>>,
        source: &Connection,
        snapshot: &WorkspaceSnapshotId,
        selected_sources: &[(String, String)],
        mut units: BTreeMap<CrateKey, route_inputs::PreparedUnitInput>,
        witnesses: &Connection,
    ) -> Result<(BTreeMap<PathBuf, PreparedPackageInputs>, bool)> {
        // Only a unit with an admitted summary may contribute a healthy route
        // input. Withhold an input without an admitted summary so the
        // package receipt is written complete = 0, and never reinterpret the
        // missing summary as an intentionally unavailable target.
        let mut admitted = std::collections::BTreeSet::new();
        for entry in live {
            let (key, LiveSummarySlot::Admitted(summary)) = entry? else {
                continue;
            };
            admitted.insert(key);
            if self.owners.contains_key(&key) {
                units.insert(
                    key,
                    route_inputs::PreparedUnitInput {
                        configuration: self.configurations[&key],
                        value: route_inputs::PreparedUnitValue::Healthy { summary },
                    },
                );
            }
        }
        units.retain(|key, unit| {
            !matches!(&unit.value, route_inputs::PreparedUnitValue::Healthy { .. })
                || admitted.contains(key)
        });
        let complete = self.owners.keys().all(|key| units.contains_key(key));
        let mut by_package = BTreeMap::<_, BTreeMap<_, _>>::new();
        for (key, input) in units {
            by_package
                .entry(&self.owners[&key])
                .or_default()
                .insert(key, input);
        }
        let tx = witnesses.unchecked_transaction()?;
        {
            let mut insert = tx.prepare_cached("INSERT INTO boundary_inputs VALUES(?1,?2,?3)")?;
            let mut selected = source.prepare_cached(BOUNDARY_INPUTS_SQL)?;
            for row in selected.query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    snapshot.revision,
                ],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )? {
                let (path, oid) = row?;
                let boundary = Path::new(&path);
                if self.boundaries.contains(boundary)
                    && let Some(owner) = boundary
                        .parent()
                        .and_then(|dir| Self::package_owner(dir, &self.boundaries))
                {
                    insert.execute(params![stable_path(&owner), path, oid])?;
                }
            }
        }
        tx.commit()?;
        let mut by_package_unavailable = BTreeMap::<PathBuf, Vec<(String, &'static str)>>::new();
        for (path, cause) in &self.unavailable_configuration {
            let owners = if self.boundaries.contains(path) {
                path.parent()
                    .and_then(|dir| Self::package_owner(dir, &self.boundaries))
                    .into_iter()
                    .collect()
            } else if is_cargo_configuration_path(path)
                || matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some("Cargo.lock" | "rust-toolchain" | "rust-toolchain.toml")
                )
            {
                Self::package_owner(path, &self.boundaries)
                    .into_iter()
                    .collect()
            } else {
                unavailable_layout_owners(path, &self.boundaries, &self.explicit_target_paths)
            };
            for owner in owners
                .into_iter()
                .filter(|owner| self.manifests.contains_key(owner))
            {
                by_package_unavailable
                    .entry(owner)
                    .or_default()
                    .push((stable_path(path), cause.as_str()));
            }
        }
        for items in by_package_unavailable.values_mut() {
            items.sort_unstable();
            items.dedup();
        }
        let mut packages = BTreeMap::new();
        for (manifest, (_, oid)) in &self.manifests {
            let sources = self.package_source_inputs(selected_sources, manifest)?;
            packages.insert(
                manifest.clone(),
                PreparedPackageInputs::new(
                    manifest.clone(),
                    *oid,
                    by_package.remove(manifest).unwrap_or_default(),
                    &sources,
                    by_package_unavailable
                        .get(manifest)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]),
                    witnesses,
                )?,
            );
        }
        Ok((packages, complete))
    }

    fn package_source_inputs<'a>(
        &self,
        selected_sources: &'a [(String, String)],
        manifest: &Path,
    ) -> Result<Vec<(&'a str, Oid)>> {
        Self::package_sources(selected_sources, manifest, &self.boundaries)
            .map(|(path, oid)| Ok((path.as_str(), Oid::from_str(oid)?)))
            .collect()
    }

    pub fn publish(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        prepared_inputs: &BTreeMap<PathBuf, PreparedPackageInputs>,
        selected_sources: &[(String, String)],
        witnesses: &Connection,
    ) -> Result<()> {
        let mut claims_by_package: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (unit, paths) in &self.claims {
            if let Some(manifest) = self.owners.get(unit) {
                claims_by_package
                    .entry(manifest)
                    .or_default()
                    .push((unit, paths));
            }
        }
        let mut unavailable_by_package: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for unit in &self.unavailable {
            unavailable_by_package
                .entry(&unit.target.manifest_path)
                .or_default()
                .push(unit);
        }
        for (manifest, (version, manifest_oid)) in &self.manifests {
            let units = unavailable_by_package
                .get(manifest)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let claims = claims_by_package
                .get(manifest)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let inputs = &prepared_inputs[manifest];
            inputs.publish(conn, snapshot, *version, witnesses, || {
                self.package_source_inputs(selected_sources, manifest)
            })?;
            let mut output = Sha256::new();
            hash_cell(&mut output, b"rust-package-route-output:v2");
            hash_cell(&mut output, manifest_oid.as_bytes());
            for unit in units {
                let gap = unit
                    .target
                    .root_unavailable
                    .as_ref()
                    .expect("unavailable target");
                hash_cell(&mut output, &unit.key);
                hash_cell(&mut output, target_kind(unit.target.kind).as_bytes());
                hash_cell(&mut output, unit.target.name.as_bytes());
                hash_cell(&mut output, self.configurations[&unit.key].as_slice());
                hash_cell(&mut output, &[u8::from(gap.normalized_root.is_some())]);
                if let Some(root) = &gap.normalized_root {
                    hash_cell(&mut output, stable_path(root).as_bytes());
                }
                hash_cell(&mut output, gap.reason.label().as_bytes());
                hash_cell(&mut output, stable_path(&gap.declared_root).as_bytes());
            }
            for (unit, paths) in claims {
                hash_cell(&mut output, unit.as_slice());
                for path in *paths {
                    hash_claim_path(&mut output, manifest, stable_path(path).as_bytes());
                }
            }
            let output_digest: [u8; 32] = output.finalize().into();
            let manifest_path = stable_path(manifest);
            // Equal output and binding carry the output interval untouched.
            let unchanged: bool = conn.prepare_cached(OUTPUT_CARRY_SQL)?.query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    manifest_path,
                    version,
                    derivation_identity(),
                    output_digest,
                    snapshot.revision,
                ],
                |row| row.get(0),
            )?;
            if unchanged {
                continue;
            }
            conn.prepare_cached("DELETE FROM rust_package_route_versions WHERE workspace_id=?1 AND generation=?2 AND manifest_path=?3 AND valid_from=?4")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,manifest_path,snapshot.revision])?;
            conn.prepare_cached("UPDATE rust_package_route_versions SET valid_until=?4 WHERE workspace_id=?1 AND generation=?2 AND manifest_path=?3 AND valid_from<?4 AND (valid_until IS NULL OR ?4<valid_until)")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,manifest_path,snapshot.revision])?;
            conn.prepare_cached("INSERT INTO rust_package_route_versions(workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,valid_until,derivation_identity,input_digest,output_digest) VALUES(?1,?2,?3,?4,?5,(SELECT min(valid_from) FROM rust_package_route_versions WHERE workspace_id=?1 AND generation=?2 AND manifest_path=?3 AND valid_from>?5),?6,?7,?8)")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,manifest_path,version,snapshot.revision,derivation_identity(),inputs.digest.as_slice(),output_digest.as_slice()])?;
            let id = conn.last_insert_rowid();
            for unit in units {
                let gap = unit
                    .target
                    .root_unavailable
                    .as_ref()
                    .expect("unavailable target");
                conn.prepare_cached(
                    "INSERT INTO rust_package_unavailable_targets VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                )?
                .execute(params![
                    id,
                    unit.key.as_slice(),
                    target_kind(unit.target.kind),
                    unit.target.name,
                    stable_path(&gap.declared_root),
                    gap.normalized_root.as_deref().map(stable_path),
                    self.configurations[&unit.key].as_slice(),
                    gap.reason.label()
                ])?;
            }
            for (unit, paths) in claims {
                for path in *paths {
                    conn.prepare_cached("INSERT INTO rust_package_target_claims VALUES(?1,?2,?3)")?
                        .execute(params![id, unit.as_slice(), stable_path(path)])?;
                }
            }
        }
        let manifests = serde_json::to_string(
            &self
                .manifests
                .keys()
                .map(|path| stable_path(path))
                .collect::<Vec<_>>(),
        )
        .expect("manifest paths serialize");
        conn.prepare_cached("DELETE FROM rust_package_route_versions WHERE workspace_id=?1 AND generation=?2 AND valid_from=?3 AND manifest_path NOT IN (SELECT value FROM json_each(?4))")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,snapshot.revision,manifests])?;
        conn.prepare_cached("UPDATE rust_package_route_versions SET valid_until=?3 WHERE workspace_id=?1 AND generation=?2 AND valid_from<?3 AND (valid_until IS NULL OR ?3<valid_until) AND manifest_path NOT IN (SELECT value FROM json_each(?4))")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,snapshot.revision,manifests])?;
        let selection = params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            manifests
        ];
        conn.prepare_cached(route_inputs::RETIRE_INPUT_ATTEMPT_SQL)?
            .execute(selection)?;
        conn.prepare_cached(route_inputs::RETIRE_INPUT_HISTORY_SQL)?
            .execute(selection)?;
        Ok(())
    }
}

/// Outside-workspace roots read no workspace files and are omitted. A spelled
/// explicit root matches enclosing directory keys; default roots follow PR 7b-3.
#[derive(Default)]
pub(super) struct PackageLayoutInfo {
    explicit_paths: Vec<PathBuf>,
    policy: brokk_bifrost_rust::selected_context::RustPackageInferredLayoutPolicy,
}

impl PackageLayoutInfo {
    fn allows_layout(&self, layout: &str) -> bool {
        match layout {
            "src/bin" => self.policy.auto_bins,
            "examples" => self.policy.auto_examples,
            "tests" => self.policy.auto_tests,
            "benches" => self.policy.auto_benches,
            _ => unreachable!("unknown Cargo target layout"),
        }
    }
}

pub(super) fn explicit_target_paths(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
) -> BTreeMap<PathBuf, PackageLayoutInfo> {
    use brokk_bifrost_rust::selected_context::normalize_selected_path;

    manifests
        .iter()
        .map(|(key, manifest)| {
            let mut result = Vec::new();
            let dir = manifest.relative_path.parent().unwrap_or(Path::new(""));
            let mut add = |path: &str| {
                if let Some(path) = normalize_selected_path(dir, Path::new(path)) {
                    result.push(path);
                }
            };
            for key in ["lib", "bin", "example", "test", "bench"] {
                if let Some(value) = manifest.document().get(key) {
                    let targets = value
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or(std::slice::from_ref(value));
                    for target in targets {
                        if let Some(path) = target.get("path").and_then(toml::Value::as_str) {
                            add(path);
                        }
                    }
                }
            }
            if let Some(path) = manifest
                .document()
                .get("package")
                .and_then(|package| package.get("build"))
                .and_then(toml::Value::as_str)
            {
                add(path);
            }
            if let Some(package) = &manifest.facts.package {
                for candidate in package
                    .explicit_targets
                    .iter()
                    .flat_map(|target| target.candidate_paths.iter())
                {
                    if let Some(path) = normalize_selected_path(dir, candidate) {
                        result.push(path);
                    }
                }
            }
            result.sort_unstable();
            result.dedup();
            let policy = brokk_bifrost_rust::selected_context::rust_package_inferred_layout_policy(
                key, manifests,
            );
            if manifest.facts.package.is_none() {
                result.clear();
            }
            (
                key.clone(),
                PackageLayoutInfo {
                    explicit_paths: result,
                    policy,
                },
            )
        })
        .collect()
}

fn matches_inferred_layout_shape(tail: &Path) -> bool {
    use std::path::Component;

    let components: Vec<_> = tail.components().collect();
    match components.as_slice() {
        [] | [Component::Normal(_)] => true,
        [Component::Normal(_), Component::Normal(name)] => *name == "main.rs",
        _ => false,
    }
}

/// Manifest boundaries whose inferred layout or explicit targets may use this path.
pub(super) fn unavailable_layout_owners(
    path: &Path,
    boundaries: &BTreeSet<PathBuf>,
    explicit_targets: &BTreeMap<PathBuf, PackageLayoutInfo>,
) -> Vec<PathBuf> {
    use brokk_bifrost_core::analyzer::project::RUST_TARGET_LAYOUT_DIRECTORIES;
    let mut owners = BTreeSet::new();
    if let Some(owner) = path
        .ancestors()
        .map(|dir| dir.join("Cargo.toml"))
        .find(|manifest| boundaries.contains(manifest))
    {
        let info = explicit_targets.get(&owner);
        let virtual_workspace = info.is_some_and(|info| info.policy.is_proven_virtual_workspace);
        if !virtual_workspace {
            owners.insert(owner);
        }
    }
    for dir in path.ancestors() {
        let manifest = dir.join("Cargo.toml");
        if !boundaries.contains(&manifest)
            || explicit_targets
                .get(&manifest)
                .is_some_and(|info| info.policy.is_proven_virtual_workspace)
        {
            continue;
        }
        let Ok(relative) = path.strip_prefix(dir) else {
            continue;
        };
        for layout in RUST_TARGET_LAYOUT_DIRECTORIES {
            if explicit_targets
                .get(&manifest)
                .is_some_and(|info| !info.allows_layout(layout))
            {
                continue;
            }
            let Ok(tail) = relative.strip_prefix(layout) else {
                continue;
            };
            if matches_inferred_layout_shape(tail) {
                owners.insert(manifest.clone());
            }
        }
    }
    for (manifest, targets) in explicit_targets {
        if targets
            .explicit_paths
            .iter()
            .any(|candidate| candidate.starts_with(path))
        {
            owners.insert(manifest.clone());
        }
    }
    owners.into_iter().collect()
}

fn hash_claim_path(digest: &mut Sha256, manifest: &Path, path: &[u8]) {
    #[cfg(any(test, feature = "test-support"))]
    super::super::rust_claim_work::observe(&stable_path(manifest), |work| {
        work.claim_path_bytes_hashed += 8 + path.len();
    });
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = manifest;
    hash_cell(digest, path);
}

#[path = "rust_package_route_inputs.rs"]
pub(super) mod route_inputs;
use route_inputs::PreparedPackageInputs;

#[path = "rust_target_claims.rs"]
mod target_claims;
#[cfg(any(test, feature = "test-support"))]
pub(super) use target_claims::STAGE_SQL as CLAIM_STAGE_SQL;

const REFUSED_INPUTS_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM workspace_source_refusals WHERE workspace_id=?1 AND lang='rust' AND generation=?2
 AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until))";

const BOUNDARY_INPUTS_SQL: &str = "SELECT rel_path, blob_oid FROM workspace_file_versions
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND input_kind='configuration'
 AND file_present=1 AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until)
 ORDER BY rel_path";

const OUTPUT_CARRY_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM rust_package_route_versions WHERE workspace_id=?1 AND generation=?2
 AND manifest_path=?3 AND manifest_file_version_id=?4 AND derivation_identity=?5 AND output_digest=?6
 AND valid_from<=?7 AND (valid_until IS NULL OR ?7<valid_until))";

const RECEIPT_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM rust_package_route_publications
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3 AND derivation_identity=?4 AND complete=1
 AND NOT EXISTS(SELECT 1 FROM rust_package_route_active_attempts AS active
                WHERE active.workspace_id=?1 AND active.generation=?2 AND active.revision=?3))";

/// A complete receipt certifies the route output, input witness and claim
/// projection intervals for the exact revision and producer. A partial receipt
/// records a finished attempt.
///
/// This is the P2b negative certificate: "an absent complete witness never
/// means no claims". A reader that treats a witness or claim MISS as proof that
/// an edit cannot affect a unit must hold a `CompleteRouteReceipt`, which only
/// this lookup constructs (see `effective_claim_exists`). Scoped reconcile does
/// not need it: `admit_scoped_base` admits a finished partial receipt.
///
/// The reconcile marker and feature projection describe the current attempt.
/// `admit_scoped_base` checks the marker separately. `current_publication_finished`
/// joins the marker and feature discovery at the requested revision. An
/// unfinished same-revision attempt leaves the receipt stored but blocks
/// reuse until a complete transaction certifies the topology again.
/// Rust unit summaries have their own publications.
#[doc(hidden)]
pub fn rust_package_route_publication_exists(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    producer: &[u8; 32],
) -> Result<bool> {
    Ok(complete_route_receipt(conn, snapshot, producer)?.is_some())
}

/// Proof that a complete route receipt exists at `revision` for `producer`.
/// Only `complete_route_receipt` constructs one.
pub(in crate::analyzer::store) struct CompleteRouteReceipt {
    workspace_id: String,
    generation: i64,
    revision: i64,
    producer: [u8; 32],
}

impl CompleteRouteReceipt {
    /// The readers that take a receipt assert it is for the snapshot they read
    /// and the producer whose claims they query: a complete receipt of another
    /// producer certifies nothing about this producer's claims.
    pub(in crate::analyzer::store) fn assert_covers(
        &self,
        snapshot: &WorkspaceSnapshotId,
        producer: &[u8; 32],
    ) {
        assert!(
            self.workspace_id == snapshot.workspace_id.as_str()
                && self.generation == snapshot.generation.0
                && self.revision == snapshot.revision
                && &self.producer == producer,
            "complete route receipt does not cover {snapshot:?} for producer {producer:?}"
        );
    }
}

pub(in crate::analyzer::store) fn complete_route_receipt(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    producer: &[u8; 32],
) -> Result<Option<CompleteRouteReceipt>> {
    assert_eq!(snapshot.lang, "rust");
    let complete: bool = conn.prepare_cached(RECEIPT_SQL)?.query_row(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            producer
        ],
        |row| row.get(0),
    )?;
    Ok(complete.then(|| CompleteRouteReceipt {
        workspace_id: snapshot.workspace_id.as_str().to_owned(),
        generation: snapshot.generation.0,
        revision: snapshot.revision,
        producer: *producer,
    }))
}

const FINISHED_RECEIPT_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM rust_package_route_publications
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3 AND derivation_identity=?4
 AND NOT EXISTS(SELECT 1 FROM rust_package_route_active_attempts AS active
                WHERE active.workspace_id=?1 AND active.generation=?2 AND active.revision=?3))";

const NEWER_PUBLICATION_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM rust_crate_reconciliations
 WHERE workspace_id=?1 AND generation=?2 AND revision>?3
) OR EXISTS(
 SELECT 1 FROM rust_package_route_publications
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision>?3)";

/// Even an incomplete later reconciliation settles topology intervals at its
/// revision. Its marker fences late writers whether it issued a receipt or not.
pub(in crate::analyzer::store) fn require_no_newer_route_publication(
    tx: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<()> {
    assert_eq!(snapshot.lang, "rust");
    super::super::require_current_generation(tx, "rust", snapshot.generation)?;
    let later: bool = tx.prepare_cached(NEWER_PUBLICATION_SQL)?.query_row(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision
        ],
        |row| row.get(0),
    )?;
    if later {
        return Err(PublicationBase::stale(snapshot));
    }
    Ok(())
}

const WITHDRAW_ROUTE_RECEIPTS_SQL: &str = "DELETE FROM rust_package_route_publications
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision>=?3";

pub(in crate::analyzer::store) fn withdraw_route_receipts_from(
    tx: &rusqlite::Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
) -> Result<()> {
    tx.prepare_cached(WITHDRAW_ROUTE_RECEIPTS_SQL)?
        .execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
        ])?;
    Ok(())
}

const EXPECTED_SUMMARIES_SCHEMA: &str =
    "CREATE TEMP TABLE IF NOT EXISTS rust_route_expected_summaries(
 crate_key BLOB PRIMARY KEY, summary_id INTEGER
) WITHOUT ROWID, STRICT";

// The expected set is the exact admitted summary of each selected live unit.
// A NULL slot never matches a visible summary.
const SUMMARY_SET_DIFFERS_SQL: &str = concat!("WITH visible_summaries AS MATERIALIZED (
 SELECT version.unit_key AS crate_key,version.summary_id
 FROM resolution_unit_summary_versions AS version
 JOIN resolution_unit_summaries AS candidate ON candidate.summary_id=version.summary_id
 JOIN rust_resolution_unit_summary_versions AS attachment
   ON attachment.workspace_id=version.workspace_id AND attachment.lang=version.lang
  AND attachment.generation=version.generation AND attachment.unit_key=version.unit_key
  AND attachment.profile_digest=version.profile_digest
  AND attachment.valid_from=version.valid_from AND attachment.summary_id=version.summary_id
 JOIN rust_unit_manifest_bindings AS roster
   ON roster.workspace_id=version.workspace_id AND roster.lang=version.lang
  AND roster.generation=version.generation AND roster.unit_key=version.unit_key
  AND roster.eligible=1 AND roster.valid_from<=?3
  AND (roster.valid_until IS NULL OR ?3<roster.valid_until)
 WHERE version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
   AND version.profile_digest=zeroblob(32)
   AND version.valid_from<=?3 AND (version.valid_until IS NULL OR ?3<version.valid_until)
   AND candidate.lang='rust' AND candidate.unit_kind='rust_crate'
   AND candidate.unit_key=version.unit_key
   AND candidate.derivation_identity=?4
   AND candidate.producer_epoch=(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust')
   AND ", super::super::unit_summaries::summary_intact!(), "
)
SELECT EXISTS(SELECT crate_key,summary_id FROM visible_summaries
              EXCEPT SELECT crate_key,summary_id FROM temp.rust_route_expected_summaries
              WHERE summary_id IS NOT NULL)
 OR EXISTS(SELECT crate_key,summary_id FROM temp.rust_route_expected_summaries
           WHERE summary_id IS NOT NULL
           EXCEPT SELECT crate_key,summary_id FROM visible_summaries)");

pub(super) fn summary_set_matches(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    live: impl IntoIterator<Item = Result<(CrateKey, LiveSummarySlot)>>,
) -> Result<bool> {
    conn.prepare_cached(EXPECTED_SUMMARIES_SCHEMA)?
        .execute([])?;
    let result = (|| -> Result<bool> {
        let cancellation = crate::CancellationToken::default();
        let mut entries = live.into_iter();
        loop {
            let batch = entries.by_ref().take(64).collect::<Result<Vec<_>>>()?;
            if batch.is_empty() {
                break;
            }
            let rows: Vec<_> = batch
                .into_iter()
                .map(|(key, slot)| (key, slot.summary_id()))
                .collect();
            assert!(super::super::row_batch::insert_typed_rows(
                conn,
                "INSERT INTO temp.rust_route_expected_summaries VALUES",
                "(?,?)",
                &rows,
                &cancellation,
            )?);
        }
        let differs: bool = conn.prepare_cached(SUMMARY_SET_DIFFERS_SQL)?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                derivation_identity(),
            ],
            |row| row.get(0),
        )?;
        Ok(!differs)
    })();
    // This request-local TEMP table is clean again on success and on failure.
    // Attempt cleanup after every result, but never let a cleanup failure mask
    // the root query or insert failure.
    let cleanup = conn
        .prepare_cached("DELETE FROM temp.rust_route_expected_summaries")
        .and_then(|mut statement| statement.execute([]));
    match result {
        Err(error) => Err(error),
        Ok(matches) => {
            cleanup?;
            Ok(matches)
        }
    }
}

const PUBLISH_RECEIPT_SQL: &str =
    "INSERT INTO rust_package_route_publications(workspace_id,generation,revision,derivation_identity,complete)
     VALUES(?1,?2,?3,?4,?5)";
pub(super) fn finish_publication(
    tx: &rusqlite::Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    complete: bool,
) -> Result<()> {
    target_claims::publish_projection(tx, snapshot)?;
    // Final topology retirements and route replacement can supersede an
    // existing attempt. Withdraw its receipts in the same transaction.
    withdraw_route_receipts_from(tx, snapshot)?;
    tx.prepare_cached(PUBLISH_RECEIPT_SQL)?.execute(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision,
        derivation_identity(),
        complete,
    ])?;
    Ok(())
}

const CURRENT_PUBLICATION_SQL: &str = concat!("WITH public_heads AS (", super::super::public_workspace_heads_sql!(), ") SELECT marker.route_publication_attempt
 FROM rust_package_route_publications AS receipt
 JOIN rust_crate_reconciliations AS marker USING(workspace_id,generation,revision,derivation_identity)
 JOIN rust_feature_discoveries AS feature USING(workspace_id,generation)
 JOIN public_heads head ON head.workspace_id=receipt.workspace_id
   AND head.lang=receipt.lang AND head.generation=receipt.generation
   AND head.revision>=receipt.revision
 WHERE receipt.workspace_id=?1 AND receipt.lang='rust' AND receipt.generation=?2
 AND receipt.revision=?3 AND receipt.derivation_identity=?4 AND feature.publication_revision=?3
 AND marker.route_publication_attempt IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM rust_package_route_active_attempts AS active
                WHERE active.workspace_id=?1 AND active.generation=?2 AND active.revision=?3)
 AND EXISTS(SELECT 1 FROM rust_unit_manifest_binding_receipts
            WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3
              AND derivation_identity=?4 AND roster='cargo')
 AND EXISTS(SELECT 1 FROM rust_unit_manifest_binding_receipts
            WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3
              AND derivation_identity=?4 AND roster='detached')");

// A partial receipt still records a successful attempt at the identical
// revision. Scoped carry admits it too (`admit_scoped_base`); only a P2b
// witness-miss reader needs the complete receipt.
pub(in crate::analyzer::store) fn current_publication_finished(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Option<PublicationFence>> {
    let producer = derivation_identity();
    Ok(conn
        .prepare_cached(CURRENT_PUBLICATION_SQL)?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                producer,
            ],
            |row| row.get::<_, [u8; 16]>(0),
        )
        .optional()?
        .map(|attempt| PublicationFence::published(snapshot, producer, attempt)))
}

/// Whether a scoped pass may start from `base` and run at `current`. Returns
/// the reason a full pass is needed, or `None` when the base is admitted. Every
/// refusal is noted by `admit_scoped_base`.
///
/// The base is admitted when its reconcile marker is current for the producer
/// with no active attempt, a FINISHED route receipt exists for it (complete or
/// partial), nothing was published after it, and the workspace listing
/// certificate at `current` equals the one at `base`.
///
/// Soundness (#15954). A partial receipt (`complete=0`) is admitted because the
/// scoped pass does not trust carried incompleteness: `declared_inputs::hydrate`
/// re-proves every carried unit against the current snapshot (member OIDs, the
/// probe recipe with its source-fact publication state, the listing digest,
/// manifests, host cfg and feature projection), and a unit whose proof fails is
/// re-admitted as proof_unknown and re-derived. What this guard still protects
/// against is a base that is unfinished or superseded: the analyzer can advance
/// its file selection after a failed crate reconcile, so a scoped diff is valid
/// only against a finished predecessor with no later publication. The listing
/// certificate (identity, failure set, bounded tree) is the one workspace-wide
/// incompleteness input a carried topology does not recompute; equality is
/// required at every entry point, and a missing certificate on both sides is
/// equal.
///
/// Existing stores need no lever token for this relaxation: every `complete=0`
/// base on disk was written by a full pass, because the former guard forced
/// one, so the first scoped pass over it reads exactly the rows a full pass
/// wrote. Receipt completeness stays the P2b negative certificate, see
/// `rust_package_route_publication_exists`.
pub(in crate::analyzer::store) const BASE_REVISION_LIVE_SQL: &str = "SELECT EXISTS(SELECT 1 FROM workspace_revisions WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3 AND retiring=0)";

fn scoped_base_refusal(
    conn: &Connection,
    base: &WorkspaceSnapshotId,
    current: &WorkspaceSnapshotId,
) -> Result<Option<&'static str>> {
    let producer = derivation_identity();
    let live: bool = conn.prepare_cached(BASE_REVISION_LIVE_SQL)?.query_row(
        params![base.workspace_id.as_str(), base.generation.0, base.revision],
        |row| row.get(0),
    )?;
    if !live {
        return Ok(Some("base_revision_retired"));
    }
    if base.generation != current.generation {
        return Ok(Some("generation_changed"));
    }
    let marker_current = conn
        .prepare_cached(SQL_RUST_CRATE_RECONCILIATION_CURRENT)?
        .query_row(
            params![
                base.workspace_id.as_str(),
                base.generation.0,
                base.revision,
                producer
            ],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !marker_current {
        return Ok(Some("no_marker_or_active_attempt"));
    }
    let finished: bool = conn.prepare_cached(FINISHED_RECEIPT_SQL)?.query_row(
        params![
            base.workspace_id.as_str(),
            base.generation.0,
            base.revision,
            producer
        ],
        |row| row.get(0),
    )?;
    if !finished {
        return Ok(Some("no_finished_receipt"));
    }
    let later: bool = conn
        .prepare_cached(SQL_RUST_CRATE_LATER_PUBLICATION)?
        .query_row(
            params![base.workspace_id.as_str(), base.generation.0, base.revision],
            |row| row.get(0),
        )?;
    if later {
        return Ok(Some("later_publication"));
    }
    if super::super::rust_listing_certificate_at(conn, base)?
        != super::super::rust_listing_certificate_at(conn, current)?
    {
        return Ok(Some("listing_certificate_differs"));
    }
    Ok(None)
}

/// The shared admission of a scoped pass; all three entry points call it. A
/// refusal is noted with both revisions.
pub(super) fn admit_scoped_base(
    conn: &Connection,
    base: &WorkspaceSnapshotId,
    current: &WorkspaceSnapshotId,
) -> Result<bool> {
    assert_eq!(base.workspace_id, current.workspace_id);
    let refusal = scoped_base_refusal(conn, base, current)?;
    if let Some(reason) = refusal {
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.reconcile: full pass, scoped base refused ({reason}): base generation {} revision {}, current generation {} revision {}",
                base.generation.0, base.revision, current.generation.0, current.revision
            )
        });
    }
    Ok(refusal.is_none())
}

const PUBLICATION_BASE_SQL: &str =
    "SELECT marker.revision, marker.derivation_identity, marker.route_publication_attempt
     FROM workspace_heads AS head LEFT JOIN rust_crate_reconciliations AS marker USING(workspace_id,generation)
     WHERE head.workspace_id=?1 AND head.lang='rust' AND head.generation=?2 AND head.revision=?3";

const PUBLICATION_FENCE_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM workspace_heads AS head
 LEFT JOIN rust_crate_reconciliations AS marker USING(workspace_id,generation)
 WHERE head.workspace_id=?1 AND head.lang='rust' AND head.generation=?2 AND head.revision=?6
   AND marker.revision IS ?3 AND marker.derivation_identity IS ?4
   AND marker.route_publication_attempt IS ?5
)";

// Gate even a full replay on the staged marker. A legacy or missing marker
// can be replaced, but the stage may not advance from a different base.
const ADVANCE_PUBLICATION_SQL: &str =
    "INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity,route_publication_attempt)
     SELECT ?1,?2,?3,?4,?8 FROM workspace_heads AS head
     LEFT JOIN rust_crate_reconciliations AS marker USING(workspace_id,generation)
     WHERE head.workspace_id=?1 AND head.lang='rust' AND head.generation=?2 AND head.revision=?3
       AND marker.revision IS ?5 AND marker.derivation_identity IS ?6
       AND marker.route_publication_attempt IS ?7
     ON CONFLICT(workspace_id,generation) DO UPDATE SET
       revision=excluded.revision, derivation_identity=excluded.derivation_identity,
       route_publication_attempt=excluded.route_publication_attempt";

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct PublicationFence {
    revision: Option<i64>,
    producer: Option<[u8; 32]>,
    attempt: Option<[u8; 16]>,
}

impl PublicationFence {
    fn published(snapshot: &WorkspaceSnapshotId, producer: [u8; 32], attempt: [u8; 16]) -> Self {
        Self {
            revision: Some(snapshot.revision),
            producer: Some(producer),
            attempt: Some(attempt),
        }
    }

    pub(in crate::analyzer::store) fn require_current(
        self,
        tx: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<()> {
        let matches: bool = tx.prepare_cached(PUBLICATION_FENCE_SQL)?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                self.revision,
                self.producer,
                self.attempt,
                snapshot.revision,
            ],
            |row| row.get(0),
        )?;
        if !matches {
            return Err(PublicationBase::stale(snapshot));
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn require_finished_receipt(
        self,
        tx: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<()> {
        let exists: bool = tx.prepare_cached(FINISHED_RECEIPT_SQL)?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                self.producer
                    .expect("published summary fence has a route producer"),
            ],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(PublicationBase::stale(snapshot));
        }
        Ok(())
    }
}

const CLAIM_ACTIVE_SQL: &str =
    "INSERT INTO rust_package_route_active_attempts(workspace_id,generation,revision,incarnation,attempt_id)
     VALUES(?1,?2,?3,?4,?5)
     ON CONFLICT(workspace_id,generation) DO UPDATE SET
       revision=excluded.revision, incarnation=excluded.incarnation, attempt_id=excluded.attempt_id";

const ACTIVE_CURRENT_SQL: &str = "SELECT 1 FROM rust_package_route_active_attempts AS active
     JOIN workspace_heads AS head USING(workspace_id,lang,generation,revision)
     WHERE active.workspace_id=?1 AND active.generation=?2 AND active.revision=?3
       AND active.incarnation=?4 AND active.attempt_id=?5";

const CLEAR_ACTIVE_SQL: &str = "DELETE FROM rust_package_route_active_attempts
     WHERE workspace_id=?1 AND generation=?2 AND revision=?3 AND incarnation=?4 AND attempt_id=?5";

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct ActiveAttempt {
    id: [u8; 16],
    incarnation: super::super::WorkspaceProjectionIncarnation,
    acquired: Option<[u8; 32]>,
}

impl ActiveAttempt {
    pub(in crate::analyzer::store) fn require_current(
        self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<()> {
        super::super::require_current_generation(conn, "rust", snapshot.generation)?;
        super::super::require_workspace_projection_incarnation(conn, snapshot, self.incarnation)?;
        if !conn.prepare_cached(ACTIVE_CURRENT_SQL)?.exists(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            self.incarnation.get(),
            self.id
        ])? || PublicationBase::acquired(conn, snapshot)? != self.acquired
        {
            return Err(PublicationBase::stale(snapshot));
        }
        Ok(())
    }

    pub(super) fn clear(
        self,
        tx: &rusqlite::Transaction<'_>,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<()> {
        if tx.prepare_cached(CLEAR_ACTIVE_SQL)?.execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            self.incarnation.get(),
            self.id
        ])? != 1
        {
            return Err(PublicationBase::stale(snapshot));
        }
        Ok(())
    }
}

pub(in crate::analyzer::store) struct PublicationBase {
    fence: PublicationFence,
    acquired: Option<[u8; 32]>,
}

impl PublicationBase {
    pub(super) fn capture(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        scope: &CrateReconcileScope,
    ) -> Result<Self> {
        let Some((revision, producer, attempt)) = conn
            .prepare_cached(PUBLICATION_BASE_SQL)?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    snapshot.revision
                ],
                |row| {
                    Ok((
                        row.get::<_, Option<i64>>(0)?,
                        row.get::<_, Option<[u8; 32]>>(1)?,
                        row.get::<_, Option<[u8; 16]>>(2)?,
                    ))
                },
            )
            .optional()?
        else {
            return Err(Self::stale(snapshot));
        };
        if let CrateReconcileScope::Reached { from_revision, .. } = scope {
            let base = WorkspaceSnapshotId {
                revision: *from_revision,
                ..snapshot.clone()
            };
            if revision != Some(*from_revision) || !admit_scoped_base(conn, &base, snapshot)? {
                return Err(Self::stale(snapshot));
            }
        }
        Ok(Self {
            fence: PublicationFence {
                revision,
                producer,
                attempt,
            },
            acquired: Self::acquired(conn, snapshot)?,
        })
    }

    pub(super) fn claim(
        &self,
        tx: &rusqlite::Transaction<'_>,
        snapshot: &WorkspaceSnapshotId,
        incarnation: super::super::WorkspaceProjectionIncarnation,
    ) -> Result<ActiveAttempt> {
        super::super::require_current_generation(tx, "rust", snapshot.generation)?;
        super::super::require_workspace_projection_incarnation(tx, snapshot, incarnation)?;
        self.fence.require_current(tx, snapshot)?;
        let attempt = ActiveAttempt {
            id: *uuid::Uuid::new_v4().as_bytes(),
            incarnation,
            acquired: self.acquired,
        };
        tx.prepare_cached(CLAIM_ACTIVE_SQL)?.execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            incarnation.get(),
            attempt.id,
        ])?;
        Ok(attempt)
    }

    fn acquired(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<Option<[u8; 32]>> {
        super::super::rust_acquired_cargo_config::selected_digest(
            conn,
            snapshot,
            &super::super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
        )
    }

    pub(in crate::analyzer::store) fn stale(snapshot: &WorkspaceSnapshotId) -> StoreError {
        StoreError::stale_generation(format!(
            "stale Rust package route publication at {}:{}:{}",
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
        ))
    }

    pub(super) fn advance(
        &self,
        tx: &rusqlite::Transaction<'_>,
        snapshot: &WorkspaceSnapshotId,
        active: ActiveAttempt,
    ) -> Result<()> {
        // The final transaction already verified the active attempt before
        // retiring any rows. CAS against the completed marker captured at claim.
        let updated = tx
            .prepare_cached(ADVANCE_PUBLICATION_SQL)?
            .execute(params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                derivation_identity(),
                self.fence.revision,
                self.fence.producer,
                self.fence.attempt,
                active.id,
            ])?;
        if updated != 1 {
            return Err(Self::stale(snapshot));
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn prepare_expected_topologies_pin_context(conn: &Connection) -> Result<()> {
    conn.prepare_cached(EXPECTED_SUMMARIES_SCHEMA)?
        .execute([])?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn sql_pins() -> Vec<(&'static str, &'static str, usize)> {
    let mut pins = target_claims::sql_pins();
    pins.extend([
        ("rust_route_base_revision_live", BASE_REVISION_LIVE_SQL, 3),
        ("rust_route_publication_base", PUBLICATION_BASE_SQL, 3),
        ("rust_route_publication_fence", PUBLICATION_FENCE_SQL, 6),
        ("rust_route_publication_advance", ADVANCE_PUBLICATION_SQL, 8),
        ("rust_route_active_claim", CLAIM_ACTIVE_SQL, 5),
        ("rust_route_active_current", ACTIVE_CURRENT_SQL, 5),
        ("rust_route_active_clear", CLEAR_ACTIVE_SQL, 5),
        ("rust_route_inputs_refused", REFUSED_INPUTS_SQL, 3),
        ("rust_route_inputs_boundaries", BOUNDARY_INPUTS_SQL, 3),
        ("rust_route_output_carry", OUTPUT_CARRY_SQL, 7),
        ("rust_route_receipt", RECEIPT_SQL, 4),
        ("rust_route_finished_receipt", FINISHED_RECEIPT_SQL, 4),
        ("rust_route_newer_publication", NEWER_PUBLICATION_SQL, 3),
        (
            "rust_route_withdraw_from_revision",
            WITHDRAW_ROUTE_RECEIPTS_SQL,
            3,
        ),
        (
            "rust_route_topology_set_differs",
            SUMMARY_SET_DIFFERS_SQL,
            4,
        ),
        ("rust_route_current", CURRENT_PUBLICATION_SQL, 4),
        ("rust_route_receipt_publish", PUBLISH_RECEIPT_SQL, 5),
        ("rust_route_input_delete", route_inputs::DELETE_INPUT_SQL, 4),
        ("rust_route_input_close", route_inputs::CLOSE_INPUT_SQL, 4),
        ("rust_route_input_insert", route_inputs::INSERT_INPUT_SQL, 7),
        (
            "rust_route_inputs_retire_attempt",
            route_inputs::RETIRE_INPUT_ATTEMPT_SQL,
            4,
        ),
        (
            "rust_route_inputs_retire_history",
            route_inputs::RETIRE_INPUT_HISTORY_SQL,
            4,
        ),
    ]);
    pins
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::Language;
    use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
    use brokk_bifrost_core::attribution::{StatementObserver, observe_statements};
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::{Arc, Mutex};

    struct OptIn;
    impl StoreLanguageSupport for OptIn {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            true
        }
    }
    struct Seen(Mutex<Vec<String>>);
    impl StatementObserver for Seen {
        fn statement(&self, sql: &str) {
            self.0.lock().unwrap().push(sql.to_owned());
        }
    }

    #[test]
    #[hardwon(
        "#22308: unavailable package boundaries must block claims and change only owner identities"
    )]
    fn unavailable_configuration_routes_and_owner_digests() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::super::GenerationId(0),
            revision: 1,
        };
        conn.execute(
            "INSERT INTO workspace_unavailable_configuration_inputs \
            (workspace_id,lang,generation,rel_path,cause,valid_from) \
            VALUES(?1,'rust',0,'pkg/Cargo.toml','oversized',1)",
            [snapshot.workspace_id.as_str()],
        )
        .unwrap();
        let seen = Arc::new(Seen(Mutex::new(Vec::new())));
        let guard = observe_statements(seen.clone());
        let ignored = TargetMap::default()
            .with_unavailable_configuration(&conn, &snapshot)
            .unwrap();
        drop(guard);
        assert!(ignored.unavailable_configuration.is_empty());
        assert!(
            seen.0
                .lock()
                .unwrap()
                .iter()
                .all(|sql| !sql.contains("workspace_unavailable_configuration_inputs"))
        );
        let _rules = neutral_fixture::demand_installer_fixture(Language::Rust, &OptIn);
        let oid = Oid::from_str(&"b".repeat(40)).unwrap();
        let mk_map = || TargetMap {
            boundaries: [
                PathBuf::from("Cargo.toml"),
                PathBuf::from("other/Cargo.toml"),
            ]
            .into(),
            manifests: [
                (PathBuf::from("Cargo.toml"), (1, oid)),
                (PathBuf::from("other/Cargo.toml"), (2, oid)),
            ]
            .into(),
            ..Default::default()
        };
        let mut map = mk_map()
            .with_unavailable_configuration(&conn, &snapshot)
            .unwrap();
        assert_eq!(
            TargetMap::package_owner(Path::new("pkg/src/lib.rs"), &map.boundaries),
            Some(PathBuf::from("pkg/Cargo.toml"))
        );
        assert!(map.suppresses_detached(Path::new("pkg/src/lib.rs")));
        assert!(!map.suppresses_detached(Path::new("other/src/lib.rs")));
        let sources = vec![
            ("other/src/lib.rs".to_string(), oid.to_string()),
            ("pkg/src/lib.rs".to_string(), oid.to_string()),
        ];
        assert_eq!(
            TargetMap::package_sources(&sources, Path::new("Cargo.toml"), &map.boundaries).count(),
            0
        );
        let spool = route_inputs::open_witness_spool().unwrap();
        assert!(
            map.prepare_inputs(&store, &conn, &snapshot, &sources, &spool)
                .unwrap()
                .1,
            "unavailable configuration must not poison the walk certificate globally"
        );
        let digest = |map: &TargetMap| {
            let spool = route_inputs::open_witness_spool().unwrap();
            let (packages, _) = map
                .finish_inputs([], &conn, &snapshot, &sources, BTreeMap::new(), &spool)
                .unwrap();
            (
                packages[Path::new("Cargo.toml")].digest,
                packages[Path::new("other/Cargo.toml")].digest,
            )
        };
        let changed = digest(&map);
        let baseline = digest(&mk_map());
        assert_ne!(baseline.0, changed.0);
        assert_eq!(baseline.1, changed.1);
        map.unavailable_configuration.insert(
            PathBuf::from("pkg/src/main.rs"),
            super::super::super::workspace_inputs::UnavailableConfigurationCause::ReadUnavailable,
        );
        assert_eq!(changed, digest(&map));
        map.unavailable_configuration.insert(
            PathBuf::from("pkg/Cargo.toml"),
            super::super::super::workspace_inputs::UnavailableConfigurationCause::ReadUnavailable,
        );
        assert_ne!(changed.0, digest(&map).0);
        map.unavailable_configuration.clear();
        map.boundaries.remove(Path::new("pkg/Cargo.toml"));
        assert_eq!(baseline, digest(&map));
        assert!(
            map.prepare_inputs(&store, &conn, &snapshot, &sources, &spool)
                .unwrap()
                .1
        );
        map.unavailable_configuration.insert(
            PathBuf::new(),
            super::super::super::workspace_inputs::UnavailableConfigurationCause::Oversized,
        );
        assert_ne!(baseline.0, digest(&map).0);
        assert_eq!(baseline.1, digest(&map).1);

        let mut nested = mk_map();
        nested.boundaries.insert(PathBuf::from("pkg/Cargo.toml"));
        nested
            .manifests
            .insert(PathBuf::from("pkg/Cargo.toml"), (3, oid));
        let package_digest = |map: &TargetMap| {
            let spool = route_inputs::open_witness_spool().unwrap();
            let (packages, _) = map
                .finish_inputs([], &conn, &snapshot, &sources, BTreeMap::new(), &spool)
                .unwrap();
            (
                packages[Path::new("Cargo.toml")].digest,
                packages[Path::new("pkg/Cargo.toml")].digest,
            )
        };
        let nested_baseline = package_digest(&nested);
        nested.unavailable_configuration.insert(
            PathBuf::from("pkg"),
            super::super::super::workspace_inputs::UnavailableConfigurationCause::Oversized,
        );
        let nested_changed = package_digest(&nested);
        assert_eq!(nested_baseline.0, nested_changed.0);
        assert_ne!(nested_baseline.1, nested_changed.1);

        use brokk_bifrost_rust::selected_context::{
            RustTargetRootUnavailableReason, RustUnavailableTargetRoot,
        };
        let target = RustCrateTarget {
            manifest_path: "Cargo.toml".into(),
            root_path: "outside".into(),
            root_unavailable: Some(RustUnavailableTargetRoot {
                manifest_path: "Cargo.toml".into(),
                target_kind: RustCallerTargetKind::Library,
                declared_root: "outside".into(),
                normalized_root: None,
                reason: RustTargetRootUnavailableReason::OutsideWorkspace,
            }),
            kind: RustCallerTargetKind::Library,
            target_name: "fixture".into(),
            name: "fixture".into(),
            edition: RustCargoEdition::Rust2021,
            cfg_atoms: Default::default(),
            features: Default::default(),
            features_complete: true,
            feature_projection: Vec::new(),
            configuration_directory: PathBuf::new(),
            compile: RustCompileContext::Unavailable,
            dependencies: Vec::new(),
            dropped_dev_dependencies: Vec::new(),
            inventory_complete: true,
            inventory_error: None,
            extern_prelude_open: false,
        };
        let key = [7; 32];
        nested.unavailable.push(PreparedCrate {
            target,
            key,
            manifest_version: None,
            inventory_error: None,
            forced: false,
            dependencies: Vec::new(),
        });
        nested.configurations.insert(key, [0; 32]);
        let spool = route_inputs::open_witness_spool().unwrap();
        assert!(
            nested
                .prepare_inputs(&store, &conn, &snapshot, &sources, &spool)
                .unwrap()
                .1,
            "unavailable configuration must not poison an otherwise complete target walk"
        );
        nested.unavailable_configuration.clear();
        assert!(
            nested
                .prepare_inputs(&store, &conn, &snapshot, &sources, &spool)
                .unwrap()
                .1
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22308: nested layout affects every owning package")]
    fn unavailable_layout_owners_include_nested_inferred_targets() {
        let boundaries = [
            "Cargo.toml",
            "pkg/Cargo.toml",
            "pkg/examples/foo/Cargo.toml",
            "examples/foo/Cargo.toml",
            "other/Cargo.toml",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        for (path, expected) in [
            (
                "pkg/examples/foo/main.rs",
                vec!["pkg/Cargo.toml", "pkg/examples/foo/Cargo.toml"],
            ),
            (
                "pkg/examples/foo",
                vec!["pkg/Cargo.toml", "pkg/examples/foo/Cargo.toml"],
            ),
            (
                "pkg/examples/foo/src/bin/bar/main.rs",
                vec!["pkg/examples/foo/Cargo.toml"],
            ),
            ("pkg/src/bin/tool/main.rs", vec!["pkg/Cargo.toml"]),
            (
                "examples/foo/main.rs",
                vec!["Cargo.toml", "examples/foo/Cargo.toml"],
            ),
            ("pkg", vec!["pkg/Cargo.toml"]),
        ] {
            assert_eq!(
                unavailable_layout_owners(Path::new(path), &boundaries, &BTreeMap::new()),
                expected.into_iter().map(PathBuf::from).collect::<Vec<_>>(),
                "{path}"
            );
        }
        assert!(
            unavailable_layout_owners(Path::new("orphan/a"), &BTreeSet::new(), &BTreeMap::new())
                .is_empty()
        );
    }
    #[test]
    fn inferred_layout_owners_respect_virtual_and_disabled_packages() {
        let mounts = [
            ("Cargo.toml", "[workspace]\nmembers=['pkg']\n"),
            (
                "pkg/Cargo.toml",
                "[package]\nname='p'\nautoexamples=false\n",
            ),
            (
                "pkg/examples/nested/Cargo.toml",
                "[package]\nname='n'\nedition='2021'\n",
            ),
            (
                "explicit/Cargo.toml",
                concat!(
                    "[package]\nname='e'\nautoexamples=false\n",
                    "[[example]]\nname='x'\npath='../pkg/examples/foo/main.rs'\n"
                ),
            ),
            (
                "malformed/Cargo.toml",
                "[package]\nname='m'\nautoexamples='yes'\n",
            ),
            (
                "pathless/Cargo.toml",
                "[package]\nname='p'\nautobins=false\n[[bin]]\nname='tool'\n",
            ),
            (
                "pathless/src/bin/tool/Cargo.toml",
                "[package]\nname='tool'\n",
            ),
            (
                "pathless/src/bin/other/Cargo.toml",
                "[package]\nname='other'\n",
            ),
            (
                "legacy/Cargo.toml",
                "[package]\nname='legacy'\nedition='2015'\n[[bin]]\nname='legacy'\n",
            ),
            (
                "legacy/examples/nested/Cargo.toml",
                "[package]\nname='nested'\n",
            ),
        ];
        let manifests: BTreeMap<_, _> = mounts
            .into_iter()
            .map(|(path, source)| {
                (
                    PathBuf::from(path),
                    RustSelectedManifestMount::from_source(path, source).unwrap(),
                )
            })
            .collect();
        let mut boundaries: BTreeSet<_> = manifests.keys().cloned().collect();
        boundaries.insert("unknown/Cargo.toml".into());
        let info = explicit_target_paths(&manifests);
        let owners = |path: &str| unavailable_layout_owners(Path::new(path), &boundaries, &info);
        assert_eq!(owners("examples/orphan/main.rs"), Vec::<PathBuf>::new());
        assert_eq!(
            owners("pkg/examples/foo/main.rs"),
            [
                PathBuf::from("explicit/Cargo.toml"),
                PathBuf::from("pkg/Cargo.toml")
            ]
        );
        assert_eq!(
            owners("pkg/examples/nested/main.rs"),
            [PathBuf::from("pkg/examples/nested/Cargo.toml")]
        );
        assert_eq!(owners("pkg/src/lib.rs"), [PathBuf::from("pkg/Cargo.toml")]);
        assert_eq!(
            owners("pathless/src/bin/tool/main.rs"),
            [
                PathBuf::from("pathless/Cargo.toml"),
                PathBuf::from("pathless/src/bin/tool/Cargo.toml")
            ]
        );
        assert_eq!(
            owners("pathless/src/bin/other/main.rs"),
            [PathBuf::from("pathless/src/bin/other/Cargo.toml")]
        );
        assert_eq!(
            owners("legacy/examples/nested/main.rs"),
            [PathBuf::from("legacy/examples/nested/Cargo.toml")]
        );
        assert_eq!(
            owners("unknown/examples/x/main.rs"),
            [PathBuf::from("unknown/Cargo.toml")]
        );
        assert_eq!(
            owners("malformed/examples/x/main.rs"),
            [PathBuf::from("malformed/Cargo.toml")]
        );
    }

    #[test]
    #[hardwon("#22308: nested unavailable layout changes all affected route digests")]
    fn unavailable_layout_multiple_owner_digests() {
        use super::super::super::workspace_inputs::UnavailableConfigurationCause as Cause;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::super::GenerationId(0),
            revision: 1,
        };
        let oid = Oid::from_str(&"b".repeat(40)).unwrap();
        let names = [
            "Cargo.toml",
            "pkg/Cargo.toml",
            "pkg/examples/foo/Cargo.toml",
            "examples/foo/Cargo.toml",
            "other/Cargo.toml",
        ];
        let mut map = TargetMap {
            boundaries: names.iter().map(PathBuf::from).collect(),
            manifests: names
                .iter()
                .enumerate()
                .map(|(i, name)| (PathBuf::from(name), (i as i64, oid)))
                .collect(),
            ..Default::default()
        };
        let digests = |map: &TargetMap| {
            let spool = route_inputs::open_witness_spool().unwrap();
            let (packages, _) = map
                .finish_inputs([], &conn, &snapshot, &[], BTreeMap::new(), &spool)
                .unwrap();
            names
                .iter()
                .map(|name| packages[Path::new(name)].digest)
                .collect::<Vec<_>>()
        };
        let baseline = digests(&map);
        for (path, affected) in [
            ("pkg/examples/foo/main.rs", vec![1, 2]),
            ("pkg/examples/foo", vec![1, 2]),
            ("pkg/examples/foo/src/bin/bar/main.rs", vec![2]),
            ("pkg/src/bin/tool/main.rs", vec![1]),
            ("examples/foo/main.rs", vec![0, 3]),
        ] {
            map.unavailable_configuration.clear();
            map.unavailable_configuration
                .insert(path.into(), Cause::Oversized);
            let first = digests(&map);
            map.unavailable_configuration
                .insert(path.into(), Cause::ReadUnavailable);
            let second = digests(&map);
            for i in 0..names.len() {
                assert_eq!(
                    first[i] != baseline[i],
                    affected.contains(&i),
                    "{path} {}",
                    names[i]
                );
                assert_eq!(
                    first[i] != second[i],
                    affected.contains(&i),
                    "{path} {}",
                    names[i]
                );
            }
        }
    }
    #[test]
    #[hardwon("#22308: explicit targets cross package boundaries")]
    fn unavailable_layout_explicit_targets_change_route_digests() {
        use super::super::super::workspace_inputs::UnavailableConfigurationCause as Cause;
        let sources = [
            (
                "pkg/Cargo.toml",
                concat!(
                    "[package]\nname='pkg'\nversion='0.1.0'\n",
                    "[[bin]]\nname='tool'\npath='nested/examples/tool/main.rs'\n"
                ),
            ),
            (
                "pkg/nested/Cargo.toml",
                "[package]\nname='nested'\nversion='0.1.0'\n",
            ),
            (
                "other/Cargo.toml",
                "[package]\nname='other'\nversion='0.1.0'\n",
            ),
            (
                "sibling/Cargo.toml",
                concat!(
                    "[package]\nname='sibling'\nversion='0.1.0'\n",
                    "[[bin]]\nname='tool'\npath='../pkg/examples/foo/main.rs'\n"
                ),
            ),
        ];
        let manifests: BTreeMap<_, _> = sources
            .iter()
            .map(|(path, text)| {
                (
                    PathBuf::from(path),
                    RustSelectedManifestMount::from_source(*path, text).unwrap(),
                )
            })
            .collect();
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::super::GenerationId(0),
            revision: 1,
        };
        let mut map = TargetMap {
            boundaries: manifests.keys().cloned().collect(),
            manifests: manifests
                .iter()
                .enumerate()
                .map(|(i, (path, m))| (path.clone(), (i as i64, m.content_oid)))
                .collect(),
            explicit_target_paths: explicit_target_paths(&manifests),
            ..Default::default()
        };
        let digests = |map: &TargetMap| {
            let spool = route_inputs::open_witness_spool().unwrap();
            let (packages, _) = map
                .finish_inputs([], &conn, &snapshot, &[], BTreeMap::new(), &spool)
                .unwrap();
            sources
                .iter()
                .map(|(name, _)| packages[Path::new(name)].digest)
                .collect::<Vec<_>>()
        };
        let baseline = digests(&map);
        for (path, affected) in [
            ("pkg/nested/examples/tool/main.rs", vec![0, 1]),
            ("pkg/nested/examples/tool", vec![0, 1]),
            ("pkg/examples/foo/main.rs", vec![0, 3]),
        ] {
            map.unavailable_configuration.clear();
            map.unavailable_configuration
                .insert(path.into(), Cause::Oversized);
            let actual = digests(&map);
            for i in 0..sources.len() {
                assert_eq!(
                    actual[i] != baseline[i],
                    affected.contains(&i),
                    "{path} {}",
                    sources[i].0
                );
            }
        }
        let bad = RustSelectedManifestMount::from_source(
            "other/Cargo.toml",
            concat!(
                "[package]\nname='other'\nversion='0.1.0'\n",
                "[[bin]]\nname='bad'\npath='../../outside/main.rs'\n"
            ),
        )
        .unwrap();
        let bad_targets = explicit_target_paths(&[(PathBuf::from("other/Cargo.toml"), bad)].into());
        assert!(
            bad_targets[Path::new("other/Cargo.toml")]
                .explicit_paths
                .is_empty()
        );
        map.explicit_target_paths = bad_targets;
        map.unavailable_configuration.clear();
        map.unavailable_configuration
            .insert("pkg/examples/foo/main.rs".into(), Cause::Oversized);
        let actual = digests(&map);
        assert_ne!(actual[0], baseline[0]);
        assert_eq!(actual[2], baseline[2]);

        // Explicit paths must not widen non-layout configuration attribution.
        map.explicit_target_paths = explicit_target_paths(&manifests);
        map.explicit_target_paths
            .entry("sibling/Cargo.toml".into())
            .or_default()
            .explicit_paths
            .extend(["pkg/Cargo.lock".into(), "pkg/.cargo/config.toml".into()]);
        for path in ["pkg/Cargo.lock", "pkg/.cargo/config.toml"] {
            map.unavailable_configuration.clear();
            map.unavailable_configuration
                .insert(path.into(), Cause::Oversized);
            let actual = digests(&map);
            assert_ne!(actual[0], baseline[0]);
            assert_eq!(actual[3], baseline[3]);
        }
        let virtual_manifest = RustSelectedManifestMount::from_source(
            "virtual/Cargo.toml",
            "[workspace]\n[[bin]]\nname='x'\npath='shared/x.rs'\n",
        )
        .unwrap();
        assert!(
            explicit_target_paths(&[("virtual/Cargo.toml".into(), virtual_manifest)].into())
                [Path::new("virtual/Cargo.toml")]
            .policy
            .is_proven_virtual_workspace
        );
        let owners =
            unavailable_layout_owners(Path::new(""), &map.boundaries, &map.explicit_target_paths);
        assert!(owners.contains(&PathBuf::from("pkg/Cargo.toml")));
        assert!(owners.contains(&PathBuf::from("sibling/Cargo.toml")));
        let owners = unavailable_layout_owners(
            Path::new("pkg"),
            &map.boundaries,
            &map.explicit_target_paths,
        );
        assert!(owners.contains(&PathBuf::from("pkg/Cargo.toml")));
        assert!(owners.contains(&PathBuf::from("sibling/Cargo.toml")));
        assert!(!owners.contains(&PathBuf::from("other/Cargo.toml")));
    }
}
