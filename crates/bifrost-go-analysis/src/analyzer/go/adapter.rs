//! The `LanguageAdapter` forwarding shell for Go.
//!
//! Every answer below comes from [`brokk_bifrost_go`]; this file exists only
//! because `LanguageAdapter` is an analysis-owned trait the Go crate cannot name.

use brokk_bifrost_analysis::analyzer::cognitive_complexity;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;

use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::retention_budget::{Accounted, RetentionBudget};
use brokk_bifrost_go::adapter::{GO_COGNITIVE_CONFIG, GO_FILE_EXTENSION};
use brokk_bifrost_go::declarations::{go_package_fq, parse_go_file};
use brokk_bifrost_go::packages::{
    canonical_go_package_name, canonical_go_workspace_package_name, go_module_path_from_source,
    go_vendor_package_alias, go_vendor_root,
};
use brokk_bifrost_go::parse::go_reparse_grammar_gap;
use brokk_bifrost_go::queries::GO_QUERY_DIRECTORY;
use brokk_bifrost_go::test_detection::go_contains_tests;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};
use tree_sitter::Tree;

#[derive(Clone, Default)]
#[doc(hidden)]
pub struct GoAdapter {
    project: Option<Arc<dyn Project>>,
    module_receipts: Arc<OnceLock<Arc<Accounted<ObservationSnapshot>>>>,
}

impl std::fmt::Debug for GoAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoAdapter")
            .field("project_bound", &self.project.is_some())
            .finish()
    }
}

const OBSERVATION_SHARDS: usize = 256;
type Probe = Accounted<brokk_bifrost_go::packages::GoModuleProbe>;
#[derive(Clone)]
struct OwnedProbe {
    probe: Arc<Probe>,
    owners: usize,
}
type ProbeBucket = HashMap<std::path::PathBuf, OwnedProbe>;

fn is_placement_probe(path: &std::path::Path) -> bool {
    path.file_name() == Some(std::ffi::OsStr::new("go.mod"))
        || path.ends_with(std::path::Path::new("vendor/modules.txt"))
}

fn accounted_bytes<T>(payload_bytes: usize) -> usize {
    payload_bytes
        .saturating_add(std::mem::size_of::<Accounted<T>>() - std::mem::size_of::<T>())
        .saturating_add(2 * std::mem::size_of::<usize>())
}

struct ObservationSnapshot {
    probes: [Option<Arc<Accounted<ProbeBucket>>>; OBSERVATION_SHARDS],
    // An uncaptured parent has no authority to discover paths in later forks.
    can_capture_additions: bool,
}

impl ObservationSnapshot {
    fn empty() -> Self {
        Self {
            probes: std::array::from_fn(|_| None),
            can_capture_additions: true,
        }
    }

    fn path_shard(path: &std::path::Path) -> usize {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        path.hash(&mut hasher);
        hasher.finish() as usize % OBSERVATION_SHARDS
    }

    fn probe(&self, path: &std::path::Path) -> Option<&Arc<Probe>> {
        Some(
            &self.probes[Self::path_shard(path)]
                .as_ref()?
                .get(path)?
                .probe,
        )
    }

    fn probe_bucket_bytes(bucket: &ProbeBucket) -> usize {
        std::mem::size_of::<ProbeBucket>()
            + bucket.capacity()
                * (std::mem::size_of::<std::path::PathBuf>()
                    + std::mem::size_of::<OwnedProbe>()
                    + 1)
            + bucket.keys().map(|key| key.capacity()).sum::<usize>()
    }

    fn refresh_equivalent(
        &self,
        inputs: &[(ProjectFile, Vec<u8>)],
        budget: &RetentionBudget,
    ) -> Result<
        Self,
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::IdentityGenerationMismatch,
    > {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::IdentityGenerationMismatch;
        let mut probes = self.probes.clone();
        let mut changed: BTreeMap<usize, ProbeBucket> = BTreeMap::new();
        for (file, bytes) in inputs {
            let path = file.rel_path();
            if !is_placement_probe(path) {
                continue;
            }
            let Some(old) = self.probe(path) else {
                continue;
            };
            let refreshed = old
                .refreshed_if_equivalent(bytes)
                .ok_or(IdentityGenerationMismatch)?;
            let shard = Self::path_shard(path);
            let bucket = changed.entry(shard).or_insert_with(|| {
                (***self.probes[shard].as_ref().expect("resident probe bucket")).clone()
            });
            let weight = accounted_bytes::<brokk_bifrost_go::packages::GoModuleProbe>(
                refreshed.retained_bytes(),
            );
            let value = Arc::new(Accounted::charged_required_with_bytes(
                budget, refreshed, weight,
            ));
            bucket.get_mut(path).expect("retained probe").probe = value;
        }
        for (shard, bucket) in changed {
            let bytes = accounted_bytes::<ProbeBucket>(Self::probe_bucket_bytes(&bucket));
            probes[shard] = Some(Arc::new(Accounted::charged_required_with_bytes(
                budget, bucket, bytes,
            )));
        }
        Ok(Self {
            probes,
            can_capture_additions: self.can_capture_additions,
        })
    }

    fn updated(
        &self,
        project: &dyn Project,
        added: &[ProjectFile],
        removed: &[ProjectFile],
        budget: &RetentionBudget,
    ) -> Self {
        if !self.can_capture_additions {
            return Self {
                probes: self.probes.clone(),
                can_capture_additions: false,
            };
        }

        // Walk each source's captured ancestry, counting each path once per
        // owner. No source-to-path table survives the update. New paths are
        // probed once for the whole batch; removals never read live metadata.
        let mut deltas: BTreeMap<
            std::path::PathBuf,
            (isize, Option<brokk_bifrost_go::packages::GoModuleProbe>),
        > = BTreeMap::new();
        for (files, adding) in [(removed, false), (added, true)] {
            let mut ordered = files.iter().collect::<Vec<_>>();
            ordered.sort_unstable();
            for file in ordered {
                debug_assert!(
                    brokk_bifrost_core::path_utils::exact_rel_path_key(file.rel_path()).is_some(),
                    "Go identity probe updates require exact workspace paths: {}",
                    file.rel_path().display()
                );
                let mut batch = brokk_bifrost_go::packages::GoModuleObservationBatch::default();
                batch.capture_with_policy(
                    project,
                    file,
                    |path| {
                        self.probe(path)
                            .map(|probe| (***probe).clone())
                            .or_else(|| deltas.get(path).and_then(|(_, probe)| probe.clone()))
                    },
                    |_| adding,
                );
                for (path, probe) in batch.probes() {
                    let delta = deltas.entry(path.clone()).or_insert((0, None));
                    delta.0 += if adding { 1 } else { -1 };
                    if adding && self.probe(path).is_none() && delta.1.is_none() {
                        delta.1 = Some(probe.clone());
                    }
                }
            }
        }

        let mut probes = self.probes.clone();
        let mut changed: BTreeMap<usize, ProbeBucket> = BTreeMap::new();
        for (path, (delta, new_probe)) in deltas {
            if delta == 0 && self.probe(&path).is_some() {
                continue;
            }
            let shard = Self::path_shard(&path);
            let bucket = changed.entry(shard).or_insert_with(|| {
                self.probes[shard]
                    .as_ref()
                    .map(|value| (***value).clone())
                    .unwrap_or_default()
            });
            if let Some(existing) = bucket.get_mut(&path) {
                let owners = existing
                    .owners
                    .checked_add_signed(delta)
                    .expect("each removed source owns its captured probes");
                if owners == 0 {
                    bucket.remove(&path);
                } else {
                    existing.owners = owners;
                }
            } else {
                let owners = usize::try_from(delta).expect("new probe has source owners");
                assert!(owners > 0, "new probe has source owners");
                let probe = new_probe.expect("new probe was captured");
                let weight = accounted_bytes::<brokk_bifrost_go::packages::GoModuleProbe>(
                    probe.retained_bytes(),
                );
                bucket.insert(
                    path,
                    OwnedProbe {
                        probe: Arc::new(Accounted::charged_required_with_bytes(
                            budget, probe, weight,
                        )),
                        owners,
                    },
                );
            }
        }
        for (shard, mut bucket) in changed {
            if bucket.is_empty() {
                probes[shard] = None;
            } else {
                // Reclaim excess capacity as owners leave; a churned shard must
                // not retain its former high-water allocation forever.
                bucket.shrink_to_fit();
                let bytes = accounted_bytes::<ProbeBucket>(Self::probe_bucket_bytes(&bucket));
                probes[shard] = Some(Arc::new(Accounted::charged_required_with_bytes(
                    budget, bucket, bytes,
                )));
            }
        }
        Self {
            probes,
            can_capture_additions: true,
        }
    }
}

impl GoAdapter {
    fn empty_generation(&self) -> Self {
        Self {
            project: self.project.clone(),
            module_receipts: Arc::default(),
        }
    }

    fn keep_snapshot(
        snapshot: ObservationSnapshot,
        budget: &RetentionBudget,
    ) -> Arc<Accounted<ObservationSnapshot>> {
        Arc::new(Accounted::charged_required_with_bytes(
            budget,
            snapshot,
            accounted_bytes::<ObservationSnapshot>(std::mem::size_of::<ObservationSnapshot>()),
        ))
    }

    fn initialize_observations(
        &self,
        project: &dyn Project,
        files: &[ProjectFile],
        budget: &RetentionBudget,
    ) {
        self.module_receipts.get_or_init(|| {
            Self::keep_snapshot(
                ObservationSnapshot::empty().updated(project, files, &[], budget),
                budget,
            )
        });
    }

    fn fork_observations(
        &self,
        project: &dyn Project,
        added: &[ProjectFile],
        removed: &[ProjectFile],
        budget: &RetentionBudget,
    ) -> Self {
        if added.is_empty() && removed.is_empty() {
            return self.clone();
        }
        let fork = self.empty_generation();
        // A fork without a captured parent cannot reconstruct its old paths.
        // Keep it initialized and fail closed rather than probing live state.
        let next = match self.module_receipts.get() {
            Some(previous) => previous.updated(project, added, removed, budget),
            None => ObservationSnapshot {
                can_capture_additions: false,
                ..ObservationSnapshot::empty()
            },
        };
        let next = Self::keep_snapshot(next, budget);
        let _ = fork.module_receipts.set(next);
        fork
    }

    fn observation(
        &self,
        file: &ProjectFile,
    ) -> Option<brokk_bifrost_go::packages::GoModuleObservation> {
        let snapshot = self.module_receipts.get()?;
        let project = self.project.as_deref()?;
        let mut batch = brokk_bifrost_go::packages::GoModuleObservationBatch::default();
        Some(batch.capture_with_policy(
            project,
            file,
            |path| snapshot.probe(path).map(|probe| (***probe).clone()),
            |_| false,
        ))
    }

    fn parse_observed(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
    ) -> Result<
        brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
        brokk_bifrost_go::packages::GoPackageIdentityUnavailable,
    > {
        let Some(observation) = self.observation(file) else {
            if self.module_receipts.get().is_some() {
                return Err(brokk_bifrost_go::packages::GoPackageIdentityUnavailable);
            }
            return brokk_bifrost_go::declarations::try_parse_go_file_in_project(
                self.project.as_deref().expect("bound Go adapter"),
                file,
                source,
                tree,
            );
        };
        let declared =
            brokk_bifrost_go::declarations::determine_go_package_name(tree.root_node(), source);
        let package = observation.package_name(file, &declared)?;
        Ok(
            brokk_bifrost_go::declarations::parse_go_file_with_package_name(
                file, source, tree, declared, package,
            ),
        )
    }
}

static GO_SEMANTIC_LOWERER: super::semantic::GoSemanticLowerer = super::semantic::GoSemanticLowerer;

impl LanguageAdapter for GoAdapter {
    fn identity_generation_tracks_membership(&self) -> bool {
        true
    }

    fn fresh_identity_generation(&self) -> Option<Self> {
        Some(self.empty_generation())
    }

    fn initialize_identity_generation(
        &self,
        project: &dyn Project,
        files: &[ProjectFile],
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) {
        self.initialize_observations(project, files, budget);
    }

    fn fork_identity_generation(
        &self,
        project: &dyn Project,
        added: &[ProjectFile],
        removed: &[ProjectFile],
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Option<Self> {
        Some(self.fork_observations(project, added, removed, budget))
    }

    fn refresh_identity_generation(
        &self,
        inputs: &[(ProjectFile, Vec<u8>)],
        budget: &RetentionBudget,
    ) -> Result<
        Option<Self>,
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::IdentityGenerationMismatch,
    > {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::IdentityGenerationMismatch;
        if !inputs
            .iter()
            .any(|(file, _)| is_placement_probe(file.rel_path()))
        {
            return Ok(None);
        }
        let previous = self
            .module_receipts
            .get()
            .ok_or(IdentityGenerationMismatch)?;
        let fork = self.empty_generation();
        let snapshot = previous.refresh_equivalent(inputs, budget)?;
        let _ = fork
            .module_receipts
            .set(Self::keep_snapshot(snapshot, budget));
        Ok(Some(fork))
    }

    fn for_project(&self, project: Arc<dyn Project>) -> Option<Self> {
        Some(Self {
            project: Some(project),
            module_receipts: Arc::clone(&self.module_receipts),
        })
    }

    // Parse-time publication runs the same lowerer and row derivation that
    // on-demand materialization already uses, so the adapter fingerprint and
    // SEMANTIC_IR_ROWS_VERSION are unchanged (#8388).
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_semantic::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        Some(
            brokk_bifrost_semantic::analyzer::semantic::service::ParseTimeSemanticLowerer::new(
                &GO_SEMANTIC_LOWERER,
            ),
        )
    }

    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
            literals: &[
                "interpreted_string_literal",
                "raw_string_literal",
                "int_literal",
                "float_literal",
                "imaginary_literal",
                "rune_literal",
            ],
            interpolations: &[],
            composites: &[
                ("literal_value", &["{", "}", ","]),
                ("literal_element", &[]),
                ("unary_expression", &["-", "+"]),
            ],
        }
    }

    fn retained_identity_metadata_path(
        &self,
        file: &ProjectFile,
    ) -> Option<brokk_bifrost_analysis::analyzer::read_ledger::MetadataPathState> {
        use brokk_bifrost_analysis::analyzer::read_ledger::MetadataPathState;
        use brokk_bifrost_go::packages::GoModuleInput;

        let project = self.project.as_deref()?;
        if file.root() != project.root() {
            return None;
        }
        let snapshot = self.module_receipts.get()?;
        match snapshot.probe(file.rel_path())?.input() {
            GoModuleInput::File { blob, .. } => Some(MetadataPathState::Present(
                git2::Oid::from_bytes(blob).ok()?,
            )),
            GoModuleInput::PathAbsent { .. } => Some(MetadataPathState::Absent),
            GoModuleInput::Unavailable => None,
        }
    }

    fn record_file_identity_inputs(
        &self,
        analyzer: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore,
        file: &ProjectFile,
    ) {
        if file
            .rel_path()
            .extension()
            .is_none_or(|extension| extension != "go")
        {
            return;
        }
        let attribution =
            brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(analyzer);
        if !attribution.is_capturing() {
            return;
        }
        let retained = self.observation(file);
        let unavailable = [brokk_bifrost_go::packages::GoModuleInput::Unavailable];
        let inputs: &[brokk_bifrost_go::packages::GoModuleInput] = retained
            .as_ref()
            .map_or(unavailable.as_slice(), |observation| {
                &**observation.inputs()
            });
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::record_owned_identity_walk_inputs(
            analyzer,
            Language::Go,
            file.root(),
            inputs.iter(),
            |file| analyzer.workspace_package_identity_input_answer(file),
        );
    }

    /// Relative to `brokk-bifrost-go`'s crate root: the `.scm` assets moved with
    /// the language knowledge and are embedded there.
    fn query_directory(&self) -> &'static str {
        GO_QUERY_DIRECTORY
    }

    fn file_extension(&self) -> &'static str {
        GO_FILE_EXTENSION
    }

    fn reparse_grammar_gap(
        &self,
        source: &str,
        tree: &Tree,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<Tree> {
        go_reparse_grammar_gap(source, tree, cancellation)
    }

    fn persisted_content_qualifier_supports_substring_search(&self) -> bool {
        false
    }

    /// Go import paths are not enumerable from the path alone: an external test
    /// package appends the declared `_test` suffix to a path-derived base, and a
    /// module-less file folds the declared package name into that base. Either
    /// produces a prefix that neither the path nor the persisted qualifier
    /// contains as a substring, so Go declarations are never dropped by the
    /// symbol-search prefilter.
    fn prefilter_path_package(
        &self,
        _file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<String>> {
        Ok(None)
    }

    fn workspace_file_package_anchor(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::model::PackageAnchor> {
        Some(brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 })
    }

    fn has_workspace_package_identity_inputs(&self) -> bool {
        true
    }

    fn workspace_identity_probe_scope(&self, file: &ProjectFile) -> Option<std::path::PathBuf> {
        Some(
            file.rel_path()
                .parent()
                .unwrap_or_else(|| std::path::Path::new(""))
                .to_path_buf(),
        )
    }

    fn workspace_package_identity_input_path(&self, path: &std::path::Path) -> bool {
        path.file_name().is_some_and(|name| name == "go.mod") || go_vendor_root(path).is_some()
    }

    /// Only the `module` directive qualifies declarations: package identity
    /// is the module path joined with the directory below the manifest. A
    /// `require`, `replace`, `go` or `toolchain` edit reaches dependency packs,
    /// which the host reactivates from the changed path itself. A manifest
    /// that names no valid module leaves the inventory incomplete, so it is
    /// compared by content when it decodes. A vendor listing qualifies the
    /// packages below it when present and decodable. Edits that keep that
    /// availability preserve their package identity.
    fn workspace_package_identity_digest(
        &self,
        file: &ProjectFile,
        source: &[u8],
    ) -> Option<[u8; 32]> {
        use brokk_bifrost_core::analyzer::canonical_hash::{hash_domain_bytes, sha256_bytes};
        let decoded = std::str::from_utf8(source);
        if go_vendor_root(file.rel_path()).is_some() {
            return Some(hash_domain_bytes(
                b"go vendor tree",
                &[u8::from(decoded.is_ok())],
            ));
        }
        Some(match decoded {
            Ok(contents) => match go_module_path_from_source(contents) {
                Some(module_path) => hash_domain_bytes(b"go.mod module", module_path.as_bytes()),
                None => sha256_bytes(source),
            },
            Err(_) => hash_domain_bytes(b"go.mod undecodable", &[]),
        })
    }

    fn package_identity_available(&self, file: &ProjectFile) -> bool {
        file.language() != Language::Go
            || if self.project.is_none() {
                brokk_bifrost_go::packages::go_package_identity_available(file)
            } else {
                self.observation(file).map_or_else(
                    || {
                        self.module_receipts.get().is_none()
                            && brokk_bifrost_go::packages::go_package_identity_available_in_project(
                                self.project.as_deref().expect("bound Go adapter"),
                                file,
                            )
                    },
                    |entry| entry.identity_available(),
                )
            }
    }

    fn try_parse_file_prepared(
        &self,
        file: &ProjectFile,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> Option<(
        brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
        Vec<(
            &'static str,
            brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
        )>,
    )> {
        self.project
            .as_deref()
            .map_or_else(
                || {
                    brokk_bifrost_go::declarations::try_parse_go_file(
                        file,
                        prepared.source(),
                        prepared.tree(),
                    )
                },
                |_| self.parse_observed(file, prepared.source(), prepared.tree()),
            )
            .ok()
            .map(|parsed| (parsed, Vec::new()))
    }

    fn workspace_package_aliases(
        &self,
        file: &ProjectFile,
        canonical: &brokk_bifrost_core::analyzer::fq_name::FqName,
    ) -> Vec<brokk_bifrost_core::analyzer::fq_name::FqName> {
        go_vendor_package_alias(file, canonical)
            .into_iter()
            .collect()
    }

    fn contains_tests(
        &self,
        _file: &ProjectFile,
        source: &str,
        tree: &Tree,
        _parsed: &brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
    ) -> bool {
        go_contains_tests(tree.root_node(), source)
    }

    fn parse_file(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
    ) -> brokk_bifrost_core::analyzer::parsed_file::ParsedFile {
        self.project.as_deref().map_or_else(
            || parse_go_file(file, source, tree),
            |_| {
                self.parse_observed(file, source, tree).unwrap_or_else(|_| {
                    let mut parsed =
                        brokk_bifrost_core::analyzer::parsed_file::ParsedFile::new(String::new());
                    parsed.completeness =
                        brokk_bifrost_core::analyzer::model::ParseCompleteness::Partial;
                    parsed
                })
            },
        )
    }

    fn cognitive_complexity_config(&self) -> Option<&'static cognitive_complexity::Config> {
        Some(&GO_COGNITIVE_CONFIG)
    }
}

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter for GoAdapter {
    fn source_fact_writer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind> {
        Some(brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind::Go)
    }

    fn go_source_facts_version(&self) -> Option<i64> {
        Some(brokk_bifrost_core::analyzer::go_facts::GO_SOURCE_FACTS_VERSION)
    }

    fn language(&self) -> Language {
        Language::Go
    }

    fn storage_content_qualifier(
        &self,
        _code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
        content_qualifier: &str,
    ) -> String {
        content_qualifier.to_string()
    }

    fn storage_file_content_qualifier(&self, content_qualifier: &str) -> String {
        content_qualifier.to_string()
    }

    fn hydrate_content_qualifier(
        &self,
        content_qualifier: &str,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<String> {
        self.project
            .as_deref()
            .map_or_else(
                || canonical_go_package_name(file, content_qualifier),
                |project| {
                    self.observation(file).map_or_else(
                        || {
                            if self.module_receipts.get().is_some() {
                                Err(brokk_bifrost_go::packages::GoPackageIdentityUnavailable)
                            } else {
                                brokk_bifrost_go::packages::canonical_go_package_name_in_project(
                                    project,
                                    file,
                                    content_qualifier,
                                )
                            }
                        },
                        |entry| entry.package_name(file, content_qualifier),
                    )
                },
            )
            .map_err(|_| {
                brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                    "Go package identity unavailable for {file:?}"
                ))
            })
    }

    fn default_package_anchor(&self) -> Option<brokk_bifrost_core::analyzer::model::PackageAnchor> {
        Some(brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 })
    }

    /// A Go declaration always sits in its file's own package, so the file's
    /// own module is the only anchor this adapter can place. The declared
    /// `package` clause travels in the content qualifier because the live
    /// import path alone cannot recover a `_test` suffix or the module-less
    /// fallback name.
    fn resolve_package_anchor(
        &self,
        anchor: brokk_bifrost_core::analyzer::model::PackageAnchor,
        content_qualifier: &str,
        file: &ProjectFile,
    ) -> Option<brokk_bifrost_core::analyzer::fq_name::FqName> {
        match anchor {
            brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 } => self
                .project
                .as_deref()
                .map_or_else(
                    || canonical_go_workspace_package_name(file, content_qualifier),
                    |project| {
                        self.observation(file).map_or_else(
                            || if self.module_receipts.get().is_some() { None } else { brokk_bifrost_go::packages::canonical_go_workspace_package_name_in_project(project, file, content_qualifier) },
                            |entry| entry.workspace_package_name(file, content_qualifier),
                        )
                    },
                )
                .map(|package| go_package_fq(&package)),
            _ => None,
        }
    }

    fn produces_canonical_source_facts(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod observation_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;
    use brokk_bifrost_core::analyzer::project::FilesystemProject;
    use brokk_bifrost_core::path_normalization::NormalizePath;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    fn equivalent_manifest_edit_refreshes_only_new_view_evidence() {
        let root = tempfile::tempdir().unwrap();
        let old_bytes = b"module example.test/old\n";
        let new_bytes = b"module example.test/old\nrequire example.test/dep v1.2.3\n";
        std::fs::write(root.path().join("go.mod"), old_bytes).unwrap();
        let file = ProjectFile::new(root.path(), "a.go");
        let manifest = ProjectFile::new(root.path(), "go.mod");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let budget = RetentionBudget::new(16 * 1024 * 1024);
        let first = GoAdapter::default().for_project(project).unwrap();
        first.initialize_observations(
            first.project.as_deref().unwrap(),
            std::slice::from_ref(&file),
            &budget,
        );
        std::fs::write(root.path().join("go.mod"), new_bytes).unwrap();
        let next = first
            .refresh_identity_generation(&[(manifest.clone(), new_bytes.to_vec())], &budget)
            .unwrap()
            .unwrap();
        let blob = |adapter: &GoAdapter| {
            adapter
                .observation(&file)
                .unwrap()
                .inputs()
                .iter()
                .find_map(|input| match input {
                    brokk_bifrost_go::packages::GoModuleInput::File { blob, .. } => Some(*blob),
                    _ => None,
                })
                .unwrap()
        };
        assert_ne!(blob(&first), blob(&next));
        let expected_blob: [u8; 20] =
            brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk(new_bytes.to_vec())
                .oid()
                .as_bytes()
                .try_into()
                .unwrap();
        assert_eq!(blob(&next), expected_blob);
        assert_eq!(
            next.hydrate_content_qualifier("main", &file).unwrap(),
            "example.test/old"
        );
        assert!(
            next.refresh_identity_generation(
                &[(manifest, b"module example.test/new\n".to_vec())],
                &budget,
            )
            .is_err(),
            "a changed placement requires rebuilding"
        );
    }

    #[test]
    fn required_observations_survive_zero_optional_budget_and_release() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("nested")).unwrap();
        let old_bytes = b"module example.test/a\n";
        let new_bytes = b"module example.test/a\nrequire example.test/dep v1.2.3\n";
        std::fs::write(root.path().join("go.mod"), old_bytes).unwrap();
        let file = ProjectFile::new(root.path(), "a.go");
        let added = ProjectFile::new(root.path(), "nested/b.go");
        let manifest = ProjectFile::new(root.path(), "go.mod");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let budget = RetentionBudget::new(0);
        let first = GoAdapter::default()
            .for_project(Arc::clone(&project))
            .unwrap();
        first.initialize_observations(project.as_ref(), std::slice::from_ref(&file), &budget);
        assert_eq!(
            first.hydrate_content_qualifier("main", &file).unwrap(),
            "example.test/a"
        );
        let initial_charge = budget.accounted_bytes();
        assert!(initial_charge > 0);

        // A fork captures the new module while retaining the old root,
        // even after the live root module has changed.
        std::fs::write(root.path().join("go.mod"), "module example.test/other\n").unwrap();
        std::fs::write(
            root.path().join("nested/go.mod"),
            "module example.test/nested\n",
        )
        .unwrap();
        let added_view =
            first.fork_observations(project.as_ref(), std::slice::from_ref(&added), &[], &budget);
        assert_eq!(
            added_view.hydrate_content_qualifier("main", &file).unwrap(),
            "example.test/a"
        );
        assert_eq!(
            added_view
                .hydrate_content_qualifier("main", &added)
                .unwrap(),
            "example.test/nested"
        );
        assert!(!first.observation(&added).unwrap().identity_available());
        assert!(budget.accounted_bytes() > initial_charge);

        std::fs::write(root.path().join("go.mod"), new_bytes).unwrap();
        let refreshed = added_view
            .refresh_identity_generation(&[(manifest, new_bytes.to_vec())], &budget)
            .unwrap()
            .unwrap();
        let blob = |view: &GoAdapter| {
            view.observation(&file)
                .unwrap()
                .inputs()
                .iter()
                .find_map(|input| match input {
                    brokk_bifrost_go::packages::GoModuleInput::File { blob, .. } => Some(*blob),
                    _ => None,
                })
                .unwrap()
        };
        assert_ne!(blob(&first), blob(&refreshed));
        assert_eq!(blob(&first), blob(&added_view));
        assert_eq!(
            refreshed.hydrate_content_qualifier("main", &added).unwrap(),
            "example.test/nested"
        );
        drop(refreshed);
        drop(added_view);
        assert_eq!(budget.accounted_bytes(), initial_charge);
        drop(first);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn fork_without_captured_parent_remains_unavailable_across_later_forks() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/a\n").unwrap();
        let first_file = ProjectFile::new(root.path(), "a.go");
        let second_file = ProjectFile::new(root.path(), "b.go");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let budget = RetentionBudget::new(0);
        let uninitialized = GoAdapter::default()
            .for_project(Arc::clone(&project))
            .unwrap();
        let first = uninitialized.fork_observations(
            project.as_ref(),
            std::slice::from_ref(&first_file),
            &[],
            &budget,
        );
        let second = first.fork_observations(
            project.as_ref(),
            std::slice::from_ref(&second_file),
            &[],
            &budget,
        );
        assert!(!first.observation(&first_file).unwrap().identity_available());
        assert!(
            !second
                .observation(&second_file)
                .unwrap()
                .identity_available()
        );
    }

    #[test]
    fn fork_keeps_old_observation_and_captures_added_source() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("old")).unwrap();
        std::fs::create_dir_all(root.path().join("new/deep")).unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/old\n").unwrap();
        let old = ProjectFile::new(root.path(), "old/a.go");
        let added = ProjectFile::new(root.path(), "new/deep/b.go");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let budget = RetentionBudget::new(16 * 1024 * 1024);
        let first = GoAdapter::default()
            .for_project(Arc::clone(&project))
            .unwrap()
            .empty_generation();
        first.initialize_observations(project.as_ref(), std::slice::from_ref(&old), &budget);
        std::fs::write(root.path().join("go.mod"), "module example.test/new\n").unwrap();
        let next =
            first.fork_observations(project.as_ref(), std::slice::from_ref(&added), &[], &budget);
        assert_eq!(
            next.observation(&old)
                .unwrap()
                .package_name(&old, "old")
                .unwrap(),
            "example.test/old/old"
        );
        let entry = next.observation(&added).unwrap();
        assert_eq!(
            entry.package_name(&added, "deep").unwrap(),
            "example.test/old/new/deep"
        );
        assert!(entry.inputs().iter().any(|input| matches!(input, brokk_bifrost_go::packages::GoModuleInput::PathAbsent { rel_path } if rel_path == "new/deep/go.mod")));
        let old_entry = next.observation(&old).unwrap();
        let root_blob =
            |observation: &brokk_bifrost_go::packages::GoModuleObservation| {
                observation
                    .inputs()
                    .iter()
                    .find_map(|input| match input {
                        brokk_bifrost_go::packages::GoModuleInput::File {
                            rel_path, blob, ..
                        } if rel_path == "go.mod" => Some(*blob),
                        _ => None,
                    })
                    .unwrap()
            };
        assert_eq!(root_blob(&entry), root_blob(&old_entry));
        assert!(!first.observation(&added).unwrap().identity_available());
    }

    #[test]
    fn addition_shares_untouched_buckets_and_keeps_old_view() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/old\n").unwrap();
        let root_path = std::path::Path::new("go.mod");
        let root_shard = ObservationSnapshot::path_shard(root_path);
        // Pick separate shards for the root, the independent module, and the
        // added source's absent manifest. Only the independent module stays untouched.
        let mut directories = (0..10_000).map(|i| format!("nested{i}"));
        let independent_directory = directories
            .find(|dir| {
                ObservationSnapshot::path_shard(&std::path::Path::new(dir).join("go.mod"))
                    != root_shard
            })
            .unwrap();
        let independent_path = std::path::Path::new(&independent_directory).join("go.mod");
        let independent_shard = ObservationSnapshot::path_shard(&independent_path);
        let directory = directories
            .find(|dir| {
                let shard =
                    ObservationSnapshot::path_shard(&std::path::Path::new(dir).join("go.mod"));
                shard != root_shard && shard != independent_shard
            })
            .unwrap();
        std::fs::create_dir(root.path().join(&independent_directory)).unwrap();
        std::fs::create_dir(root.path().join(&directory)).unwrap();
        std::fs::write(
            root.path().join(&independent_path),
            "module example.test/independent\n",
        )
        .unwrap();
        let original = ProjectFile::new(root.path(), "original.go");
        let independent =
            ProjectFile::new(root.path(), format!("{independent_directory}/other.go"));
        let added = ProjectFile::new(root.path(), format!("{directory}/file.go"));
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let budget = RetentionBudget::new(16 * 1024 * 1024);
        let first = GoAdapter::default()
            .for_project(Arc::clone(&project))
            .unwrap();
        first.initialize_observations(project.as_ref(), &[original.clone(), independent], &budget);
        std::fs::write(root.path().join("go.mod"), "module example.test/new\n").unwrap();
        let next =
            first.fork_observations(project.as_ref(), std::slice::from_ref(&added), &[], &budget);
        let before = first.module_receipts.get().unwrap();
        let after = next.module_receipts.get().unwrap();
        assert!(!Arc::ptr_eq(
            before.probes[root_shard].as_ref().unwrap(),
            after.probes[root_shard].as_ref().unwrap()
        ));
        let before_root = before.probes[root_shard]
            .as_ref()
            .unwrap()
            .get(root_path)
            .unwrap();
        let after_root = after.probes[root_shard]
            .as_ref()
            .unwrap()
            .get(root_path)
            .unwrap();
        assert_eq!(before_root.owners, 1);
        assert_eq!(after_root.owners, 2);
        assert!(Arc::ptr_eq(&before_root.probe, &after_root.probe));
        assert_eq!(
            before.probes[independent_shard]
                .as_ref()
                .unwrap()
                .get(&independent_path)
                .unwrap()
                .owners,
            1
        );
        assert!(Arc::ptr_eq(
            before.probes[independent_shard].as_ref().unwrap(),
            after.probes[independent_shard].as_ref().unwrap()
        ));
        assert_eq!(
            first
                .observation(&original)
                .unwrap()
                .package_name(&original, "p")
                .unwrap(),
            "example.test/old"
        );
        assert!(!first.observation(&added).unwrap().identity_available());
        assert_eq!(
            next.observation(&original)
                .unwrap()
                .package_name(&original, "p")
                .unwrap(),
            "example.test/old"
        );
        assert_eq!(
            next.observation(&added)
                .unwrap()
                .package_name(&added, "p")
                .unwrap(),
            format!("example.test/old/{directory}")
        );
    }

    #[test]
    fn repeated_add_remove_retires_last_owner_and_releases_required_bytes() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/root\n").unwrap();
        let original = ProjectFile::new(root.path(), "original.go");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let budget = RetentionBudget::new(0);
        let mut current = GoAdapter::default()
            .for_project(Arc::clone(&project))
            .unwrap();
        current.initialize_observations(project.as_ref(), std::slice::from_ref(&original), &budget);
        let baseline = budget.accounted_bytes();
        assert!(baseline > 0);
        for index in 0..64 {
            let directory = format!("nested{index}");
            std::fs::create_dir(root.path().join(&directory)).unwrap();
            let a = ProjectFile::new(root.path(), format!("{directory}/a.go"));
            let b = ProjectFile::new(root.path(), format!("{directory}/b.go"));
            let metadata = std::path::Path::new(&directory).join("go.mod");
            let with_two =
                current.fork_observations(project.as_ref(), &[a.clone(), b.clone()], &[], &budget);
            assert_eq!(
                with_two.hydrate_content_qualifier("main", &a).unwrap(),
                format!("example.test/root/{directory}")
            );
            assert!(
                with_two
                    .module_receipts
                    .get()
                    .unwrap()
                    .probe(&metadata)
                    .is_some()
            );
            let one = with_two.fork_observations(
                project.as_ref(),
                &[],
                std::slice::from_ref(&a),
                &budget,
            );
            assert!(
                one.module_receipts
                    .get()
                    .unwrap()
                    .probe(&metadata)
                    .is_some()
            );
            assert_eq!(
                one.hydrate_content_qualifier("main", &b).unwrap(),
                format!("example.test/root/{directory}")
            );
            let retired =
                one.fork_observations(project.as_ref(), &[], std::slice::from_ref(&b), &budget);
            assert!(
                retired
                    .module_receipts
                    .get()
                    .unwrap()
                    .probe(&metadata)
                    .is_none()
            );
            assert!(!retired.observation(&b).unwrap().identity_available());
            assert!(
                with_two.observation(&a).unwrap().identity_available(),
                "old view stays frozen"
            );
            drop(current);
            drop(with_two);
            drop(one);
            current = retired;
            assert_eq!(
                budget.accounted_bytes(),
                baseline,
                "round {index} retained stale probes"
            );
        }
        drop(current);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn live_source_deletion_retires_probe_without_rebuilding() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
        use std::collections::BTreeSet;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/root\n").unwrap();
        std::fs::write(root.path().join("main.go"), "package main\n").unwrap();
        std::fs::create_dir(root.path().join("nested")).unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let initial = TreeSitterAnalyzer::new(project, GoAdapter::default());
        let source = ProjectFile::new(root.path(), "nested/added.go");
        let metadata = std::path::Path::new("nested/go.mod");
        let original_root_probe = Arc::clone(
            initial
                .adapter
                .module_receipts
                .get()
                .unwrap()
                .probe(std::path::Path::new("go.mod"))
                .unwrap(),
        );
        std::fs::write(source.abs_path(), "package nested\n").unwrap();
        let added = initial.update(&BTreeSet::from([source.clone()]));
        assert!(
            added
                .adapter
                .module_receipts
                .get()
                .unwrap()
                .probe(metadata)
                .is_some()
        );
        std::fs::remove_file(source.abs_path()).unwrap();
        let removed = added.update(&BTreeSet::from([source]));
        let snapshot = removed.adapter.module_receipts.get().unwrap();
        assert!(snapshot.probe(metadata).is_none());
        assert!(
            Arc::ptr_eq(
                snapshot.probe(std::path::Path::new("go.mod")).unwrap(),
                &original_root_probe
            ),
            "incremental deletion must keep the captured root rather than rebuild"
        );
        assert!(
            added
                .adapter
                .module_receipts
                .get()
                .unwrap()
                .probe(metadata)
                .is_some(),
            "the prior snapshot retains its original probe"
        );
    }

    #[test]
    fn unreported_addition_survives_omission_failure_and_retry() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::resolution_operation_tests_go_support::operation_fixture_support::MutableGenerationProject;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
        use std::collections::BTreeSet;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/root\n").unwrap();
        std::fs::write(root.path().join("main.go"), "package main\n").unwrap();
        std::fs::create_dir(root.path().join("nested")).unwrap();
        let project = MutableGenerationProject::new(root.path(), Language::Go);
        project.set_omissions(Vec::new());
        let initial = TreeSitterAnalyzer::new(Arc::new(project.clone()), GoAdapter::default());
        let reported = ProjectFile::new(root.path(), "main.go");
        let added = ProjectFile::new(root.path(), "nested/added.go");
        let metadata = std::path::Path::new("nested/go.mod");
        std::fs::write(added.abs_path(), "package nested\n").unwrap();
        project.fail_cached_omissions();
        let failed = initial.update(&BTreeSet::from([reported]));
        assert!(failed.indexed_live_snapshot.oid_for_path(&added).is_none());
        assert!(
            failed
                .adapter
                .module_receipts
                .get()
                .unwrap()
                .probe(metadata)
                .is_none()
        );
        assert!(failed.test_pending_update_paths().contains(&added));

        project.restore_cached_omissions();
        let retry = failed.update(&BTreeSet::new());
        assert!(retry.indexed_live_snapshot.oid_for_path(&added).is_some());
        assert!(
            retry
                .adapter
                .module_receipts
                .get()
                .unwrap()
                .probe(metadata)
                .is_some()
        );
        assert_eq!(
            retry
                .adapter
                .hydrate_content_qualifier("nested", &added)
                .unwrap(),
            "example.test/root/nested"
        );
        std::fs::remove_file(added.abs_path()).unwrap();
        let deleted = retry.update(&BTreeSet::from([added]));
        assert!(
            deleted
                .adapter
                .module_receipts
                .get()
                .unwrap()
                .probe(metadata)
                .is_none(),
            "the failed attempt must not count the source twice"
        );
    }

    #[test]
    fn published_addition_keeps_its_capture_after_late_omission_failure() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::resolution_operation_tests_go_support::operation_fixture_support::MutableGenerationProject;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
        use std::collections::BTreeSet;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/root\n").unwrap();
        std::fs::write(root.path().join("main.go"), "package main\n").unwrap();
        std::fs::create_dir(root.path().join("nested")).unwrap();
        let project = MutableGenerationProject::new(root.path(), Language::Go);
        project.set_omissions(Vec::new());
        let initial = TreeSitterAnalyzer::new(Arc::new(project.clone()), GoAdapter::default());
        let reported = ProjectFile::new(root.path(), "main.go");
        let added = ProjectFile::new(root.path(), "nested/added.go");
        let metadata = std::path::Path::new("nested/go.mod");
        std::fs::write(added.abs_path(), "package nested\n").unwrap();
        // The withdrawal check succeeds; the later inventory read fails.
        project.fail_cached_omissions_on_call(2);
        let published = initial.update(&BTreeSet::from([reported]));
        assert!(published.test_pending_update_paths().contains(&added));
        assert!(
            published
                .indexed_live_snapshot
                .oid_for_path(&added)
                .is_some()
        );
        assert!(
            published
                .adapter
                .module_receipts
                .get()
                .unwrap()
                .probe(metadata)
                .is_some()
        );

        let retried = published.update(&BTreeSet::new());
        assert_eq!(
            retried
                .adapter
                .hydrate_content_qualifier("nested", &added)
                .unwrap(),
            "example.test/root/nested"
        );
        std::fs::remove_file(added.abs_path()).unwrap();
        let deleted = retried.update(&BTreeSet::from([added]));
        assert!(
            deleted
                .adapter
                .module_receipts
                .get()
                .unwrap()
                .probe(metadata)
                .is_none(),
            "retry must not add a second owner to the published probe"
        );
    }

    #[test]
    fn rename_reuses_shared_captured_probe_and_keeps_old_snapshot() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("pkg")).unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/old\n").unwrap();
        let old = ProjectFile::new(root.path(), "pkg/old.go");
        let renamed = ProjectFile::new(root.path(), "pkg/new.go");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let budget = RetentionBudget::new(0);
        let first = GoAdapter::default()
            .for_project(Arc::clone(&project))
            .unwrap();
        first.initialize_observations(project.as_ref(), std::slice::from_ref(&old), &budget);
        std::fs::write(root.path().join("go.mod"), "module example.test/new\n").unwrap();
        let next = first.fork_observations(
            project.as_ref(),
            std::slice::from_ref(&renamed),
            std::slice::from_ref(&old),
            &budget,
        );
        let before = first
            .module_receipts
            .get()
            .unwrap()
            .probe(std::path::Path::new("go.mod"))
            .unwrap();
        let after = next
            .module_receipts
            .get()
            .unwrap()
            .probe(std::path::Path::new("go.mod"))
            .unwrap();
        assert!(Arc::ptr_eq(before, after));
        assert_eq!(
            next.hydrate_content_qualifier("main", &renamed).unwrap(),
            "example.test/old/pkg"
        );
        assert_eq!(
            first.hydrate_content_qualifier("main", &old).unwrap(),
            "example.test/old/pkg"
        );
    }

    #[test]
    fn vendor_probe_lives_until_last_source_is_removed() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("vendor/example.test/dep/pkg")).unwrap();
        std::fs::write(root.path().join("vendor/modules.txt"), "# vendor\n").unwrap();
        let a = ProjectFile::new(root.path(), "vendor/example.test/dep/pkg/a.go");
        let b = ProjectFile::new(root.path(), "vendor/example.test/dep/pkg/b.go");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let budget = RetentionBudget::new(0);
        let first = GoAdapter::default()
            .for_project(Arc::clone(&project))
            .unwrap();
        first.initialize_observations(project.as_ref(), &[a.clone(), b.clone()], &budget);
        let path = std::path::Path::new("vendor/modules.txt");
        assert!(first.module_receipts.get().unwrap().probe(path).is_some());
        let one = first.fork_observations(project.as_ref(), &[], &[a], &budget);
        assert!(one.module_receipts.get().unwrap().probe(path).is_some());
        assert!(one.observation(&b).unwrap().identity_available());
        let empty = one.fork_observations(project.as_ref(), &[], &[b], &budget);
        assert!(empty.module_receipts.get().unwrap().probe(path).is_none());
        assert!(first.module_receipts.get().unwrap().probe(path).is_some());
    }

    #[test]
    fn pinned_indexed_source_reselection_keeps_one_probe_owner() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
            RevisionBlobIdentities, TreeSitterAnalyzer,
        };
        use std::collections::BTreeSet;

        let root_dir = tempfile::tempdir().unwrap();
        // FilesystemProject stores the canonical root (macOS /private/var, Windows long
        // names instead of an 8.3 TEMP spelling); the probe keys use that spelling.
        let root = root_dir.path().canonicalize().unwrap().normalize();
        std::fs::write(root.as_path().join("go.mod"), "module example.test/root\n").unwrap();
        std::fs::write(root.as_path().join("main.go"), "package main\n").unwrap();
        std::fs::create_dir(root.as_path().join("nested")).unwrap();
        let added = ProjectFile::new(root.as_path(), "nested/added.go");
        let source = b"package nested\n";
        std::fs::write(added.abs_path(), source).unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.as_path()).unwrap());
        let mut current = TreeSitterAnalyzer::new(project, GoAdapter::default());
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source).unwrap();
        current.store_context.revision_blobs = Some(Arc::new(RevisionBlobIdentities::new(
            Vec::new(),
            vec![(added.rel_path().to_path_buf(), oid)],
        )));
        let path = std::path::Path::new("nested/go.mod");
        let owners = |analyzer: &TreeSitterAnalyzer<GoAdapter>| {
            let snapshot = analyzer.adapter.module_receipts.get().unwrap();
            snapshot.probes[ObservationSnapshot::path_shard(path)]
                .as_ref()
                .unwrap()
                .get(path)
                .unwrap()
                .owners
        };
        assert_eq!(
            current.indexed_live_snapshot.oid_for_path(&added),
            Some(oid)
        );
        assert_eq!(owners(&current), 1);
        for _ in 0..3 {
            std::fs::remove_file(added.abs_path()).unwrap();
            current = current.update(&BTreeSet::from([added.clone()]));
            assert_eq!(
                current.indexed_live_snapshot.oid_for_path(&added),
                Some(oid)
            );
            assert_eq!(owners(&current), 1);
            std::fs::write(added.abs_path(), source).unwrap();
            current = current.update(&BTreeSet::from([added.clone()]));
            assert_eq!(
                current.indexed_live_snapshot.oid_for_path(&added),
                Some(oid)
            );
            assert_eq!(owners(&current), 1);
        }
    }

    #[test]
    fn named_only_indexed_before_selection_gets_its_own_probe_owner() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
            RevisionBlobIdentities, TreeSitterAnalyzer,
        };
        use std::collections::BTreeSet;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/root\n").unwrap();
        std::fs::create_dir(root.path().join("pkg")).unwrap();
        let sibling = ProjectFile::new(root.path(), "pkg/sibling.go");
        let target = ProjectFile::new(root.path(), "pkg/target.go");
        let source = b"package pkg\nfunc Shared() {}\n";
        std::fs::write(sibling.abs_path(), source).unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let mut initial = TreeSitterAnalyzer::new(project, GoAdapter::default());
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source).unwrap();
        initial.store_context.revision_blobs = Some(Arc::new(RevisionBlobIdentities::new(
            Vec::new(),
            vec![(target.rel_path().to_path_buf(), oid)],
        )));
        assert!(!target.abs_path().exists());
        let indexed = initial.update(&BTreeSet::from([target.clone()]));
        assert_eq!(
            indexed.indexed_live_snapshot.oid_for_path(&target),
            Some(oid),
            "the named-only source was indexed before selection"
        );
        let path = std::path::Path::new("pkg/go.mod");
        let owners = |analyzer: &TreeSitterAnalyzer<GoAdapter>| {
            let snapshot = analyzer.adapter.module_receipts.get().unwrap();
            snapshot.probes[ObservationSnapshot::path_shard(path)]
                .as_ref()
                .unwrap()
                .get(path)
                .unwrap()
                .owners
        };
        assert_eq!(
            owners(&indexed),
            1,
            "only the selected sibling owns the probe"
        );
        std::fs::write(target.abs_path(), source).unwrap();
        let selected = indexed.update(&BTreeSet::from([target.clone()]));
        assert_eq!(
            owners(&selected),
            2,
            "first selection must acquire an owner even if already indexed"
        );
        std::fs::remove_file(sibling.abs_path()).unwrap();
        let next = selected.update(&BTreeSet::from([sibling]));
        assert_eq!(owners(&next), 1);
        assert_eq!(
            next.adapter
                .hydrate_content_qualifier("pkg", &target)
                .unwrap(),
            "example.test/root/pkg"
        );
    }

    #[test]
    fn pinned_blob_for_never_selected_source_still_gets_an_owner() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
            RevisionBlobIdentities, TreeSitterAnalyzer,
        };
        use std::collections::BTreeSet;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/root\n").unwrap();
        std::fs::write(root.path().join("main.go"), "package main\n").unwrap();
        std::fs::create_dir(root.path().join("nested")).unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let added = ProjectFile::new(project.root(), "nested/added.go");
        let source = b"package nested\n";
        let mut initial = TreeSitterAnalyzer::new(project, GoAdapter::default());
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source).unwrap();
        initial.store_context.revision_blobs = Some(Arc::new(RevisionBlobIdentities::new(
            Vec::new(),
            vec![(added.rel_path().to_path_buf(), oid)],
        )));
        assert!(initial.indexed_live_snapshot.oid_for_path(&added).is_none());
        std::fs::write(added.abs_path(), source).unwrap();
        let next = initial.update(&BTreeSet::from([added.clone()]));
        let path = std::path::Path::new("nested/go.mod");
        let snapshot = next.adapter.module_receipts.get().unwrap();
        assert_eq!(
            snapshot.probes[ObservationSnapshot::path_shard(path)]
                .as_ref()
                .unwrap()
                .get(path)
                .unwrap()
                .owners,
            1
        );
        assert_eq!(next.indexed_live_snapshot.oid_for_path(&added), Some(oid));
    }

    #[test]
    fn pinned_but_unindexed_refused_source_retires_its_capture() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
            RevisionBlobIdentities, TreeSitterAnalyzer,
        };
        use std::collections::BTreeSet;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), [0xff]).unwrap();
        std::fs::create_dir(root.path().join("nested")).unwrap();
        let file = ProjectFile::new(root.path(), "nested/a.go");
        let source = b"package nested\n";
        std::fs::write(file.abs_path(), source).unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let mut initial = TreeSitterAnalyzer::new(project, GoAdapter::default());
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source).unwrap();
        initial.store_context.revision_blobs = Some(Arc::new(RevisionBlobIdentities::new(
            Vec::new(),
            vec![(file.rel_path().to_path_buf(), oid)],
        )));
        let path = std::path::Path::new("nested/go.mod");
        assert!(initial.indexed_live_snapshot.oid_for_path(&file).is_none());
        assert!(
            initial
                .adapter
                .module_receipts
                .get()
                .unwrap()
                .probe(path)
                .is_some()
        );
        std::fs::remove_file(file.abs_path()).unwrap();
        let next = initial.update(&BTreeSet::from([file]));
        assert!(
            next.adapter
                .module_receipts
                .get()
                .unwrap()
                .probe(path)
                .is_none()
        );
    }

    #[test]
    fn unreadable_manifest_stays_unavailable_after_mutation_and_fork() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), [0xff]).unwrap();
        let file = ProjectFile::new(root.path(), "main.go");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let budget = RetentionBudget::new(16 * 1024 * 1024);
        let adapter = GoAdapter::default()
            .for_project(Arc::clone(&project))
            .unwrap();
        adapter.initialize_observations(project.as_ref(), std::slice::from_ref(&file), &budget);
        std::fs::write(root.path().join("go.mod"), "module example.test/new\n").unwrap();
        assert!(!adapter.package_identity_available(&file));
        assert!(adapter.hydrate_content_qualifier("main", &file).is_err());
        assert!(
            adapter
                .resolve_package_anchor(
                    brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 },
                    "main",
                    &file
                )
                .is_none()
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .unwrap();
        let source = "package main\nfunc main() {}\n";
        let tree = parser.parse(source, None).unwrap();
        assert!(adapter.parse_observed(&file, source, &tree).is_err());
        assert!(matches!(
            adapter.parse_file(&file, source, &tree).completeness,
            brokk_bifrost_core::analyzer::model::ParseCompleteness::Partial
        ));
        let added = ProjectFile::new(root.path(), "added.go");
        let fork =
            adapter.fork_observations(project.as_ref(), std::slice::from_ref(&added), &[], &budget);
        assert!(!fork.package_identity_available(&added));
        assert!(fork.hydrate_content_qualifier("main", &added).is_err());
        assert!(
            GoAdapter::default()
                .for_project(project)
                .unwrap()
                .hydrate_content_qualifier("main", &file)
                .unwrap()
                .starts_with("example.test/new")
        );
    }

    #[test]
    fn large_manifest_and_vendor_metadata_keep_compact_observations() {
        let root = tempfile::tempdir().unwrap();
        let manifest = format!("module example.test/root\n// {}\n", "x".repeat(128 * 1024));
        std::fs::write(root.path().join("go.mod"), manifest).unwrap();
        std::fs::create_dir_all(root.path().join("vendor/example.test/dep/pkg")).unwrap();
        std::fs::write(
            root.path().join("vendor/modules.txt"),
            format!("# {}\n", "y".repeat(128 * 1024)),
        )
        .unwrap();
        let file = ProjectFile::new(root.path(), "main.go");
        let vendored = ProjectFile::new(root.path(), "vendor/example.test/dep/pkg/a.go");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let budget = RetentionBudget::new(16 * 1024 * 1024);
        let adapter = GoAdapter::default()
            .for_project(Arc::clone(&project))
            .unwrap();
        adapter.initialize_observations(
            project.as_ref(),
            &[file.clone(), vendored.clone()],
            &budget,
        );
        assert_eq!(
            adapter.hydrate_content_qualifier("main", &file).unwrap(),
            "example.test/root"
        );
        assert!(adapter.observation(&vendored).unwrap().identity_available());
        let snapshot = adapter.module_receipts.get().unwrap();
        for path in ["go.mod", "vendor/modules.txt"] {
            assert!(
                snapshot
                    .probe(std::path::Path::new(path))
                    .unwrap()
                    .retained_bytes()
                    < 4096
            );
        }
    }
}
