use brokk_bifrost_analysis::analyzer::common::{
    BudgetedKeyedCache, BudgetedReplayingAccountedCache, BudgetedReplayingCache,
    BudgetedReplayingSelfChargedCache,
};
use brokk_bifrost_analysis::analyzer::{WorkspaceAuthorityMemo, WorkspaceFactFamily};
use brokk_bifrost_core::analyzer::model::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_js_ts::graph::resolver::JsTsUsageIndex;
use std::sync::Arc;

pub(crate) struct JsTsResolutionInputs {
    pub(crate) digest: brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest,
    pub(crate) targets: std::collections::BTreeSet<std::path::PathBuf>,
    prefixes: std::collections::HashSet<String>,
}

fn matches_prefix(prefixes: &std::collections::HashSet<String>, path: &std::path::Path) -> bool {
    prefixes.contains("")
        || path.to_str().is_some_and(|name| {
            name.char_indices()
                .skip(1)
                .map(|(index, _)| &name[..index])
                .chain(std::iter::once(name))
                .any(|prefix| prefixes.contains(prefix))
        })
}

impl JsTsResolutionInputs {
    pub(crate) fn matches_path(&self, path: &std::path::Path) -> bool {
        self.targets.contains(path) || matches_prefix(&self.prefixes, path)
    }
}

pub(crate) struct JsTsIdentityExtension {
    pub(crate) memo_caches: Arc<JsTsMemoCaches>,
}

pub(crate) fn resolution_inputs(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
) -> Option<JsTsResolutionInputs> {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    use brokk_bifrost_core::analyzer::project_reads::{
        WorkspacePathKind, observed_path_kind_digest, without_project_reads,
    };
    use brokk_bifrost_js_ts::tsconfig::{WorkspaceConfigExtendsTargets, is_workspace_config};
    without_project_reads(|| {
        let membership = analyzer.generation_membership();
        let listing = membership.listing().ok()?;
        let is_scoped = !listing.omissions().is_empty();
        if listing.omissions().iter().any(|omission| {
            omission.reason
                != brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason::NotSelected
                || !omission.path.as_os_str().is_empty()
        }) {
            return None;
        }
        let files = listing.files();
        // Temporary identity construction is distinct from optional retained
        // cache capacity; even a zero-capacity cache must compute an identity.
        let temporary_limit = 64 * 1024 * 1024_u64;
        let mut temporary_bytes = 0_u64;
        let mut configs = std::collections::BTreeSet::new();
        let mut non_owned = std::collections::BTreeSet::new();
        for file in files.iter() {
            let path = file.rel_path();
            if project.host_external_context().is_some()
                && path
                    .components()
                    .any(|component| component.as_os_str() == "node_modules")
            {
                continue;
            }
            if is_workspace_config(path)
                || path.file_name().is_some_and(|name| name == "package.json")
                || brokk_bifrost_js_ts::imports::is_js_ts_module_candidate(path)
            {
                temporary_bytes = temporary_bytes
                    .saturating_add((path.as_os_str().len() as u64).saturating_mul(4))
                    .saturating_add(512);
                if temporary_bytes > temporary_limit {
                    return None;
                }
            }
            if is_workspace_config(path)
                || path.file_name().is_some_and(|name| name == "package.json")
            {
                configs.insert(path.to_path_buf());
            }
            if matches!(
                brokk_bifrost_core::analyzer::model::Language::from_path(path),
                brokk_bifrost_core::analyzer::model::Language::JavaScript
                    | brokk_bifrost_core::analyzer::model::Language::TypeScript
            ) && let Some(parent) = path.parent()
            {
                for ancestor in parent.ancestors() {
                    for name in ["package.json", "tsconfig.json", "jsconfig.json"] {
                        let path = ancestor.join(name);
                        if !configs.contains(&path) {
                            temporary_bytes = temporary_bytes.saturating_add(
                                (path.as_os_str().len() as u64).saturating_add(256),
                            );
                            if temporary_bytes > temporary_limit {
                                return None;
                            }
                            configs.insert(path);
                        }
                    }
                }
            }
            // The generation's source digest already covers owned paths. Folding all
            // module-shaped membership paths here also covers unowned dialects
            // without asking the analyzer for its attributed source listing, which
            // would recursively request the identity being computed.
            if brokk_bifrost_js_ts::imports::is_js_ts_module_candidate(path) {
                non_owned.insert(path.to_path_buf());
            }
        }
        let extends = match brokk_bifrost_js_ts::tsconfig::workspace_config_admission_targets(
            project,
            &|| false,
        )
        .ok()?
        {
            WorkspaceConfigExtendsTargets::Paths(paths) => paths,
            WorkspaceConfigExtendsTargets::All => return None,
        };
        configs.extend(extends.iter().map(std::path::PathBuf::from));
        let (mut targets, mut prefixes) =
            brokk_bifrost_js_ts::tsconfig::workspace_literal_config_targets(
                project,
                &extends,
                temporary_limit.saturating_sub(temporary_bytes),
            )?;
        let mut hasher = CanonicalHasher::new(b"bifrost-js-ts-resolution-inputs:v1");
        if is_scoped {
            hasher.field("scoped-selection", b"not-selected");
            if files.is_empty() {
                membership.selected_listing_digest()?;
            }
        }
        for path in &configs {
            if project.host_external_context().is_some()
                && path
                    .components()
                    .any(|part| part.as_os_str() == "node_modules")
            {
                return None;
            }
            let file = ProjectFile::new(project.root(), path);
            let kind = if files.contains(&file) && !project.is_pinned_view() {
                WorkspacePathKind::File
            } else {
                project.lookup_literal(path).1
            };
            let path_str = path.to_str()?;
            hasher.field("config-path", path_str.as_bytes());
            hasher.field("config-kind", &observed_path_kind_digest(kind)?);
            match kind {
                WorkspacePathKind::File => {
                    let snapshot = project
                        .read_source_snapshot_limited(&file, 1024 * 1024)
                        .ok()??;
                    hasher.field("config-oid", snapshot.oid().as_bytes());
                    if path.file_name().is_some_and(|name| name == "package.json")
                        && let Ok(value) =
                            brokk_bifrost_js_ts::workspace_packages::decode_package_manifest(
                                snapshot.source().as_bytes(),
                                1024 * 1024,
                            )
                    {
                        let manifest_targets =
                            brokk_bifrost_js_ts::workspace_packages::literal_manifest_targets(
                                &value,
                                path.parent()?,
                            );
                        let manifest_prefixes =
                            brokk_bifrost_js_ts::workspace_packages::manifest_wildcard_prefixes(
                                &value,
                                path.parent()?,
                            );
                        for target in manifest_targets {
                            temporary_bytes = temporary_bytes.saturating_add(
                                (target.as_os_str().len() as u64).saturating_add(256),
                            );
                            if temporary_bytes > temporary_limit {
                                return None;
                            }
                            targets.insert(target);
                        }
                        for prefix in manifest_prefixes {
                            temporary_bytes = temporary_bytes.saturating_add(
                                (prefix.as_os_str().len() as u64).saturating_add(256),
                            );
                            if temporary_bytes > temporary_limit {
                                return None;
                            }
                            prefixes.insert(prefix);
                        }
                    }
                }
                WorkspacePathKind::Absent | WorkspacePathKind::Directory => {}
                _ => return None,
            }
        }
        let mut candidate_paths = std::collections::BTreeSet::new();
        for base in &targets {
            for path in brokk_bifrost_js_ts::imports::configured_module_candidate_paths(base) {
                temporary_bytes = temporary_bytes
                    .saturating_add((path.as_os_str().len() as u64).saturating_mul(2))
                    .saturating_add(256);
                if temporary_bytes > temporary_limit {
                    return None;
                }
                candidate_paths.insert(path);
            }
        }
        for path in &candidate_paths {
            if project.host_external_context().is_some()
                && path
                    .components()
                    .any(|part| part.as_os_str() == "node_modules")
            {
                return None;
            }
            let file = ProjectFile::new(project.root(), path);
            let kind = if files.contains(&file) && !project.is_pinned_view() {
                WorkspacePathKind::File
            } else {
                project.lookup_literal(path).1
            };
            hasher.field("target-path", path.to_str()?.as_bytes());
            hasher.field("target-kind", &observed_path_kind_digest(kind)?);
        }
        // Match wildcard prefixes in linear passes over each path, independent
        // of the number of prefixes or importers.
        let prefix_strings = prefixes
            .iter()
            .map(|prefix| prefix.to_str().map(str::to_owned))
            .collect::<Option<std::collections::HashSet<_>>>()?;
        for file in files.iter() {
            let path = file.rel_path();
            let name = path.to_str()?;
            if is_scoped {
                let field = if membership.contains_selected_source(file)? {
                    "scoped-admitted-path"
                } else {
                    "scoped-listed-only-path"
                };
                hasher.field(field, name.as_bytes());
            }
            if matches_prefix(&prefix_strings, path) {
                if project.host_external_context().is_some()
                    && path
                        .components()
                        .any(|component| component.as_os_str() == "node_modules")
                {
                    return None;
                }
                hasher.field("config-prefix-entry", name.as_bytes());
            }
        }
        for path in non_owned {
            if project.host_external_context().is_some()
                && path
                    .components()
                    .any(|part| part.as_os_str() == "node_modules")
            {
                return None;
            }
            hasher.field("non-owned-module", path.to_str()?.as_bytes());
        }
        targets.extend(candidate_paths);
        targets.extend(configs);
        Some(JsTsResolutionInputs {
            digest: brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest::from_array(
                hasher.finish(),
            ),
            targets,
            prefixes: prefix_strings,
        })
    })
}

impl JsTsMemoCaches {
    pub(crate) fn resolution_inputs_digest(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest> {
        if let Some(digest) = self.resolution_digest.get() {
            return Some(*digest);
        }
        let inputs = self
            .js_ts_resolution_inputs
            .get_or_build_pool_independent(|| resolution_inputs(analyzer, project));
        let digest = inputs.as_ref().as_ref()?.digest;
        Some(*self.resolution_digest.get_or_init(|| digest))
    }
}

impl brokk_bifrost_analysis::analyzer::content_identity::WorkspaceIdentityExtension
    for JsTsIdentityExtension
{
    fn fold(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        sources: brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest> {
        let input = self
            .memo_caches
            .resolution_inputs_digest(analyzer, project)?;
        let mut hasher = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost-js-ts-content-with-resolution-inputs:v1",
        );
        hasher.field("sources", sources.as_bytes());
        hasher.field("resolution-inputs", input.as_bytes());
        Some(
            brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest::from_array(
                hasher.finish(),
            ),
        )
    }
}

pub(crate) type AttributedCache<K, V> = BudgetedReplayingCache<K, Arc<V>>;
pub(crate) struct ImportedUnitsValue(
    pub(crate)  brokk_bifrost_analysis::analyzer::common::ReplayableQueryCacheValue<
        Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>>,
    >,
);

impl brokk_bifrost_core::retention_budget::SelfCharged for ImportedUnitsValue {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        self.0.value().allocation_charge()
    }
}

pub(crate) type ImportedUnitsCache =
    BudgetedReplayingSelfChargedCache<ProjectFile, ImportedUnitsValue>;

/// Analyzer-cached query-time state shared by the JavaScript and TypeScript
/// adapters. Both hold this behind a single `Arc<JsTsMemoCaches>` (so every
/// analyzer clone shares one bucket) and replace the whole bucket on
/// `update`/`update_all`, which is what invalidates every cache at once. The
/// two adapters previously kept byte-identical cache fields with different
/// wrappers (JS a private struct, TS flat `Arc<..>`-per-cell fields); this is
/// the reconciled shape.
pub(crate) struct JsTsMemoCaches {
    pub(crate) resolution_digest:
        std::sync::OnceLock<brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest>,
    pub(crate) js_ts_resolution_inputs:
        brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<Option<JsTsResolutionInputs>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) usage_index_builds: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) source_facts: BudgetedKeyedCache<
        (
            brokk_bifrost_analysis::analyzer::store::GenerationId,
            brokk_bifrost_core::gitblob::BlobKey,
            ProjectFile,
        ),
        brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts,
    >,
    /// Declarations imported by a file, keyed by importing file.
    pub(crate) imported_code_units: ImportedUnitsCache,
    /// Raw file-path resolution targets of a file's imports (module specifier -> file), keyed by the
    /// importing file. Distinct from `imported_code_units`: this is a file-level check (does an import
    /// statement's path resolve to this file) used by `could_import_file`, not a symbol-level one --
    /// caching it separately avoids re-running import-path resolution for every candidate/target
    /// pair the shared usages candidate walker checks.
    pub(crate) imported_target_files: AttributedCache<ProjectFile, HashSet<ProjectFile>>,
    /// Files that import a given file, keyed by imported file.
    pub(crate) referencing_files: AttributedCache<ProjectFile, HashSet<ProjectFile>>,
    /// Resolved direct supertypes, keyed by the unit and its authoritative spellings.
    pub(crate) direct_ancestors: AttributedCache<(CodeUnit, Vec<String>), Vec<CodeUnit>>,
    /// Whole-workspace class descendant index, built once per bucket.
    /// Byte-bounded outcomes and read receipts, separated by test-filter
    /// variant (#1748). Cold builds do not wait behind another query's deadline.
    pub(crate) direct_descendant_index: super::workspace_facts::DescendantMemos,
    /// Byte-bounded reverse import edges and their complete read receipts.
    pub(crate) reverse_import_index: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::ReplayableQueryCache<
            (),
            Arc<super::workspace_facts::ReverseImports>,
        >,
    >,
    /// JS/TS usage-resolution maps, built once per bucket and reused across queries.
    pub(crate) jsts_usage_index: BudgetedReplayingAccountedCache<(), JsTsUsageIndex>,
    /// Parsed workspace dependency versions and their replayable input reads.
    pub(crate) npm_versions: AttributedCache<(), super::dependency_evidence::WorkspaceNpmVersions>,
    #[allow(clippy::type_complexity)]
    pub(crate) usage_wave: std::sync::Mutex<
        std::sync::Weak<
            brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo<
                Arc<
                    brokk_bifrost_analysis::analyzer::workspace_authority::ReplayingMemoEntry<
                        Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>,
                        brokk_bifrost_analysis::analyzer::ReadKey,
                    >,
                >,
            >,
        >,
    >,
}

impl JsTsMemoCaches {
    pub(crate) fn fresh_dependencies(
        &self,
        budget_bytes: u64,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        let mut fresh = Self::new(budget_bytes, budget);
        fresh.source_facts = self.source_facts.clone();
        #[cfg(any(test, feature = "test-support"))]
        {
            fresh.usage_index_builds = Arc::clone(&self.usage_index_builds);
        }
        fresh
    }

    pub(crate) fn new(
        budget_bytes: u64,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        Self {
            resolution_digest: std::sync::OnceLock::new(),
            js_ts_resolution_inputs: brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::new(
                budget,
                "jsts.resolution_inputs",
                |value: &Option<JsTsResolutionInputs>| {
                    value.as_ref().map_or(0, |value| {
                        value
                            .targets
                            .iter()
                            .map(|path| path.capacity().saturating_add(128))
                            .sum::<usize>()
                            .saturating_add(
                                value
                                    .prefixes
                                    .iter()
                                    .map(|prefix| prefix.capacity().saturating_add(128))
                                    .sum::<usize>(),
                            )
                    })
                },
            ),
            source_facts: BudgetedKeyedCache::with_byte_cap(
                budget,
                "jsts.source_facts",
                budget_bytes / 8,
                |(_, _, file): &(
                    brokk_bifrost_analysis::analyzer::store::GenerationId,
                    brokk_bifrost_core::gitblob::BlobKey,
                    ProjectFile,
                )| {
                    256 + file.root().as_os_str().len() * 2 + file.rel_path().as_os_str().len() * 2
                },
                |value: &brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts| {
                    value.estimated_retained_bytes() + 256
                },
            ),
            imported_code_units: ImportedUnitsCache::with_byte_cap(
                budget,
                "jsts.imported_code_units",
                budget_bytes / 4,
                project_file_bytes,
            ),
            imported_target_files: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.imported_target_files",
                budget_bytes / 8,
                project_file_bytes,
            ),
            referencing_files: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.referencing_files",
                budget_bytes / 8,
                project_file_bytes,
            ),
            direct_ancestors: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.direct_ancestors",
                budget_bytes / 8,
                |(unit, spellings): &(CodeUnit, Vec<String>)| {
                    code_unit_bytes(unit)
                        + spellings.capacity() * std::mem::size_of::<String>()
                        + spellings.iter().map(String::capacity).sum::<usize>()
                },
            ),
            direct_descendant_index: super::workspace_facts::DescendantMemos::new(budget),
            reverse_import_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::JsTsReverseImports,
                super::workspace_facts::reverse_import_memo(budget),
            ),
            #[cfg(any(test, feature = "test-support"))]
            usage_index_builds: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            usage_wave: std::sync::Mutex::new(std::sync::Weak::new()),
            jsts_usage_index: BudgetedReplayingAccountedCache::with_byte_cap(
                budget,
                "jsts.usage_index",
                budget_bytes,
                |_| 0,
            ),
            npm_versions: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.npm_versions",
                budget_bytes / 8,
                |_| 0,
            ),
        }
    }
}

fn project_file_bytes(file: &ProjectFile) -> usize {
    256 + 2 * (file.root().as_os_str().len() + file.rel_path().as_os_str().len())
}
fn code_unit_bytes(unit: &CodeUnit) -> usize {
    brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(unit) + 128
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21950: scoped JS identity must distinguish its selected domain and reject real omissions"
    )]
    fn scoped_identity_distinguishes_selection_and_real_omissions() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, FilesystemProject, Project, WorkspaceFileOmission,
            WorkspaceFileOmissionReason,
        };
        use std::{path::PathBuf, sync::Arc};

        fn omission(path: &str, reason: WorkspaceFileOmissionReason) -> WorkspaceFileOmission {
            WorkspaceFileOmission {
                path: PathBuf::from(path),
                reason,
                link_target: None,
                bounded: None,
                directory_entries: None,
            }
        }
        fn scoped(
            root: &std::path::Path,
            files: &[&str],
            extra: Vec<WorkspaceFileOmission>,
        ) -> Option<JsTsResolutionInputs> {
            let delegate = Arc::new(FilesystemProject::new(root).unwrap());
            let mut omissions = vec![omission("", WorkspaceFileOmissionReason::NotSelected)];
            omissions.extend(extra);
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(root, files.iter().map(PathBuf::from), omissions)
                    .with_project_build(delegate)
                    .with_live_sources_subset(),
            );
            let analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&project));
            resolution_inputs(&analyzer, project.as_ref())
        }
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        for root in [first.path(), second.path()] {
            std::fs::write(root.join("a.js"), "export function a() {}\n").unwrap();
            std::fs::write(root.join("b.js"), "export function b() {}\n").unwrap();
            std::fs::write(root.join("README.txt"), "asset\n").unwrap();
            std::fs::write(root.join("helper.py"), "value = 1\n").unwrap();
        }
        let a = scoped(first.path(), &["a.js"], vec![]).expect("scoped identity");
        let same = scoped(second.path(), &["a.js"], vec![]).expect("scoped identity");
        let both = scoped(first.path(), &["a.js", "b.js"], vec![]).expect("scoped identity");
        assert_eq!(a.digest, same.digest);
        assert_ne!(a.digest, both.digest);
        let asset = scoped(first.path(), &["a.js", "README.txt"], vec![]).unwrap();
        let python = scoped(first.path(), &["a.js", "helper.py"], vec![]).unwrap();
        assert_ne!(a.digest, asset.digest);
        assert_ne!(a.digest, python.digest);
        assert_ne!(asset.digest, python.digest);
        assert_eq!(
            asset.digest,
            scoped(second.path(), &["a.js", "README.txt"], vec![])
                .unwrap()
                .digest
        );
        assert_eq!(
            python.digest,
            scoped(second.path(), &["a.js", "helper.py"], vec![])
                .unwrap()
                .digest
        );
        assert!(
            scoped(
                first.path(),
                &["a.js"],
                vec![omission("hidden", WorkspaceFileOmissionReason::WalkError)]
            )
            .is_none()
        );
        let full_project: Arc<dyn Project> =
            Arc::new(FilesystemProject::new(first.path()).unwrap());
        let full_analyzer = crate::JavascriptAnalyzer::new(Arc::clone(&full_project));
        let full = resolution_inputs(&full_analyzer, full_project.as_ref()).expect("full identity");
        assert_ne!(both.digest, full.digest);
        assert!(
            scoped(
                first.path(),
                &["a.js"],
                vec![omission(
                    "missing",
                    WorkspaceFileOmissionReason::DanglingSymlink
                )]
            )
            .is_none()
        );
        std::fs::write(first.path().join("package.json"), "{\"name\":\"first\"}").unwrap();
        let with_manifest =
            scoped(first.path(), &["a.js", "package.json"], vec![]).expect("manifest identity");
        std::fs::write(first.path().join("package.json"), "{\"name\":\"second\"}").unwrap();
        let changed_manifest = scoped(first.path(), &["a.js", "package.json"], vec![])
            .expect("changed manifest identity");
        assert_ne!(with_manifest.digest, changed_manifest.digest);
        std::fs::write(
            first.path().join("tsconfig.json"),
            " ".repeat(1024 * 1024 + 1),
        )
        .unwrap();
        assert!(scoped(first.path(), &["a.js", "tsconfig.json"], vec![]).is_none());
    }

    #[test]
    fn source_cache_eviction_keeps_live_value_charged() {
        let budget = RetentionBudget::for_tests();
        let cache = BudgetedKeyedCache::with_entry_cap(
            &budget,
            "jsts.test.live",
            Some(1),
            |_| 0,
            |value: &Vec<u8>| value.capacity() + 128,
        );
        let baseline = budget.accounted_bytes();
        let view = cache.clone();
        let first = view.insert(1_u8, vec![3; 4096]);
        cache.insert(2_u8, vec![4; 4096]);
        view.invalidate_all();
        drop(view);
        assert_eq!(first[0], 3);
        assert!(budget.accounted_bytes() > baseline);
        drop(first);
        drop(cache);
        assert_eq!(budget.accounted_bytes(), baseline);
    }
}
