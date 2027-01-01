//! Canonical Go package identity.
//!
//! A Go symbol's machine identity must be its *import path*, not the bare
//! `package` clause. Three directories that all declare `package list` are
//! distinct packages (`.../discussion/list`, `.../issue/list`,
//! `.../pr/list`); collapsing them to `list` makes `list.TestListRun`
//! ambiguous before any lookup happens. This module derives the import path
//! from the nearest `go.mod` (falling back to directory layout when no module
//! is present) so that `CodeUnit::fq_name()` is unique per declaration.

use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::analyzer::weighted_cache::build_weighted_cache;
use brokk_bifrost_core::contained_read::{self, ContainedRoot};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use moka::sync::Cache;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
#[cfg(test)]
use std::sync::{Mutex, OnceLock};

use crate::declarations::go_package_fq;

/// Synthetic scope segment owning a Go package's module-level `var`, `const`
/// and type-alias declarations, which have no enclosing type of their own.
pub use brokk_bifrost_core::analyzer::language_knowledge::GO_MODULE_SCOPE_SEGMENT;

pub struct GoModuleRoot {
    pub import_path: String,
    /// Workspace-relative directory; empty for the module at the project root.
    pub workspace_dir: PathBuf,
}

pub struct GoWorkspacePathIndex {
    module_roots: Vec<GoModuleRoot>,
    unnamed_module_roots: Vec<PathBuf>,
    /// Workspace-relative `vendor` directories holding a `modules.txt`.
    vendor_roots: Vec<PathBuf>,
    /// Selected historical vendor listings; None means their contents are unavailable.
    historical_vendor_listings: HashMap<PathBuf, Option<HashSet<String>>>,
    /// Selected manifest locations, including unnamed or malformed manifests.
    historical_manifest_directories: HashSet<PathBuf>,
    /// Selected directories whose nearest module cannot be established.
    indeterminate_directories: HashSet<PathBuf>,
    /// Indeterminate directories containing multiple selected Go sources.
    indeterminate_multi_source_directories: HashSet<PathBuf>,
    representative_by_directory: HashMap<PathBuf, ProjectFile>,
    /// Historical directories with multiple importable declared clauses.
    historical_clause_representatives: HashMap<PathBuf, Vec<ProjectFile>>,
    /// Test-only selected directories that may contain omitted ordinary files.
    uncertain_import_directories: HashMap<PathBuf, ProjectFile>,
    /// Admission-refused ordinary sources that may affect an import route.
    refused_import_directories: HashMap<PathBuf, ProjectFile>,
    /// Historical directories with an unreadable or alternative importable clause.
    uncertain_clause_directories: HashSet<PathBuf>,
    /// Selected Go sources span more than one directory, including tests.
    multiple_source_directories: bool,
    exact_import_paths: HashSet<String>,
    /// Why the inventory is not whole; empty when it is. Structural gaps come
    /// first in discovery order, then the read gaps in their stable order.
    gaps: Vec<GoWorkspacePathGap>,
    opaque_listing_omissions: Box<
        [(
            PathBuf,
            brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason,
        )],
    >,
    has_bounded_listing_omissions: bool,
    /// Whether the project certified its listing omissions complete and the
    /// bounded omission carries a resolver, so a per-import or per-directory
    /// proof can replace the whole-listing one.
    bounded_listing_certified: bool,
    /// Whether the project certified that its listing omissions name every
    /// input the listing skipped.
    listing_certified: bool,
    /// Whether `gaps` holds [`GoWorkspacePathGap::UnlistedInputs`]. Stored
    /// because it is read once per import lookup.
    has_unlisted_inputs: bool,
}

/// One reason the workspace path inventory cannot prove a package absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoWorkspacePathGap {
    /// The whole-workspace file listing failed.
    FileListing,
    /// The whole-workspace file listing succeeded, but one or more listing
    /// omissions may hide Go sources or module metadata.
    UnlistedInputs,
    /// A listed `go.mod` was unreadable or lexically invalid, or a named
    /// module's path violates Go's module-path element restrictions.
    ModuleRoots,
    /// A selected historical module manifest could not be read.
    HistoricalModuleMetadataUnavailable,
    /// A Go file inside a named module supplied no nonempty `package` clause
    /// and was not refused by source admission.
    MissingPackageClause(ProjectFile),
    PackageIdentityUnavailable(ProjectFile),
    /// The project has no full revision build authority, so metadata outside
    /// the selected view cannot be proven absent; selected files keep a
    /// directory fallback identity.
    BuildAuthorityUnavailable,
    /// A read issued while the index was built was incomplete.
    Read(GoReadGap),
}

/// A position-free read gap, ordered and hashed by kind and then detail.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GoReadGap {
    pub kind: GoReadGapKind,
    /// A workspace-relative path or a stable gap description.
    pub detail: String,
}

/// Declaration order is the stable order of the hashed kind codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GoReadGapKind {
    StructureUnavailable,
    ArtifactUnavailable,
    SemanticEvidenceGap,
}

impl GoReadGap {
    /// The bytes certificates have always hashed for a gap: a kind code,
    /// then the detail.
    pub fn hash_into(
        &self,
        hash: &mut brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher,
    ) {
        let code: u8 = match self.kind {
            GoReadGapKind::StructureUnavailable => 1,
            GoReadGapKind::ArtifactUnavailable => 2,
            GoReadGapKind::SemanticEvidenceGap => 3,
        };
        hash.value(&[code]);
        hash.value(self.detail.as_bytes());
    }
}

/// A single authority decision for one historical Go import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoricalGoImportRefusal {
    RelativeInModuleMode,
    OutsideWorkspace,
    InternalVisibility,
    SourceUnavailable,
}

#[derive(Debug, Clone)]
pub struct HistoricalGoImportRoute {
    pub representatives: Vec<ProjectFile>,
    pub uncertain: bool,
    /// More than one established module directory claims this import.
    pub ambiguous: bool,
    /// The selected historical module-mode vendor route lacks listing evidence.
    pub vendor_unconfirmed: bool,
    /// The relative path is selected, but historical module mode is unknown.
    pub relative_unconfirmed: bool,
    pub refusal: Option<HistoricalGoImportRefusal>,
    pub unavailable: Vec<ProjectFile>,
    pub(crate) module_route: bool,
    pub(crate) import_path: String,
}

enum GoImportRoute<'a> {
    Directory(Option<&'a ProjectFile>),
    UnavailableDirectory(PathBuf),
    OutsideWorkspace,
    Modules,
}

struct GoImportDirectoryEvidence<'a> {
    representative: Option<&'a ProjectFile>,
    uncertain_test: bool,
    refused: bool,
    unavailable: bool,
}

impl GoImportDirectoryEvidence<'_> {
    fn is_barrier(&self) -> bool {
        self.uncertain_test || self.refused || self.unavailable
    }
}

/// Resolve a decoded Go directory import against its source directory. The
/// outer option identifies a relative import; the inner option is absent if
/// normalization would escape the workspace.
pub fn go_relative_import_directory(
    source: &ProjectFile,
    import_path: &str,
) -> Option<Option<PathBuf>> {
    let path = Path::new(import_path);
    if !matches!(
        path.components().next(),
        Some(Component::CurDir | Component::ParentDir)
    ) {
        return None;
    }
    Some(brokk_bifrost_core::path_utils::normalize_relative_path_from(&source.parent(), path))
}

/// Apply Go's internal-directory visibility to a contained relative route.
pub fn go_relative_internal_import_allowed(source: &ProjectFile, target_directory: &Path) -> bool {
    target_directory.ancestors().all(|directory| {
        directory.file_name() != Some("internal".as_ref())
            || directory
                .parent()
                .is_some_and(|parent| source.parent().starts_with(parent))
    })
}

impl GoWorkspacePathIndex {
    pub fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::hash::allocated_table_slot_bytes;
        let path_bytes = |path: &PathBuf| path.capacity();
        (std::mem::size_of::<Self>()
            .saturating_add(self.module_roots.capacity() * std::mem::size_of::<GoModuleRoot>())
            .saturating_add(
                self.module_roots
                    .iter()
                    .map(|root| root.import_path.capacity() + path_bytes(&root.workspace_dir))
                    .sum::<usize>(),
            )
            .saturating_add(self.unnamed_module_roots.capacity() * std::mem::size_of::<PathBuf>())
            .saturating_add(
                self.unnamed_module_roots
                    .iter()
                    .map(path_bytes)
                    .sum::<usize>(),
            )
            .saturating_add(self.vendor_roots.capacity() * std::mem::size_of::<PathBuf>())
            .saturating_add(self.vendor_roots.iter().map(path_bytes).sum::<usize>())
            .saturating_add(allocated_table_slot_bytes::<(
                PathBuf,
                Option<HashSet<String>>,
            )>(self.historical_vendor_listings.capacity()))
            .saturating_add(
                self.historical_vendor_listings
                    .iter()
                    .map(|(dir, packages)| {
                        path_bytes(dir)
                            + packages.as_ref().map_or(0, |packages| {
                                allocated_table_slot_bytes::<String>(packages.capacity())
                                    + packages.iter().map(String::capacity).sum::<usize>()
                            })
                    })
                    .sum::<usize>(),
            )
            .saturating_add(allocated_table_slot_bytes::<PathBuf>(
                self.historical_manifest_directories.capacity(),
            ))
            .saturating_add(
                self.historical_manifest_directories
                    .iter()
                    .map(path_bytes)
                    .sum::<usize>(),
            )
            .saturating_add(allocated_table_slot_bytes::<PathBuf>(
                self.indeterminate_directories.capacity(),
            ))
            .saturating_add(
                self.indeterminate_directories
                    .iter()
                    .map(path_bytes)
                    .sum::<usize>(),
            )
            .saturating_add(allocated_table_slot_bytes::<PathBuf>(
                self.indeterminate_multi_source_directories.capacity(),
            ))
            .saturating_add(
                self.indeterminate_multi_source_directories
                    .iter()
                    .map(path_bytes)
                    .sum::<usize>(),
            )
            .saturating_add(allocated_table_slot_bytes::<(PathBuf, ProjectFile)>(
                self.representative_by_directory.capacity(),
            ))
            .saturating_add(
                self.representative_by_directory
                    .iter()
                    .map(|(path, file)| path_bytes(path) + file.allocated_heap_bytes())
                    .sum::<usize>(),
            )
            .saturating_add(allocated_table_slot_bytes::<(PathBuf, Vec<ProjectFile>)>(
                self.historical_clause_representatives.capacity(),
            ))
            .saturating_add(
                self.historical_clause_representatives
                    .iter()
                    .map(|(dir, files)| {
                        path_bytes(dir)
                            + files.capacity() * std::mem::size_of::<ProjectFile>()
                            + files
                                .iter()
                                .map(ProjectFile::allocated_heap_bytes)
                                .sum::<usize>()
                    })
                    .sum::<usize>(),
            )
            .saturating_add(allocated_table_slot_bytes::<(PathBuf, ProjectFile)>(
                self.uncertain_import_directories.capacity(),
            ))
            .saturating_add(
                self.uncertain_import_directories
                    .iter()
                    .map(|(path, file)| path_bytes(path) + file.allocated_heap_bytes())
                    .sum::<usize>(),
            )
            .saturating_add(allocated_table_slot_bytes::<(PathBuf, ProjectFile)>(
                self.refused_import_directories.capacity(),
            ))
            .saturating_add(
                self.refused_import_directories
                    .iter()
                    .map(|(dir, file)| path_bytes(dir) + file.allocated_heap_bytes())
                    .sum::<usize>(),
            )
            .saturating_add(allocated_table_slot_bytes::<PathBuf>(
                self.uncertain_clause_directories.capacity(),
            ))
            .saturating_add(
                self.uncertain_clause_directories
                    .iter()
                    .map(path_bytes)
                    .sum::<usize>(),
            )
            .saturating_add(allocated_table_slot_bytes::<String>(
                self.exact_import_paths.capacity(),
            ))
            .saturating_add(
                self.exact_import_paths
                    .iter()
                    .map(String::capacity)
                    .sum::<usize>(),
            )
            .saturating_add(
                self.opaque_listing_omissions.len()
                    * std::mem::size_of::<(
                        PathBuf,
                        brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason,
                    )>(),
            )
            .saturating_add(
                self.opaque_listing_omissions
                    .iter()
                    .map(|(path, _)| path.capacity())
                    .sum::<usize>(),
            )
            .saturating_add(self.gaps.capacity() * std::mem::size_of::<GoWorkspacePathGap>())
            .saturating_add(
                self.gaps
                    .iter()
                    .map(|gap| match gap {
                        GoWorkspacePathGap::MissingPackageClause(file)
                        | GoWorkspacePathGap::PackageIdentityUnavailable(file) => {
                            file.allocated_heap_bytes()
                        }
                        GoWorkspacePathGap::Read(gap) => gap.detail.capacity(),
                        _ => 0,
                    })
                    .sum::<usize>(),
            ))
        .saturating_mul(2)
    }

    /// Complete path authority, excluding source positions and host mounts.
    /// The answer certifies the cached value, so it covers the stable
    /// completion as well as the index data: a changed gap set changes it.
    pub fn read_answer(&self) -> [u8; 32] {
        use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
        use brokk_bifrost_core::path_utils::{rel_path_string, workspace_relative_slash_path};
        let mut hash = CanonicalHasher::new(b"go-workspace-paths-v4");
        // The v4 layout keeps structural completeness as a leading byte and
        // lists only the read gaps at the end.
        let structurally_complete = self
            .gaps
            .iter()
            .all(|gap| matches!(gap, GoWorkspacePathGap::Read(_)));
        hash.value(&[u8::from(structurally_complete)]);
        for root in &self.module_roots {
            hash.value(root.import_path.as_bytes());
            hash.value(workspace_relative_slash_path(&root.workspace_dir).as_bytes());
        }
        hash.sequence("unnamed", &self.unnamed_module_roots, |hash, root| {
            hash.value(workspace_relative_slash_path(root).as_bytes())
        });
        hash.sequence("vendor", &self.vendor_roots, |hash, root| {
            hash.value(workspace_relative_slash_path(root).as_bytes())
        });
        if !self.historical_vendor_listings.is_empty() {
            let mut listings = self.historical_vendor_listings.iter().collect::<Vec<_>>();
            listings.sort_by_key(|(a, _)| *a);
            hash.sequence(
                "historical-vendor-listings",
                &listings,
                |hash, (dir, packages)| {
                    hash.value(workspace_relative_slash_path(dir).as_bytes());
                    if let Some(packages) = packages {
                        hash.value(b"readable");
                        let mut packages = packages.iter().collect::<Vec<_>>();
                        packages.sort();
                        hash.sequence("packages", &packages, |hash, package| {
                            hash.value(package.as_bytes())
                        });
                    } else {
                        hash.value(b"unavailable");
                    }
                },
            );
        }
        if !self.historical_manifest_directories.is_empty() {
            let mut directories = self
                .historical_manifest_directories
                .iter()
                .map(|path| workspace_relative_slash_path(path))
                .collect::<Vec<_>>();
            directories.sort();
            hash.sequence(
                "historical-manifest-directories",
                &directories,
                |hash, path| hash.value(path.as_bytes()),
            );
        }
        if !self.indeterminate_directories.is_empty() {
            let mut dirs = self
                .indeterminate_directories
                .iter()
                .map(|dir| workspace_relative_slash_path(dir))
                .collect::<Vec<_>>();
            dirs.sort();
            hash.sequence("indeterminate-directories", &dirs, |hash, dir| {
                hash.value(dir.as_bytes())
            });
        }
        if !self.indeterminate_multi_source_directories.is_empty() {
            let mut dirs = self
                .indeterminate_multi_source_directories
                .iter()
                .map(|dir| workspace_relative_slash_path(dir))
                .collect::<Vec<_>>();
            dirs.sort();
            hash.sequence(
                "indeterminate-multi-source-directories",
                &dirs,
                |hash, dir| hash.value(dir.as_bytes()),
            );
        }
        if self.multiple_source_directories {
            hash.value(b"multiple-source-directories");
        }
        if self.has_missing_revision_build_authority() {
            hash.value(b"missing-revision-build-authority");
        }
        if self
            .gaps
            .iter()
            .any(|gap| matches!(gap, GoWorkspacePathGap::HistoricalModuleMetadataUnavailable))
        {
            hash.value(b"historical-module-metadata-unavailable");
        }
        if self
            .gaps
            .iter()
            .any(|gap| matches!(gap, GoWorkspacePathGap::FileListing))
        {
            hash.value(b"file-listing-gap");
        }
        if self.has_unlisted_inputs() {
            hash.value(b"unlisted-inputs-gap");
        }
        if !self.listing_certified {
            hash.value(b"listing-uncertified");
        }
        if self.has_bounded_listing_omissions {
            hash.value(b"bounded-listing-omissions");
            if self.bounded_listing_certified {
                hash.value(b"bounded-listing-certified");
            }
        }
        if !self.opaque_listing_omissions.is_empty() {
            hash.sequence(
                "opaque-listing-omissions",
                &self.opaque_listing_omissions,
                |hash, (path, reason)| {
                    hash.value(path.as_os_str().as_encoded_bytes());
                    hash.value(format!("{reason:?}").as_bytes());
                },
            );
        }
        if !self.uncertain_import_directories.is_empty() {
            let mut dirs = self
                .uncertain_import_directories
                .iter()
                .map(|(dir, file)| (workspace_relative_slash_path(dir), rel_path_string(file)))
                .collect::<Vec<_>>();
            dirs.sort();
            hash.sequence(
                "uncertain-import-directories",
                &dirs,
                |hash, (dir, file)| {
                    hash.value(dir.as_bytes());
                    hash.value(file.as_bytes());
                },
            );
        }
        if !self.refused_import_directories.is_empty() {
            let mut dirs = self
                .refused_import_directories
                .iter()
                .map(|(dir, file)| (workspace_relative_slash_path(dir), rel_path_string(file)))
                .collect::<Vec<_>>();
            dirs.sort();
            hash.sequence("refused-import-directories", &dirs, |hash, (dir, file)| {
                hash.value(dir.as_bytes());
                hash.value(file.as_bytes());
            });
        }
        if !self.uncertain_clause_directories.is_empty() {
            let mut dirs = self
                .uncertain_clause_directories
                .iter()
                .map(|dir| workspace_relative_slash_path(dir))
                .collect::<Vec<_>>();
            dirs.sort();
            hash.sequence("uncertain-import-clauses", &dirs, |hash, dir| {
                hash.value(dir.as_bytes())
            });
        }
        if !self.historical_clause_representatives.is_empty() {
            let mut directories = self
                .historical_clause_representatives
                .iter()
                .collect::<Vec<_>>();
            directories.sort_by_key(|(left, _)| *left);
            hash.sequence(
                "historical-clause-representatives",
                &directories,
                |hash, (dir, files)| {
                    hash.value(workspace_relative_slash_path(dir).as_bytes());
                    hash.sequence("files", files, |hash, file| {
                        hash.value(rel_path_string(file).as_bytes())
                    });
                },
            );
        }
        let mut paths = self.exact_import_paths.iter().collect::<Vec<_>>();
        paths.sort();
        hash.sequence("packages", &paths, |hash, path| hash.value(path.as_bytes()));
        let mut representatives = self
            .representative_by_directory
            .iter()
            .map(|(dir, file)| (workspace_relative_slash_path(dir), rel_path_string(file)))
            .collect::<Vec<_>>();
        representatives.sort();
        hash.sequence("representatives", &representatives, |hash, (dir, file)| {
            hash.value(dir.as_bytes());
            hash.value(file.as_bytes());
        });
        let denied = self
            .gaps
            .iter()
            .filter_map(|gap| match gap {
                GoWorkspacePathGap::PackageIdentityUnavailable(file) => Some(file),
                _ => None,
            })
            .collect::<Vec<_>>();
        if !denied.is_empty() {
            hash.sequence("package-identity-unavailable", &denied, |hash, file| {
                hash.value(rel_path_string(file).as_bytes());
            });
        }
        let read_gaps = self
            .gaps
            .iter()
            .filter_map(|gap| match gap {
                GoWorkspacePathGap::Read(gap) => Some(gap),
                _ => None,
            })
            .collect::<Vec<_>>();
        hash.sequence("completion", &read_gaps, |hash, gap| gap.hash_into(hash));
        hash.finish()
    }

    /// `refused_sources` are the sources that source admission refused at the
    /// selected revision. They supply no `package` clause and no facts, but
    /// they are explained exclusions rather than missing inventory.
    /// `captured_read_gaps` runs once, after the last `declared_package` call,
    /// so it sees every read the build issued; it returns them sorted and
    /// deduplicated.
    pub fn build(
        project: &dyn Project,
        mut declared_package: impl FnMut(&ProjectFile) -> Option<String>,
        refused_sources: &HashSet<ProjectFile>,
        captured_read_gaps: impl FnOnce() -> Vec<GoReadGap>,
    ) -> Self {
        Self::build_batched(
            project,
            |files| {
                files
                    .iter()
                    .map(|file| (file.clone(), declared_package(file)))
                    .collect()
            },
            refused_sources,
            captured_read_gaps,
        )
    }

    /// Build the index with a single read of the selected clause set.
    pub fn build_batched(
        project: &dyn Project,
        mut declared_packages: impl FnMut(&[ProjectFile]) -> HashMap<ProjectFile, Option<String>>,
        refused_sources: &HashSet<ProjectFile>,
        captured_read_gaps: impl FnOnce() -> Vec<GoReadGap>,
    ) -> Self {
        let mut gaps = Vec::new();
        let listing = project.all_files_with_omissions();
        let mut omissions = GoWorkspaceListingOmissions::default();
        let mut listing_certified = false;
        let mut has_unlisted_inputs = false;
        let files = match &listing {
            Ok(listing) => {
                omissions = classify_go_workspace_listing_omissions(project.root(), listing);
                // Omission rows only name what the project knows it skipped.
                // Without the project's certificate that its rows are the
                // whole truth, an empty list proves nothing.
                listing_certified = project.configuration_listing_omissions_complete();
                has_unlisted_inputs =
                    !listing_certified || !omissions.opaque.is_empty() || omissions.has_bounded;
                if has_unlisted_inputs {
                    gaps.push(GoWorkspacePathGap::UnlistedInputs);
                }
                Arc::clone(listing.files())
            }
            Err(_) => {
                gaps.push(GoWorkspacePathGap::FileListing);
                Arc::default()
            }
        };
        let mut module_dir_cache = HashMap::default();
        let mut probes = HashMap::default();
        let metadata_files = go_metadata_files_for_selected_sources(
            project,
            &files,
            &mut module_dir_cache,
            &mut probes,
        );
        let historical_manifest_directories = if matches!(
            project.build_authority(),
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
        ) {
            metadata_files
                .iter()
                .filter(|file| {
                    file.rel_path()
                        .file_name()
                        .is_some_and(|name| name == "go.mod")
                })
                .map(ProjectFile::parent)
                .collect()
        } else {
            HashSet::default()
        };
        let (module_roots, unnamed_module_roots, module_roots_complete) =
            go_module_roots_from_files(project, &metadata_files, &mut probes);
        if !module_roots_complete {
            gaps.push(GoWorkspacePathGap::ModuleRoots);
        }
        if matches!(
            project.build_authority(),
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
        ) && metadata_files.iter().any(|file| {
            file.rel_path()
                .file_name()
                .is_some_and(|name| name == "go.mod")
                && matches!(
                    probes.get(file.rel_path()),
                    Some(GoMetadataProbe::Unavailable | GoMetadataProbe::Absent)
                )
        }) {
            gaps.push(GoWorkspacePathGap::HistoricalModuleMetadataUnavailable);
        }
        let mut vendor_roots = metadata_files
            .iter()
            .filter_map(|file| go_vendor_root(file.rel_path()).map(Path::to_path_buf))
            .collect::<Vec<_>>();
        vendor_roots.sort();
        let mut historical_vendor_listings = HashMap::default();
        if matches!(
            project.build_authority(),
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
        ) {
            for file in &metadata_files {
                let Some(root) = go_vendor_root(file.rel_path()) else {
                    continue;
                };
                let packages = match probe_go_metadata(project, file.rel_path(), &mut probes) {
                    GoMetadataProbe::VendorFile(source) => {
                        let document = crate::build_files::parse_vendor_modules(
                            source,
                            &crate::build_files::BuildFileLimits::default(),
                            || false,
                        );
                        document.complete().then(|| {
                            document
                                .modules
                                .into_iter()
                                .flat_map(|module| {
                                    module.packages.into_iter().map(|package| package.value)
                                })
                                .collect()
                        })
                    }
                    _ => None,
                };
                historical_vendor_listings.insert(root.to_path_buf(), packages);
            }
        }
        let mut go_files = files
            .iter()
            .filter(|file| {
                file.rel_path()
                    .extension()
                    .is_some_and(|extension| extension == "go")
            })
            .cloned()
            .collect::<Vec<_>>();
        go_files.sort();
        let multiple_source_directories = go_files
            .first()
            .is_some_and(|first| go_files.iter().any(|file| file.parent() != first.parent()));
        if matches!(
            project.build_authority(),
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
        ) {
            gaps.push(GoWorkspacePathGap::BuildAuthorityUnavailable);
        }
        let mut indeterminate_directories = HashSet::default();
        go_files.retain(|file| {
            let lookup = nearest_go_module_entry_in_project_cached(
                project,
                file,
                &mut module_dir_cache,
                &mut probes,
            );
            if matches!(lookup, GoModuleLookup::Indeterminate) {
                indeterminate_directories.insert(file.parent());
                return true;
            }
            let available = !matches!(lookup, GoModuleLookup::Invalid);
            if is_under_unnamed_module(file, &unnamed_module_roots, &module_roots) {
                // A readable unnamed manifest excludes its subtree. A failed
                // contained probe below it still leaves package coverage open.
                if available {
                    return false;
                }
            } else if available {
                return true;
            }
            gaps.push(GoWorkspacePathGap::PackageIdentityUnavailable(file.clone()));
            false
        });
        let mut seen_indeterminate_directories = HashSet::default();
        let mut indeterminate_multi_source_directories = HashSet::default();
        if !indeterminate_directories.is_empty() {
            for file in &go_files {
                let directory = file.parent();
                if indeterminate_directories.contains(&directory)
                    && !seen_indeterminate_directories.insert(directory.clone())
                {
                    indeterminate_multi_source_directories.insert(directory);
                }
            }
        }
        // Read each clause once; external test packages cannot make an
        // importable directory or shadow an ancestor vendor package. An
        // unavailable clause stays eligible so uncertainty is not hidden.
        let mut loaded_clauses = declared_packages(&go_files);
        let package_clauses: HashMap<_, _> = go_files
            .iter()
            .map(|file| {
                (
                    file.clone(),
                    loaded_clauses
                        .remove(file)
                        .flatten()
                        .filter(|package| !package.is_empty()),
                )
            })
            .collect();
        let historical = matches!(
            project.build_authority(),
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
        );
        let ordinary_clauses: HashSet<_> = go_files
            .iter()
            .filter(|file| !historical || !refused_sources.contains(*file))
            .filter_map(|file| {
                let package = package_clauses.get(file).and_then(Option::as_deref)?;
                (source_inventory_role(file, package) == "go")
                    .then(|| (file.parent(), package.to_owned()))
            })
            .collect();
        let ordinary_directories: HashSet<_> = ordinary_clauses
            .iter()
            .map(|(dir, _)| dir.clone())
            .collect();
        let mut uncertain_import_directories = HashMap::default();
        let mut refused_import_directories = HashMap::default();
        if historical {
            for file in &go_files {
                if refused_sources.contains(file) {
                    if !is_go_test_file(file) {
                        refused_import_directories
                            .entry(file.parent())
                            .or_insert_with(|| file.clone());
                    }
                    continue;
                }
                if ordinary_directories.contains(&file.parent()) {
                    continue;
                }
                if is_go_test_file(file) {
                    uncertain_import_directories
                        .entry(file.parent())
                        .or_insert_with(|| file.clone());
                }
            }
        }
        let mut representative_by_directory: HashMap<PathBuf, ProjectFile> = HashMap::default();
        let mut uncertain_clause_directories = HashSet::default();
        if historical {
            for file in &go_files {
                if refused_sources.contains(file) {
                    continue;
                }
                if let Some(package) = package_clauses.get(file).and_then(Option::as_deref)
                    && ordinary_directories.contains(&file.parent())
                    && historical_test_role_uncertain(
                        file,
                        package,
                        ordinary_clauses.contains(&(file.parent(), package.to_owned())),
                        package.strip_suffix("_test").is_some_and(|base| {
                            ordinary_clauses.contains(&(file.parent(), base.to_owned()))
                        }),
                    )
                {
                    uncertain_clause_directories.insert(file.parent());
                }
            }
        }
        let mut representatives_by_clause: HashMap<PathBuf, HashMap<String, ProjectFile>> =
            HashMap::default();
        for file in go_files.iter().filter(|file| {
            !refused_sources.contains(*file)
                && package_clauses
                    .get(*file)
                    .and_then(Option::as_deref)
                    .is_none_or(|package| {
                        let ordinary_same_clause =
                            ordinary_clauses.contains(&(file.parent(), package.to_owned()));
                        let uncertain_test = historical
                            && historical_test_role_uncertain(
                                file,
                                package,
                                ordinary_same_clause,
                                package.strip_suffix("_test").is_some_and(|base| {
                                    ordinary_clauses.contains(&(file.parent(), base.to_owned()))
                                }),
                            );
                        !uncertain_test
                            && !is_external_test_import(file, package, ordinary_same_clause)
                    })
        }) {
            if historical {
                let directory = file.parent();
                match package_clauses.get(file).and_then(Option::as_ref) {
                    Some(clause) => {
                        representatives_by_clause
                            .entry(directory)
                            .or_default()
                            .entry(clause.clone())
                            .and_modify(|representative| {
                                if is_go_test_file(representative) && !is_go_test_file(file) {
                                    *representative = file.clone();
                                }
                            })
                            .or_insert_with(|| file.clone());
                    }
                    None => {
                        uncertain_clause_directories.insert(directory);
                    }
                }
            }
            representative_by_directory
                .entry(file.parent())
                .and_modify(|representative| {
                    let rank = |candidate: &ProjectFile| {
                        (
                            package_clauses.get(candidate).is_some_and(Option::is_some),
                            !is_go_test_file(candidate),
                        )
                    };
                    if rank(file) > rank(representative) {
                        *representative = file.clone();
                    }
                })
                .or_insert_with(|| file.clone());
        }
        let historical_clause_representatives = representatives_by_clause
            .into_iter()
            .filter_map(|(dir, clauses)| {
                if clauses.len() < 2 {
                    return None;
                }
                uncertain_clause_directories.insert(dir.clone());
                let mut files: Vec<_> = clauses.into_values().collect();
                files.sort();
                Some((dir, files))
            })
            .collect();
        let mut index = Self {
            module_roots,
            unnamed_module_roots,
            vendor_roots,
            historical_vendor_listings,
            historical_manifest_directories,
            indeterminate_multi_source_directories,
            indeterminate_directories,
            representative_by_directory,
            historical_clause_representatives,
            uncertain_import_directories,
            refused_import_directories,
            uncertain_clause_directories,
            multiple_source_directories,
            exact_import_paths: HashSet::default(),
            gaps: Vec::new(),
            opaque_listing_omissions: omissions.opaque.into_boxed_slice(),
            has_bounded_listing_omissions: omissions.has_bounded,
            bounded_listing_certified: listing_certified && omissions.bounded_certified,
            listing_certified,
            has_unlisted_inputs,
        };
        let mut exact_import_paths = HashSet::default();
        for file in &go_files {
            let Some(declared_package) = package_clauses.get(file).and_then(Option::as_deref)
            else {
                // A refused non-test source in a named module still proves
                // its directory's importable package; a refused test file
                // adds no importable package. Elsewhere the identity needs
                // the clause, so absence stays unproven.
                match refused_sources
                    .contains(file)
                    .then(|| index.module_import_path(file))
                    .flatten()
                {
                    Some(package) => {
                        if !is_go_test_file(file) {
                            exact_import_paths.insert(package);
                        }
                    }
                    None => gaps.push(GoWorkspacePathGap::MissingPackageClause(file.clone())),
                }
                continue;
            };
            let canonical = index.canonical_package_name(file, declared_package);
            let canonical_fq = go_package_fq(&canonical);
            if let Some(alias) = go_vendor_package_alias(file, &canonical_fq) {
                exact_import_paths.insert(alias.display(segment_interner()));
            }
            exact_import_paths.insert(canonical);
        }
        index.exact_import_paths = exact_import_paths;
        let read_gaps = captured_read_gaps();
        assert!(
            read_gaps.is_sorted() && read_gaps.windows(2).all(|pair| pair[0] != pair[1]),
            "read gaps must be sorted and deduplicated: {read_gaps:?}"
        );
        gaps.extend(read_gaps.into_iter().map(GoWorkspacePathGap::Read));
        index.gaps = gaps;
        index
    }

    /// Whether every input needed to enumerate exact workspace import paths
    /// was available: the whole-workspace file listing succeeded, every listed
    /// `go.mod` was readable and lexically valid, each named module's decoded
    /// path satisfies Go's module-path element restrictions, and every Go file
    /// inside a named module supplied a nonempty parsed `package` clause or
    /// was refused by source admission, and no read issued while building was
    /// incomplete.
    /// A manifest without a module directive excludes its files from the
    /// package inventory. Other go.mod directives are not semantically
    /// validated. When this is false,
    /// positive lookup evidence remains usable, but a missing package is not
    /// proof that the package is absent.
    pub const fn is_complete(&self) -> bool {
        self.gaps.is_empty()
    }

    /// Whether the only gaps are bounded-tree omissions the caller can still
    /// prove absent through the bounded listing resolver, with no live opaque
    /// omission and no structural gap.
    pub fn only_bounded_unlisted_gaps(&self) -> bool {
        self.bounded_listing_certified
            && self.opaque_listing_omissions.is_empty()
            && !self
                .gaps
                .iter()
                .any(|gap| !matches!(gap, GoWorkspacePathGap::UnlistedInputs))
    }

    /// Whether the whole-workspace listing succeeded but an omission may hide
    /// Go sources or module metadata.
    pub const fn has_unlisted_inputs(&self) -> bool {
        self.has_unlisted_inputs
    }

    /// Whether the project certified that its listing omissions name every
    /// input the listing skipped. Without it, an omitted input may be unnamed
    /// even when some omissions are known.
    pub const fn listing_omissions_certified(&self) -> bool {
        self.listing_certified
    }

    pub fn opaque_listing_omissions(
        &self,
    ) -> &[(
        PathBuf,
        brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason,
    )] {
        &self.opaque_listing_omissions
    }

    pub fn has_bounded_listing_omissions(&self) -> bool {
        self.has_bounded_listing_omissions
    }

    /// Inventory authority for a usage graph that reports these source
    /// exclusions by name. Resolution, hierarchy and reverse imports keep
    /// `is_complete`: an excluded source can still hold a declaration that
    /// shadows a selected target, an implementation, or a reference.
    ///
    /// Listing omissions that may hide inputs ([`GoWorkspacePathGap::UnlistedInputs`])
    /// do not fail this check, which only gates package identity: that
    /// identity comes from ancestor `go.mod` probes and not from the listing,
    /// so native projection can run for listed and selected callers. The
    /// projection itself (`build_go_native_workspace_graph_for_files`) reads
    /// [`Self::has_unlisted_inputs`] and reports an incomplete graph with open
    /// inbound names. A failed listing ([`GoWorkspacePathGap::FileListing`])
    /// still fails this check.
    pub fn is_complete_excluding_sources(&self, excluded: &HashSet<ProjectFile>) -> bool {
        self.gaps.iter().all(|gap| match gap {
            GoWorkspacePathGap::UnlistedInputs => true,
            GoWorkspacePathGap::Read(gap) if gap.kind == GoReadGapKind::StructureUnavailable => {
                excluded
                    .iter()
                    .any(|file| brokk_bifrost_core::path_utils::rel_path_string(file) == gap.detail)
            }
            _ => false,
        })
    }

    fn unavailable_package_files(&self) -> impl Iterator<Item = &ProjectFile> {
        self.gaps.iter().filter_map(|gap| match gap {
            GoWorkspacePathGap::PackageIdentityUnavailable(file) => Some(file),
            _ => None,
        })
    }

    fn module_import_may_include(&self, file: &ProjectFile, import_path: &str) -> bool {
        let directory = file.parent();
        self.module_roots.iter().any(|module| {
            module_relative_import(&module.import_path, import_path)
                .is_some_and(|rel| directory == module.workspace_dir.join(rel))
        }) || (self.module_roots.is_empty() && directory == Path::new(import_path))
            || !self.exact_package_exists(import_path)
    }

    /// Vendor searches in a historical view cannot cross any selected
    /// enclosing manifest, including one above the caller's directory.
    fn vendor_search_ancestors<'a>(
        &'a self,
        source_directory: &'a Path,
    ) -> impl Iterator<Item = &'a Path> + 'a {
        let boundary = self
            .has_missing_revision_build_authority()
            .then(|| {
                source_directory
                    .ancestors()
                    .find(|dir| self.historical_manifest_directories.contains(*dir))
            })
            .flatten();
        source_directory
            .ancestors()
            .take_while(move |dir| boundary.is_none_or(|root| dir.starts_with(root)))
    }

    fn vendor_search_directories<'a>(
        &'a self,
        source_directory: &'a Path,
        import_path: &'a str,
    ) -> impl Iterator<Item = (PathBuf, PathBuf)> + 'a {
        self.vendor_search_ancestors(source_directory)
            .map(move |parent| {
                let root = parent.join("vendor");
                let directory = root.join(import_path);
                (root, directory)
            })
    }

    fn import_directory_evidence(&self, directory: &Path) -> GoImportDirectoryEvidence<'_> {
        GoImportDirectoryEvidence {
            representative: self.representative_by_directory.get(directory),
            uncertain_test: self.uncertain_import_directories.contains_key(directory),
            refused: self.refused_import_directories.contains_key(directory),
            unavailable: self
                .unavailable_package_files()
                .any(|file| file.parent().as_path() == directory),
        }
    }

    fn import_directory_route(&self, directory: PathBuf) -> Option<GoImportRoute<'_>> {
        let evidence = self.import_directory_evidence(&directory);
        if evidence.uncertain_test
            || evidence.unavailable
            || (evidence.refused && evidence.representative.is_none())
        {
            return Some(GoImportRoute::UnavailableDirectory(directory));
        }
        evidence
            .representative
            .map(|file| GoImportRoute::Directory(Some(file)))
    }

    fn import_route(&self, source: &ProjectFile, import_path: &str) -> GoImportRoute<'_> {
        if import_path.is_empty() {
            return GoImportRoute::Directory(None);
        }
        // Complete module-mode inventories did not route parent-relative
        // spellings. Preserve that boundary while historical subsets use the
        // normalized directory route and report its uncertainty.
        if !self.has_missing_revision_build_authority()
            && Path::new(import_path)
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
            && self
                .module_roots
                .iter()
                .any(|module| source.parent().starts_with(&module.workspace_dir))
        {
            return GoImportRoute::Directory(None);
        }
        if let Some(relative) = go_relative_import_directory(source, import_path) {
            return match relative {
                Some(directory) if go_relative_internal_import_allowed(source, &directory) => self
                    .import_directory_route(directory)
                    .unwrap_or(GoImportRoute::Directory(None)),
                Some(_) => GoImportRoute::Directory(None),
                None => GoImportRoute::OutsideWorkspace,
            };
        }

        // The first vendor directory with a package or a refusal shadows
        // ancestor vendor copies and workspace modules.
        let source_directory = source.parent();
        self.vendor_search_directories(&source_directory, import_path)
            .find_map(|(_, directory)| self.import_directory_route(directory))
            .unwrap_or(GoImportRoute::Modules)
    }

    fn uncertain_module_import_targets<'a>(
        &'a self,
        import_path: &'a str,
    ) -> impl Iterator<Item = &'a ProjectFile> + 'a {
        self.module_roots.iter().filter_map(move |module| {
            let relative = module_relative_import(&module.import_path, import_path)?;
            let file = self
                .uncertain_import_directories
                .get(&module.workspace_dir.join(relative))?;
            (self.indeterminate_directories.contains(&file.parent())
                || self.module_import_path(file).as_deref() == Some(import_path))
            .then_some(file)
        })
    }

    fn refused_module_import_targets<'a>(
        &'a self,
        import_path: &'a str,
    ) -> impl Iterator<Item = &'a ProjectFile> + 'a {
        self.module_roots.iter().filter_map(move |module| {
            let relative = module_relative_import(&module.import_path, import_path)?;
            let file = self
                .refused_import_directories
                .get(&module.workspace_dir.join(relative))?;
            (self.indeterminate_directories.contains(&file.parent())
                || self.module_import_path(file).as_deref() == Some(import_path))
            .then_some(file)
        })
    }

    /// A selected nearer listing can name an omitted package even without a
    /// selected Go file in its directory. Stop at an established directory or
    /// at a selected enclosing module root; farther vendor trees cannot win.
    fn historical_vendor_listing_may_precede(
        &self,
        source: &ProjectFile,
        import_path: &str,
        routed_directory: Option<&Path>,
    ) -> bool {
        let source_directory = source.parent();
        for (root, directory) in self.vendor_search_directories(&source_directory, import_path) {
            if routed_directory.is_some_and(|routed| routed == directory.as_path()) {
                break;
            }
            if self
                .historical_vendor_listings
                .get(&root)
                .is_some_and(|packages| {
                    packages
                        .as_ref()
                        .is_none_or(|packages| packages.contains(import_path))
                })
            {
                return true;
            }
        }
        false
    }

    /// Absence from a selected source subset is not vendor exclusion. A
    /// named caller-owned module and its readable listing can establish that
    /// this import is not provided by that module's vendor tree.
    fn historical_vendor_excluded(&self, source: &ProjectFile, import_path: &str) -> bool {
        let source_directory = source.parent();
        if !self
            .module_roots
            .iter()
            .any(|module| module.workspace_dir == source_directory)
        {
            return false;
        }
        self.vendor_search_directories(&source_directory, import_path)
            .next()
            .is_some_and(|(root, _)| matches!(self.historical_vendor_listings.get(&root), Some(Some(packages)) if !packages.contains(import_path)))
    }

    /// A denied target can shadow the usual route, or name an import path
    /// that no readable module in the index supplies.
    pub fn unavailable_import_targets<'a>(
        &'a self,
        source: &ProjectFile,
        import_path: &'a str,
    ) -> impl Iterator<Item = &'a ProjectFile> + 'a {
        let import_path = import_path.trim().trim_matches('/');
        let route = self.import_route(source, import_path);
        let uncertain = match &route {
            GoImportRoute::UnavailableDirectory(directory) => {
                self.uncertain_import_directories.get(directory)
            }
            _ => None,
        };
        let refused = match &route {
            GoImportRoute::UnavailableDirectory(directory) => {
                self.refused_import_directories.get(directory)
            }
            GoImportRoute::Directory(Some(file)) => {
                self.refused_import_directories.get(&file.parent())
            }
            _ => None,
        };
        let module_route = matches!(&route, GoImportRoute::Modules);
        let module_uncertain = self
            .uncertain_module_import_targets(import_path)
            .filter(move |_| module_route);
        self.unavailable_package_files()
            .filter(move |file| match &route {
                GoImportRoute::Directory(_) | GoImportRoute::OutsideWorkspace => false,
                GoImportRoute::UnavailableDirectory(directory) => file.parent() == *directory,
                GoImportRoute::Modules => self.module_import_may_include(file, import_path),
            })
            .chain(uncertain)
            .chain(module_uncertain)
            .chain(refused)
            .chain(
                self.refused_module_import_targets(import_path)
                    .filter(move |_| module_route),
            )
    }

    /// Add only established module candidates; a directory fallback cannot
    /// certify a module namespace. Used both for module routes and when a
    /// selected vendor route has not established precedence.
    fn append_historical_module_candidates(
        &self,
        result: &mut HistoricalGoImportRoute,
        source: &ProjectFile,
        import_path: &str,
    ) {
        result.module_route = true;
        let mut modules = self.module_route_files(import_path);
        modules.retain(|file| {
            !self
                .uncertain_import_directories
                .contains_key(&file.parent())
                && !self.indeterminate_directories.contains(&file.parent())
        });
        result.ambiguous |= modules.len() > 1;
        result.uncertain |= modules.is_empty()
            || self
                .gaps
                .iter()
                .any(|gap| matches!(gap, GoWorkspacePathGap::HistoricalModuleMetadataUnavailable));
        result.representatives.extend(modules);
        result
            .unavailable
            .extend(self.uncertain_module_import_targets(import_path).cloned());
        result
            .unavailable
            .extend(self.refused_module_import_targets(import_path).cloned());
        result.unavailable.extend(
            self.unavailable_package_files()
                .filter(|file| self.module_import_may_include(file, import_path))
                .cloned(),
        );
        let own = source.parent();
        result.uncertain |= self.indeterminate_directories.len()
            > usize::from(self.indeterminate_directories.contains(&own))
            || (self.indeterminate_directories.contains(&own)
                && (self.indeterminate_multi_source_directories.contains(&own)
                    || self
                        .representative_by_directory
                        .get(&own)
                        .is_some_and(|file| file != source)));
    }

    /// Retain observed farther vendor candidates only when nearer vendor
    /// precedence is unresolved; this is not a complete vendor inventory.
    fn append_historical_farther_vendor_candidates(
        &self,
        result: &mut HistoricalGoImportRoute,
        source: &ProjectFile,
        import_path: &str,
        selected_directory: &Path,
    ) -> bool {
        let source_directory = source.parent();
        let mut seen_selected = false;
        if self
            .import_directory_evidence(selected_directory)
            .is_barrier()
        {
            return false;
        }
        for (_, directory) in self.vendor_search_directories(&source_directory, import_path) {
            if directory.as_path() == selected_directory {
                seen_selected = true;
                continue;
            }
            if !seen_selected {
                continue;
            }
            let evidence = self.import_directory_evidence(&directory);
            if !evidence.uncertain_test {
                result
                    .representatives
                    .extend(evidence.representative.cloned());
            }
            result
                .unavailable
                .extend(self.uncertain_import_directories.get(&directory).cloned());
            result
                .unavailable
                .extend(self.refused_import_directories.get(&directory).cloned());
            if evidence.unavailable {
                result.unavailable.extend(
                    self.unavailable_package_files()
                        .filter(|file| file.parent() == directory)
                        .cloned(),
                );
            }
            if evidence.is_barrier() {
                return false;
            }
        }
        true
    }

    /// Classify one historical import once, retaining established targets even
    /// when other selected inputs leave the answer incomplete.
    pub fn historical_import_route(
        &self,
        source: &ProjectFile,
        import_path: &str,
    ) -> Option<HistoricalGoImportRoute> {
        if !self.has_missing_revision_build_authority() {
            return None;
        }
        let mut result = HistoricalGoImportRoute {
            representatives: Vec::new(),
            uncertain: false,
            ambiguous: false,
            vendor_unconfirmed: false,
            relative_unconfirmed: false,
            refusal: None,
            unavailable: Vec::new(),
            module_route: false,
            import_path: import_path.to_owned(),
        };
        if self.is_outside_selected_modules(source)
            || self.unavailable_package_files().any(|file| file == source)
        {
            result.uncertain = true;
            result.refusal = Some(HistoricalGoImportRefusal::SourceUnavailable);
            return Some(result);
        }
        let relative = go_relative_import_directory(source, import_path);
        if relative.is_some() && self.historical_has_selected_module_manifest(source) {
            result.uncertain = true;
            result.refusal = Some(HistoricalGoImportRefusal::RelativeInModuleMode);
            return Some(result);
        }
        if let Some(Some(directory)) = &relative
            && !go_relative_internal_import_allowed(source, directory)
        {
            result.uncertain = true;
            result.refusal = Some(HistoricalGoImportRefusal::InternalVisibility);
            return Some(result);
        }
        let import_path = import_path.trim().trim_matches('/');
        match self.import_route(source, import_path) {
            GoImportRoute::OutsideWorkspace => {
                result.uncertain = true;
                result.refusal = Some(HistoricalGoImportRefusal::OutsideWorkspace);
            }
            GoImportRoute::Directory(representative) => {
                if relative.is_some() {
                    result.relative_unconfirmed = true;
                    result.uncertain = true;
                }
                result.representatives.extend(representative.cloned());
                if let Some(file) = representative {
                    if relative.is_none() {
                        // A selected named manifest at the caller's directory
                        // must establish the vendor root, and the listing must
                        // confirm the package. Otherwise this is only a candidate.
                        let source_directory = source.parent();
                        result.vendor_unconfirmed = self
                            .vendor_search_directories(&source_directory, import_path)
                            .any(|(root, directory)| {
                                let parent = root.parent().unwrap_or(Path::new(""));
                                file.parent() == directory
                                    && (parent != source_directory.as_path()
                                        || !self
                                            .module_roots
                                            .iter()
                                            .any(|module| module.workspace_dir.as_path() == parent)
                                        || self.historical_vendor_listings.get(&root).is_none_or(
                                            |packages| {
                                                packages.as_ref().is_none_or(|packages| {
                                                    !packages.contains(import_path)
                                                })
                                            },
                                        ))
                            });
                        result.vendor_unconfirmed |= self.historical_vendor_listing_may_precede(
                            source,
                            import_path,
                            Some(&file.parent()),
                        );
                        if result.vendor_unconfirmed
                            && self.append_historical_farther_vendor_candidates(
                                &mut result,
                                source,
                                import_path,
                                &file.parent(),
                            )
                        {
                            self.append_historical_module_candidates(
                                &mut result,
                                source,
                                import_path,
                            );
                        }
                    }
                    result
                        .unavailable
                        .extend(self.refused_import_directories.get(&file.parent()).cloned());
                }
            }
            GoImportRoute::UnavailableDirectory(directory) => {
                result.uncertain = true;
                result
                    .unavailable
                    .extend(self.uncertain_import_directories.get(&directory).cloned());
                result
                    .unavailable
                    .extend(self.refused_import_directories.get(&directory).cloned());
                result.unavailable.extend(
                    self.unavailable_package_files()
                        .filter(|file| file.parent() == directory)
                        .cloned(),
                );
            }
            GoImportRoute::Modules => {
                result.vendor_unconfirmed =
                    self.historical_vendor_listing_may_precede(source, import_path, None);
                self.append_historical_module_candidates(&mut result, source, import_path);
                let own_directory = source.parent();
                let own_local = result
                    .representatives
                    .iter()
                    .any(|file| file.parent() == own_directory)
                    && self.module_roots.iter().any(|module| {
                        module.workspace_dir == own_directory && module.import_path == import_path
                    });
                if !own_local && !self.historical_vendor_excluded(source, import_path) {
                    result.vendor_unconfirmed = true;
                }
            }
        }
        result.unavailable.sort();
        result.unavailable.dedup();
        result.uncertain |= result.ambiguous
            || result.vendor_unconfirmed
            || self.representative_by_directory.is_empty()
            || self
                .gaps
                .iter()
                .any(|gap| matches!(gap, GoWorkspacePathGap::FileListing))
            || self.has_unlisted_inputs()
            || !result.unavailable.is_empty()
            || result
                .representatives
                .iter()
                .any(|file| self.uncertain_clause_directories.contains(&file.parent()));
        result.representatives = result
            .representatives
            .into_iter()
            .flat_map(|file| {
                self.historical_clause_representatives
                    .get(&file.parent())
                    .cloned()
                    .unwrap_or_else(|| vec![file])
            })
            .collect();
        let mut seen = HashSet::default();
        result
            .representatives
            .retain(|file| seen.insert(file.clone()));
        Some(result)
    }

    pub fn import_files(&self, source_file: &ProjectFile, import_path: &str) -> Vec<ProjectFile> {
        if self.is_outside_selected_modules(source_file) {
            return Vec::new();
        }
        let import_path = import_path.trim().trim_matches('/');
        match self.import_route(source_file, import_path) {
            GoImportRoute::Directory(representative) => {
                return representative.cloned().into_iter().collect();
            }
            GoImportRoute::UnavailableDirectory(_) | GoImportRoute::OutsideWorkspace => {
                return Vec::new();
            }
            GoImportRoute::Modules => {}
        }
        if self
            .unavailable_package_files()
            .any(|file| self.module_import_may_include(file, import_path))
        {
            return Vec::new();
        }

        self.module_route_files(import_path)
    }

    fn module_route_files(&self, import_path: &str) -> Vec<ProjectFile> {
        let mut module_files = self
            .module_roots
            .iter()
            .filter_map(|module| {
                let relative = module_relative_import(&module.import_path, import_path)?;
                self.representative_by_directory
                    .get(&module.workspace_dir.join(relative))
                    .filter(|file| {
                        !self.indeterminate_directories.contains(&file.parent())
                            && self.module_import_path(file).as_deref() == Some(import_path)
                    })
                    .cloned()
            })
            .collect::<Vec<_>>();
        module_files.sort();
        module_files.dedup();
        if !module_files.is_empty() {
            return module_files;
        }

        (self.module_roots.is_empty()
            || self
                .indeterminate_directories
                .contains(Path::new(import_path)))
        .then(|| {
            self.representative_by_directory
                .get(Path::new(import_path))
                .cloned()
        })
        .flatten()
        .into_iter()
        .collect()
    }

    pub(crate) fn historical_directory_is_indeterminate(&self, directory: &Path) -> bool {
        self.indeterminate_directories.contains(directory)
    }

    pub(crate) fn historical_directory_has_clause_variants(&self, directory: &Path) -> bool {
        self.historical_clause_representatives
            .contains_key(directory)
    }

    /// Whether this inventory lacks the historical revision's build metadata.
    pub fn has_missing_revision_build_authority(&self) -> bool {
        self.gaps
            .iter()
            .any(|gap| matches!(gap, GoWorkspacePathGap::BuildAuthorityUnavailable))
    }

    /// Whether the selected historical metadata contains a module manifest
    /// above this source, regardless of whether its contents are valid.
    pub fn historical_has_selected_module_manifest(&self, file: &ProjectFile) -> bool {
        file.parent()
            .ancestors()
            .any(|dir| self.historical_manifest_directories.contains(dir))
    }

    pub fn exact_package_exists(&self, import_path: &str) -> bool {
        self.exact_import_paths
            .contains(import_path.trim_matches('/'))
    }

    /// Canonical package identity using the module roots already indexed for
    /// this workspace. Unlike [`canonical_go_package_name`], this performs no
    /// ancestor filesystem walk and no repeated `go.mod` reads.
    pub fn canonical_package_name(&self, file: &ProjectFile, declared_package: &str) -> String {
        if self.is_outside_selected_modules(file) {
            return no_module_base(file, declared_package);
        }
        let (declared_base, is_external_test) = declared_package_parts(file, declared_package);
        let base = self
            .module_import_path(file)
            .unwrap_or_else(|| no_module_base(file, declared_base));
        external_test_package_name(base, is_external_test)
    }

    /// The import path of the file's directory under its nearest named
    /// module or vendor tree, which needs no `package` clause. This answers
    /// as [`canonical_go_package_name`]'s ancestor walk does: the deepest
    /// `go.mod`, or vendor tree strictly above the directory, wins.
    fn module_import_path(&self, file: &ProjectFile) -> Option<String> {
        if self.indeterminate_directories.contains(&file.parent()) {
            return None;
        }
        if self.is_outside_selected_modules(file) {
            return None;
        }
        let file_dir = file.parent();
        let module = self
            .module_roots
            .iter()
            .filter(|module| file_dir.starts_with(&module.workspace_dir))
            .max_by_key(|module| module.workspace_dir.components().count());
        let vendor = self
            .vendor_roots
            .iter()
            .filter(|root| file_dir != **root && file_dir.starts_with(root))
            .max_by_key(|root| root.components().count());
        let (root, module_path) = match (module, vendor) {
            (Some(module), Some(vendor))
                if module.workspace_dir.components().count() >= vendor.components().count() =>
            {
                (&module.workspace_dir, module.import_path.as_str())
            }
            (_, Some(vendor)) => (vendor, ""),
            (Some(module), None) => (&module.workspace_dir, module.import_path.as_str()),
            (None, None) => return None,
        };
        let relative = file_dir.strip_prefix(root).ok()?;
        Some(join_import_path(
            module_path,
            &relative.to_string_lossy().replace('\\', "/"),
        ))
    }

    /// Whether two source files belong to the same nearest Go module. When
    /// neither file is under an indexed module, the workspace root is the
    /// module-local boundary; a file inside a module never joins that fallback.
    pub fn same_module(&self, left: &ProjectFile, right: &ProjectFile) -> Option<bool> {
        if left.root() != right.root() {
            return Some(false);
        }
        if left.parent() == right.parent() {
            return Some(true);
        }
        if self.indeterminate_directories.contains(&left.parent())
            || self.indeterminate_directories.contains(&right.parent())
        {
            return None;
        }
        let nearest_module = |file: &ProjectFile| {
            let named = self
                .module_roots
                .iter()
                .filter(|module| file.parent().starts_with(&module.workspace_dir))
                .max_by_key(|module| module.workspace_dir.components().count());
            let unnamed = self
                .unnamed_module_roots
                .iter()
                .filter(|directory| file.parent().starts_with(directory.as_path()))
                .max_by_key(|directory| directory.components().count());
            match (named, unnamed) {
                (Some(named), Some(unnamed))
                    if unnamed.components().count() >= named.workspace_dir.components().count() =>
                {
                    Some((false, unnamed.as_path()))
                }
                (Some(named), _) => Some((true, named.workspace_dir.as_path())),
                (None, Some(unnamed)) => Some((false, unnamed.as_path())),
                (None, None) => None,
            }
        };
        Some(match (nearest_module(left), nearest_module(right)) {
            (Some(left), Some(right)) => left == right,
            (None, None) => left.root() == right.root(),
            _ => false,
        })
    }

    /// Whether any selected source could have an unknown module relationship
    /// to this declaration, even when no hierarchy edge was found for it.
    pub fn has_unknown_module_relation(&self, file: &ProjectFile) -> bool {
        let dir = file.parent();
        self.indeterminate_directories
            .iter()
            .any(|other| *other != dir)
            || (self.indeterminate_directories.contains(&dir)
                && (self.multiple_source_directories
                    || self
                        .unavailable_package_files()
                        .any(|other| other.parent() != dir)))
    }

    /// Whether a Go file falls under a nearer unnamed module boundary and is
    /// therefore outside every import-path-bearing module in this workspace.
    pub fn is_outside_selected_modules(&self, file: &ProjectFile) -> bool {
        self.unnamed_module_root(file).is_some()
    }

    /// The nearest unnamed module boundary containing this file, if any.
    pub fn unnamed_module_root(&self, file: &ProjectFile) -> Option<&Path> {
        if self.indeterminate_directories.contains(&file.parent()) {
            return None;
        }
        nearest_unnamed_module_root(file, &self.unnamed_module_roots, &self.module_roots)
    }
}

fn is_under_unnamed_module(
    file: &ProjectFile,
    unnamed_roots: &[PathBuf],
    named_roots: &[GoModuleRoot],
) -> bool {
    nearest_unnamed_module_root(file, unnamed_roots, named_roots).is_some()
}

fn nearest_unnamed_module_root<'a>(
    file: &ProjectFile,
    unnamed_roots: &'a [PathBuf],
    named_roots: &[GoModuleRoot],
) -> Option<&'a Path> {
    let file_dir = file.parent();
    let nearest_unnamed = unnamed_roots
        .iter()
        .filter(|directory| file_dir.starts_with(directory.as_path()))
        .max_by_key(|directory| directory.components().count());
    let nearest_named = named_roots
        .iter()
        .filter(|module| file_dir.starts_with(&module.workspace_dir))
        .max_by_key(|module| module.workspace_dir.components().count());
    nearest_unnamed
        .filter(|unnamed| {
            nearest_named.is_none_or(|named| {
                unnamed.components().count() >= named.workspace_dir.components().count()
            })
        })
        .map(PathBuf::as_path)
}

/// An external test has no ordinary source in the same directory declaring
/// the exact same package clause. The persisted role remains unchanged.
pub fn is_external_test_import(
    file: &ProjectFile,
    declared: &str,
    ordinary_same_clause: bool,
) -> bool {
    source_inventory_role(file, declared) == "xtest" && !ordinary_same_clause
}

/// Whether historical selected clauses leave a test file's package role open.
/// An ordinary same-clause source proves an internal test; an ordinary source
/// for the suffix base proves the conventional external-test relationship.
pub fn historical_test_role_uncertain(
    file: &ProjectFile,
    declared_package: &str,
    ordinary_same_clause: bool,
    ordinary_base_clause: bool,
) -> bool {
    is_go_test_file(file)
        && !ordinary_same_clause
        && (declared_package.strip_suffix("_test").is_none() || !ordinary_base_clause)
}

/// Source-inventory role from the selected path and declared package clause.
/// This does not claim tool-selected build or synthetic test-variant admission.
pub fn source_inventory_role(file: &ProjectFile, declared_package: &str) -> &'static str {
    if declared_package_parts(file, declared_package).1 {
        "xtest"
    } else if is_go_test_file(file) {
        "test"
    } else {
        "go"
    }
}

/// Whether a source filename or parsed leading comment excludes package
/// inventory from Go-tool-independent completion.
pub fn source_file_has_build_constraints(file: &ProjectFile, has_build_directive: bool) -> bool {
    source_path_has_build_constraints(file.rel_path(), has_build_directive)
}

/// Build constraints carried by a source-relative path or extracted directive.
pub fn source_path_has_build_constraints(path: &Path, has_build_directive: bool) -> bool {
    let (goos, goarch) = source_filename_target(path);
    has_build_directive || goos.is_some() || goarch.is_some()
}

/// Filename-only build selection. Directive evaluation requires Go-tool evidence.
pub fn source_filename_matches_target(file: &ProjectFile, goos: &str, goarch: &str) -> bool {
    let (file_os, file_arch) = source_filename_target(file.rel_path());
    file_os.is_none_or(|os| goos_satisfies_tag(goos, os))
        && file_arch.is_none_or(|arch| arch == goarch)
}

/// Whether building for `goos` satisfies the OS build tag `tag`: Go also
/// satisfies `linux` for android, `solaris` for illumos and `darwin` for ios.
pub fn goos_satisfies_tag(goos: &str, tag: &str) -> bool {
    tag == goos
        || matches!(
            (goos, tag),
            ("android", "linux") | ("illumos", "solaris") | ("ios", "darwin")
        )
}

/// The GOOS values Go treats as `unix`.
pub const UNIX_GOOS: &[&str] = &[
    "aix",
    "android",
    "darwin",
    "dragonfly",
    "freebsd",
    "hurd",
    "illumos",
    "ios",
    "linux",
    "netbsd",
    "openbsd",
    "solaris",
];

/// The GOOS values a filename suffix or build tag can name.
pub const KNOWN_GOOS: &[&str] = &[
    "aix",
    "android",
    "darwin",
    "dragonfly",
    "freebsd",
    "illumos",
    "ios",
    "js",
    "linux",
    "netbsd",
    "openbsd",
    "plan9",
    "solaris",
    "wasip1",
    "windows",
    "zos",
];

/// The GOARCH values a filename suffix or build tag can name.
pub const KNOWN_GOARCH: &[&str] = &[
    "386",
    "amd64",
    "amd64p32",
    "arm",
    "armbe",
    "arm64",
    "arm64be",
    "loong64",
    "mips",
    "mipsle",
    "mips64",
    "mips64le",
    "mips64p32",
    "mips64p32le",
    "ppc",
    "ppc64",
    "ppc64le",
    "riscv",
    "riscv64",
    "s390",
    "s390x",
    "sparc",
    "sparc64",
    "wasm",
];

/// The GOOS and GOARCH a source-relative path's `_GOOS`, `_GOARCH` or
/// `_GOOS_GOARCH` filename suffix requires.
pub fn source_filename_target(path: &Path) -> (Option<&'static str>, Option<&'static str>) {
    let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
        return (None, None);
    };
    let stem = stem.strip_suffix("_test").unwrap_or(stem);
    let known =
        |names: &[&'static str], name: &str| names.iter().copied().find(|known| *known == name);
    let Some((prefix, suffix)) = stem.rsplit_once('_') else {
        return (None, None);
    };
    if let Some(arch) = known(KNOWN_GOARCH, suffix) {
        let os = prefix
            .rsplit_once('_')
            .and_then(|(_, os)| known(KNOWN_GOOS, os));
        (os, Some(arch))
    } else {
        (known(KNOWN_GOOS, suffix), None)
    }
}

fn is_go_test_file(file: &ProjectFile) -> bool {
    file.rel_path()
        .file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with("_test.go"))
}

fn module_relative_import<'a>(module: &str, import_path: &'a str) -> Option<&'a str> {
    if import_path == module {
        Some("")
    } else {
        import_path
            .strip_prefix(module)
            .and_then(|suffix| suffix.strip_prefix('/'))
    }
}

/// The vendor tree whose listing `path` is: `<dir>/vendor` for
/// `<dir>/vendor/modules.txt`.
///
/// `go mod vendor` (and `go work vendor`) write that listing, and with it the
/// go command builds every package in `<dir>/vendor/<import path>` under its
/// own import path, never as a subpackage of the enclosing module (#9052).
/// The listing's presence, not its content, makes the directory a vendor
/// tree: a stale or malformed listing is the build's error to report, and the
/// files below still declare the package Go would name.
pub fn go_vendor_root(path: &Path) -> Option<&Path> {
    if path.file_name()? != "modules.txt" {
        return None;
    }
    path.parent()
        .filter(|vendor| vendor.file_name() == Some("vendor".as_ref()))
}

/// The module path and version that a complete `vendor/modules.txt` lists for
/// the vendored package holding `file`, when the file's nearest module anchor
/// is a vendor tree (#11322). The go command builds that package from exactly
/// this copy of that module version, so a model activated for the same module
/// and version describes the code in `file`. A module replaced by another
/// version of itself has the replacement's version. A module replaced by a fork
/// or a directory, a package the listing does not name, or an unreadable or
/// incomplete listing names no version: the file is then not known to be a
/// dependency's copy.
pub fn go_vendored_module_in_project(
    project: &dyn Project,
    file: &ProjectFile,
    mut record: impl FnMut(&GoModuleInput),
) -> Option<(String, String)> {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    let missing_revision = matches!(
        project.build_authority(),
        brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
    );
    let read = |relative: &Path,
                record: &mut dyn FnMut(&GoModuleInput)|
     -> Option<Option<String>> {
        let project = brokk_bifrost_core::analyzer::project::metadata_project(project, relative);
        let (file, kind) = project.lookup_literal(relative);
        let rel_path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(relative);
        match kind {
            WorkspacePathKind::Absent if missing_revision => {
                record(&GoModuleInput::Unavailable);
                None
            }
            WorkspacePathKind::Absent => {
                record(&GoModuleInput::PathAbsent { rel_path });
                Some(None)
            }
            WorkspacePathKind::File => {
                let snapshot = match project.read_file_snapshot(&file.expect("file observation")) {
                    Ok(snapshot) => snapshot,
                    Err(_) => {
                        record(&GoModuleInput::Unavailable);
                        return None;
                    }
                };
                let Ok(source) = std::str::from_utf8(snapshot.bytes()) else {
                    record(&GoModuleInput::Unavailable);
                    return None;
                };
                record(&GoModuleInput::File {
                    content_digest: brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(
                        source.as_bytes(),
                    ),
                    rel_path,
                    blob: snapshot.oid().as_bytes().try_into().expect("blob width"),
                });
                Some(Some(source.to_owned()))
            }
            _ => {
                record(&GoModuleInput::Unavailable);
                None
            }
        }
    };
    let abs = file.abs_path();
    let file_dir = abs.parent()?.strip_prefix(file.root()).ok()?;
    let mut cursor = file_dir;
    loop {
        if read(&cursor.join("go.mod"), &mut record)?.is_some() {
            // Any module anchor takes precedence over a more distant vendor tree.
            return None;
        }
        if cursor.as_os_str().is_empty() {
            return None;
        }
        let parent = cursor.parent()?;
        if parent.file_name() == Some("vendor".as_ref())
            && let Some(listing) = read(&parent.join("modules.txt"), &mut record)?
        {
            let package = file_dir
                .strip_prefix(parent)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            let document = crate::build_files::parse_vendor_modules(
                &listing,
                &crate::build_files::BuildFileLimits::default(),
                || false,
            );
            if !document.complete() {
                return None;
            }
            let [module] = document
                .modules
                .iter()
                .filter(|module| module.packages.iter().any(|listed| listed.value == package))
                .collect::<Vec<_>>()[..]
            else {
                return None;
            };
            return Some((
                module.module.value.clone(),
                module.compiled_version()?.value.clone(),
            ));
        }
        cursor = parent;
    }
}

pub fn go_vendored_module(
    file: &ProjectFile,
    mut record: impl FnMut(&GoModuleInput),
) -> Option<(String, String)> {
    let abs = file.abs_path();
    let Some(file_dir) = abs.parent() else {
        record(&GoModuleInput::Unavailable);
        return None;
    };
    let (anchor, inputs) = nearest_go_module_entry(file_dir, file.root());
    let GoModuleLookup::Found((vendor, module_path)) = anchor else {
        inputs.iter().for_each(record);
        return None;
    };
    if !module_path.is_empty() {
        inputs.iter().for_each(record);
        return None;
    }
    let listing_path = vendor.join("modules.txt");
    let (Ok(package), Ok(relative)) = (
        file_dir.strip_prefix(&vendor),
        listing_path.strip_prefix(file.root()),
    ) else {
        record(&GoModuleInput::Unavailable);
        return None;
    };
    let package = package.to_string_lossy().replace('\\', "/");
    // Replace the anchor's listing receipt with the bytes used here. Probes
    // preceding that listing still establish why this anchor was selected.
    let (anchor_listing, preceding) = inputs
        .split_last()
        .expect("vendor anchor reads its listing");
    debug_assert!(matches!(anchor_listing, GoModuleInput::File { .. }));
    preceding.iter().for_each(&mut record);
    let (listing, observation) =
        observe_go_module_input(relative, contained_read::read(file.root(), relative));
    record(&observation);
    let listing = listing?;
    let document = crate::build_files::parse_vendor_modules(
        &listing,
        &crate::build_files::BuildFileLimits::default(),
        || false,
    );
    if !document.complete() {
        return None;
    }
    let [module] = document
        .modules
        .iter()
        .filter(|module| module.packages.iter().any(|listed| listed.value == package))
        .collect::<Vec<_>>()[..]
    else {
        return None;
    };
    Some((
        module.module.value.clone(),
        module.compiled_version()?.value.clone(),
    ))
}

/// Whether `rel_path` is a file kind the workspace path index reads: Go
/// sources, `go.mod`, and `vendor/modules.txt`. Compares `OsStr` values so
/// non-UTF-8 names still match.
fn is_go_workspace_path_index_input(rel_path: &Path) -> bool {
    rel_path.extension().is_some_and(|ext| ext == "go")
        || rel_path.file_name().is_some_and(|name| name == "go.mod")
        || go_vendor_root(rel_path).is_some()
}

/// How a listing's bounded-tree omission can be read: not bounded, bounded but
/// not provable, or bounded with the resolver that answers per-directory and
/// per-name questions over its immutable tree.
#[derive(Clone)]
pub enum BoundedGoListing {
    NotBounded,
    Unprovable,
    Certified(Arc<dyn brokk_bifrost_core::analyzer::project::BoundedListingResolver>),
}

pub fn classify_bounded_go_listing(
    listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
) -> BoundedGoListing {
    use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason;
    let mut rows = listing
        .omissions()
        .iter()
        .filter(|row| row.reason == WorkspaceFileOmissionReason::BoundedTree);
    let Some(row) = rows.next() else {
        return BoundedGoListing::NotBounded;
    };
    if rows.next().is_some() || !row.path.as_os_str().is_empty() {
        return BoundedGoListing::Unprovable;
    }
    let Some(record) = row.bounded.as_deref() else {
        return BoundedGoListing::Unprovable;
    };
    let Some(resolver) = record.resolver() else {
        return BoundedGoListing::Unprovable;
    };
    BoundedGoListing::Certified(Arc::clone(resolver))
}

/// Whether no omitted entry can be a `go.mod`, `go.work` or `vendor` entry.
/// Cancellation and resolver failures are errors, never a negative answer.
pub fn bounded_go_manifest_and_vendor_complete(
    resolver: &dyn brokk_bifrost_core::analyzer::project::BoundedListingResolver,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<bool, brokk_bifrost_core::analyzer::project::ConfigurationListingError> {
    if cancellation.is_cancelled() {
        return Err(brokk_bifrost_core::analyzer::project::ConfigurationListingError::Cancelled);
    }
    resolver
        .any_omitted_named_entry(&["go.mod", "go.work"], &["vendor"], cancellation)
        .map(|omitted| !omitted)
}

pub fn is_go_source_file_name(name: &str) -> bool {
    Path::new(name.trim_end_matches(['.', ' ']))
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("go"))
}

pub fn bounded_go_candidate_package_directories(
    module_roots: &[GoModuleRoot],
    unnamed_module_roots: &[PathBuf],
    import_path: &str,
) -> Option<Vec<String>> {
    use brokk_bifrost_core::path_utils::workspace_relative_slash_path;
    let valid = |path: &str| {
        !path.is_empty()
            && path
                .split('/')
                .all(|p| !p.is_empty() && p != "." && p != ".." && !p.contains('\\'))
    };
    let mut targets = vec![import_path];
    if let Some(base) = import_path
        .strip_suffix("_test")
        .filter(|base| !base.is_empty())
    {
        targets.push(base);
    }
    let no_named_root = !module_roots
        .iter()
        .any(|root| root.workspace_dir.as_os_str().is_empty());
    let mut dirs = std::collections::BTreeSet::new();
    for target in targets {
        for root in module_roots {
            if target == root.import_path {
                dirs.insert(workspace_relative_slash_path(&root.workspace_dir));
            } else if let Some(suffix) = target
                .strip_prefix(&root.import_path)
                .and_then(|s| s.strip_prefix('/'))
            {
                if !valid(suffix) {
                    return None;
                }
                dirs.insert(workspace_relative_slash_path(
                    &root.workspace_dir.join(suffix),
                ));
            }
        }
        if no_named_root || !unnamed_module_roots.is_empty() {
            if !valid(target) {
                return None;
            }
            dirs.insert(target.to_owned());
            if no_named_root && !target.contains('/') {
                dirs.insert(String::new());
            }
        }
    }
    Some(dirs.into_iter().collect())
}

pub fn bounded_go_dirs_have_no_omitted_go_files(
    resolver: &dyn brokk_bifrost_core::analyzer::project::BoundedListingResolver,
    dirs: &[String],
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<bool, brokk_bifrost_core::analyzer::project::ConfigurationListingError> {
    if cancellation.is_cancelled() {
        return Err(brokk_bifrost_core::analyzer::project::ConfigurationListingError::Cancelled);
    }
    if dirs.is_empty() {
        return Ok(true);
    }
    let names: Vec<_> = dirs.iter().map(String::as_str).collect();
    resolver
        .dirs_with_omitted_direct_files(&names, &is_go_source_file_name, cancellation)
        .map(|found| found.is_empty())
}

/// Named module roots and unnamed module root directories of a bounded listing.
pub type BoundedGoModuleRoots = (Vec<GoModuleRoot>, Vec<PathBuf>);

pub fn bounded_go_module_roots_from_listing(
    project: &dyn Project,
    listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<
    Option<BoundedGoModuleRoots>,
    brokk_bifrost_core::analyzer::project::ConfigurationListingError,
> {
    use brokk_bifrost_core::analyzer::project::ConfigurationListingError as Error;
    if cancellation.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let mut probes = HashMap::default();
    let mut visited = 0usize;
    let mut stopped = false;
    let files = listing.files().iter().take_while(|_| {
        visited = visited.wrapping_add(1);
        stopped = stopped
            || brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(
                Some(cancellation),
                visited,
            );
        !stopped
    });
    let (roots, unnamed, complete) = go_module_roots_from_files(project, files, &mut probes);
    if stopped || cancellation.is_cancelled() {
        return Err(Error::Cancelled);
    }
    Ok(complete.then_some((roots, unnamed)))
}

/// Whether a listing omission may hide a file the path index reads. An
/// omission hides inputs the listing cannot name, so the index cannot certify
/// package completeness over it (#21069).
#[derive(Default)]
pub struct GoWorkspaceListingOmissions {
    pub opaque: Vec<(
        PathBuf,
        brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason,
    )>,
    pub has_bounded: bool,
    /// Whether the bounded omission is one the resolver can answer for
    /// ([`BoundedGoListing::Certified`]), as opposed to one nothing can prove.
    pub bounded_certified: bool,
}

pub fn classify_go_workspace_listing_omissions(
    root: &Path,
    listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
) -> GoWorkspaceListingOmissions {
    use brokk_bifrost_core::analyzer::project::{
        ListingOmissionMatcher, WorkspaceFileOmissionReason,
    };
    let omissions = listing.omissions();
    let mut matcher = ListingOmissionMatcher::new(omissions);
    let mut rows: Vec<_> = omissions.iter().collect();
    rows.sort_unstable();
    let mut result = GoWorkspaceListingOmissions::default();
    for row in rows {
        if matches!(
            row.reason,
            WorkspaceFileOmissionReason::Symlink | WorkspaceFileOmissionReason::NonUtf8Name
        ) && listing.files().contains(&ProjectFile::new(root, &row.path))
        {
            continue;
        }
        if matcher.omission_may_hide(row, |_| true, is_go_workspace_path_index_input) {
            if row.reason == WorkspaceFileOmissionReason::BoundedTree {
                result.has_bounded = true;
                result.bounded_certified = matches!(
                    classify_bounded_go_listing(listing),
                    BoundedGoListing::Certified(_)
                );
            } else {
                result.opaque.push((row.path.clone(), row.reason));
            }
        }
    }
    result.opaque.sort_unstable();
    result.opaque.dedup();
    result
}

fn go_metadata_files_for_selected_sources(
    project: &dyn Project,
    files: &std::collections::BTreeSet<ProjectFile>,
    dir_cache: &mut HashMap<PathBuf, GoModuleLookup<GoModuleAnchor>>,
    probes: &mut HashMap<PathBuf, GoMetadataProbe>,
) -> std::collections::BTreeSet<ProjectFile> {
    use brokk_bifrost_core::analyzer::project::ProjectBuildAuthority;
    let mut metadata = files
        .iter()
        .filter(|file| {
            file.rel_path()
                .file_name()
                .is_some_and(|name| name == "go.mod")
                || go_vendor_root(file.rel_path()).is_some()
        })
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    if matches!(
        project.build_authority(),
        ProjectBuildAuthority::Full { .. }
    ) {
        for file in files.iter().filter(|file| {
            file.rel_path()
                .extension()
                .is_some_and(|extension| extension == "go")
        }) {
            nearest_go_module_entry_in_project_cached(project, file, dir_cache, probes);
        }
        for (path, result) in probes.iter() {
            if matches!(
                result,
                GoMetadataProbe::Manifest(_)
                    | GoMetadataProbe::InvalidManifest
                    | GoMetadataProbe::VendorFile(_)
            ) {
                metadata.insert(ProjectFile::new(project.root(), path));
            }
        }
    }
    metadata
}

/// The metadata files reached by package identity walks from the selected Go
/// sources, including manifests owned by a full build outside the source set.
pub fn go_identity_metadata_files(
    project: &dyn Project,
    files: &std::collections::BTreeSet<ProjectFile>,
) -> std::collections::BTreeSet<ProjectFile> {
    go_metadata_files_for_selected_sources(
        project,
        files,
        &mut HashMap::default(),
        &mut HashMap::default(),
    )
}

pub fn go_module_roots(project: &dyn Project) -> Vec<GoModuleRoot> {
    let files = project.all_files().unwrap_or_default();
    let mut dir_cache = HashMap::default();
    let mut probes = HashMap::default();
    let metadata =
        go_metadata_files_for_selected_sources(project, &files, &mut dir_cache, &mut probes);
    go_module_roots_from_files(project, &metadata, &mut probes).0
}

fn go_module_roots_from_files<'a>(
    project: &dyn Project,
    files: impl IntoIterator<Item = &'a ProjectFile>,
    probes: &mut HashMap<PathBuf, GoMetadataProbe>,
) -> (Vec<GoModuleRoot>, Vec<PathBuf>, bool) {
    let mut complete = true;
    let mut module_roots = Vec::new();
    let mut unnamed_module_roots = Vec::new();
    for manifest in files.into_iter().filter(|file| {
        file.rel_path()
            .file_name()
            .is_some_and(|name| name == "go.mod")
    }) {
        match probe_go_metadata(project, manifest.rel_path(), probes) {
            GoMetadataProbe::Manifest(Some(import_path)) => module_roots.push(GoModuleRoot {
                import_path: import_path.clone(),
                workspace_dir: manifest.parent(),
            }),
            GoMetadataProbe::Manifest(None) => unnamed_module_roots.push(manifest.parent()),
            _ => complete = false,
        }
    }
    module_roots.sort_by(|left, right| {
        right
            .import_path
            .len()
            .cmp(&left.import_path.len())
            .then_with(|| left.workspace_dir.cmp(&right.workspace_dir))
    });
    unnamed_module_roots.sort();
    (module_roots, unnamed_module_roots, complete)
}

/// Canonical Go package identity (import path) for `file`, given the
/// `declared_package` from its `package` clause.
///
/// External test packages (`package foo_test` in a `*_test.go` file) live in
/// the same directory as the package under test but form their own import path,
/// so the canonical name keeps the `_test` suffix on top of the directory's
/// import path. A non-test file is part of the directory package even when its
/// declaration happens to end in `_test`.
pub fn canonical_go_package_name(
    file: &ProjectFile,
    declared_package: &str,
) -> Result<String, GoPackageIdentityUnavailable> {
    let (declared_base, is_external_test) = declared_package_parts(file, declared_package);
    let base = match nearest_go_module_lookup(file) {
        GoModuleLookup::Found((module_path, rel_dir)) => join_import_path(&module_path, &rel_dir),
        GoModuleLookup::Missing | GoModuleLookup::Unnamed | GoModuleLookup::Indeterminate => {
            no_module_base(file, declared_base)
        }
        GoModuleLookup::Invalid => return Err(GoPackageIdentityUnavailable),
    };
    Ok(external_test_package_name(base, is_external_test))
}

pub fn canonical_go_package_name_in_project(
    project: &dyn Project,
    file: &ProjectFile,
    declared_package: &str,
) -> Result<String, GoPackageIdentityUnavailable> {
    let (declared_base, is_external_test) = declared_package_parts(file, declared_package);
    let base = match nearest_go_module_lookup_in_project(project, file) {
        GoModuleLookup::Found((module_path, rel_dir)) => join_import_path(&module_path, &rel_dir),
        GoModuleLookup::Missing | GoModuleLookup::Unnamed | GoModuleLookup::Indeterminate => {
            no_module_base(file, declared_base)
        }
        GoModuleLookup::Invalid => return Err(GoPackageIdentityUnavailable),
    };
    Ok(external_test_package_name(base, is_external_test))
}

/// Whether selected sources keep a package identity even though the project
/// may lack the metadata needed to prove a nearer manifest absent. An
/// `Indeterminate` fallback from a historical view is analyzable, but
/// [`GoWorkspacePathIndex`] records
/// [`GoWorkspacePathGap::BuildAuthorityUnavailable`] and never treats that
/// view as complete.
pub fn go_package_identity_available_in_project(project: &dyn Project, file: &ProjectFile) -> bool {
    !matches!(
        nearest_go_module_lookup_in_project(project, file),
        GoModuleLookup::Invalid
    )
}

pub fn canonical_go_workspace_package_name_in_project(
    project: &dyn Project,
    file: &ProjectFile,
    declared_package: &str,
) -> Option<String> {
    let (declared_base, is_external_test) = declared_package_parts(file, declared_package);
    let base = match nearest_go_module_lookup_in_project(project, file) {
        GoModuleLookup::Found((module_path, rel_dir)) => join_import_path(&module_path, &rel_dir),
        GoModuleLookup::Missing | GoModuleLookup::Indeterminate => {
            no_module_base(file, declared_base)
        }
        GoModuleLookup::Unnamed | GoModuleLookup::Invalid => return None,
    };
    Some(external_test_package_name(base, is_external_test))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoPackageIdentityUnavailable;

pub fn go_package_identity_available(file: &ProjectFile) -> bool {
    !matches!(nearest_go_module_lookup(file), GoModuleLookup::Invalid)
}

/// Canonical package identity for publication in the workspace inventory.
pub fn canonical_go_workspace_package_name(
    file: &ProjectFile,
    declared_package: &str,
) -> Option<String> {
    let (declared_base, is_external_test) = declared_package_parts(file, declared_package);
    let base = match nearest_go_module_lookup(file) {
        GoModuleLookup::Found((module_path, rel_dir)) => join_import_path(&module_path, &rel_dir),
        GoModuleLookup::Missing | GoModuleLookup::Indeterminate => {
            no_module_base(file, declared_base)
        }
        GoModuleLookup::Unnamed | GoModuleLookup::Invalid => return None,
    };
    Some(external_test_package_name(base, is_external_test))
}

fn external_test_package_name(base: String, is_external_test: bool) -> String {
    if is_external_test {
        format!("{base}_test")
    } else {
        base
    }
}

fn declared_package_parts<'a>(file: &ProjectFile, declared_package: &'a str) -> (&'a str, bool) {
    match declared_package
        .strip_suffix("_test")
        .filter(|_| is_go_test_file(file))
    {
        Some(stripped) if !stripped.is_empty() => (stripped, true),
        _ => (declared_package, false),
    }
}

/// Import-path alias contributed by a package below the last real `vendor`
/// directory in `file`'s workspace-relative path.
///
/// The canonical identity keeps the workspace/module prefix and `vendor`
/// segment so declarations remain globally unique. Go source imports only the
/// suffix after `vendor`, however. Count that suffix from structured path
/// components and project the same number of structured canonical segments;
/// never recover it by splitting a rendered qualified name.
pub fn go_vendor_package_alias(file: &ProjectFile, canonical: &FqName) -> Option<FqName> {
    let directory_components = file
        .rel_path()
        .parent()?
        .components()
        .filter_map(|component| match component {
            Component::Normal(component) => Some(component),
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => None,
        })
        .collect::<Vec<_>>();
    let vendor = directory_components
        .iter()
        .rposition(|component| *component == "vendor")?;
    let suffix_len = directory_components.len().saturating_sub(vendor + 1);
    if suffix_len == 0 || canonical.len() < suffix_len {
        return None;
    }
    let alias = canonical.suffix_from(canonical.len() - suffix_len);
    let interner = segment_interner();
    alias
        .segments()
        .iter()
        .all(|segment| interner.resolve(*segment).1 == SegmentKind::Path)
        .then_some(alias)
}

pub fn go_internal_import_allowed(importer: &str, imported: &str) -> bool {
    let imported_segments = imported.split('/').collect::<Vec<_>>();
    let internal_indices = imported_segments
        .iter()
        .enumerate()
        .filter_map(|(index, segment)| (*segment == "internal").then_some(index));
    for internal_index in internal_indices {
        if internal_index == 0 {
            return false;
        }
        let parent = imported_segments[..internal_index].join("/");
        if importer != parent
            && !importer
                .strip_prefix(&parent)
                .is_some_and(|suffix| suffix.starts_with('/'))
        {
            return false;
        }
    }
    true
}

fn nearest_go_module_lookup(file: &ProjectFile) -> GoModuleLookup<(String, String)> {
    let abs = file.abs_path();
    let Some(file_dir) = abs.parent() else {
        return GoModuleLookup::Invalid;
    };
    go_module_lookup_from_entry(file_dir, nearest_go_module_entry(file_dir, file.root()).0)
}

fn nearest_go_module_lookup_in_project(
    project: &dyn Project,
    file: &ProjectFile,
) -> GoModuleLookup<(String, String)> {
    let abs = file.abs_path();
    let Some(file_dir) = abs.parent() else {
        return GoModuleLookup::Invalid;
    };
    go_module_lookup_from_entry(
        file_dir,
        nearest_go_module_entry_in_project(project, file).0,
    )
}

fn go_module_lookup_from_entry(
    file_dir: &Path,
    entry: GoModuleLookup<GoModuleAnchor>,
) -> GoModuleLookup<(String, String)> {
    match entry {
        GoModuleLookup::Found((anchor, module_path)) => {
            let Ok(rel_dir) = file_dir.strip_prefix(&anchor) else {
                return GoModuleLookup::Invalid;
            };
            GoModuleLookup::Found((module_path, rel_dir.to_string_lossy().replace('\\', "/")))
        }
        GoModuleLookup::Missing => GoModuleLookup::Missing,
        GoModuleLookup::Unnamed => GoModuleLookup::Unnamed,
        GoModuleLookup::Indeterminate => GoModuleLookup::Indeterminate,
        GoModuleLookup::Invalid => GoModuleLookup::Invalid,
    }
}

type GoModuleAnchor = (PathBuf, String);
type GoModuleCacheKey = (PathBuf, PathBuf, u64);
type GoModuleCacheEntry = (GoModuleLookup<GoModuleAnchor>, GoModuleInputs);

/// A package placement and the exact metadata observations that produced it.
/// Keep this together across parsing, hydration and attribution: repeating the
/// walk later can observe a different worktree.
#[derive(Clone)]
pub struct GoModuleObservation {
    lookup: GoModuleLookup<(String, String)>,
    inputs: GoModuleInputs,
}

impl GoModuleObservation {
    pub fn capture(project: &dyn Project, file: &ProjectFile) -> Self {
        GoModuleObservationBatch::default().capture(project, file)
    }

    fn from_entry(
        file: &ProjectFile,
        entry: GoModuleLookup<GoModuleAnchor>,
        inputs: GoModuleInputs,
    ) -> Self {
        let lookup = file
            .abs_path()
            .parent()
            .map_or(GoModuleLookup::Invalid, |dir| {
                go_module_lookup_from_entry(dir, entry)
            });
        Self { lookup, inputs }
    }

    pub fn inputs(&self) -> &GoModuleInputs {
        &self.inputs
    }

    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.inputs.retained_bytes()
            + match &self.lookup {
                GoModuleLookup::Found((module, directory)) => {
                    module.capacity() + directory.capacity()
                }
                _ => 0,
            }
    }

    pub fn identity_available(&self) -> bool {
        !matches!(self.lookup, GoModuleLookup::Invalid)
    }

    pub fn package_name(
        &self,
        file: &ProjectFile,
        declared: &str,
    ) -> Result<String, GoPackageIdentityUnavailable> {
        let (base, external) = declared_package_parts(file, declared);
        let name = match &self.lookup {
            GoModuleLookup::Found((module, directory)) => join_import_path(module, directory),
            GoModuleLookup::Missing | GoModuleLookup::Unnamed | GoModuleLookup::Indeterminate => {
                no_module_base(file, base)
            }
            GoModuleLookup::Invalid => return Err(GoPackageIdentityUnavailable),
        };
        Ok(external_test_package_name(name, external))
    }

    pub fn workspace_package_name(&self, file: &ProjectFile, declared: &str) -> Option<String> {
        let (base, external) = declared_package_parts(file, declared);
        let name = match &self.lookup {
            GoModuleLookup::Found((module, directory)) => join_import_path(module, directory),
            GoModuleLookup::Missing | GoModuleLookup::Indeterminate => no_module_base(file, base),
            GoModuleLookup::Unnamed | GoModuleLookup::Invalid => return None,
        };
        Some(external_test_package_name(name, external))
    }
}

/// Request-local metadata observations shared across all source walks in one
/// capture batch. Each path's bytes and receipt come from the same read.
#[derive(Default)]
pub struct GoModuleObservationBatch {
    probes: HashMap<PathBuf, GoModuleProbe>,
}

#[derive(Clone)]
pub struct GoModuleProbe {
    answer: GoProbeAnswer,
    input: GoModuleInput,
}

#[derive(Clone, PartialEq, Eq)]
enum GoProbeAnswer {
    Absent,
    MissingAuthority,
    Manifest(Option<Option<String>>),
    VendorPresent,
    Unavailable,
}

impl GoModuleProbe {
    pub fn input(&self) -> &GoModuleInput {
        &self.input
    }

    /// Refresh evidence only when the exact bytes preserve this probe's
    /// placement answer. The old generation retains its original probe.
    pub fn refreshed_if_equivalent(&self, bytes: &[u8]) -> Option<Self> {
        let GoModuleInput::File { rel_path, .. } = &self.input else {
            return None;
        };
        let source = std::str::from_utf8(bytes).ok()?;
        let answer = match &self.answer {
            GoProbeAnswer::Manifest(_) => GoProbeAnswer::Manifest(parse_go_module_manifest(source)),
            GoProbeAnswer::VendorPresent => GoProbeAnswer::VendorPresent,
            _ => return None,
        };
        if answer != self.answer {
            return None;
        }
        let snapshot =
            brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk(bytes.to_vec());
        Some(Self {
            answer,
            input: GoModuleInput::File {
                rel_path: rel_path.clone(),
                content_digest: brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(bytes),
                blob: snapshot.oid().as_bytes().try_into().expect("blob width"),
            },
        })
    }

    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match &self.answer {
                GoProbeAnswer::Manifest(Some(Some(module))) => module.capacity(),
                _ => 0,
            }
            + match &self.input {
                GoModuleInput::File { rel_path, .. } | GoModuleInput::PathAbsent { rel_path } => {
                    rel_path.capacity()
                }
                GoModuleInput::Unavailable => 0,
            }
    }
}

impl GoModuleObservationBatch {
    pub fn capture(&mut self, project: &dyn Project, file: &ProjectFile) -> GoModuleObservation {
        self.capture_with(project, file, |_| None)
    }

    pub fn capture_with(
        &mut self,
        project: &dyn Project,
        file: &ProjectFile,
        retained: impl FnMut(&Path) -> Option<GoModuleProbe>,
    ) -> GoModuleObservation {
        self.capture_with_policy(project, file, retained, |_| true)
    }

    pub fn capture_with_policy(
        &mut self,
        project: &dyn Project,
        file: &ProjectFile,
        mut retained: impl FnMut(&Path) -> Option<GoModuleProbe>,
        mut may_probe: impl FnMut(&Path) -> bool,
    ) -> GoModuleObservation {
        let (entry, inputs) = nearest_go_module_entry_in_project_with_probes(
            project,
            file,
            &mut self.probes,
            &mut retained,
            &mut may_probe,
        );
        GoModuleObservation::from_entry(file, entry, inputs)
    }

    pub fn probes(&self) -> impl Iterator<Item = (&PathBuf, &GoModuleProbe)> {
        self.probes.iter()
    }
}

/// Shared original probes with the starting point for one directory's answer.
#[derive(Clone)]
pub struct GoModuleInputs {
    inputs: std::sync::Arc<[GoModuleInput]>,
    offset: usize,
}

impl GoModuleInputs {
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + 2 * std::mem::size_of::<usize>()
            + self.inputs.len() * std::mem::size_of::<GoModuleInput>()
            + self
                .inputs
                .iter()
                .map(|input| match input {
                    GoModuleInput::File { rel_path, .. }
                    | GoModuleInput::PathAbsent { rel_path } => rel_path.capacity(),
                    GoModuleInput::Unavailable => 0,
                })
                .sum::<usize>()
    }
}

impl std::ops::Deref for GoModuleInputs {
    type Target = [GoModuleInput];

    fn deref(&self) -> &Self::Target {
        &self.inputs[self.offset..]
    }
}

pub use brokk_bifrost_core::analyzer::project::IdentityWalkInput as GoModuleInput;

/// Replays the receipt, including negative probes, while the entry is resident.
/// An evicted entry is re-probed from disk and its newly computed receipt is
/// checked against the generation's file hashes in the same way. The analyzer
/// records it on every file-identity read, including warm hydration.
pub fn nearest_go_module_inputs(file: &ProjectFile) -> GoModuleInputs {
    let Some(dir) = file.abs_path().parent().map(Path::to_path_buf) else {
        return GoModuleInputs {
            inputs: std::sync::Arc::from([GoModuleInput::Unavailable]),
            offset: 0,
        };
    };
    nearest_go_module_entry(&dir, file.root()).1
}

pub fn nearest_go_module_inputs_in_project(
    project: &dyn Project,
    file: &ProjectFile,
) -> GoModuleInputs {
    nearest_go_module_entry_in_project(project, file).1
}

fn nearest_go_module_entry_in_project(
    project: &dyn Project,
    file: &ProjectFile,
) -> GoModuleCacheEntry {
    nearest_go_module_entry_in_project_with_probes(
        project,
        file,
        &mut HashMap::default(),
        &mut |_| None,
        &mut |_| true,
    )
}

fn nearest_go_module_entry_in_project_with_probes(
    project: &dyn Project,
    file: &ProjectFile,
    probes: &mut HashMap<PathBuf, GoModuleProbe>,
    retained: &mut dyn FnMut(&Path) -> Option<GoModuleProbe>,
    may_probe: &mut dyn FnMut(&Path) -> bool,
) -> GoModuleCacheEntry {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    let missing_revision = matches!(
        project.build_authority(),
        brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
    );
    let mut inputs = Vec::new();
    let mut probe = |relative: &Path, manifest: bool| -> GoProbeAnswer {
        if let Some(probe) = probes.get(relative).cloned().or_else(|| retained(relative)) {
            inputs.push(probe.input.clone());
            let answer = probe.answer.clone();
            probes.entry(relative.to_path_buf()).or_insert(probe);
            return answer;
        }
        if !may_probe(relative) {
            inputs.push(GoModuleInput::Unavailable);
            return GoProbeAnswer::Unavailable;
        }
        let owner = brokk_bifrost_core::analyzer::project::metadata_project(project, relative);
        let (candidate, kind) = owner.lookup_literal(relative);
        let rel_path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(relative);
        let (answer, input) = match kind {
            WorkspacePathKind::Absent if missing_revision => {
                (GoProbeAnswer::MissingAuthority, GoModuleInput::Unavailable)
            }
            WorkspacePathKind::Absent => (
                GoProbeAnswer::Absent,
                GoModuleInput::PathAbsent { rel_path },
            ),
            WorkspacePathKind::File => {
                let snapshot = owner.read_file_snapshot(&candidate.expect("file observation"));
                match snapshot.ok().and_then(|snapshot| {
                    let source = std::str::from_utf8(snapshot.bytes()).ok()?;
                    let answer = if manifest {
                        GoProbeAnswer::Manifest(parse_go_module_manifest(source))
                    } else {
                        GoProbeAnswer::VendorPresent
                    };
                    let input = GoModuleInput::File {
                        rel_path,
                        content_digest: brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(
                            source.as_bytes(),
                        ),
                        blob: snapshot.oid().as_bytes().try_into().expect("blob width"),
                    };
                    Some((answer, input))
                }) {
                    Some(result) => result,
                    None => (GoProbeAnswer::Unavailable, GoModuleInput::Unavailable),
                }
            }
            _ => (GoProbeAnswer::Unavailable, GoModuleInput::Unavailable),
        };
        inputs.push(input.clone());
        probes.insert(
            relative.to_path_buf(),
            GoModuleProbe {
                answer: answer.clone(),
                input,
            },
        );
        answer
    };
    let mut cursor = file.rel_path().parent().unwrap_or(Path::new(""));
    let result = loop {
        match probe(&cursor.join("go.mod"), true) {
            GoProbeAnswer::Manifest(Some(Some(module_path))) => {
                break GoModuleLookup::Found((file.root().join(cursor), module_path));
            }
            GoProbeAnswer::Manifest(Some(None)) => break GoModuleLookup::Unnamed,
            // A partial view cannot prove whether a nearer manifest exists, so
            // an unobservable absence stops the walk instead of letting an
            // ancestor answer speak for this directory (#17042).
            GoProbeAnswer::MissingAuthority => break GoModuleLookup::Indeterminate,
            GoProbeAnswer::Absent => {}
            _ => break GoModuleLookup::Invalid,
        }
        if cursor.as_os_str().is_empty() {
            break GoModuleLookup::Missing;
        }
        let Some(parent) = cursor.parent() else {
            break GoModuleLookup::Invalid;
        };
        if parent.file_name() == Some("vendor".as_ref()) {
            match probe(&parent.join("modules.txt"), false) {
                GoProbeAnswer::VendorPresent => {
                    break GoModuleLookup::Found((file.root().join(parent), String::new()));
                }
                GoProbeAnswer::MissingAuthority => break GoModuleLookup::Indeterminate,
                GoProbeAnswer::Absent => {}
                _ => break GoModuleLookup::Invalid,
            }
        }
        cursor = parent;
    };
    let result = match result {
        GoModuleLookup::Missing if missing_revision => GoModuleLookup::Indeterminate,
        result => result,
    };
    (
        result,
        GoModuleInputs {
            inputs: inputs.into(),
            offset: 0,
        },
    )
}

/// Parsed once per metadata path while building a workspace index.
enum GoMetadataProbe {
    Absent,
    Unavailable,
    Manifest(Option<String>),
    InvalidManifest,
    VendorFile(String),
}

fn probe_go_metadata<'a>(
    project: &dyn Project,
    relative: &Path,
    probes: &'a mut HashMap<PathBuf, GoMetadataProbe>,
) -> &'a GoMetadataProbe {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    probes.entry(relative.to_path_buf()).or_insert_with(|| {
        let owner = brokk_bifrost_core::analyzer::project::metadata_project(project, relative);
        let (candidate, kind) = owner.lookup_literal(relative);
        match kind {
            WorkspacePathKind::Absent => GoMetadataProbe::Absent,
            WorkspacePathKind::File => {
                let Ok(snapshot) = owner.read_file_snapshot(&candidate.expect("file observation"))
                else {
                    return GoMetadataProbe::Unavailable;
                };
                let Ok(source) = std::str::from_utf8(snapshot.bytes()) else {
                    return GoMetadataProbe::Unavailable;
                };
                if relative.file_name() == Some("go.mod".as_ref()) {
                    match parse_go_module_manifest(source) {
                        Some(manifest) => GoMetadataProbe::Manifest(manifest),
                        None => GoMetadataProbe::InvalidManifest,
                    }
                } else {
                    GoMetadataProbe::VendorFile(source.to_owned())
                }
            }
            _ => GoMetadataProbe::Unavailable,
        }
    })
}

fn nearest_go_module_entry_in_project_cached(
    project: &dyn Project,
    file: &ProjectFile,
    dir_cache: &mut HashMap<PathBuf, GoModuleLookup<GoModuleAnchor>>,
    probes: &mut HashMap<PathBuf, GoMetadataProbe>,
) -> GoModuleLookup<GoModuleAnchor> {
    let missing_revision = matches!(
        project.build_authority(),
        brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
    );
    let dir = file.rel_path().parent().unwrap_or(Path::new(""));
    let mut visited = Vec::new();
    let mut cursor = dir;
    let result = loop {
        // A partial view cannot propagate an ancestor result to descendants:
        // an omitted intervening manifest may be nearer.
        if (!missing_revision || cursor == dir)
            && let Some(cached) = dir_cache.get(cursor)
        {
            break cached.clone();
        }
        visited.push(cursor.to_path_buf());
        match probe_go_metadata(project, &cursor.join("go.mod"), probes) {
            GoMetadataProbe::Manifest(Some(module)) => {
                break GoModuleLookup::Found((file.root().join(cursor), module.clone()));
            }
            GoMetadataProbe::Manifest(None) => {
                break GoModuleLookup::Unnamed;
            }
            GoMetadataProbe::Absent if missing_revision => break GoModuleLookup::Indeterminate,
            GoMetadataProbe::Absent => {}
            _ => break GoModuleLookup::Invalid,
        }
        if cursor.as_os_str().is_empty() {
            break if missing_revision {
                GoModuleLookup::Indeterminate
            } else {
                GoModuleLookup::Missing
            };
        }
        let Some(parent) = cursor.parent() else {
            break GoModuleLookup::Invalid;
        };
        if parent.file_name() == Some("vendor".as_ref()) {
            match probe_go_metadata(project, &parent.join("modules.txt"), probes) {
                GoMetadataProbe::VendorFile(_) => {
                    break GoModuleLookup::Found((file.root().join(parent), String::new()));
                }
                GoMetadataProbe::Absent if missing_revision => break GoModuleLookup::Indeterminate,
                GoMetadataProbe::Absent => {}
                _ => break GoModuleLookup::Invalid,
            }
        }
        cursor = parent;
    };
    if missing_revision {
        dir_cache.insert(dir.to_path_buf(), result.clone());
    } else {
        for dir in visited {
            dir_cache.insert(dir, result.clone());
        }
    }
    result
}

#[derive(Clone)]
enum GoModuleLookup<T> {
    Found(T),
    Missing,
    Unnamed,
    /// A historical view without build authority cannot prove whether a
    /// nearer manifest exists; an absent probe was recorded as
    /// [`GoModuleInput::Unavailable`]. Selected files keep the directory
    /// fallback identity while path authority stays incomplete.
    Indeterminate,
    Invalid,
}

// A byte budget, so that retained directory chains cannot grow with the
// workspace. Eviction is cheap: re-walking one chain costs a few go.mod probes,
// and the new receipt is recomputed with its answer. 8 MiB is within the range
// of the workspace's other weighed caches.
const NEAREST_GO_MODULE_CACHE_BYTES: u64 = 8 * 1024 * 1024;

fn go_module_root_generations() -> &'static Cache<PathBuf, Arc<AtomicU64>> {
    static GENERATIONS: LazyLock<Cache<PathBuf, Arc<AtomicU64>>> = LazyLock::new(|| Cache::new(64));
    &GENERATIONS
}

fn nearest_go_module_root_generation(root: &Path) -> u64 {
    go_module_root_generations()
        .get_with(root.to_path_buf(), || Arc::new(AtomicU64::new(0)))
        .load(Ordering::Acquire)
}

fn nearest_go_module_cache() -> &'static Cache<GoModuleCacheKey, GoModuleCacheEntry> {
    static CACHE: LazyLock<Cache<GoModuleCacheKey, GoModuleCacheEntry>> = LazyLock::new(|| {
        build_weighted_cache(
            NEAREST_GO_MODULE_CACHE_BYTES,
            |key: &GoModuleCacheKey, entry: &GoModuleCacheEntry| {
                let mut bytes = 256usize
                    .saturating_add(key.0.to_string_lossy().len())
                    .saturating_add(key.1.to_string_lossy().len());
                if let GoModuleLookup::Found((anchor, module_path)) = &entry.0 {
                    bytes = bytes
                        .saturating_add(anchor.to_string_lossy().len())
                        .saturating_add(module_path.len());
                }
                // Charge the full shared allocation for every entry, even
                // when this directory's receipt starts at a later offset.
                bytes = entry.1.inputs.iter().fold(bytes, |bytes, input| {
                    bytes.saturating_add(match input {
                        GoModuleInput::File { rel_path, .. }
                        | GoModuleInput::PathAbsent { rel_path } => {
                            64usize.saturating_add(rel_path.len())
                        }
                        GoModuleInput::Unavailable => 64,
                    })
                });
                bytes.min(u32::MAX as usize) as u32
            },
        )
    });
    &CACHE
}

/// Invalidate only the live checkout whose files changed.
pub fn invalidate_nearest_go_module_cache_for_root(root: &Path) {
    if let Some(generation) = go_module_root_generations().get(root) {
        generation.fetch_add(1, Ordering::AcqRel);
    }
}

/// Clear all legacy disk cache roots.
pub fn invalidate_nearest_go_module_cache() {
    for (_, generation) in go_module_root_generations().iter() {
        generation.fetch_add(1, Ordering::AcqRel);
    }
    nearest_go_module_cache().invalidate_all();
}

#[cfg(test)]
fn go_mod_probe_attempts() -> &'static Mutex<HashMap<PathBuf, usize>> {
    static ATTEMPTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
    ATTEMPTS.get_or_init(|| Mutex::new(HashMap::default()))
}

#[cfg(test)]
fn go_module_root_opens() -> &'static Mutex<HashMap<PathBuf, usize>> {
    static OPENS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
    OPENS.get_or_init(|| Mutex::new(HashMap::default()))
}

fn nearest_go_module_entry(dir: &Path, root: &Path) -> GoModuleCacheEntry {
    let cache = nearest_go_module_cache();
    let generation = nearest_go_module_root_generation(root);
    let mut checkout = None;
    let mut visited = Vec::new();
    let mut inputs = Vec::new();
    let mut cursor = dir;
    let result = loop {
        if !cursor.starts_with(root) {
            inputs.push(GoModuleInput::Unavailable);
            break GoModuleLookup::Invalid;
        }
        let key = (root.to_path_buf(), cursor.to_path_buf(), generation);
        if let Some(cached) = cache.get(&key) {
            if visited.is_empty() {
                return cached;
            }
            inputs.extend(cached.1.iter().cloned());
            break cached.0;
        }
        visited.push((key, inputs.len()));
        #[cfg(test)]
        {
            *go_mod_probe_attempts()
                .lock()
                .expect("go module probe count mutex")
                .entry(root.to_path_buf())
                .or_default() += 1;
        }
        let checkout = match &mut checkout {
            Some(checkout) => checkout,
            slot @ None => {
                #[cfg(test)]
                {
                    *go_module_root_opens()
                        .lock()
                        .unwrap()
                        .entry(root.to_path_buf())
                        .or_default() += 1;
                }
                let Ok(opened) = ContainedRoot::open(root) else {
                    inputs.push(GoModuleInput::Unavailable);
                    break GoModuleLookup::Invalid;
                };
                slot.insert(opened)
            }
        };
        let contents =
            match probe_go_module_input(checkout, &cursor.join("go.mod"), root, &mut inputs) {
                Some(contents) => contents,
                None => break GoModuleLookup::Invalid,
            };
        if let Some(contents) = contents {
            break match parse_go_module_manifest(&contents) {
                Some(Some(module_path)) => {
                    GoModuleLookup::Found((cursor.to_path_buf(), module_path))
                }
                Some(None) => GoModuleLookup::Unnamed,
                None => GoModuleLookup::Invalid,
            };
        }
        if cursor == root {
            break GoModuleLookup::Missing;
        }
        let Some(parent) = cursor.parent() else {
            inputs.push(GoModuleInput::Unavailable);
            break GoModuleLookup::Invalid;
        };
        // A vendor tree names its packages by the path below it, with no
        // module prefix; see `go_vendor_root`.
        if parent.file_name() == Some("vendor".as_ref()) {
            match probe_go_module_input(checkout, &parent.join("modules.txt"), root, &mut inputs) {
                Some(Some(_)) => {
                    break GoModuleLookup::Found((parent.to_path_buf(), String::new()));
                }
                Some(None) => {}
                None => break GoModuleLookup::Invalid,
            }
        }
        cursor = parent;
    };
    let inputs: std::sync::Arc<[GoModuleInput]> = inputs.into();
    // Generation is also part of the key: an invalidator racing this check
    // and the inserts below can never expose these entries to its successor.
    if nearest_go_module_root_generation(root) == generation {
        for (key, offset) in visited {
            cache.insert(
                key,
                (
                    result.clone(),
                    GoModuleInputs {
                        inputs: Arc::clone(&inputs),
                        offset,
                    },
                ),
            );
        }
    }
    (result, GoModuleInputs { inputs, offset: 0 })
}

/// Read one identity input of the nearest-module walk and record it in the
/// receipt. `None` means the input could not be read (the answer is then
/// invalid); `Some(None)` is a recorded absence.
fn probe_go_module_input(
    checkout: &ContainedRoot,
    path: &Path,
    root: &Path,
    inputs: &mut Vec<GoModuleInput>,
) -> Option<Option<String>> {
    let Ok(relative) = path.strip_prefix(root) else {
        inputs.push(GoModuleInput::Unavailable);
        return None;
    };
    let (contents, observation) = observe_go_module_input(relative, checkout.read(relative));
    let available = !matches!(observation, GoModuleInput::Unavailable);
    inputs.push(observation);
    available.then_some(contents)
}

fn observe_go_module_input(
    relative: &Path,
    bytes: std::io::Result<Vec<u8>>,
) -> (Option<String>, GoModuleInput) {
    let rel_path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(relative);
    match bytes {
        Ok(bytes) => {
            let Ok(contents) = String::from_utf8(bytes) else {
                return (None, GoModuleInput::Unavailable);
            };
            let snapshot = brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot::disk(
                contents.as_str(),
            );
            let observation = GoModuleInput::File {
                content_digest: brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(
                    contents.as_bytes(),
                ),
                rel_path,
                blob: snapshot.oid().as_bytes().try_into().expect("blob width"),
            };
            (Some(contents), observation)
        }
        Err(error)
            if contained_read::refusal(&error).is_none()
                && error.kind() == std::io::ErrorKind::NotFound =>
        {
            (None, GoModuleInput::PathAbsent { rel_path })
        }
        Err(_) => (None, GoModuleInput::Unavailable),
    }
}

/// Import path with no `go.mod`: the project-relative parent directory, or the
/// declared package name for files sitting at the project root. This preserves
/// the historical `package.Symbol` shape for flat, module-less fixtures.
fn no_module_base(file: &ProjectFile, declared_base: &str) -> String {
    let parent = file.parent().to_string_lossy().replace('\\', "/");
    let parent = parent.trim_matches('/');
    if parent.is_empty() {
        declared_base.to_string()
    } else {
        parent.to_string()
    }
}

fn join_import_path(module_path: &str, rel_dir: &str) -> String {
    let module_path = module_path.trim_matches('/');
    let rel_dir = rel_dir.trim_matches('/');
    if rel_dir.is_empty() {
        module_path.to_string()
    } else if module_path.is_empty() {
        // A vendor tree root: the directory below it is the import path.
        rel_dir.to_string()
    } else {
        format!("{module_path}/{rel_dir}")
    }
}

/// Extract the `module` directive's path from `go.mod` source.
///
/// This is deliberately a conservative recognizer, not a claim that the whole
/// `go.mod` is valid. It accepts exactly one top-level `module` directive in
/// either the direct or parenthesized grammar form. Identifiers and interpreted
/// strings are decoded according to the go.mod lexical rules; raw backtick
/// strings are rejected. Decoded paths are checked against the module-path
/// element restrictions. Other directives may surround the module directive,
/// including blocks. Malformed lexical
/// input, duplicate directives, extra module arguments, or invalid module paths
/// return `None`, making workspace authority incomplete rather than publishing
/// a guessed identity.
pub fn go_module_path_from_source(contents: &str) -> Option<String> {
    parse_go_module_manifest(contents).flatten()
}

/// `Some(None)` is a lexically valid go.mod with no module directive. Go
/// still treats that file as a module boundary, but it has no import path.
pub(crate) fn parse_go_module_manifest(contents: &str) -> Option<Option<String>> {
    let tokens = go_mod_tokens(contents)?;
    let mut module_path = None;
    let mut cursor = 0;
    let mut other_block_depth = 0;
    while cursor < tokens.len() {
        let line = next_go_mod_line(&tokens, &mut cursor);
        if line.is_empty() {
            continue;
        }
        if other_block_depth > 0 {
            update_go_mod_block_depth(line, &mut other_block_depth);
            continue;
        }
        if !matches!(line.first(), Some(GoModToken::Identifier(keyword)) if keyword == "module") {
            update_go_mod_block_depth(line, &mut other_block_depth);
            continue;
        }
        if module_path.is_some() || line.len() != 2 {
            return None;
        }
        if matches!(line.get(1), Some(GoModToken::LeftParen)) {
            let path_line = next_go_mod_line(&tokens, &mut cursor);
            let close_line = next_go_mod_line(&tokens, &mut cursor);
            if path_line.len() != 1 || close_line != [GoModToken::RightParen] {
                return None;
            }
            module_path = Some(go_module_path_token(&path_line[0])?.to_owned());
        } else {
            module_path = Some(go_module_path_token(&line[1])?.to_owned());
        }
    }
    match module_path {
        Some(path) if valid_go_module_path(&path) => Some(Some(path)),
        Some(_) => None,
        None => Some(None),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GoModToken {
    Identifier(String),
    String(String),
    LeftParen,
    RightParen,
    Newline,
}

fn go_mod_tokens(contents: &str) -> Option<Vec<GoModToken>> {
    let limits = crate::build_files::BuildFileLimits {
        max_bytes: usize::MAX,
        max_tokens: usize::MAX,
        max_entries: usize::MAX,
    };
    crate::build_files::lex(contents, &limits, &|| false)
        .ok()
        .map(|tokens| tokens.into_iter().map(|token| token.kind).collect())
}

fn next_go_mod_line<'a>(tokens: &'a [GoModToken], cursor: &mut usize) -> &'a [GoModToken] {
    let start = *cursor;
    while *cursor < tokens.len() && !matches!(tokens[*cursor], GoModToken::Newline) {
        *cursor += 1;
    }
    let line = &tokens[start..*cursor];
    if *cursor < tokens.len() {
        *cursor += 1;
    }
    line
}

fn update_go_mod_block_depth(line: &[GoModToken], block_depth: &mut usize) {
    for token in line {
        match token {
            GoModToken::LeftParen => *block_depth += 1,
            GoModToken::RightParen => *block_depth = (*block_depth).saturating_sub(1),
            GoModToken::Identifier(_) | GoModToken::String(_) | GoModToken::Newline => {}
        }
    }
}

fn go_module_path_token(token: &GoModToken) -> Option<&str> {
    match token {
        GoModToken::Identifier(value) | GoModToken::String(value) => Some(value),
        GoModToken::LeftParen | GoModToken::RightParen | GoModToken::Newline => None,
    }
}

pub(crate) fn valid_go_module_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    let mut segment_start = 0;
    for (offset, character) in path.char_indices() {
        if character == '/' {
            let segment = &path[segment_start..offset];
            if !valid_go_module_path_element(segment) {
                return false;
            }
            segment_start = offset + character.len_utf8();
        } else if !(character.is_ascii_alphanumeric() || matches!(character, '-' | '.' | '_' | '~'))
        {
            return false;
        }
    }
    valid_go_module_path_element(&path[segment_start..])
}

/// Whether `path` is a module path Go accepts for a module download, as in a
/// `go: downloading <module> <version>` progress line.
///
/// This is `valid_go_module_path` plus Go's module-path first-element rules:
/// the first `/`-separated element must contain `.`, must not start with `-`,
/// and may contain only lowercase ASCII letters, ASCII digits, `.`, or `-`.
/// Later elements retain `valid_go_module_path`'s rules, including uppercase
/// letters that Go escapes in cache paths.
pub fn valid_go_downloaded_module_path(path: &str) -> bool {
    if !valid_go_module_path(path) {
        return false;
    }
    let first = path.split_once('/').map_or(path, |(first, _)| first);
    first.contains('.')
        && !first.starts_with('-')
        && first.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
}

fn valid_go_module_path_element(element: &str) -> bool {
    if element.is_empty() || element.starts_with('.') || element.ends_with('.') {
        return false;
    }
    let prefix = element
        .char_indices()
        .find_map(|(offset, character)| (character == '.').then_some(&element[..offset]))
        .unwrap_or(element);
    if is_windows_reserved_name(prefix) {
        return false;
    }
    let bytes = prefix.as_bytes();
    let mut digit_start = bytes.len();
    while digit_start > 0 && bytes[digit_start - 1].is_ascii_digit() {
        digit_start -= 1;
    }
    digit_start == bytes.len() || digit_start == 0 || bytes[digit_start - 1] != b'~'
}

fn is_windows_reserved_name(prefix: &str) -> bool {
    if ["con", "prn", "aux", "nul"]
        .iter()
        .any(|reserved| prefix.eq_ignore_ascii_case(reserved))
    {
        return true;
    }
    let bytes = prefix.as_bytes();
    bytes.len() == 4
        && (prefix[..3].eq_ignore_ascii_case("com") || prefix[..3].eq_ignore_ascii_case("lpt"))
        && matches!(bytes[3], b'1'..=b'9')
}

#[cfg(test)]
mod tests {
    use super::go_package_identity_available;
    use super::{
        GoWorkspacePathIndex, canonical_go_package_name, canonical_go_workspace_package_name,
        go_mod_probe_attempts, go_module_path_from_source, go_vendor_package_alias,
        invalidate_nearest_go_module_cache, source_file_has_build_constraints,
    };
    use crate::declarations::go_package_fq;
    use brokk_bifrost_core::analyzer::fq_name::segment_interner;
    use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project, TestProject};
    use brokk_bifrost_core::analyzer::{Language, ProjectFile};
    use brokk_bifrost_core::path_normalization::NormalizePath;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    #[hardwon("#16942: scoped module inventory must share manifest probes across directories")]
    fn scoped_index_reads_each_manifest_once() {
        use brokk_bifrost_core::analyzer::project::{ProjectBuildAuthority, ProjectFileSnapshot};
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingProject {
            root: std::path::PathBuf,
            probes: AtomicUsize,
            reads: AtomicUsize,
            all_probes: Mutex<std::collections::HashMap<PathBuf, usize>>,
        }
        impl Project for CountingProject {
            fn build_authority(&self) -> ProjectBuildAuthority<'_> {
                ProjectBuildAuthority::Full {
                    project: self,
                    inventory: None,
                }
            }
            fn root(&self) -> &Path {
                &self.root
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                BTreeSet::from([Language::Go])
            }
            // The listing names every file and states no omission.
            fn configuration_listing_omissions_complete(&self) -> bool {
                true
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(["one/a.go", "two/b.go", "three/c.go"]
                    .into_iter()
                    .map(|path| ProjectFile::new(&self.root, path))
                    .collect())
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                Ok(
                    brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                        std::sync::Arc::new(self.all_files()?),
                        std::sync::Arc::default(),
                    ),
                )
            }
            fn analyzable_files(&self, _: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.all_files()
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                (path == Path::new("go.mod")).then(|| ProjectFile::new(&self.root, path))
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                *self
                    .all_probes
                    .lock()
                    .unwrap()
                    .entry(path.to_path_buf())
                    .or_default() += 1;
                if path == Path::new("go.mod") {
                    self.probes.fetch_add(1, Ordering::Relaxed);
                }
                let file = self.file_by_rel_path(path);
                let kind = if file.is_some() {
                    WorkspacePathKind::File
                } else {
                    WorkspacePathKind::Absent
                };
                (file, kind)
            }
            fn read_file_snapshot(&self, _: &ProjectFile) -> std::io::Result<ProjectFileSnapshot> {
                let read = self.reads.fetch_add(1, Ordering::Relaxed);
                let bytes = if read == 0 {
                    b"module example.test/root\n".as_slice()
                } else {
                    b"module example.test/changed\n".as_slice()
                };
                Ok(ProjectFileSnapshot::disk(bytes.to_vec()))
            }
        }
        let root = tempfile::tempdir().unwrap();
        let full = CountingProject {
            root: root.path().to_path_buf(),
            probes: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            all_probes: Mutex::new(Default::default()),
        };
        let index = GoWorkspacePathIndex::build(
            &full,
            |_| Some("main".into()),
            &Default::default(),
            Vec::new,
        );
        assert!(index.is_complete());
        assert_eq!(full.probes.load(Ordering::Relaxed), 1);
        assert_eq!(full.reads.load(Ordering::Relaxed), 1);

        full.reads.store(0, Ordering::Relaxed);
        full.all_probes.lock().unwrap().clear();
        let mut batch = super::GoModuleObservationBatch::default();
        let first_file = ProjectFile::new(root.path(), "one/a.go");
        let second_file = ProjectFile::new(root.path(), "one/b.go");
        let third_file = ProjectFile::new(root.path(), "two/c.go");
        let first = batch.capture(&full, &first_file);
        let second = batch.capture(&full, &second_file);
        let third = batch.capture(&full, &third_file);
        assert_eq!(full.reads.load(Ordering::Relaxed), 1);
        assert!(
            full.all_probes
                .lock()
                .unwrap()
                .values()
                .all(|count| *count == 1)
        );
        assert_eq!(
            first.package_name(&first_file, "main").unwrap(),
            second.package_name(&second_file, "main").unwrap()
        );
        let root_digest = |entry: &super::GoModuleObservation| {
            entry
                .inputs()
                .iter()
                .find_map(|input| match input {
                    super::GoModuleInput::File { rel_path, blob, .. } if rel_path == "go.mod" => {
                        Some(*blob)
                    }
                    _ => None,
                })
                .unwrap()
        };
        assert_eq!(root_digest(&first), root_digest(&second));
        assert_eq!(root_digest(&first), root_digest(&third));
    }

    struct PinnedModuleProject {
        root: std::path::PathBuf,
        manifest: &'static str,
    }
    impl Project for PinnedModuleProject {
        fn root(&self) -> &Path {
            &self.root
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([Language::Go])
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            Ok(BTreeSet::new())
        }
        fn all_files_with_omissions(
            &self,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
        {
            Ok(
                brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                    std::sync::Arc::new(self.all_files()?),
                    std::sync::Arc::default(),
                ),
            )
        }
        fn analyzable_files(&self, _: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.all_files()
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            (path == Path::new("go.mod")).then(|| ProjectFile::new(&self.root, path))
        }
        fn lookup_literal(
            &self,
            path: &Path,
        ) -> (
            Option<ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
            let file = self.file_by_rel_path(path);
            let kind = if file.is_some() {
                WorkspacePathKind::File
            } else {
                WorkspacePathKind::Absent
            };
            (file, kind)
        }
        fn read_file_snapshot(
            &self,
            _: &ProjectFile,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
            Ok(
                brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk(
                    self.manifest.as_bytes().to_vec(),
                ),
            )
        }
        fn read_source_snapshot(
            &self,
            _: &ProjectFile,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot> {
            Ok(brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot::disk(self.manifest))
        }
    }

    #[test]
    #[hardwon("#16942: source subsets hid the module that qualifies Go packages")]
    fn source_subset_reads_module_from_build_authority() {
        use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject};
        use std::sync::Arc;
        let repo_dir = tempfile::tempdir().unwrap();
        // FilesystemProject stores the canonical root (macOS /private/var, Windows long
        // names instead of an 8.3 TEMP spelling); with_project_build requires the
        // scoped project to share it.
        let repo = repo_dir.path().canonicalize().unwrap().normalize();
        write_file(repo.as_path(), "go.mod", "module example.test/module\n");
        write_file(repo.as_path(), "cmd/app/main.go", "package main\n");
        write_file(repo.as_path(), "pkg/other.go", "package pkg\n");
        let file = ProjectFile::new(repo.as_path(), "cmd/app/main.go");
        let other = ProjectFile::new(repo.as_path(), "pkg/other.go");
        let full = Arc::new(FilesystemProject::new(repo.as_path()).unwrap());
        let scoped = FileSetProject::from_listing(
            repo.as_path(),
            [
                file.rel_path().to_path_buf(),
                other.rel_path().to_path_buf(),
            ],
            Vec::new(),
        )
        .with_project_build(full)
        .with_live_sources_subset();
        assert!(
            matches!(super::nearest_go_module_lookup_in_project(&scoped, &file),
            super::GoModuleLookup::Found((module, rel)) if module == "example.test/module" && rel == "cmd/app")
        );
        assert!(super::nearest_go_module_inputs_in_project(&scoped, &file).iter().any(|input|
            matches!(input, super::GoModuleInput::File { rel_path, .. } if rel_path == "go.mod")));
        assert!(scoped.file_by_rel_path(Path::new("go.mod")).is_none());
        let index = GoWorkspacePathIndex::build(
            &scoped,
            |file| Some(if file == &other { "pkg" } else { "main" }.to_owned()),
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );
        assert_only_uncertified_listing_gap(&index);
        assert_eq!(
            index.canonical_package_name(&file, "main"),
            "example.test/module/cmd/app"
        );
        assert_eq!(
            index.canonical_package_name(&other, "pkg"),
            "example.test/module/pkg"
        );
        assert_eq!(
            index.import_files(&file, "example.test/module/pkg"),
            vec![other]
        );
    }

    #[test]
    #[hardwon("#16942: module metadata must honor overlays and missing revision authority")]
    fn scoped_module_identity_honors_overlay_and_missing_revision() {
        use brokk_bifrost_core::analyzer::project::{FileSetProject, ProjectBuildAuthority};
        struct ScopedSnapshot {
            sources: FileSetProject,
            full: PinnedModuleProject,
        }
        impl Project for ScopedSnapshot {
            fn root(&self) -> &Path {
                self.sources.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.sources.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.sources.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                self.sources.all_files_with_omissions()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.sources.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.sources.file_by_rel_path(path)
            }
            fn build_authority(&self) -> ProjectBuildAuthority<'_> {
                ProjectBuildAuthority::Full {
                    project: &self.full,
                    inventory: None,
                }
            }
        }
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "go.mod", "module example.test/disk\n");
        write_file(repo.path(), "pkg/main.go", "package main\n");
        let file = ProjectFile::new(repo.path(), "pkg/main.go");
        // The build provider owns the request's unsaved bytes; the disk still
        // contains example.test/disk and the source subset excludes go.mod.
        let overlay = ScopedSnapshot {
            sources: FileSetProject::from_listing(
                repo.path(),
                [file.rel_path().to_path_buf()],
                Vec::new(),
            ),
            full: PinnedModuleProject {
                root: repo.path().to_path_buf(),
                manifest: "module example.test/edited\n",
            },
        };
        assert!(
            matches!(super::nearest_go_module_lookup_in_project(&overlay, &file),
            super::GoModuleLookup::Found((module, _)) if module == "example.test/edited")
        );
        assert!(super::nearest_go_module_inputs_in_project(&overlay, &file).iter().any(|input|
            matches!(input, super::GoModuleInput::File { rel_path, .. } if rel_path == "go.mod")));
        let overlay_index = GoWorkspacePathIndex::build(
            &overlay,
            |_| Some("main".to_owned()),
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );
        assert_only_uncertified_listing_gap(&overlay_index);
        assert_eq!(
            overlay_index.canonical_package_name(&file, "main"),
            "example.test/edited/pkg"
        );
        let historical =
            FileSetProject::from_listing(repo.path(), [file.rel_path().to_path_buf()], Vec::new())
                .with_missing_revision_build_authority();
        assert!(matches!(
            super::nearest_go_module_lookup_in_project(&historical, &file),
            super::GoModuleLookup::Indeterminate
        ));
        assert!(
            super::nearest_go_module_inputs_in_project(&historical, &file)
                .iter()
                .any(|input| matches!(input, super::GoModuleInput::Unavailable))
        );
        assert_eq!(
            super::canonical_go_package_name_in_project(&historical, &file, "main").unwrap(),
            "pkg"
        );
        assert_eq!(
            super::canonical_go_workspace_package_name_in_project(&historical, &file, "main"),
            Some("pkg".to_owned())
        );
        assert!(super::go_package_identity_available_in_project(
            &historical,
            &file
        ));
        let historical_index = GoWorkspacePathIndex::build(
            &historical,
            |_| Some("main".to_owned()),
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );
        assert!(!historical_index.is_complete());
        assert!(
            historical_index
                .gaps
                .iter()
                .any(|gap| matches!(gap, super::GoWorkspacePathGap::BuildAuthorityUnavailable))
        );
    }

    /// A historical source subset: only the selected paths are observable and
    /// no build authority can prove metadata outside them absent, but the
    /// selected bytes are readable, as a revision image serves its blobs.
    struct HistoricalSources {
        files: brokk_bifrost_core::analyzer::project::FileSetProject,
        snapshot_reads: std::sync::atomic::AtomicUsize,
    }

    impl HistoricalSources {
        fn new(root: &Path, rel_paths: impl IntoIterator<Item = PathBuf>) -> Self {
            Self {
                files: brokk_bifrost_core::analyzer::project::FileSetProject::from_listing(
                    root,
                    rel_paths,
                    Vec::new(),
                )
                // The selection is the whole revision image: its listing
                // names every input it holds.
                .with_listing_certified(true)
                .with_missing_revision_build_authority(),
                snapshot_reads: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl Project for HistoricalSources {
        fn root(&self) -> &Path {
            self.files.root()
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.files.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.files.all_files()
        }
        fn all_files_with_omissions(
            &self,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
        {
            self.files.all_files_with_omissions()
        }
        fn configuration_listing_omissions_complete(&self) -> bool {
            self.files.configuration_listing_omissions_complete()
        }
        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.files.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.files.file_by_rel_path(path)
        }
        fn lookup_literal(
            &self,
            path: &Path,
        ) -> (
            Option<ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            self.files.lookup_literal(path)
        }
        fn read_file_snapshot(
            &self,
            file: &ProjectFile,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
            self.snapshot_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::fs::read(file.abs_path())
                .map(brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk)
        }
        fn build_authority(
            &self,
        ) -> brokk_bifrost_core::analyzer::project::ProjectBuildAuthority<'_> {
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
        }
    }

    #[test]
    #[hardwon("#17042: any selected ancestor go.mod establishes module-mode refusal")]
    fn historical_selected_manifest_presence_includes_unnamed_and_invalid() {
        for contents in [
            "module example.test/owner\n",
            "go 1.22\n",
            "module a\nmodule b\n",
        ] {
            let repo = tempfile::tempdir().unwrap();
            write_file(repo.path(), "owner/go.mod", contents);
            write_file(repo.path(), "owner/sub/main.go", "package main\n");
            let file = ProjectFile::new(repo.path(), "owner/sub/main.go");
            let project = HistoricalSources::new(
                repo.path(),
                [PathBuf::from("owner/go.mod"), file.rel_path().to_path_buf()],
            );
            let index = GoWorkspacePathIndex::build(
                &project,
                |_| Some("main".to_owned()),
                &Default::default(),
                Vec::new,
            );
            assert!(
                index.historical_has_selected_module_manifest(&file),
                "{contents}"
            );
            assert!(
                !index.historical_has_selected_module_manifest(&ProjectFile::new(
                    repo.path(),
                    "other/main.go"
                ))
            );
        }
    }

    #[test]
    #[hardwon("#17042: parent-relative Go imports use contained selected directories")]
    fn historical_parent_relative_imports_stay_within_workspace() {
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "cmd/app/main.go", "package main\n");
        write_file(repo.path(), "cmd/dep/dep.go", "package dep\n");
        write_file(
            repo.path(),
            "cmd/app/internal/lib/allowed.go",
            "package dep\n",
        );
        write_file(
            repo.path(),
            "cmd/private/internal/lib/denied.go",
            "package dep\n",
        );
        write_file(repo.path(), "internal/lib/root.go", "package dep\n");
        let source = ProjectFile::new(repo.path(), "cmd/app/main.go");
        let target = ProjectFile::new(repo.path(), "cmd/dep/dep.go");
        let historical = HistoricalSources::new(
            repo.path(),
            [
                source.rel_path().to_path_buf(),
                target.rel_path().to_path_buf(),
                PathBuf::from("cmd/app/internal/lib/allowed.go"),
                PathBuf::from("cmd/private/internal/lib/denied.go"),
                PathBuf::from("internal/lib/root.go"),
            ],
        );
        let index = GoWorkspacePathIndex::build(
            &historical,
            |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
            &Default::default(),
            Vec::new,
        );
        for import in ["../dep", "./../dep", "../dep/."] {
            let route = index.historical_import_route(&source, import).unwrap();
            assert_eq!(
                route.representatives,
                std::slice::from_ref(&target),
                "{import}"
            );
            assert!(route.uncertain && route.relative_unconfirmed);
        }
        assert_eq!(
            index.import_files(&source, "."),
            std::slice::from_ref(&source)
        );
        let same_directory = index.historical_import_route(&source, ".").unwrap();
        assert!(same_directory.uncertain && same_directory.relative_unconfirmed);
        assert_eq!(
            same_directory.representatives,
            std::slice::from_ref(&source)
        );
        assert!(index.import_files(&source, "..").is_empty());
        let missing = index.historical_import_route(&source, "./missing").unwrap();
        assert!(missing.uncertain);
        assert!(missing.representatives.is_empty());
        assert!(missing.refusal.is_none());
        for (import, expected) in [
            ("./internal/lib", "cmd/app/internal/lib/allowed.go"),
            ("../../internal/lib", "internal/lib/root.go"),
        ] {
            let route = index.historical_import_route(&source, import).unwrap();
            assert!(route.uncertain && route.relative_unconfirmed, "{import}");
            assert_eq!(
                route.representatives,
                [ProjectFile::new(repo.path(), expected)]
            );
        }
        let denied = index
            .historical_import_route(&source, "../private/internal/lib")
            .unwrap();
        assert!(denied.uncertain);
        assert!(denied.representatives.is_empty());
        assert_eq!(
            denied.refusal,
            Some(super::HistoricalGoImportRefusal::InternalVisibility)
        );
        for import in ["../../../outside", "../../.."] {
            assert!(index.import_files(&source, import).is_empty());
            let route = index.historical_import_route(&source, import).unwrap();
            assert_eq!(
                route.refusal,
                Some(super::HistoricalGoImportRefusal::OutsideWorkspace)
            );
            assert_eq!(
                super::go_relative_import_directory(&source, import),
                Some(None)
            );
        }
        assert_eq!(
            super::go_relative_import_directory(&source, "example.test/dep"),
            None
        );
    }

    #[test]
    #[hardwon(
        "#17042: incomplete workspace path receipts must distinguish missing build authority"
    )]
    fn incomplete_path_answer_records_missing_revision_authority() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        let repo_dir = tempfile::tempdir().unwrap();
        // FilesystemProject stores the canonical root (macOS /private/var, Windows long
        // names instead of an 8.3 TEMP spelling); the historical view must share it
        // for the two indexes to name the same files.
        let repo = repo_dir.path().canonicalize().unwrap().normalize();
        write_file(repo.as_path(), "go.mod", "module example.test/root\n");
        write_file(repo.as_path(), "main.go", "package main\n");
        let historical = HistoricalSources::new(
            repo.as_path(),
            [PathBuf::from("go.mod"), PathBuf::from("main.go")],
        );
        let full = FilesystemProject::new(repo.as_path()).unwrap();
        let build = |project: &dyn Project| {
            GoWorkspacePathIndex::build(project, |_| None, &Default::default(), Vec::new)
        };
        let historical_index = build(&historical);
        let full_index = build(&full);
        assert!(!historical_index.is_complete());
        assert!(!full_index.is_complete());
        assert!(historical_index.has_missing_revision_build_authority());
        assert!(!full_index.has_missing_revision_build_authority());
        assert!(historical_index.indeterminate_directories.is_empty());
        assert_eq!(
            historical_index.exact_import_paths,
            full_index.exact_import_paths
        );
        assert_eq!(
            historical_index.representative_by_directory,
            full_index.representative_by_directory
        );
        assert_eq!(historical_index.module_roots.len(), 1);
        assert_eq!(
            historical_index.module_roots[0].import_path,
            full_index.module_roots[0].import_path
        );
        assert_ne!(historical_index.read_answer(), full_index.read_answer());
    }

    #[test]
    #[hardwon("#17042: a malformed own manifest must not shadow unrelated selected imports")]
    fn historical_invalid_own_manifest_does_not_block_other_selected_module() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        for (path, content) in [
            ("good/go.mod", "module example.test/good\n"),
            ("good/pkg.go", "package good\n"),
            ("bad/go.mod", "module bad\nmodule duplicate\n"),
            ("bad/pkg.go", "package bad\n"),
            ("caller.go", "package main\n"),
        ] {
            write_file(root, path, content);
        }
        let project = HistoricalSources::new(
            root,
            [
                "good/go.mod",
                "good/pkg.go",
                "bad/go.mod",
                "bad/pkg.go",
                "caller.go",
            ]
            .into_iter()
            .map(PathBuf::from),
        );
        let index = GoWorkspacePathIndex::build(
            &project,
            |_| Some("pkg".to_owned()),
            &Default::default(),
            Vec::new,
        );
        let caller = ProjectFile::new(root, "caller.go");
        let good = ProjectFile::new(root, "good/pkg.go");
        assert_eq!(index.import_files(&caller, "example.test/good"), [good]);
        assert_eq!(
            index
                .unavailable_import_targets(&caller, "example.test/good")
                .count(),
            0
        );
        assert!(!index.is_complete());
    }

    #[test]
    #[hardwon("#17042: historical walks stop before unselected ancestors")]
    fn historical_cached_module_walk_stops_before_ancestor() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        write_file(root, "go.mod", "module example.test/root\n");
        let project = HistoricalSources::new(root, [PathBuf::from("go.mod")]);
        let mut dirs = Default::default();
        let mut probes = Default::default();
        for path in ["a/pkg.go", "b/pkg.go", "go.mod.go"] {
            let file = ProjectFile::new(root, path);
            let cached = super::nearest_go_module_entry_in_project_cached(
                &project,
                &file,
                &mut dirs,
                &mut probes,
            );
            if path == "go.mod.go" {
                assert!(matches!(cached, super::GoModuleLookup::Found(_)));
            } else {
                assert!(matches!(cached, super::GoModuleLookup::Indeterminate));
                assert!(!probes.contains_key(Path::new("go.mod")));
                assert_eq!(
                    project
                        .snapshot_reads
                        .load(std::sync::atomic::Ordering::Relaxed),
                    0
                );
            }
        }
        assert_eq!(
            project
                .snapshot_reads
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert!(
            matches!(probes.get(Path::new("go.mod")), Some(super::GoMetadataProbe::Manifest(Some(module))) if module == "example.test/root")
        );
        let manifest = ProjectFile::new(root, "go.mod");
        let (roots, _, complete) =
            super::go_module_roots_from_files(&project, [&manifest], &mut probes);
        assert!(complete);
        assert_eq!(roots[0].import_path, "example.test/root");
        assert_eq!(
            project
                .snapshot_reads
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    #[test]
    #[hardwon("#17042: an unknown nearer manifest prevents a malformed ancestor refusal")]
    fn historical_descendant_ignores_invalid_ancestor_after_unknown() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        for (path, content) in [
            ("good/go.mod", "module example.test/good\n"),
            ("good/pkg.go", "package good\n"),
            ("bad/go.mod", "module bad\nmodule duplicate\n"),
            ("bad/sub/pkg.go", "package bad\n"),
            ("caller.go", "package main\n"),
        ] {
            write_file(root, path, content);
        }
        let project = HistoricalSources::new(
            root,
            [
                "good/go.mod",
                "good/pkg.go",
                "bad/go.mod",
                "bad/sub/pkg.go",
                "caller.go",
            ]
            .into_iter()
            .map(PathBuf::from),
        );
        let index = GoWorkspacePathIndex::build(
            &project,
            |_| Some("pkg".to_owned()),
            &Default::default(),
            Vec::new,
        );
        let caller = ProjectFile::new(root, "caller.go");
        let bad = ProjectFile::new(root, "bad/sub/pkg.go");
        assert_eq!(
            index.import_files(&caller, "example.test/good"),
            [ProjectFile::new(root, "good/pkg.go")]
        );
        assert_eq!(
            index
                .unavailable_import_targets(&caller, "example.test/good")
                .count(),
            0
        );
        assert_eq!(index.canonical_package_name(&bad, "pkg"), "bad/sub");
    }

    #[test]
    #[hardwon("#17042: external-test-only siblings still leave module relation unknown")]
    fn historical_external_test_only_directory_preserves_unknown_module_relation() {
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "pkg/main.go", "package pkg\n");
        write_file(repo.path(), "known/go.mod", "module example.test/known\n");
        write_file(
            repo.path(),
            "known/external_test.go",
            "package known_test\n",
        );
        let source = ProjectFile::new(repo.path(), "pkg/main.go");
        let historical = HistoricalSources::new(
            repo.path(),
            [
                source.rel_path().to_path_buf(),
                PathBuf::from("known/go.mod"),
                PathBuf::from("known/external_test.go"),
            ],
        );
        let index = GoWorkspacePathIndex::build(
            &historical,
            |file| Some(if file == &source { "pkg" } else { "known_test" }.to_owned()),
            &Default::default(),
            Vec::new,
        );
        assert!(index.has_unknown_module_relation(&source));
        assert!(index.import_files(&source, "example.test/known").is_empty());
    }

    #[test]
    #[hardwon(
        "#17042: historical module competition includes another source in the importer's directory"
    )]
    fn historical_module_competitor_detects_other_same_directory_sources() {
        let repo = tempfile::tempdir().unwrap();
        for (path, source) in [
            ("cmd/main.go", "package main\n"),
            ("cmd/helper.go", "package main\n"),
            ("confirmed/go.mod", "module example.test/dep\n"),
            ("confirmed/dep.go", "package dep\n"),
            ("cmd/vendor/example.test/near/near.go", "package near\n"),
        ] {
            write_file(repo.path(), path, source);
        }
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let base = [
            "cmd/main.go",
            "confirmed/go.mod",
            "confirmed/dep.go",
            "cmd/vendor/example.test/near/near.go",
        ];
        let clause = |file: &ProjectFile| {
            Some(
                if file.parent() == Path::new("confirmed") {
                    "dep"
                } else if file == &source {
                    "main"
                } else {
                    "near"
                }
                .to_owned(),
            )
        };
        let single = HistoricalSources::new(repo.path(), base.into_iter().map(PathBuf::from));
        let index = GoWorkspacePathIndex::build(&single, clause, &Default::default(), Vec::new);
        // The near vendor directory is itself indeterminate, so use a second
        // view without it to isolate another source in the caller's directory.
        let no_vendor = HistoricalSources::new(
            repo.path(),
            ["cmd/main.go", "confirmed/go.mod", "confirmed/dep.go"]
                .into_iter()
                .map(PathBuf::from),
        );
        let before = GoWorkspacePathIndex::build(&no_vendor, clause, &Default::default(), Vec::new);
        let route = before
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert!(
            !before
                .indeterminate_multi_source_directories
                .contains(Path::new("cmd"))
        );
        assert_eq!(
            route.representatives,
            vec![ProjectFile::new(repo.path(), "confirmed/dep.go")]
        );
        let with_helper = HistoricalSources::new(
            repo.path(),
            [
                "cmd/main.go",
                "cmd/helper.go",
                "confirmed/go.mod",
                "confirmed/dep.go",
            ]
            .into_iter()
            .map(PathBuf::from),
        );
        let after = GoWorkspacePathIndex::build(
            &with_helper,
            |file| {
                Some(
                    if file.parent() == Path::new("confirmed") {
                        "dep"
                    } else {
                        "main"
                    }
                    .to_owned(),
                )
            },
            &Default::default(),
            Vec::new,
        );
        let route = after
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain);
        assert!(
            after
                .indeterminate_multi_source_directories
                .contains(Path::new("cmd"))
        );
        assert_eq!(
            route.representatives,
            vec![ProjectFile::new(repo.path(), "confirmed/dep.go")]
        );
        assert_ne!(before.read_answer(), after.read_answer());
        assert!(
            index
                .historical_import_route(&source, "example.test/near")
                .unwrap()
                .uncertain
        );
        assert!(
            after
                .historical_import_route(&source, "./missing")
                .unwrap()
                .uncertain
        );
    }

    #[test]
    #[hardwon("#17042: duplicate selected modules make historical imports ambiguous")]
    fn historical_module_route_retains_competing_established_directories() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("cmd/go.mod", "module example.test/app\n"),
            ("cmd/main.go", "package main\n"),
            (
                "cmd/vendor/modules.txt",
                "# example.test/other v1.0.0\nexample.test/other\n",
            ),
            ("first/go.mod", "module example.test/dep\n"),
            ("first/dep.go", "package dep\n"),
            ("second/go.mod", "module example.test/dep\n"),
            ("second/dep.go", "package dep\n"),
        ] {
            write_file(repo.path(), path, contents);
        }
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let first = ProjectFile::new(repo.path(), "first/dep.go");
        let second = ProjectFile::new(repo.path(), "second/dep.go");
        let project = HistoricalSources::new(
            repo.path(),
            [
                "cmd/go.mod",
                "cmd/main.go",
                "cmd/vendor/modules.txt",
                "first/go.mod",
                "first/dep.go",
                "second/go.mod",
                "second/dep.go",
            ]
            .into_iter()
            .map(PathBuf::from),
        );
        let index = GoWorkspacePathIndex::build(
            &project,
            |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
            &Default::default(),
            Vec::new,
        );
        assert!(index.indeterminate_directories.is_empty());
        assert_eq!(
            index.canonical_package_name(&first, "dep"),
            "example.test/dep"
        );
        assert_eq!(
            index.canonical_package_name(&second, "dep"),
            "example.test/dep"
        );
        let route = index
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.ambiguous);
        assert!(route.uncertain);
        assert!(route.unavailable.is_empty());
        assert_eq!(route.representatives, vec![first.clone(), second]);

        let single = HistoricalSources::new(
            repo.path(),
            [
                "cmd/go.mod",
                "cmd/main.go",
                "cmd/vendor/modules.txt",
                "first/go.mod",
                "first/dep.go",
            ]
            .into_iter()
            .map(PathBuf::from),
        );
        let index = GoWorkspacePathIndex::build(
            &single,
            |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
            &Default::default(),
            Vec::new,
        );
        let route = index
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(!route.ambiguous);
        assert!(!route.uncertain);
        assert_eq!(route.representatives, vec![first]);
    }

    #[test]
    #[hardwon("#17042: historical module misses cannot certify an absent import")]
    fn historical_module_miss_is_uncertain_with_only_the_callers_manifest() {
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "go.mod", "module example.test/app\n");
        write_file(repo.path(), "main.go", "package main\n");
        let source = ProjectFile::new(repo.path(), "main.go");
        let project = HistoricalSources::new(repo.path(), ["go.mod", "main.go"].map(PathBuf::from));
        let index = GoWorkspacePathIndex::build(
            &project,
            |_| Some("main".to_owned()),
            &Default::default(),
            Vec::new,
        );
        assert!(index.indeterminate_directories.is_empty());
        let route = index
            .historical_import_route(&source, "example.test/missing")
            .unwrap();
        assert!(route.uncertain);
        assert!(route.representatives.is_empty());
        assert!(route.refusal.is_none());
        assert_eq!(
            index
                .historical_import_route(&source, "./missing")
                .unwrap()
                .refusal,
            Some(super::HistoricalGoImportRefusal::RelativeInModuleMode)
        );
        let self_route = index
            .historical_import_route(&source, "example.test/app")
            .unwrap();
        assert!(!self_route.uncertain);
        assert_eq!(self_route.representatives, vec![source]);
    }

    #[test]
    #[hardwon("#17042: missing historical vendor evidence cannot certify a module import")]
    fn historical_module_candidate_needs_affirmative_vendor_exclusion() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("go.mod", "module example.test/app\n"),
            ("main.go", "package main\n"),
            (
                "vendor/modules.txt",
                "# example.test/other v1.0.0\nexample.test/other\n",
            ),
            ("alt/go.mod", "module example.test/dep\n"),
            ("alt/dep.go", "package dep\n"),
        ] {
            write_file(repo.path(), path, contents);
        }
        let source = ProjectFile::new(repo.path(), "main.go");
        let target = ProjectFile::new(repo.path(), "alt/dep.go");
        let build = |paths: &[&str]| {
            let project =
                HistoricalSources::new(repo.path(), paths.iter().copied().map(PathBuf::from));
            GoWorkspacePathIndex::build(
                &project,
                |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
                &Default::default(),
                Vec::new,
            )
        };
        let no_listing = build(&["go.mod", "main.go", "alt/go.mod", "alt/dep.go"]);
        let route = no_listing
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target.clone()]);
        let local = no_listing
            .historical_import_route(&source, "example.test/app")
            .unwrap();
        assert!(!local.uncertain && !local.vendor_unconfirmed);
        assert_eq!(local.representatives, vec![source.clone()]);
        let excluded = build(&[
            "go.mod",
            "main.go",
            "vendor/modules.txt",
            "alt/go.mod",
            "alt/dep.go",
        ]);
        let route = excluded
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(!route.uncertain && !route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target.clone()]);
        let unknown_root = build(&["main.go", "vendor/modules.txt", "alt/go.mod", "alt/dep.go"]);
        let route = unknown_root
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target]);
    }

    #[test]
    #[hardwon("#17042: admission-refused ordinary vendor sources block farther copies")]
    fn historical_refused_ordinary_vendor_source_blocks_farther_route() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("cmd/main.go", "package main\n"),
            ("cmd/vendor/example.test/dep/blocked.go", "package dep\n"),
            ("cmd/vendor/example.test/dep/zblocked.go", "package dep\n"),
            ("cmd/vendor/example.test/dep/readable.go", "package dep\n"),
            (
                "cmd/vendor/example.test/dep/only_test.go",
                "package dep_test\n",
            ),
            ("vendor/example.test/dep/dep.go", "package dep\n"),
        ] {
            write_file(repo.path(), path, contents);
        }
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let near = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/blocked.go");
        let later = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/zblocked.go");
        let readable = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/readable.go");
        let test = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/only_test.go");
        let far = ProjectFile::new(repo.path(), "vendor/example.test/dep/dep.go");
        let paths = [
            "cmd/main.go",
            "cmd/vendor/example.test/dep/blocked.go",
            "cmd/vendor/example.test/dep/zblocked.go",
            "cmd/vendor/example.test/dep/only_test.go",
            "vendor/example.test/dep/dep.go",
        ];
        let project = HistoricalSources::new(repo.path(), paths.map(PathBuf::from));
        let clause = |file: &ProjectFile| {
            if file == &near || file == &later {
                None
            } else if file == &source {
                Some("main".to_owned())
            } else if file == &test {
                Some("dep_test".to_owned())
            } else {
                Some("dep".to_owned())
            }
        };
        let denied = [near.clone(), later.clone()].into_iter().collect();
        let index = GoWorkspacePathIndex::build(&project, clause, &denied, Vec::new);
        let route = index
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain);
        assert!(route.representatives.is_empty());
        assert!(route.unavailable.contains(&near));
        assert!(!route.unavailable.contains(&later));
        assert!(
            index
                .unavailable_import_targets(&source, "example.test/dep")
                .any(|file| file == &near)
        );

        let mixed = HistoricalSources::new(
            repo.path(),
            paths
                .into_iter()
                .map(PathBuf::from)
                .chain([readable.rel_path().to_path_buf()]),
        );
        let mixed_index = GoWorkspacePathIndex::build(&mixed, clause, &denied, Vec::new);
        let mixed_route = mixed_index
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(mixed_route.uncertain);
        assert_eq!(mixed_route.representatives, vec![readable]);
        assert_eq!(mixed_route.unavailable, vec![near.clone()]);
        assert_ne!(index.read_answer(), mixed_index.read_answer());

        let admitted = GoWorkspacePathIndex::build(
            &project,
            |file| {
                Some(
                    if file == &source {
                        "main"
                    } else if file == &test {
                        "dep_test"
                    } else {
                        "dep"
                    }
                    .to_owned(),
                )
            },
            &Default::default(),
            Vec::new,
        );
        let route = admitted
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![near.clone(), far.clone()]);
        assert_ne!(index.read_answer(), admitted.read_answer());

        let no_near = HistoricalSources::new(
            repo.path(),
            ["cmd/main.go", "vendor/example.test/dep/dep.go"].map(PathBuf::from),
        );
        let index = GoWorkspacePathIndex::build(
            &no_near,
            |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
            &Default::default(),
            Vec::new,
        );
        let route = index
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![far.clone()]);

        let current = brokk_bifrost_core::analyzer::project::FileSetProject::from_listing(
            repo.path(),
            paths.map(PathBuf::from),
            Vec::new(),
        );
        let current_index = GoWorkspacePathIndex::build(&current, clause, &denied, Vec::new);
        assert!(
            current_index
                .historical_import_route(&source, "example.test/dep")
                .is_none()
        );
        assert_eq!(
            current_index.import_files(&source, "example.test/dep"),
            vec![far]
        );
    }

    #[test]
    #[hardwon("#17042: historical module-mode vendor routes need listing evidence")]
    fn historical_vendor_listing_evidence_keeps_partial_candidates() {
        struct VendorListingUnavailable(HistoricalSources);
        impl Project for VendorListingUnavailable {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn configuration_listing_omissions_complete(&self) -> bool {
                self.0.configuration_listing_omissions_complete()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                self.0.all_files_with_omissions()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn lookup_literal(
                &self,
                path: &Path,
            ) -> (
                Option<ProjectFile>,
                brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
            ) {
                self.0.lookup_literal(path)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>
            {
                if file.rel_path() == Path::new("vendor/modules.txt") {
                    Err(std::io::Error::other("unreadable vendor listing"))
                } else {
                    self.0.read_file_snapshot(file)
                }
            }
            fn build_authority(
                &self,
            ) -> brokk_bifrost_core::analyzer::project::ProjectBuildAuthority<'_> {
                brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
            }
        }
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "go.mod", "module example.test/app\ngo 1.23\n");
        write_file(repo.path(), "main.go", "package main\n");
        write_file(
            repo.path(),
            "vendor/example.test/dep/dep.go",
            "package dep\n",
        );
        write_file(
            repo.path(),
            "vendor/modules.txt",
            "# example.test/dep v1.0.0\nexample.test/dep\n",
        );
        let source = ProjectFile::new(repo.path(), "main.go");
        let target = ProjectFile::new(repo.path(), "vendor/example.test/dep/dep.go");
        let paths = [
            "go.mod",
            "main.go",
            "vendor/modules.txt",
            "vendor/example.test/dep/dep.go",
        ];
        let selected = || HistoricalSources::new(repo.path(), paths.map(PathBuf::from));
        let build = |project: &dyn Project| {
            GoWorkspacePathIndex::build(
                project,
                |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
                &Default::default(),
                Vec::new,
            )
        };
        let confirmed = build(&selected());
        let route = confirmed
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(!route.uncertain && !route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target.clone()]);
        let unreadable = build(&VendorListingUnavailable(selected()));
        let route = unreadable
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target.clone()]);
        assert_ne!(confirmed.read_answer(), unreadable.read_answer());
        let selected_without_manifest = || {
            HistoricalSources::new(
                repo.path(),
                [
                    "main.go",
                    "vendor/modules.txt",
                    "vendor/example.test/dep/dep.go",
                ]
                .map(PathBuf::from),
            )
        };
        let route = build(&selected_without_manifest())
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target.clone()]);
        let route = build(&VendorListingUnavailable(selected_without_manifest()))
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target.clone()]);
        write_file(
            repo.path(),
            "vendor/modules.txt",
            "# example.test/other v1.0.0\nexample.test/other\n",
        );
        let unlisted = build(&selected());
        let route = unlisted
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target.clone()]);
        assert_ne!(confirmed.read_answer(), unlisted.read_answer());
        let route = build(&selected_without_manifest())
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target.clone()]);
        let missing = HistoricalSources::new(
            repo.path(),
            ["go.mod", "main.go", "vendor/example.test/dep/dep.go"].map(PathBuf::from),
        );
        let route = build(&missing)
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target.clone()]);
        let source_only = HistoricalSources::new(
            repo.path(),
            ["main.go", "vendor/example.test/dep/dep.go"].map(PathBuf::from),
        );
        let route = build(&source_only)
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![target.clone()]);
        let current = brokk_bifrost_core::analyzer::project::FileSetProject::from_listing(
            repo.path(),
            paths.map(PathBuf::from),
            Vec::new(),
        );
        let current = build(&current);
        assert!(
            current
                .historical_import_route(&source, "example.test/dep")
                .is_none()
        );
        assert_eq!(
            current.import_files(&source, "example.test/dep"),
            vec![target]
        );
    }

    #[test]
    #[hardwon("#17042: a selected vendor listing can shadow without selected source files")]
    fn historical_vendor_listing_can_precede_a_module_without_a_selected_file() {
        struct UnreadableListing(HistoricalSources);
        impl Project for UnreadableListing {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn configuration_listing_omissions_complete(&self) -> bool {
                self.0.configuration_listing_omissions_complete()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                self.0.all_files_with_omissions()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn lookup_literal(
                &self,
                path: &Path,
            ) -> (
                Option<ProjectFile>,
                brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
            ) {
                self.0.lookup_literal(path)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>
            {
                if file.rel_path() == Path::new("vendor/modules.txt") {
                    Err(std::io::Error::other("unreadable vendor listing"))
                } else {
                    self.0.read_file_snapshot(file)
                }
            }
            fn build_authority(
                &self,
            ) -> brokk_bifrost_core::analyzer::project::ProjectBuildAuthority<'_> {
                brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
            }
        }
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("go.mod", "module example.test/app\ngo 1.23\n"),
            ("main.go", "package main\n"),
            ("alt/go.mod", "module example.test/dep\n"),
            ("alt/dep.go", "package dep\n"),
            (
                "vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("cmd/go.mod", "module example.test/cmd\ngo 1.23\n"),
            ("cmd/main.go", "package main\n"),
            (
                "cmd/vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("cmd/vendor/example.test/dep/dep.go", "package dep\n"),
            ("vendor/example.test/dep/dep.go", "package dep\n"),
        ] {
            write_file(repo.path(), path, contents);
        }
        let source = ProjectFile::new(repo.path(), "main.go");
        let target = ProjectFile::new(repo.path(), "alt/dep.go");
        let selected = [
            "go.mod",
            "main.go",
            "alt/go.mod",
            "alt/dep.go",
            "vendor/modules.txt",
        ];
        let project = || HistoricalSources::new(repo.path(), selected.map(PathBuf::from));
        let build = |project: &dyn Project| {
            GoWorkspacePathIndex::build(
                project,
                |file| {
                    Some(
                        if file
                            .rel_path()
                            .file_name()
                            .is_some_and(|name| name == "main.go")
                        {
                            "main"
                        } else {
                            "dep"
                        }
                        .to_owned(),
                    )
                },
                &Default::default(),
                Vec::new,
            )
        };
        let named = build(&project());
        let route = named
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.vendor_unconfirmed && route.uncertain);
        assert_eq!(route.representatives, vec![target.clone()]);
        let current = brokk_bifrost_core::analyzer::project::FileSetProject::from_listing(
            repo.path(),
            selected.map(PathBuf::from),
            Vec::new(),
        );
        let current = build(&current);
        assert!(
            current
                .historical_import_route(&source, "example.test/dep")
                .is_none()
        );
        assert_eq!(
            current.import_files(&source, "example.test/dep"),
            vec![target.clone()]
        );
        let unreadable = build(&UnreadableListing(project()));
        let route = unreadable
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.vendor_unconfirmed && route.uncertain);
        assert_eq!(route.representatives, vec![target.clone()]);
        write_file(repo.path(), "vendor/modules.txt", "invalid package line\n");
        let malformed = build(&project());
        let route = malformed
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.vendor_unconfirmed && route.uncertain);
        assert_eq!(route.representatives, vec![target.clone()]);
        write_file(
            repo.path(),
            "vendor/modules.txt",
            "# example.test/other v1.0.0\nexample.test/other\n",
        );
        let other = build(&project());
        let route = other
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(!route.vendor_unconfirmed && !route.uncertain);
        assert_eq!(route.representatives, vec![target.clone()]);
        assert_ne!(named.read_answer(), other.read_answer());
        write_file(
            repo.path(),
            "vendor/modules.txt",
            "# example.test/dep v1.0.0\nexample.test/dep\n",
        );
        let no_alt = HistoricalSources::new(
            repo.path(),
            ["go.mod", "main.go", "vendor/modules.txt"].map(PathBuf::from),
        );
        let route = build(&no_alt)
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.vendor_unconfirmed && route.uncertain && route.representatives.is_empty());

        let nested_source = ProjectFile::new(repo.path(), "cmd/main.go");
        let earlier_listing = HistoricalSources::new(
            repo.path(),
            [
                "cmd/main.go",
                "cmd/vendor/modules.txt",
                "vendor/modules.txt",
                "vendor/example.test/dep/dep.go",
            ]
            .map(PathBuf::from),
        );
        let route = build(&earlier_listing)
            .historical_import_route(&nested_source, "example.test/dep")
            .unwrap();
        assert!(route.vendor_unconfirmed && route.uncertain);
        assert_eq!(
            route.representatives,
            vec![ProjectFile::new(
                repo.path(),
                "vendor/example.test/dep/dep.go"
            )]
        );
        let outer_only = HistoricalSources::new(
            repo.path(),
            [
                "cmd/go.mod",
                "cmd/main.go",
                "alt/go.mod",
                "alt/dep.go",
                "vendor/modules.txt",
            ]
            .map(PathBuf::from),
        );
        let outer_index = build(&outer_only);
        assert!(!outer_index.historical_vendor_listing_may_precede(
            &nested_source,
            "example.test/dep",
            None
        ));
        let route = outer_index
            .historical_import_route(&nested_source, "example.test/dep")
            .unwrap();
        assert!(route.vendor_unconfirmed && route.uncertain);
        assert_eq!(route.representatives, vec![target]);
        let near = HistoricalSources::new(
            repo.path(),
            [
                "cmd/go.mod",
                "cmd/main.go",
                "cmd/vendor/modules.txt",
                "cmd/vendor/example.test/dep/dep.go",
                "vendor/modules.txt",
            ]
            .map(PathBuf::from),
        );
        let route = build(&near)
            .historical_import_route(&nested_source, "example.test/dep")
            .unwrap();
        assert!(!route.vendor_unconfirmed && !route.uncertain);
        assert_eq!(
            route.representatives,
            vec![ProjectFile::new(
                repo.path(),
                "cmd/vendor/example.test/dep/dep.go"
            )]
        );
    }

    #[test]
    #[hardwon("#17042: vendor ownership needs the caller's selected module root")]
    fn historical_vendor_route_requires_selected_own_module_root() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("go.mod", "module example.test/root\ngo 1.23\n"),
            ("cmd/go.mod", "module example.test/cmd\ngo 1.23\n"),
            ("cmd/main.go", "package main\n"),
            (
                "cmd/vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("cmd/vendor/example.test/dep/dep.go", "package dep\n"),
            (
                "vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("vendor/example.test/dep/dep.go", "package dep\n"),
        ] {
            write_file(repo.path(), path, contents);
        }
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let near = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/dep.go");
        let far = ProjectFile::new(repo.path(), "vendor/example.test/dep/dep.go");
        let build = |paths: &[&str]| {
            let project =
                HistoricalSources::new(repo.path(), paths.iter().copied().map(PathBuf::from));
            GoWorkspacePathIndex::build(
                &project,
                |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
                &Default::default(),
                Vec::new,
            )
        };
        let both = [
            "go.mod",
            "cmd/main.go",
            "cmd/vendor/modules.txt",
            "cmd/vendor/example.test/dep/dep.go",
            "vendor/modules.txt",
            "vendor/example.test/dep/dep.go",
        ];
        let unknown = build(&both);
        let route = unknown
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![near.clone(), far.clone()]);
        let known_paths = both.into_iter().chain(["cmd/go.mod"]).collect::<Vec<_>>();
        let known = build(&known_paths);
        let route = known
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(!route.uncertain && !route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![near]);
        let outer_only = build(&[
            "go.mod",
            "cmd/main.go",
            "vendor/modules.txt",
            "vendor/example.test/dep/dep.go",
        ]);
        let route = outer_only
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![far]);
    }

    #[test]
    #[hardwon("#17042: vendor admission refusals stop farther partial candidates")]
    fn historical_vendor_refusals_are_ordered_barriers() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("a/b/main.go", "package main\n"),
            ("a/b/go.mod", "module example.test/app\ngo 1.23\n"),
            (
                "a/b/vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("a/b/vendor/example.test/dep/near.go", "package dep\n"),
            ("a/b/vendor/example.test/dep/refused.go", "package dep\n"),
            ("a/vendor/example.test/dep/middle.go", "package dep\n"),
            ("a/vendor/example.test/dep/refused.go", "package dep\n"),
            ("vendor/example.test/dep/far.go", "package dep\n"),
            ("alt/go.mod", "module example.test/dep\n"),
            ("alt/dep.go", "package dep\n"),
        ] {
            write_file(repo.path(), path, contents);
        }
        let source = ProjectFile::new(repo.path(), "a/b/main.go");
        let near = ProjectFile::new(repo.path(), "a/b/vendor/example.test/dep/near.go");
        let near_refused = ProjectFile::new(repo.path(), "a/b/vendor/example.test/dep/refused.go");
        let middle = ProjectFile::new(repo.path(), "a/vendor/example.test/dep/middle.go");
        let middle_refused = ProjectFile::new(repo.path(), "a/vendor/example.test/dep/refused.go");
        let far = ProjectFile::new(repo.path(), "vendor/example.test/dep/far.go");
        let module = ProjectFile::new(repo.path(), "alt/dep.go");
        let paths = [
            "a/b/main.go",
            "a/b/vendor/example.test/dep/near.go",
            "a/b/vendor/example.test/dep/refused.go",
            "a/vendor/example.test/dep/middle.go",
            "a/vendor/example.test/dep/refused.go",
            "vendor/example.test/dep/far.go",
            "alt/go.mod",
            "alt/dep.go",
        ];
        let build = |selected: Vec<PathBuf>,
                     refused: &brokk_bifrost_core::hash::HashSet<ProjectFile>| {
            let project = HistoricalSources::new(repo.path(), selected);
            GoWorkspacePathIndex::build(
                &project,
                |file| {
                    if refused.contains(file) {
                        None
                    } else {
                        Some(if file == &source { "main" } else { "dep" }.to_owned())
                    }
                },
                refused,
                Vec::new,
            )
        };
        let nearest_denied = [near_refused.clone()].into_iter().collect();
        let route = build(paths.map(PathBuf::from).to_vec(), &nearest_denied)
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![near.clone()]);
        assert!(route.unavailable.contains(&near_refused));
        let middle_denied = [middle_refused.clone()].into_iter().collect();
        let route = build(paths.map(PathBuf::from).to_vec(), &middle_denied)
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![near.clone(), middle.clone()]);
        assert!(route.unavailable.contains(&middle_refused));
        let no_middle = paths
            .into_iter()
            .filter(|path| *path != "a/vendor/example.test/dep/middle.go")
            .map(PathBuf::from)
            .collect();
        let route = build(no_middle, &middle_denied)
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![near.clone()]);
        assert!(route.unavailable.contains(&middle_refused));
        let no_denials = Default::default();
        let route = build(paths.map(PathBuf::from).to_vec(), &no_denials)
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(
            route.representatives,
            vec![near.clone(), middle, far, module]
        );
        let selected = paths
            .into_iter()
            .chain(["a/b/go.mod", "a/b/vendor/modules.txt"])
            .map(PathBuf::from)
            .collect();
        let route = build(selected, &no_denials)
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(!route.uncertain && !route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![near]);
    }

    #[test]
    #[hardwon("#17042: unresolved vendor precedence retains selected alternatives")]
    fn historical_unconfirmed_vendor_keeps_established_module_and_farther_vendor_candidates() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("cmd/main.go", "package main\n"),
            ("cmd/go.mod", "module example.test/app\ngo 1.23\n"),
            (
                "cmd/vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("cmd/vendor/example.test/dep/dep.go", "package dep\n"),
            ("vendor/example.test/dep/dep.go", "package dep\n"),
            ("alt/go.mod", "module example.test/dep\n"),
            ("alt/dep.go", "package dep\n"),
            ("example.test/dep/dep.go", "package dep\n"),
        ] {
            write_file(repo.path(), path, contents);
        }
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let near = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/dep.go");
        let far = ProjectFile::new(repo.path(), "vendor/example.test/dep/dep.go");
        let module = ProjectFile::new(repo.path(), "alt/dep.go");
        let provisional = ProjectFile::new(repo.path(), "example.test/dep/dep.go");
        let paths = [
            "cmd/main.go",
            "cmd/vendor/example.test/dep/dep.go",
            "vendor/example.test/dep/dep.go",
            "alt/go.mod",
            "alt/dep.go",
            "example.test/dep/dep.go",
        ];
        let build = |paths: Vec<PathBuf>| {
            let project = HistoricalSources::new(repo.path(), paths);
            GoWorkspacePathIndex::build(
                &project,
                |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
                &Default::default(),
                Vec::new,
            )
        };
        let index = build(paths.map(PathBuf::from).to_vec());
        let route = index
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.vendor_unconfirmed && route.uncertain);
        assert_eq!(
            route.representatives,
            vec![near.clone(), far.clone(), module]
        );
        assert!(!route.representatives.contains(&provisional));
        let no_module = build(
            paths
                .into_iter()
                .filter(|path| !path.starts_with("alt/"))
                .map(PathBuf::from)
                .collect(),
        );
        let route = no_module
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert_eq!(route.representatives, vec![near.clone(), far]);
        assert!(!route.representatives.contains(&provisional));
        let known = build(
            paths
                .into_iter()
                .chain(["cmd/go.mod", "cmd/vendor/modules.txt"])
                .map(PathBuf::from)
                .collect(),
        );
        let route = known
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(!route.vendor_unconfirmed && !route.uncertain);
        assert_eq!(route.representatives, vec![near]);
    }

    #[test]
    #[hardwon("#17042: historical vendor traversal stops at an enclosing selected module")]
    fn historical_vendor_search_does_not_cross_enclosing_module_root() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("cmd/go.mod", "module example.test/app\ngo 1.23\n"),
            ("cmd/main.go", "package main\n"),
            ("cmd/sub/main.go", "package main\n"),
            ("alt/go.mod", "module example.test/dep\n"),
            ("alt/dep.go", "package dep\n"),
            (
                "vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("vendor/example.test/dep/dep.go", "package dep\n"),
            (
                "cmd/vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("cmd/vendor/example.test/dep/dep.go", "package dep\n"),
        ] {
            write_file(repo.path(), path, contents);
        }
        let own_source = ProjectFile::new(repo.path(), "cmd/main.go");
        let nested_source = ProjectFile::new(repo.path(), "cmd/sub/main.go");
        let alternative = ProjectFile::new(repo.path(), "alt/dep.go");
        let outer = ProjectFile::new(repo.path(), "vendor/example.test/dep/dep.go");
        let own_vendor = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/dep.go");
        let paths = [
            "cmd/go.mod",
            "cmd/main.go",
            "cmd/sub/main.go",
            "alt/go.mod",
            "alt/dep.go",
            "vendor/modules.txt",
            "vendor/example.test/dep/dep.go",
        ];
        let historical = HistoricalSources::new(repo.path(), paths.map(PathBuf::from));
        let build = |project: &dyn Project| {
            GoWorkspacePathIndex::build(
                project,
                |file| {
                    Some(
                        if file
                            .rel_path()
                            .file_name()
                            .is_some_and(|name| name == "main.go")
                        {
                            "main"
                        } else {
                            "dep"
                        }
                        .to_owned(),
                    )
                },
                &Default::default(),
                Vec::new,
            )
        };
        let index = build(&historical);
        for source in [&own_source, &nested_source] {
            let route = index
                .historical_import_route(source, "example.test/dep")
                .unwrap();
            assert_eq!(route.representatives, vec![alternative.clone()]);
            assert!(!route.representatives.contains(&outer));
            assert!(route.vendor_unconfirmed);
        }
        let no_alternative = HistoricalSources::new(
            repo.path(),
            [
                "cmd/go.mod",
                "cmd/main.go",
                "vendor/modules.txt",
                "vendor/example.test/dep/dep.go",
            ]
            .map(PathBuf::from),
        );
        let route = build(&no_alternative)
            .historical_import_route(&own_source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.representatives.is_empty());
        let with_own_vendor = HistoricalSources::new(
            repo.path(),
            paths
                .into_iter()
                .chain([
                    "cmd/vendor/modules.txt",
                    "cmd/vendor/example.test/dep/dep.go",
                ])
                .map(PathBuf::from),
        );
        let index = build(&with_own_vendor);
        let route = index
            .historical_import_route(&own_source, "example.test/dep")
            .unwrap();
        assert!(!route.uncertain && !route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![own_vendor]);
        let current = brokk_bifrost_core::analyzer::project::FileSetProject::from_listing(
            repo.path(),
            paths.map(PathBuf::from),
            Vec::new(),
        );
        let current = build(&current);
        assert!(
            current
                .historical_import_route(&own_source, "example.test/dep")
                .is_none()
        );
        assert_eq!(
            current.import_files(&own_source, "example.test/dep"),
            vec![outer]
        );
    }

    #[test]
    #[hardwon("#17042: unreadable historical manifests can compete with a selected module")]
    fn historical_unreadable_manifest_keeps_established_module_route_open() {
        struct UnreadableHistorical {
            inner: HistoricalSources,
            unreadable: PathBuf,
        }
        impl Project for UnreadableHistorical {
            fn root(&self) -> &Path {
                self.inner.root()
            }
            fn configuration_listing_omissions_complete(&self) -> bool {
                self.inner.configuration_listing_omissions_complete()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.inner.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                self.inner.all_files_with_omissions()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.inner.file_by_rel_path(path)
            }
            fn lookup_literal(
                &self,
                path: &Path,
            ) -> (
                Option<ProjectFile>,
                brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
            ) {
                self.inner.lookup_literal(path)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>
            {
                if file.rel_path() == self.unreadable.as_path() {
                    Err(std::io::Error::other("injected unreadable manifest"))
                } else {
                    self.inner.read_file_snapshot(file)
                }
            }
            fn build_authority(
                &self,
            ) -> brokk_bifrost_core::analyzer::project::ProjectBuildAuthority<'_> {
                brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
            }
        }
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("cmd/go.mod", "module example.test/app\n"),
            ("cmd/main.go", "package main\n"),
            ("known/go.mod", "module example.test/dep\n"),
            ("known/dep.go", "package dep\n"),
            (
                "cmd/vendor/modules.txt",
                "# example.test/other v1.0.0\nexample.test/other\n",
            ),
            ("other/go.mod", "module \"unterminated"),
        ] {
            write_file(repo.path(), path, contents);
        }
        let paths = [
            "cmd/go.mod",
            "cmd/main.go",
            "known/go.mod",
            "known/dep.go",
            "cmd/vendor/modules.txt",
            "other/go.mod",
        ];
        let selected = HistoricalSources::new(repo.path(), paths.map(PathBuf::from));
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let target = ProjectFile::new(repo.path(), "known/dep.go");
        let build = |project: &dyn Project| {
            GoWorkspacePathIndex::build(
                project,
                |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
                &Default::default(),
                Vec::new,
            )
        };
        let malformed = build(&selected);
        let malformed_route = malformed
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(!malformed_route.uncertain);
        assert_eq!(malformed_route.representatives, vec![target.clone()]);
        let unavailable = UnreadableHistorical {
            inner: selected,
            unreadable: PathBuf::from("other/go.mod"),
        };
        let unreadable = build(&unavailable);
        let route = unreadable
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain);
        assert_eq!(route.representatives, vec![target]);
        assert_ne!(malformed.read_answer(), unreadable.read_answer());
    }

    #[test]
    #[hardwon("#17042: a historical test-only clause cannot become an importable variant")]
    fn historical_test_only_other_clause_keeps_ordinary_route_open() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("cmd/main.go", "package main\n"),
            ("cmd/vendor/example.test/dep/ordinary.go", "package alpha\n"),
            (
                "cmd/vendor/example.test/dep/other_test.go",
                "package beta\n",
            ),
            (
                "cmd/vendor/example.test/dep/external_test.go",
                "package alpha_test\n",
            ),
        ] {
            write_file(repo.path(), path, contents);
        }
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let ordinary = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/ordinary.go");
        let other = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/other_test.go");
        let external =
            ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/external_test.go");
        let selected = [
            source.rel_path(),
            ordinary.rel_path(),
            other.rel_path(),
            external.rel_path(),
        ]
        .map(Path::to_path_buf);
        let project = HistoricalSources::new(repo.path(), selected);
        let index = GoWorkspacePathIndex::build(
            &project,
            |file| {
                Some(
                    if file == &source {
                        "main"
                    } else if file == &other {
                        "beta"
                    } else if file == &external {
                        "alpha_test"
                    } else {
                        "alpha"
                    }
                    .to_owned(),
                )
            },
            &Default::default(),
            Vec::new,
        );
        let route = index
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain);
        assert!(!route.ambiguous);
        assert_eq!(route.representatives, vec![ordinary.clone()]);
        let same_clause = GoWorkspacePathIndex::build(
            &project,
            |file| {
                Some(
                    if file == &source {
                        "main"
                    } else if file == &external {
                        "alpha_test"
                    } else {
                        "alpha"
                    }
                    .to_owned(),
                )
            },
            &Default::default(),
            Vec::new,
        );
        let route = same_clause
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert!(
            index
                .uncertain_clause_directories
                .contains(&ordinary.parent())
        );
        assert!(
            !same_clause
                .uncertain_clause_directories
                .contains(&ordinary.parent())
        );
        assert_eq!(route.representatives, vec![ordinary]);
        assert_ne!(index.read_answer(), same_clause.read_answer());
    }

    #[test]
    #[hardwon("#17042: unmatched historical external-test suffix remains an open role")]
    fn historical_unmatched_external_suffix_does_not_certify_route() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("go.mod", "module example.test/app\ngo 1.23\n"),
            ("main.go", "package main\n"),
            (
                "vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("vendor/example.test/dep/alpha.go", "package alpha\n"),
            (
                "vendor/example.test/dep/alpha_test.go",
                "package alpha_test\n",
            ),
            (
                "vendor/example.test/dep/internal_test.go",
                "package alpha\n",
            ),
            (
                "vendor/example.test/dep/beta_test.go",
                "package beta_test\n",
            ),
        ] {
            write_file(repo.path(), path, contents);
        }
        let source = ProjectFile::new(repo.path(), "main.go");
        let ordinary = ProjectFile::new(repo.path(), "vendor/example.test/dep/alpha.go");
        let unmatched = ProjectFile::new(repo.path(), "vendor/example.test/dep/beta_test.go");
        let external = ProjectFile::new(repo.path(), "vendor/example.test/dep/alpha_test.go");
        let internal = ProjectFile::new(repo.path(), "vendor/example.test/dep/internal_test.go");
        let selected = [
            "go.mod",
            "main.go",
            "vendor/modules.txt",
            "vendor/example.test/dep/alpha.go",
            "vendor/example.test/dep/alpha_test.go",
            "vendor/example.test/dep/internal_test.go",
            "vendor/example.test/dep/beta_test.go",
        ];
        let project = HistoricalSources::new(repo.path(), selected.map(PathBuf::from));
        let clause = |file: &ProjectFile| {
            Some(
                if file == &source {
                    "main"
                } else if file == &unmatched {
                    "beta_test"
                } else if file == &external {
                    "alpha_test"
                } else {
                    "alpha"
                }
                .to_owned(),
            )
        };
        let index = GoWorkspacePathIndex::build(&project, clause, &Default::default(), Vec::new);
        let route = index
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain);
        assert_eq!(route.representatives, vec![ordinary.clone()]);
        assert!(!route.representatives.contains(&unmatched));
        assert!(super::historical_test_role_uncertain(
            &unmatched,
            "beta_test",
            false,
            false
        ));
        assert!(!super::historical_test_role_uncertain(
            &external,
            "alpha_test",
            false,
            true
        ));
        assert!(!super::historical_test_role_uncertain(
            &internal, "alpha", true, false
        ));
        assert!(!super::historical_test_role_uncertain(
            &unmatched,
            "beta_test",
            true,
            false
        ));
        let control = HistoricalSources::new(
            repo.path(),
            selected
                .into_iter()
                .filter(|path| *path != "vendor/example.test/dep/beta_test.go")
                .map(PathBuf::from),
        );
        let control = GoWorkspacePathIndex::build(&control, clause, &Default::default(), Vec::new);
        let route = control
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(!route.uncertain);
        assert_eq!(route.representatives, vec![ordinary.clone()]);
        assert_ne!(index.read_answer(), control.read_answer());
        // A package whose ordinary clause itself ends in `_test` keeps its
        // same-clause test file as an internal member.
        let suffixed = HistoricalSources::new(
            repo.path(),
            [
                "go.mod",
                "main.go",
                "vendor/modules.txt",
                "vendor/example.test/dep/alpha.go",
                "vendor/example.test/dep/beta_test.go",
            ]
            .map(PathBuf::from),
        );
        let suffixed = GoWorkspacePathIndex::build(
            &suffixed,
            |file| Some(if file == &source { "main" } else { "beta_test" }.to_owned()),
            &Default::default(),
            Vec::new,
        );
        let route = suffixed
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(!route.uncertain);
        assert_eq!(route.representatives, vec![ordinary]);
    }

    #[test]
    #[hardwon("#17042: a test-only historical vendor directory cannot be skipped")]
    fn historical_test_only_vendor_blocks_farther_route_until_ordinary_clause_is_known() {
        let repo = tempfile::tempdir().unwrap();
        for (path, source) in [
            ("cmd/main.go", "package main\n"),
            (
                "cmd/vendor/example.test/dep/ext_test.go",
                "package dep_test\n",
            ),
            ("cmd/vendor/example.test/dep/dep.go", "package dep\n"),
            ("vendor/example.test/dep/dep.go", "package dep\n"),
        ] {
            write_file(repo.path(), path, source);
        }
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let external = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/ext_test.go");
        let near = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/dep.go");
        let files = [
            "cmd/main.go",
            "cmd/vendor/example.test/dep/ext_test.go",
            "vendor/example.test/dep/dep.go",
        ];
        let clause = |file: &ProjectFile| {
            Some(
                if file == &source {
                    "main"
                } else if file == &external {
                    "dep_test"
                } else {
                    "dep"
                }
                .to_owned(),
            )
        };
        let incomplete = HistoricalSources::new(repo.path(), files.into_iter().map(PathBuf::from));
        let mut blocked =
            GoWorkspacePathIndex::build(&incomplete, clause, &Default::default(), Vec::new);
        assert!(blocked.import_files(&source, "example.test/dep").is_empty());
        assert!(
            blocked
                .unavailable_import_targets(&source, "example.test/dep")
                .any(|file| file == &external)
        );
        let blocked_digest = blocked.read_answer();
        blocked.uncertain_import_directories.clear();
        assert_ne!(
            blocked_digest,
            blocked.read_answer(),
            "the route refusal must be in the path receipt"
        );
        let complete_near = HistoricalSources::new(
            repo.path(),
            files
                .into_iter()
                .map(PathBuf::from)
                .chain([near.rel_path().to_path_buf()]),
        );
        let routed =
            GoWorkspacePathIndex::build(&complete_near, clause, &Default::default(), Vec::new);
        assert_eq!(routed.import_files(&source, "example.test/dep"), vec![near]);
        assert!(
            routed
                .unavailable_import_targets(&source, "example.test/dep")
                .next()
                .is_none()
        );
        assert_ne!(blocked.read_answer(), routed.read_answer());
    }

    #[test]
    #[hardwon("#17042: readable package clauses win over unreadable representatives")]
    fn historical_import_routes_prefer_a_readable_package_clause() {
        let repo = tempfile::tempdir().unwrap();
        for (path, source) in [
            ("cmd/main.go", "package main\n"),
            ("cmd/dep/a.go", "invalid\n"),
            ("cmd/dep/b.go", "package dep\n"),
            ("cmd/vendor/example.test/dep/a.go", "invalid\n"),
            ("cmd/vendor/example.test/dep/b.go", "package dep\n"),
            ("cmd/mystery/a.go", "invalid\n"),
        ] {
            write_file(repo.path(), path, source);
        }
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let project = HistoricalSources::new(
            repo.path(),
            [
                "cmd/main.go",
                "cmd/dep/a.go",
                "cmd/dep/b.go",
                "cmd/vendor/example.test/dep/a.go",
                "cmd/vendor/example.test/dep/b.go",
                "cmd/mystery/a.go",
            ]
            .into_iter()
            .map(PathBuf::from),
        );
        let paths = GoWorkspacePathIndex::build(
            &project,
            |file| {
                if file == &source {
                    Some("main".to_owned())
                } else if file
                    .rel_path()
                    .file_name()
                    .is_some_and(|name| name == "b.go")
                {
                    Some("dep".to_owned())
                } else {
                    None
                }
            },
            &Default::default(),
            Vec::new,
        );
        assert_eq!(
            paths.import_files(&source, "./dep"),
            vec![ProjectFile::new(repo.path(), "cmd/dep/b.go")]
        );
        assert_eq!(
            paths.import_files(&source, "example.test/dep"),
            vec![ProjectFile::new(
                repo.path(),
                "cmd/vendor/example.test/dep/b.go"
            )]
        );
        assert_eq!(
            paths.import_files(&source, "./mystery"),
            vec![ProjectFile::new(repo.path(), "cmd/mystery/a.go")]
        );
        assert!(!paths.is_complete());
    }

    #[test]
    #[hardwon("#17028: a selected historical manifest still supplies its own directory identity")]
    fn historical_subset_with_a_selected_own_directory_manifest_keeps_the_manifest_identity() {
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "pkg/go.mod", "module example.test/pkg\n");
        write_file(repo.path(), "pkg/main.go", "package main\n");
        let file = ProjectFile::new(repo.path(), "pkg/main.go");
        let historical = HistoricalSources::new(
            repo.path(),
            [PathBuf::from("pkg/go.mod"), file.rel_path().to_path_buf()],
        );
        assert!(matches!(
            super::nearest_go_module_lookup_in_project(&historical, &file),
            super::GoModuleLookup::Found((module, rel))
                if module == "example.test/pkg" && rel.is_empty()
        ));
        assert_eq!(
            super::canonical_go_package_name_in_project(&historical, &file, "main").unwrap(),
            "example.test/pkg"
        );
    }

    #[test]
    #[hardwon("#17028: malformed selected historical metadata denies identity")]
    fn historical_subset_with_an_invalid_selected_manifest_denies_identity() {
        let repo = tempfile::tempdir().unwrap();
        write_file(
            repo.path(),
            "pkg/go.mod",
            "module example.test/pkg\nmodule example.test/other\n",
        );
        write_file(repo.path(), "pkg/main.go", "package main\n");
        let file = ProjectFile::new(repo.path(), "pkg/main.go");
        let historical = HistoricalSources::new(
            repo.path(),
            [PathBuf::from("pkg/go.mod"), file.rel_path().to_path_buf()],
        );
        assert!(matches!(
            super::nearest_go_module_lookup_in_project(&historical, &file),
            super::GoModuleLookup::Invalid
        ));
        assert!(!super::go_package_identity_available_in_project(
            &historical,
            &file
        ));
        let index = GoWorkspacePathIndex::build(
            &historical,
            |_| Some("main".to_owned()),
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );
        assert!(index.gaps.iter().any(|gap| matches!(
            gap,
            super::GoWorkspacePathGap::PackageIdentityUnavailable(gap_file) if gap_file == &file
        )));
    }

    #[test]
    #[hardwon(
        "#17042: an unobservable nearer manifest must shadow neither way through the directory cache"
    )]
    fn historical_ancestor_manifest_cache_preserves_nearer_uncertainty_in_both_orders() {
        use brokk_bifrost_core::hash::HashMap;

        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "go.mod", "module example.test/root\n");
        write_file(repo.path(), "nested/go.mod", "module example.test/hidden\n");
        write_file(repo.path(), "root.go", "package root\n");
        write_file(repo.path(), "nested/pkg/child.go", "package pkg\n");
        let own = ProjectFile::new(repo.path(), "root.go");
        let child = ProjectFile::new(repo.path(), "nested/pkg/child.go");
        let historical = HistoricalSources::new(
            repo.path(),
            [
                PathBuf::from("go.mod"),
                own.rel_path().to_path_buf(),
                child.rel_path().to_path_buf(),
            ],
        );
        assert!(matches!(
            super::nearest_go_module_lookup_in_project(&historical, &child),
            super::GoModuleLookup::Indeterminate
        ));
        assert!(
            super::nearest_go_module_inputs_in_project(&historical, &child)
                .iter()
                .any(|input| matches!(input, super::GoModuleInput::Unavailable))
        );
        assert_eq!(
            super::canonical_go_package_name_in_project(&historical, &child, "pkg").unwrap(),
            "nested/pkg"
        );
        assert!(matches!(
            super::nearest_go_module_lookup_in_project(&historical, &own),
            super::GoModuleLookup::Found((module, rel)) if module == "example.test/root" && rel.is_empty()
        ));
        for order in [[&child, &own], [&own, &child]] {
            let mut dirs = HashMap::default();
            let mut probes = HashMap::default();
            for file in order {
                let result = super::nearest_go_module_entry_in_project_cached(
                    &historical,
                    file,
                    &mut dirs,
                    &mut probes,
                );
                if file == &child {
                    assert!(matches!(result, super::GoModuleLookup::Indeterminate));
                } else {
                    assert!(
                        matches!(result, super::GoModuleLookup::Found((_, module)) if module == "example.test/root")
                    );
                }
            }
        }
        let index = GoWorkspacePathIndex::build(
            &historical,
            |_| Some("pkg".to_owned()),
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );
        assert!(!index.is_complete());
        assert_eq!(index.canonical_package_name(&child, "pkg"), "nested/pkg");
        assert_eq!(
            index.canonical_package_name(&own, "root"),
            "example.test/root"
        );
        let full =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(repo.path()).unwrap();
        assert!(matches!(
            super::nearest_go_module_lookup_in_project(&full, &child),
            super::GoModuleLookup::Found((module, rel)) if module == "example.test/hidden" && rel == "pkg"
        ));
    }

    #[test]
    #[hardwon("#17042: an unavailable nearer manifest stops before a malformed ancestor")]
    fn historical_invalid_ancestor_is_not_read_after_unknown() {
        let repo = tempfile::tempdir().unwrap();
        write_file(
            repo.path(),
            "go.mod",
            "module example.test/a\nmodule example.test/b\n",
        );
        write_file(repo.path(), "pkg/main.go", "package main\n");
        let file = ProjectFile::new(repo.path(), "pkg/main.go");
        let historical = HistoricalSources::new(
            repo.path(),
            [PathBuf::from("go.mod"), file.rel_path().to_path_buf()],
        );
        assert!(matches!(
            super::nearest_go_module_lookup_in_project(&historical, &file),
            super::GoModuleLookup::Indeterminate
        ));
        let inputs = super::nearest_go_module_inputs_in_project(&historical, &file);
        assert_eq!(inputs.iter().count(), 1);
        assert!(matches!(
            inputs.iter().next(),
            Some(super::GoModuleInput::Unavailable)
        ));
        let mut dirs = brokk_bifrost_core::hash::HashMap::default();
        let mut probes = brokk_bifrost_core::hash::HashMap::default();
        assert!(matches!(
            super::nearest_go_module_entry_in_project_cached(
                &historical,
                &file,
                &mut dirs,
                &mut probes
            ),
            super::GoModuleLookup::Indeterminate
        ));
        assert!(!probes.contains_key(Path::new("go.mod")));
        assert_eq!(
            historical
                .snapshot_reads
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }

    #[test]
    #[hardwon("#17042: a selected vendor listing cannot cross an unobservable nearer manifest")]
    fn historical_vendor_listing_cannot_prove_module_attribution() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;

        let repo = tempfile::tempdir().unwrap();
        write_file(
            repo.path(),
            "vendor/modules.txt",
            "# example.test/dep v1.0.0\nexample.test/dep/pkg\n",
        );
        write_file(
            repo.path(),
            "vendor/example.test/dep/pkg/pkg.go",
            "package pkg\n",
        );
        let file = ProjectFile::new(repo.path(), "vendor/example.test/dep/pkg/pkg.go");
        let historical = HistoricalSources::new(
            repo.path(),
            [
                PathBuf::from("vendor/modules.txt"),
                file.rel_path().to_path_buf(),
            ],
        );
        let mut inputs = Vec::new();
        assert_eq!(
            super::go_vendored_module_in_project(&historical, &file, |input| inputs
                .push(input.clone())),
            None
        );
        assert!(matches!(
            inputs.as_slice(),
            [super::GoModuleInput::Unavailable]
        ));
        assert_eq!(
            historical
                .snapshot_reads
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert!(matches!(
            super::nearest_go_module_lookup_in_project(&historical, &file),
            super::GoModuleLookup::Indeterminate
        ));
        let mut dirs = brokk_bifrost_core::hash::HashMap::default();
        let mut probes = brokk_bifrost_core::hash::HashMap::default();
        assert!(matches!(
            super::nearest_go_module_entry_in_project_cached(
                &historical,
                &file,
                &mut dirs,
                &mut probes
            ),
            super::GoModuleLookup::Indeterminate
        ));
        let full = FilesystemProject::new(repo.path()).unwrap();
        assert_eq!(
            super::go_vendored_module_in_project(&full, &file, |_| {}),
            Some(("example.test/dep".to_owned(), "v1.0.0".to_owned()))
        );
        assert!(matches!(
            super::nearest_go_module_lookup_in_project(&full, &file),
            super::GoModuleLookup::Found(_)
        ));
    }

    #[test]
    fn module_observation_keeps_placement_and_probes_after_mutation() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "go.mod", "module example.test/old\n");
        write_file(repo.path(), "pkg/file.go", "package pkg\n");
        let file = ProjectFile::new(repo.path(), "pkg/file.go");
        let project = FilesystemProject::new(repo.path()).unwrap();
        let old = super::GoModuleObservation::capture(&project, &file);
        write_file(repo.path(), "go.mod", "module example.test/new\n");
        let new = super::GoModuleObservation::capture(&project, &file);
        assert_eq!(
            old.package_name(&file, "pkg").unwrap(),
            "example.test/old/pkg"
        );
        assert_eq!(
            new.package_name(&file, "pkg").unwrap(),
            "example.test/new/pkg"
        );
        assert!(old.inputs().iter().any(|input| matches!(input,
            super::GoModuleInput::PathAbsent { rel_path } if rel_path == "pkg/go.mod")));
    }

    #[test]
    #[hardwon("#16942: a scoped Go package index must see its vendor metadata")]
    fn scoped_package_index_reads_vendor_metadata_from_build_authority() {
        use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject};
        use std::sync::Arc;
        let repo_dir = tempfile::tempdir().unwrap();
        // FilesystemProject stores the canonical root (macOS /private/var, Windows long
        // names instead of an 8.3 TEMP spelling); with_project_build requires the
        // scoped project to share it.
        let repo = repo_dir.path().canonicalize().unwrap().normalize();
        write_file(repo.as_path(), "go.mod", "module example.test/root\n");
        write_file(
            repo.as_path(),
            "vendor/modules.txt",
            "# example.test/dep v1.0.0\nexample.test/dep/pkg\n",
        );
        write_file(
            repo.as_path(),
            "vendor/example.test/dep/pkg/pkg.go",
            "package pkg\n",
        );
        let file = ProjectFile::new(repo.as_path(), "vendor/example.test/dep/pkg/pkg.go");
        let full = Arc::new(FilesystemProject::new(repo.as_path()).unwrap());
        let scope = FileSetProject::from_listing(
            repo.as_path(),
            [file.rel_path().to_path_buf()],
            Vec::new(),
        )
        .with_project_build(full)
        .with_live_sources_subset();
        let index = GoWorkspacePathIndex::build(
            &scope,
            |_| Some("pkg".to_owned()),
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );
        assert_only_uncertified_listing_gap(&index);
        assert_eq!(
            index.canonical_package_name(&file, "pkg"),
            "example.test/dep/pkg"
        );
        assert!(
            scope
                .file_by_rel_path(Path::new("vendor/modules.txt"))
                .is_none()
        );
    }

    #[test]
    fn pinned_module_views_use_selected_content_and_placement() {
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "go.mod", "module example.com/live\n");
        let first = PinnedModuleProject {
            root: repo.path().to_path_buf(),
            manifest: "module example.com/pinned\n",
        };
        let second = PinnedModuleProject {
            root: repo.path().to_path_buf(),
            manifest: "module example.com/other\n",
        };
        assert!(first.host_external_context().is_none());
        let file = ProjectFile::new(repo.path().to_path_buf(), "pkg/main.go");
        let root_file = ProjectFile::new(repo.path().to_path_buf(), "main.go");
        for (project, expected) in [
            (&first, "example.com/pinned"),
            (&second, "example.com/other"),
        ] {
            assert!(
                matches!(super::nearest_go_module_lookup_in_project(project, &file), super::GoModuleLookup::Found((module, rel)) if module == expected && rel == "pkg")
            );
            assert!(super::nearest_go_module_inputs_in_project(project, &file).iter().any(|input| matches!(input, super::GoModuleInput::File { rel_path, .. } if rel_path == "go.mod")));
        }
        assert!(
            matches!(super::nearest_go_module_lookup_in_project(&first, &root_file), super::GoModuleLookup::Found((module, rel)) if module == "example.com/pinned" && rel.is_empty())
        );
    }

    #[test]
    fn invalidating_a_root_preserves_the_other_roots_entries() {
        let _guard = CACHE_TEST_LOCK.lock().unwrap();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write_file(a.path(), "go.mod", "module example.com/a\n");
        write_file(b.path(), "go.mod", "module example.com/b\n");
        let af = ProjectFile::new(a.path().to_path_buf(), "x.go");
        let bf = ProjectFile::new(b.path().to_path_buf(), "x.go");
        let _ = super::nearest_go_module_inputs(&af);
        let before = super::nearest_go_module_inputs(&bf);
        super::invalidate_nearest_go_module_cache_for_root(a.path());
        let after = super::nearest_go_module_inputs(&bf);
        assert!(std::sync::Arc::ptr_eq(&before.inputs, &after.inputs));
    }

    #[test]
    fn project_module_reads_do_not_reuse_live_disk_cache() {
        let _guard = CACHE_TEST_LOCK.lock().unwrap();
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "go.mod", "module example.com/old\n");
        write_file(repo.path(), "pkg/file.go", "package pkg\n");
        let file = ProjectFile::new(repo.path().to_path_buf(), "pkg/file.go");
        let _ = super::nearest_go_module_inputs(&file);
        write_file(repo.path(), "go.mod", "module example.com/new\n");
        let project = TestProject::new(repo.path(), Language::Go);
        assert!(project.host_external_context().is_none());
        assert!(matches!(
            super::nearest_go_module_lookup_in_project(&project, &file),
            super::GoModuleLookup::Found((module, _)) if module == "example.com/new"
        ));
        let receipt = super::nearest_go_module_inputs_in_project(&project, &file);
        assert!(receipt.iter().any(|input| matches!(
            input,
            super::GoModuleInput::File { rel_path, .. } if rel_path == "go.mod"
        )));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14788: a nearest go.mod outside the checkout supplied an authoritative package")]
    fn go_nearest_module_refuses_escape_without_outer_fallback() {
        let _guard = CACHE_TEST_LOCK.lock().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        write_file(repo.path(), "go.mod", "module example.com/outer\n");
        write_file(outside.path(), "go.mod", "module example.com/escape\n");
        write_file(repo.path(), "pkg/file.go", "package pkg\n");
        std::os::unix::fs::symlink(
            outside.path().join("go.mod"),
            repo.path().join("pkg/go.mod"),
        )
        .unwrap();
        let file = ProjectFile::new(repo.path().to_path_buf(), "pkg/file.go");
        let denied = |candidate: &ProjectFile| {
            assert!(canonical_go_package_name(candidate, "pkg").is_err());
            assert!(matches!(
                super::nearest_go_module_inputs(candidate).last(),
                Some(super::GoModuleInput::Unavailable)
            ));
        };
        denied(&file);
        let initial_opens = super::go_module_root_opens().lock().unwrap()[repo.path()];
        denied(&file);
        assert_eq!(
            super::go_module_root_opens().lock().unwrap()[repo.path()],
            initial_opens
        );

        std::os::unix::fs::symlink(outside.path(), repo.path().join("linked")).unwrap();
        denied(&ProjectFile::new(repo.path(), "linked/file.go"));
        std::fs::remove_file(repo.path().join("pkg/go.mod")).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(repo.path().join("pkg/go.mod"))
                .status()
                .unwrap()
                .success()
        );
        invalidate_nearest_go_module_cache();
        denied(&file);
        std::fs::remove_file(repo.path().join("pkg/go.mod")).unwrap();
        std::fs::write(repo.path().join("pkg/go.mod"), [0xff]).unwrap();
        invalidate_nearest_go_module_cache();
        denied(&file);

        std::fs::remove_file(repo.path().join("pkg/go.mod")).unwrap();
        std::os::unix::fs::symlink("../go.mod", repo.path().join("pkg/go.mod")).unwrap();
        let alias_home = tempfile::tempdir().unwrap();
        let alias = alias_home.path().join("checkout");
        std::os::unix::fs::symlink(repo.path(), &alias).unwrap();
        let alias_file = ProjectFile::new(&alias, "pkg/file.go");
        invalidate_nearest_go_module_cache();
        assert_eq!(
            canonical_go_package_name(&alias_file, "pkg").unwrap(),
            "example.com/outer"
        );
        assert!(matches!(&super::nearest_go_module_inputs(&alias_file)[0],
            super::GoModuleInput::File { rel_path, .. } if rel_path == "pkg/go.mod"));

        std::fs::remove_file(repo.path().join("pkg/go.mod")).unwrap();
        std::fs::remove_file(repo.path().join("go.mod")).unwrap();
        invalidate_nearest_go_module_cache();
        assert_eq!(
            canonical_go_package_name(&alias_file, "pkg").unwrap(),
            "pkg"
        );
        denied(&ProjectFile::new(
            alias_home.path().join("missing"),
            "file.go",
        ));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14788: cached vendor anchors gave fresh uncontained module bytes authority")]
    fn go_vendor_attribution_reopens_after_anchor_hit() {
        let _guard = CACHE_TEST_LOCK.lock().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(repo.path(), "vendor/example.com/dep/file.go");
        write_file(
            repo.path(),
            "vendor/modules.txt",
            "# example.com/dep v1.0.0\nexample.com/dep\n",
        );
        assert_eq!(
            canonical_go_package_name(&file, "dep").unwrap(),
            "example.com/dep"
        );
        let opens = super::go_module_root_opens().lock().unwrap()[repo.path()];
        let listing = repo.path().join("vendor/modules.txt");
        std::fs::remove_file(&listing).unwrap();
        write_file(
            outside.path(),
            "modules.txt",
            "# example.com/dep v1.9.0\nexample.com/dep\n",
        );
        std::os::unix::fs::symlink(outside.path().join("modules.txt"), &listing).unwrap();
        let mut inputs = Vec::new();
        assert_eq!(
            super::go_vendored_module(&file, |input| inputs.push(input.clone())),
            None
        );
        assert!(matches!(
            inputs.last(),
            Some(super::GoModuleInput::Unavailable)
        ));

        std::fs::remove_file(&listing).unwrap();
        let contents = "# example.com/dep v1.2.0\nexample.com/dep\n";
        std::fs::write(&listing, contents).unwrap();
        inputs.clear();
        assert_eq!(
            super::go_vendored_module(&file, |input| inputs.push(input.clone())),
            Some(("example.com/dep".to_string(), "v1.2.0".to_string())),
        );
        let snapshot = brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot::disk(contents);
        assert!(
            matches!(inputs.last(), Some(super::GoModuleInput::File { rel_path, blob, content_digest })
            if rel_path == "vendor/modules.txt" && blob.as_slice() == snapshot.oid().as_bytes()
            && *content_digest == brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(contents.as_bytes()))
        );
        assert_eq!(
            super::go_module_root_opens().lock().unwrap()[repo.path()],
            opens
        );
    }

    #[test]
    fn source_inventory_build_constraints_cover_goos_and_goarch_suffixes() {
        let root = std::env::current_dir().expect("test working directory must be available");
        for path in [
            "pkg/files_linux.go",
            "pkg/files_arm64.go",
            "pkg/files_linux_arm64.go",
            "pkg/files_linux_test.go",
        ] {
            assert!(source_file_has_build_constraints(
                &ProjectFile::new(root.clone(), path),
                false
            ));
        }
        for path in [
            "pkg/files_test.go",
            "pkg/linux.go",
            "pkg/files_unsupported.go",
        ] {
            assert!(!source_file_has_build_constraints(
                &ProjectFile::new(root.clone(), path),
                false
            ));
        }
        assert!(source_file_has_build_constraints(
            &ProjectFile::new(root, "pkg/files.go"),
            true
        ));
    }

    #[test]
    #[hardwon("#15561: unnamed manifests allow source identity but never workspace publication")]
    fn workspace_package_identity_rejects_invalid_go_mod() {
        let _guard = CACHE_TEST_LOCK.lock().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(repo.path().to_path_buf(), "pkg/file.go");

        reset_cache_probe_count(repo.path());
        assert_eq!(
            canonical_go_workspace_package_name(&file, "pkg"),
            Some("pkg".to_owned())
        );

        write_file(repo.path(), "go.mod", "go 1.26\n");
        invalidate_nearest_go_module_cache();
        assert_eq!(canonical_go_workspace_package_name(&file, "pkg"), None);
        assert!(go_package_identity_available(&file));
        assert_eq!(
            canonical_go_package_name(&file, "pkg"),
            Ok("pkg".to_owned())
        );

        for contents in ["module \"unterminated", "module one\nmodule two\n"] {
            write_file(repo.path(), "go.mod", contents);
            invalidate_nearest_go_module_cache();
            assert!(!go_package_identity_available(&file));
            assert!(canonical_go_package_name(&file, "pkg").is_err());
            assert_eq!(canonical_go_workspace_package_name(&file, "pkg"), None);
        }

        write_file(repo.path(), "go.mod", "module example.com/repo\n");
        invalidate_nearest_go_module_cache();
        assert_eq!(
            canonical_go_workspace_package_name(&file, "pkg"),
            Some("example.com/repo/pkg".to_owned())
        );
    }

    struct UnlistableProject {
        delegate: FilesystemProject,
        historical: bool,
    }

    struct UnreadableManifestProject {
        delegate: FilesystemProject,
    }

    impl Project for UnlistableProject {
        fn build_authority(
            &self,
        ) -> brokk_bifrost_core::analyzer::project::ProjectBuildAuthority<'_> {
            if self.historical {
                brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
            } else {
                brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::Current
            }
        }

        fn root(&self) -> &Path {
            self.delegate.root()
        }

        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.delegate.analyzer_languages()
        }

        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected workspace listing failure",
            ))
        }
        fn all_files_with_omissions(
            &self,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
        {
            Ok(
                brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                    std::sync::Arc::new(self.all_files()?),
                    std::sync::Arc::default(),
                ),
            )
        }

        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.delegate.analyzable_files(language)
        }

        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            self.delegate.file_by_rel_path(rel_path)
        }
    }

    impl Project for UnreadableManifestProject {
        fn root(&self) -> &Path {
            self.delegate.root()
        }

        fn configuration_listing_omissions_complete(&self) -> bool {
            self.delegate.configuration_listing_omissions_complete()
        }

        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.delegate.analyzer_languages()
        }

        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.delegate.all_files()
        }
        fn all_files_with_omissions(
            &self,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
        {
            self.delegate.all_files_with_omissions()
        }

        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.delegate.analyzable_files(language)
        }

        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            self.delegate.file_by_rel_path(rel_path)
        }

        fn read_source(&self, file: &ProjectFile) -> std::io::Result<String> {
            if file
                .rel_path()
                .file_name()
                .is_some_and(|name| name == "go.mod")
            {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected go.mod read failure",
                ))
            } else {
                self.delegate.read_source(file)
            }
        }
    }

    #[test]
    fn workspace_path_index_retains_file_listing_completeness() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path().canonicalize().unwrap();
        write_file(&root, "go.mod", "module example.com/repo\n");
        write_file(&root, "pkg/foo.go", "package pkg\n");
        let project = FilesystemProject::new(root.clone()).unwrap();

        let complete = GoWorkspacePathIndex::build(
            &project,
            |_| Some("pkg".to_owned()),
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );
        assert!(complete.is_complete());
        assert!(complete.exact_package_exists("example.com/repo/pkg"));

        let incomplete = GoWorkspacePathIndex::build(
            &UnlistableProject {
                delegate: project,
                historical: false,
            },
            |_| Some("pkg".to_owned()),
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );
        assert!(!incomplete.is_complete());
        assert!(!incomplete.exact_package_exists("example.com/repo/pkg"));
        assert!(
            incomplete
                .import_files(&ProjectFile::new(root, "main.go"), "example.com/repo/pkg")
                .is_empty()
        );
    }

    #[test]
    #[hardwon("#17042: empty and unlistable historical inventories lack build authority")]
    fn historical_authority_survives_empty_or_failed_listing() {
        use brokk_bifrost_core::analyzer::project::FileSetProject;

        let repo = tempfile::tempdir().unwrap();
        let empty =
            FileSetProject::from_listing(repo.path(), std::iter::empty::<PathBuf>(), Vec::new())
                .with_listing_certified(true);
        let historical = HistoricalSources::new(repo.path(), std::iter::empty());
        let failed = |historical| UnlistableProject {
            delegate: FilesystemProject::new(repo.path()).unwrap(),
            historical,
        };
        let build = |project: &dyn Project| {
            GoWorkspacePathIndex::build(project, |_| None, &Default::default(), Vec::new)
        };
        let full_empty = build(&empty);
        let historical_empty = build(&historical);
        let full_failed = build(&failed(false));
        let historical_failed = build(&failed(true));
        assert!(full_empty.is_complete());
        assert!(!full_empty.has_missing_revision_build_authority());
        assert!(!full_failed.is_complete());
        assert!(!full_failed.has_missing_revision_build_authority());
        assert_ne!(full_empty.read_answer(), historical_empty.read_answer());
        assert_ne!(full_failed.read_answer(), historical_failed.read_answer());
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        for index in [&historical_empty, &historical_failed] {
            assert!(!index.is_complete());
            assert!(index.has_missing_revision_build_authority());
            for import in ["example.test/dep", "./dep"] {
                let route = index.historical_import_route(&source, import).unwrap();
                assert!(route.uncertain, "{import}");
                assert!(route.representatives.is_empty());
            }
        }
        assert!(
            full_empty
                .historical_import_route(&source, "example.test/dep")
                .is_none()
        );
    }

    #[test]
    #[hardwon("#14788: a lower-priority refused import target hid a nearer readable vendor copy")]
    fn workspace_import_gaps_follow_vendor_precedence() {
        let import_path = "example.test/dep";
        let near = "app/vendor/example.test/dep";
        for lower in ["vendor/example.test/dep", "dep"] {
            for (denied, admitted) in [(lower, near), (near, lower)] {
                let repo = tempfile::tempdir().unwrap();
                let root = repo.path();
                write_file(root, "go.mod", "module example.test\n");
                write_file(root, "app/main.go", "package main\n");
                for directory in [near, lower] {
                    write_file(root, &format!("{directory}/dep.go"), "package dep\n");
                }
                std::fs::write(root.join(denied).join("go.mod"), [0xff]).unwrap();
                let project = FilesystemProject::new(root.to_path_buf()).unwrap();
                let index = GoWorkspacePathIndex::build(
                    &project,
                    |_| Some("dep".to_owned()),
                    &Default::default(),
                    Vec::new,
                );
                let source = ProjectFile::new(root, "app/main.go");
                let blocked = ProjectFile::new(root, format!("{denied}/dep.go"));
                assert!(index.gaps.contains(
                    &super::GoWorkspacePathGap::PackageIdentityUnavailable(blocked.clone())
                ));
                let targets = index.import_files(&source, import_path);
                let unavailable = index
                    .unavailable_import_targets(&source, import_path)
                    .collect::<Vec<_>>();
                if denied == near {
                    assert!(
                        targets.is_empty(),
                        "refused vendor copy must shadow {lower}"
                    );
                    assert_eq!(unavailable, [&blocked]);
                } else {
                    assert_eq!(
                        targets,
                        [ProjectFile::new(root, format!("{admitted}/dep.go"))]
                    );
                    assert!(
                        unavailable.is_empty(),
                        "near vendor copy must shadow {lower}"
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon("#14788: readable unnamed modules were counted as unavailable package identity")]
    fn workspace_inventory_cleanly_excludes_readable_unnamed_modules() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        write_file(root, "go.mod", "module example.test/workspace\n");
        write_file(root, "app.go", "package main\n");
        write_file(root, "valid/dep.go", "package dep\n");
        write_file(root, "unnamed/go.mod", "go 1.26\n");
        write_file(root, "unnamed/deep/hidden.go", "package hidden\n");
        let project = FilesystemProject::new(root.to_path_buf()).unwrap();
        let index = GoWorkspacePathIndex::build(
            &project,
            |_| Some("dep".to_owned()),
            &Default::default(),
            Vec::new,
        );

        assert!(index.is_complete(), "{:?}", index.gaps);
        assert!(index.gaps.is_empty());
        let source = ProjectFile::new(root, "app.go");
        assert_eq!(
            index.import_files(&source, "example.test/workspace/valid"),
            [ProjectFile::new(root, "valid/dep.go")]
        );
        assert!(!index.exact_package_exists("example.test/workspace/unnamed/deep"));
        assert!(
            index
                .unavailable_import_targets(&source, "external.test/dep")
                .next()
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14788: an unnamed ancestor must not mask a contained-read refusal below it")]
    fn unnamed_module_exclusion_preserves_nested_probe_refusal() {
        let repo = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = repo.path();
        write_file(root, "go.mod", "module example.test/workspace\n");
        write_file(root, "unnamed/go.mod", "go 1.26\n");
        write_file(root, "unnamed/plain/plain.go", "package plain\n");
        write_file(root, "unnamed/deep/blocked.go", "package blocked\n");
        write_file(root, "unnamed/malformed/broken.go", "package broken\n");
        write_file(root, "unnamed/malformed/go.mod", "module \"unterminated");
        write_file(outside.path(), "go.mod", "module example.test/escape\n");
        std::os::unix::fs::symlink(
            outside.path().join("go.mod"),
            root.join("unnamed/deep/go.mod"),
        )
        .unwrap();
        let project = FilesystemProject::new(root.to_path_buf()).unwrap();
        let index = GoWorkspacePathIndex::build(
            &project,
            |_| Some("unused".to_owned()),
            &Default::default(),
            Vec::new,
        );
        assert!(!index.is_complete());
        let denied = index
            .gaps
            .iter()
            .filter_map(|gap| {
                if let super::GoWorkspacePathGap::PackageIdentityUnavailable(file) = gap {
                    Some(file.clone())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        for file in &denied {
            assert!(!go_package_identity_available(file));
            assert!(canonical_go_package_name(file, "blocked").is_err());
            assert_eq!(canonical_go_workspace_package_name(file, "blocked"), None);
        }
        assert_eq!(
            denied,
            [
                ProjectFile::new(root, "unnamed/deep/blocked.go"),
                ProjectFile::new(root, "unnamed/malformed/broken.go"),
            ]
        );
    }

    #[test]
    fn workspace_path_index_retains_manifest_read_completeness() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path().canonicalize().unwrap();
        write_file(&root, "go.mod", "module example.com/repo\n");
        write_file(&root, "pkg/foo.go", "package pkg\n");
        let project = FilesystemProject::new(root).unwrap();

        let incomplete = GoWorkspacePathIndex::build(
            &UnreadableManifestProject { delegate: project },
            |_| Some("pkg".to_owned()),
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );
        assert!(!incomplete.is_complete());
        assert!(!incomplete.exact_package_exists("example.com/repo/pkg"));
    }

    #[test]
    fn workspace_path_index_uses_exact_canonical_and_vendor_import_paths() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path().canonicalize().unwrap();
        for (path, source) in [
            ("go.mod", "module example.com/repo\n"),
            ("pkg/pkg.go", "package pkg\n"),
            ("vendor/example.com/dep/pkg/pkg.go", "package pkg\n"),
            (
                "vendor/outer/vendor/nested.example/dep/pkg/pkg.go",
                "package pkg\n",
            ),
            ("myvendor/example.com/fake/pkg/pkg.go", "package pkg\n"),
            ("mixed/a_external_test.go", "package mixed_test\n"),
            ("mixed/z_internal_test.go", "package mixed\n"),
        ] {
            write_file(&root, path, source);
        }
        let project = FilesystemProject::new(root).unwrap();
        let index = GoWorkspacePathIndex::build(
            &project,
            |file| {
                Some(
                    match file.rel_path().file_name().and_then(|name| name.to_str()) {
                        Some("a_external_test.go") => "mixed_test",
                        Some("z_internal_test.go") => "mixed",
                        _ => "pkg",
                    }
                    .to_owned(),
                )
            },
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );

        assert!(index.is_complete());
        for import_path in [
            "example.com/repo/pkg",
            "example.com/repo/vendor/example.com/dep/pkg",
            "example.com/dep/pkg",
            "nested.example/dep/pkg",
            "example.com/repo/myvendor/example.com/fake/pkg",
            "example.com/repo/mixed",
            "example.com/repo/mixed_test",
        ] {
            assert!(index.exact_package_exists(import_path), "{import_path}");
        }
        for import_path in [
            "example.com/repo",
            "example.com/dep",
            "nested.example/dep",
            "example.com/fake/pkg",
            "os",
        ] {
            assert!(!index.exact_package_exists(import_path), "{import_path}");
        }
    }

    #[test]
    fn only_actual_test_files_form_external_test_package_identities() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path().canonicalize().unwrap();
        for (path, source) in [
            ("go.mod", "module example.com/repo\n"),
            ("ordinary/ordinary.go", "package ordinary_test\n"),
            ("external/external.go", "package external\n"),
            ("external/external_test.go", "package external_test\n"),
        ] {
            write_file(&root, path, source);
        }
        let ordinary = ProjectFile::new(root.clone(), "ordinary/ordinary.go");
        let actual_test = ProjectFile::new(root.clone(), "external/external_test.go");

        assert_eq!(
            canonical_go_package_name(&ordinary, "ordinary_test").unwrap(),
            "example.com/repo/ordinary"
        );
        assert_eq!(
            canonical_go_package_name(&actual_test, "external_test").unwrap(),
            "example.com/repo/external_test"
        );
        assert_eq!(
            canonical_go_workspace_package_name(&ordinary, "ordinary_test"),
            Some("example.com/repo/ordinary".to_owned())
        );
        assert_eq!(
            canonical_go_workspace_package_name(&actual_test, "external_test"),
            Some("example.com/repo/external_test".to_owned())
        );

        let project = FilesystemProject::new(root).unwrap();
        let index = GoWorkspacePathIndex::build(
            &project,
            |file| {
                Some(
                    match file.rel_path().file_name().and_then(|name| name.to_str()) {
                        Some("ordinary.go") => "ordinary_test",
                        Some("external_test.go") => "external_test",
                        _ => "external",
                    }
                    .to_owned(),
                )
            },
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );
        assert_eq!(
            index.canonical_package_name(&ordinary, "ordinary_test"),
            "example.com/repo/ordinary"
        );
        assert_eq!(
            index.canonical_package_name(&actual_test, "external_test"),
            "example.com/repo/external_test"
        );
        assert!(index.exact_package_exists("example.com/repo/ordinary"));
        assert!(index.exact_package_exists("example.com/repo/external"));
        assert!(index.exact_package_exists("example.com/repo/external_test"));
    }

    #[test]
    #[hardwon("#2445: nearest-module receipts copied every probe suffix in a directory walk")]
    fn nearest_module_probe_receipts_share_the_walk_allocation() {
        let _guard = CACHE_TEST_LOCK.lock().unwrap();
        let repo = tempfile::tempdir().unwrap();
        reset_cache_probe_count(repo.path());
        write_file(repo.path(), "go.mod", "module example.com/repo\n");
        write_file(repo.path(), "a/b/file.go", "package b\n");
        let file = ProjectFile::new(repo.path().to_path_buf(), "a/b/file.go");
        let receipt = super::nearest_go_module_inputs(&file);
        assert_eq!(receipt.len(), 3);
        {
            let cache = super::nearest_go_module_cache();
            let generation = super::nearest_go_module_root_generation(repo.path());
            for (dir, offset) in [("a/b", 0), ("a", 1), ("", 2)] {
                let entry = cache
                    .get(&(repo.path().to_path_buf(), repo.path().join(dir), generation))
                    .unwrap();
                assert!(std::sync::Arc::ptr_eq(&receipt.inputs, &entry.1.inputs));
                assert_eq!(entry.1.offset, offset);
                assert_eq!(entry.1.len(), 3 - offset);
            }
        }
        let warm = super::nearest_go_module_inputs(&ProjectFile::new(
            repo.path().to_path_buf(),
            "a/file.go",
        ));
        assert!(std::sync::Arc::ptr_eq(&receipt.inputs, &warm.inputs));
        assert!(
            matches!(&warm[0], super::GoModuleInput::PathAbsent { rel_path } if rel_path == "a/go.mod")
        );
        assert!(
            matches!(&warm[1], super::GoModuleInput::File { rel_path, .. } if rel_path == "go.mod")
        );

        // A new sibling walk appends only the ancestor's visible suffix.
        write_file(repo.path(), "a/c/file.go", "package c\n");
        let sibling = super::nearest_go_module_inputs(&ProjectFile::new(
            repo.path().to_path_buf(),
            "a/c/file.go",
        ));
        assert_eq!(sibling.len(), 3);
        assert!(
            matches!(&sibling[0], super::GoModuleInput::PathAbsent { rel_path } if rel_path == "a/c/go.mod")
        );
        assert!(
            matches!(&sibling[1], super::GoModuleInput::PathAbsent { rel_path } if rel_path == "a/go.mod")
        );
        assert!(
            matches!(&sibling[2], super::GoModuleInput::File { rel_path, .. } if rel_path == "go.mod")
        );
        assert_eq!(go_mod_probe_attempts().lock().unwrap()[repo.path()], 4);
    }

    #[test]
    #[hardwon("3a8f1703f7ac: sibling lookups repeated the same filesystem walk")]
    fn sibling_files_reuse_the_cached_go_mod_walk() {
        let _guard = CACHE_TEST_LOCK.lock().unwrap();
        let repo = tempfile::tempdir().unwrap();
        reset_cache_probe_count(repo.path());
        write_file(repo.path(), "go.mod", "module example.com/repo\n");

        for name in ["a.go", "b.go", "c.go"] {
            let file = ProjectFile::new(
                repo.path().to_path_buf(),
                format!("vendor/k8s.io/utils/strings/{name}"),
            );
            assert_eq!(
                canonical_go_package_name(&file, "strings").unwrap(),
                "example.com/repo/vendor/k8s.io/utils/strings"
            );
        }

        assert_eq!(
            go_mod_probe_attempts()
                .lock()
                .expect("go module probe count mutex")[repo.path()],
            5
        );
    }

    #[test]
    #[hardwon("3a8f1703f7ac: edited go.mod data remained stale in the module cache")]
    fn invalidation_refreshes_an_edited_module_path() {
        let _guard = CACHE_TEST_LOCK.lock().unwrap();
        let repo = tempfile::tempdir().unwrap();
        reset_cache_probe_count(repo.path());
        write_file(repo.path(), "go.mod", "module example.com/old\n");
        let file = ProjectFile::new(repo.path().to_path_buf(), "pkg/foo.go");

        assert_eq!(
            canonical_go_package_name(&file, "foo").unwrap(),
            "example.com/old/pkg"
        );
        write_file(repo.path(), "go.mod", "module example.com/new\n");
        assert_eq!(
            canonical_go_package_name(&file, "foo").unwrap(),
            "example.com/old/pkg"
        );
        invalidate_nearest_go_module_cache();
        assert_eq!(
            canonical_go_package_name(&file, "foo").unwrap(),
            "example.com/new/pkg"
        );
    }

    #[test]
    #[hardwon("3a8f1703f7ac: cached module anchors crossed project roots")]
    fn cache_keeps_project_root_boundaries_distinct() {
        let _guard = CACHE_TEST_LOCK.lock().unwrap();
        let repo = tempfile::tempdir().unwrap();
        reset_cache_probe_count(repo.path());
        write_file(repo.path(), "go.mod", "module example.com/outer\n");
        let nested_root = repo.path().join("nested");
        std::fs::create_dir_all(nested_root.join("pkg")).unwrap();
        let outer_file = ProjectFile::new(repo.path().to_path_buf(), "nested/pkg/foo.go");
        let nested_file = ProjectFile::new(nested_root, "pkg/foo.go");

        assert_eq!(
            canonical_go_package_name(&outer_file, "foo").unwrap(),
            "example.com/outer/nested/pkg"
        );
        assert_eq!(
            canonical_go_package_name(&nested_file, "foo").unwrap(),
            "pkg"
        );
    }

    #[test]
    #[hardwon("#2341: trailing go.mod comments, including slash text, leaked into module identity")]
    fn trailing_line_comment_is_excluded() {
        assert_eq!(
            Some("example.com/repo".to_string()),
            go_module_path_from_source("module example.com/repo // comment\n")
        );
        // The go2hx/go4hx go.mod line verbatim: the comment's own text
        // contains `/` characters, which must not be mistaken for part of
        // the module path.
        assert_eq!(
            Some("github.com/go2hx/go4hx".to_string()),
            go_module_path_from_source(
                "module github.com/go2hx/go4hx //not a real repo, used to set the name to go4hx\n"
            )
        );
    }

    #[test]
    fn comment_directly_abutting_the_path_with_no_space_is_excluded() {
        assert_eq!(
            Some("example.com/repo".to_string()),
            go_module_path_from_source("module example.com/repo//comment\n")
        );
    }

    #[test]
    fn interpreted_string_escapes_do_not_manufacture_a_module_path() {
        assert_eq!(
            None,
            go_module_path_from_source("module \"example.com/\\repo\"\n")
        );
        assert_eq!(
            Some("example.com/repo".to_string()),
            go_module_path_from_source("module \"example.com/\\x72epo\"\n")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "a23aa6f37f80: quicksilver round 11 on brokk-bifrost-go: raw go.mod strings are invalid"
    )]
    fn raw_quoted_module_path() {
        assert_eq!(
            None,
            go_module_path_from_source("module `example.com/repo`\n")
        );
    }

    #[test]
    fn parenthesized_module_path_is_supported_at_top_level() {
        assert_eq!(
            Some("example.com/repo".to_string()),
            go_module_path_from_source("module ( // comment\n\texample.com/repo // comment\n)\n")
        );
    }

    #[test]
    fn module_named_dependency_inside_another_directive_block_is_not_a_directive() {
        assert_eq!(
            Some("example.com/repo".to_string()),
            go_module_path_from_source("require (\n\tmodule v1.0.0\n)\nmodule example.com/repo\n")
        );
    }

    #[test]
    fn duplicate_or_extra_module_tokens_are_rejected() {
        for source in [
            "module example.com/one\nmodule example.com/two\n",
            "module example.com/repo extra\n",
            "module example.com/repo extra\nmodule example.com/other\n",
            "module \"example.com/repo\"extra\n",
        ] {
            assert_eq!(None, go_module_path_from_source(source), "{source:?}");
        }
    }

    #[test]
    fn malformed_or_invalid_module_paths_are_rejected() {
        for source in [
            "module \"example.com/repo\n",
            "module `example.com/repo\n",
            "module example.com/repo@v1\n",
            "module example.com\\repo\n",
            "module /example.com/repo\n",
            "module example.com/repo/\n",
            "module example.com/.repo\n",
            "module example.com/repo.\n",
            "module example.com/.../repo\n",
            "module example.com/../repo\n",
            "module example.com/CON.txt\n",
            "module example.com/EXAMPL~1.COM\n",
            // Go's lexer refuses the whole file for a later token with `/*`,
            // a control character or a raw line break in a string.
            "module example.com/repo\nrequire example.com/lib/* v1.0.0\n",
            "module example.com/repo\nignore ./a\u{0}b\n",
            "module example.com/repo\nignore \"a\nb\"\n",
            "\u{feff}module example.com/repo\n",
        ] {
            assert_eq!(None, go_module_path_from_source(source), "{source:?}");
        }
    }

    #[test]
    #[hardwon(
        "93d79e79cc84: go.mod module parsing took the rest of the line instead of the module directive token"
    )]
    fn plain_module_path() {
        assert_eq!(
            Some("example.com/repo".to_string()),
            go_module_path_from_source("module example.com/repo\n")
        );
    }

    #[test]
    #[hardwon(
        "93d79e79cc84: go.mod module parsing took the rest of the line instead of the module directive token"
    )]
    fn quoted_module_path() {
        assert_eq!(
            Some("example.com/repo".to_string()),
            go_module_path_from_source("module \"example.com/repo\"\n")
        );
    }

    #[test]
    #[hardwon(
        "93d79e79cc84: go.mod module parsing took the rest of the line instead of the module directive token"
    )]
    fn quoted_module_path_with_trailing_comment() {
        assert_eq!(
            Some("example.com/repo".to_string()),
            go_module_path_from_source("module \"example.com/repo\" // comment\n")
        );
    }

    #[test]
    #[hardwon(
        "93d79e79cc84: go.mod module parsing took the rest of the line instead of the module directive token"
    )]
    fn tab_after_module_keyword() {
        assert_eq!(
            Some("example.com/repo".to_string()),
            go_module_path_from_source("module\texample.com/repo\n")
        );
    }

    #[test]
    #[hardwon(
        "93d79e79cc84: go.mod module parsing took the rest of the line instead of the module directive token"
    )]
    fn module_line_that_is_only_a_comment_has_no_path() {
        assert_eq!(
            None,
            go_module_path_from_source("module // just a comment, no path\n")
        );
    }

    #[test]
    #[hardwon(
        "93d79e79cc84: go.mod module parsing took the rest of the line instead of the module directive token"
    )]
    fn empty_go_mod_has_no_path() {
        assert_eq!(None, go_module_path_from_source(""));
    }

    #[test]
    #[hardwon(
        "93d79e79cc84: go.mod module parsing took the rest of the line instead of the module directive token"
    )]
    fn identifier_that_merely_starts_with_module_is_not_the_keyword() {
        assert_eq!(
            None,
            go_module_path_from_source("modules example.com/repo\n")
        );
    }

    #[test]
    #[hardwon(
        "93d79e79cc84: go.mod module parsing took the rest of the line instead of the module directive token"
    )]
    fn module_path_is_found_among_other_directives() {
        assert_eq!(
            Some("example.com/repo".to_string()),
            go_module_path_from_source(
                "go 1.22\n\nmodule example.com/repo\n\nrequire foo v1.0.0\n"
            )
        );
    }

    #[test]
    #[hardwon(
        "5c5d4e214494: Go vendor alias resolution selected a false nested vendor directory or suffix"
    )]
    fn vendor_alias_uses_the_last_real_vendor_directory_and_structured_suffix() {
        let root = std::env::current_dir().expect("test working directory must be available");
        for (path, canonical, expected) in [
            (
                "vendor/k8s.io/utils/strings/strings.go",
                "example.com/repo/vendor/k8s.io/utils/strings",
                Some("k8s.io/utils/strings"),
            ),
            (
                "vendor/outer/vendor/example.com/dep/pkg/pkg.go",
                "example.com/repo/vendor/outer/vendor/example.com/dep/pkg",
                Some("example.com/dep/pkg"),
            ),
            (
                "vendor/example.com/dep/pkg/pkg_test.go",
                "example.com/repo/vendor/example.com/dep/pkg_test",
                Some("example.com/dep/pkg_test"),
            ),
            ("pkg/pkg.go", "vendor/pkg", None),
        ] {
            let alias = go_vendor_package_alias(
                &ProjectFile::new(root.clone(), path),
                &go_package_fq(canonical),
            );
            assert_eq!(
                alias.map(|alias| alias.display(segment_interner())),
                expected.map(str::to_string),
                "{path}"
            );
        }
    }

    fn write_file(root: &std::path::Path, rel_path: &str, contents: &str) {
        let path = root.join(rel_path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }

    fn reset_cache_probe_count(root: &Path) {
        invalidate_nearest_go_module_cache();
        go_mod_probe_attempts()
            .lock()
            .expect("go module probe count mutex")
            .remove(root);
    }

    #[test]
    #[hardwon(
        "5c5d4e214494: moduleless workspace root package identity was lost in the path index"
    )]
    fn workspace_path_index_preserves_moduleless_root_package_identity() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path().canonicalize().unwrap();
        write_file(&root, "root.go", "package rootpkg\n");
        write_file(&root, "child/child.go", "package child\n");
        let project = FilesystemProject::new(root).unwrap();
        let index = GoWorkspacePathIndex::build(
            &project,
            |file| {
                if file.parent().as_os_str().is_empty() {
                    Some("rootpkg".to_owned())
                } else {
                    Some("child".to_owned())
                }
            },
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        );

        assert!(index.is_complete());
        assert!(index.exact_package_exists("rootpkg"));
        assert!(index.exact_package_exists("child"));
        assert!(!index.exact_package_exists("root"));
    }

    struct OmissionListingProject {
        delegate: FilesystemProject,
        omissions: Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>,
    }

    impl Project for OmissionListingProject {
        fn root(&self) -> &Path {
            self.delegate.root()
        }

        fn configuration_listing_omissions_complete(&self) -> bool {
            self.delegate.configuration_listing_omissions_complete()
        }

        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.delegate.analyzer_languages()
        }

        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.delegate.all_files()
        }

        fn all_files_with_omissions(
            &self,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
        {
            Ok(
                brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                    std::sync::Arc::new(self.all_files()?),
                    std::sync::Arc::new(self.omissions.clone()),
                ),
            )
        }

        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.delegate.analyzable_files(language)
        }

        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            self.delegate.file_by_rel_path(rel_path)
        }
    }

    fn omission(
        path: &str,
        reason: brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason,
        entries: Option<&[&str]>,
    ) -> brokk_bifrost_core::analyzer::project::WorkspaceFileOmission {
        brokk_bifrost_core::analyzer::project::WorkspaceFileOmission {
            path: PathBuf::from(path),
            reason,
            link_target: entries.map(|_| PathBuf::from(format!("target-of-{path}"))),
            bounded: None,
            directory_entries: entries
                .map(|entries| entries.iter().map(PathBuf::from).collect::<Vec<_>>().into()),
        }
    }

    /// The index over a real `go.mod` + `pkg/foo.go` workspace (and an admitted
    /// regular file `linked.go`) whose listing carries `omissions`.
    fn index_with_omissions(
        omissions: Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>,
    ) -> GoWorkspacePathIndex {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path().canonicalize().unwrap();
        write_file(&root, "go.mod", "module example.com/repo\n");
        write_file(&root, "pkg/foo.go", "package pkg\n");
        write_file(&root, "linked.go", "package repo\n");
        let project = OmissionListingProject {
            delegate: FilesystemProject::new(root).unwrap(),
            omissions,
        };
        GoWorkspacePathIndex::build(
            &project,
            |_| Some("pkg".to_owned()),
            &brokk_bifrost_core::hash::HashSet::default(),
            Vec::new,
        )
    }

    #[test]
    #[hardwon(
        "#22437: no omission rows cannot prove a complete Go inventory without certification"
    )]
    fn empty_omissions_require_listing_certification() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path().canonicalize().unwrap();
        write_file(&root, "go.mod", "module example.com/repo\n");
        write_file(&root, "main.go", "package main\n");
        let build = |project: &dyn Project| {
            GoWorkspacePathIndex::build(
                project,
                |_| Some("main".to_owned()),
                &brokk_bifrost_core::hash::HashSet::default(),
                Vec::new,
            )
        };
        let certified = build(&FilesystemProject::new(&root).unwrap());
        let uncertified = build(&TestProject::new(root, Language::Go));
        assert!(certified.is_complete());
        assert!(!uncertified.is_complete());
        assert!(uncertified.has_unlisted_inputs());
        assert!(!uncertified.only_bounded_unlisted_gaps());
        assert_ne!(certified.read_answer(), uncertified.read_answer());
    }

    /// A source subset does not certify its listing, so module identity read
    /// from the build authority is the only thing it can prove complete: the
    /// sole gap is the uncertified listing.
    fn assert_only_uncertified_listing_gap(index: &GoWorkspacePathIndex) {
        assert!(index.has_unlisted_inputs(), "{:?}", index.gaps);
        assert!(
            index.is_complete_excluding_sources(&Default::default()),
            "{:?}",
            index.gaps
        );
    }

    fn has_unlisted_inputs_gap(index: &GoWorkspacePathIndex) -> bool {
        index
            .gaps
            .iter()
            .any(|gap| matches!(gap, super::GoWorkspacePathGap::UnlistedInputs))
    }

    #[test]
    #[hardwon(
        "#21069: workspace listing omissions that may hide Go inputs left the path index complete"
    )]
    fn workspace_path_index_is_incomplete_when_omissions_may_hide_go_inputs() {
        use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
        let baseline = index_with_omissions(Vec::new());
        assert!(baseline.is_complete());

        let hiding: Vec<(&str, Vec<_>)> = vec![
            (
                "certified link holding a .go file",
                vec![omission("dir", Reason::SymlinkToDirectory, Some(&["a.go"]))],
            ),
            (
                "certified link holding go.mod",
                vec![omission(
                    "dir",
                    Reason::SymlinkToDirectory,
                    Some(&["go.mod"]),
                )],
            ),
            (
                "certified link holding vendor/modules.txt",
                vec![omission(
                    "dir",
                    Reason::SymlinkToDirectory,
                    Some(&["vendor/modules.txt"]),
                )],
            ),
            (
                "uncertified directory link",
                vec![omission("dir", Reason::SymlinkToDirectory, None)],
            ),
            (
                "dangling link at a .go path",
                vec![omission("gone.go", Reason::DanglingSymlink, None)],
            ),
            (
                "dangling link at go.mod",
                vec![omission("sub/go.mod", Reason::DanglingSymlink, None)],
            ),
            (
                "non-regular entry at vendor/modules.txt",
                vec![omission("vendor/modules.txt", Reason::NonRegular, None)],
            ),
            (
                "link not admitted to the listing",
                vec![omission("ghost.go", Reason::Symlink, None)],
            ),
            (
                "walk error",
                vec![omission("locked", Reason::WalkError, None)],
            ),
            ("unknown", vec![omission("", Reason::Unknown, None)]),
        ];
        for (label, omissions) in hiding {
            let index = index_with_omissions(omissions);
            assert!(!index.is_complete(), "{label}");
            assert!(has_unlisted_inputs_gap(&index), "{label}");
            assert!(
                index.is_complete_excluding_sources(&Default::default()),
                "{label}: listed files keep their package identity"
            );
            assert_ne!(index.read_answer(), baseline.read_answer(), "{label}");
        }

        let harmless: Vec<(&str, Vec<_>)> = vec![
            (
                "certified link holding only docs",
                vec![omission(
                    "docs",
                    Reason::SymlinkToDirectory,
                    Some(&["README.md"]),
                )],
            ),
            (
                "dangling link at a non-Go path",
                vec![omission("README.md", Reason::DanglingSymlink, None)],
            ),
            (
                "non-regular entry at a non-Go path",
                vec![omission("pipe", Reason::NonRegular, None)],
            ),
            (
                "admitted regular-file link",
                vec![omission("linked.go", Reason::Symlink, None)],
            ),
            (
                "not selected",
                vec![omission("other", Reason::NotSelected, None)],
            ),
        ];
        for (label, omissions) in harmless {
            let index = index_with_omissions(omissions);
            assert!(index.is_complete(), "{label}");
            assert_eq!(index.read_answer(), baseline.read_answer(), "{label}");
        }
    }

    #[test]
    #[hardwon("#21069: omission order must not change the path index answer")]
    fn workspace_path_index_omission_answer_is_order_independent() {
        use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
        let rows = vec![
            omission("docs", Reason::SymlinkToDirectory, Some(&["README.md"])),
            omission("dir", Reason::SymlinkToDirectory, Some(&["a.go"])),
            omission("locked", Reason::WalkError, None),
            omission("pipe", Reason::NonRegular, None),
        ];
        let forward = index_with_omissions(rows.clone());
        let reversed = index_with_omissions(rows.into_iter().rev().collect());
        assert!(!forward.is_complete());
        assert_eq!(forward.read_answer(), reversed.read_answer());
        assert_eq!(forward.gaps.len(), reversed.gaps.len());
    }

    struct HistoricalWithOmissions {
        inner: HistoricalSources,
        omissions: Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>,
    }

    impl Project for HistoricalWithOmissions {
        fn root(&self) -> &Path {
            self.inner.root()
        }
        fn configuration_listing_omissions_complete(&self) -> bool {
            self.inner.configuration_listing_omissions_complete()
        }

        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.inner.analyzer_languages()
        }

        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.inner.all_files()
        }

        fn all_files_with_omissions(
            &self,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
        {
            Ok(
                brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                    std::sync::Arc::new(self.all_files()?),
                    std::sync::Arc::new(self.omissions.clone()),
                ),
            )
        }

        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.inner.analyzable_files(language)
        }

        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.inner.file_by_rel_path(path)
        }

        fn lookup_literal(
            &self,
            path: &Path,
        ) -> (
            Option<ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            self.inner.lookup_literal(path)
        }

        fn read_file_snapshot(
            &self,
            file: &ProjectFile,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
            self.inner.read_file_snapshot(file)
        }

        fn build_authority(
            &self,
        ) -> brokk_bifrost_core::analyzer::project::ProjectBuildAuthority<'_> {
            self.inner.build_authority()
        }
    }

    #[test]
    #[hardwon(
        "#21069: FileListing omission must change read_answer even when another structural gap is present"
    )]
    fn file_listing_omission_changes_answer_beside_another_structural_gap() {
        use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "go.mod", "module example.test/app\n");
        write_file(repo.path(), "main.go", "package main\n");
        let source = ProjectFile::new(repo.path(), "main.go");
        let build = |omissions| {
            let project = HistoricalWithOmissions {
                inner: HistoricalSources::new(
                    repo.path(),
                    ["go.mod", "main.go"].map(PathBuf::from),
                ),
                omissions,
            };
            GoWorkspacePathIndex::build(
                &project,
                |_| Some("main".to_owned()),
                &Default::default(),
                Vec::new,
            )
        };
        let baseline = build(Vec::new());
        // A historical image already has a structural gap, so the leading
        // completeness byte cannot tell a FileListing gap apart.
        assert!(!baseline.is_complete());
        assert!(baseline.has_missing_revision_build_authority());
        assert!(!has_unlisted_inputs_gap(&baseline));
        let certain = |index: &GoWorkspacePathIndex| {
            !index
                .historical_import_route(&source, "example.test/app")
                .unwrap()
                .uncertain
        };
        assert!(certain(&baseline));

        let docs = build(vec![omission(
            "docs",
            Reason::SymlinkToDirectory,
            Some(&["README.md"]),
        )]);
        assert!(!has_unlisted_inputs_gap(&docs));
        assert_eq!(docs.read_answer(), baseline.read_answer());
        assert!(certain(&docs));

        let hiding = build(vec![omission(
            "dir",
            Reason::SymlinkToDirectory,
            Some(&["a.go"]),
        )]);
        assert!(has_unlisted_inputs_gap(&hiding));
        assert_ne!(hiding.read_answer(), baseline.read_answer());
        assert!(!certain(&hiding));
    }

    #[test]
    #[hardwon("#22312: bounded omissions must not mask live hiding witnesses")]
    fn listing_omission_classes_keep_live_and_bounded_evidence() {
        use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
        let clean = index_with_omissions(Vec::new());
        let docs = index_with_omissions(vec![omission(
            "docs",
            Reason::SymlinkToDirectory,
            Some(&["README.md"]),
        )]);
        assert!(clean.opaque_listing_omissions().is_empty());
        assert!(!clean.has_bounded_listing_omissions());
        assert_eq!(clean.read_answer(), docs.read_answer());
        let live = index_with_omissions(vec![omission(
            "linked",
            Reason::SymlinkToDirectory,
            Some(&["x.go"]),
        )]);
        assert_eq!(
            live.opaque_listing_omissions(),
            &[(PathBuf::from("linked"), Reason::SymlinkToDirectory)]
        );
        assert!(!live.has_bounded_listing_omissions());
        let walk = index_with_omissions(vec![omission("lost", Reason::WalkError, None)]);
        assert_eq!(
            walk.opaque_listing_omissions(),
            &[(PathBuf::from("lost"), Reason::WalkError)]
        );
        assert_ne!(live.read_answer(), walk.read_answer());
        let bounded = index_with_omissions(vec![omission("", Reason::BoundedTree, None)]);
        assert!(bounded.opaque_listing_omissions().is_empty());
        assert!(bounded.has_bounded_listing_omissions());
        let mixed = index_with_omissions(vec![
            omission("", Reason::BoundedTree, None),
            omission("linked", Reason::SymlinkToDirectory, Some(&["x.go"])),
        ]);
        assert!(mixed.has_bounded_listing_omissions());
        assert_eq!(
            mixed.opaque_listing_omissions(),
            live.opaque_listing_omissions()
        );
        assert_ne!(mixed.read_answer(), bounded.read_answer());
    }

    #[test]
    #[hardwon(
        "#21069: a BoundedTree omission on a bounded diff image rejected the whole Go pass instead of reporting unlisted inputs"
    )]
    fn bounded_tree_omission_is_unlisted_inputs_not_a_failed_listing() {
        use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
        let repo = tempfile::tempdir().unwrap();
        write_file(repo.path(), "go.mod", "module example.test/app\n");
        write_file(repo.path(), "main.go", "package main\n");
        let source = ProjectFile::new(repo.path(), "main.go");
        let build = |omissions| {
            let project = HistoricalWithOmissions {
                inner: HistoricalSources::new(
                    repo.path(),
                    ["go.mod", "main.go"].map(PathBuf::from),
                ),
                omissions,
            };
            GoWorkspacePathIndex::build(
                &project,
                |_| Some("main".to_owned()),
                &Default::default(),
                Vec::new,
            )
        };
        let clean = build(Vec::new());
        let bounded = build(vec![omission("", Reason::BoundedTree, None)]);
        assert!(has_unlisted_inputs_gap(&bounded));
        assert!(!bounded.is_complete());
        // On a current-authority project the listed files keep their package
        // identity, so the usage graph's inventory check passes while the
        // strict check does not.
        let current = index_with_omissions(vec![omission("", Reason::BoundedTree, None)]);
        assert!(has_unlisted_inputs_gap(&current));
        assert!(!current.is_complete());
        assert!(current.is_complete_excluding_sources(&Default::default()));
        assert!(bounded.has_missing_revision_build_authority());
        let route = bounded
            .historical_import_route(&source, "example.test/app")
            .unwrap();
        assert!(route.uncertain);

        // A historical image already carries BuildAuthorityUnavailable, so the
        // leading completeness byte is false in all three; the gap tags must
        // still keep clean, unlisted-inputs and failed-listing apart.
        let mut failed_listing = build(vec![omission("", Reason::BoundedTree, None)]);
        for gap in &mut failed_listing.gaps {
            if matches!(gap, super::GoWorkspacePathGap::UnlistedInputs) {
                *gap = super::GoWorkspacePathGap::FileListing;
            }
        }
        let answers = [
            clean.read_answer(),
            bounded.read_answer(),
            failed_listing.read_answer(),
        ];
        assert_ne!(answers[0], answers[1]);
        assert_ne!(answers[0], answers[2]);
        assert_ne!(answers[1], answers[2]);
        assert!(!failed_listing.is_complete_excluding_sources(&Default::default()));
    }

    #[test]
    #[hardwon(
        "#21069: unlisted inputs must pass the named-refusal check while a failed listing does not"
    )]
    fn unlisted_inputs_pass_named_refusal_check_but_failed_listing_does_not() {
        use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
        let hiding = index_with_omissions(vec![omission("locked", Reason::WalkError, None)]);
        assert!(has_unlisted_inputs_gap(&hiding));
        assert!(!hiding.is_complete());
        assert!(hiding.is_complete_excluding_sources(&Default::default()));

        let repo = tempfile::tempdir().unwrap();
        let failed = GoWorkspacePathIndex::build(
            &UnlistableProject {
                delegate: FilesystemProject::new(repo.path()).unwrap(),
                historical: false,
            },
            |_| None,
            &Default::default(),
            Vec::new,
        );
        assert!(
            failed
                .gaps
                .iter()
                .any(|gap| matches!(gap, super::GoWorkspacePathGap::FileListing))
        );
        assert!(!failed.is_complete());
        assert!(!failed.is_complete_excluding_sources(&Default::default()));
    }
}
