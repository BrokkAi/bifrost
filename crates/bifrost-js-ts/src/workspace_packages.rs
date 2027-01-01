//! The workspace's own npm packages, indexed by the name other workspace files
//! import them under.
//!
//! A monorepo package is addressed by its `package.json` `name`, not by a path:
//! `import { QueryClient } from '@tanstack/react-query'` inside the TanStack
//! repository means `packages/react-query`, and no `tsconfig.json` alias says
//! so. Without this index every such import lands in the "external dependency,
//! skip" bucket, so component and symbol references across workspace packages
//! fail closed even though the declaration is sitting in the same checkout.
//!
//! The index resolves package root entries, exports subpaths, and imports maps
//! for named and unnamed package scopes. Root entry targets prefer workspace
//! source over published build output; candidate probing checks which paths
//! exist, as it does for relative specifiers.

use crate::tsconfig::ModulePathOrigin;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_core::path_normalization::NormalizePath;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Hard cap on a manifest's size before we read it. Real `package.json` files
/// are a few KB; this only exists so a hostile repo cannot OOM the analyzer.
const MAX_MANIFEST_BYTES: u64 = crate::tsconfig::MAX_CONFIG_BYTES;

/// Depth cap for the `exports` condition walk. Real condition maps nest two or
/// three levels (`{"import": {"types": ..., "default": ...}}`); this bounds a
/// hostile one.
const MAX_CONDITION_DEPTH: u8 = 8;

/// Conditions that name workspace source directly. A monorepo adds them so its
/// own tooling reads `src/` instead of the build output.
const SOURCE_CONDITIONS: [&str; 2] = ["source", "development"];

/// Conditions the ecosystem defines for a *published* package. Every one of
/// them normally names build output, so they are tried after a custom
/// condition, which a monorepo declares precisely to point at its source (the
/// TanStack repository's `@tanstack/custom-condition` is the case that made
/// this ordering necessary).
const RUNTIME_CONDITIONS: [&str; 16] = [
    "import",
    "module",
    "module-sync",
    "require",
    "node",
    "node-addons",
    "deno",
    "bun",
    "browser",
    "react-native",
    "electron",
    "worker",
    "production",
    "style",
    "sass",
    "default",
];

/// Conditions that name generated declaration files. Tried last: a `.d.ts` is
/// build output whose source counterpart is what a workspace reference wants.
const TYPE_CONDITIONS: [&str; 2] = ["types", "typings"];

/// Rank of an entry target. Lower is tried first; the order is the whole
/// selection rule, so it is spelled once, here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EntryRank {
    /// An `exports` target reached without passing through any condition.
    ExportsUnconditioned,
    /// `exports` under an explicit source condition.
    ExportsSource,
    /// `exports` under a condition the ecosystem does not define, which in a
    /// monorepo is a private "resolve to my source" switch.
    ExportsCustom,
    /// `exports` under a published runtime condition.
    ExportsRuntime,
    /// `exports` under a declaration-file condition.
    ExportsTypes,
    /// The legacy `main` field.
    Main,
    /// The legacy `module` field.
    Module,
}

fn condition_rank(name: &str) -> EntryRank {
    if SOURCE_CONDITIONS.contains(&name) {
        EntryRank::ExportsSource
    } else if TYPE_CONDITIONS.contains(&name) {
        EntryRank::ExportsTypes
    } else if RUNTIME_CONDITIONS.contains(&name) {
        EntryRank::ExportsRuntime
    } else {
        EntryRank::ExportsCustom
    }
}

#[derive(Debug)]
enum MapTarget {
    Blocked,
    Targets(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackageTargetKind {
    ExactMap,
    LegacyEntry,
}

#[derive(Debug)]
struct PackageScope {
    dir: PathBuf,
    name: Option<String>,
    exports: Option<HashMap<String, MapTarget>>,
    /// `(path, array, position, selectable)`: the path is reachable from item
    /// `position` of fallback array `array` in the root `exports` value, and
    /// `selectable` says that occurrence has the best rank the package root
    /// gives the path, so it may be the one the resolver selects.
    root_fallback_groups: Vec<(PathBuf, usize, usize, bool)>,
    imports: HashMap<String, MapTarget>,
}

fn parse_map(value: Option<&Value>, exports: bool) -> HashMap<String, MapTarget> {
    let mut result = HashMap::default();
    if let Some(map) = value.and_then(Value::as_object) {
        // Node rejects an `exports` object that mixes subpath and condition
        // keys (ERR_INVALID_PACKAGE_CONFIG), so such a map exports no subpath.
        if exports
            && map.keys().any(|key| key.starts_with('.'))
            && map.keys().any(|key| !key.starts_with('.'))
        {
            return result;
        }
        for (key, value) in map {
            if !(if exports {
                key.starts_with("./")
            } else {
                key.starts_with('#') && key != "#" && !key.starts_with("#/")
            }) || key.matches('*').count() > 1
            {
                continue;
            }
            // A folder key (`"./private/"`) is a prefix match. Folder targets
            // are not supported, so the key blocks every subpath it covers
            // rather than letting a broader `*` pattern expose them.
            let folder = key.ends_with('/') && !key.contains('*');
            let target = if folder || contains_null(value, 0) {
                MapTarget::Blocked
            } else {
                let mut ranked = Vec::new();
                collect_condition_targets(
                    value,
                    EntryRank::ExportsUnconditioned,
                    0,
                    &mut ArrayChain::default(),
                    &mut |rank, target, _| ranked.push((rank, target.to_owned())),
                );
                ranked.sort_by_key(|(rank, _)| *rank);
                MapTarget::Targets(ranked.into_iter().map(|(_, target)| target).collect())
            };
            result.insert(key.clone(), target);
        }
    }
    result
}

/// A condition or fallback that blocks any environment blocks the entry.
fn contains_null(value: &Value, depth: u8) -> bool {
    if depth > MAX_CONDITION_DEPTH {
        return false;
    }
    match value {
        Value::Null => true,
        Value::Array(items) => items.iter().any(|item| contains_null(item, depth + 1)),
        Value::Object(map) => map.values().any(|item| contains_null(item, depth + 1)),
        _ => false,
    }
}

fn map_match<'a>(
    map: &'a HashMap<String, MapTarget>,
    request: &str,
) -> Option<(&'a MapTarget, Option<String>)> {
    if !request.contains('*')
        && let Some(target) = map.get(request)
    {
        return Some((target, None));
    }
    map.iter()
        .filter_map(|(key, target)| {
            let (prefix, suffix) = match key.split_once('*') {
                Some(parts) => parts,
                None if key.ends_with('/') => (key.as_str(), ""),
                None => return None,
            };
            if request.len() < key.len()
                || !request.starts_with(prefix)
                || !request.ends_with(suffix)
            {
                return None;
            }
            Some((
                prefix.len(),
                key.len(),
                target,
                request[prefix.len()..request.len() - suffix.len()].to_owned(),
            ))
        })
        .max_by_key(|(prefix, len, _, _)| (*prefix, *len))
        .map(|(_, _, target, matched)| (target, Some(matched)))
}

fn substitute_target<'a>(target: &'a str, matched: Option<&str>) -> Cow<'a, str> {
    match matched {
        Some(matched) => Cow::Owned(target.replace('*', matched)),
        None => Cow::Borrowed(target),
    }
}

fn safe_segments(value: &str) -> bool {
    safe_capture(value) && !value.split('/').any(str::is_empty)
}

/// A `*` capture may start or end at a separator (Node only deprecates empty
/// segments there); the substituted target is checked whole by `safe_segments`.
fn safe_capture(value: &str) -> bool {
    !value.contains('\\')
        && !value
            .split('/')
            .any(|segment| matches!(segment, "." | ".." | "node_modules"))
}

/// Every workspace package name, mapped to the entry paths a bare specifier
/// naming it may address, in the order they are tried.
#[derive(Debug)]
pub struct WorkspacePackageIndex {
    entries: HashMap<String, Vec<(PathBuf, PackageTargetKind, ModulePathOrigin)>>,
    scopes: Vec<PackageScope>,
    named_scopes: HashMap<String, Option<usize>>,
    scope_dirs: HashMap<PathBuf, usize>,
    root: PathBuf,
    declared_names: HashSet<String>,
    non_registry_dependencies: HashSet<String>,
    pub(crate) manifest_evidence: Vec<crate::tsconfig::JsTsFileEvidence>,
    pub(crate) manifest_states: HashMap<PathBuf, crate::tsconfig::ImportConfigState>,
    pub(crate) listing: brokk_bifrost_core::analyzer::project_reads::PublishedInventoryReads,
    dependency_complete: bool,
    pub(crate) recorded_capture:
        Mutex<Option<brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity>>,
    complete: bool,
    answer: [u8; 32],
}

impl Default for WorkspacePackageIndex {
    fn default() -> Self {
        Self {
            entries: HashMap::default(),
            scopes: Vec::new(),
            named_scopes: HashMap::default(),
            scope_dirs: HashMap::default(),
            root: PathBuf::new(),
            declared_names: HashSet::default(),
            non_registry_dependencies: HashSet::default(),
            manifest_evidence: Vec::new(),
            manifest_states: HashMap::default(),
            listing: Default::default(),
            dependency_complete: false,
            recorded_capture: Mutex::new(None),
            complete: false,
            answer: brokk_bifrost_core::analyzer::canonical_hash::hash_domain_bytes(
                b"js-ts-workspace-packages-v2",
                b"inventory-unavailable",
            ),
        }
    }
}

impl WorkspacePackageIndex {
    pub(crate) fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.root.capacity()
            + self.manifest_states.capacity()
                * (std::mem::size_of::<(PathBuf, crate::tsconfig::ImportConfigState)>() + 32)
            + self
                .manifest_states
                .keys()
                .map(PathBuf::capacity)
                .sum::<usize>()
            + self.named_scopes.capacity() * (std::mem::size_of::<(String, Option<usize>)>() + 32)
            + self
                .named_scopes
                .keys()
                .map(String::capacity)
                .sum::<usize>()
            + self.scope_dirs.capacity() * (std::mem::size_of::<(PathBuf, usize)>() + 32)
            + self.scope_dirs.keys().map(PathBuf::capacity).sum::<usize>()
            + self.scopes.capacity() * std::mem::size_of::<PackageScope>()
            + self
                .scopes
                .iter()
                .map(|scope| {
                    scope.dir.capacity()
                        + scope.root_fallback_groups.capacity()
                            * std::mem::size_of::<(PathBuf, usize, usize, bool)>()
                        + scope
                            .root_fallback_groups
                            .iter()
                            .map(|(path, _, _, _)| path.capacity())
                            .sum::<usize>()
                        + scope.name.as_ref().map_or(0, String::capacity)
                        + [scope.exports.as_ref(), Some(&scope.imports)]
                            .into_iter()
                            .flatten()
                            .map(|map| {
                                map.capacity() * (std::mem::size_of::<(String, MapTarget)>() + 32)
                                    + map
                                        .iter()
                                        .map(|(key, value)| {
                                            key.capacity()
                                                + match value {
                                                    MapTarget::Blocked => 0,
                                                    MapTarget::Targets(targets) => {
                                                        targets.capacity()
                                                            * std::mem::size_of::<String>()
                                                            + targets
                                                                .iter()
                                                                .map(String::capacity)
                                                                .sum::<usize>()
                                                    }
                                                }
                                        })
                                        .sum::<usize>()
                            })
                            .sum::<usize>()
                })
                .sum::<usize>()
            + self.declared_names.capacity() * (std::mem::size_of::<String>() + 32)
            + self
                .declared_names
                .iter()
                .map(|name| name.capacity())
                .sum::<usize>()
            + self.non_registry_dependencies.capacity() * (std::mem::size_of::<String>() + 32)
            + self
                .non_registry_dependencies
                .iter()
                .map(String::capacity)
                .sum::<usize>()
            + self.manifest_evidence.capacity()
                * std::mem::size_of::<crate::tsconfig::JsTsFileEvidence>()
            + self
                .manifest_evidence
                .iter()
                .map(|item| {
                    brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&item.file)
                })
                .sum::<usize>()
            + self.entries.capacity()
                * (std::mem::size_of::<(String, Vec<(PathBuf, PackageTargetKind, ModulePathOrigin)>)>(
                ) + 32)
            + self
                .entries
                .iter()
                .map(|(name, paths)| {
                    name.capacity() * 2
                        + 64
                        + paths.capacity()
                            * std::mem::size_of::<(PathBuf, PackageTargetKind, ModulePathOrigin)>()
                        + paths
                            .iter()
                            .map(|(p, _, _)| p.capacity() * 2 + 64)
                            .sum::<usize>()
                })
                .sum::<usize>()
    }

    /// Read every workspace `package.json` in `files` and index its package scope.
    ///
    /// `files` is the analyzer's own workspace listing, so the index inherits
    /// its ignore rules and never walks the tree itself. A committed
    /// `node_modules` tree is excluded explicitly: an installed dependency is
    /// an external package that happens to be checked in, not a member of the
    /// workspace, and admitting it would resolve external imports into vendored
    /// copies.
    pub(crate) fn build_with_reads(
        project: &dyn Project,
        files: &BTreeSet<ProjectFile>,
        reads: &mut HashSet<PathBuf>,
    ) -> Self {
        let root = project.root();
        let mut entries: HashMap<String, Vec<(PathBuf, PackageTargetKind, ModulePathOrigin)>> =
            HashMap::default();
        let mut scopes = Vec::new();
        let mut named_scopes: HashMap<String, Option<usize>> = HashMap::default();
        let mut scope_dirs: HashMap<PathBuf, usize> = HashMap::default();
        let mut non_registry_dependencies = HashSet::default();
        let mut dependency_complete = true;
        let mut manifest_evidence = Vec::new();
        let mut manifest_states = HashMap::default();
        let mut unreadable = Vec::new();
        let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"js-ts-workspace-packages-v2",
        );
        hash.value(b"complete");

        for file in files {
            let rel = file.rel_path();
            if rel.file_name() != Some(std::ffi::OsStr::new("package.json")) {
                continue;
            }
            if rel
                .components()
                .any(|component| component.as_os_str() == "node_modules")
            {
                continue;
            }
            let Some(package_dir) = rel.parent() else {
                continue;
            };
            let path = root.join(rel).normalize();
            reads.insert(path);
            let (manifest, state) = read_manifest_snapshot(project, file);
            let manifest_state = if manifest.is_ok() {
                crate::tsconfig::ImportConfigState::Complete
            } else if matches!(state, crate::tsconfig::JsTsFileState::Present(_)) {
                crate::tsconfig::ImportConfigState::Malformed
            } else {
                crate::tsconfig::ImportConfigState::Unavailable
            };
            manifest_states.insert(rel.to_path_buf(), manifest_state);
            manifest_evidence.push(crate::tsconfig::JsTsFileEvidence {
                file: file.clone(),
                state,
            });
            let manifest = match manifest {
                Ok(manifest) => manifest,
                Err(()) => {
                    unreadable
                        .push(brokk_bifrost_core::path_utils::workspace_relative_slash_path(rel));
                    hash.field(
                        "manifest-failure-kind",
                        match manifest_state {
                            crate::tsconfig::ImportConfigState::Malformed => b"malformed",
                            crate::tsconfig::ImportConfigState::Unavailable => b"unavailable",
                            crate::tsconfig::ImportConfigState::Complete => unreachable!(),
                        },
                    );
                    hash.field(
                        "unusable-manifest",
                        brokk_bifrost_core::path_utils::workspace_relative_slash_path(rel)
                            .as_bytes(),
                    );
                    continue;
                }
            };
            for section in [
                "dependencies",
                "devDependencies",
                "peerDependencies",
                "optionalDependencies",
            ] {
                if let Some(dependencies) = manifest.get(section) {
                    if let Some(dependencies) = dependencies.as_object() {
                        for (name, specifier) in dependencies {
                            if !specifier.as_str().is_some_and(is_plain_registry_specifier) {
                                non_registry_dependencies.insert(name.clone());
                            }
                        }
                    } else {
                        dependency_complete = false;
                    }
                }
            }
            let name = manifest
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .map(str::to_owned);
            if let Some(name) = &name {
                named_scopes
                    .entry(name.clone())
                    .and_modify(|owner| *owner = None)
                    .or_insert(Some(scopes.len()));
            }
            // One listed `package.json` per directory, so the key is unique.
            assert!(
                scope_dirs
                    .insert(package_dir.to_path_buf(), scopes.len())
                    .is_none(),
                "duplicate package scope directory {package_dir:?}"
            );
            scopes.push(PackageScope {
                dir: package_dir.to_path_buf(),
                name: name.clone(),
                exports: manifest
                    .get("exports")
                    .map(|value| parse_map(Some(value), true)),
                root_fallback_groups: root_fallback_groups(&manifest, root, package_dir),
                imports: parse_map(manifest.get("imports"), false),
            });
            let Some(name) = name else {
                continue;
            };
            let bases = entries.entry(name).or_default();
            for (target, kind) in entry_targets_with_kinds(&manifest) {
                // A target is written relative to the package directory. Anything
                // that leaves the workspace is unindexable, and refusing it also
                // keeps a hostile `"main": "../../../etc/passwd"` out of the
                // candidate set.
                let origin = if !target.is_empty()
                    && !target.contains('*')
                    && !Path::new(&target).is_absolute()
                    && brokk_bifrost_core::analyzer_owned_paths::normalize_relative(
                        &package_dir.join(&target).normalize(),
                    )
                    .is_some()
                    && (kind != PackageTargetKind::ExactMap || target.starts_with("./"))
                {
                    ModulePathOrigin::ConfigLiteral
                } else {
                    ModulePathOrigin::Listing
                };
                let absolute = root.join(package_dir).join(target).normalize();
                let Ok(relative) = absolute.strip_prefix(root) else {
                    continue;
                };
                let relative = relative.to_path_buf();
                if let Some((_, _, existing_origin)) =
                    bases.iter_mut().find(|(path, _, _)| path == &relative)
                {
                    if *existing_origin == ModulePathOrigin::Listing
                        && origin == ModulePathOrigin::ConfigLiteral
                    {
                        *existing_origin = ModulePathOrigin::ConfigLiteral;
                    }
                } else {
                    bases.push((relative, kind, origin));
                }
            }
        }
        let mut names = entries.keys().collect::<Vec<_>>();
        names.sort();
        for name in names {
            hash.field("name", name.as_bytes());
            hash.sequence(
                "entry-targets",
                &entries[name],
                |hash, (path, kind, origin)| {
                    hash.value(
                        brokk_bifrost_core::path_utils::workspace_relative_slash_path(path)
                            .as_bytes(),
                    );
                    hash.value(match origin {
                        ModulePathOrigin::Listing => b"listing",
                        ModulePathOrigin::ConfigLiteral => b"literal",
                    });
                    hash.value(match kind {
                        PackageTargetKind::ExactMap => b"exact",
                        PackageTargetKind::LegacyEntry => b"legacy",
                    });
                },
            );
        }
        for scope in &scopes {
            let PackageScope {
                dir,
                name,
                exports,
                root_fallback_groups,
                imports,
            } = scope;
            hash.field(
                "scope",
                brokk_bifrost_core::path_utils::workspace_relative_slash_path(dir).as_bytes(),
            );
            hash.field("scope-name", name.as_deref().unwrap_or("").as_bytes());
            hash.field(
                "exports-present",
                if exports.is_some() { b"yes" } else { b"no" },
            );
            if !root_fallback_groups.is_empty() {
                hash.sequence(
                    "root-fallback-groups",
                    root_fallback_groups,
                    |hash, (path, array, position, selectable)| {
                        hash.value(
                            brokk_bifrost_core::path_utils::workspace_relative_slash_path(path)
                                .as_bytes(),
                        );
                        hash.value(&(*array as u64).to_le_bytes());
                        hash.value(&(*position as u64).to_le_bytes());
                        hash.value(&[u8::from(*selectable)]);
                    },
                );
            }
            for (label, map) in [("exports", exports.as_ref()), ("imports", Some(imports))] {
                if let Some(map) = map {
                    let mut keys: Vec<_> = map.keys().collect();
                    keys.sort();
                    for key in keys {
                        hash.field(label, key.as_bytes());
                        match &map[key] {
                            MapTarget::Blocked => hash.field("blocked", b""),
                            MapTarget::Targets(targets) => {
                                hash.sequence("targets", targets, |hash, target| {
                                    hash.value(target.as_bytes())
                                })
                            }
                        }
                    }
                }
            }
        }
        let mut answer = hash.finish();
        if !unreadable.is_empty() {
            let mut incomplete = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"js-ts-workspace-packages-incomplete-v2",
            );
            incomplete.field("complete-answer", &answer);
            incomplete.sequence("unreadable-manifests", &unreadable, |hash, path| {
                hash.value(path.as_bytes())
            });
            answer = incomplete.finish();
        }
        let complete = unreadable.is_empty();
        let declared_names = entries.keys().cloned().collect();
        entries.retain(|_, bases| !bases.is_empty());
        Self {
            entries,
            scopes,
            named_scopes,
            scope_dirs,
            root: root.to_path_buf(),
            declared_names,
            non_registry_dependencies,
            manifest_evidence,
            manifest_states,
            listing: Default::default(),
            dependency_complete,
            recorded_capture: Mutex::new(None),
            complete,
            answer,
        }
    }

    pub(crate) fn mark_incomplete(&mut self) {
        self.complete = false;
        self.answer = brokk_bifrost_core::analyzer::canonical_hash::hash_domain_bytes(
            b"js-ts-workspace-packages-incomplete-v2",
            &self.answer,
        );
    }

    /// None means an unreadable or malformed manifest prevents exclusion.
    pub fn declares_package(&self, name: &str) -> Option<bool> {
        self.complete.then(|| self.declared_names.contains(name))
    }

    pub(crate) fn has_non_registry_dependency(&self, name: &str) -> Option<bool> {
        (self.complete && self.dependency_complete)
            .then(|| self.non_registry_dependencies.contains(name))
    }

    pub fn answer(&self) -> [u8; 32] {
        let Self {
            entries: _,
            scopes: _,
            named_scopes: _,
            scope_dirs: _,
            root: _,
            declared_names: _,
            non_registry_dependencies: _,
            manifest_evidence: _,
            manifest_states: _,
            listing: _,
            dependency_complete: _,
            recorded_capture: _,
            complete: _,
            answer,
        } = self;
        *answer
    }

    /// Resolve workspace package bases from `source`. Subpaths with exports use
    /// only the map: blocked or missing keys have no bases and never use main.
    /// Without exports, a subpath probes `<pkgdir>/<sub>`. Duplicate package
    /// names fail closed for subpaths. Imports use the nearest scope, fail
    /// closed on an incomplete index, and allow one bare workspace lookup but
    /// no `#` chains.
    pub fn bases(&self, source: &ProjectFile, specifier: &str) -> Vec<PathBuf> {
        self.bases_with_kinds(source, specifier)
            .into_iter()
            .map(|(path, _, _)| path)
            .collect()
    }

    pub(crate) fn bases_with_kinds(
        &self,
        source: &ProjectFile,
        specifier: &str,
    ) -> Vec<(PathBuf, PackageTargetKind, ModulePathOrigin)> {
        if specifier.starts_with("node:") {
            return Vec::new();
        }
        if specifier.starts_with('#') {
            if !self.complete {
                return Vec::new();
            }
            // The nearest enclosing scope: walk the importer's ancestor
            // directories, deepest first.
            let Some(scope) = source
                .rel_path()
                .ancestors()
                .skip(1)
                .find_map(|dir| self.scope_dirs.get(dir))
                .map(|index| &self.scopes[*index])
            else {
                return Vec::new();
            };
            let Some((MapTarget::Targets(targets), matched)) = map_match(&scope.imports, specifier)
            else {
                return Vec::new();
            };
            if matched
                .as_deref()
                .is_some_and(|matched| !safe_capture(matched))
            {
                return Vec::new();
            }
            let mut bases = Vec::new();
            for target in targets {
                let origin =
                    if !target.is_empty() && !target.contains('*') && target.starts_with("./") {
                        ModulePathOrigin::ConfigLiteral
                    } else {
                        ModulePathOrigin::Listing
                    };
                let target = substitute_target(target, matched.as_deref());
                if target.starts_with("./") {
                    bases.extend(
                        self.relative_target(&scope.dir, &target)
                            .map(|path| (path, PackageTargetKind::ExactMap, origin)),
                    );
                } else if !target.starts_with('#')
                    && !target.starts_with('.')
                    && safe_segments(&target)
                {
                    // A builtin or a package outside the index may be the
                    // module this target selects, so no later fallback may
                    // stand in for it.
                    if crate::imports::node_builtin_module(&target).is_some() {
                        break;
                    }
                    let workspace = self.bare_bases_with_kinds(&target);
                    if workspace.is_empty() {
                        break;
                    }
                    bases.extend(workspace);
                }
            }
            return bases;
        }
        self.bare_bases_with_kinds(specifier)
    }

    pub(crate) fn is_earlier_fallback(
        &self,
        specifier: &str,
        earlier: &Path,
        later: &Path,
    ) -> bool {
        if specifier.starts_with('#') {
            return true;
        }
        let Some((name, _)) = crate::imports::npm_package_of_module_specifier(specifier) else {
            return false;
        };
        let Some(index) = self.named_scopes.get(name).and_then(|index| *index) else {
            return false;
        };
        let scope = &self.scopes[index];
        if specifier.len() != name.len() {
            return scope.exports.is_some();
        }
        // Alternatives compete only within one fallback array, so targets of
        // different conditions never order each other. Only an occurrence of
        // `later` the resolver may select can be preceded.
        let groups = &scope.root_fallback_groups;
        let later_positions = groups
            .iter()
            .filter(|(path, _, _, selectable)| *selectable && path == later)
            .map(|(_, array, position, _)| (*array, *position))
            .collect::<HashMap<_, _>>();
        !later_positions.is_empty()
            && groups.iter().any(|(path, array, position, _)| {
                path == earlier
                    && later_positions
                        .get(array)
                        .is_some_and(|later_position| position < later_position)
            })
    }

    fn relative_target(&self, dir: &Path, target: &str) -> Option<PathBuf> {
        let rest = target.strip_prefix("./")?;
        if Path::new(rest).is_absolute() || !safe_segments(rest) {
            return None;
        }
        let path = self.root.join(dir).join(rest).normalize();
        Some(path.strip_prefix(&self.root).ok()?.to_path_buf())
    }

    fn bare_bases_with_kinds(
        &self,
        specifier: &str,
    ) -> Vec<(PathBuf, PackageTargetKind, ModulePathOrigin)> {
        if specifier.starts_with("node:") {
            return Vec::new();
        }
        let Some((name, _)) = crate::imports::npm_package_of_module_specifier(specifier) else {
            return Vec::new();
        };
        debug_assert!(specifier.starts_with(name));
        let rest = &specifier[name.len()..];
        if rest.is_empty() {
            return self.entries.get(name).cloned().unwrap_or_default();
        }
        if crate::imports::node_builtin_module(specifier).is_some() {
            return Vec::new();
        }
        let Some(subpath) = rest.strip_prefix('/') else {
            return Vec::new();
        };
        if !safe_segments(subpath) {
            return Vec::new();
        }
        let request = format!(".{rest}");
        if !self.complete {
            return Vec::new();
        }
        let Some(Some(index)) = self.named_scopes.get(name) else {
            return Vec::new();
        };
        let scope = &self.scopes[*index];
        let Some(exports) = &scope.exports else {
            return self
                .relative_target(&scope.dir, &request)
                .map(|path| {
                    (
                        path,
                        PackageTargetKind::LegacyEntry,
                        ModulePathOrigin::Listing,
                    )
                })
                .into_iter()
                .collect();
        };
        let Some((MapTarget::Targets(targets), matched)) = map_match(exports, &request) else {
            return Vec::new();
        };
        if matched
            .as_deref()
            .is_some_and(|matched| !safe_capture(matched))
        {
            return Vec::new();
        }
        targets
            .iter()
            .filter_map(|target| {
                let origin =
                    if !target.is_empty() && !target.contains('*') && target.starts_with("./") {
                        ModulePathOrigin::ConfigLiteral
                    } else {
                        ModulePathOrigin::Listing
                    };
                self.relative_target(&scope.dir, &substitute_target(target, matched.as_deref()))
                    .map(|path| (path, PackageTargetKind::ExactMap, origin))
            })
            .collect()
    }
}

/// A manifest's package name and its entry targets, best first. `None` when the
/// file is unreadable, unparseable, oversized, or declares no usable name.
fn read_manifest_snapshot(
    project: &dyn Project,
    file: &ProjectFile,
) -> (Result<Value, ()>, crate::tsconfig::JsTsFileState) {
    let (snapshot, evidence) = crate::tsconfig::capture_config_snapshot(project, file);
    let manifest = snapshot.ok().flatten().ok_or(()).and_then(|snapshot| {
        decode_package_manifest(snapshot.source().as_bytes(), MAX_MANIFEST_BYTES).map_err(|_| ())
    });
    (manifest, evidence.state)
}

#[cfg(test)]
fn read_manifest(project: &dyn Project, file: &ProjectFile) -> Option<(String, Vec<String>)> {
    let manifest = read_manifest_snapshot(project, file).0.ok()?;
    let name = manifest
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())?;
    Some((name.to_owned(), entry_targets(&manifest)))
}

/// Registry ranges use the maintained npm semver parser. A tag is restricted
/// to a plain ASCII name; source paths, aliases, URLs and tarballs fail closed.
fn is_plain_registry_specifier(specifier: &str) -> bool {
    if crate::npm_version::NpmVersionRange::parse(specifier).is_ok() {
        return true;
    }
    !specifier.is_empty()
        && specifier.as_bytes()[0].is_ascii_alphanumeric()
        && specifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && !specifier.ends_with(".tgz")
        && !specifier.contains(".tar")
}

/// Decode caller-supplied manifest bytes without accessing the installed tree.
/// Snapshot-aware evidence preparation shares this decoder with workspace
/// entry resolution. Exact ranges and duplicate-key checks belong to the
/// maintained configuration parser at the preparation boundary.
pub fn decode_package_manifest(bytes: &[u8], max_bytes: u64) -> Result<Value, String> {
    if bytes.len() as u64 > max_bytes {
        return Err(format!("package.json exceeds configured limit {max_bytes}"));
    }
    let manifest: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if !manifest.is_object() {
        return Err("package.json must contain an object".to_owned());
    }
    Ok(manifest)
}

/// Enumerate literal workspace targets named by an already decoded manifest.
pub fn literal_manifest_targets(manifest: &Value, package_dir: &Path) -> Vec<PathBuf> {
    let mut values = Vec::new();
    for key in ["main", "module", "types", "typings", "exports", "imports"] {
        if let Some(value) = manifest.get(key) {
            values.push((value, matches!(key, "exports" | "imports")));
        }
    }
    let mut targets = std::collections::BTreeSet::new();
    while let Some((value, must_be_relative)) = values.pop() {
        match value {
            Value::String(target)
                if !target.is_empty()
                    && !target.contains('*')
                    && (!must_be_relative || target.starts_with("./")) =>
            {
                let path = package_dir.join(target).normalize();
                if let Some(path) =
                    brokk_bifrost_core::analyzer_owned_paths::normalize_relative(&path)
                {
                    targets.insert(path);
                }
            }
            Value::Array(items) => {
                values.extend(items.iter().map(|value| (value, must_be_relative)))
            }
            Value::Object(items) => {
                values.extend(items.values().map(|value| (value, must_be_relative)))
            }
            _ => {}
        }
    }
    targets.into_iter().collect()
}

/// Listed paths under wildcard targets can change package-map resolution.
pub fn manifest_wildcard_prefixes(manifest: &Value, package_dir: &Path) -> Vec<PathBuf> {
    let mut values = Vec::new();
    values.extend(
        ["exports", "imports"]
            .into_iter()
            .filter_map(|key| manifest.get(key)),
    );
    let mut prefixes = std::collections::BTreeSet::new();
    while let Some(value) = values.pop() {
        match value {
            Value::String(target) if target.starts_with("./") => {
                if let Some((prefix, _)) = target.split_once('*') {
                    let path = package_dir.join(prefix).normalize();
                    if let Some(path) =
                        brokk_bifrost_core::analyzer_owned_paths::normalize_relative(&path)
                    {
                        prefixes.insert(path);
                    }
                }
            }
            Value::Array(items) => values.extend(items),
            Value::Object(items) => values.extend(items.values()),
            _ => {}
        }
    }
    prefixes.into_iter().collect()
}

/// The ordered fallback arrays of the root `exports` value, including arrays
/// nested under conditions or inside other arrays. Each array has its own
/// index, so a target only precedes targets of later items in the same array.
/// Every occurrence of a path can precede, but only the occurrence that
/// `entry_targets` keeps for the path is selectable: the others are dropped
/// there and never decide which file the package root names.
fn root_fallback_groups(
    manifest: &Value,
    root: &Path,
    dir: &Path,
) -> Vec<(PathBuf, usize, usize, bool)> {
    let mut groups = Vec::new();
    let mut retained = HashSet::default();
    for (_, target, arrays) in root_entry_leaves(manifest) {
        if target.is_empty() {
            continue;
        }
        let absolute = root.join(dir).join(target).normalize();
        let Ok(path) = absolute.strip_prefix(root) else {
            continue;
        };
        let selectable = retained.insert(path.to_path_buf());
        for (array, position) in arrays {
            groups.push((path.to_path_buf(), array, position, selectable));
        }
    }
    groups
}

/// The entry targets a manifest offers for the package root, ordered so the
/// ones that can name workspace source are tried first.
#[cfg(test)]
fn entry_targets(manifest: &Value) -> Vec<String> {
    entry_targets_with_kinds(manifest)
        .into_iter()
        .map(|(target, _)| target)
        .collect()
}

/// `(rank, target, enclosing (array, position) chain)`.
type RootEntryLeaf = (EntryRank, String, Vec<(usize, usize)>);

/// The package root's entry targets in selection order: the `exports` leaves,
/// then `main` and `module`, stably sorted by rank. Each leaf carries the
/// fallback arrays that enclose it, as `collect_condition_targets` reports them.
fn root_entry_leaves(manifest: &Value) -> Vec<RootEntryLeaf> {
    let mut leaves = Vec::new();
    if let Some(root_export) = manifest.get("exports").and_then(exports_root_value) {
        // The seed is the best `exports` rank, so every target's rank is decided
        // by the conditions actually on its path and nothing else.
        collect_condition_targets(
            root_export,
            EntryRank::ExportsUnconditioned,
            0,
            &mut ArrayChain::default(),
            &mut |rank, target, arrays| leaves.push((rank, target.to_owned(), arrays.to_vec())),
        );
    }
    for (field, rank) in [("main", EntryRank::Main), ("module", EntryRank::Module)] {
        if let Some(target) = manifest.get(field).and_then(Value::as_str) {
            leaves.push((rank, target.to_string(), Vec::new()));
        }
    }
    leaves.sort_by_key(|(rank, _, _)| *rank);
    leaves
}

fn entry_targets_with_kinds(manifest: &Value) -> Vec<(String, PackageTargetKind)> {
    let leaves = root_entry_leaves(manifest);
    let mut targets = Vec::with_capacity(leaves.len());
    for (rank, target, _) in leaves {
        let kind = if matches!(rank, EntryRank::Main | EntryRank::Module) {
            PackageTargetKind::LegacyEntry
        } else {
            PackageTargetKind::ExactMap
        };
        if !target.is_empty() && !targets.iter().any(|(prior, _)| prior == &target) {
            targets.push((target, kind));
        }
    }
    targets
}

/// The `exports` value that describes the package root (`"."`).
///
/// `exports` is either a target, a conditions map, or a subpath map. A map is a
/// subpath map exactly when its keys are subpaths (`"."`, `"./sub"`), which is
/// the distinction Node itself draws; otherwise the map conditions the root
/// entry directly.
fn exports_root_value(exports: &Value) -> Option<&Value> {
    match exports {
        Value::String(_) | Value::Array(_) => Some(exports),
        Value::Object(map) => {
            if map.keys().any(|key| key.starts_with('.')) {
                map.get(".")
            } else {
                Some(exports)
            }
        }
        _ => None,
    }
}

/// The fallback arrays enclosing the value being flattened: `open` holds the
/// `(array, position)` of each enclosing array of two or more items, outermost
/// first, and `next` numbers arrays in visiting order.
#[derive(Default)]
struct ArrayChain {
    next: usize,
    open: Vec<(usize, usize)>,
}

/// Flatten one `exports` entry into ranked targets, visited in order. A string
/// is a target, an array is an ordered fallback list, and an object conditions
/// its values; nested conditions carry the strictest (highest) rank on their
/// path, so `{"import": {"types": ...}}` is ranked as a declaration file rather
/// than as a runtime entry. `visit` also receives the enclosing fallback arrays.
fn collect_condition_targets(
    value: &Value,
    rank: EntryRank,
    depth: u8,
    arrays: &mut ArrayChain,
    visit: &mut impl FnMut(EntryRank, &str, &[(usize, usize)]),
) {
    if depth > MAX_CONDITION_DEPTH {
        return;
    }
    match value {
        Value::String(target) => visit(rank, target, &arrays.open),
        Value::Array(items) => {
            let array = (items.len() >= 2).then(|| {
                arrays.next += 1;
                arrays.next - 1
            });
            for (position, item) in items.iter().enumerate() {
                if let Some(array) = array {
                    arrays.open.push((array, position));
                }
                collect_condition_targets(item, rank, depth + 1, arrays, visit);
                if array.is_some() {
                    arrays.open.pop();
                }
            }
        }
        Value::Object(map) => {
            for (key, nested) in map {
                // A subpath key inside a conditions map is not a condition; the
                // package root's entry never lives under one.
                if key.starts_with('.') {
                    continue;
                }
                collect_condition_targets(
                    nested,
                    rank.max(condition_rank(key)),
                    depth + 1,
                    arrays,
                    visit,
                );
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::path::Path;

    fn read_test_manifest(path: &Path) -> Option<(String, Vec<String>)> {
        let root = path.parent().unwrap();
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(root).unwrap();
        read_manifest(
            &project,
            &ProjectFile::new(project.root(), path.file_name().unwrap()),
        )
    }

    fn targets(manifest: &str) -> Vec<String> {
        entry_targets(&serde_json::from_str(manifest).unwrap())
    }

    #[test]
    fn fallback_groups_do_not_mix_conditional_or_legacy_entries() {
        let dir = Path::new("pkg");
        for text in [
            r#"{"exports":{".":[{"default":"./index.js","types":"./index.d.ts"}]}}"#,
            r#"{"exports":{".":[]},"main":"./index.js","module":"./index.mjs"}"#,
        ] {
            assert!(
                root_fallback_groups(
                    &serde_json::from_str(text).unwrap(),
                    Path::new("/workspace"),
                    dir
                )
                .is_empty()
            );
        }
        let manifest =
            serde_json::from_str(r#"{"exports":{".":["./first.mjs","./fallback.ts"]}}"#).unwrap();
        assert_eq!(
            root_fallback_groups(&manifest, Path::new("/workspace"), dir),
            vec![
                (dir.join("first.mjs"), 0, 0, true),
                (dir.join("fallback.ts"), 0, 1, true)
            ]
        );
        let escaped =
            serde_json::from_str(r#"{"exports":{".":["","../../outside.ts","./inside.ts"]}}"#)
                .unwrap();
        assert_eq!(
            root_fallback_groups(&escaped, Path::new("/workspace"), dir),
            vec![(dir.join("inside.ts"), 0, 2, true)]
        );
    }

    #[test]
    fn malformed_and_unavailable_manifests_have_distinct_answers() {
        use brokk_bifrost_core::analyzer::{
            Language,
            project::{FilesystemProject, Project, ProjectSourceSnapshot},
        };
        use std::io;
        struct Unreadable(FilesystemProject);
        impl Project for Unreadable {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn read_source_snapshot_limited(
                &self,
                _: &ProjectFile,
                _: usize,
            ) -> io::Result<Option<ProjectSourceSnapshot>> {
                Err(io::Error::other("unavailable"))
            }
        }
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("package.json"), "{").unwrap();
        let disk = FilesystemProject::new(temp.path()).unwrap();
        let files = BTreeSet::from([ProjectFile::new(disk.root(), "package.json")]);
        let malformed =
            WorkspacePackageIndex::build_with_reads(&disk, &files, &mut HashSet::default());
        let unavailable = WorkspacePackageIndex::build_with_reads(
            &Unreadable(disk),
            &files,
            &mut HashSet::default(),
        );
        assert_ne!(malformed.answer(), unavailable.answer());
    }

    #[test]
    #[hardwon("#17730: incomplete package inventory could reuse a complete absence receipt")]
    fn inventory_digest_preserves_complete_base_and_distinguishes_unreadable_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        std::fs::write(&manifest, r#"{"private":true}"#).unwrap();
        let project =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(dir.path()).unwrap();
        let files = BTreeSet::from([ProjectFile::new(project.root(), "package.json")]);
        let complete =
            WorkspacePackageIndex::build_with_reads(&project, &files, &mut HashSet::default());
        assert_eq!(
            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&complete.answer()),
            "674e2d8dd65c34721d9ce91af373431868fb50f947d398c7b1b5aaaed2934441"
        );
        assert_eq!(complete.declares_package("express"), Some(false));
        std::fs::write(
            &manifest,
            r#"{"private":true,"dependencies":{"express":"npm:other@1.0.0"}}"#,
        )
        .unwrap();
        let alias =
            WorkspacePackageIndex::build_with_reads(&project, &files, &mut HashSet::default());
        assert_eq!(alias.answer(), complete.answer());
        assert_eq!(alias.has_non_registry_dependency("express"), Some(true));
        std::fs::write(&manifest, "{").unwrap();
        let incomplete =
            WorkspacePackageIndex::build_with_reads(&project, &files, &mut HashSet::default());
        assert_eq!(incomplete.declares_package("express"), None);
        assert_ne!(complete.answer(), incomplete.answer());
    }

    #[test]
    fn package_map_rejects_empty_patterns_and_invalid_import_keys() {
        let value = serde_json::json!({"#": "./a", "#/x": "./b", "#x/*": "./*.ts"});
        let map = parse_map(Some(&value), false);
        assert!(map_match(&map, "#").is_none());
        assert!(map_match(&map, "#/x").is_none());
        assert!(map_match(&map, "#x/").is_none());
        assert_eq!(map_match(&map, "#x/a").unwrap().1.as_deref(), Some("a"));
        let folder =
            serde_json::json!({"./private/": null, "./*": "./src/*.ts", "./lib/": "./src/lib/"});
        let folder = parse_map(Some(&folder), true);
        assert!(matches!(
            map_match(&folder, "./private/secret"),
            Some((MapTarget::Blocked, _))
        ));
        assert!(matches!(
            map_match(&folder, "./lib/x"),
            Some((MapTarget::Blocked, _))
        ));
        assert!(matches!(
            map_match(&folder, "./other"),
            Some((MapTarget::Targets(_), _))
        ));
        let mixed = serde_json::json!({"default": "./index.ts", "./feature": "./feature.ts"});
        assert!(parse_map(Some(&mixed), true).is_empty());

        let conditional =
            serde_json::json!({"./conditional": {"node": null, "default": "./ok.ts"}});
        let exports = parse_map(Some(&conditional), true);
        assert!(matches!(
            exports.get("./conditional"),
            Some(MapTarget::Blocked)
        ));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r##"{"name":"fs","main":"./root.ts","exports":{"./promises":"./p.ts","./private":"./private.ts","./literal":"./literal*.ts","./feature*":"./src/feature*"},"imports":{"#builtin":"node:fs/promises","#bare-builtin":"fs/promises","#root-builtin":"fs","#external-first":["external-dep","./fallback.ts"],"#builtin-first":["fs","./fallback.ts"],"#bad":".//escape.ts","#literal":"./import*.ts"}}"##).unwrap();
        let project =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(dir.path()).unwrap();
        for (package_dir, manifest) in [
            ("legacy", r#"{"name":"legacy","main":"./root.ts"}"#),
            (
                "dup1",
                r#"{"name":"dup","main":"./root.ts","exports":{"./x":"./x.ts"}}"#,
            ),
            (
                "dup2",
                r#"{"name":"dup","main":"./root.ts","exports":{"./x":"./x.ts"}}"#,
            ),
        ] {
            std::fs::create_dir(dir.path().join(package_dir)).unwrap();
            std::fs::write(dir.path().join(package_dir).join("package.json"), manifest).unwrap();
        }
        let files = [
            "package.json",
            "legacy/package.json",
            "dup1/package.json",
            "dup2/package.json",
        ]
        .into_iter()
        .map(|path| ProjectFile::new(project.root(), path))
        .collect();
        let mut index =
            WorkspacePackageIndex::build_with_reads(&project, &files, &mut HashSet::default());
        let source = ProjectFile::new(project.root(), "app.ts");
        assert!(!index.bases(&source, "fs").is_empty());
        assert!(index.bases(&source, "fs/promises").is_empty());
        assert!(!index.bases(&source, "fs/private").is_empty());
        assert!(index.bases(&source, "fs//private").is_empty());
        assert!(index.bases(&source, "fs/").is_empty());
        assert!(!index.bases(&source, "legacy/x").is_empty());
        assert!(index.bases(&source, "legacy//x").is_empty());
        assert!(index.bases(&source, "legacy/").is_empty());
        assert_eq!(
            index.bases(&source, "fs/literal"),
            [PathBuf::from("literal*.ts")]
        );
        assert_eq!(
            index.bases(&source, "#literal"),
            [PathBuf::from("import*.ts")]
        );
        assert!(!index.bases(&source, "dup").is_empty());
        assert!(index.bases(&source, "dup/x").is_empty());
        assert!(index.bases(&source, "node:fs").is_empty());
        assert!(index.bases(&source, "node:fs/promises").is_empty());
        assert!(index.bases(&source, "#builtin").is_empty());
        assert!(index.bases(&source, "#bare-builtin").is_empty());
        assert!(index.bases(&source, "#root-builtin").is_empty());
        assert!(index.bases(&source, "#external-first").is_empty());
        assert!(index.bases(&source, "#builtin-first").is_empty());
        assert_eq!(
            index.bases(&source, "fs/feature/tools"),
            [PathBuf::from("src/feature/tools")]
        );
        assert!(index.bases(&source, "#bad").is_empty());
        assert!(
            index
                .relative_target(Path::new("pkg"), ".//escape.ts")
                .is_none()
        );
        index.mark_incomplete();
        assert!(index.bases(&source, "fs/private").is_empty());
        assert!(!index.bases(&source, "fs").is_empty());
    }

    #[test]
    fn package_map_and_scope_changes_invalidate_answer() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = root.join("package.json");
        std::fs::write(
            &path,
            r##"{"name":"pkg","exports":{"./x":"./x.ts"},"imports":{"#x":"./x.ts"}}"##,
        )
        .unwrap();
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(root).unwrap();
        let mut files = BTreeSet::from([ProjectFile::new(project.root(), "package.json")]);
        let build = |files: &BTreeSet<ProjectFile>| {
            WorkspacePackageIndex::build_with_reads(&project, files, &mut HashSet::default())
                .answer()
        };
        let first = build(&files);
        std::fs::write(
            &path,
            r##"{"name":"pkg","exports":{"./x":"./y.ts"},"imports":{"#x":"./x.ts"}}"##,
        )
        .unwrap();
        let second = build(&files);
        assert_ne!(first, second);
        std::fs::write(
            &path,
            r##"{"name":"pkg","exports":{"./x":"./y.ts"},"imports":{"#x":"./z.ts"}}"##,
        )
        .unwrap();
        let third = build(&files);
        assert_ne!(second, third);
        std::fs::create_dir(root.join("nested")).unwrap();
        std::fs::write(root.join("nested/package.json"), "{}").unwrap();
        files.insert(ProjectFile::new(project.root(), "nested/package.json"));
        assert_ne!(third, build(&files));
    }

    #[test]
    #[hardwon(
        "#21621: absolute package entries are listing paths and duplicate literal entries upgrade authority"
    )]
    fn package_entry_origin_matches_literal_target_admission() {
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        let root_dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(root_dir.path()).unwrap();
        let absolute = root.join("x.ts");
        let path = root.join("package.json");
        std::fs::write(root.join("app.ts"), "export const app = 1;").unwrap();
        std::fs::write(&absolute, "export const x = 1;").unwrap();
        let check = |module: Option<&str>, expected| {
            let mut manifest = serde_json::json!({"name":"pkg", "main":absolute});
            if let Some(module) = module {
                manifest["module"] = serde_json::json!(module);
            }
            std::fs::write(&path, manifest.to_string()).unwrap();
            let project = FilesystemProject::new(&root).unwrap();
            let files = project.all_files().unwrap();
            let index =
                WorkspacePackageIndex::build_with_reads(&project, &files, &mut HashSet::default());
            let entries =
                index.bases_with_kinds(&ProjectFile::new(project.root(), "app.ts"), "pkg");
            assert_eq!(entries.len(), 1, "{entries:?}");
            assert_eq!(entries[0].0, Path::new("x.ts"));
            assert_eq!(entries[0].2, expected);
        };
        check(None, ModulePathOrigin::Listing);
        check(Some("./x.ts"), ModulePathOrigin::ConfigLiteral);
    }

    #[test]
    fn entry_provenance_changes_the_workspace_package_answer() {
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        let root = tempfile::tempdir().unwrap();
        let mut answers = Vec::new();
        for manifest in [
            r#"{"name":"pkg","main":"./widget.prod"}"#,
            r#"{"name":"pkg","exports":"./widget.prod"}"#,
        ] {
            std::fs::write(root.path().join("package.json"), manifest).unwrap();
            let project = FilesystemProject::new(root.path()).unwrap();
            let files = project.all_files().unwrap();
            let index =
                WorkspacePackageIndex::build_with_reads(&project, &files, &mut HashSet::default());
            answers.push(index.answer());
        }
        assert_ne!(answers[0], answers[1]);
    }

    #[test]
    #[hardwon("#2169: workspace package exports did not outrank published runtime entries")]
    fn custom_condition_outranks_published_runtime_and_type_conditions() {
        // The TanStack shape: only the custom condition names workspace source.
        assert_eq!(
            targets(
                r#"{
                  "name": "@tanstack/react-query",
                  "types": "build/legacy/index.d.ts",
                  "main": "build/legacy/index.cjs",
                  "module": "build/legacy/index.js",
                  "exports": {
                    ".": {
                      "@tanstack/custom-condition": "./src/index.ts",
                      "import": {
                        "types": "./build/modern/index.d.ts",
                        "default": "./build/modern/index.js"
                      }
                    },
                    "./package.json": "./package.json"
                  }
                }"#
            ),
            vec![
                "./src/index.ts",
                "./build/modern/index.js",
                "./build/modern/index.d.ts",
                "build/legacy/index.cjs",
                "build/legacy/index.js",
            ]
        );
    }

    #[test]
    #[hardwon("#2169: explicit source conditions lost to custom export conditions")]
    fn explicit_source_condition_outranks_a_custom_one() {
        assert_eq!(
            targets(
                r#"{
                  "name": "pkg",
                  "exports": {
                    "vendor-condition": "./vendor/index.ts",
                    "source": "./src/index.ts",
                    "default": "./dist/index.js"
                  }
                }"#
            ),
            vec!["./src/index.ts", "./vendor/index.ts", "./dist/index.js"]
        );
    }

    #[test]
    #[hardwon("#2169: root condition maps were mistaken for subpath maps")]
    fn a_conditions_map_without_subpath_keys_conditions_the_root_entry() {
        // The "sugar" form: `exports` is the root entry's condition map.
        assert_eq!(
            targets(r#"{"name": "pkg", "exports": {"import": "./dist/index.js"}}"#),
            vec!["./dist/index.js"]
        );
    }

    #[test]
    #[hardwon("#2169: subpath-only exports hid legacy workspace package entries")]
    fn a_subpath_map_without_a_root_entry_offers_only_the_legacy_fields() {
        assert_eq!(
            targets(r#"{"name": "pkg", "main": "index.js", "exports": {"./sub": "./sub.js"}}"#),
            vec!["index.js"]
        );
    }

    #[test]
    #[hardwon("#2169: package fallback entries lost their declared order")]
    fn a_fallback_array_keeps_its_written_order() {
        assert_eq!(
            targets(r#"{"name": "pkg", "exports": {".": ["./a.js", "./b.js"]}}"#),
            vec!["./a.js", "./b.js"]
        );
    }

    #[test]
    #[hardwon("#2169: nameless package manifests entered workspace resolution")]
    fn a_manifest_without_a_name_is_not_a_workspace_package() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        std::fs::write(&manifest, r#"{"private": true, "main": "index.js"}"#).unwrap();
        assert!(read_test_manifest(&manifest).is_none());
    }
    #[test]
    fn manifest_reader_and_decoder_obey_inclusive_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        let json = r#"{"name":"boundary","main":"index.js"}"#;
        for length in [
            MAX_MANIFEST_BYTES - 1,
            MAX_MANIFEST_BYTES,
            MAX_MANIFEST_BYTES + 1,
        ] {
            let text = format!("{json}{}", " ".repeat(length as usize - json.len()));
            std::fs::write(&path, &text).unwrap();
            let expected = length <= MAX_MANIFEST_BYTES;
            assert_eq!(
                decode_package_manifest(text.as_bytes(), MAX_MANIFEST_BYTES).is_ok(),
                expected,
                "decoder {length}"
            );
            assert_eq!(
                read_test_manifest(&path).is_some(),
                expected,
                "reader {length}"
            );
        }
    }

    #[test]
    fn condition_depth_and_source_priority_cross_manifest_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        for depth in [7, 8, 9] {
            let mut export = serde_json::json!("./deep.ts");
            for _ in 0..depth {
                export = serde_json::json!({"default":export});
            }
            let manifest =
                serde_json::json!({"name":"boundary","exports":export,"main":"./fallback.js"});
            std::fs::write(&path, manifest.to_string()).unwrap();
            let (_, targets) = read_test_manifest(&path).unwrap();
            assert_eq!(
                targets,
                if depth <= 8 {
                    vec!["./deep.ts", "./fallback.js"]
                } else {
                    vec!["./fallback.js"]
                }
            );
        }
        std::fs::write(
            &path,
            r#"{"name":"boundary","exports":{"types":"./index.d.ts","import":"./index.js"}}"#,
        )
        .unwrap();
        assert_eq!(
            read_test_manifest(&path).unwrap().1,
            ["./index.js", "./index.d.ts"]
        );
    }
}
