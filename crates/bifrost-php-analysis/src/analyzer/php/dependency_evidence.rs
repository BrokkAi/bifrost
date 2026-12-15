//! Files-only Composer and PHP runtime evidence projected into the shared
//! #2442 contract (#9328).
//!
//! A Composer project is a directory holding a `composer.json` or a
//! `composer.lock`, outside any `vendor` directory. Every row of a project
//! names its BuildProject in `declared_by`:
//! - each `composer.json` `require`, `require-dev`, `replace`, `provide` and
//!   `conflict` link is a `declared` `composer` row whose requirement is the
//!   authored constraint, `composer.link` naming the section;
//! - each `composer.lock` `packages` and `packages-dev` entry is a `locked`
//!   row with the version exactly as Composer wrote it (`v1.2.2`,
//!   `dev-main`), its VCS source and dist identities, root aliases and branch
//!   aliases as conditions, and the replace and provide links of a locked
//!   package as `declared` rows naming it in `composer.replaced_by`;
//! - the PHP runtime and the other platform packages (`ext-*`, `lib-*`,
//!   `composer-*-api`) are the `php-toolchain` ecosystem: a platform
//!   requirement is a `constraint`, an exact `config.platform` or
//!   `.php-version` pin is `locked`, and a project with no PHP runtime
//!   evidence has a `php.runtime_evidence=none` constraint. None of these is
//!   the runtime that executes, which `php.runtime_override=unobserved` says.
//!
//! A manifest without a lock, a lock without a manifest, and a file that does
//! not parse are gaps, so a missing lock is never a complete empty answer
//! (#8357).

use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_core::path_utils::normalize_relative_path_from;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};

use brokk_bifrost_analysis::analyzer::configuration::{
    DocumentRouteStep, DocumentSpans, decode_json_document,
};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    DependencyCondition, DependencyEvidence, DependencyEvidenceGap, DependencyEvidenceGapKind,
    DependencyEvidenceKind, DependencyFileEvidence, DependencyFileEvidenceLimits,
};
use brokk_bifrost_analysis::analyzer::topology::{
    DependencyScope, TopologyBuildSystem, TopologyCompleteness, TopologyEntity,
    TopologyEntityAttributes, TopologyEntityKind, TopologyProvenance, TopologyProvenanceKind,
};
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot;
use brokk_bifrost_core::path_utils::workspace_relative_slash_path;
use serde_json::Value;

pub use brokk_bifrost_php::version::{
    COMPOSER_ECOSYSTEM, ComposerVersion, ComposerVersionRange, PHP_TOOLCHAIN_ECOSYSTEM,
};

const MANIFEST: &str = "composer.json";
const LOCKFILE: &str = "composer.lock";
const RUNTIME_FILE: &str = ".php-version";
/// Manifest link sections in authored order, with the scope each implies.
const LINKS: [(&str, DependencyScope); 5] = [
    ("require", DependencyScope::Runtime),
    ("require-dev", DependencyScope::Test),
    ("replace", DependencyScope::Unknown),
    ("provide", DependencyScope::Unknown),
    ("conflict", DependencyScope::Unknown),
];

pub(super) fn in_vendor(path: &Path) -> bool {
    path.components()
        .any(|part| part == Component::Normal("vendor".as_ref()))
}

pub(super) struct ComposerLayout {
    pub(super) projects: HashSet<PathBuf>,
    pub(super) vendor_roots: HashSet<PathBuf>,
}

/// The first manifest, in path order, whose layout cannot be decided. The
/// `vendor_roots` of the active projects decided anyway stay proven.
pub(super) struct ComposerLayoutError {
    path: PathBuf,
    kind: DependencyEvidenceGapKind,
    pub(super) vendor_roots: HashSet<PathBuf>,
}

fn vendor_root(
    directory: &Path,
    source: Option<&str>,
) -> Result<PathBuf, DependencyEvidenceGapKind> {
    let source = source.ok_or(DependencyEvidenceGapKind::Missing)?;
    // The same decoder as the evidence producer, so a manifest it rejects
    // (invalid JSON, duplicate keys) never decides an exclusion.
    let (value, _) = decode_json_document(Path::new(MANIFEST), source)
        .map_err(|_| DependencyEvidenceGapKind::Malformed)?;
    let object = value
        .as_object()
        .ok_or(DependencyEvidenceGapKind::Malformed)?;
    let vendor = match object.get("config") {
        None => "vendor",
        Some(config) => match config
            .as_object()
            .ok_or(DependencyEvidenceGapKind::Malformed)?
            .get("vendor-dir")
        {
            None => "vendor",
            Some(value) => value.as_str().ok_or(DependencyEvidenceGapKind::Malformed)?,
        },
    };
    if vendor.is_empty() || vendor.contains('$') || vendor.starts_with('~') || vendor.contains('\0')
    {
        return Err(DependencyEvidenceGapKind::Unsupported);
    }
    // A drive-shaped component is a prefix only on Windows; `d:packages` is a
    // valid directory name on Unix.
    #[cfg(windows)]
    if Path::new(vendor).components().any(|component| {
        matches!(component, Component::Normal(part) if brokk_bifrost_core::path_utils::has_drive_letter_prefix(&part.to_string_lossy()))
    }) {
        return Err(DependencyEvidenceGapKind::UnsafePath);
    }
    normalize_relative_path_from(directory, Path::new(vendor))
        .ok_or(DependencyEvidenceGapKind::UnsafePath)
}

pub(super) fn composer_layout<'a>(
    inputs: impl IntoIterator<Item = (&'a Path, Option<&'a str>)>,
) -> Result<ComposerLayout, ComposerLayoutError> {
    let mut candidates: Vec<_> = inputs
        .into_iter()
        .map(|(path, source)| {
            let directory = path.parent().expect("manifest has a parent").to_path_buf();
            let root = vendor_root(&directory, source);
            (path.to_path_buf(), directory, root)
        })
        .collect();
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    let mut roots = HashMap::<_, Vec<usize>>::default();
    for (index, (_, _, root)) in candidates.iter().enumerate() {
        if let Ok(root) = root {
            roots.entry(root.as_path()).or_default().push(index);
        }
    }
    let mut children = vec![Vec::new(); candidates.len()];
    let mut remaining = vec![0_usize; candidates.len()];
    for (index, (path, _, _)) in candidates.iter().enumerate() {
        for ancestor in path.ancestors() {
            if let Some(containers) = roots.get(ancestor) {
                for &container in containers {
                    children[container].push(index);
                    remaining[index] += 1;
                }
            }
        }
    }
    // An active container excludes its child immediately, even if another
    // container is undecided. Only a child with no active container and
    // no undecided containers can become active.
    let mut ready = BinaryHeap::new();
    let mut states = vec![None; candidates.len()];
    for (index, count) in remaining.iter().enumerate() {
        if *count == 0 {
            states[index] = Some(true);
            ready.push(Reverse(index));
        }
    }
    let mut decided = 0;
    let mut failed = None::<usize>;
    let mut projects = HashSet::default();
    let mut vendor_roots = HashSet::default();
    while let Some(Reverse(index)) = ready.pop() {
        decided += 1;
        let active = states[index].expect("only decided manifests are queued");
        if active {
            let (_, directory, root) = &candidates[index];
            // Invariant: only a manifest queued as active reaches here, and
            // activity needs every container decided inactive (parent before
            // child), so each recorded root is proven even on a later error.
            if let Ok(root) = root {
                projects.insert(directory.clone());
                vendor_roots.insert(root.clone());
            } else {
                // An undecidable root contains nothing known, so the scan
                // continues to prove the other roots.
                failed = Some(failed.map_or(index, |first| first.min(index)));
            }
        }
        for &child in &children[index] {
            if states[child].is_some() {
                continue;
            }
            if active {
                states[child] = Some(false);
                ready.push(Reverse(child));
            } else {
                remaining[child] -= 1;
                if remaining[child] != 0 {
                    continue;
                }
                states[child] = Some(true);
                ready.push(Reverse(child));
            }
        }
    }
    let error = match failed {
        Some(index) => {
            let kind = *candidates[index].2.as_ref().expect_err("recorded failure");
            Some((index, kind))
        }
        None if decided != candidates.len() => Some((
            states
                .iter()
                .position(Option::is_none)
                .expect("undecided manifest"),
            DependencyEvidenceGapKind::Cycle,
        )),
        None => None,
    };
    if let Some((index, kind)) = error {
        return Err(ComposerLayoutError {
            path: candidates[index].0.clone(),
            kind,
            vendor_roots,
        });
    }
    Ok(ComposerLayout {
        projects,
        vendor_roots,
    })
}

/// Whether `path` is a file this producer reads. An installed package's own
/// manifest under `vendor` describes that package, not the project.
pub(crate) fn is_composer_dependency_input(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name == MANIFEST || name == LOCKFILE || name == RUNTIME_FILE)
        && !in_vendor(path)
}

/// Whether `path` declares or locks a Composer project, so its directory's
/// runtime pins apply to it.
pub(crate) fn is_composer_project_input(path: &Path) -> bool {
    is_composer_dependency_input(path)
        && path
            .file_name()
            .is_some_and(|name| name == MANIFEST || name == LOCKFILE)
}

/// Shared topology identity convention for the Composer project rooted at
/// `directory`, so its manifest and lock name one owner.
pub fn composer_project(directory: &Path, provenance: &Path) -> Option<TopologyEntity> {
    let text = workspace_relative_slash_path(directory);
    TopologyEntity::project(
        TopologyBuildSystem::Composer,
        None,
        "",
        TopologyEntityAttributes {
            kind: TopologyEntityKind::BuildProject,
            name: format!("composer:{}", if text.is_empty() { "." } else { &text }),
            owner_id: None,
            root: Some(directory.to_path_buf()),
            provenance: vec![TopologyProvenance::new(
                provenance,
                TopologyProvenanceKind::ProjectDeclaration,
            )],
            completeness: TopologyCompleteness::Complete,
        },
    )
}

#[cfg(all(test, unix))]
#[test]
#[brokk_bifrost_test_macros::hardwon("#17978: Unix backslash collided with a directory separator")]
fn composer_project_preserves_unix_backslash() {
    let project = |path| composer_project(Path::new(path), Path::new("composer.json")).unwrap();
    assert_eq!(project("").name, "composer:.");
    assert_eq!(project(".").name, "composer:.");
    assert_eq!(project("sub/dir").name, "composer:sub/dir");
    assert_eq!(project("a\\b").name, "composer:a\\b");
    assert_eq!(project("a/b").name, "composer:a/b");
    assert_ne!(project("a\\b").id(), project("a/b").id());
}

#[cfg(all(test, unix))]
#[test]
#[brokk_bifrost_test_macros::hardwon("#17978: Composer evidence owners collided on Unix")]
fn composer_evidence_owners_match_project_identities() {
    // The persisted two-project variant is blocked by #13053.
    let directories = ["a\\b", "a/b"];
    let selected: Vec<_> = directories
        .iter()
        .map(|directory| {
            let path = Path::new(directory).join("composer.json");
            (
                ProjectFile::new(std::env::temp_dir(), path),
                ProjectSourceSnapshot::disk(r#"{"require":{"acme/pkg":"^1"}}"#),
            )
        })
        .collect();
    let evidence =
        collect_composer_dependency_evidence(&selected, &DependencyFileEvidenceLimits::default());
    let mut ids = Vec::new();
    for directory in directories {
        let manifest = Path::new(directory).join("composer.json");
        let id = composer_project(Path::new(directory), &manifest)
            .unwrap()
            .id()
            .to_string();
        let rows: Vec<_> = evidence
            .rows
            .iter()
            .filter(|row| row.build_file == manifest)
            .collect();
        assert!(!rows.is_empty());
        assert!(
            rows.iter()
                .all(|row| row.declared_by.as_deref() == Some(id.as_str()))
        );
        ids.push(id);
    }
    assert_ne!(ids[0], ids[1]);
}

/// Composer's platform package names: the PHP runtime and its variants,
/// HHVM, extensions, system libraries and the Composer APIs.
fn is_platform_package(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "php"
            | "php-64bit"
            | "php-ipv6"
            | "php-zts"
            | "php-debug"
            | "hhvm"
            | "composer"
            | "composer-plugin-api"
            | "composer-runtime-api"
    ) || name.starts_with("ext-")
        || name.starts_with("lib-")
}

fn is_php_runtime(name: &str) -> bool {
    name.eq_ignore_ascii_case("php")
}

struct Input<'a> {
    path: &'a Path,
    source: &'a str,
    digest: String,
}

struct Collector<'a> {
    input: &'a Input<'a>,
    owner: &'a str,
    rows: &'a mut Vec<DependencyEvidence>,
    gaps: &'a mut Vec<DependencyEvidenceGap>,
}

impl Collector<'_> {
    fn gap(&mut self, kind: DependencyEvidenceGapKind, range: Range<usize>, message: String) {
        self.gaps.push(DependencyEvidenceGap {
            kind,
            build_file: self.input.path.to_path_buf(),
            byte_range: range,
            message,
        });
    }

    /// Push a complete row with no requirement, version, source or
    /// condition, for the caller to fill in.
    fn row(
        &mut self,
        ecosystem: &str,
        package: &str,
        kind: DependencyEvidenceKind,
        scope: DependencyScope,
        range: Range<usize>,
    ) -> &mut DependencyEvidence {
        self.rows.push(DependencyEvidence {
            ecosystem: ecosystem.to_owned(),
            package: package.to_owned(),
            kind,
            version_requirement: None,
            exact_version: None,
            source: None,
            locator: None,
            declared_by: Some(self.owner.to_owned()),
            scope,
            conditions: Vec::new(),
            build_file: self.input.path.to_path_buf(),
            source_digest: self.input.digest.clone(),
            byte_range: range,
            complete: true,
        });
        self.rows.last_mut().expect("just pushed")
    }
}

fn condition(kind: &str, value: &str) -> DependencyCondition {
    DependencyCondition {
        kind: kind.to_owned(),
        value: value.to_owned(),
    }
}

fn span(spans: &DocumentSpans, route: &[DocumentRouteStep]) -> Range<usize> {
    let range = spans
        .get(route)
        .expect("a decoded JSON member has exact parser evidence");
    range.start_byte()..range.end_byte()
}

fn key(name: &str) -> DocumentRouteStep {
    DocumentRouteStep::Key(name.to_owned())
}

/// Acquire every Composer project's package and runtime rows from the
/// selected configuration snapshots. Nothing survives the return but the rows.
pub(crate) fn collect_composer_dependency_evidence(
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
    limits: &DependencyFileEvidenceLimits,
) -> DependencyFileEvidence {
    let mut result = DependencyFileEvidence::default();
    let inputs = selected
        .iter()
        .filter(|(file, _)| is_composer_dependency_input(file.rel_path()))
        .map(|(file, source)| Input {
            path: file.rel_path(),
            source: source.source(),
            digest: source.oid().to_string(),
        })
        .collect::<Vec<_>>();
    result.files_read = inputs.len();
    result.bytes_read = inputs.iter().map(|input| input.source.len()).sum();
    let layout = composer_layout(
        inputs
            .iter()
            .filter(|input| input.path.file_name().is_some_and(|name| name == MANIFEST))
            .map(|input| (input.path, Some(input.source))),
    );
    let vendor_roots = match layout {
        Ok(layout) => layout.vendor_roots,
        Err(err) => {
            result.gaps.push(DependencyEvidenceGap {
                kind: err.kind,
                build_file: err.path.clone(),
                byte_range: 0..0,
                message: format!(
                    "cannot determine Composer vendor-dir exclusion for {}",
                    workspace_relative_slash_path(&err.path)
                ),
            });
            err.vendor_roots
        }
    };
    let mut by_directory = BTreeMap::<&Path, Vec<&Input<'_>>>::new();
    for input in inputs.iter().filter(|input| {
        !input
            .path
            .ancestors()
            .skip(1)
            .any(|ancestor| vendor_roots.contains(ancestor))
    }) {
        by_directory
            .entry(input.path.parent().unwrap_or(Path::new("")))
            .or_default()
            .push(input);
    }
    let named = |directory: &Path, name: &str| {
        by_directory.get(directory).and_then(|files| {
            files
                .iter()
                .find(|input| input.path.file_name().is_some_and(|file| file == name))
                .copied()
        })
    };
    let projects = by_directory
        .iter()
        .filter(|(_, files)| {
            files
                .iter()
                .any(|input| is_composer_project_input(input.path))
        })
        .map(|(directory, _)| *directory)
        .collect::<BTreeSet<_>>();
    let mut rows = Vec::new();
    for directory in &projects {
        let manifest = named(directory, MANIFEST);
        let lockfile = named(directory, LOCKFILE);
        let primary = manifest
            .or(lockfile)
            .expect("a project has a manifest or lock");
        let Some(entity) = composer_project(directory, primary.path) else {
            result.gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Unresolved,
                build_file: primary.path.to_path_buf(),
                byte_range: 0..0,
                message: "project identity path is not a valid workspace-relative UTF-8 path"
                    .to_owned(),
            });
            continue;
        };
        let owner = entity.id().to_string();
        let mut runtime = false;
        let mut direct = None;
        if let Some(manifest) = manifest {
            let mut collector = Collector {
                input: manifest,
                owner: &owner,
                rows: &mut rows,
                gaps: &mut result.gaps,
            };
            if let Some((names, declares_runtime)) = manifest_rows(&mut collector) {
                direct = Some(names);
                runtime |= declares_runtime;
            }
            if lockfile.is_none() {
                collector.gap(
                    DependencyEvidenceGapKind::Missing,
                    0..0,
                    "the composer.json has no composer.lock, so its locked package versions are unknown"
                        .to_owned(),
                );
            }
        }
        if let Some(lockfile) = lockfile {
            let mut collector = Collector {
                input: lockfile,
                owner: &owner,
                rows: &mut rows,
                gaps: &mut result.gaps,
            };
            if manifest.is_none() {
                collector.gap(
                    DependencyEvidenceGapKind::Missing,
                    0..0,
                    "the composer.lock has no composer.json, so which packages the project requires directly is unknown"
                        .to_owned(),
                );
            }
            lock_rows(&mut collector, direct.as_ref());
        }
        // phpenv, asdf-php and similar version managers read the nearest
        // file upward.
        let pin = directory
            .ancestors()
            .find_map(|level| named(level, RUNTIME_FILE));
        if let Some(pin) = pin {
            let mut collector = Collector {
                input: pin,
                owner: &owner,
                rows: &mut rows,
                gaps: &mut result.gaps,
            };
            runtime |= runtime_file_row(&mut collector);
        }
        if !runtime {
            Collector {
                input: primary,
                owner: &owner,
                rows: &mut rows,
                gaps: &mut result.gaps,
            }
            .row(
                PHP_TOOLCHAIN_ECOSYSTEM,
                "php",
                DependencyEvidenceKind::Constraint,
                DependencyScope::Unknown,
                0..0,
            )
            .conditions = vec![condition("php.runtime_evidence", "none")];
        }
    }
    if projects.is_empty() {
        result.gaps.push(DependencyEvidenceGap {
            kind: DependencyEvidenceGapKind::Missing,
            build_file: MANIFEST.into(),
            byte_range: 0..0,
            message: "no composer.json or composer.lock was supplied, so the packages a PHP program loads are unknown".to_owned(),
        });
    }
    for row in rows {
        if result.rows.len() >= limits.max_rows {
            result.gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Limit,
                build_file: row.build_file,
                byte_range: row.byte_range,
                message: "Composer dependency evidence row limit".to_owned(),
            });
            break;
        }
        result.rows.push(row);
    }
    result.rows.sort_by_cached_key(DependencyEvidence::id);
    result
}

/// Decode one input as a JSON object, or record why it is not one.
fn json_object(collector: &mut Collector<'_>) -> Option<(Value, DocumentSpans)> {
    // The lock is JSON under a name the configuration parser does not know.
    let parser_path = collector.input.path.with_extension("json");
    match decode_json_document(&parser_path, collector.input.source) {
        Ok((value, spans)) if value.is_object() => Some((value, spans)),
        Ok(_) => {
            collector.gap(
                DependencyEvidenceGapKind::Malformed,
                0..collector.input.source.len(),
                format!(
                    "{} is not a JSON object",
                    workspace_relative_slash_path(collector.input.path)
                ),
            );
            None
        }
        Err(error) => {
            collector.gap(
                DependencyEvidenceGapKind::Malformed,
                0..collector.input.source.len(),
                format!(
                    "{} does not parse: {error}",
                    workspace_relative_slash_path(collector.input.path)
                ),
            );
            None
        }
    }
}

/// `composer.json` link and `config.platform` rows. Returns the packages the
/// project requires directly and whether it declares the PHP runtime.
fn manifest_rows(collector: &mut Collector<'_>) -> Option<(BTreeSet<String>, bool)> {
    let (value, spans) = json_object(collector)?;
    let mut direct = BTreeSet::new();
    let mut runtime = false;
    for (link, scope) in LINKS {
        let Some(section) = value.get(link) else {
            continue;
        };
        let Some(section) = section.as_object() else {
            collector.gap(
                DependencyEvidenceGapKind::Malformed,
                span(&spans, &[key(link)]),
                format!("composer.json {link} is not an object"),
            );
            continue;
        };
        for (package, constraint) in section {
            let range = span(&spans, &[key(link), key(package)]);
            let Some(constraint) = constraint.as_str() else {
                collector.gap(
                    DependencyEvidenceGapKind::Malformed,
                    range,
                    format!("composer.json {link} {package:?} has no constraint string"),
                );
                continue;
            };
            let mut conditions = vec![condition("composer.link", link)];
            // `dev-main as 1.x-dev` keeps its authored text as the
            // requirement; the alias is also explicit.
            if let Some((_, alias)) = constraint.split_once(" as ") {
                conditions.push(condition("composer.inline_alias", alias.trim()));
            }
            if matches!(link, "require" | "require-dev") {
                direct.insert(package.to_ascii_lowercase());
            }
            let (ecosystem, kind) = if is_platform_package(package) {
                if is_php_runtime(package) {
                    conditions.push(condition("php.runtime_evidence", "composer_require"));
                    runtime |= link == "require";
                }
                (PHP_TOOLCHAIN_ECOSYSTEM, DependencyEvidenceKind::Constraint)
            } else {
                (COMPOSER_ECOSYSTEM, DependencyEvidenceKind::Declared)
            };
            let row = collector.row(ecosystem, package, kind, scope, range);
            row.version_requirement = Some(constraint.to_owned());
            row.conditions = conditions;
        }
    }
    let platform = value
        .get("config")
        .and_then(|config| config.get("platform"))
        .and_then(Value::as_object);
    for (package, version) in platform.into_iter().flatten() {
        let range = span(&spans, &[key("config"), key("platform"), key(package)]);
        let mut conditions = vec![
            condition("php.runtime_evidence", "composer_platform_config"),
            condition("php.runtime_override", "unobserved"),
        ];
        let (kind, requirement, exact) = match version {
            // `"ext-foo": false` makes Composer treat the package as absent.
            Value::Bool(false) => {
                conditions.push(condition("composer.platform_disabled", "true"));
                (DependencyEvidenceKind::Constraint, None, None)
            }
            Value::String(version) if is_exact_release(version) => {
                (DependencyEvidenceKind::Locked, None, Some(version.as_str()))
            }
            Value::String(version) => (
                DependencyEvidenceKind::Constraint,
                Some(version.as_str()),
                None,
            ),
            _ => {
                collector.gap(
                    DependencyEvidenceGapKind::Malformed,
                    range,
                    format!("composer.json config.platform {package:?} is not a version"),
                );
                continue;
            }
        };
        runtime |= is_php_runtime(package);
        let row = collector.row(
            PHP_TOOLCHAIN_ECOSYSTEM,
            package,
            kind,
            DependencyScope::Unknown,
            range,
        );
        row.version_requirement = requirement.map(str::to_owned);
        row.exact_version = exact.map(str::to_owned);
        row.conditions = conditions;
    }
    Some((direct, runtime))
}

/// A complete `major.minor.patch` release with no stability suffix, the form
/// of a pin rather than a constraint.
fn is_exact_release(text: &str) -> bool {
    let parts = text.split('.').collect::<Vec<_>>();
    (3..=4).contains(&parts.len())
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// `composer.lock` `packages` and `packages-dev` rows.
fn lock_rows(collector: &mut Collector<'_>, direct: Option<&BTreeSet<String>>) {
    let Some((value, spans)) = json_object(collector) else {
        return;
    };
    // Root aliases (`dev-main as 1.x-dev`) keyed by package and version.
    let mut aliases = BTreeMap::<(String, String), Vec<String>>::new();
    for alias in value
        .get("aliases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let (Some(package), Some(version), Some(alias)) = (
            alias.get("package").and_then(Value::as_str),
            alias.get("version").and_then(Value::as_str),
            alias.get("alias").and_then(Value::as_str),
        ) {
            aliases
                .entry((package.to_ascii_lowercase(), version.to_owned()))
                .or_default()
                .push(alias.to_owned());
        }
    }
    for (section, scope) in [
        ("packages", DependencyScope::Runtime),
        ("packages-dev", DependencyScope::Test),
    ] {
        let Some(packages) = value.get(section).and_then(Value::as_array) else {
            collector.gap(
                DependencyEvidenceGapKind::Malformed,
                spans
                    .member(&[section])
                    .map_or(0..0, |range| range.start_byte()..range.end_byte()),
                format!("composer.lock has no {section} array"),
            );
            continue;
        };
        for (index, package) in packages.iter().enumerate() {
            let route = [key(section), DocumentRouteStep::Index(index)];
            let range = span(&spans, &route);
            let (Some(name), Some(version)) = (
                package.get("name").and_then(Value::as_str),
                package.get("version").and_then(Value::as_str),
            ) else {
                collector.gap(
                    DependencyEvidenceGapKind::Malformed,
                    range,
                    format!("composer.lock {section}[{index}] has no name and version"),
                );
                continue;
            };
            let mut conditions = Vec::new();
            if let Some(kind) = package.get("type").and_then(Value::as_str) {
                conditions.push(condition("composer.package_type", kind));
            }
            if let Some(direct) = direct {
                let association = if direct.contains(&name.to_ascii_lowercase()) {
                    "direct"
                } else {
                    "transitive"
                };
                conditions.push(condition("composer.lock_association", association));
            }
            let vcs = package.get("source");
            let dist = package.get("dist");
            for (prefix, location) in [("source", vcs), ("dist", dist)] {
                for field in ["type", "reference", "shasum"] {
                    if let Some(value) = location
                        .and_then(|location| location.get(field))
                        .and_then(Value::as_str)
                        .filter(|value| !value.is_empty())
                    {
                        conditions.push(condition(&format!("composer.{prefix}_{field}"), value));
                    }
                }
            }
            for alias in aliases
                .get(&(name.to_ascii_lowercase(), version.to_owned()))
                .into_iter()
                .flatten()
            {
                conditions.push(condition("composer.alias", alias));
            }
            let branch_aliases = package
                .get("extra")
                .and_then(|extra| extra.get("branch-alias"))
                .and_then(Value::as_object);
            for (branch, alias) in branch_aliases.into_iter().flatten() {
                if let Some(alias) = alias.as_str() {
                    conditions.push(condition(
                        "composer.branch_alias",
                        &format!("{branch} as {alias}"),
                    ));
                }
            }
            let url = |location| string_field(location, "url");
            let kind = |location| string_field(location, "type");
            // A path repository's code is the directory, not a release.
            let source = if kind(dist) == Some("path") {
                url(dist).map(|url| format!("path:{url}"))
            } else if let (Some(kind), Some(url)) = (kind(vcs), url(vcs)) {
                Some(format!("{kind}+{url}"))
            } else {
                url(dist).map(str::to_owned)
            };
            let row = collector.row(
                COMPOSER_ECOSYSTEM,
                name,
                DependencyEvidenceKind::Locked,
                scope,
                range,
            );
            row.exact_version = Some(version.to_owned());
            row.source = source;
            row.conditions = conditions;
            // A locked package that replaces or provides another satisfies
            // it without that package being installed.
            for link in ["replace", "provide"] {
                let Some(targets) = package.get(link).and_then(Value::as_object) else {
                    continue;
                };
                for (target, constraint) in targets {
                    let Some(constraint) = constraint.as_str() else {
                        continue;
                    };
                    let mut route = route.to_vec();
                    route.extend([key(link), key(target)]);
                    let range = span(&spans, &route);
                    let (ecosystem, kind) = if is_platform_package(target) {
                        (PHP_TOOLCHAIN_ECOSYSTEM, DependencyEvidenceKind::Constraint)
                    } else {
                        (COMPOSER_ECOSYSTEM, DependencyEvidenceKind::Declared)
                    };
                    let row = collector.row(ecosystem, target, kind, scope, range);
                    row.version_requirement = Some(constraint.to_owned());
                    row.conditions = vec![
                        condition("composer.link", link),
                        condition("composer.replaced_by", name),
                    ];
                }
            }
        }
    }
}

/// A string member of a lock package's `source` or `dist` object.
fn string_field<'a>(location: Option<&'a Value>, name: &str) -> Option<&'a str> {
    location?.get(name)?.as_str()
}

/// A `.php-version` pin. Returns whether it names a version.
fn runtime_file_row(collector: &mut Collector<'_>) -> bool {
    let source = collector.input.source;
    let mut line_start = 0;
    let mut pin = None;
    for line in source.split_inclusive('\n') {
        let content = line.split('#').next().unwrap_or("").trim();
        if !content.is_empty() {
            let leading = line.len() - line.trim_start().len();
            pin = Some((content, line_start + leading));
            break;
        }
        line_start += line.len();
    }
    let Some((text, start)) = pin else {
        collector.gap(
            DependencyEvidenceGapKind::Malformed,
            0..source.len(),
            "the .php-version file names no version".to_owned(),
        );
        return false;
    };
    let exact = is_exact_release(text);
    let row = collector.row(
        PHP_TOOLCHAIN_ECOSYSTEM,
        "php",
        if exact {
            DependencyEvidenceKind::Locked
        } else {
            DependencyEvidenceKind::Constraint
        },
        DependencyScope::Unknown,
        start..start + text.len(),
    );
    if exact {
        row.exact_version = Some(text.to_owned());
    } else {
        row.version_requirement = Some(text.to_owned());
    }
    row.conditions = vec![
        condition("php.runtime_evidence", "php_version_file"),
        condition("php.runtime_override", "unobserved"),
    ];
    true
}

/// Whether one complete locked or installed row of the range's ecosystem has
/// an exact version in `range`. Declarations, platform constraints, branch
/// versions (`dev-main`, `1.x-dev`) and path-repository packages (whose code
/// need not be any release) have no comparable selected version and stay
/// unknown.
pub fn composer_dependency_version_matches(
    row: &DependencyEvidence,
    range: &ComposerVersionRange,
) -> Result<Option<bool>, String> {
    if row.ecosystem != range.ecosystem()
        || !row.complete
        || !matches!(
            row.kind,
            DependencyEvidenceKind::Locked | DependencyEvidenceKind::Installed
        )
        || !range.row_selects_version(row.source.as_deref())
    {
        return Ok(None);
    }
    Ok(row
        .exact_version
        .as_deref()
        .and_then(|version| range.matches_exact(version)))
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#17950: custom vendor manifests were reported as projects")]
fn custom_vendor_evidence_excludes_installed() {
    let inputs = [
        (
            "composer.json",
            r#"{"config":{"vendor-dir":"third_party"},"require":{"acme/root":"^1"}}"#,
        ),
        ("composer.lock", r#"{"packages":[],"packages-dev":[]}"#),
        (
            "third_party/installed/composer.json",
            r#"{"require":{"acme/installed":"^1"}}"#,
        ),
    ]
    .map(|(path, source)| {
        (
            ProjectFile::new(std::env::temp_dir(), path),
            ProjectSourceSnapshot::disk(source),
        )
    });
    let evidence =
        collect_composer_dependency_evidence(&inputs, &DependencyFileEvidenceLimits::default());
    assert!(evidence.gaps.is_empty(), "{:?}", evidence.gaps);
    assert!(evidence.rows.iter().any(|row| row.package == "acme/root"));
    assert!(
        !evidence
            .rows
            .iter()
            .any(|row| row.package == "acme/installed")
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17950: invalid vendor layouts must not produce complete dependency evidence"
)]
fn vendor_layout_rejects_undecidable_and_ignores_inactive() {
    let layout = |entries: &[(&str, Option<&str>)]| {
        composer_layout(
            entries
                .iter()
                .map(|(path, source)| (Path::new(path), *source)),
        )
    };
    for (source, kind) in [
        (
            r#"{"config":{"vendor-dir":"."}}"#,
            DependencyEvidenceGapKind::Cycle,
        ),
        (
            r#"{"config":{"vendor-dir":123}}"#,
            DependencyEvidenceGapKind::Malformed,
        ),
        (
            r#"{"config":{"vendor-dir":"../outside"}}"#,
            DependencyEvidenceGapKind::UnsafePath,
        ),
        (
            r#"{"config":{"vendor-dir":"{$cache-dir}/x"}}"#,
            DependencyEvidenceGapKind::Unsupported,
        ),
    ] {
        let error = layout(&[("composer.json", Some(source))]).err().unwrap();
        assert_eq!(error.kind, kind);
        assert_eq!(error.path, Path::new("composer.json"));
    }
    let error = layout(&[
        (
            "b/composer.json",
            Some(r#"{"config":{"vendor-dir":"../a"}}"#),
        ),
        (
            "a/composer.json",
            Some(r#"{"config":{"vendor-dir":"../b"}}"#),
        ),
    ])
    .err()
    .unwrap();
    assert_eq!(error.kind, DependencyEvidenceGapKind::Cycle);
    assert_eq!(error.path, Path::new("a/composer.json"));
    let layout = layout(&[
        ("third_party/installed/composer.json", Some("{")),
        (
            "composer.json",
            Some(r#"{"config":{"vendor-dir":"third_party/"}}"#),
        ),
    ])
    .ok()
    .unwrap();
    assert!(layout.vendor_roots.contains(Path::new("third_party")));
    assert_eq!(layout.projects.len(), 1);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17950: a duplicate vendor-dir key the evidence producer rejects decided an exclusion"
)]
fn vendor_layout_rejects_duplicate_keys() {
    let error = composer_layout([(
        Path::new("composer.json"),
        Some(r#"{"config":{"vendor-dir":"vendor","vendor-dir":"third_party"}}"#),
    )])
    .err()
    .expect("duplicate keys fail closed");
    assert_eq!(error.kind, DependencyEvidenceGapKind::Malformed);
    assert_eq!(error.path, Path::new("composer.json"));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17950: drive-shaped vendor-dir names are prefixes only on Windows"
)]
fn vendor_dir_drive_shape_is_platform_specific() {
    let root = |vendor: &str| {
        let source = format!(r#"{{"config":{{"vendor-dir":"{vendor}"}}}}"#);
        composer_layout([(Path::new("composer.json"), Some(source.as_str()))])
    };
    #[cfg(unix)]
    assert!(
        root("d:packages")
            .ok()
            .unwrap()
            .vendor_roots
            .contains(Path::new("d:packages"))
    );
    #[cfg(windows)]
    for vendor in ["d:packages", "sub/d:packages", "D:/packages"] {
        assert_eq!(
            root(vendor).err().unwrap().kind,
            DependencyEvidenceGapKind::UnsafePath,
            "{vendor}"
        );
    }
    assert_eq!(
        root("/abs/vendor").err().unwrap().kind,
        DependencyEvidenceGapKind::UnsafePath
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17950: one undecidable manifest discarded the proven vendor-dir exclusions of other projects"
)]
fn undecidable_manifest_keeps_proven_vendor_exclusions() {
    let inputs = [
        (
            "composer.json",
            r#"{"config":{"vendor-dir":"third_party"},"require":{"acme/root":"^1"}}"#,
        ),
        ("composer.lock", r#"{"packages":[],"packages-dev":[]}"#),
        (
            "third_party/installed/composer.json",
            r#"{"require":{"acme/installed":"^1"}}"#,
        ),
        (
            "bad/composer.json",
            r#"{"config":{"vendor-dir":"../../outside"}}"#,
        ),
        ("ok/composer.json", r#"{"require":{"acme/ok":"^1"}}"#),
    ]
    .map(|(path, source)| {
        (
            ProjectFile::new(std::env::temp_dir(), path),
            ProjectSourceSnapshot::disk(source),
        )
    });
    let evidence =
        collect_composer_dependency_evidence(&inputs, &DependencyFileEvidenceLimits::default());
    assert!(
        evidence.gaps.iter().any(|gap| {
            gap.kind == DependencyEvidenceGapKind::UnsafePath
                && gap.build_file == Path::new("bad/composer.json")
        }),
        "{:?}",
        evidence.gaps
    );
    let packages: BTreeSet<_> = evidence
        .rows
        .iter()
        .map(|row| row.package.as_str())
        .collect();
    assert!(packages.contains("acme/root") && packages.contains("acme/ok"));
    assert!(!packages.contains("acme/installed"), "{packages:?}");
    assert!(
        evidence
            .rows
            .iter()
            .all(|row| !row.build_file.starts_with("third_party"))
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17950: an error must carry only vendor roots of cleanly decided active projects"
)]
fn layout_error_carries_only_decided_active_roots() {
    let custom = r#"{"config":{"vendor-dir":"third_party"}}"#;
    let bad = r#"{"config":{"vendor-dir":"../../outside"}}"#;
    let error = |entries: &[(&str, &str)]| {
        composer_layout(
            entries
                .iter()
                .map(|(path, source)| (Path::new(path), Some(*source))),
        )
        .err()
        .expect("layout fails")
    };
    // The error sorts after the decided project, and before it.
    for entries in [
        [("a/composer.json", custom), ("b/composer.json", bad)],
        [("a/composer.json", bad), ("b/composer.json", custom)],
    ] {
        let error = error(&entries);
        assert_eq!(error.kind, DependencyEvidenceGapKind::UnsafePath);
        let decided = if error.path == Path::new("a/composer.json") {
            "b/third_party"
        } else {
            "a/third_party"
        };
        assert_eq!(
            error.vendor_roots,
            HashSet::from_iter([PathBuf::from(decided)])
        );
    }
    // A manifest inside an active root is excluded, not a source of errors,
    // and the erroring manifest contributes no root of its own. A cycle
    // keeps the roots decided before it.
    let error = error(&[
        ("composer.json", custom),
        ("third_party/x/composer.json", bad),
        ("p/composer.json", r#"{"config":{"vendor-dir":"../q"}}"#),
        ("q/composer.json", r#"{"config":{"vendor-dir":"../p"}}"#),
    ]);
    assert_eq!(error.kind, DependencyEvidenceGapKind::Cycle);
    assert_eq!(error.path, Path::new("p/composer.json"));
    assert_eq!(
        error.vendor_roots,
        HashSet::from_iter([PathBuf::from("third_party")])
    );
}
