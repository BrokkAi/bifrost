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

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Component, Path};

use brokk_bifrost_analysis::analyzer::configuration::{
    DocumentRouteStep, DocumentSpans, decode_json_document,
};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    DependencyCondition, DependencyEvidence, DependencyEvidenceGap, DependencyEvidenceGapKind,
    DependencyEvidenceKind, DependencyFileEvidence, DependencyFileEvidenceLimits,
};
use brokk_bifrost_analysis::analyzer::topology::{
    DependencyScope, TopologyCompleteness, TopologyEntity, TopologyEntityKind, TopologyProvenance,
    TopologyProvenanceKind,
};
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot;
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

/// Whether `path` is a file this producer reads. An installed package's own
/// manifest under `vendor` describes that package, not the project.
pub(crate) fn is_composer_dependency_input(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name == MANIFEST || name == LOCKFILE || name == RUNTIME_FILE)
        && !path
            .components()
            .any(|part| part == Component::Normal("vendor".as_ref()))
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
pub fn composer_project(directory: &Path, provenance: &Path) -> TopologyEntity {
    let text = directory.to_string_lossy().replace('\\', "/");
    TopologyEntity {
        kind: TopologyEntityKind::BuildProject,
        name: format!("composer:{}", if text.is_empty() { "." } else { &text }),
        owner: None,
        root: Some(directory.to_path_buf()),
        provenance: vec![TopologyProvenance::new(
            provenance,
            TopologyProvenanceKind::ProjectDeclaration,
        )],
        completeness: TopologyCompleteness::Complete,
    }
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
    let mut by_directory = BTreeMap::<&Path, Vec<&Input<'_>>>::new();
    for input in &inputs {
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
        let owner = composer_project(directory, primary.path).id();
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
                format!("{} is not a JSON object", collector.input.path.display()),
            );
            None
        }
        Err(error) => {
            collector.gap(
                DependencyEvidenceGapKind::Malformed,
                0..collector.input.source.len(),
                format!("{} does not parse: {error}", collector.input.path.display()),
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
