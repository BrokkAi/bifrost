//! Cargo configuration files, as Rust analysis reads them (#3768).
//!
//! Cargo merges ancestor configuration with deeper values taking precedence,
//! arrays concatenating, and the legacy `config` winning over `config.toml`.
//! This module interprets caller-supplied parsed inputs; it never opens files.
//! The caller must establish acquisition completeness before this reader can
//! certify dependency source identity or prebuilt stdlib mode. A project-only
//! snapshot is partial if applicable ancestors, Cargo home or includes were not
//! acquired. The user's build-process overrides remain outside this files-only
//! contract; the analyzer's environment is not that build's environment.
//!
//! Configured targets, cfg flags, source identity and stdlib build mode share
//! this reader and its closed key classification. Unknown settings fail closed.
//!
//! All state belongs to the request that built it.

pub mod acquired;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use brokk_bifrost_core::hash::HashMap;
use cfg_expr::targets::{Endian, TargetInfo, get_builtin_target_by_triple};
use cfg_expr::{Expression, Predicate, TargetPredicate};

/// The target triple bifrost is compiled for, which is the host a build that
/// names no target compiles for.
const HOST_TRIPLE: &str = env!("BROKK_BIFROST_RUST_HOST_TRIPLE");

/// Whether `path` is a Cargo configuration file: `config.toml` or the legacy
/// `config` directly inside a `.cargo` directory.
pub fn is_cargo_configuration_path(path: &Path) -> bool {
    path.parent()
        .and_then(Path::file_name)
        .is_some_and(|directory| directory == ".cargo")
        && path
            .file_name()
            .is_some_and(|name| name == "config.toml" || name == "config")
}

/// Whether the acquired Cargo settings establish use of prebuilt standard libraries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustStdlibBuildMode {
    Prebuilt,
    BuildStd,
    Unknown,
}

/// Closed classification of configuration's effect on dependency source identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustCargoConfigSourceEffect {
    Preserves,
    Changes,
    Unknown,
}

/// One include declared by a parsed Cargo config. Acquisition resolves its
/// path under the caller's containment policy before supplying its document.
#[derive(Clone, PartialEq, Eq)]
pub struct RustCargoConfigInclude {
    pub path: PathBuf,
    pub optional: bool,
}

impl std::fmt::Debug for RustCargoConfigInclude {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RustCargoConfigInclude")
            .field("optional", &self.optional)
            .finish_non_exhaustive()
    }
}

/// One parsed Cargo configuration file.
#[derive(Clone)]
pub struct RustCargoConfigDocument {
    value: toml::Table,
    included: Vec<(PathBuf, RustCargoConfigDocument)>,
    includes_resolved: bool,
    workspace_paths: bool,
}

// Configuration can contain tokens and proxy credentials. Even diagnostic
// Debug formatting must not expose parsed values or content.
fn retained_toml_table(table: &toml::Table) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    let slots = allocation_size(table.len().saturating_mul(
        std::mem::size_of::<String>()
            + std::mem::size_of::<toml::Value>()
            + 4 * std::mem::size_of::<usize>(),
    ));
    table.iter().fold(slots, |total, (key, value)| {
        total
            .saturating_add(allocation_size(key.capacity()))
            .saturating_add(retained_toml_value(value))
    })
}

fn retained_toml_value(value: &toml::Value) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    use brokk_bifrost_core::hash::allocated_vec_slot_bytes;
    match value {
        toml::Value::String(value) => allocation_size(value.capacity()),
        toml::Value::Array(values) => values
            .iter()
            .fold(allocated_vec_slot_bytes(values), |total, value| {
                total.saturating_add(retained_toml_value(value))
            }),
        toml::Value::Table(table) => retained_toml_table(table),
        toml::Value::Integer(_)
        | toml::Value::Float(_)
        | toml::Value::Boolean(_)
        | toml::Value::Datetime(_) => 0,
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RustCargoConfigDocument {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(retained_toml_table(&self.value))
            .saturating_add(
                self.included
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of_val(&self.included)),
            )
    }
}

impl std::fmt::Debug for RustCargoConfigDocument {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RustCargoConfigDocument")
            .finish_non_exhaustive()
    }
}

impl RustCargoConfigDocument {
    pub fn from_source_bytes(source: &[u8]) -> Result<Self, String> {
        let source = std::str::from_utf8(source)
            .map_err(|error| format!("Cargo configuration is not UTF-8: {error}"))?;
        let value = toml::from_str(source).map_err(|_| "invalid Cargo configuration".to_owned())?;
        let mut document = Self {
            value,
            included: Vec::new(),
            includes_resolved: false,
            workspace_paths: true,
        };
        document.includes_resolved = document
            .include_specs()
            .is_ok_and(|includes| includes.is_empty());
        Ok(document)
    }

    /// Decode include syntax once, shared by acquisition and classification.
    /// Errors contain no configured path, value or source text.
    pub fn include_specs(&self) -> Result<Vec<RustCargoConfigInclude>, String> {
        let Some(value) = self.value.get("include") else {
            return Ok(Vec::new());
        };
        let error = || "unclassifiable Cargo config include".to_owned();
        let item = |value: &toml::Value| -> Result<RustCargoConfigInclude, String> {
            if let Some(path) = value.as_str() {
                return Ok(RustCargoConfigInclude {
                    path: path.into(),
                    optional: false,
                });
            }
            let table = value.as_table().ok_or_else(error)?;
            if table
                .keys()
                .any(|key| !matches!(key.as_str(), "path" | "optional"))
            {
                return Err(error());
            }
            let path = table
                .get("path")
                .and_then(toml::Value::as_str)
                .ok_or_else(error)?;
            let optional = match table.get("optional") {
                None => false,
                Some(value) => value.as_bool().ok_or_else(error)?,
            };
            Ok(RustCargoConfigInclude {
                path: path.into(),
                optional,
            })
        };
        if value.is_str() {
            return Ok(vec![item(value)?]);
        }
        value
            .as_array()
            .ok_or_else(error)?
            .iter()
            .map(item)
            .collect()
    }

    /// Supply acquired includes in declaration order. Each base is the
    /// workspace-relative directory for that document's relative path values.
    /// Missing documents are accepted only for explicitly optional includes.
    /// Included layers precede the containing document, preserving Cargo's
    /// array concatenation/table precedence and each patch path's provenance.
    pub fn with_included_documents(
        mut self,
        documents: Vec<Option<(PathBuf, RustCargoConfigDocument)>>,
    ) -> Result<Self, String> {
        let specs = self.include_specs()?;
        if specs.len() != documents.len() {
            return Err("incomplete Cargo config includes".into());
        }
        let mut included = Vec::new();
        for (spec, document) in specs.into_iter().zip(documents) {
            match document {
                Some((base, mut document)) if document.includes_resolved => {
                    // Keep the layers flat, so nested includes cannot grow the
                    // Rust call stack during interpretation, cloning or drop.
                    included.append(&mut document.included);
                    included.push((base, document));
                }
                None if spec.optional => {}
                _ => return Err("incomplete Cargo config includes".into()),
            }
        }
        self.included = included;
        self.includes_resolved = true;
        Ok(self)
    }

    fn external_paths(&mut self) {
        self.workspace_paths = false;
        for (_, document) in &mut self.included {
            document.workspace_paths = false;
        }
    }

    /// Digest of the settings this module reads: `[patch]`, `build.target`,
    /// `paths`, `replace`, `source`, `build.rustflags`, each `target.<key>.rustflags`, and raw
    /// `unstable` input when present. An absent unstable key keeps the existing
    /// encoding exactly; ordinary aliases/net/linker edits retain this digest.
    pub fn topology_digest(&self) -> [u8; 32] {
        let mut read = toml::Table::new();
        if !self.included.is_empty() {
            let includes = self
                .included
                .iter()
                .map(|(base, document)| {
                    toml::Value::Table(toml::Table::from_iter([
                        (
                            "base".to_owned(),
                            toml::Value::String(base.to_string_lossy().into_owned()),
                        ),
                        (
                            "digest".to_owned(),
                            toml::Value::String(
                                brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                                    &document.topology_digest(),
                                ),
                            ),
                        ),
                    ]))
                })
                .collect();
            read.insert("acquired-includes".to_owned(), toml::Value::Array(includes));
        }
        // Conditional insertion preserves all identities with no unstable input.
        // Keep malformed/unknown unstable input too: it withdraws certification.
        if let Some(unstable) = self.value.get("unstable") {
            read.insert("unstable".to_owned(), unstable.clone());
        }
        if let Some(patch) = self.value.get("patch") {
            read.insert("patch".to_string(), patch.clone());
        }
        if let Some(paths) = self.value.get("paths") {
            read.insert("paths".to_string(), paths.clone());
        }
        for key in ["replace", "source"] {
            if let Some(value) = self.value.get(key) {
                read.insert(key.to_owned(), value.clone());
            }
        }
        let build = ["target", "rustflags"]
            .into_iter()
            .filter_map(|key| Some((key.to_string(), self.build(key)?.clone())))
            .collect::<toml::Table>();
        if !build.is_empty() {
            read.insert("build".to_string(), build.into());
        }
        let targets = self
            .target_rustflags()
            .map(|(key, flags)| {
                let flags = toml::Table::from_iter([("rustflags".to_string(), flags.clone())]);
                (key.clone(), toml::Value::Table(flags))
            })
            .collect::<toml::Table>();
        if !targets.is_empty() {
            read.insert("target".to_string(), targets.into());
        }
        crate::cargo_manifest::canonical_toml_digest(
            b"cargo configuration",
            &toml::Value::Table(read),
            |_, _| false,
        )
    }

    /// Interpret source-affecting settings once for all discovery consumers.
    /// Unknown keys and malformed known settings never certify source identity.
    pub fn source_effect(&self) -> RustCargoConfigSourceEffect {
        use RustCargoConfigSourceEffect::*;
        let mut effect = self.own_source_effect();
        for (_, document) in &self.included {
            match document.own_source_effect() {
                Unknown => return Unknown,
                Changes if effect != Unknown => effect = Changes,
                _ => {}
            }
        }
        effect
    }

    fn own_source_effect(&self) -> RustCargoConfigSourceEffect {
        use RustCargoConfigSourceEffect::*;
        if !self.includes_resolved {
            return Unknown;
        }
        let mut result = Preserves;
        for (key, value) in &self.value {
            let known = match key.as_str() {
                // `[registry].global-credential-providers` only chooses how
                // credentials are fetched. Every other `[registry]` key can
                // name the default registry or its token, so it keeps Changes.
                "registry"
                    if value.as_table().is_some_and(|table| {
                        !table.is_empty()
                            && table.iter().all(|(key, value)| {
                                key == "global-credential-providers" && string_array(value)
                            })
                    }) =>
                {
                    true
                }
                "source" | "patch" | "registries" | "registry" => {
                    if value.as_table().is_none() {
                        return Unknown;
                    }
                    result = Changes;
                    true
                }
                "paths" => {
                    if !string_array(value) {
                        return Unknown;
                    }
                    result = Changes;
                    true
                }
                // Build settings preserve sources only for the validated sub-keys.
                "build" => known_table(value, |key, value| match key {
                    "target" => string_or_array(value),
                    "rustflags" => classified_rustflags(value),
                    "target-dir" | "build-dir" | "dep-info-basedir" | "rustdoc" | "warnings" => {
                        value.is_str()
                    }
                    "jobs" => value.is_integer(),
                    "incremental" => value.is_bool(),
                    "rustdocflags" => string_or_array(value),
                    _ => false,
                }),
                // Target flags keep their validation; links overrides remain Unknown.
                "target" => known_table(value, |_, target| {
                    known_table(target, |key, value| match key {
                        "linker" => value.is_str(),
                        "runner" | "rustdocflags" => string_or_array(value),
                        "rustflags" => classified_rustflags(value),
                        _ => false,
                    })
                }),
                // Aliases name commands rather than dependency sources.
                "alias" => known_table(value, |_, value| string_or_array(value)),
                // Terminal settings only affect output.
                "term" => known_table(value, |key, value| match key {
                    "quiet" | "verbose" | "hyperlinks" | "unicode" => value.is_bool(),
                    "color" => value
                        .as_str()
                        .is_some_and(|v| matches!(v, "auto" | "always" | "never")),
                    _ => false,
                }),
                // Network policy changes transport, not package identity.
                "net" => known_table(value, |key, value| match key {
                    "offline" | "git-fetch-with-cli" => value.is_bool(),
                    "retry" => value.is_integer(),
                    _ => false,
                }),
                // HTTP settings change transport, not package identity.
                "http" => known_table(value, |key, value| match key {
                    "proxy" | "user-agent" | "cainfo" | "proxy-cainfo" => value.is_str(),
                    "timeout" | "low-speed-limit" => value.is_integer(),
                    "ssl-verify" | "multiplexing" | "debug" | "check-revoke" => value.is_bool(),
                    _ => false,
                }),
                // `[env]` sets process variables for build scripts and
                // `env!`; `[profile]` sets compiler options; the rest below
                // configure the Cargo front end. None of them selects where
                // a package comes from. `[env]` and `[profile]` do change
                // values and `cfg(debug_assertions)`, which source identity
                // does not read.
                "env" => known_table(value, |_, entry| {
                    entry.is_str()
                        || known_table(entry, |key, value| match key {
                            "value" => value.is_str(),
                            "force" | "relative" => value.is_bool(),
                            _ => false,
                        })
                }),
                // `[profile.*].rustflags` (`-Zprofile-rustflags`) may hold
                // any rustc flag, `--extern` included.
                "profile" if profile_has_rustflags(value) => false,
                "profile" | "gc" => known_table(value, |_, value| value.is_table()),
                "doc" => known_table(value, |key, value| {
                    key == "browser" && string_or_array(value)
                }),
                "credential-alias" => known_table(value, |_, value| string_or_array(value)),
                "cargo-new" => known_table(value, |key, value| key == "vcs" && value.is_str()),
                "future-incompat-report" => {
                    known_table(value, |key, value| key == "frequency" && value.is_str())
                }
                "install" => known_table(value, |key, value| key == "root" && value.is_str()),
                "cache" => known_table(value, |key, value| {
                    key == "auto-clean-frequency" && value.is_str()
                }),
                // `[resolver]` and `net.offline` change version selection only
                // when no Cargo.lock exists. Without a lock the evidence is
                // already unresolved ("missing_lockfile",
                // `file_dependency_evidence.rs`), exact versions come only
                // from a lock, and the `log` identity proof in
                // `route_kinds.rs` never selects a version. Neither key can
                // change a certified answer. An unknown key stays Unknown.
                "resolver" => known_table(value, |key, value| {
                    key == "incompatible-rust-versions" && value.is_str()
                }),
                "include" => self.include_specs().is_ok(),
                "unstable" => self.stdlib_build_mode_setting() != RustStdlibBuildMode::Unknown,
                _ => false,
            };
            if !known {
                return Unknown;
            }
        }
        result
    }

    fn stdlib_build_mode_setting(&self) -> RustStdlibBuildMode {
        let Some(unstable) = self.value.get("unstable") else {
            return RustStdlibBuildMode::Prebuilt;
        };
        let Some(table) = unstable.as_table() else {
            return RustStdlibBuildMode::Unknown;
        };
        if table.keys().any(|key| key != "build-std") {
            return RustStdlibBuildMode::Unknown;
        }
        match table.get("build-std") {
            None => RustStdlibBuildMode::Prebuilt,
            Some(value)
                if value.as_array().is_some_and(|items| {
                    !items.is_empty()
                        && items
                            .iter()
                            .all(|item| item.as_str().is_some_and(|s| !s.is_empty()))
                }) =>
            {
                RustStdlibBuildMode::BuildStd
            }
            Some(_) => RustStdlibBuildMode::Unknown,
        }
    }

    fn build(&self, key: &str) -> Option<&toml::Value> {
        self.value.get("build")?.get(key)
    }

    /// Each `target.<key>` table's rustflags, keyed by its triple or
    /// `cfg(...)` spelling.
    fn target_rustflags(&self) -> impl Iterator<Item = (&String, &toml::Value)> {
        self.value
            .get("target")
            .and_then(toml::Value::as_table)
            .into_iter()
            .flatten()
            .filter_map(|(key, table)| Some((key, table.get("rustflags")?)))
    }

    /// The `[patch]` table, `source -> name -> entry`.
    pub(crate) fn patch(&self) -> Option<&toml::Value> {
        self.value.get("patch")
    }
}

fn string_array(value: &toml::Value) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().all(toml::Value::is_str))
}

fn string_or_array(value: &toml::Value) -> bool {
    value.is_str() || string_array(value)
}

// `--check-cfg` declares allowed names/values and does not enable them.
// `--cfg` enables atoms through the existing shared evaluator. Malformed cfg
// flags, external-crate overrides (--extern/-L), or a replaced sysroot cannot
// certify the selected toolchain artifact. rustc documents external crate
// selection at https://doc.rust-lang.org/rustc/command-line-arguments.html.
fn rustflag_changes_target_or_sysroot(argument: &str) -> bool {
    argument == "--target"
        || argument.starts_with("--target=")
        || argument == "--sysroot"
        || argument.starts_with("--sysroot=")
}

fn classified_rustflags(value: &toml::Value) -> bool {
    if !string_or_array(value) {
        return false;
    }
    let flags = rustflags(Some(value.clone()));
    // Rustc expands every `@path` argument file before it parses options, so
    // one may sit where an option such as `--check-cfg` takes its operand.
    // The file may hold any flag, `--extern` included.
    if flags.iter().any(|flag| flag.starts_with('@')) {
        return false;
    }
    let mut arguments = flags.iter();
    while let Some(argument) = arguments.next() {
        if argument.starts_with("-Z") {
            // Nightly flags are open-ended and may affect name resolution.
            return false;
        }
        if rustflag_changes_target_or_sysroot(argument)
            || argument == "--extern"
            || argument.starts_with("--extern=")
            || argument.starts_with("-L")
        {
            return false;
        }
        if argument == "--cfg" {
            if arguments
                .next()
                .and_then(|spec| cfg_flag_atom(spec))
                .is_none()
            {
                return false;
            }
        } else if let Some(spec) = argument.strip_prefix("--cfg=") {
            if cfg_flag_atom(spec).is_none() {
                return false;
            }
        } else if argument == "--check-cfg" {
            if arguments
                .next()
                .is_none_or(|value| value.is_empty() || value.starts_with('-'))
            {
                return false;
            }
        } else if argument == "--check-cfg=" {
            return false;
        }
    }
    true
}

/// Where the value of a build's cfg atom comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CfgAtomSource {
    /// Cargo and rustc supply it without reading Cargo configuration.
    Defaults,
    /// It comes from the configuration files: `build.target` and the
    /// `--cfg` flags of the rustflags.
    Configuration,
}

/// The configuration files a build reads, and the targets it compiles for.
struct ReadConfiguration<'a> {
    levels: &'a [(&'a Path, &'a RustCargoConfigDocument)],
    targets: &'a [String],
}

/// The one derivation of a build's cfg atoms, each tagged with its source.
///
/// `configuration` holds the configuration levels and the build targets when
/// the files were read, and is `None` when the acquisition is unknown. An
/// unknown acquisition keeps exactly the atoms whose source is not the
/// configuration. The other atoms stay absent, which the evaluator reads as
/// unknown (target values) or as unproven (a `--cfg` flag), never as false.
///
/// `test` and `debug_assertions` are `Defaults`: this reader never looks at
/// `[profile.*]` (no `debug-assertions` key is parsed from any configuration
/// file or manifest), so a profile override is a fidelity gap in both modes.
fn tagged_cfg_atoms(configuration: Option<ReadConfiguration>) -> Vec<(CfgAtomSource, String)> {
    let mut atoms = vec![
        (CfgAtomSource::Defaults, "test".to_string()),
        (CfgAtomSource::Defaults, "debug_assertions".to_string()),
    ];
    let Some(ReadConfiguration { levels, targets }) = configuration else {
        return atoms;
    };
    let configured = if let [target] = targets {
        let target_atoms = target_cfg_atoms(target);
        let mut configured = rustflag_cfg_atoms(levels, target, &target_atoms);
        configured.extend(target_atoms);
        configured
    } else {
        targets
            .iter()
            .map(|target| rustflag_cfg_atoms(levels, target, &target_cfg_atoms(target)))
            .reduce(|left, right| left.intersection(&right).cloned().collect())
            .expect("several targets")
    };
    atoms.extend(
        configured
            .into_iter()
            .map(|atom| (CfgAtomSource::Configuration, atom)),
    );
    atoms
}

/// The cfg atoms of a build whose Cargo configuration is unknown: the
/// atoms that never depend on configuration, plus the marker that keeps
/// `feature` atoms unproven.
fn uncertain_cfg_atoms() -> BTreeSet<String> {
    let mut atoms: BTreeSet<_> = tagged_cfg_atoms(None)
        .into_iter()
        .filter(|(source, _)| *source == CfgAtomSource::Defaults)
        .map(|(_, atom)| atom)
        .collect();
    atoms.insert(crate::cfg::INCOMPLETE_FEATURES_ATOM.to_owned());
    atoms
}

fn known_table(value: &toml::Value, known: impl Fn(&str, &toml::Value) -> bool) -> bool {
    value
        .as_table()
        .is_some_and(|table| table.iter().all(|(key, value)| known(key, value)))
}

/// One `[patch.<source>.<name>]` entry of the configuration, merged across
/// files, with the directory its relative `path` resolves against: the one
/// that holds the `.cargo` directory that defined `path`.
pub(crate) struct RustCargoConfigPatch {
    pub(crate) name: String,
    pub(crate) entry: toml::Table,
    pub(crate) base: PathBuf,
    /// True only when the effective `path` field comes from a selected layer.
    pub(crate) path_selected: bool,
}

impl RustCargoConfigPatch {
    pub(crate) fn path_unproved(&self) -> bool {
        !self.path_selected || self.entry.contains_key("git")
    }
}

/// Normalized once per declared source; opaque names cannot be compared with
/// different sources without acquiring the registry mapping.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PatchSourceKey {
    Url(String),
    Opaque(String),
}

pub(crate) fn patch_source_key(source: &str) -> PatchSourceKey {
    let source = if source == "crates-io" {
        "https://github.com/rust-lang/crates.io-index"
    } else {
        source
    };
    match url::Url::parse(source) {
        Ok(url) => PatchSourceKey::Url(url.into()),
        Err(_) => PatchSourceKey::Opaque(source.to_owned()),
    }
}

#[derive(Default)]
struct IndexedPatchSource {
    patches: Vec<RustCargoConfigPatch>,
    names: std::collections::BTreeMap<String, usize>,
    unclassifiable: bool,
}

/// Configuration patches grouped once for a single invocation. Entries retain
/// their first-seen order while field merges retain configuration layer order.
#[derive(Default)]
pub(crate) struct RustCargoPatchIndex {
    sources: std::collections::BTreeMap<PatchSourceKey, IndexedPatchSource>,
    opaque_sources: usize,
    malformed_table: bool,
    unresolved_external: bool,
}

/// Local patch candidates and the reasons their selection is incomplete.
pub(crate) struct RustCargoLocalPatchCandidates {
    /// The boolean marks a candidate whose selection is uncertain.
    pub(crate) directories: Vec<(PathBuf, bool)>,
    pub(crate) incomplete: Option<String>,
    pub(crate) unknown_path_base: bool,
}

impl RustCargoPatchIndex {
    pub(crate) fn uncertain(&self, key: &PatchSourceKey) -> bool {
        let own = self.sources.get(key);
        self.malformed_table
            || self.unresolved_external
            || own.is_some_and(|source| source.unclassifiable)
            || self.opaque_sources
                > usize::from(matches!(key, PatchSourceKey::Opaque(_)) && own.is_some())
            || (matches!(key, PatchSourceKey::Opaque(_))
                && self.sources.len() > usize::from(own.is_some()))
    }

    pub(crate) fn contains(&self, key: &PatchSourceKey, name: &str) -> bool {
        self.sources
            .get(key)
            .is_some_and(|source| source.names.contains_key(name))
    }

    pub(crate) fn patches(
        &self,
        key: &PatchSourceKey,
    ) -> impl Iterator<Item = &RustCargoConfigPatch> {
        self.sources
            .get(key)
            .into_iter()
            .flat_map(|source| &source.patches)
    }

    pub(crate) fn local_directories<E>(
        &self,
        project_root: &Path,
        check: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<RustCargoLocalPatchCandidates, E> {
        let mut incomplete = self
            .malformed_table
            .then(|| "unclassifiable Cargo patch table".to_owned());
        let mut result = Vec::new();
        let mut unknown_path_base = false;
        for (key, source) in &self.sources {
            check()?;
            let uncertain = self.uncertain(key);
            if uncertain {
                incomplete.get_or_insert_with(|| "unclassifiable Cargo patch entry".to_owned());
            }
            for patch in &source.patches {
                check()?;
                for _ in patch.entry.keys() {
                    check()?;
                }
                if !cargo_dependency_table_fields_known(&patch.entry) {
                    incomplete.get_or_insert_with(|| "unclassified Cargo patch entry".to_owned());
                }
                if crate::cargo_routes::cargo_path_table_base_unknown(&patch.entry) {
                    unknown_path_base = true;
                    continue;
                }
                if let Some(path) = patch.entry.get("path") {
                    if patch.path_unproved() {
                        unknown_path_base = true;
                        continue;
                    }
                    let Some(path) = path.as_str() else {
                        incomplete.get_or_insert_with(|| "invalid Cargo patch path".to_owned());
                        continue;
                    };
                    if let Some(path) = crate::cargo_routes::cargo_selected_path(
                        project_root,
                        &patch.base,
                        Path::new(path),
                    ) {
                        result.push((path, uncertain));
                    } else {
                        incomplete
                            .get_or_insert_with(|| "Cargo patch path escapes selection".to_owned());
                    }
                }
            }
        }
        Ok(RustCargoLocalPatchCandidates {
            directories: result,
            incomplete,
            unknown_path_base,
        })
    }
}

/// Unknown dependency keys may change local resolution (for example the
/// unstable `base` path-bases key), so closure proofs cannot ignore them.
pub(crate) fn cargo_dependency_fields_known(value: &toml::Value) -> bool {
    value.is_str()
        || value
            .as_table()
            .is_some_and(cargo_dependency_table_fields_known)
}

fn cargo_dependency_table_fields_known(table: &toml::Table) -> bool {
    table.keys().all(|key| {
        matches!(
            key.as_str(),
            "version"
                | "registry"
                | "registry-index"
                | "git"
                | "branch"
                | "tag"
                | "rev"
                | "path"
                | "package"
                | "optional"
                | "default-features"
                | "default_features"
                | "features"
                | "workspace"
                | "artifact"
                | "lib"
                | "target"
                | "public"
        )
    })
}

/// Cargo gives the crates.io shorthand and its index URL one source identity.
/// Cargo compares parsed patch URLs, including paths, query and fragment.
/// Named or unparseable sources stay uncertain rather than excluding a candidate.
fn same_patch_source_key(left: &PatchSourceKey, right: &PatchSourceKey) -> Option<bool> {
    match (left, right) {
        (PatchSourceKey::Url(left), PatchSourceKey::Url(right)) => Some(left == right),
        (PatchSourceKey::Opaque(left), PatchSourceKey::Opaque(right)) if left == right => {
            Some(true)
        }
        _ => None,
    }
}

pub(crate) fn same_patch_source(left: &str, right: &str) -> Option<bool> {
    same_patch_source_key(&patch_source_key(left), &patch_source_key(right))
}

/// Manifest patch tables differ from layered configuration: after Cargo parses
/// them in raw-key order, a later source alias replaces the entire prior table.
/// Keep the original raw key so the result does not depend on TOML map order.
#[derive(Default)]
pub(crate) struct RustCargoManifestPatchIndex<'a> {
    sources: std::collections::BTreeMap<PatchSourceKey, (&'a str, &'a toml::Value)>,
    opaque_sources: usize,
    malformed: bool,
    preparse_incomplete: bool,
    pub(crate) unknown_path_base: bool,
}

impl<'a> RustCargoManifestPatchIndex<'a> {
    pub(crate) fn new<E>(
        patch: Option<&'a toml::Value>,
        check: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut index = Self::default();
        let Some(patch) = patch else { return Ok(index) };
        let Some(sources) = patch.as_table() else {
            index.malformed = true;
            return Ok(index);
        };
        for (raw, entries) in sources {
            check()?;
            // Cargo parses entries, including path bases, before it replaces
            // aliases. Retain those gaps even for a discarded table.
            if let Some(entries) = entries.as_table() {
                for entry in entries.values() {
                    check()?;
                    if let Some(table) = entry.as_table() {
                        for _ in table.keys() {
                            check()?;
                        }
                        if table.get("package").is_some_and(|value| !value.is_str()) {
                            index.preparse_incomplete = true;
                        }
                        if crate::cargo_routes::cargo_path_table_base_unknown(table) {
                            index.unknown_path_base = true;
                        }
                    } else if !entry.is_str() {
                        index.preparse_incomplete = true;
                    }
                }
            } else {
                index.preparse_incomplete = true;
            }
            let key = patch_source_key(raw);
            if !index.sources.contains_key(&key) && matches!(&key, PatchSourceKey::Opaque(_)) {
                index.opaque_sources += 1;
            }
            match index.sources.entry(key) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert((raw, entries));
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    if raw.as_str() > slot.get().0 {
                        slot.insert((raw, entries));
                    }
                }
            }
        }
        Ok(index)
    }

    pub(crate) fn sources(&self) -> impl Iterator<Item = (&PatchSourceKey, &'a toml::Value)> + '_ {
        self.sources.iter().map(|(key, (_, value))| (key, *value))
    }

    pub(crate) fn get(&self, key: &PatchSourceKey) -> Option<&'a toml::Value> {
        self.sources.get(key).map(|(_, value)| *value)
    }

    pub(crate) fn uncertain(&self, key: &PatchSourceKey) -> bool {
        let own = self.sources.contains_key(key);
        self.malformed
            || self.preparse_incomplete
            || self.unknown_path_base
            || self.opaque_sources > usize::from(matches!(key, PatchSourceKey::Opaque(_)) && own)
            || (matches!(key, PatchSourceKey::Opaque(_)) && self.sources.len() > usize::from(own))
    }

    pub(crate) fn unclassifiable(&self, key: &PatchSourceKey) -> bool {
        self.uncertain(key)
            || self.get(key).is_some_and(|entries| {
                entries.as_table().is_none_or(|entries| {
                    entries.values().any(|entry| {
                        entry.as_table().is_none_or(|table| {
                            table.get("package").is_some_and(|value| !value.is_str())
                        })
                    })
                })
            })
    }

    pub(crate) fn malformed(&self) -> bool {
        self.malformed || self.preparse_incomplete
    }
}

/// Select one manifest source without building the all-sources index on every
/// dependency lookup. Only matching aliases need entry-level inspection.
pub(crate) struct RustCargoManifestPatchSelection<'a> {
    pub(crate) entries: Option<&'a toml::Value>,
    uncertain: bool,
}

impl<'a> RustCargoManifestPatchSelection<'a> {
    pub(crate) fn new(patch: Option<&'a toml::Value>, source: &str) -> Self {
        let mut selected = Self {
            entries: None,
            uncertain: false,
        };
        let Some(patch) = patch else { return selected };
        let Some(sources) = patch.as_table() else {
            selected.uncertain = true;
            return selected;
        };
        let wanted = patch_source_key(source);
        let mut winner: Option<&str> = None;
        for (raw, entries) in sources {
            match same_patch_source_key(&wanted, &patch_source_key(raw)) {
                Some(false) => continue,
                None => {
                    selected.uncertain = true;
                    continue;
                }
                Some(true) => {}
            }
            if let Some(entries) = entries.as_table() {
                for entry in entries.values() {
                    if let Some(table) = entry.as_table() {
                        selected.uncertain |=
                            table.get("package").is_some_and(|value| !value.is_str())
                                || crate::cargo_routes::cargo_path_table_base_unknown(table);
                    } else if !entry.is_str() {
                        selected.uncertain = true;
                    }
                }
            } else {
                selected.uncertain = true;
            }
            if winner.is_none_or(|old| raw.as_str() > old) {
                winner = Some(raw);
                selected.entries = Some(entries);
            }
        }
        selected
    }

    pub(crate) fn unclassifiable(&self) -> bool {
        self.uncertain
            || self.entries.is_some_and(|entries| {
                entries.as_table().is_none_or(|entries| {
                    entries.values().any(|entry| {
                        entry.as_table().is_none_or(|table| {
                            table.get("package").is_some_and(|value| !value.is_str())
                        })
                    })
                })
            })
    }
}

pub(crate) fn unclassifiable_patch_entries(patch: Option<&toml::Value>, source: &str) -> bool {
    let Some(patch) = patch else { return false };
    let Some(sources) = patch.as_table() else {
        return true;
    };
    sources.iter().any(
        |(candidate, entries)| match same_patch_source(source, candidate) {
            Some(false) => false,
            None => true,
            Some(true) => entries.as_table().is_none_or(|entries| {
                entries.values().any(|entry| {
                    entry.as_table().is_none_or(|table| {
                        table
                            .get("package")
                            .is_some_and(|package| !package.is_str())
                    })
                })
            }),
        },
    )
}

/// Recorded inputs that prevent the standard-root proof from closing.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RustStandardRootConfigGap {
    ExternalConfigurationNotModeled {
        label: String,
        sha256: [u8; 32],
        bytes: u64,
    },
    MalformedConfiguration(String),
    ProfileRustflags,
    /// rustc can expand an argument file the certificate has not acquired.
    RustcArgumentFile,
    /// A rustc flag can inject crate-level attributes.
    RustcCrateAttribute,
    /// A rebuilt standard library does not prove the shipped sysroot identity.
    BuildStd,
    /// The configured target is custom, invalid, or otherwise unknown.
    UnknownTarget,
    RustcWrapper,
    RustcWorkspaceWrapper,
    Rustc,
    PathsOverride,
    SourceReplacement,
    Replace,
    /// A selected Cargo package-table alias whose role discovery cannot model.
    UnmodeledProjectManifest(String),
    /// Cargo accepts legacy dependency syntax which discovery does not model.
    LegacyDependencySyntax(String),
    /// A selected invocation-directory configuration was not evaluated.
    UnevaluatedInvocationConfiguration(String),
    /// A target edition cannot be shown to agree with the package edition.
    UnprovableTargetEdition(String),
    UnclassifiedConfiguration,
}

pub(crate) fn profile_has_rustflags(value: &toml::Value) -> bool {
    // Cargo reads profile rustflags in a profile, its `build-override`, or a
    // `package.<spec>` override. A profile or package that is only named
    // `rustflags` sets none.
    let sets = |table: &toml::Value| table.get("rustflags").is_some();
    value.as_table().is_some_and(|profiles| {
        profiles.values().any(|profile| {
            sets(profile)
                || profile.get("build-override").is_some_and(sets)
                || profile
                    .get("package")
                    .and_then(toml::Value::as_table)
                    .is_some_and(|packages| packages.values().any(sets))
        })
    })
}

/// The Cargo configuration files of one workspace, keyed by the directory
/// that holds their `.cargo` directory, relative to the project root.
#[derive(Clone, Default)]
pub struct RustCargoConfiguration {
    files: HashMap<PathBuf, RustCargoConfigDocument>,
    base_layers: Vec<(PathBuf, RustCargoConfigDocument)>,
    acquisition_complete: bool,
    unclassified_inputs: bool,
    recorded: Option<acquired::RustCargoAcquiredConfigView>,
    shared_reads: Option<acquired::SharedRustCargoConfigReads>,
    recorded_layers: std::collections::BTreeMap<PathBuf, Vec<(PathBuf, RustCargoConfigDocument)>>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RustCargoConfiguration {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::{allocated_table_slot_bytes, btree_map_slot_bytes};
        let files =
            allocated_table_slot_bytes::<(PathBuf, RustCargoConfigDocument)>(self.files.capacity())
                .saturating_add(
                    self.files
                        .iter()
                        .map(|(path, doc)| {
                            allocation_size(path.capacity()).saturating_add(
                                doc.retained_bytes()
                                    .saturating_sub(std::mem::size_of_val(doc)),
                            )
                        })
                        .sum::<usize>(),
                );
        let layers = self
            .base_layers
            .retained_bytes()
            .saturating_sub(std::mem::size_of_val(&self.base_layers));
        let recorded = self.recorded.as_ref().map_or(0, |view| {
            view.retained_bytes()
                .saturating_sub(std::mem::size_of_val(view))
        });
        let recorded_layers = btree_map_slot_bytes(&self.recorded_layers).saturating_add(
            self.recorded_layers
                .iter()
                .map(|(path, layers)| {
                    allocation_size(path.capacity()).saturating_add(
                        layers
                            .retained_bytes()
                            .saturating_sub(std::mem::size_of_val(layers)),
                    )
                })
                .sum::<usize>(),
        );
        std::mem::size_of::<Self>()
            .saturating_add(files)
            .saturating_add(layers)
            .saturating_add(recorded)
            .saturating_add(recorded_layers)
    }
}

impl std::fmt::Debug for RustCargoConfiguration {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RustCargoConfiguration")
            .field("local_layers", &self.files.len())
            .field("base_layers", &self.base_layers.len())
            .field("acquisition_complete", &self.acquisition_complete)
            .field("unclassified_inputs", &self.unclassified_inputs)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static STANDARD_ROOT_PROJECTION_COMPUTATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn standard_root_projection_computations(reset: bool) -> usize {
    STANDARD_ROOT_PROJECTION_COMPUTATIONS.with(|count| {
        let value = count.get();
        if reset {
            count.set(0);
        }
        value
    })
}

impl RustCargoConfiguration {
    /// Add acquired Cargo-home/above-root layers, shallowest first. Their
    /// labels are logical provenance, not filesystem paths to open. External
    /// source overrides are classified but never routed as workspace paths.
    pub fn with_base_layers(
        mut self,
        layers: impl IntoIterator<Item = (PathBuf, RustCargoConfigDocument)>,
    ) -> Self {
        for (label, mut document) in layers {
            document.external_paths();
            self.base_layers.push((label, document));
        }
        self
    }

    /// Exact extern flags found in reconstructed local layers. An owner may
    /// be incomplete precisely because these flags are present, so its
    /// fail-closed boolean alone cannot attribute the reason.
    pub fn standard_root_recorded_extern_rustflags(&self, directory: &Path) -> bool {
        self.levels(directory).iter().any(|(_, document)| {
            document
                .build("rustflags")
                .into_iter()
                .chain(document.target_rustflags().map(|(_, flags)| flags))
                .any(|flags| rustflags_have_extern(&rustflags(Some(flags.clone()))))
        }) || self
            .recorded
            .as_ref()
            .and_then(|view| view.owner(directory))
            .is_some_and(|owner| owner.complete && owner.has_extern_flags)
    }

    /// A recorded, complete configuration for unit tests of consumers that
    /// require an acquired owner (no files, no gaps).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_test_recorded(directory: &Path) -> Self {
        use crate::cargo_config::acquired::{
            RustCargoAcquiredConfigView, RustCargoConfigOwnerFacts,
        };
        let owner = RustCargoConfigOwnerFacts {
            workspace: directory.to_path_buf(),
            targets: Vec::new(),
            target_configured: false,
            target_defining: Vec::new(),
            target_unsupported: false,
            build_mode: RustStdlibBuildMode::Prebuilt,
            cfg_atoms: BTreeSet::new(),
            host_cfg_atoms: BTreeSet::new(),
            has_extern_flags: false,
            source_effect: RustCargoConfigSourceEffect::Preserves,
            complete: true,
            external_source_unresolved: false,
            local_layers: Vec::new(),
        };
        let view = RustCargoAcquiredConfigView {
            host_triple: String::new(),
            owners: [(directory.to_path_buf(), owner)].into_iter().collect(),
            local_inputs: std::collections::BTreeMap::new(),
            reads: Vec::new(),
            complete: true,
        };
        Self::from_acquired_view(&view, std::iter::empty())
    }

    /// Identity of the reconstructed recorded rows, including external absence.
    pub fn standard_root_read_projection(&self) -> Option<[u8; 32]> {
        self.recorded.as_ref().map(|view| {
            #[cfg(any(test, feature = "test-support"))]
            STANDARD_ROOT_PROJECTION_COMPUTATIONS.with(|count| count.set(count.get() + 1));
            view.digest_with_reads(self.recorded_reads(view))
        })
    }

    fn recorded_reads<'a>(
        &'a self,
        view: &'a acquired::RustCargoAcquiredConfigView,
    ) -> &'a [acquired::RustCargoConfigRead] {
        self.shared_reads
            .as_deref()
            .map_or(view.reads.as_slice(), |reads| reads.as_slice())
    }

    /// Configuration for the build as configured by recorded inputs. Process
    /// RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS, RUSTC_WRAPPER, and uncaptured
    /// command-line `--config` or `-Z` overrides are outside this certificate.
    /// The modeled build invokes Cargo at the workspace root or a member-package
    /// directory. Other invocation directories and ignored member configuration
    /// outside the selection are outside the claim.
    /// `None` means acquisition failed.
    pub fn standard_root_gaps(&self, directory: &Path) -> Option<Vec<RustStandardRootConfigGap>> {
        use RustStandardRootConfigGap as Gap;
        use acquired::{RustCargoConfigReadFailure as Failure, RustCargoConfigReadState as State};
        let view = self.recorded.as_ref()?;
        let owner = view.owner(directory)?;
        let reads = self.recorded_reads(view);
        let mut gaps = Vec::new();
        let mut malformed = false;
        for read in reads {
            match &read.state {
                State::Unavailable {
                    reason: Failure::Malformed | Failure::Unclassifiable,
                } => {
                    // A malformed acquired document is content; a failed
                    // snapshot/hash read has no corresponding File and is an
                    // operational refusal even when it shares this reason.
                    if !reads.iter().any(|candidate| {
                        candidate.label == read.label
                            && matches!(&candidate.state, State::File { .. })
                    }) {
                        return None;
                    }
                    malformed = true;
                    gaps.push(Gap::MalformedConfiguration(read.label.clone()));
                }
                State::Unavailable { .. } => return None,
                State::File { sha256, bytes }
                    if read.label.starts_with("cargo-home/")
                        || read.label.starts_with("ancestor[") =>
                {
                    gaps.push(Gap::ExternalConfigurationNotModeled {
                        label: read.label.clone(),
                        sha256: *sha256,
                        bytes: *bytes,
                    });
                }
                _ => {}
            }
        }
        if !view.complete && !malformed {
            return None;
        }
        if owner.build_mode == RustStdlibBuildMode::BuildStd {
            gaps.push(Gap::BuildStd);
        }
        if owner.target_unsupported || (owner.target_configured && owner.targets.is_empty()) {
            gaps.push(Gap::UnknownTarget);
        }
        for (_, document) in self.levels(directory) {
            if document
                .build("rustflags")
                .into_iter()
                .chain(document.target_rustflags().map(|(_, flags)| flags))
                .any(|flags| {
                    rustflags(Some(flags.clone()))
                        .iter()
                        .any(|argument| rustflag_changes_target_or_sysroot(argument))
                })
            {
                gaps.push(Gap::UnknownTarget);
            }
            if document
                .build("rustflags")
                .into_iter()
                .chain(document.target_rustflags().map(|(_, flags)| flags))
                .any(|flags| {
                    rustflags(Some(flags.clone()))
                        .iter()
                        .any(|flag| flag.starts_with('@'))
                })
            {
                gaps.push(Gap::RustcArgumentFile);
            }
            if document
                .build("rustflags")
                .into_iter()
                .chain(document.target_rustflags().map(|(_, flags)| flags))
                .any(|flags| {
                    let flags = rustflags(Some(flags.clone()));
                    flags.iter().enumerate().any(|(i, flag)| {
                        flag.starts_with("-Zcrate-attr")
                            || (flag == "-Z"
                                && flags
                                    .get(i + 1)
                                    .is_some_and(|value| value.starts_with("crate-attr")))
                    })
                })
            {
                gaps.push(Gap::RustcCrateAttribute);
            }
            if document
                .build("rustflags")
                .into_iter()
                .chain(document.target_rustflags().map(|(_, flags)| flags))
                .any(|flags| {
                    let flags = rustflags(Some(flags.clone()));
                    flags.iter().enumerate().any(|(i, flag)| {
                        flag.starts_with("-Z")
                            && !flag.starts_with("-Zcrate-attr")
                            && !(flag == "-Z"
                                && flags
                                    .get(i + 1)
                                    .is_some_and(|value| value.starts_with("crate-attr")))
                    })
                })
            {
                gaps.push(Gap::UnclassifiedConfiguration);
            }
            if document
                .value
                .get("profile")
                .is_some_and(profile_has_rustflags)
            {
                gaps.push(Gap::ProfileRustflags);
            }
            for (key, gap) in [
                ("rustc-wrapper", Gap::RustcWrapper),
                ("rustc-workspace-wrapper", Gap::RustcWorkspaceWrapper),
                ("rustc", Gap::Rustc),
            ] {
                if document.build(key).is_some() {
                    gaps.push(gap);
                }
            }
            if document.value.contains_key("paths") {
                gaps.push(Gap::PathsOverride);
            }
            // Source definitions and replacements are not part of the
            // selected manifest link chain.
            if document.value.contains_key("source") {
                gaps.push(Gap::SourceReplacement);
            }
            if document.value.contains_key("replace") {
                gaps.push(Gap::Replace);
            }
        }
        if !owner.complete && gaps.is_empty() {
            gaps.push(Gap::UnclassifiedConfiguration);
        }
        Some(gaps)
    }

    /// Acquired selected paths whose local configuration was evaluated for this root.
    pub fn standard_root_local_layers(
        &self,
        directory: &Path,
    ) -> Option<&[acquired::RustCargoLocalLayerRef]> {
        self.recorded
            .as_ref()?
            .owner(directory)
            .map(|owner| owner.local_layers.as_slice())
    }

    /// Complete means both the acquisition boundary and every applicable
    /// included document are established and interpretable.
    pub fn acquisition_is_complete(&self, directory: &Path) -> bool {
        if let Some(view) = &self.recorded {
            return view.complete && view.owner(directory).is_some_and(|owner| owner.complete);
        }
        self.acquisition_complete
            && !self.unclassified_inputs
            && self.levels(directory).iter().all(|(_, document)| {
                document.source_effect() != RustCargoConfigSourceEffect::Unknown
            })
    }

    /// Cargo resolves the dependency graph before rustc consumes rustflags.
    /// The closure includes all optional, dev, build and target-specific local
    /// edges, including those enabled by `--cfg`. If it ever prunes by cfg,
    /// flags must become a topology input again. This weaker fact never
    /// establishes the standard-root certificate itself.
    pub fn reaching_closure_flags_only_unclassified(&self, directory: &Path) -> bool {
        if let Some(view) = &self.recorded {
            if !view.complete || view.owner(directory).is_none() {
                return false;
            }
        } else if !self.acquisition_complete || self.unclassified_inputs {
            return false;
        }
        self.levels(directory).iter().all(|(_, document)| {
            let mut document = (*document).clone();
            if let Some(build) = document
                .value
                .get_mut("build")
                .and_then(toml::Value::as_table_mut)
            {
                build.remove("rustflags");
            }
            if let Some(targets) = document
                .value
                .get_mut("target")
                .and_then(toml::Value::as_table_mut)
            {
                for target in targets
                    .iter_mut()
                    .filter_map(|(_, value)| value.as_table_mut())
                {
                    target.remove("rustflags");
                }
            }
            document.source_effect() != RustCargoConfigSourceEffect::Unknown
        })
    }

    /// Supply the acquisition result, not an assumption about absent files.
    /// True requires every applicable Cargo layer/include to have been checked.
    pub fn with_acquisition_complete(mut self, complete: bool) -> Self {
        self.acquisition_complete = complete;
        if let Some(view) = &mut self.recorded {
            view.complete = complete;
        }
        self
    }

    /// Mark an input that could not be parsed/classified; no extracted absence
    /// from the remaining documents can certify its effect.
    pub fn with_unclassified_inputs(mut self) -> Self {
        self.unclassified_inputs = true;
        self
    }

    /// The build mode from the same parsed/merged settings as build.target.
    /// A partial view never establishes prebuilt stdlib certification.
    pub fn stdlib_build_mode(&self, directory: &Path) -> RustStdlibBuildMode {
        if let Some(view) = &self.recorded {
            return view
                .owner(directory)
                .filter(|_| self.acquisition_is_complete(directory))
                .map_or(RustStdlibBuildMode::Unknown, |owner| owner.build_mode);
        }
        if !self.acquisition_is_complete(directory) {
            return RustStdlibBuildMode::Unknown;
        }
        let mut mode = RustStdlibBuildMode::Prebuilt;
        for (_, file) in self.levels(directory) {
            if file.source_effect() == RustCargoConfigSourceEffect::Unknown {
                return RustStdlibBuildMode::Unknown;
            }
            match file.stdlib_build_mode_setting() {
                RustStdlibBuildMode::Unknown => return RustStdlibBuildMode::Unknown,
                RustStdlibBuildMode::BuildStd => mode = RustStdlibBuildMode::BuildStd,
                RustStdlibBuildMode::Prebuilt => {}
            }
        }
        mode
    }

    /// Whether the completely acquired view preserves dependency source identity.
    /// Selected snapshots alone cannot rule out an include or an external layer.
    pub fn source_effect(&self, directory: &Path) -> RustCargoConfigSourceEffect {
        if let Some(view) = &self.recorded {
            return view
                .owner(directory)
                .filter(|_| self.acquisition_is_complete(directory))
                .map_or(RustCargoConfigSourceEffect::Unknown, |owner| {
                    owner.source_effect
                });
        }
        if !self.acquisition_is_complete(directory) {
            return RustCargoConfigSourceEffect::Unknown;
        }
        let mut effect = RustCargoConfigSourceEffect::Preserves;
        for (_, file) in self.levels(directory) {
            match file.source_effect() {
                RustCargoConfigSourceEffect::Unknown => {
                    return RustCargoConfigSourceEffect::Unknown;
                }
                RustCargoConfigSourceEffect::Changes => {
                    effect = RustCargoConfigSourceEffect::Changes
                }
                RustCargoConfigSourceEffect::Preserves => {}
            }
        }
        effect
    }

    /// Project-relative candidate paths, bounded exactly like configuration levels.
    /// The caller records absence too; each level's legacy file takes precedence.
    pub fn candidate_paths(directory: &Path) -> Vec<(PathBuf, PathBuf)> {
        directory
            .ancestors()
            .map(|level| {
                (
                    level.join(".cargo/config"),
                    level.join(".cargo/config.toml"),
                )
            })
            .collect()
    }

    /// Collect parsed configuration files by their project-relative paths.
    /// Where one `.cargo` directory holds both files, Cargo reads the legacy
    /// `config` and ignores `config.toml`.
    pub fn from_files(files: impl IntoIterator<Item = (PathBuf, RustCargoConfigDocument)>) -> Self {
        let mut by_directory = HashMap::<PathBuf, (bool, RustCargoConfigDocument)>::default();
        for (path, document) in files {
            assert!(
                is_cargo_configuration_path(&path),
                "{path:?} is not a Cargo configuration file"
            );
            let directory = path
                .parent()
                .and_then(Path::parent)
                .expect("a configuration file sits in a .cargo directory")
                .to_path_buf();
            let legacy = path.file_name().is_some_and(|name| name == "config");
            let replaces = by_directory
                .get(&directory)
                .is_none_or(|(present_is_legacy, _)| legacy && !present_is_legacy);
            if replaces {
                by_directory.insert(directory, (legacy, document));
            }
        }
        Self {
            recorded: None,
            shared_reads: None,
            recorded_layers: Default::default(),
            acquisition_complete: false,
            unclassified_inputs: false,
            base_layers: Vec::new(),
            files: by_directory
                .into_iter()
                .map(|(directory, (_, document))| (directory, document))
                .collect(),
        }
    }

    /// The files Cargo reads for a build started in `directory`, shallowest
    /// first, so that merging in order lets a deeper file win.
    fn levels<'a>(&'a self, directory: &'a Path) -> Vec<(&'a Path, &'a RustCargoConfigDocument)> {
        fn append<'a>(
            levels: &mut Vec<(&'a Path, &'a RustCargoConfigDocument)>,
            base: &'a Path,
            document: &'a RustCargoConfigDocument,
        ) {
            for (base, included) in &document.included {
                levels.push((base, included));
            }
            levels.push((base, document));
        }
        if self.recorded.is_some() {
            return self
                .recorded_layers
                .get(directory)
                .into_iter()
                .flatten()
                .map(|(base, document)| (base.as_path(), document))
                .collect();
        }
        let mut levels = Vec::new();
        for (label, document) in &self.base_layers {
            append(&mut levels, label, document);
        }
        let local = directory
            .ancestors()
            .filter_map(|level| self.files.get(level).map(|document| (level, document)))
            .collect::<Vec<_>>();
        for (base, document) in local.into_iter().rev() {
            append(&mut levels, base, document);
        }
        levels
    }

    /// Cargo owners whose applicable layers were acquired together. A missing
    /// recorded view exposes no additional contexts and cannot certify absence.
    pub fn acquired_owner_directories(&self) -> Vec<&Path> {
        self.recorded
            .as_ref()
            .into_iter()
            .flat_map(|view| view.owners.keys().map(PathBuf::as_path))
            .collect()
    }

    /// Unavailable or overridden sources cannot certify feature isolation.
    pub(crate) fn may_override_feature_sources(&self, directory: &Path) -> bool {
        !self.acquisition_is_complete(directory)
            || self.unresolved_external_patch_sources(directory)
            || self.levels(directory).iter().any(|(_, document)| {
                document.value.contains_key("paths")
                    || document.value.contains_key("replace")
                    || document.value.contains_key("source")
                    || document.patch().is_some()
            })
    }

    /// Whether a build in `directory` may take a dependency from a package that no
    /// manifest names by path. An external layer keeps only that it may do so.
    /// Unlike [`Self::may_override_feature_sources`], unclassified rustflags such
    /// as `--extern` itself do not count, but any other unclassified setting does.
    pub(crate) fn may_redirect_dependencies(&self, directory: &Path) -> bool {
        !self.reaching_closure_flags_only_unclassified(directory)
            || self.unresolved_external_patch_sources(directory)
            || self.levels(directory).iter().any(|(_, document)| {
                !document.includes_resolved
                    || ["paths", "source", "patch", "replace"]
                        .iter()
                        .any(|key| document.value.contains_key(*key))
            })
    }

    /// Whether every selected configuration layer preserves a registry package's
    /// identity. A paths override has no package identity until its manifest is
    /// selected, so its presence cannot certify an external package.
    pub fn preserves_registry_package(&self, directory: &Path, package: &str) -> bool {
        if !self.acquisition_is_complete(directory) {
            return false;
        }
        if self.recorded.as_ref().is_some_and(|view| {
            view.owner(directory)
                .is_none_or(|owner| !owner.complete || owner.external_source_unresolved)
        }) {
            return false;
        }
        self.levels(directory).iter().all(|(_, document)| {
            let patched = document
                .patch()
                .and_then(toml::Value::as_table)
                .is_some_and(|sources| {
                    sources.values().any(|entries| {
                        entries.as_table().is_some_and(|entries| {
                            entries.iter().any(|(name, entry)| {
                                name == package
                                    || entry.get("package").and_then(toml::Value::as_str)
                                        == Some(package)
                            })
                        })
                    })
                });
            let paths = document.value.get("paths");
            // Source replacement alone preserves package identities and checksums.
            !patched && paths.is_none_or(|paths| paths.as_array().is_some_and(Vec::is_empty))
        })
    }

    /// Refuse an extern-prelude absence proof if any workspace configuration
    /// layer can supply an extern. Checking all target tables is conservative
    /// when target selection is undecided. topology_digest covers these flags.
    pub fn has_extern_flags(&self, directory: &Path) -> bool {
        if let Some(view) = &self.recorded {
            return !self.acquisition_is_complete(directory)
                || view
                    .owner(directory)
                    .is_none_or(|owner| owner.has_extern_flags);
        }
        self.levels(directory).iter().any(|(_, document)| {
            document
                .build("rustflags")
                .into_iter()
                .chain(document.target_rustflags().map(|(_, flags)| flags))
                .any(|flags| rustflags_have_extern(&rustflags(Some(flags.clone()))))
        })
    }

    /// The cfg set Cargo compiles a build started in `directory` with: the
    /// build target's cfg values, `test` and `debug_assertions` (the selected
    /// default for every workspace member), and the `--cfg` flags of the
    /// rustflags that apply.
    ///
    /// A target rustc does not know, such as a custom target file, has no
    /// described values, so every target cfg stays unknown. So do the values
    /// of a build for several targets, whose crate rows hold one cfg set: only
    /// the flags every target's build sets are in it.
    pub fn cfg_atoms(&self, directory: &Path) -> BTreeSet<String> {
        if let Some(view) = &self.recorded {
            return view
                .owner(directory)
                .filter(|_| self.acquisition_is_complete(directory))
                .map_or_else(uncertain_cfg_atoms, |owner| owner.cfg_atoms.clone());
        }
        let levels = self.levels(directory);
        let targets = self.build_targets(directory);
        tagged_cfg_atoms(Some(ReadConfiguration {
            levels: &levels,
            targets: &targets,
        }))
        .into_iter()
        .map(|(_, atom)| atom)
        .collect()
    }

    fn build_targets(&self, directory: &Path) -> Vec<String> {
        let mut targets = self.configured_build_targets(directory).0;
        if targets.is_empty() {
            targets.push(HOST_TRIPLE.to_string());
        }
        targets
    }

    /// The `build.target` values a build started in `directory` compiles for,
    /// merged across the files Cargo reads, and the directories whose file
    /// sets `build.target`, shallowest first. No targets means the build
    /// compiles for the host.
    pub fn configured_build_targets<'a>(
        &'a self,
        directory: &'a Path,
    ) -> (Vec<String>, Vec<&'a Path>) {
        if let Some(view) = &self.recorded {
            return view.owner(directory).map_or_else(
                || (Vec::new(), Vec::new()),
                |owner| {
                    let targets = if owner.target_unsupported {
                        vec![UNSUPPORTED_BUILD_TARGET.to_owned()]
                    } else {
                        owner.targets.clone()
                    };
                    (
                        targets,
                        owner.target_defining.iter().map(PathBuf::as_path).collect(),
                    )
                },
            );
        }
        let levels = self.levels(directory);
        let defining = levels
            .iter()
            .filter(|(_, file)| file.build("target").is_some())
            .map(|(level, _)| *level)
            .collect();
        let targets = match merged(levels.iter().filter_map(|(_, file)| file.build("target"))) {
            Some(toml::Value::Array(items)) => items
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(toml::Value::String(target)) => vec![target],
            _ => Vec::new(),
        };
        (targets, defining)
    }

    /// The build a target compiled with `cfg_atoms(directory)` describes,
    /// under the same acquisition rule: a recorded view that cannot establish
    /// the directory's configuration names no build.
    pub fn compile_context(&self, directory: &Path) -> RustCompileContext {
        if self.recorded.is_some() && !self.acquisition_is_complete(directory) {
            return RustCompileContext::Unavailable;
        }
        match self.configured_build_targets(directory).0.as_slice() {
            [] => RustCompileContext::Target(None),
            [triple] if triple != UNSUPPORTED_BUILD_TARGET => {
                RustCompileContext::Target(Some(triple.clone()))
            }
            _ => RustCompileContext::Unavailable,
        }
    }

    /// The build a host-only unit compiled with `host_cfg_atoms(directory)`
    /// describes, under the same acquisition rule.
    pub fn host_compile_context(&self, directory: &Path) -> RustCompileContext {
        if self.recorded.is_some() && !self.acquisition_is_complete(directory) {
            RustCompileContext::Unavailable
        } else {
            RustCompileContext::Host
        }
    }

    /// Target dependency tables follow the configured build targets. If the
    /// targets disagree, one placement cannot prove whether the edge is active.
    pub fn dependency_predicate(&self, directory: &Path, key: &str) -> Option<bool> {
        if self.recorded.is_some() && !self.acquisition_is_complete(directory) {
            return None;
        }
        let mut outcomes = self
            .build_targets(directory)
            .into_iter()
            .map(|target| target_dependency_predicate(&target, key));
        let first = outcomes.next().expect("a build has a target")?;
        outcomes
            .all(|outcome| outcome == Some(first))
            .then_some(first)
    }

    /// Cargo dependency-table selection for host-only units. Like Cargo, this
    /// ignores test/feature cfgs and evaluates target predicates only. The host
    /// triple comes from the recorded view, the same value its digest hashes
    /// (#12604); only a configuration without a recorded view uses the
    /// compile-time triple directly.
    pub fn host_dependency_predicate(&self, key: &str) -> Option<bool> {
        let host = self
            .recorded
            .as_ref()
            .map_or(HOST_TRIPLE, |view| view.host_triple.as_str());
        target_dependency_predicate(host, key)
    }

    /// Host-only units use the host cfg set even for a configured cross build.
    pub(crate) fn host_cfg_atoms(&self, directory: &Path) -> BTreeSet<String> {
        if let Some(view) = &self.recorded {
            return view
                .owner(directory)
                .filter(|_| self.acquisition_is_complete(directory))
                .map_or_else(uncertain_cfg_atoms, |owner| owner.host_cfg_atoms.clone());
        }
        let levels = self.levels(directory);
        tagged_cfg_atoms(Some(ReadConfiguration {
            levels: &levels,
            targets: &[HOST_TRIPLE.to_string()],
        }))
        .into_iter()
        .map(|(_, atom)| atom)
        .collect()
    }

    /// Replayed external source settings have no retained source/key details.
    /// They may shadow any manifest patch; local snapshots cannot prove their absence.
    pub(crate) fn unresolved_external_patch_sources(&self, directory: &Path) -> bool {
        self.recorded.as_ref().is_some_and(|view| {
            view.owner(directory)
                .is_none_or(|owner| owner.external_source_unresolved)
        })
    }

    /// Refuse patch-name proofs if a recorded entry cannot be classified.
    pub(crate) fn has_unclassifiable_patches(&self, directory: &Path, source: &str) -> bool {
        self.levels(directory)
            .iter()
            .any(|(_, document)| unclassifiable_patch_entries(document.value.get("patch"), source))
    }

    /// The `[patch.<source>]` entries of the configuration Cargo reads for a
    /// build started in `directory`, each merged across the files that define
    /// it.
    pub(crate) fn patches(&self, directory: &Path, source: &str) -> Vec<RustCargoConfigPatch> {
        let mut patches = Vec::<RustCargoConfigPatch>::new();
        for (base, file) in self.levels(directory) {
            for (name, entry) in file
                .patch()
                .and_then(toml::Value::as_table)
                .into_iter()
                .flatten()
                .filter(|(candidate, _)| same_patch_source(source, candidate) == Some(true))
                .filter_map(|(_, entries)| entries.as_table())
                .flatten()
            {
                let Some(entry) = entry.as_table() else {
                    continue;
                };
                let index = match patches.iter().position(|patch| patch.name == *name) {
                    Some(index) => index,
                    None => {
                        patches.push(RustCargoConfigPatch {
                            name: name.clone(),
                            entry: toml::Table::new(),
                            base: base.to_path_buf(),
                            path_selected: false,
                        });
                        patches.len() - 1
                    }
                };
                let patch = &mut patches[index];
                for (key, value) in entry {
                    if key == "path" {
                        patch.base = base.to_path_buf();
                        patch.path_selected = file.workspace_paths;
                    }
                    let value = merged([patch.entry.get(key), Some(value)].into_iter().flatten())
                        .expect("one value at least");
                    patch.entry.insert(key.clone(), value);
                }
            }
        }
        patches
    }

    /// Parse and merge each source and patch entry once, retaining each path's
    /// defining configuration directory and all source-classification gaps.
    pub(crate) fn patch_index<E>(
        &self,
        directory: &Path,
        check: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<RustCargoPatchIndex, E> {
        let mut index = RustCargoPatchIndex {
            unresolved_external: self.unresolved_external_patch_sources(directory),
            ..RustCargoPatchIndex::default()
        };
        for (base, file) in self.levels(directory) {
            check()?;
            let Some(value) = file.patch() else { continue };
            let Some(sources) = value.as_table() else {
                index.malformed_table = true;
                continue;
            };
            for (source_name, entries) in sources {
                check()?;
                let key = patch_source_key(source_name);
                if !index.sources.contains_key(&key) && matches!(key, PatchSourceKey::Opaque(_)) {
                    index.opaque_sources += 1;
                }
                let source = index.sources.entry(key).or_default();
                let Some(entries) = entries.as_table() else {
                    source.unclassifiable = true;
                    continue;
                };
                for (name, entry) in entries {
                    check()?;
                    let Some(entry) = entry.as_table() else {
                        source.unclassifiable = true;
                        continue;
                    };
                    if entry
                        .get("package")
                        .is_some_and(|package| !package.is_str())
                    {
                        source.unclassifiable = true;
                    }
                    let position = match source.names.get(name) {
                        Some(position) => *position,
                        None => {
                            let position = source.patches.len();
                            source.names.insert(name.clone(), position);
                            source.patches.push(RustCargoConfigPatch {
                                name: name.clone(),
                                entry: toml::Table::new(),
                                base: base.to_path_buf(),
                                path_selected: false,
                            });
                            position
                        }
                    };
                    let patch = &mut source.patches[position];
                    for (key, value) in entry {
                        check()?;
                        if key == "path" {
                            patch.base = base.to_path_buf();
                            patch.path_selected = file.workspace_paths;
                        }
                        if let toml::Value::Array(deeper) = value {
                            if !matches!(patch.entry.get(key), Some(toml::Value::Array(_))) {
                                patch
                                    .entry
                                    .insert(key.clone(), toml::Value::Array(Vec::new()));
                            }
                            let Some(toml::Value::Array(items)) = patch.entry.get_mut(key) else {
                                unreachable!("array inserted above");
                            };
                            for item in deeper {
                                check()?;
                                items.push(item.clone());
                            }
                        } else {
                            patch.entry.insert(key.clone(), value.clone());
                        }
                    }
                }
            }
        }
        Ok(index)
    }
}

/// The build target a recorded view names when it cannot represent the
/// configured one.
const UNSUPPORTED_BUILD_TARGET: &str = "bifrost-unsupported-target";

/// Which build a target's cfg set describes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustCompileContext {
    /// A build script or a host-platform crate, which Cargo compiles for the
    /// host whatever `build.target` says.
    Host,
    /// The configured build target: `None` when the configuration sets no
    /// `build.target`, so the build compiles for whichever host runs it, and
    /// `Some` for exactly one configured triple.
    Target(Option<String>),
    /// The configuration names no single build: several `build.target`
    /// values, a target the recorded view cannot represent, or a
    /// configuration whose acquisition is incomplete.
    Unavailable,
}

/// The target triple a build that names no target compiles for.
pub fn host_target_triple() -> &'static str {
    HOST_TRIPLE
}

/// The `target_os` and `target_arch` of a target rustc knows, or `None` for
/// a target it does not, such as a custom target file.
pub fn builtin_target_platform(target: &str) -> Option<(&'static str, &'static str)> {
    let info = get_builtin_target_by_triple(target)?;
    // rustc spells a bare-metal target's absent operating system "none".
    Some((
        info.os.as_ref().map_or("none", |os| os.as_str()),
        info.arch.as_str(),
    ))
}

/// Cargo's merge of one key's values, shallowest first: two arrays join with
/// the deeper items last, and any other deeper value replaces the shallower.
fn merged<'a>(values: impl IntoIterator<Item = &'a toml::Value>) -> Option<toml::Value> {
    values.into_iter().fold(None, |merged, value| {
        Some(match (merged, value) {
            (Some(toml::Value::Array(mut items)), toml::Value::Array(deeper)) => {
                items.extend(deeper.iter().cloned());
                toml::Value::Array(items)
            }
            (_, value) => value.clone(),
        })
    })
}

/// Target keys whose absent values are false for a fully described target.
pub(crate) const TARGET_CFG_KEYS: &[&str] = &[
    "target_os",
    "target_arch",
    "target_family",
    "target_pointer_width",
    "target_endian",
    "target_has_atomic",
    "target_env",
];

/// Internal marker: a merged context no longer has a complete set for this key.
pub(crate) fn open_target_key_marker(key: &str) -> String {
    format!("?open {key}")
}

/// Whether a described set retains the complete values for this closed key.
pub(crate) fn closed_key_decided(atoms: &BTreeSet<String>, key: &str) -> bool {
    TARGET_CFG_KEYS.contains(&key) && !atoms.contains(&open_target_key_marker(key))
}

/// The cfg values of a target rustc knows, as `key = "value"` atoms with the
/// bare `unix` and `windows` its families imply. A target rustc does not know
/// has none.
fn target_cfg_atoms(target: &str) -> BTreeSet<String> {
    let Some(info) = get_builtin_target_by_triple(target) else {
        return BTreeSet::new();
    };
    let TargetInfo {
        os,
        arch,
        env,
        families,
        pointer_width,
        endian,
        has_atomics,
        ..
    } = info;
    let endian = match endian {
        Endian::little => "little",
        Endian::big => "big",
    };
    let mut atoms = BTreeSet::from([
        // rustc spells a bare-metal target's absent operating system "none".
        format!(
            "target_os = {:?}",
            os.as_ref().map_or("none", |os| os.as_str())
        ),
        format!("target_arch = {:?}", arch.as_str()),
        format!(
            "target_env = {:?}",
            env.as_ref().map_or("", |env| env.as_str())
        ),
        format!("target_pointer_width = \"{pointer_width}\""),
        format!("target_endian = {endian:?}"),
    ]);
    for family in families.iter().map(|family| family.as_str()) {
        atoms.insert(format!("target_family = {family:?}"));
        if matches!(family, "unix" | "windows") {
            atoms.insert(family.to_string());
        }
    }
    for atomic in has_atomics.iter() {
        atoms.insert(format!("target_has_atomic = {:?}", atomic.to_string()));
    }
    atoms
}

/// The `--cfg` atoms of the rustflags Cargo passes when it builds for
/// `target`: every matching `target.<triple>.rustflags` and
/// `target.<cfg>.rustflags` joined or, when they hold no flag,
/// `build.rustflags`.
///
/// A `cfg(...)` key whose match depends on what the target atoms do not
/// decide (a target feature, a custom cfg) is undecided. Its flags are left
/// out, and when no other key's flags apply, so are `build.rustflags`,
/// because whether Cargo falls back to them is unknown.
fn rustflag_cfg_atoms(
    levels: &[(&Path, &RustCargoConfigDocument)],
    target: &str,
    target_atoms: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut keys = levels
        .iter()
        .flat_map(|(_, file)| file.target_rustflags().map(|(key, _)| key.as_str()))
        .collect::<Vec<_>>();
    keys.sort_unstable();
    keys.dedup();
    // Cargo names a custom target file's target by its file stem.
    let target_name = match Path::new(target).extension() {
        Some(extension) if extension == "json" => Path::new(target)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("a UTF-8 path with an extension has a UTF-8 stem"),
        _ => target,
    };
    let mut flags = Vec::new();
    let mut undecided = false;
    for key in keys {
        let applies = if key.starts_with("cfg(") {
            // Cargo rejects a configuration whose key does not parse.
            Expression::parse(key).map_or(Some(false), |expression| {
                expression.eval(|predicate| cfg_key_predicate(predicate, target_atoms))
            })
        } else {
            Some(key == target_name)
        };
        match applies {
            Some(true) => flags.extend(rustflags(merged(levels.iter().filter_map(|(_, file)| {
                file.target_rustflags()
                    .find_map(|(candidate, flags)| (candidate == key).then_some(flags))
            })))),
            Some(false) => {}
            None => undecided = true,
        }
    }
    if flags.is_empty() {
        if undecided {
            return BTreeSet::new();
        }
        flags = rustflags(merged(
            levels
                .iter()
                .filter_map(|(_, file)| file.build("rustflags")),
        ));
    }
    let mut atoms = BTreeSet::new();
    let mut arguments = flags.iter();
    while let Some(argument) = arguments.next() {
        let spec = if argument == "--cfg" {
            arguments.next().map(String::as_str)
        } else {
            argument.strip_prefix("--cfg=")
        };
        if let Some(atom) = spec.and_then(cfg_flag_atom) {
            atoms.insert(atom);
        }
    }
    atoms
}

/// Inspect parsed flag values, never Rust source syntax. Both rustc spellings
/// introduce an extern, even when its value is missing or malformed.
fn rustflags_have_extern(flags: &[String]) -> bool {
    flags
        .iter()
        .any(|flag| flag == "--extern" || flag.starts_with("--extern="))
}

/// Rustflags as Cargo reads them: an array of arguments, or one string of
/// arguments separated by whitespace.
fn rustflags(value: Option<toml::Value>) -> Vec<String> {
    match value {
        Some(toml::Value::Array(items)) => items
            .iter()
            .filter_map(toml::Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(toml::Value::String(flags)) => flags.split_whitespace().map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

/// The placeholder a recorded view stores for a build target it cannot
/// describe (for example a custom target specification file).
const UNSUPPORTED_TARGET: &str = "bifrost-unsupported-target";

fn target_dependency_predicate(target: &str, key: &str) -> Option<bool> {
    // Nothing is known about an undescribed target: a literal key cannot be
    // compared with it, and a cfg expression is decided only where it does not
    // depend on target facts (empty atoms leave every target predicate
    // undecided, so `cfg(any())` is still false).
    let undescribed = target == UNSUPPORTED_TARGET;
    if key.starts_with("cfg(") {
        let atoms = if undescribed {
            BTreeSet::new()
        } else {
            target_cfg_atoms(target)
        };
        Expression::parse(key)
            .ok()?
            .eval(|predicate| cfg_key_predicate(predicate, &atoms))
    } else if undescribed {
        None
    } else {
        Some(key == target)
    }
}

/// Whether a predicate of a `target.<cfg>` key holds for the target, the way
/// Cargo matches the key against `rustc --print cfg`: target values from the
/// described atoms, `debug_assertions` on, and no test harness, proc-macro
/// crate or feature.
fn cfg_key_predicate(predicate: &Predicate<'_>, target_atoms: &BTreeSet<String>) -> Option<bool> {
    let (key, value) = match predicate {
        Predicate::DebugAssertions => return Some(true),
        Predicate::Test | Predicate::ProcMacro | Predicate::Feature(_) => return Some(false),
        Predicate::TargetFeature(_) | Predicate::Flag(_) | Predicate::KeyValue { .. } => {
            return None;
        }
        Predicate::Target(TargetPredicate::Env(env)) => ("target_env", env.as_str().to_string()),
        Predicate::Target(TargetPredicate::Os(os)) => ("target_os", os.as_str().to_string()),
        Predicate::Target(TargetPredicate::Arch(arch)) => {
            ("target_arch", arch.as_str().to_string())
        }
        // `unix` and `windows` parse as families too.
        Predicate::Target(TargetPredicate::Family(family)) => {
            ("target_family", family.as_str().to_string())
        }
        Predicate::Target(TargetPredicate::PointerWidth(width)) => {
            ("target_pointer_width", width.to_string())
        }
        Predicate::Target(TargetPredicate::Endian(endian)) => (
            "target_endian",
            match endian {
                Endian::little => "little",
                Endian::big => "big",
            }
            .to_string(),
        ),
        Predicate::Target(TargetPredicate::HasAtomic(atomic)) => {
            ("target_has_atomic", atomic.to_string())
        }
        Predicate::Target(_) => return None,
    };
    debug_assert!(TARGET_CFG_KEYS.contains(&key));
    if target_atoms.contains(&format!("{key} = {value:?}")) {
        Some(true)
    } else if crate::cfg::describes_target(|atom| target_atoms.contains(atom))
        && closed_key_decided(target_atoms, key)
    {
        Some(false)
    } else {
        None
    }
}

/// The atom one `--cfg` flag sets, spelled as source cfg predicates are:
/// `name`, or `name = "value"`. rustc refuses a flag that sets a built-in
/// target cfg, and so does this.
fn cfg_flag_atom(spec: &str) -> Option<String> {
    let expression = Expression::parse(spec).ok()?;
    let mut predicates = expression.predicates();
    let predicate = predicates.next()?;
    if predicates.next().is_some() {
        return None;
    }
    match predicate {
        Predicate::Flag(name) => Some(name.to_string()),
        Predicate::KeyValue { key, val } => Some(format!("{key} = {val:?}")),
        Predicate::Feature(name) => Some(format!("feature = {name:?}")),
        Predicate::Test => Some("test".to_string()),
        Predicate::DebugAssertions => Some("debug_assertions".to_string()),
        Predicate::ProcMacro => Some("proc_macro".to_string()),
        Predicate::Target(_) | Predicate::TargetFeature(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_sources_compare_cargo_url_identity() {
        let source = "https://github.com/orgA/project";
        for alias in [
            "https://GITHUB.COM/orgA/project",
            "https://github.com:443/orgA/project",
            "https://github.com/orgA/x/../project",
        ] {
            assert_eq!(same_patch_source(source, alias), Some(true));
        }
        for different in [
            "https://github.com/orgB/other",
            "https://github.com/orgA/other",
            "https://github.com/orga/PROJECT",
            "https://github.com/orgA/project.git",
            "https://github.com/orgA/project/",
            "http://github.com/orgA/project",
            "https://github.com/orgA/project?x=1",
            "https://github.com/orgA/project#x",
        ] {
            assert_eq!(same_patch_source(source, different), Some(false));
        }
        assert_eq!(
            same_patch_source("crates-io", "https://github.com/rust-lang/crates.io-index"),
            Some(true)
        );
        assert_eq!(same_patch_source("crates-io", "private-registry"), None);
    }

    fn configuration(files: &[(&str, &str)]) -> RustCargoConfiguration {
        RustCargoConfiguration::from_files(files.iter().map(|(path, source)| {
            (
                PathBuf::from(path),
                RustCargoConfigDocument::from_source_bytes(source.as_bytes()).unwrap(),
            )
        }))
    }

    #[test]
    fn shared_acquired_reads_preserve_answers_and_charge_until_last_config_drops() {
        use acquired::{
            RustCargoAcquiredConfigView, RustCargoConfigRead, RustCargoConfigReadFailure,
            RustCargoConfigReadState, charged_rust_cargo_config_reads,
        };
        use brokk_bifrost_core::retention_budget::{RetainedBytes, RetentionBudget};

        let budget = RetentionBudget::for_tests();
        let mut view = RustCargoAcquiredConfigView::default();
        view.owners.insert(
            PathBuf::new(),
            RustCargoConfiguration::default()
                .with_acquisition_complete(true)
                .acquired_owner_facts(Path::new(""), PathBuf::new(), Vec::new()),
        );
        let label = format!("ancestor[0]/{}", "x".repeat(4096));
        view.reads = vec![
            RustCargoConfigRead {
                label: label.clone(),
                state: RustCargoConfigReadState::File {
                    sha256: [3; 32],
                    bytes: 3,
                },
            },
            RustCargoConfigRead {
                label: label.clone(),
                state: RustCargoConfigReadState::Unavailable {
                    reason: RustCargoConfigReadFailure::Malformed,
                },
            },
            RustCargoConfigRead {
                label,
                state: RustCargoConfigReadState::File {
                    sha256: [4; 32],
                    bytes: 4,
                },
            },
        ];
        let regular = RustCargoConfiguration::from_acquired_view(&view, std::iter::empty());
        let backing = charged_rust_cargo_config_reads(&budget, view.reads.clone());
        let charged = budget.accounted_bytes();
        assert!(charged >= 3 * 4096);
        let mut point_view = view.clone();
        point_view.reads.clear();
        let shared = RustCargoConfiguration::from_acquired_view_with_shared_reads(
            &point_view,
            std::iter::empty(),
            backing.clone(),
        );
        assert_eq!(
            shared.standard_root_read_projection(),
            regular.standard_root_read_projection()
        );
        assert_eq!(
            shared.standard_root_gaps(Path::new("")),
            regular.standard_root_gaps(Path::new(""))
        );
        assert!(shared.retained_bytes() + 3 * 4096 < regular.retained_bytes());
        let second = shared.clone();
        drop(backing);
        drop(shared);
        assert_eq!(budget.accounted_bytes(), charged);
        drop(second);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: unmodeled Cargo settings could certify a standard root"
    )]
    fn standard_root_configuration_refuses_recorded_unmodeled_inputs() {
        use acquired::{
            RustCargoAcquiredConfigView, RustCargoConfigRead, RustCargoConfigReadState,
            RustCargoLocalInputRef, RustCargoLocalLayerRef,
        };
        let path = PathBuf::from(".cargo/config.toml");
        let source =
            "[profile.dev]\nrustflags=['--extern=core=custom']\n[build]\nrustc-wrapper='wrapper'\n";
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        let plain =
            configuration(&[(".cargo/config.toml", source)]).with_acquisition_complete(true);
        let mut view = RustCargoAcquiredConfigView {
            complete: true,
            ..Default::default()
        };
        view.owners.insert(
            PathBuf::new(),
            plain.acquired_owner_facts(
                Path::new(""),
                PathBuf::new(),
                vec![RustCargoLocalLayerRef {
                    path: path.clone(),
                    base: PathBuf::new(),
                }],
            ),
        );
        view.local_inputs.insert(
            path.clone(),
            RustCargoLocalInputRef {
                oid,
                present: Some(true),
            },
        );
        view.reads.push(RustCargoConfigRead {
            label: "ancestor[0]/config.toml".into(),
            state: RustCargoConfigReadState::Absent,
        });
        let recorded = RustCargoConfiguration::from_acquired_view(
            &view,
            [(path.as_path(), oid, Some(true), source.as_bytes())],
        );
        let gaps = recorded.standard_root_gaps(Path::new("")).unwrap();
        assert!(gaps.contains(&RustStandardRootConfigGap::ProfileRustflags));
        assert!(gaps.contains(&RustStandardRootConfigGap::RustcWrapper));
        let absent_digest = recorded.standard_root_read_projection();
        view.reads[0].state = RustCargoConfigReadState::File {
            sha256: [1; 32],
            bytes: 9,
        };
        let present = RustCargoConfiguration::from_acquired_view(
            &view,
            [(path.as_path(), oid, Some(true), source.as_bytes())],
        );
        assert_ne!(present.standard_root_read_projection(), absent_digest);
        assert!(
            present
                .standard_root_gaps(Path::new(""))
                .unwrap()
                .iter()
                .any(|gap| matches!(
                    gap,
                    RustStandardRootConfigGap::ExternalConfigurationNotModeled { .. }
                ))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: unknown unstable rustc flags cannot establish a standard root"
    )]
    fn unstable_rustflags_are_unclassified() {
        assert!(!classified_rustflags(&toml::Value::String(
            "-Zother".into()
        )));
        assert!(!classified_rustflags(&toml::Value::String(
            "-Z other".into()
        )));
        assert!(classified_rustflags(&toml::Value::String(
            "-C crate-attr".into()
        )));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: Cargo source and compiler overrides escaped standard-root certification"
    )]
    fn standard_root_classifies_other_recorded_overrides() {
        use acquired::{
            RustCargoAcquiredConfigView, RustCargoLocalInputRef, RustCargoLocalLayerRef,
        };
        for (source, expected) in [
            (
                "[build]\nrustflags=['--target','custom.json']",
                RustStandardRootConfigGap::UnknownTarget,
            ),
            (
                "[build]\nrustflags=['--target=custom.json']",
                RustStandardRootConfigGap::UnknownTarget,
            ),
            (
                "[build]\nrustflags=['--sysroot','custom']",
                RustStandardRootConfigGap::UnknownTarget,
            ),
            (
                "[build]\nrustflags=['--sysroot=custom']",
                RustStandardRootConfigGap::UnknownTarget,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags=['--target','custom.json']",
                RustStandardRootConfigGap::UnknownTarget,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags=['--target=custom.json']",
                RustStandardRootConfigGap::UnknownTarget,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags=['--sysroot','custom']",
                RustStandardRootConfigGap::UnknownTarget,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags=['--sysroot=custom']",
                RustStandardRootConfigGap::UnknownTarget,
            ),
            (
                "[build]\nrustflags=['-L','crate=path']",
                RustStandardRootConfigGap::UnclassifiedConfiguration,
            ),
            (
                "[build]\nrustflags=['-Lpath']",
                RustStandardRootConfigGap::UnclassifiedConfiguration,
            ),
            (
                "[build]\nrustflags=['--extern','core=path']",
                RustStandardRootConfigGap::UnclassifiedConfiguration,
            ),
            (
                "[build]\nrustflags=['--extern=core=path']",
                RustStandardRootConfigGap::UnclassifiedConfiguration,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags=['-L','crate=path']",
                RustStandardRootConfigGap::UnclassifiedConfiguration,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags=['-Lpath']",
                RustStandardRootConfigGap::UnclassifiedConfiguration,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags=['--extern','core=path']",
                RustStandardRootConfigGap::UnclassifiedConfiguration,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags=['--extern=core=path']",
                RustStandardRootConfigGap::UnclassifiedConfiguration,
            ),
            (
                "[build]\nrustflags=['@rustc.args']",
                RustStandardRootConfigGap::RustcArgumentFile,
            ),
            (
                "[build]\nrustflags='--cfg a @rustc.args'",
                RustStandardRootConfigGap::RustcArgumentFile,
            ),
            (
                "[target.'cfg(unix)']\nrustflags=['@rustc.args']",
                RustStandardRootConfigGap::RustcArgumentFile,
            ),
            (
                "[build]\nrustc-wrapper='wrapper'\nrustflags=['-Zother']",
                RustStandardRootConfigGap::UnclassifiedConfiguration,
            ),
            (
                "[build]\nrustflags=['-Zcrate-attr=no_std']",
                RustStandardRootConfigGap::RustcCrateAttribute,
            ),
            (
                "[build]\nrustflags=['-Z','crate-attr=no_core']",
                RustStandardRootConfigGap::RustcCrateAttribute,
            ),
            ("paths=['vendor']", RustStandardRootConfigGap::PathsOverride),
            (
                "[source.crates-io]\nreplace-with='mirror'",
                RustStandardRootConfigGap::SourceReplacement,
            ),
            (
                "[build]\nrustc-workspace-wrapper='wrapper'",
                RustStandardRootConfigGap::RustcWorkspaceWrapper,
            ),
            (
                "[build]\nrustc='compiler'",
                RustStandardRootConfigGap::Rustc,
            ),
            (
                "[replace]\n'foo:1.0.0'={path='foo'}",
                RustStandardRootConfigGap::Replace,
            ),
        ] {
            let path = PathBuf::from(".cargo/config.toml");
            let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
            let plain =
                configuration(&[(".cargo/config.toml", source)]).with_acquisition_complete(true);
            let mut view = RustCargoAcquiredConfigView {
                complete: true,
                ..Default::default()
            };
            view.owners.insert(
                PathBuf::new(),
                plain.acquired_owner_facts(
                    Path::new(""),
                    PathBuf::new(),
                    vec![RustCargoLocalLayerRef {
                        path: path.clone(),
                        base: PathBuf::new(),
                    }],
                ),
            );
            view.local_inputs.insert(
                path.clone(),
                RustCargoLocalInputRef {
                    oid,
                    present: Some(true),
                },
            );
            let config = RustCargoConfiguration::from_acquired_view(
                &view,
                [(path.as_path(), oid, Some(true), source.as_bytes())],
            );
            assert!(
                config
                    .standard_root_gaps(Path::new(""))
                    .unwrap()
                    .contains(&expected),
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: malformed acquired bytes and failed acquisition have different proof causes"
    )]
    fn standard_root_distinguishes_malformed_bytes_from_failed_acquisition() {
        use acquired::{
            RustCargoAcquiredConfigView, RustCargoConfigRead, RustCargoConfigReadFailure,
            RustCargoConfigReadState,
        };
        let mut view = RustCargoAcquiredConfigView::default();
        view.owners.insert(
            PathBuf::new(),
            RustCargoConfiguration::default()
                .with_acquisition_complete(true)
                .acquired_owner_facts(Path::new(""), PathBuf::new(), Vec::new()),
        );
        view.reads.push(RustCargoConfigRead {
            label: "workspace/.cargo/config.toml".into(),
            state: RustCargoConfigReadState::Unavailable {
                reason: RustCargoConfigReadFailure::Malformed,
            },
        });
        let failed = RustCargoConfiguration::from_acquired_view(&view, std::iter::empty());
        assert!(failed.standard_root_gaps(Path::new("")).is_none());
        view.reads.insert(
            0,
            RustCargoConfigRead {
                label: "workspace/.cargo/config.toml".into(),
                state: RustCargoConfigReadState::File {
                    sha256: [3; 32],
                    bytes: 3,
                },
            },
        );
        let malformed = RustCargoConfiguration::from_acquired_view(&view, std::iter::empty());
        assert!(
            malformed
                .standard_root_gaps(Path::new(""))
                .unwrap()
                .iter()
                .any(|gap| matches!(gap, RustStandardRootConfigGap::MalformedConfiguration(_)))
        );
    }

    fn digest(source: &str) -> [u8; 32] {
        RustCargoConfigDocument::from_source_bytes(source.as_bytes())
            .unwrap()
            .topology_digest()
    }

    #[test]
    fn config_debug_and_parse_errors_do_not_echo_credentials() {
        let source = "[registry]\ntoken='private-token-value'";
        let doc = RustCargoConfigDocument::from_source_bytes(source.as_bytes()).unwrap();
        assert!(!format!("{doc:?}").contains("private-token-value"));
        let error =
            RustCargoConfigDocument::from_source_bytes(b"token='private-token-value' invalid")
                .unwrap_err();
        assert!(!error.contains("private-token-value"));
        let includes = document("include='/private-home-value/settings'")
            .include_specs()
            .unwrap();
        assert!(!format!("{includes:?}").contains("private-home-value"));
        let configuration =
            configuration(&[]).with_base_layers([(PathBuf::from("private-home-value"), doc)]);
        assert!(!format!("{configuration:?}").contains("private-home-value"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12926: merged Cargo table classifications contradicted each other"
    )]
    fn source_identity_classification_is_closed() {
        for source in [
            "",
            "[build]\ntarget='x86_64-unknown-linux-gnu'",
            "[alias]\ncheck-all='check --all'",
            "[build]\nrustflags=['-Cmetadata=--extern=example-Lpath']",
            "[target.x86_64-unknown-linux-gnu]\nlinker='cc'",
            "[unstable]\nbuild-std=['std']",
            "[env]\nX='1'\nY={value='2',force=true,relative=true}",
            "[profile.release]\ndebug-assertions=true\n[profile.dev.build-override]\nopt-level=3",
            "[doc]\nbrowser='firefox'",
            "[cargo-new]\nvcs='none'",
            "[future-incompat-report]\nfrequency='always'",
            "[install]\nroot='/opt/tools'",
            "[cache]\nauto-clean-frequency='never'",
            "[gc.auto]\nfrequency='1 day'",
            "[credential-alias]\nmine=['helper','--flag']",
            "[registry]\nglobal-credential-providers=['cargo:token']",
            "[term]\ncolor='never'\n[http]\ntimeout=30",
            "[resolver]\nincompatible-rust-versions='fallback'",
            "[net]\noffline=true\nretry=2\ngit-fetch-with-cli=true",
            "[profile.rustflags]\nopt-level=1",
            "[profile.dev.package.rustflags]\nopt-level=1",
        ] {
            assert_eq!(
                configuration(&[(".cargo/config.toml", source)])
                    .with_acquisition_complete(true)
                    .source_effect(Path::new("")),
                RustCargoConfigSourceEffect::Preserves,
                "{source}"
            );
        }
        for source in [
            "[source.crates-io]\nreplace-with='local'",
            "[patch.crates-io]\nx={path='x'}",
            "paths=['vendor']",
            "[registries.alt]\nindex='https://example.invalid'",
            "[registry]\ndefault='alt'",
            "[registry]\nglobal-credential-providers='cargo:token'",
            "[registry]\nglobal-credential-providers=['cargo:token']\ndefault='alt'",
            "[env]\nX='1'\n[source.crates-io]\nreplace-with='local'",
        ] {
            assert_eq!(
                configuration(&[(".cargo/config.toml", source)])
                    .with_acquisition_complete(true)
                    .source_effect(Path::new("")),
                RustCargoConfigSourceEffect::Changes,
                "{source}"
            );
        }
        for source in [
            "[future]\nkey=true",
            "[build]\nfuture=true",
            "[build]\nrustflags=['--extern=log=other.rlib']",
            "[build]\nrustflags=['--extern','log=other.rlib']",
            "[build]\nrustflags='--extern=log=other.rlib'",
            "[build]\nrustflags='-L other'",
            "[build]\nrustflags='-Lother'",
            "[build]\nrustflags=['-L','other']",
            "[target.x86_64-unknown-linux-gnu]\nrustflags=['-Lother']",
            "[unstable]\nbuild-std=true",
            "[unstable]\nbuild-std=[]",
            "[unstable]\nunknown=true",
            "[resolver]\nunknown=true",
            "[resolver]\nincompatible-rust-versions=true",
            "[net]\nunknown=1",
            "[env]\nX=1",
            "[env]\nX={value='1',unknown=true}",
            "[profile]\nrelease=1",
            "[profile.dev]\nrustflags=['--cfg','x']",
            "[profile.dev.package.'*']\nrustflags=['--extern','log=other.rlib']",
            "[profile.dev.build-override]\nrustflags=['--extern','log=other.rlib']",
            "[build]\nrustflags=['@rustc.args']",
            "[build]\nrustflags='--cfg a @rustc.args'",
            "[build]\nrustflags=['--check-cfg','@rustc.args']",
            "[target.'cfg(unix)']\nrustflags=['@rustc.args']",
        ] {
            assert_eq!(
                configuration(&[(".cargo/config.toml", source)])
                    .with_acquisition_complete(true)
                    .source_effect(Path::new("")),
                RustCargoConfigSourceEffect::Unknown,
                "{source}"
            );
        }
    }

    #[test]
    fn argument_files_and_profile_rustflags_withdraw_certification() {
        for source in [
            "[build]\nrustflags=['@rustc.args']",
            "[target.x86_64-unknown-linux-gnu]\nrustflags='@rustc.args'",
            "[profile.dev]\nrustflags=['--extern','str=missing.rlib']",
        ] {
            let facts = configuration(&[(".cargo/config.toml", source)])
                .with_acquisition_complete(true)
                .acquired_owner_facts(Path::new(""), PathBuf::new(), Vec::new());
            assert!(!facts.complete && facts.has_extern_flags, "{source}");
        }
    }

    fn document(source: &str) -> RustCargoConfigDocument {
        RustCargoConfigDocument::from_source_bytes(source.as_bytes()).unwrap()
    }

    #[test]
    fn unresolved_includes_cannot_be_certified_by_a_complete_flag() {
        let configuration = configuration(&[(".cargo/config.toml", "include='overrides.toml'")])
            .with_acquisition_complete(true);
        assert!(!configuration.acquisition_is_complete(Path::new("")));
        assert_eq!(
            configuration.source_effect(Path::new("")),
            RustCargoConfigSourceEffect::Unknown
        );
        assert_eq!(
            configuration.stdlib_build_mode(Path::new("")),
            RustStdlibBuildMode::Unknown
        );
    }

    #[test]
    fn acquired_includes_keep_source_mode_flags_and_patch_bases() {
        let included = document(
            "[unstable]\nbuild-std=['std']\n[build]\nrustflags=['--cfg','included']\n[patch.crates-io]\nwidget={path='widget'}",
        );
        let root = document("include='overrides.toml'\n[build]\nrustflags=['--cfg','root']")
            .with_included_documents(vec![Some((PathBuf::from("config-dir"), included))])
            .unwrap();
        let configuration =
            RustCargoConfiguration::from_files([(PathBuf::from(".cargo/config.toml"), root)])
                .with_acquisition_complete(true);
        assert_eq!(
            configuration.source_effect(Path::new("")),
            RustCargoConfigSourceEffect::Changes
        );
        assert_eq!(
            configuration.stdlib_build_mode(Path::new("")),
            RustStdlibBuildMode::BuildStd
        );
        let atoms = configuration.cfg_atoms(Path::new(""));
        assert!(atoms.contains("included") && atoms.contains("root"));
        assert_eq!(
            configuration.patches(Path::new(""), "crates-io")[0].base,
            PathBuf::from("config-dir")
        );
    }

    #[test]
    fn acquired_include_identity_observes_effective_settings_and_patch_base() {
        let with = |source: &str, base: &str| {
            document("include='settings'")
                .with_included_documents(vec![Some((PathBuf::from(base), document(source)))])
                .unwrap()
                .topology_digest()
        };
        assert_ne!(
            with("[unstable]\nbuild-std=['std']", "config"),
            with("", "config")
        );
        assert_ne!(
            with("[patch.crates-io]\nx={path='x'}", "a"),
            with("[patch.crates-io]\nx={path='x'}", "b")
        );
    }

    #[test]
    fn cargo_home_layers_apply_outside_ancestor_filter_and_preserve_precedence() {
        let home = document(
            "[source.crates-io]\nreplace-with='elsewhere'\n[unstable]\nbuild-std=['std']\n[build]\ntarget='aarch64-apple-darwin'\nrustflags=['--cfg','home']\n[patch.crates-io]\nwidget={path='outside'}",
        );
        let configuration = configuration(&[(
            ".cargo/config.toml",
            "[build]\ntarget='x86_64-unknown-linux-gnu'\nrustflags=['--cfg','local']",
        )])
        .with_base_layers([(PathBuf::from("Cargo-home"), home)])
        .with_acquisition_complete(true);
        assert_eq!(
            configuration.source_effect(Path::new("nested")),
            RustCargoConfigSourceEffect::Changes
        );
        assert_eq!(
            configuration.stdlib_build_mode(Path::new("nested")),
            RustStdlibBuildMode::BuildStd
        );
        assert_eq!(
            configuration
                .configured_build_targets(Path::new("nested"))
                .0,
            vec!["x86_64-unknown-linux-gnu"]
        );
        let atoms = configuration.cfg_atoms(Path::new("nested"));
        assert!(atoms.contains("home") && atoms.contains("local"));
        let patches = configuration.patches(Path::new("nested"), "crates-io");
        assert_eq!(patches.len(), 1);
        assert!(!patches[0].path_selected);
        assert_eq!(patches[0].name, "widget");
    }

    #[test]
    fn missing_and_nested_includes_remain_explicit() {
        assert!(
            document("include='required'")
                .with_included_documents(vec![None])
                .is_err()
        );
        let optional = document("include=[{path='missing', optional=true}]")
            .with_included_documents(vec![None])
            .unwrap();
        assert_eq!(
            optional.source_effect(),
            RustCargoConfigSourceEffect::Preserves
        );
        let nested = document("include='nested'");
        assert!(
            document("include='outer'")
                .with_included_documents(vec![Some((PathBuf::new(), nested))])
                .is_err()
        );
    }

    #[test]
    fn source_identity_requires_acquired_includes_and_external_layers() {
        for source in [
            "",
            "include='overrides.toml'",
            "[build]\ntarget='x86_64-unknown-linux-gnu'",
        ] {
            let partial = configuration(&[(".cargo/config.toml", source)]);
            assert_eq!(
                partial.source_effect(Path::new("")),
                RustCargoConfigSourceEffect::Unknown
            );
        }
        assert_eq!(
            configuration(&[])
                .with_acquisition_complete(true)
                .source_effect(Path::new("")),
            RustCargoConfigSourceEffect::Preserves
        );
    }

    #[test]
    fn stdlib_build_mode_requires_complete_interpretable_acquisition() {
        let path = Path::new("");
        assert_eq!(
            configuration(&[]).stdlib_build_mode(path),
            RustStdlibBuildMode::Unknown
        );
        assert_eq!(
            configuration(&[])
                .with_acquisition_complete(true)
                .stdlib_build_mode(path),
            RustStdlibBuildMode::Prebuilt
        );
        assert_eq!(
            configuration(&[])
                .with_unclassified_inputs()
                .with_acquisition_complete(true)
                .stdlib_build_mode(path),
            RustStdlibBuildMode::Unknown
        );
        for (source, expected) in [
            (
                "[unstable]\nbuild-std=['std','core']",
                RustStdlibBuildMode::BuildStd,
            ),
            ("[unstable]\nbuild-std=[]", RustStdlibBuildMode::Unknown),
            ("[unstable]\nbuild-std=true", RustStdlibBuildMode::Unknown),
            ("[unknown]\nkey=true", RustStdlibBuildMode::Unknown),
        ] {
            let config = configuration(&[(".cargo/config.toml", source)]);
            assert_eq!(config.stdlib_build_mode(path), RustStdlibBuildMode::Unknown);
            assert_eq!(
                config
                    .with_acquisition_complete(true)
                    .stdlib_build_mode(path),
                expected
            );
        }
        let config = configuration(&[
            (".cargo/config.toml", "[unstable]\nbuild-std=['std']"),
            (
                "nested/.cargo/config.toml",
                "[build]\ntarget='aarch64-unknown-linux-gnu'",
            ),
        ])
        .with_acquisition_complete(true);
        assert_eq!(
            config.stdlib_build_mode(Path::new("nested")),
            RustStdlibBuildMode::BuildStd
        );
    }

    #[test]
    fn build_std_digest_is_conditional_and_observes_malformed_input() {
        let base = digest("[build]\ntarget='x86_64-unknown-linux-gnu'");
        // Explicitly reproduce the pre-change projection for an absent key.
        let mut old = toml::Table::new();
        old.insert(
            "build".into(),
            toml::Value::Table(toml::Table::from_iter([(
                "target".into(),
                toml::Value::String("x86_64-unknown-linux-gnu".into()),
            )])),
        );
        let old = crate::cargo_manifest::canonical_toml_digest(
            b"cargo configuration",
            &toml::Value::Table(old),
            |_, _| false,
        );
        assert_eq!(base, old);
        assert_ne!(
            base,
            digest("[build]\ntarget='x86_64-unknown-linux-gnu'\n[unstable]\nbuild-std=['std']")
        );
        assert_ne!(digest(""), digest("unstable=true"));
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#4460: a known target's target_has_atomic cfg left gated workspace modules unplaced"
    )]
    #[test]
    fn build_target_selects_that_target_cfg_set() {
        let atoms = configuration(&[(
            ".cargo/config.toml",
            "[build]\ntarget = \"x86_64-pc-windows-msvc\"\n",
        )])
        .cfg_atoms(Path::new(""));
        let expected = [
            "windows",
            "target_os = \"windows\"",
            "target_env = \"msvc\"",
            "target_arch = \"x86_64\"",
            "target_family = \"windows\"",
            "target_pointer_width = \"64\"",
            "target_endian = \"little\"",
            "target_has_atomic = \"8\"",
            "target_has_atomic = \"16\"",
            "target_has_atomic = \"32\"",
            "target_has_atomic = \"64\"",
            "target_has_atomic = \"128\"",
            "target_has_atomic = \"ptr\"",
            "test",
            "debug_assertions",
        ];
        assert_eq!(
            atoms,
            expected.into_iter().map(str::to_string).collect(),
            "{atoms:?}"
        );

        let bare_metal = configuration(&[(
            ".cargo/config",
            "[build]\ntarget = [\"thumbv7em-none-eabihf\"]\n",
        )])
        .cfg_atoms(Path::new(""));
        assert!(
            bare_metal.contains("target_os = \"none\""),
            "{bare_metal:?}"
        );
        assert!(
            !bare_metal
                .iter()
                .any(|atom| atom.starts_with("target_family"))
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#17935: target_env was unknown in manifest and source cfg"
    )]
    #[test]
    fn target_env_cfg_decisions_and_unknown_targets() {
        use crate::cfg::crate_activation;
        use crate::selected_context::RustSelectedActivation::{Active, Inactive, Unknown};
        use brokk_bifrost_core::analyzer::rust_facts::{RustCfgCondition, RustCfgInstruction};
        let condition = RustCfgCondition::Expression(
            vec![RustCfgInstruction::KeyValue {
                key: "target_env".into(),
                value: "musl".into(),
            }]
            .into_boxed_slice(),
        );
        for (target, expected, manifest) in [
            ("x86_64-unknown-linux-musl", Active, Some(true)),
            ("x86_64-unknown-linux-gnu", Inactive, Some(false)),
            ("unknown-custom-triple", Unknown, None),
        ] {
            assert_eq!(
                target_dependency_predicate(target, "cfg(target_env = \"musl\")"),
                manifest
            );
            assert_eq!(
                crate_activation(&target_cfg_atoms(target), &condition),
                expected
            );
        }
        let apple = target_cfg_atoms("aarch64-apple-darwin");
        assert!(apple.contains("target_env = \"\""));
        assert_eq!(
            target_dependency_predicate("aarch64-apple-darwin", "cfg(target_env = \"\")"),
            Some(true)
        );
    }

    #[brokk_bifrost_test_macros::hardwon("#17935: known empty target cfg sets became unknown")]
    #[test]
    fn empty_target_family_and_atomics_are_decided() {
        use crate::cfg::{crate_activation, crate_site_cfg_activation};
        use crate::selected_context::RustSelectedActivation::Inactive;
        use brokk_bifrost_core::analyzer::rust_facts::{RustCfgCondition, RustCfgInstruction};
        let thumb = target_cfg_atoms("thumbv7em-none-eabihf");
        assert!(thumb.contains("target_endian = \"little\""));
        assert!(
            !thumb
                .iter()
                .any(|atom| atom.starts_with("target_family = "))
        );
        let unix = RustCfgCondition::Atom("unix".into());
        assert_eq!(crate_activation(&thumb, &unix), Inactive);
        assert_eq!(crate_site_cfg_activation(&thumb, &unix).0, Inactive);
        assert_eq!(
            target_dependency_predicate("thumbv7em-none-eabihf", "cfg(unix)"),
            Some(false)
        );
        let target = "armv4t-none-eabi";
        let atoms = target_cfg_atoms(target);
        assert!(atoms.contains("target_endian = \"little\""));
        assert!(
            !atoms
                .iter()
                .any(|atom| atom.starts_with("target_has_atomic = "))
        );
        let atomic = RustCfgCondition::Expression(
            vec![RustCfgInstruction::KeyValue {
                key: "target_has_atomic".into(),
                value: "8".into(),
            }]
            .into_boxed_slice(),
        );
        assert_eq!(crate_activation(&atoms, &atomic), Inactive);
        assert_eq!(crate_site_cfg_activation(&atoms, &atomic).0, Inactive);
        assert_eq!(
            target_dependency_predicate(target, "cfg(target_has_atomic = \"8\")"),
            Some(false)
        );
    }

    #[brokk_bifrost_test_macros::hardwon("#17935: closed target keys need producer coverage")]
    #[test]
    fn target_cfg_closed_keys_are_produced() {
        let atoms = target_cfg_atoms("x86_64-unknown-linux-gnu");
        for key in TARGET_CFG_KEYS {
            assert!(
                atoms
                    .iter()
                    .any(|atom| atom.starts_with(&format!("{key} = "))),
                "missing {key}: {atoms:?}"
            );
        }
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#17935: intersecting targets retained a partial target description"
    )]
    #[test]
    fn target_env_multi_target_does_not_claim_a_description() {
        use crate::cfg::{crate_activation, crate_site_cfg_activation, intersect_cfg_atoms};
        use crate::selected_context::RustSelectedActivation::{Active, Inactive, Unknown};
        use brokk_bifrost_core::analyzer::rust_facts::{RustCfgCondition, RustCfgInstruction};
        let condition = |key: &str, value: &str| {
            RustCfgCondition::Expression(
                vec![RustCfgInstruction::KeyValue {
                    key: key.into(),
                    value: value.into(),
                }]
                .into_boxed_slice(),
            )
        };
        let check = |atoms: &BTreeSet<String>, key: &str, value: &str, expected| {
            let condition = condition(key, value);
            assert_eq!(
                crate_activation(atoms, &condition),
                expected,
                "{key} = {value:?}"
            );
            assert_eq!(
                crate_site_cfg_activation(atoms, &condition).0,
                if expected == Unknown {
                    Active
                } else {
                    expected
                },
                "site {key} = {value:?}"
            );
            let expr = Expression::parse(&format!("cfg({key} = {value:?})")).unwrap();
            let manifest = expr.eval(|predicate| cfg_key_predicate(predicate, atoms));
            assert_eq!(
                manifest,
                match expected {
                    Active => Some(true),
                    Inactive => Some(false),
                    Unknown => None,
                }
            );
        };
        let gnu = target_cfg_atoms("x86_64-unknown-linux-gnu");
        let musl = target_cfg_atoms("x86_64-unknown-linux-musl");
        let merged = intersect_cfg_atoms(&gnu, &musl);
        check(&merged, "target_endian", "little", Active);
        check(&merged, "target_os", "linux", Active);
        check(&merged, "target_os", "windows", Inactive);
        for env in ["gnu", "musl"] {
            check(&merged, "target_env", env, Unknown);
        }
        let arm = target_cfg_atoms("aarch64-unknown-linux-gnu");
        let cross_arch = intersect_cfg_atoms(&gnu, &arm);
        for arch in ["x86_64", "aarch64"] {
            check(&cross_arch, "target_arch", arch, Unknown);
        }
        check(&cross_arch, "target_os", "linux", Active);
        let folded = intersect_cfg_atoms(&merged, &gnu);
        check(&folded, "target_env", "gnu", Unknown);
        check(&folded, "target_os", "linux", Active);
        let mut fewer_atomics = gnu.clone();
        assert!(fewer_atomics.remove("target_has_atomic = \"64\""));
        let atomic_merge = intersect_cfg_atoms(&gnu, &fewer_atomics);
        for atomic in ["8", "16", "32", "ptr"] {
            check(&atomic_merge, "target_has_atomic", atomic, Active);
        }
        check(&atomic_merge, "target_has_atomic", "64", Unknown);
        let not_shared = RustCfgCondition::Expression(
            vec![
                RustCfgInstruction::KeyValue {
                    key: "target_has_atomic".into(),
                    value: "32".into(),
                },
                RustCfgInstruction::Not,
            ]
            .into_boxed_slice(),
        );
        assert_eq!(crate_activation(&atomic_merge, &not_shared), Inactive);
        assert_eq!(
            crate_site_cfg_activation(&atomic_merge, &not_shared).0,
            Inactive
        );
        let big = target_cfg_atoms("powerpc64-unknown-linux-gnu");
        assert!(big.contains("target_endian = \"big\""));
        let cross_endian = intersect_cfg_atoms(&gnu, &big);
        check(&cross_endian, "target_os", "windows", Inactive);
        for endian in ["little", "big"] {
            check(&cross_endian, "target_endian", endian, Unknown);
        }
        let unknown = target_cfg_atoms("unknown-custom-triple");
        let unknown_merge = intersect_cfg_atoms(&gnu, &unknown);
        for (key, value) in [
            ("target_env", "gnu"),
            ("target_os", "linux"),
            ("target_endian", "little"),
            ("target_family", "unix"),
            ("target_has_atomic", "32"),
            ("target_arch", "x86_64"),
            ("target_pointer_width", "64"),
        ] {
            check(&unknown_merge, key, value, Unknown);
        }
        assert_eq!(
            crate_activation(&unknown_merge, &RustCfgCondition::Atom("unix".into())),
            Unknown
        );
        let windows = target_cfg_atoms("x86_64-pc-windows-msvc");
        let mixed_family = intersect_cfg_atoms(&gnu, &windows);
        for family in ["unix", "windows"] {
            assert_eq!(
                crate_activation(&mixed_family, &RustCfgCondition::Atom(family.into())),
                Unknown
            );
            assert_eq!(
                crate_site_cfg_activation(&mixed_family, &RustCfgCondition::Atom(family.into())).0,
                Active
            );
            let expr = Expression::parse(&format!("cfg({family})")).unwrap();
            assert_eq!(
                expr.eval(|predicate| cfg_key_predicate(predicate, &mixed_family)),
                None
            );
        }
        let configured = configuration(&[(
            ".cargo/config.toml",
            "[build]\ntarget = [\"x86_64-unknown-linux-gnu\", \"x86_64-unknown-linux-musl\"]\n",
        )])
        .cfg_atoms(Path::new(""));
        assert_eq!(
            crate_activation(&configured, &condition("target_env", "musl")),
            Unknown
        );
    }

    #[test]
    fn unknown_acquisition_atoms_are_the_known_atoms_that_read_no_configuration() {
        let known = RustCargoConfiguration::default().cfg_atoms(Path::new(""));
        let host = RustCargoConfiguration::default().host_cfg_atoms(Path::new(""));
        let unknown = RustCargoConfiguration::unknown_acquired();
        let expected = BTreeSet::from([
            "test".to_string(),
            "debug_assertions".to_string(),
            crate::cfg::INCOMPLETE_FEATURES_ATOM.to_string(),
        ]);
        assert_eq!(unknown.cfg_atoms(Path::new("")), expected);
        assert_eq!(unknown.host_cfg_atoms(Path::new("")), expected);
        // Every known atom is either one the unknown set keeps (its source is
        // not the configuration) or a target or rustflag atom it leaves out.
        let target = target_cfg_atoms(HOST_TRIPLE);
        for atom in known.iter().chain(&host) {
            assert!(
                expected.contains(atom) || target.contains(atom),
                "{atom} is neither configuration-free nor a target atom"
            );
        }
        assert!(
            tagged_cfg_atoms(None)
                .iter()
                .all(|(source, _)| *source == CfgAtomSource::Defaults)
        );
    }

    #[test]
    fn an_unknown_or_multiple_target_describes_no_target_values() {
        for source in [
            "[build]\ntarget = \"custom-target.json\"\n",
            "[build]\ntarget = [\"x86_64-unknown-linux-gnu\", \"wasm32-unknown-unknown\"]\n",
        ] {
            let atoms = configuration(&[(".cargo/config.toml", source)]).cfg_atoms(Path::new(""));
            assert_eq!(
                atoms,
                BTreeSet::from(["test".to_string(), "debug_assertions".to_string()]),
                "{source}"
            );
        }
    }

    #[test]
    fn deeper_files_win_and_levels_stop_at_the_build_directory() {
        let configuration = configuration(&[
            (
                ".cargo/config.toml",
                "[build]\ntarget = \"x86_64-pc-windows-msvc\"\n",
            ),
            (
                "ws/.cargo/config.toml",
                "[build]\ntarget = \"aarch64-apple-darwin\"\n",
            ),
            (
                "ws/member/.cargo/config.toml",
                "[build]\ntarget = \"wasm32-unknown-unknown\"\n",
            ),
        ]);
        let workspace = configuration.cfg_atoms(Path::new("ws"));
        assert!(workspace.contains("target_os = \"macos\""), "{workspace:?}");
        let other = configuration.cfg_atoms(Path::new("other"));
        assert!(other.contains("target_os = \"windows\""), "{other:?}");
    }

    #[test]
    fn rustflags_cfgs_follow_cargo_precedence() {
        let cases: &[(&str, &[&str])] = &[
            (
                "[build]\nrustflags = [\"--cfg\", \"plain\", \"--cfg=valued=\\\"v\\\"\", \"-Copt-level=1\"]\n",
                &["plain", "valued = \"v\""],
            ),
            (
                "[build]\nrustflags = \"--cfg spaced --cfg feature=\\\"f\\\"\"\n",
                &["spaced", "feature = \"f\""],
            ),
            // A matching target table replaces build.rustflags.
            (
                "[build]\nrustflags = [\"--cfg\", \"from_build\"]\n\
                 [target.x86_64-unknown-linux-gnu]\nrustflags = [\"--cfg\", \"from_triple\"]\n\
                 [target.'cfg(unix)']\nrustflags = [\"--cfg\", \"from_unix\"]\n\
                 [target.'cfg(windows)']\nrustflags = [\"--cfg\", \"from_windows\"]\n\
                 [target.aarch64-apple-darwin]\nrustflags = [\"--cfg\", \"from_other\"]\n",
                &["from_triple", "from_unix"],
            ),
            // A target table without rustflags does not.
            (
                "[build]\nrustflags = [\"--cfg\", \"from_build\"]\n\
                 [target.x86_64-unknown-linux-gnu]\nlinker = \"clang\"\n",
                &["from_build"],
            ),
            // An undecided key leaves the fallback unknown.
            (
                "[build]\nrustflags = [\"--cfg\", \"from_build\"]\n\
                 [target.'cfg(target_feature = \"avx2\")']\nrustflags = [\"--cfg\", \"avx\"]\n",
                &[],
            ),
            // A built-in target cfg cannot be set by a flag.
            (
                "[build]\nrustflags = [\"--cfg\", \"target_os=\\\"redox\\\"\"]\n",
                &[],
            ),
        ];
        for (flags, expected) in cases {
            let source = flags.replacen(
                "[build]\n",
                "[build]\ntarget = \"x86_64-unknown-linux-gnu\"\n",
                1,
            );
            let atoms = configuration(&[(".cargo/config.toml", &source)]).cfg_atoms(Path::new(""));
            let host = target_cfg_atoms("x86_64-unknown-linux-gnu");
            let flags = atoms
                .iter()
                .filter(|atom| {
                    !host.contains(*atom) && !matches!(atom.as_str(), "test" | "debug_assertions")
                })
                .map(String::as_str)
                .collect::<Vec<_>>();
            let mut expected = expected.to_vec();
            expected.sort_unstable();
            assert_eq!(flags, expected, "{flags:?} from {atoms:?}");
        }
    }

    #[test]
    fn a_custom_target_file_matches_target_tables_by_its_stem() {
        let atoms = configuration(&[(
            ".cargo/config.toml",
            "[build]\ntarget = \"targets/x86_64-kernel.json\"\n\
             [target.x86_64-kernel]\nrustflags = [\"--cfg\", \"kernel\"]\n",
        )])
        .cfg_atoms(Path::new(""));
        assert_eq!(
            atoms,
            ["debug_assertions", "kernel", "test"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            "a custom target describes no values: {atoms:?}"
        );
    }

    #[test]
    fn rustflags_arrays_join_across_levels() {
        let atoms = configuration(&[
            (
                ".cargo/config.toml",
                "[build]\nrustflags = [\"--cfg\", \"outer\"]\n",
            ),
            (
                "ws/.cargo/config.toml",
                "[build]\nrustflags = [\"--cfg\", \"inner\"]\n",
            ),
        ])
        .cfg_atoms(Path::new("ws"));
        assert!(
            atoms.contains("outer") && atoms.contains("inner"),
            "{atoms:?}"
        );
    }

    #[test]
    fn manifest_patch_index_selects_whole_alias_table_with_linear_work() {
        let mut text = String::from(
            "[patch.crates-io]\ndiscarded='1'\n[patch.'https://github.com/rust-lang/crates.io-index']\nchosen={path='chosen'}\n",
        );
        for number in 0..128 {
            text.push_str(&format!(
                "[patch.'https://example.com/{number}']\nitem={{path='vendor/{number}'}}\n"
            ));
        }
        let document: toml::Value = toml::from_str(&text).unwrap();
        let mut checks = 0;
        let index = RustCargoManifestPatchIndex::new(document.get("patch"), &mut || {
            checks += 1;
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(index.sources().count(), 129);
        assert!(checks <= 128 * 4 + 12, "{checks}");
        let key = patch_source_key("crates-io");
        let selected = index.get(&key).unwrap();
        assert!(selected.get("chosen").is_some());
        assert!(selected.get("discarded").is_none());
        assert!(!index.unclassifiable(&key));

        let malformed: toml::Value = toml::from_str("[patch.crates-io]\ndiscarded=true\n[patch.'https://github.com/rust-lang/crates.io-index']\nchosen={path='chosen'}\n").unwrap();
        let index =
            RustCargoManifestPatchIndex::new(malformed.get("patch"), &mut || Ok::<(), ()>(()))
                .unwrap();
        assert!(index.unclassifiable(&key));
        let base: toml::Value = toml::from_str("[patch.crates-io]\ndiscarded={path='x',base='unknown'}\n[patch.'https://github.com/rust-lang/crates.io-index']\nchosen={path='chosen'}\n").unwrap();
        let index =
            RustCargoManifestPatchIndex::new(base.get("patch"), &mut || Ok::<(), ()>(())).unwrap();
        assert!(index.unknown_path_base);

        // A one-source route inspects the winner and matching aliases, not
        // every entry of unrelated sources.
        let unrelated: toml::Value = toml::from_str("[patch.crates-io]\nselected={path='selected'}\n[patch.'https://example.com/other']\nbad=true\n").unwrap();
        let selection = RustCargoManifestPatchSelection::new(unrelated.get("patch"), "crates-io");
        assert!(!selection.unclassifiable());
        assert!(selection.entries.unwrap().get("selected").is_some());
    }

    #[test]
    fn patch_index_groups_once_and_preserves_layer_merges() {
        const SOURCES: usize = 128;
        let mut outer = String::from(
            "[patch.crates-io]\nshared={path='outer',features=['outer']}\noverridden={path='old'}\n",
        );
        for number in 0..SOURCES {
            outer.push_str(&format!("item{number}={{path='many/{number}'}}\n"));
        }
        for number in 0..SOURCES {
            outer.push_str(&format!(
                "[patch.'https://example.com/repo/{number}']\nitem={{path='vendor/{number}'}}\n"
            ));
        }
        let inner = "[patch.'https://github.com/rust-lang/crates.io-index']\nshared={features=['inner']}\noverridden={path='new'}\n";
        let config = configuration(&[
            (".cargo/config.toml", &outer),
            ("ws/.cargo/config.toml", inner),
        ]);
        let mut checks = 0;
        let index = config
            .patch_index(Path::new("ws"), &mut || {
                checks += 1;
                Ok::<(), ()>(())
            })
            .unwrap();
        assert_eq!(index.sources.len(), SOURCES + 1);
        assert!(checks <= SOURCES * 7 + 32, "{checks}");
        let key = patch_source_key("crates-io");
        let indexed = &index.sources[&key].patches;
        let historical = config.patches(Path::new("ws"), "crates-io");
        assert_eq!(indexed.len(), historical.len());
        for (actual, expected) in indexed.iter().zip(&historical) {
            assert_eq!(actual.name, expected.name);
            assert_eq!(actual.entry, expected.entry);
            assert_eq!(actual.base, expected.base);
        }
        let shared = indexed.iter().find(|patch| patch.name == "shared").unwrap();
        assert_eq!(shared.base, Path::new(""));
        assert_eq!(shared.entry["features"].as_array().unwrap().len(), 2);
        let overridden = indexed
            .iter()
            .find(|patch| patch.name == "overridden")
            .unwrap();
        assert_eq!(overridden.base, Path::new("ws"));
        let RustCargoLocalPatchCandidates {
            directories: paths,
            incomplete,
            unknown_path_base,
        } = index
            .local_directories(Path::new(""), &mut || Ok::<(), ()>(()))
            .unwrap();
        assert!(incomplete.is_none());
        assert!(!unknown_path_base);
        assert_eq!(paths.len(), SOURCES * 2 + 2);

        let mut calls = 0;
        let stopped = config.patch_index(Path::new("ws"), &mut || {
            calls += 1;
            if calls == 15 {
                Err("cancelled")
            } else {
                Ok(())
            }
        });
        assert!(matches!(stopped, Err("cancelled")));
        assert_eq!(calls, 15);
    }

    #[test]
    fn patch_index_keeps_opaque_source_uncertainty_scoped() {
        let config = configuration(&[(
            ".cargo/config.toml",
            "[patch.crates-io]\nfoo={path='foo'}\n[patch.private]\nbar={path='bar'}\n",
        )]);
        let index = config
            .patch_index(Path::new(""), &mut || Ok::<(), ()>(()))
            .unwrap();
        assert!(index.uncertain(&patch_source_key("crates-io")));
        assert!(index.uncertain(&patch_source_key("private")));
        assert!(index.contains(&patch_source_key("crates-io"), "foo"));
        assert!(index.contains(&patch_source_key("private"), "bar"));
        let distinct = configuration(&[(
            ".cargo/config.toml",
            "[patch.'https://example.com/one']\nfoo={path='foo'}\n[patch.'https://example.com/two']\nbar={path='bar'}\n",
        )]);
        let index = distinct
            .patch_index(Path::new(""), &mut || Ok::<(), ()>(()))
            .unwrap();
        assert!(!index.uncertain(&patch_source_key("https://example.com/one")));
        assert!(!index.uncertain(&patch_source_key("https://example.com/two")));
    }

    #[test]
    fn patches_merge_by_name_with_the_defining_directory_as_base() {
        let configuration = configuration(&[
            (
                ".cargo/config.toml",
                "[patch.crates-io]\nfoo = { path = \"vendor/foo\" }\nbar = { path = \"vendor/bar\" }\n",
            ),
            (
                "ws/.cargo/config.toml",
                "[patch.crates-io]\nfoo = { path = \"local/foo\" }\n",
            ),
        ]);
        let mut patches = configuration
            .patches(Path::new("ws"), "crates-io")
            .into_iter()
            .map(|patch| {
                (
                    patch.name,
                    patch.entry["path"].as_str().unwrap().to_string(),
                    patch.base,
                )
            })
            .collect::<Vec<_>>();
        patches.sort();
        assert_eq!(
            patches,
            vec![
                ("bar".to_string(), "vendor/bar".to_string(), PathBuf::new()),
                (
                    "foo".to_string(),
                    "local/foo".to_string(),
                    PathBuf::from("ws")
                ),
            ]
        );
        assert!(
            configuration
                .patches(Path::new("ws"), "https://example.com/repo")
                .is_empty()
        );
    }

    #[test]
    fn topology_digest_follows_only_what_is_read() {
        const BASE: &str = "[build]\ntarget = \"x86_64-pc-windows-msvc\"\nrustflags = [\"--cfg\", \"x\"]\n\
             [target.'cfg(unix)']\nrustflags = [\"--cfg\", \"y\"]\n\
             [patch.crates-io]\nfoo = { path = \"foo\" }\n";
        let base = digest(BASE);
        for unread in [
            format!("# comment\n{BASE}"),
            format!("{BASE}[alias]\nb = \"build\"\n[env]\nX = \"1\"\n"),
            BASE.replace("[build]\n", "[build]\njobs = 4\n"),
            format!("{BASE}[target.x86_64-unknown-linux-gnu]\nlinker = \"clang\"\n"),
        ] {
            assert_eq!(digest(&unread), base, "{unread}");
        }
        for read in [
            BASE.replace("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"),
            BASE.replace("\"x\"", "\"z\""),
            BASE.replace("\"y\"", "\"z\""),
            BASE.replace("path = \"foo\"", "path = \"other\""),
            format!("{BASE}[target.x86_64-unknown-linux-gnu]\nrustflags = []\n"),
            format!("{BASE}[source.crates-io]\nreplace-with = 'vendor'\n"),
            format!("{BASE}[replace]\n'foo:1.0.0' = {{path='foo'}}\n"),
        ] {
            assert_ne!(digest(&read), base, "{read}");
        }
    }

    #[test]
    fn configuration_paths_are_config_files_in_a_cargo_directory() {
        for path in [
            ".cargo/config.toml",
            ".cargo/config",
            "sub/.cargo/config.toml",
        ] {
            assert!(is_cargo_configuration_path(Path::new(path)), "{path}");
        }
        for path in [
            "config.toml",
            "cargo/config.toml",
            ".cargo/other.toml",
            "Cargo.toml",
        ] {
            assert!(!is_cargo_configuration_path(Path::new(path)), "{path}");
        }
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#12604: gnu and musl hosts shared a config view digest and host-dependency answer"
    )]
    #[test]
    fn host_triple_is_one_fact_of_the_view_digest_and_the_host_predicate() {
        let view = |host_triple: &str| acquired::RustCargoAcquiredConfigView {
            host_triple: host_triple.to_owned(),
            complete: true,
            ..Default::default()
        };
        let gnu = view("x86_64-unknown-linux-gnu");
        let musl = view("x86_64-unknown-linux-musl");
        assert_ne!(gnu.digest(), musl.digest());
        // The key of `[target.x86_64-unknown-linux-gnu.build-dependencies]`.
        let key = "x86_64-unknown-linux-gnu";
        let answer = |view: &acquired::RustCargoAcquiredConfigView| {
            RustCargoConfiguration::from_acquired_view(view, std::iter::empty())
                .host_dependency_predicate(key)
        };
        assert_eq!(answer(&gnu), Some(true));
        assert_eq!(answer(&musl), Some(false));
    }
}
