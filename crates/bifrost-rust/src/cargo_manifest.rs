//! One parsed, content-owned Cargo manifest for Rust consumers.
//!
//! Cargo configuration is selected by the caller before it reaches this
//! crate.  This document keeps the exact bytes and their content identity
//! beside the parsed TOML value so naming, route discovery, and selected
//! operation projections cannot silently parse different representations of
//! one manifest.

use git2::{ObjectType, Oid};

/// The exact selected Cargo manifest and its structured TOML document.
///
/// The TOML value is intentionally private. Language-owned consumers borrow
/// the structured fields through this module while the source bytes and OID
/// remain tied to the same parse. Callers that need a normalized projection
/// should derive it from this document rather than parsing the source again.
#[derive(Clone, Debug)]
pub struct RustCargoManifestDocument {
    source_bytes: Box<[u8]>,
    content_oid: Oid,
    value: toml::Value,
}

impl PartialEq for RustCargoManifestDocument {
    fn eq(&self, other: &Self) -> bool {
        self.content_oid == other.content_oid && self.source_bytes == other.source_bytes
    }
}

impl Eq for RustCargoManifestDocument {}

/// The stage that rejected retained manifest input.
#[derive(Clone, Debug)]
pub enum RustCargoManifestError {
    Syntax(String),
    RetainedSource(String),
}

impl RustCargoManifestError {
    pub fn diagnostic(&self) -> &str {
        match self {
            Self::Syntax(message) | Self::RetainedSource(message) => message,
        }
    }
}

impl RustCargoManifestDocument {
    /// Parse exact UTF-8 manifest bytes and compute their Git blob identity.
    pub fn from_source_bytes(source_bytes: Box<[u8]>) -> Result<Self, String> {
        let content_oid =
            Oid::hash_object(ObjectType::Blob, &source_bytes).map_err(|error| error.to_string())?;
        Self::from_retained_source(content_oid, source_bytes)
    }

    /// Parse source text while retaining the bytes that produced the parse.
    pub fn from_source(source: &str) -> Result<Self, String> {
        Self::from_source_bytes(source.as_bytes().to_vec().into_boxed_slice())
    }

    /// Rehydrate a document from bytes retained under a content OID.
    pub fn from_retained_source(content_oid: Oid, source_bytes: Box<[u8]>) -> Result<Self, String> {
        Self::from_retained_source_classified(content_oid, source_bytes)
            .map_err(|error| error.diagnostic().to_owned())
    }

    /// Preserve the parsing stage for completeness attribution.
    pub fn from_retained_source_classified(
        content_oid: Oid,
        source_bytes: Box<[u8]>,
    ) -> Result<Self, RustCargoManifestError> {
        let actual_oid = Oid::hash_object(ObjectType::Blob, &source_bytes)
            .map_err(|error| RustCargoManifestError::RetainedSource(error.to_string()))?;
        if actual_oid != content_oid {
            return Err(RustCargoManifestError::RetainedSource(format!(
                "retained Cargo manifest bytes hash to {actual_oid}, expected {content_oid}"
            )));
        }
        let source = std::str::from_utf8(&source_bytes).map_err(|error| {
            RustCargoManifestError::RetainedSource(format!(
                "retained Cargo manifest bytes are not UTF-8: {error}"
            ))
        })?;
        // Known limit: our TOML parser can reject syntax accepted by newer Cargo.
        // Callers must keep this manifest's own source subtree partial even when
        // treating a syntax-rejected manifest as defining no compilation units.
        let value = toml::from_str(source).map_err(|error| {
            RustCargoManifestError::Syntax(format!("invalid Cargo manifest: {error}"))
        })?;
        Ok(Self {
            source_bytes,
            content_oid,
            value,
        })
    }

    /// Exact bytes used to compute [`Self::content_oid`] and parse the value.
    pub fn source_bytes(&self) -> &[u8] {
        &self.source_bytes
    }

    /// Content identity of the exact retained bytes.
    pub fn content_oid(&self) -> Oid {
        self.content_oid
    }

    /// Borrow a structured field from the exact retained manifest.
    pub fn get(&self, key: &str) -> Option<&toml::Value> {
        self.value.get(key)
    }

    /// Validate the workspace dependency schema that Cargo checks even when
    /// no package inherits an entry. Source selection is checked separately
    /// when an entry is inherited.
    pub fn validate_workspace_dependencies(&self) -> Result<(), String> {
        let Some(workspace) = self.get("workspace") else {
            return Ok(());
        };
        let workspace = workspace
            .as_table()
            .ok_or("Cargo workspace must be a table")?;
        let Some(dependencies) = workspace.get("dependencies") else {
            return Ok(());
        };
        let dependencies = dependencies
            .as_table()
            .ok_or("Cargo workspace.dependencies must be a table")?;
        for (name, value) in dependencies {
            validate_workspace_dependency_schema(name, value)?;
        }
        Ok(())
    }

    /// The package name as Cargo spells it, when this manifest declares one.
    /// Whether the manifest's library target is a procedural macro, which
    /// Cargo compiles and runs for the host even in a cross build. Cargo
    /// accepts `proc-macro = true` and `crate-type = ["proc-macro"]`, and
    /// before edition 2024 also the underscore spellings `proc_macro` and
    /// `crate_type`; when both spellings are present the hyphenated one wins,
    /// and an explicit `proc-macro` value overrides the crate type.
    pub fn declares_proc_macro_library(&self) -> bool {
        let Some(lib) = self.get("lib") else {
            return false;
        };
        let field = |canonical: &str, alias: &str| lib.get(canonical).or_else(|| lib.get(alias));
        // An explicit `proc-macro` value decides; only without one does the
        // crate type say so.
        match field("proc-macro", "proc_macro").and_then(toml::Value::as_bool) {
            Some(proc_macro) => proc_macro,
            None => field("crate-type", "crate_type")
                .and_then(toml::Value::as_array)
                .is_some_and(|types| types.iter().any(|kind| kind.as_str() == Some("proc-macro"))),
        }
    }

    pub fn package_name(&self) -> Option<&str> {
        self.get("package")?.get("name")?.as_str()
    }

    /// The library target name as Cargo spells it when the manifest declares
    /// one. An implicit library inherits the package name and is handled by
    /// the caller after this method returns `None`.
    pub fn library_name(&self) -> Option<&str> {
        self.get("lib")?.get("name")?.as_str()
    }

    /// Explicit library source path, or Cargo's default path when absent.
    pub(crate) fn library_path(&self) -> Result<&std::path::Path, &'static str> {
        match self.get("lib").and_then(|library| library.get("path")) {
            Some(toml::Value::String(path)) => Ok(std::path::Path::new(path)),
            Some(_) => Err("Cargo lib.path must be a string"),
            None => Ok(std::path::Path::new("src/lib.rs")),
        }
    }

    /// Digest of everything in this manifest that crate topology, crate
    /// naming or dependency routes can read.
    ///
    /// It hashes the parsed document, so comments and formatting do not
    /// reach it, and table key order does not either. It leaves out only what
    /// no Rust reader consumes: `[profile]`, `[badges]`, `metadata` tables, and
    /// the publishing fields of `[package]` and `[workspace.package]`
    /// (description, license, and the like). `version` is not one of them:
    /// `[patch]` selection reads it to decide which replacement a dependency
    /// requirement accepts. Everything else counts, so a
    /// field a reader starts consuming later is covered without a change
    /// here.
    pub fn topology_digest(&self) -> [u8; 32] {
        const PUBLISHING: &[&str] = &[
            "authors",
            "categories",
            "default-run",
            "description",
            "documentation",
            "exclude",
            "homepage",
            "include",
            "keywords",
            "license",
            "license-file",
            "metadata",
            "publish",
            "readme",
            "repository",
            "rust-version",
        ];
        canonical_toml_digest(
            b"cargo manifest topology",
            &self.value,
            |table, key| match table {
                [] => matches!(key, "profile" | "badges"),
                ["package"] | ["workspace", "package"] => PUBLISHING.contains(&key),
                ["workspace"] => key == "metadata",
                _ => false,
            },
        )
    }
}

fn valid_cargo_name_segment(name: &str) -> bool {
    // Cargo uses Unicode XID rules, rather than ASCII-only crate identifiers.
    static NAME: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\A[_\p{XID_Start}][_\p{XID_Continue}-]*\z")
            .expect("valid Cargo package name expression")
    });
    NAME.is_match(name)
}

fn valid_cargo_package_name(name: &str) -> bool {
    // Cargo's PackageName accepts namespace separators; RegistryName and
    // PathBaseName require a single name segment.
    name.split("::").all(valid_cargo_name_segment)
}

fn validate_dependency_schema(name: &str, value: &toml::Value) -> Result<(), String> {
    let error = |message: &str| format!("workspace dependency {name:?}: {message}");
    if !valid_cargo_package_name(name) {
        return Err(error("invalid dependency name"));
    }
    let table = match value {
        toml::Value::String(_) | toml::Value::Datetime(_) => return Ok(()),
        toml::Value::Table(table) => table,
        _ => return Err(error("expected a string or table")),
    };
    for key in [
        "version",
        "path",
        "git",
        "package",
        "registry",
        "registry-index",
        "base",
        "branch",
        "tag",
        "rev",
        "target",
    ] {
        if table.get(key).is_some_and(|value| !value.is_str()) {
            return Err(error(&format!("{key} must be a string")));
        }
    }
    if let Some(package) = table.get("package").and_then(toml::Value::as_str)
        && !valid_cargo_package_name(package)
    {
        return Err(error("invalid package name"));
    }
    if let Some(registry) = table.get("registry").and_then(toml::Value::as_str)
        && !valid_cargo_name_segment(registry)
    {
        return Err(error("invalid registry name"));
    }
    if let Some(base) = table.get("base").and_then(toml::Value::as_str)
        && !valid_cargo_name_segment(base)
    {
        return Err(error("invalid path base name"));
    }
    for key in [
        "optional",
        "public",
        "lib",
        "default-features",
        "default_features",
    ] {
        if table.get(key).is_some_and(|value| !value.is_bool()) {
            return Err(error(&format!("{key} must be a boolean")));
        }
    }
    if let Some(features) = table.get("features")
        && !features
            .as_array()
            .is_some_and(|items| items.iter().all(toml::Value::is_str))
    {
        return Err(error("features must be an array of strings"));
    }
    if let Some(artifact) = table.get("artifact")
        && !artifact.is_str()
        && !artifact
            .as_array()
            .is_some_and(|items| items.iter().all(toml::Value::is_str))
    {
        return Err(error("artifact must be a string or an array of strings"));
    }
    Ok(())
}

fn validate_workspace_dependency_schema(name: &str, value: &toml::Value) -> Result<(), String> {
    validate_dependency_schema(name, value)?;
    if let Some(table) = value.as_table() {
        for key in ["optional", "public"] {
            if table.get(key).and_then(toml::Value::as_bool) == Some(true) {
                return Err(format!(
                    "workspace dependency {name:?}: {key} cannot be true in workspace dependencies"
                ));
            }
        }
    }
    Ok(())
}

/// Validate the feature requests of a Cargo dependency declaration.
pub(crate) fn validate_dependency_features(name: &str, source: &toml::Value) -> Result<(), String> {
    if let Some(features) = source.get("features") {
        let features = features.as_array().ok_or_else(|| {
            format!("inherited workspace dependency {name:?}: features must be an array of strings")
        })?;
        for feature in features {
            let feature = feature.as_str().ok_or_else(|| {
                format!(
                    "inherited workspace dependency {name:?}: features must be an array of strings"
                )
            })?;
            if feature.starts_with("dep:") || feature.contains('/') {
                return Err(format!(
                    "inherited workspace dependency {name:?}: dependency features cannot contain dependency references"
                ));
            }
        }
    }
    Ok(())
}

/// Validate a workspace entry and the inheriting declaration when a package
/// actually inherits it. This does not check availability, registry
/// configuration, or resolution of the source.
pub fn validate_inherited_workspace_dependency(
    name: &str,
    value: &toml::Value,
    member: &toml::Value,
    edition: &str,
) -> Result<(), String> {
    validate_workspace_dependency_schema(name, value)?;
    validate_dependency_features(name, value)?;
    validate_dependency_features(name, member)?;
    validate_dependency_declaration(name, value, edition)
}

/// Validate a dependency declaration without workspace-only restrictions.
pub(crate) fn validate_dependency_declaration(
    name: &str,
    value: &toml::Value,
    edition: &str,
) -> Result<(), String> {
    validate_dependency_schema(name, value)?;
    validate_dependency_features(name, value)?;
    let error = |message: &str| format!("inherited workspace dependency {name:?}: {message}");
    if let Some(requirement) = value.as_str() {
        return semver::VersionReq::parse(requirement)
            .map(|_| ())
            .map_err(|err| error(&format!("invalid version requirement: {err}")));
    }
    let Some(table) = value.as_table() else {
        return Err(error("missing version, path, or git source"));
    };
    if edition.parse::<u32>().is_ok_and(|edition| edition >= 2024)
        && table.contains_key("default_features")
    {
        return Err(error("default_features is unsupported in edition 2024"));
    }
    if !["version", "path", "git"]
        .iter()
        .any(|key| table.contains_key(*key))
    {
        return Err(error("missing version, path, or git source"));
    }
    if table.contains_key("base") && !table.contains_key("path") {
        return Err(error("base requires a path dependency"));
    }
    if table.contains_key("path") && table.contains_key("git") {
        return Err(error("path and git cannot be combined"));
    }
    if table.contains_key("registry") && table.contains_key("registry-index") {
        return Err(error("registry and registry-index cannot be combined"));
    }
    let selectors = ["branch", "tag", "rev"]
        .iter()
        .filter(|key| table.contains_key(**key))
        .count();
    if selectors > 1 || (selectors > 0 && !table.contains_key("git")) {
        return Err(error(
            "git revision selectors require git and must be unique",
        ));
    }
    if let Some(requirement) = table.get("version").and_then(toml::Value::as_str) {
        semver::VersionReq::parse(requirement)
            .map_err(|err| error(&format!("invalid version requirement: {err}")))?;
    }
    for key in ["git", "registry-index"] {
        if let Some(url) = table.get(key).and_then(toml::Value::as_str) {
            url::Url::parse(url).map_err(|err| error(&format!("invalid {key} URL: {err}")))?;
        }
    }
    if table.contains_key("artifact") || table.contains_key("lib") || table.contains_key("target") {
        return Err(error(
            "artifact dependency fields are not supported on stable Cargo",
        ));
    }
    Ok(())
}

/// Validate the member declaration and its resolved workspace entry together.
pub(crate) fn validate_dependency_request(
    name: &str,
    raw: &toml::Value,
    effective: &toml::Value,
    edition: &str,
    kind: crate::cargo_routes::RustCargoDependencyKind,
) -> Result<(), String> {
    if let Some(table) = effective.as_table() {
        // Cargo dependency forms, source selectors, inheritance and dev restrictions:
        // https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html
        // https://doc.rust-lang.org/cargo/reference/manifest.html#the-dependencies-section
        // https://doc.rust-lang.org/cargo/reference/features.html#the-features-section
        // Accept only understood keys, valid source combinations, feature requests,
        // package names and default-feature spellings; uncertain forms fail closed.
        if !crate::cargo_config::cargo_dependency_fields_known(effective)
            || table.contains_key("workspace")
            || (table.contains_key("default-features") && table.contains_key("default_features"))
            || (kind == crate::cargo_routes::RustCargoDependencyKind::Development
                && table.get("optional").and_then(toml::Value::as_bool) == Some(true))
        {
            return Err(format!(
                "unsupported or conflicting dependency fields for {name:?}"
            ));
        }
    }
    if let Some(table) = raw.as_table()
        && table.contains_key("workspace")
    {
        if table.get("workspace").and_then(toml::Value::as_bool) != Some(true)
            || table.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "workspace" | "features" | "optional" | "default-features" | "default_features"
                )
            })
            || (table.contains_key("default-features") && table.contains_key("default_features"))
            || (edition.parse::<u32>().is_ok_and(|edition| edition >= 2024)
                && table.contains_key("default_features"))
        {
            return Err(format!("invalid workspace dependency {name:?}"));
        }
        validate_dependency_schema(name, raw)?;
        validate_dependency_features(name, raw)?;
        if kind == crate::cargo_routes::RustCargoDependencyKind::Development
            && table.get("optional").and_then(toml::Value::as_bool) == Some(true)
        {
            return Err(format!("optional dev dependency {name:?}"));
        }
    }
    for declaration in [raw, effective] {
        if let Some(features) = declaration.get("features").and_then(toml::Value::as_array) {
            for feature in features {
                let feature = feature
                    .as_str()
                    .ok_or_else(|| format!("invalid feature for {name:?}"))?;
                if !feature
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                    || !feature
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.'))
                {
                    return Err(format!("invalid feature for {name:?}"));
                }
            }
        }
    }
    validate_dependency_declaration(name, effective, edition)
}

/// Cargo's effective default-feature setting for an inherited dependency.
/// The 2024 edition lets a member turn off workspace defaults; older
/// editions combine the two declarations additively.
pub fn inherited_dependency_default_features(
    workspace: &toml::Value,
    member: &toml::Value,
    edition: &str,
) -> bool {
    let defaults = |value: &toml::Value| {
        value
            .get("default-features")
            .or_else(|| value.get("default_features"))
            .and_then(toml::Value::as_bool)
    };
    let workspace = defaults(workspace).unwrap_or(true);
    let member = defaults(member);
    if edition.parse::<u32>().is_ok_and(|edition| edition >= 2024) {
        member.unwrap_or(workspace)
    } else {
        workspace || member == Some(true)
    }
}

/// Digest of a parsed TOML document under `domain`. It hashes the parsed
/// value, so comments, formatting and table key order do not reach it.
///
/// `inert(table, key)` leaves `key` out of the table at key path `table`. It
/// is asked about tables reached through tables only: everything inside an
/// array counts.
pub(crate) fn canonical_toml_digest(
    domain: &[u8],
    value: &toml::Value,
    inert: impl Fn(&[&str], &str) -> bool,
) -> [u8; 32] {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

    let mut hasher = CanonicalHasher::new(domain);
    let mut stack = vec![(Some(Vec::new()), value)];
    while let Some((table, value)) = stack.pop() {
        match value {
            toml::Value::Table(entries) => {
                let mut keys = entries
                    .keys()
                    .filter(|key| table.as_ref().is_none_or(|table| !inert(table, key)))
                    .collect::<Vec<_>>();
                keys.sort();
                hasher.field("table", &(keys.len() as u64).to_be_bytes());
                for key in &keys {
                    hasher.value(key.as_bytes());
                }
                // Pushed in reverse so they are hashed in key order.
                for key in keys.into_iter().rev() {
                    let child = table.as_ref().map(|table| {
                        let mut child = table.clone();
                        child.push(key.as_str());
                        child
                    });
                    stack.push((child, &entries[key.as_str()]));
                }
            }
            toml::Value::Array(items) => {
                hasher.field("array", &(items.len() as u64).to_be_bytes());
                stack.extend(items.iter().rev().map(|item| (None, item)));
            }
            toml::Value::String(text) => hasher.field("string", text.as_bytes()),
            toml::Value::Integer(number) => hasher.field("integer", &number.to_be_bytes()),
            toml::Value::Float(number) => hasher.field("float", &number.to_bits().to_be_bytes()),
            toml::Value::Boolean(flag) => hasher.field("boolean", &[u8::from(*flag)]),
            toml::Value::Datetime(datetime) => {
                hasher.field("datetime", datetime.to_string().as_bytes())
            }
        }
    }
    hasher.finish()
}

pub fn normalize_crate_name(name: &str) -> String {
    name.replace('-', "_")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace_entry(entry: &str) -> (RustCargoManifestDocument, toml::Value) {
        let document =
            RustCargoManifestDocument::from_source(&format!("[workspace.dependencies]\n{entry}\n"))
                .unwrap();
        let value = document.get("workspace").unwrap()["dependencies"]
            .as_table()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .clone();
        (document, value)
    }

    #[test]
    fn workspace_dependency_cargo_stage_matrix() {
        // Cargo 1.99.1 --no-deps results, excluding filesystem and registry
        // acquisition failures: those are not manifest-schema failures.
        let cases = [
            ("foo = { path = 'foo' }", true, true),
            ("foo = { path = 'foo', optional = true }", false, false),
            ("foo = { path = 'foo', public = true }", false, false),
            (
                "foo = { path = 'foo', optional = false, public = false }",
                true,
                true,
            ),
            ("foo = { path = 'foo', workspace = true }", true, true),
            ("foo = { path = 'foo', workspace = false }", true, true),
            ("foo = { path = 'foo', workspace = 1 }", true, true),
            (
                "foo = { path = 'foo', workspace = ['ignored'] }",
                true,
                true,
            ),
            ("foo = { workspace = true }", true, false),
            ("foo = {}", true, false),
            ("foo = { package = 'foo' }", true, false),
            ("foo = { features = ['a'] }", true, false),
            ("foo = '1.0'", true, true),
            ("foo = { path = 'foo', version = '1' }", true, true),
            (
                "foo = { path = 'foo', git = 'https://example.com/a' }",
                true,
                false,
            ),
            ("foo = { path = '../outside' }", true, true),
            ("foo = { version = '1', registry = 'alt' }", true, true),
            ("foo = { registry = 'alt' }", true, false),
            ("foo = { path = 'foo', registry = 'alt' }", true, true),
            (
                "foo = { path = 'foo', registry-index = 'https://example.com/' }",
                true,
                true,
            ),
            (
                "foo = { version = '1', registry = 'alt', registry-index = 'https://example.com/' }",
                true,
                false,
            ),
            (
                "foo = { git = 'sparse+https://example.com/', branch = 'main' }",
                true,
                true,
            ),
            (
                "foo = { git = 'ssh://git@example.com/a', rev = 'abc' }",
                true,
                true,
            ),
            ("foo = { path = 'foo', branch = 'main' }", true, false),
            (
                "foo = { git = 'https://example.com/', branch = 'main', tag = 'v1' }",
                true,
                false,
            ),
            ("foo = { git = '###' }", true, false),
            (
                "foo = { path = 'foo', registry-index = '###' }",
                true,
                false,
            ),
            ("foo = { path = 'foo', features = ['a', 'a'] }", true, true),
            ("foo = { path = 'foo', features = 'a' }", false, false),
            ("foo = { path = 'foo', features = ['a', 1] }", false, false),
            ("foo = { path = 'foo', features = ['dep:x'] }", true, false),
            ("foo = { path = 'foo', features = ['x/y'] }", true, false),
            (
                "foo = { path = 'foo', features = ['prefixdep:x', ''] }",
                true,
                true,
            ),
            ("foo = ''", true, false),
            ("foo = '*'", true, true),
            ("foo = '>=1, <2'", true, true),
            ("foo = '1.0.0-alpha'", true, true),
            ("foo = 'banana'", true, false),
            ("foo = { path = 'foo', version = '01.0.0' }", true, false),
            ("foo = 1", false, false),
            ("foo = true", false, false),
            ("foo = []", false, false),
            ("foo = 1.5", false, false),
            ("foo = 2020-01-01", true, false),
            ("foo = { surprise = { a = 1 } }", true, false),
            ("foo = { path = 'foo', surprise = 1 }", true, true),
            ("foo = { path = 'foo', artifact = 'bin' }", true, false),
            ("foo = { path = 'foo', artifact = [] }", true, false),
            (
                "foo = { path = 'foo', artifact = ['bin', 1] }",
                false,
                false,
            ),
            ("foo = { path = 'foo', lib = false }", true, false),
            ("foo = { path = 'foo', target = 'host' }", true, false),
        ];
        for (entry, eager, inherited) in cases {
            let (document, value) = workspace_entry(entry);
            assert_eq!(
                document.validate_workspace_dependencies().is_ok(),
                eager,
                "{entry}"
            );
            assert_eq!(
                validate_inherited_workspace_dependency(
                    "foo",
                    &value,
                    &toml::Value::Table(Default::default()),
                    "2021"
                )
                .is_ok(),
                inherited,
                "{entry}"
            );
        }
    }

    #[test]
    fn workspace_dependency_fields_names_and_container_are_checked_eagerly() {
        for field in [
            "version",
            "path",
            "git",
            "package",
            "registry",
            "registry-index",
            "branch",
            "tag",
            "rev",
            "target",
            "optional",
            "public",
            "lib",
            "default-features",
            "default_features",
            "artifact",
        ] {
            let entry = format!("foo = {{ path = 'foo', {field} = 1 }}");
            // Avoid a duplicate TOML key in the path case.
            let entry = if field == "path" {
                "foo = { path = 1 }"
            } else {
                &entry
            };
            assert!(
                workspace_entry(entry)
                    .0
                    .validate_workspace_dependencies()
                    .is_err(),
                "{entry}"
            );
        }
        for name in ["", "foo bar", "foo.bar", "-foo", "9foo", "foo/bar"] {
            let entry = format!("{name:?} = {{ path = 'foo' }}");
            assert!(
                workspace_entry(&entry)
                    .0
                    .validate_workspace_dependencies()
                    .is_err(),
                "{entry}"
            );
            let entry = format!("foo = {{ path = 'foo', package = {name:?} }}");
            assert!(
                workspace_entry(&entry)
                    .0
                    .validate_workspace_dependencies()
                    .is_err(),
                "{entry}"
            );
        }
        for name in ["_foo", "foo-bar", "Foo", "föö"] {
            let entry = format!("{name:?} = {{ path = 'foo', package = {name:?} }}");
            assert!(
                workspace_entry(&entry)
                    .0
                    .validate_workspace_dependencies()
                    .is_ok(),
                "{entry}"
            );
        }
        for source in [
            "[workspace]\ndependencies = []",
            "[workspace]\ndependencies = '1'",
        ] {
            let document = RustCargoManifestDocument::from_source(source).unwrap();
            assert!(
                document.validate_workspace_dependencies().is_err(),
                "{source}"
            );
        }
        assert!(
            RustCargoManifestDocument::from_source("[workspace.dependencies]")
                .unwrap()
                .validate_workspace_dependencies()
                .is_ok()
        );
    }

    #[test]
    fn workspace_registry_names_are_validated_even_when_unused() {
        for name in [
            "",
            "bad registry",
            "9foo",
            "-foo",
            "foo.bar",
            "foo/bar",
            "foo+bar",
        ] {
            let entry = format!("foo = {{ path = 'foo', registry = {name:?} }}");
            assert!(
                workspace_entry(&entry)
                    .0
                    .validate_workspace_dependencies()
                    .is_err(),
                "{name:?}"
            );
        }
        for name in ["alt", "foo-bar", "foo_bar", "Foo", "_foo", "föö", "_"] {
            let entry = format!("foo = {{ path = 'foo', registry = {name:?} }}");
            assert!(
                workspace_entry(&entry)
                    .0
                    .validate_workspace_dependencies()
                    .is_ok(),
                "{name:?}"
            );
        }
    }

    #[test]
    fn workspace_path_base_names_are_eager_but_path_requirement_is_inherited() {
        let member: toml::Value = toml::from_str("[dep]\nworkspace=true\n").unwrap();
        for base in [
            "42",
            "true",
            "1.5",
            "[]",
            "{}",
            "2020-01-01",
            "''",
            "'9foo'",
            "'-foo'",
            "'bad name'",
            "'foo.bar'",
            "'foo/bar'",
            "'foo::bar'",
        ] {
            for path in ["", ", path='foo'"] {
                let entry = format!("foo = {{ version='1', base={base}{path} }}");
                let (document, value) = workspace_entry(&entry);
                assert!(
                    document.validate_workspace_dependencies().is_err(),
                    "{entry}"
                );
                assert!(
                    validate_inherited_workspace_dependency("foo", &value, &member["dep"], "2021")
                        .is_err(),
                    "{entry}"
                );
            }
        }
        // Cargo accepts these names even with no path while the entry is
        // unused, independently of the unstable path-bases feature gate.
        // Inheritance with a path still requires the gate and a known base;
        // those decisions belong to acquisition, not this schema check.
        for base in [
            "workspace",
            "dev",
            "_foo",
            "foo-bar",
            "foo_bar",
            "föö",
            "中文",
        ] {
            for (path, inherited) in [("", false), (", path='foo'", true)] {
                let entry = format!("foo = {{ version='1', base={base:?}{path} }}");
                let (document, value) = workspace_entry(&entry);
                assert!(
                    document.validate_workspace_dependencies().is_ok(),
                    "{entry}"
                );
                assert_eq!(
                    validate_inherited_workspace_dependency("foo", &value, &member["dep"], "2021")
                        .is_ok(),
                    inherited,
                    "{entry}"
                );
            }
        }
    }

    #[test]
    fn workspace_package_names_allow_valid_namespaces_but_registry_and_base_do_not() {
        let member: toml::Value = toml::from_str("[dep]\nworkspace=true\n").unwrap();
        for name in ["foo::bar", "foo::bar::中文", "_foo::bar-baz"] {
            let entry = format!("{name:?} = {{ version='1', package={name:?} }}");
            let (document, value) = workspace_entry(&entry);
            assert!(
                document.validate_workspace_dependencies().is_ok(),
                "{entry}"
            );
            assert!(
                validate_inherited_workspace_dependency(name, &value, &member["dep"], "2021")
                    .is_ok(),
                "{entry}"
            );
        }
        for name in ["foo::", "::foo", "foo::9bar", "foo:::bar"] {
            for entry in [
                format!("{name:?} = '1'"),
                format!("foo = {{ version='1', package={name:?} }}"),
            ] {
                assert!(
                    workspace_entry(&entry)
                        .0
                        .validate_workspace_dependencies()
                        .is_err(),
                    "{entry}"
                );
            }
        }
        for field in ["base", "registry"] {
            let entry = format!("foo = {{ version='1', {field}='foo::bar' }}");
            assert!(
                workspace_entry(&entry)
                    .0
                    .validate_workspace_dependencies()
                    .is_err(),
                "{entry}"
            );
        }
    }

    #[test]
    fn inherited_member_features_are_validated_for_string_and_table_workspace_entries() {
        for root in [
            "foo = '1'",
            "foo = { path = 'foo' }",
            "foo = { path = 'foo', features = ['a'] }",
        ] {
            let (_, value) = workspace_entry(root);
            for (features, valid) in [
                ("[]", true),
                ("['a']", true),
                ("['']", true),
                ("['prefixdep:other']", true),
                ("['other/feature']", false),
                ("['other?/feature']", false),
                ("['dep:other']", false),
                ("['a', 'other/feature']", false),
                ("'a'", false),
                ("[1]", false),
            ] {
                let member: toml::Value =
                    toml::from_str(&format!("[dep]\nworkspace=true\nfeatures={features}\n"))
                        .unwrap();
                for edition in ["2021", "2024"] {
                    assert_eq!(
                        validate_inherited_workspace_dependency(
                            "foo",
                            &value,
                            &member["dep"],
                            edition
                        )
                        .is_ok(),
                        valid,
                        "{root}; {features}; {edition}"
                    );
                }
            }
        }
    }

    #[test]
    fn inherited_default_features_follow_consumer_edition() {
        let member =
            |fields: &str| -> toml::Value { toml::from_str(&format!("[dep]\n{fields}")).unwrap() };
        for (workspace, member_fields, old, new) in [
            ("", "", true, true),
            (
                "default-features = true",
                "default-features = false",
                true,
                false,
            ),
            ("", "default_features = false", true, false),
            (
                "default-features = false",
                "default-features = false",
                false,
                false,
            ),
            (
                "default-features = false",
                "default-features = true",
                true,
                true,
            ),
            (
                "default_features = false\ndefault-features = true",
                "",
                true,
                true,
            ),
        ] {
            let workspace = member(workspace);
            let member = member(member_fields);
            assert_eq!(
                inherited_dependency_default_features(&workspace["dep"], &member["dep"], "2021"),
                old
            );
            assert_eq!(
                inherited_dependency_default_features(&workspace["dep"], &member["dep"], "2024"),
                new
            );
        }
        let (_, value) = workspace_entry(
            "foo = { path = 'foo', default_features = false, default-features = true }",
        );
        assert!(
            validate_inherited_workspace_dependency(
                "foo",
                &value,
                &toml::Value::Table(Default::default()),
                "2021"
            )
            .is_ok()
        );
        assert!(
            validate_inherited_workspace_dependency(
                "foo",
                &value,
                &toml::Value::Table(Default::default()),
                "2024"
            )
            .is_err()
        );
    }

    #[test]
    fn retains_exact_bytes_and_borrowed_package_identity() {
        let source = b"[package]\nname = \"dashed-package\"\n\n[lib]\nname = \"dashed_lib\"\n"
            .to_vec()
            .into_boxed_slice();
        let document = RustCargoManifestDocument::from_source_bytes(source.clone())
            .expect("manifest document");

        assert_eq!(document.source_bytes(), source.as_ref());
        assert_eq!(document.package_name(), Some("dashed-package"));
        assert_eq!(document.library_name(), Some("dashed_lib"));
        assert_eq!(
            document.content_oid(),
            Oid::hash_object(ObjectType::Blob, &source).unwrap()
        );
    }

    const TOPOLOGY_BASE: &str = "[package]\nname = \"app\"\nedition = \"2021\"\n\
        [dependencies]\ndep = { path = \"../dep\", features = [\"a\"] }\n\
        [features]\ndefault = [\"x\"]\nx = []\n\
        [workspace]\nmembers = [\"one\"]\n\
        [workspace.package]\nedition = \"2021\"\n";

    fn topology_digest(source: &str) -> [u8; 32] {
        RustCargoManifestDocument::from_source(source)
            .expect("manifest document")
            .topology_digest()
    }

    #[test]
    fn topology_digest_ignores_what_no_rust_reader_consumes() {
        let base = topology_digest(TOPOLOGY_BASE);
        for edited in [
            format!("# comment\n{TOPOLOGY_BASE}"),
            TOPOLOGY_BASE.replace(
                "name = \"app\"\nedition = \"2021\"",
                "edition = \"2021\"\nname   =   \"app\"",
            ),
            TOPOLOGY_BASE.replace(
                "[package]\n",
                "[package]\ndescription = \"d\"\nauthors = [\"a\"]\n",
            ),
            TOPOLOGY_BASE.replace(
                "[workspace.package]\n",
                "[workspace.package]\nlicense = \"MIT\"\n",
            ),
            format!(
                "{TOPOLOGY_BASE}[profile.release]\nopt-level = 3\n[badges]\nmaintenance = {{ status = \"x\" }}\n"
            ),
            format!(
                "{TOPOLOGY_BASE}[package.metadata.docs]\nall = true\n[workspace.metadata.tool]\nk = 1\n"
            ),
        ] {
            assert_eq!(topology_digest(&edited), base, "{edited}");
        }
    }

    #[test]
    fn topology_digest_follows_what_crate_rows_and_routes_read() {
        let base = topology_digest(TOPOLOGY_BASE);
        for edited in [
            TOPOLOGY_BASE.replace("name = \"app\"", "name = \"app2\""),
            TOPOLOGY_BASE.replace("edition = \"2021\"\n[dep", "edition = \"2018\"\n[dep"),
            TOPOLOGY_BASE.replace("../dep", "../other"),
            TOPOLOGY_BASE.replace("features = [\"a\"]", "features = [\"b\"]"),
            TOPOLOGY_BASE.replace("default = [\"x\"]", "default = []"),
            TOPOLOGY_BASE.replace("members = [\"one\"]", "members = [\"one\", \"two\"]"),
            TOPOLOGY_BASE.replace(
                "[workspace.package]\nedition = \"2021\"",
                "[workspace.package]\nedition = \"2024\"",
            ),
            format!("{TOPOLOGY_BASE}[lib]\npath = \"src/other.rs\"\n"),
            format!("{TOPOLOGY_BASE}[[bin]]\nname = \"tool\"\npath = \"src/tool.rs\"\n"),
            format!("{TOPOLOGY_BASE}[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n"),
            format!("{TOPOLOGY_BASE}[patch.crates-io]\ndep = {{ path = \"../dep\" }}\n"),
            // [patch] selection compares a replacement's version with the
            // dependency requirement.
            TOPOLOGY_BASE.replace("[package]\n", "[package]\nversion = \"9.9.9\"\n"),
            TOPOLOGY_BASE.replace(
                "[workspace.package]\n",
                "[workspace.package]\nversion = \"1.0.0\"\n",
            ),
        ] {
            assert_ne!(topology_digest(&edited), base, "{edited}");
        }
    }

    #[test]
    fn retained_bytes_must_match_their_content_oid() {
        let source = b"[package]\nname = \"one\"\n".to_vec().into_boxed_slice();
        let other = b"[package]\nname = \"two\"\n".to_vec().into_boxed_slice();
        let oid = Oid::hash_object(ObjectType::Blob, &source).expect("source oid");

        let error = RustCargoManifestDocument::from_retained_source(oid, other)
            .expect_err("mismatched retained bytes");
        assert!(error.contains("expected"), "{error}");
    }
}

#[cfg(test)]
mod parser_version_contract {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11799: syntax rejection excludes Cargo compilation units"
    )]
    fn syntax_rejection_parser_version_requires_review() {
        let lock: toml::Value = toml::from_str(include_str!("../../../Cargo.lock")).unwrap();
        let versions: Vec<_> = lock["package"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|package| package["name"].as_str() == Some("toml"))
            .map(|package| package["version"].as_str().unwrap())
            .collect();
        assert_eq!(
            versions,
            ["0.8.23"],
            "Re-examine syntax-rejection completeness against Cargo when the parser changes"
        );
    }
}
