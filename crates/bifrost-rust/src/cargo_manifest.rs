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
