//! SQL-free value types of the Rust and Go store capabilities that need `brokk-bifrost-go`
//! or `brokk-bifrost-rust` vocabulary and so cannot live in `brokk-bifrost-store-api`.

/// Canonical text rows of one Go domain's discovery membership, one section per table.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GoDomainMembershipRows {
    pub publications: Vec<Vec<Option<String>>>,
    pub modules: Vec<Vec<Option<String>>>,
    pub packages: Vec<Vec<Option<String>>>,
    pub files: Vec<Vec<Option<String>>>,
    pub imports: Vec<Vec<Option<String>>>,
}

/// The gap codes a publication, package or import row can carry that the
/// selected tree, the build profile and the code decide. Any other code (the
/// `tool_*` ones, `domain_discovery_failed`, import-provider gaps) reports what
/// the Go command found in the environment, so a row carrying one cannot be
/// replayed as a function of the tree (#11607). A new gap code is therefore
/// environment-dependent until it is listed here.
///
/// - `cgo_build_selection_unavailable`: the package has cgo files in the
///   tool's listing under the pinned CGO_ENABLED.
/// - `source_admission_refused`, `unselected_source_input`,
///   `package_source_identity_mismatch`, `test_variant_unselected`,
///   `missing_selected_package_source`: the snapshot's source admission of the
///   files the tool named.
const TREE_DETERMINED_GAP_CODES: &[&str] = &[
    "cgo_build_selection_unavailable",
    "source_admission_refused",
    "unselected_source_input",
    "package_source_identity_mismatch",
    "test_variant_unselected",
    "missing_selected_package_source",
];

impl GoDomainMembershipRows {
    // Column positions of the queries in `go_domain_membership_rows`.
    #[doc(hidden)]
    pub const PACKAGE_IMPORT_PATH: usize = 0;
    #[doc(hidden)]
    pub const PACKAGE_PROVIDER_KIND: usize = 3;
    #[doc(hidden)]
    pub const PACKAGE_PROVIDER_DIRECTORY: usize = 4;
    #[doc(hidden)]
    pub const PACKAGE_MODULE_PATH: usize = 6;
    #[doc(hidden)]
    pub const PACKAGE_GAPS: usize = 10;
    const IMPORT_GAPS: usize = 7;
    const PUBLICATION_GAPS: usize = 1;

    /// The directories of the module packages `go list` reported (external
    /// modules and local replacements), sorted and deduplicated. They are outside
    /// the checkout, so they are part of the environment of the membership.
    #[doc(hidden)]
    pub fn module_provider_directories(&self) -> Vec<Box<str>> {
        self.provider_directories_of(|kind| kind == "module")
    }

    /// The directories of the standard-library packages `go list` reported,
    /// sorted and deduplicated.
    #[doc(hidden)]
    pub fn standard_provider_directories(&self) -> Vec<Box<str>> {
        self.provider_directories_of(|kind| kind == "standard")
    }

    /// The module and standard-library packages of this domain, in row order.
    #[doc(hidden)]
    pub fn provider_packages(&self) -> Vec<GoSelectedProviderPackage> {
        self.packages
            .iter()
            .filter(|row| row[Self::PACKAGE_PROVIDER_KIND].as_deref() != Some("workspace"))
            .map(|row| GoSelectedProviderPackage {
                kind: row[Self::PACKAGE_PROVIDER_KIND]
                    .clone()
                    .expect("a package row records its provider kind"),
                directory: row[Self::PACKAGE_PROVIDER_DIRECTORY]
                    .clone()
                    .expect("a module or standard provider row records its directory"),
                import_path: row[Self::PACKAGE_IMPORT_PATH]
                    .clone()
                    .expect("a package row records its tool import path"),
                module_path: row[Self::PACKAGE_MODULE_PATH].clone(),
            })
            .collect()
    }

    fn provider_directories_of(&self, keep: impl Fn(&str) -> bool) -> Vec<Box<str>> {
        let mut directories = self
            .packages
            .iter()
            .filter(|row| {
                keep(
                    row[Self::PACKAGE_PROVIDER_KIND]
                        .as_deref()
                        .expect("a package row records its provider kind"),
                )
            })
            .map(|row| {
                row[Self::PACKAGE_PROVIDER_DIRECTORY]
                    .as_deref()
                    .expect("a module or standard provider row records its directory")
                    .into()
            })
            .collect::<Vec<Box<str>>>();
        directories.sort();
        directories.dedup();
        directories
    }

    /// The root directory of the module (or, for a standard-library package, of
    /// `GOROOT/src`) of each module and standard-library package `go list`
    /// reported, sorted and deduplicated. A root holds the `go.mod` and `go.sum`
    /// the tool read for the provider, which can lie outside every package
    /// directory. The root is the recorded package directory with the package's
    /// import path below the module path removed, both recorded by discovery.
    /// A replacement module's packages keep the original module path in their
    /// import paths and live in the replacement directory, so this holds for
    /// them as well. `None` when a directory does not end in its package's path
    /// below the module, which discovery never records for a provider it read.
    #[doc(hidden)]
    pub fn provider_roots(&self) -> Option<Vec<Box<str>>> {
        let mut roots = Vec::new();
        for row in self
            .packages
            .iter()
            .filter(|row| row[Self::PACKAGE_PROVIDER_KIND].as_deref() != Some("workspace"))
        {
            // A package recompiled for a test is named `path [owner.test]`.
            let import_path = row[Self::PACKAGE_IMPORT_PATH].as_deref()?;
            let import_path = import_path
                .split_once(" [")
                .map_or(import_path, |(path, _)| path);
            let below_module = match row[Self::PACKAGE_MODULE_PATH].as_deref() {
                Some(module) => import_path.strip_prefix(module)?,
                None => import_path,
            };
            let mut root = std::path::Path::new(row[Self::PACKAGE_PROVIDER_DIRECTORY].as_deref()?);
            for component in below_module.rsplit('/').filter(|part| !part.is_empty()) {
                if root.file_name()? != component {
                    return None;
                }
                root = root.parent()?;
            }
            roots.push(Box::<str>::from(root.to_str()?));
        }
        roots.sort();
        roots.dedup();
        Some(roots)
    }

    /// Whether every gap on every row is one the tree and the profile decide.
    /// A row with a gap the environment can cause (a module missing from the
    /// module cache, a failed `go list`) answers differently once the
    /// environment changes, and the provider directories cannot show that.
    #[doc(hidden)]
    pub fn gaps_are_tree_determined(&self) -> bool {
        #[derive(serde::Deserialize)]
        struct Gap {
            code: String,
        }
        [
            (&self.publications, Self::PUBLICATION_GAPS),
            (&self.packages, Self::PACKAGE_GAPS),
            (&self.imports, Self::IMPORT_GAPS),
        ]
        .into_iter()
        .flat_map(|(rows, column)| rows.iter().map(move |row| row[column].as_deref()))
        .all(|gaps| {
            let gaps = gaps.expect("the schema stores gaps as a JSON array");
            serde_json::from_str::<Vec<Gap>>(gaps)
                .expect("the schema checks gaps are JSON")
                .iter()
                .all(|gap| TREE_DETERMINED_GAP_CODES.contains(&gap.code.as_str()))
        })
    }
}

/// One item-position macro invocation, as
/// `AnalyzerStore::rust_item_macro_decisions` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct StoredItemMacroDecision {
    #[doc(hidden)]
    pub invocation: u32,
    #[doc(hidden)]
    pub name: Option<String>,
    #[doc(hidden)]
    pub decided: brokk_bifrost_rust::graph_support::RustItemMacroDecided,
}

/// A retained configuration input as the store reads it, without the store
/// capture type, which still needs the store's language-support hooks.
#[doc(hidden)]
pub trait WorkspaceConfigurationInputView {
    fn relative_path(&self) -> &str;
    fn source_bytes(&self) -> &[u8];
    fn file_present(&self) -> bool;
    /// Request-only capture metadata of a Rust Cargo configuration read.
    fn rust_cargo_external_reads(
        &self,
    ) -> std::sync::Arc<
        [brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalDiscoveryRead],
    >;
    fn rust_cargo_acquisition(
        &self,
    ) -> Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>;
}

/// One module or standard-library package that a selected domain's `go list`
/// reported. `kind` is `module` or `standard`; `directory` is the directory
/// `go list` read it from; `import_path` is discovery's opaque tool identity.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoSelectedProviderPackage {
    pub kind: String,
    pub directory: String,
    pub import_path: String,
    pub module_path: Option<String>,
}

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_go::package_discovery::{GoPackageDiscovery, PER_INVOCATION_GO_ENV_KEYS};
pub fn base_profile_digest(discovery: &GoPackageDiscovery) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-go-context-base-profile:v1");
    for (key, value) in [
        ("goos", discovery.build_configuration.goos.as_str()),
        ("goarch", discovery.build_configuration.goarch.as_str()),
        ("goversion", discovery.environment.goversion.as_str()),
    ] {
        hash.field(key, value.as_bytes());
    }
    for (key, value) in [
        ("goroot", &discovery.environment.goroot),
        ("gopath", &discovery.environment.gopath),
        ("gomodcache", &discovery.environment.gomodcache),
    ] {
        hash.field(key, value.as_os_str().as_encoded_bytes());
    }
    // Every other key of the one `go env -json` capture discovery ran `go list`
    // under. BTreeMap order is the canonical order.
    for (key, value) in &discovery.environment.settings {
        if !PER_INVOCATION_GO_ENV_KEYS.contains(&key.as_str()) {
            hash.field("setting", key.as_bytes());
            hash.field("value", value.as_bytes());
        }
    }
    for pattern in &discovery.workspace_patterns {
        hash.field("pattern", pattern.as_bytes());
    }
    let cgo_identity = u8::from(discovery.build_configuration.cgo_enabled);
    assert_eq!(
        cgo_identity, 0,
        "the selected Go context currently keeps the cgo identity byte disabled"
    );
    hash.field("cgo", &[cgo_identity]);
    hash.field("tests", &[1]);
    for tag in &discovery.build_configuration.tags {
        hash.field("tag", tag.as_bytes());
    }
    hash.finish()
}

#[doc(hidden)]
pub fn profile_digest(discovery: &GoPackageDiscovery) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-go-context-profile:v2");
    hash.field("base", &base_profile_digest(discovery));
    hash.field("directory", discovery.domain.directory.as_bytes());
    hash.field("gowork", discovery.domain.gowork_path.as_bytes());
    for pattern in &discovery.workspace_patterns {
        hash.field("pattern", pattern.as_bytes());
    }
    hash.finish()
}

pub fn source_inventory_profile() -> [u8; 32] {
    CanonicalHasher::new(b"bifrost-go-source-inventory-profile:v2").finish()
}
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_semantic::analyzer::semantic::StableDigest;
use brokk_bifrost_store_api::error::{Result, StoreError};
pub fn rust_summary_current_digest(
    selection: Option<&dyn crate::inventory::SelectedMountInventory>,
    owning_unit: StableDigest,
    cancellation: &CancellationToken,
) -> Result<Option<StableDigest>> {
    let Some(selection) = selection else {
        return Ok(None);
    };
    Ok(selection
        .rust_summary_current_digest(owning_unit.as_bytes(), cancellation)?
        .map(StableDigest::from_array))
}

/// Whether a verdict may still be returned on `selection`: neither its own
/// selected read nor the caller has been cancelled. A verdict reused from a
/// memo must pass the same check a fresh one makes, so warm and cold answers
/// both stop. Cancellation is an error.
pub fn check_selected_verdict_read(
    selection: &dyn crate::inventory::SelectedMountInventory,
    cancellation: &CancellationToken,
) -> Result<()> {
    if cancellation.is_cancelled() || selection.selected_read_cancellation().is_cancelled() {
        return Err(StoreError::cancelled("Rust summary verdict read cancelled"));
    }
    Ok(())
}

pub fn stable_path(path: &std::path::Path) -> String {
    path.to_str()
        .expect("workspace path is UTF-8")
        .replace('\\', "/")
}
