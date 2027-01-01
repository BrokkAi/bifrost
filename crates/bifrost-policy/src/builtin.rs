//! Host-supplied policy catalogs and their post-activation resolution.
//!
//! Catalog entries are explicit sources rather than workspace files, so the
//! catalog boundary has no analyzer. Since issue #3316 a built-in policy may
//! name a semantic-model callable by its qualified name (`subprocess.run`).
//! That name is preserved unresolved here and resolved exactly once, after
//! workspace activation, against the pinned active semantic-model snapshot.
//!
//! The two identities are deliberately separate. `authored_hash` is the
//! deterministic catalog/package identity of the authored plan, computed with
//! qualified locators still unresolved, and it is what a catalog listing
//! reports before any workspace exists. `resolved_semantic_hash` is the
//! executable identity and exists only after every qualified locator resolved
//! against an active model, where the active pack identity and provenance are
//! part of the resolved plan's meaning. A source hash is never a substitute
//! for either, and the two are never interchangeable.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::canonical_hash::is_lower_sha256;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelProvenance;
use brokk_bifrost_analysis::workspace_document::WorkspaceRoot;
use brokk_bifrost_rql_api::structural::identifier_typos::IdentifierTypoTable;
use serde::{Deserialize, Serialize};

use super::identity::PolicySemanticHashExt;
use super::locator::is_qualified_locator_code;
use super::{
    CatalogRegistryLimits, LoadedPolicy, PolicyId, PolicyRegistry, PolicyRegistryError,
    PolicyRegistryLimits, PolicySemanticHash, PolicySourceIdentity, ResolvedPolicyLocator,
    TaintCatalogRegistry,
};

pub const CODE_SMELLS_PACK_ID: &str = "bifrost.code-smells";
pub const CORRECTNESS_PACK_ID: &str = "bifrost.correctness";
pub const SECURITY_PACK_ID: &str = "bifrost.security";
pub const EFFECTS_PACK_ID: &str = "bifrost.effects";
pub const BUILT_IN_MANIFEST_SCHEMA_VERSION: u32 = 2;
/// Extracted policy rules trees, as one directory or an OS path list.
pub const POLICY_PACK_ROOT_ENV: &str = "BIFROST_POLICY_PACK_ROOT";
/// The former name of [`POLICY_PACK_ROOT_ENV`], read until v0.15.0.
pub const DEPRECATED_OPEN_POLICY_PACK_ROOT_ENV: &str = "BIFROST_OPEN_POLICY_PACK_ROOT";

/// The configured policy pack roots. The deprecated name is accepted until
/// v0.15.0; when both names are set they must agree.
pub fn policy_pack_roots_from_env() -> Result<Option<std::ffi::OsString>, BuiltInPolicyError> {
    let current = std::env::var_os(POLICY_PACK_ROOT_ENV);
    let deprecated = std::env::var_os(DEPRECATED_OPEN_POLICY_PACK_ROOT_ENV);
    match (current, deprecated) {
        (Some(current), Some(deprecated)) if current != deprecated => {
            Err(BuiltInPolicyError::new(format!(
                "{POLICY_PACK_ROOT_ENV} and the deprecated {DEPRECATED_OPEN_POLICY_PACK_ROOT_ENV} name different policy pack roots"
            )))
        }
        (current, deprecated) => Ok(current.or(deprecated)),
    }
}

/// Policy roots a host acquired for this process, used only where the
/// environment names none. A host that acquires them in the background
/// answers once acquisition finishes, so the first policy load waits for the
/// packs rather than loading an empty catalog (#11030).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostPolicyRoots {
    pub pack_root: Option<PathBuf>,
    pub bundle_root: Option<PathBuf>,
}

pub type HostPolicyRootsProvider = fn() -> Result<HostPolicyRoots, String>;

static HOST_POLICY_ROOTS: OnceLock<HostPolicyRootsProvider> = OnceLock::new();

/// Configure the host policy-root provider once for this process.
pub fn install_host_policy_roots_provider(
    provider: HostPolicyRootsProvider,
) -> Result<(), &'static str> {
    HOST_POLICY_ROOTS
        .set(provider)
        .map_err(|_| "host policy-root provider is already configured")
}

fn host_policy_roots() -> Result<HostPolicyRoots, BuiltInPolicyError> {
    match HOST_POLICY_ROOTS.get() {
        Some(provider) => provider().map_err(BuiltInPolicyError::new),
        None => Ok(HostPolicyRoots::default()),
    }
}

/// The policy pack roots this process loads: the environment's, else the
/// host's.
fn configured_policy_pack_roots() -> Result<Option<std::ffi::OsString>, BuiltInPolicyError> {
    if let Some(roots) = policy_pack_roots_from_env()? {
        return Ok(Some(roots));
    }
    Ok(host_policy_roots()?.pack_root.map(PathBuf::into_os_string))
}

/// The policy bundle roots this process loads: the environment's, else the
/// host's.
fn configured_policy_bundle_roots() -> Result<Option<std::ffi::OsString>, BuiltInPolicyError> {
    if let Some(roots) = std::env::var_os(POLICY_BUNDLE_ROOT_ENV) {
        return Ok(Some(roots));
    }
    Ok(host_policy_roots()?
        .bundle_root
        .map(PathBuf::into_os_string))
}

// Retained authoring fixtures support evaluator regressions. Production builds
// contain no product rules; hosts supply a verified external catalog.
#[cfg(test)]
const CODE_SMELLS_MANIFEST_SOURCE: &str =
    include_str!("../policy-packs/bifrost.code-smells/manifest.json");
#[cfg(test)]
const CORRECTNESS_MANIFEST_SOURCE: &str =
    include_str!("../policy-packs/bifrost.correctness/manifest.json");
#[cfg(test)]
const SECURITY_MANIFEST_SOURCE: &str =
    include_str!("../policy-packs/bifrost.security/manifest.json");
#[cfg(test)]
const EFFECTS_MANIFEST_SOURCE: &str = include_str!("../policy-packs/bifrost.effects/manifest.json");

#[cfg(test)]
const CODE_SMELLS_POLICY_SOURCES: &[(&str, &str)] = &[
    (
        "policies/loop-body-never-repeats.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/loop-body-never-repeats.rqlp"),
    ),
    (
        "policies/unreachable-statement.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/unreachable-statement.rqlp"),
    ),
    (
        "policies/contradictory-condition.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/contradictory-condition.rqlp"),
    ),
    (
        "policies/discarded-pure-result.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/discarded-pure-result.rqlp"),
    ),
    (
        "policies/dynamic-evaluation.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/dynamic-evaluation.rqlp"),
    ),
    (
        "policies/identical-conditional-branches.rqlp",
        include_str!(
            "../policy-packs/bifrost.code-smells/policies/identical-conditional-branches.rqlp"
        ),
    ),
    (
        "policies/ignored-status-result.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/ignored-status-result.rqlp"),
    ),
    (
        "policies/repeated-branch-condition.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/repeated-branch-condition.rqlp"),
    ),
    (
        "policies/redundant-boolean-branches.rqlp",
        include_str!(
            "../policy-packs/bifrost.code-smells/policies/redundant-boolean-branches.rqlp"
        ),
    ),
    (
        "policies/unsafe-deserialization.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/unsafe-deserialization.rqlp"),
    ),
    (
        "policies/python-absent-member.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/python-absent-member.rqlp"),
    ),
    (
        "policies/python-absent-member-conditional.rqlp",
        include_str!(
            "../policy-packs/bifrost.code-smells/policies/python-absent-member-conditional.rqlp"
        ),
    ),
    (
        "policies/go-nil-dereference.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/go-nil-dereference.rqlp"),
    ),
    (
        "policies/go-wrong-error-on-failure-path.rqlp",
        include_str!(
            "../policy-packs/bifrost.code-smells/policies/go-wrong-error-on-failure-path.rqlp"
        ),
    ),
    (
        "policies/empty-failure-handler.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/empty-failure-handler.rqlp"),
    ),
    (
        "policies/c-self-assignment.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/c-self-assignment.rqlp"),
    ),
    (
        "policies/local-self-assignment.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/local-self-assignment.rqlp"),
    ),
    (
        "policies/failed-swap.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/failed-swap.rqlp"),
    ),
    (
        "policies/overwritten-unread-value.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/overwritten-unread-value.rqlp"),
    ),
    (
        "policies/loop-invariant-sort.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/loop-invariant-sort.rqlp"),
    ),
    (
        "policies/regex-compile-in-loop.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/regex-compile-in-loop.rqlp"),
    ),
    (
        "policies/file-read-in-loop.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/file-read-in-loop.rqlp"),
    ),
    (
        "policies/serialization-in-loop.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/serialization-in-loop.rqlp"),
    ),
    (
        "policies/parsing-in-loop.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/parsing-in-loop.rqlp"),
    ),
    (
        "policies/database-call-in-loop.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/database-call-in-loop.rqlp"),
    ),
    (
        "policies/network-call-in-loop.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/network-call-in-loop.rqlp"),
    ),
    (
        "policies/subprocess-in-loop.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/subprocess-in-loop.rqlp"),
    ),
    (
        "policies/sleep-in-loop.rqlp",
        include_str!("../policy-packs/bifrost.code-smells/policies/sleep-in-loop.rqlp"),
    ),
    (
        "policies/expensive-operation-in-nested-loop.rqlp",
        include_str!(
            "../policy-packs/bifrost.code-smells/policies/expensive-operation-in-nested-loop.rqlp"
        ),
    ),
    (
        "policies/rayon-in-blocking-lazy-init.rqlp",
        include_str!(
            "../policy-packs/bifrost.code-smells/policies/rayon-in-blocking-lazy-init.rqlp"
        ),
    ),
];

#[cfg(test)]
const CORRECTNESS_POLICY_SOURCES: &[(&str, &str)] = &[(
    "policies/resource-lifecycle.rqlp",
    include_str!("../policy-packs/bifrost.correctness/policies/resource-lifecycle.rqlp"),
)];

#[cfg(test)]
const SECURITY_POLICY_SOURCES: &[(&str, &str)] = &[
    (
        "policies/jvm/servlet-parameter-to-jdbc.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/jvm/servlet-parameter-to-jdbc.rqlp"
        ),
    ),
    (
        "policies/jvm/system-getenv-to-runtime-exec.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/jvm/system-getenv-to-runtime-exec.rqlp"
        ),
    ),
    (
        "policies/python/process-input-to-os-system.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/python/process-input-to-os-system.rqlp"
        ),
    ),
    (
        "policies/declared-storage/c-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/c-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/c-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/c-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/cpp-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/cpp-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/cpp-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/cpp-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/csharp-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/csharp-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/csharp-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/csharp-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/go-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/go-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/go-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/go-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/java-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/java-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/java-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/java-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/javascript-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/javascript-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/javascript-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/javascript-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/kotlin-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/kotlin-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/kotlin-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/kotlin-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/php-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/php-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/php-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/php-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/python-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/python-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/python-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/python-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/ruby-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/ruby-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/ruby-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/ruby-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/rust-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/rust-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/rust-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/rust-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/scala-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/scala-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/scala-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/scala-store-requires-validation.rqlp"
        ),
    ),
    (
        "policies/declared-storage/typescript-stored-request-to-sql.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/typescript-stored-request-to-sql.rqlp"
        ),
    ),
    (
        "policies/declared-storage/typescript-store-requires-validation.rqlp",
        include_str!(
            "../policy-packs/bifrost.security/policies/declared-storage/typescript-store-requires-validation.rqlp"
        ),
    ),
];

#[cfg(test)]
const EFFECTS_POLICY_SOURCES: &[(&str, &str)] = &[
    (
        "policies/csharp/selected-boundary-no-network-io.rqlp",
        include_str!(
            "../policy-packs/bifrost.effects/policies/csharp/selected-boundary-no-network-io.rqlp"
        ),
    ),
    (
        "policies/go/selected-boundary-no-network-io.rqlp",
        include_str!(
            "../policy-packs/bifrost.effects/policies/go/selected-boundary-no-network-io.rqlp"
        ),
    ),
    (
        "policies/java/selected-boundary-no-network-io.rqlp",
        include_str!(
            "../policy-packs/bifrost.effects/policies/java/selected-boundary-no-network-io.rqlp"
        ),
    ),
    (
        "policies/javascript/selected-boundary-no-network-io.rqlp",
        include_str!(
            "../policy-packs/bifrost.effects/policies/javascript/selected-boundary-no-network-io.rqlp"
        ),
    ),
    (
        "policies/kotlin/selected-boundary-no-network-io.rqlp",
        include_str!(
            "../policy-packs/bifrost.effects/policies/kotlin/selected-boundary-no-network-io.rqlp"
        ),
    ),
    (
        "policies/python/selected-boundary-no-network-io.rqlp",
        include_str!(
            "../policy-packs/bifrost.effects/policies/python/selected-boundary-no-network-io.rqlp"
        ),
    ),
    (
        "policies/ruby/selected-boundary-no-network-io.rqlp",
        include_str!(
            "../policy-packs/bifrost.effects/policies/ruby/selected-boundary-no-network-io.rqlp"
        ),
    ),
    (
        "policies/rust/selected-boundary-no-network-io.rqlp",
        include_str!(
            "../policy-packs/bifrost.effects/policies/rust/selected-boundary-no-network-io.rqlp"
        ),
    ),
    (
        "policies/scala/selected-boundary-no-network-io.rqlp",
        include_str!(
            "../policy-packs/bifrost.effects/policies/scala/selected-boundary-no-network-io.rqlp"
        ),
    ),
    (
        "policies/typescript/selected-boundary-no-network-io.rqlp",
        include_str!(
            "../policy-packs/bifrost.effects/policies/typescript/selected-boundary-no-network-io.rqlp"
        ),
    ),
];

#[cfg(test)]
const EMBEDDED_POLICY_PACK_SOURCES: &[(&str, &str)] = &[
    ("bifrost.code-smells", CODE_SMELLS_MANIFEST_SOURCE),
    ("bifrost.correctness", CORRECTNESS_MANIFEST_SOURCE),
    ("bifrost.security", SECURITY_MANIFEST_SOURCE),
    ("bifrost.effects", EFFECTS_MANIFEST_SOURCE),
];

#[cfg(test)]
const EMBEDDED_POLICY_SOURCES: &[(&str, &[(&str, &str)])] = &[
    ("bifrost.code-smells", CODE_SMELLS_POLICY_SOURCES),
    ("bifrost.correctness", CORRECTNESS_POLICY_SOURCES),
    ("bifrost.security", SECURITY_POLICY_SOURCES),
    ("bifrost.effects", EFFECTS_POLICY_SOURCES),
];

static BUILT_IN_CATALOG: OnceLock<BuiltInPolicyCatalog> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuiltInPolicyPackManifest {
    pub schema_version: u32,
    pub id: String,
    pub version: String,
    pub name: String,
    pub description: String,
    pub policies: Vec<BuiltInPolicyManifestEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub catalogs: Vec<PolicyCatalogFile>,
    /// Known identifier misspellings this pack supplies to the run, for
    /// `js/misspelled-identifier` (#10386).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier_typos: Option<PolicyDataFile>,
}

/// A data document a pack ships beside its policies, pinned by the canonical
/// content digest of its parsed form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyDataFile {
    /// A portable `data/*.txt` path inside the pack.
    pub path: String,
    /// Lower-case hex of the parsed document's content digest, such as
    /// [`IdentifierTypoTable::content_hash_hex`].
    pub content_hash: String,
}

/// A catalog document with its canonical typed semantic content pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyCatalogFile {
    pub path: String,
    pub semantic_hash: String,
}

/// The deterministic multi-pack catalog returned by CLI and MCP policy
/// listing. Entries are ordered by stable pack ID.
///
/// `schema_version` is the pack manifest schema version every loaded pack
/// declares, so the listing has no version of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuiltInPolicyCatalogManifest {
    pub schema_version: u32,
    pub packs: Vec<BuiltInPolicyPackManifest>,
    /// Root entries and supplied packs that did not join the catalog, in load
    /// order. Omitted when every pack loaded, so a clean catalog keeps its
    /// document and digest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_packs: Vec<RejectedPolicyPack>,
    /// Policies of loaded packs that did not join the catalog, in load
    /// order. Omitted when every policy of every loaded pack loaded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_policies: Vec<RejectedPolicy>,
}

/// One policy of a loaded pack that the catalog did not load. The rest of
/// its pack loads (#10941).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RejectedPolicy {
    pub pack: String,
    pub id: String,
    pub path: String,
    /// The manifest's category and activation, which decide whether a
    /// pack, category or default selection would have included it.
    pub category: String,
    pub activation: PolicyActivation,
    pub reason: PolicyRejection,
    pub message: String,
}

/// Why a policy of a loaded pack did not join the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyRejection {
    /// The source's authored or resolved identity is not the one the
    /// manifest records, as when the engine's identity of the policy changed
    /// after the pack was pinned.
    StalePolicyPin,
    /// The source does not load in this engine.
    InvalidPolicySource,
}

impl PolicyRejection {
    /// The wire name, as `rejected_policies` lists it.
    pub const fn label(self) -> &'static str {
        match self {
            Self::StalePolicyPin => "stale-policy-pin",
            Self::InvalidPolicySource => "invalid-policy-source",
        }
    }
}

impl fmt::Display for RejectedPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "policy `{}` of pack `{}` ({}): {}",
            self.id,
            self.pack,
            self.reason.label(),
            self.message
        )
    }
}

/// A rejected pack or policy of the built-in catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuiltInRejection {
    Pack(RejectedPolicyPack),
    Policy(RejectedPolicy),
}

impl fmt::Display for BuiltInRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pack(rejection) => write!(formatter, "pack {rejection}"),
            Self::Policy(rejection) => rejection.fmt(formatter),
        }
    }
}

/// One policy pack root entry, or one supplied pack, that the catalog did not
/// load. Every other pack loads without it (#10941).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RejectedPolicyPack {
    /// The root entry name, or the manifest ID of a supplied pack
    /// (`#<position>` when its manifest does not parse).
    pub pack: String,
    pub reason: PolicyPackRejection,
    pub message: String,
    /// The run data the rejected pack may have supplied.
    #[serde(skip)]
    pub(crate) may_supply: PackSupplies,
    /// The policy IDs its manifest declared; empty when the manifest did
    /// not load. A selection that names one of them is ambiguous.
    #[serde(skip)]
    pub(crate) declared_policy_ids: Vec<String>,
}

/// The policy IDs a manifest declares.
fn declared_policy_ids(manifest: &BuiltInPolicyPackManifest) -> Vec<String> {
    manifest
        .policies
        .iter()
        .map(|entry| entry.id.clone())
        .collect()
}

/// The run data a pack supplies beside its policies, which every run reads
/// as a union over the loaded packs. A rejected pack's share is missing from
/// that union.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PackSupplies {
    pub(crate) identifier_typos: bool,
    pub(crate) catalogs: bool,
}

impl PackSupplies {
    /// A pack whose manifest did not load may have supplied anything.
    const UNKNOWN: Self = Self {
        identifier_typos: true,
        catalogs: true,
    };

    fn declared_by(manifest: &BuiltInPolicyPackManifest) -> Self {
        Self {
            identifier_typos: manifest.identifier_typos.is_some(),
            catalogs: !manifest.catalogs.is_empty(),
        }
    }
}

/// Why a pack did not join the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyPackRejection {
    /// A root entry without `manifest.json`. The pack release contract
    /// defines a pack by its manifest, so the entry declares no policy and
    /// none is lost.
    NotAPack,
    /// A root entry the loader does not follow or cannot name: a symlink, or
    /// a name that is not UTF-8. It may hold a pack.
    UnsupportedEntry,
    /// The manifest is unreadable, malformed, of an unsupported schema, or
    /// declares a pack ID other than its directory name.
    InvalidManifest,
    /// A file the manifest declares is missing or unreadable, or a policy
    /// does not match its recorded identity.
    InvalidContent,
    /// The pack ID, a policy ID, or the identifier typo table conflicts with
    /// a pack loaded earlier.
    Conflict,
}

impl PolicyPackRejection {
    /// Whether the rejected entry may have held policies. Only an entry that
    /// declares no pack holds none.
    pub const fn may_lose_policies(self) -> bool {
        !matches!(self, Self::NotAPack)
    }

    /// The wire name, as `rejected_packs` lists it.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotAPack => "not-a-pack",
            Self::UnsupportedEntry => "unsupported-entry",
            Self::InvalidManifest => "invalid-manifest",
            Self::InvalidContent => "invalid-content",
            Self::Conflict => "conflict",
        }
    }
}

/// One rejection as messages show it: the entry, its reason as
/// `rejected_packs` lists it, and the message.
impl fmt::Display for RejectedPolicyPack {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "`{}` ({}): {}",
            self.pack,
            self.reason.label(),
            self.message
        )
    }
}

/// Every rejection in `rejections`, in order, for one message.
fn describe_rejections<'a>(rejections: impl IntoIterator<Item = &'a RejectedPolicyPack>) -> String {
    let items = rejections
        .into_iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
        format_args!("{}", items.join("; ")),
        format_args!("rejected policy packs"),
        items.iter(),
    )
    .into_string()
}

/// A rejected pack or policy as one built-in selection must report it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltInRejectionNotice {
    pub rejection: BuiltInRejection,
    /// The selection may be missing what was rejected: under a selection
    /// that names no policy ID, a pack that may have held policies when the
    /// selection spans the catalog, or a default-activation policy that its
    /// packs and categories would have included. A report gives such a
    /// notice error severity.
    pub selection_incomplete: bool,
}

/// How a shipped policy joins a run. `Default` policies join every pack and
/// category selection; an `OptIn` policy runs only when a policy-id selector
/// names it, because its meaning depends on reviewed workspace configuration
/// a default run cannot assume.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyActivation {
    #[default]
    Default,
    OptIn,
}

/// One built-in policy entry under the schema-v2 identity contract.
///
/// `authored_hash` is always present: it is the deterministic identity of the
/// authored plan with qualified semantic-model locators preserved, so a
/// catalog listing is stable before any workspace exists. `resolved_semantic_hash`
/// is present only when the authored source resolves without a model, in which
/// case the two identities are recorded separately and both are verified. A
/// policy with a deferred qualified locator leaves the field absent; its
/// executable identity is minted after activation by
/// [`SelectedBuiltInPolicy::resolve`] and is never pinned to the authored hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuiltInPolicyManifestEntry {
    pub path: String,
    pub id: String,
    pub authored_hash: String,
    pub resolved_semantic_hash: Option<String>,
    pub category: String,
    pub supported_languages: Vec<String>,
    pub required_capabilities: Vec<String>,
    pub severity_rationale: String,
    pub remediation: String,
    #[serde(default)]
    pub activation: PolicyActivation,
}

pub use brokk_bifrost_policy_api::BuiltInPolicySelection;

pub use brokk_bifrost_policy_api::BuiltInPolicySelectionRecord;

impl brokk_bifrost_policy_api::SelectionRecordCatalog for BuiltInPolicyCatalog {
    fn selection_digest(&self) -> &str {
        self.digest()
    }
}

impl brokk_bifrost_policy_api::SelectionRecordPolicy for SelectedBuiltInPolicy<'_> {
    fn selection_policy_id(&self) -> &str {
        &self.manifest.id
    }
}

/// One built-in-style pack: a manifest document plus its embedded `.rqlp`
/// sources. The shipped catalog is built from these, and a host that embeds
/// its own reviewed pack uses the same construction so both obtain the same
/// authored identity and post-activation resolution contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedPolicyPack {
    manifest: String,
    sources: Vec<(String, String)>,
    identifier_typos: Option<String>,
    /// The configured policy pack root this pack was read from. Each policy
    /// run reads the pack's catalog documents from it again.
    root: Option<PathBuf>,
}

impl EmbeddedPolicyPack {
    pub fn new(manifest: impl Into<String>) -> Self {
        Self {
            manifest: manifest.into(),
            sources: Vec::new(),
            identifier_typos: None,
            root: None,
        }
    }

    /// The document the manifest's `identifier_typos` entry names.
    pub fn with_identifier_typos(mut self, document: impl Into<String>) -> Self {
        self.identifier_typos = Some(document.into());
        self
    }

    pub fn with_source(mut self, path: impl Into<String>, source: impl Into<String>) -> Self {
        self.sources.push((path.into(), source.into()));
        self
    }

    pub fn manifest(&self) -> &str {
        &self.manifest
    }

    pub fn sources(&self) -> &[(String, String)] {
        &self.sources
    }
}

/// One selected built-in policy before workspace activation.
#[derive(Debug, Clone, Copy)]
pub struct SelectedBuiltInPolicy<'a> {
    manifest: &'a BuiltInPolicyManifestEntry,
    source: &'a str,
    pack_id: &'a str,
    selection_provenance: super::finding::PolicySelectionProvenance,
}

impl<'a> SelectedBuiltInPolicy<'a> {
    pub fn manifest(self) -> &'a BuiltInPolicyManifestEntry {
        self.manifest
    }

    pub fn source(self) -> &'a str {
        self.source
    }

    pub const fn selection_provenance(self) -> super::finding::PolicySelectionProvenance {
        self.selection_provenance
    }

    /// The deterministic pre-activation catalog identity of this entry.
    pub fn authored_hash(self) -> &'a str {
        &self.manifest.authored_hash
    }

    /// The checked-in executable identity, recorded only when the source
    /// resolves without an analyzer. A deferred entry returns `None` here and
    /// receives its identity from [`Self::resolve`] after activation.
    pub fn recorded_resolved_semantic_hash(self) -> Option<&'a str> {
        self.manifest.resolved_semantic_hash.as_deref()
    }

    pub fn source_identity(self) -> PolicySourceIdentity {
        PolicySourceIdentity::new(format!("builtin:{}/{}", self.pack_id, self.manifest.path))
    }

    /// Resolve every deferred qualified locator against the pinned analyzer
    /// snapshot and mint the executable identity.
    ///
    /// The resolved plan comes from the same registry boundary that loads a
    /// workspace policy with an analyzer, so a built-in policy and a directly
    /// registered policy with identical sources close to identical plans and
    /// identical semantic hashes. A failure keeps its typed locator diagnostic
    /// code. A resolution that no longer matches the checked-in executable
    /// identity is a changed model family and is refused rather than silently
    /// accepted, and a location that resolves only partially, ambiguously, or
    /// through a conflicting overlay keeps the loader's own typed rejection.
    pub fn resolve(
        self,
        analyzer: &dyn IAnalyzer,
    ) -> Result<ResolvedBuiltInPolicy, BuiltInPolicyError> {
        let mut catalogs =
            TaintCatalogRegistry::new_without_workspace(CatalogRegistryLimits::default());
        let parsed = super::parse_rqlp_source(self.source, self.source_identity())
            .map_err(|error| BuiltInPolicyError::new(error.to_string()))?;
        if policy_needs_catalog_registry(parsed.document()) {
            register_run_catalogs(&mut catalogs)?;
        }
        let catalogs = Arc::new(catalogs);
        let mut registry =
            PolicyRegistry::new_without_workspace(catalogs, PolicyRegistryLimits::default());
        let loaded = registry
            .register_policy_bytes_with_analyzer(
                self.source_identity(),
                self.source.as_bytes(),
                analyzer,
            )
            .map_err(|error| self.resolution_error(error))?;
        let resolved_semantic_hash = loaded.semantic_hash();
        if let Some(recorded) = self.recorded_resolved_semantic_hash()
            && recorded != resolved_semantic_hash.to_string()
        {
            return Err(BuiltInPolicyError::with_code(
                CHANGED_FAMILY_CODE,
                format!(
                    "built-in policy `{}` resolved to semantic hash `{resolved_semantic_hash}` \
                     but the manifest records `{recorded}`; the active model family changed",
                    self.manifest.id
                ),
            ));
        }
        Ok(ResolvedBuiltInPolicy {
            loaded: loaded.clone(),
            resolved_semantic_hash,
        })
    }

    fn resolution_error(self, error: PolicyRegistryError) -> BuiltInPolicyError {
        match error {
            PolicyRegistryError::Source(source) => BuiltInPolicyError::with_code(
                source.diagnostic.code,
                format!(
                    "built-in policy `{}` could not resolve its qualified locators against the \
                     active semantic-model snapshot: {}",
                    self.manifest.id, source.diagnostic.message
                ),
            ),
            other => BuiltInPolicyError::with_code(
                LOCATOR_RESOLUTION_CODE,
                format!(
                    "built-in policy `{}` failed to load after workspace activation: {other}",
                    self.manifest.id
                ),
            ),
        }
    }
}

const LOCATOR_RESOLUTION_CODE: &str = "built-in-policy-locator-resolution-failed";
const CHANGED_FAMILY_CODE: &str = "built-in-policy-changed-model-family";

/// One built-in policy after every deferred locator resolved against the
/// pinned active semantic-model snapshot.
#[derive(Debug, Clone)]
pub struct ResolvedBuiltInPolicy {
    loaded: LoadedPolicy,
    resolved_semantic_hash: PolicySemanticHash,
}

impl ResolvedBuiltInPolicy {
    /// The executable identity. It varies with the active model family and
    /// provenance that resolved the deferred locators.
    pub const fn resolved_semantic_hash(&self) -> PolicySemanticHash {
        self.resolved_semantic_hash
    }

    /// The resolved call and receiver locators, including the active
    /// semantic-model pack identity and provenance that affected resolution.
    pub fn resolved_locators(&self) -> impl Iterator<Item = &ResolvedPolicyLocator> {
        self.loaded
            .resolved_selectors()
            .iter()
            .flat_map(|selector| selector.resolved_locators.iter())
    }

    pub fn locator_provenance(&self) -> impl Iterator<Item = &SemanticModelProvenance> {
        self.resolved_locators()
            .filter_map(|locator| locator.provenance.as_ref())
    }

    pub fn to_canonical_semantic_json(&self) -> serde_json::Value {
        self.loaded.to_canonical_semantic_json()
    }
}

#[derive(Debug)]
pub struct BuiltInPolicyCatalog {
    document: BuiltInPolicyCatalogManifest,
    source_by_policy_id: HashMap<String, String>,
    digest: String,
    /// The union of every pack's identifier typo table.
    identifier_typos: Option<Arc<IdentifierTypoTable>>,
    /// The configured root of each loaded pack read from one, keyed by pack ID.
    pack_roots: HashMap<String, PathBuf>,
}

impl BuiltInPolicyCatalog {
    /// Load host-supplied rules. A production core without rules has an empty
    /// catalog; acquiring and verifying a release belongs to its host.
    ///
    /// The variable holds one root or an OS path list (the `PATH` syntax), so a
    /// host can activate catalog releases it acquired separately as one
    /// catalog. Pack and policy ids stay unique across roots.
    ///
    /// A root that cannot be read fails the whole catalog, because no pack in
    /// it can load. An entry of a readable root that fails is rejected alone
    /// and listed in the catalog document (#10941).
    fn load() -> Result<Self, BuiltInPolicyError> {
        if let Some(roots) = configured_policy_pack_roots()? {
            let roots = std::env::split_paths(&roots).collect::<Vec<_>>();
            if roots.iter().any(|root| root.as_os_str().is_empty()) {
                return Err(BuiltInPolicyError::new(format!(
                    "{POLICY_PACK_ROOT_ENV} must name policy pack roots without empty entries"
                )));
            }
            let mut packs = Vec::new();
            let mut rejected = Vec::new();
            for root in &roots {
                let (root_packs, root_rejected) = load_external_policy_packs(root)?;
                packs.extend(root_packs);
                rejected.extend(root_rejected);
            }
            return Ok(Self::from_packs(packs, rejected));
        }

        // Test-support is explicitly enabled by repository regression suites,
        // never by the default engine/host release features.
        #[cfg(any(test, feature = "test-support"))]
        return Self::load_regression_fixture();
        #[cfg(not(any(test, feature = "test-support")))]
        Ok(Self::without_rules())
    }

    /// Construct the core engine's empty catalog, before a host supplies rules.
    pub fn without_rules() -> Self {
        Self::from_embedded_packs(Vec::new())
    }

    /// Build a regression fixture catalog, never a default product catalog.
    #[cfg(any(test, feature = "test-support"))]
    fn load_regression_fixture() -> Result<Self, BuiltInPolicyError> {
        #[cfg(all(not(test), feature = "test-support"))]
        {
            // Repository integration suites explicitly enable test-support.
            // Fixtures are excluded from published crate archives, so a
            // downstream test-support build still defaults to an empty core.
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("policy-packs");
            if !root.is_dir() {
                return Ok(Self::without_rules());
            }
            let catalog = load_external_policy_catalog(&root)?;
            if !catalog.document.rejected_packs.is_empty() {
                return Err(BuiltInPolicyError::new(format!(
                    "regression fixture packs were rejected: {:?}",
                    catalog.document.rejected_packs
                )));
            }
            let packs = [
                CODE_SMELLS_PACK_ID,
                CORRECTNESS_PACK_ID,
                SECURITY_PACK_ID,
                EFFECTS_PACK_ID,
            ]
            .into_iter()
            .map(|id| {
                let manifest = catalog.pack_manifest(id).ok_or_else(|| {
                    BuiltInPolicyError::new(format!("regression fixture pack `{id}` is missing"))
                })?;
                let source = serde_json::to_string(manifest).map_err(|error| {
                    BuiltInPolicyError::new(format!("invalid regression fixture: {error}"))
                })?;
                Ok(manifest.policies.iter().fold(
                    EmbeddedPolicyPack::new(source),
                    |pack, policy| {
                        pack.with_source(
                            policy.path.clone(),
                            catalog.source_by_policy_id[&policy.id].clone(),
                        )
                    },
                ))
            })
            .collect::<Result<Vec<_>, BuiltInPolicyError>>()?;
            let catalog = Self::from_embedded_packs(packs);
            assert!(
                catalog.document.rejected_packs.is_empty(),
                "re-embedded regression fixture packs were rejected: {:?}",
                catalog.document.rejected_packs
            );
            Ok(catalog)
        }
        #[cfg(test)]
        {
            let packs = EMBEDDED_POLICY_PACK_SOURCES
                .iter()
                .map(|(pack_id, manifest_source)| {
                    let sources = EMBEDDED_POLICY_SOURCES
                        .iter()
                        .find(|(embedded_id, _)| embedded_id == pack_id)
                        .map(|(_, sources)| *sources)
                        .unwrap_or_else(|| {
                            panic!("pack `{pack_id}` has a manifest but no embedded source table")
                        });
                    sources.iter().fold(
                        EmbeddedPolicyPack::new(*manifest_source),
                        |pack, (path, source)| pack.with_source(*path, *source),
                    )
                })
                .collect();
            let catalog = Self::from_embedded_packs(packs);
            assert!(
                catalog.document.rejected_packs.is_empty(),
                "retained regression fixture packs were rejected: {:?}",
                catalog.document.rejected_packs
            );
            Ok(catalog)
        }
    }

    /// Build a catalog from embedded packs at the built-in identity boundary.
    ///
    /// Every source is first closed with qualified locators preserved, which
    /// yields the deterministic `authored_hash`. A source that also closes
    /// without an analyzer records its executable identity as
    /// `resolved_semantic_hash`; a source with a deferred locator must leave
    /// that field absent, because its executable meaning depends on the
    /// workspace's pinned active model.
    ///
    /// A pack that fails these checks, or conflicts with a pack before it, is
    /// listed in [`BuiltInPolicyCatalogManifest::rejected_packs`] and the
    /// others still load.
    pub fn from_embedded_packs(packs: Vec<EmbeddedPolicyPack>) -> Self {
        Self::from_packs(packs, Vec::new())
    }

    /// Admit `packs` in order after the root entries already `rejected`.
    fn from_packs(
        packs: Vec<EmbeddedPolicyPack>,
        mut rejected_packs: Vec<RejectedPolicyPack>,
    ) -> Self {
        let mut accepted = Vec::<BuiltInPolicyPackManifest>::with_capacity(packs.len());
        let mut rejected_policies = Vec::new();
        let mut source_by_policy_id = HashMap::new();
        let mut identifier_typos = None::<IdentifierTypoTable>;
        let mut pack_roots = HashMap::new();
        // The catalog documents of the packs accepted so far, in the order
        // every policy run registers them; dropped once the catalog loads.
        let mut catalog_documents = Vec::new();
        for (position, pack) in packs.into_iter().enumerate() {
            let (manifest, pack_typos, pack_rejected_policies) =
                match admit_policy_pack(position, &pack) {
                    Ok(admitted) => admitted,
                    Err(rejection) => {
                        rejected_packs.push(rejection);
                        continue;
                    }
                };
            // Every policy ID the manifest declared, including those rejected
            // one by one and already removed from `manifest`, for a rejection
            // of the whole pack below.
            let declared_ids = declared_policy_ids(&manifest)
                .into_iter()
                .chain(
                    pack_rejected_policies
                        .iter()
                        .map(|rejected| rejected.id.clone()),
                )
                .collect::<Vec<_>>();
            let conflict = |message: String| RejectedPolicyPack {
                pack: manifest.id.clone(),
                reason: PolicyPackRejection::Conflict,
                message,
                may_supply: PackSupplies::declared_by(&manifest),
                declared_policy_ids: declared_ids.clone(),
            };
            if accepted.iter().any(|earlier| earlier.id == manifest.id) {
                rejected_packs.push(conflict(format!(
                    "built-in manifest id `{}` is declared by an earlier pack",
                    manifest.id
                )));
                continue;
            }
            if let Some(entry) = manifest
                .policies
                .iter()
                .find(|entry| source_by_policy_id.contains_key(&entry.id))
            {
                let earlier = accepted
                    .iter()
                    .find(|earlier| earlier.policies.iter().any(|other| other.id == entry.id))
                    .expect("every loaded policy ID belongs to an accepted pack");
                rejected_packs.push(conflict(format!(
                    "built-in policy id `{}` is already declared by pack `{}`",
                    entry.id, earlier.id
                )));
                continue;
            }
            let merged_typos = match (identifier_typos.as_ref(), pack_typos) {
                // The union is symmetric, so the new pack's table absorbs the
                // accumulated one and a refused merge leaves that one intact.
                (Some(left), Some(right)) => match right.merged(left) {
                    Ok(merged) => Some(merged),
                    Err(error) => {
                        rejected_packs.push(conflict(format!(
                            "identifier typos cannot be merged with earlier packs: {error}"
                        )));
                        continue;
                    }
                },
                (None, right) => right,
                (Some(_), None) => None,
            };
            if let Some(root) = &pack.root
                && let Err(mut rejection) =
                    check_pack_catalogs(root, &manifest, &mut catalog_documents)
            {
                rejection.declared_policy_ids = declared_ids;
                rejected_packs.push(rejection);
                continue;
            }
            if merged_typos.is_some() {
                identifier_typos = merged_typos;
            }
            for entry in &manifest.policies {
                let (_, source) = pack
                    .sources()
                    .iter()
                    .find(|(path, _)| path == &entry.path)
                    .expect("admitted manifest paths exactly match embedded sources");
                source_by_policy_id.insert(entry.id.clone(), source.clone());
            }
            rejected_policies.extend(pack_rejected_policies);
            if let Some(root) = pack.root {
                pack_roots.insert(manifest.id.clone(), root);
            }
            accepted.push(manifest);
        }
        let document = BuiltInPolicyCatalogManifest {
            schema_version: BUILT_IN_MANIFEST_SCHEMA_VERSION,
            packs: accepted,
            rejected_packs,
            rejected_policies,
        };

        let digest = {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(
                serde_json::to_vec(&document)
                    .expect("catalog manifest serialization is infallible"),
            );
            hasher
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        };

        Self {
            document,
            source_by_policy_id,
            digest,
            identifier_typos: identifier_typos.map(Arc::new),
            pack_roots,
        }
    }

    pub fn document(&self) -> &BuiltInPolicyCatalogManifest {
        &self.document
    }

    /// The known identifier misspellings the loaded packs supply, which a
    /// host activates with `PolicyEvaluationOptions::with_identifier_typos`.
    pub fn identifier_typos(&self) -> Option<&Arc<IdentifierTypoTable>> {
        self.identifier_typos.as_ref()
    }

    /// A stable identity for the shipped catalog: the SHA-256 of the
    /// serialized catalog manifest. Any change to the shipped pack set --
    /// a policy added, removed, re-hashed, or a pack version bump -- changes
    /// this value, so a run pinned to it witnesses exactly which built-in
    /// catalog was active even when a pack version was not bumped.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn manifest(&self) -> &BuiltInPolicyPackManifest {
        self.pack_manifest(CODE_SMELLS_PACK_ID)
            .expect("the compatibility code-smells manifest is embedded")
    }

    pub fn pack_manifest(&self, pack_id: &str) -> Option<&BuiltInPolicyPackManifest> {
        self.document.packs.iter().find(|pack| pack.id == pack_id)
    }

    /// Resolve a selection against the shipped catalog.
    ///
    /// Every non-empty dimension is a constraint, not an addition: a policy is
    /// selected when its pack, its category, and its id each satisfy the
    /// dimension the caller provided, and an empty dimension constrains
    /// nothing. So `packs = [p]` with `policy_ids = [i]` runs the single
    /// policy `i` inside `p`, never the whole pack (issue 2923). Output keeps
    /// catalog order, which reports and digests depend on.
    pub fn select<'a>(
        &'a self,
        selection: &BuiltInPolicySelection,
    ) -> Result<Vec<SelectedBuiltInPolicy<'a>>, BuiltInPolicyError> {
        // A caller that names no built-in selector asks for no built-in
        // policy; the whole catalog is requested by naming its packs.
        if selection.is_empty() {
            return Ok(Vec::new());
        }

        for pack in &selection.packs {
            if self.pack_manifest(pack).is_none() {
                if let Some(rejected) = self
                    .document
                    .rejected_packs
                    .iter()
                    .find(|rejected| &rejected.pack == pack)
                {
                    return Err(BuiltInPolicyError::new(format!(
                        "built-in policy pack `{pack}` was rejected: {rejected}"
                    )));
                }
                return Err(BuiltInPolicyError::new(format!(
                    "unknown built-in policy pack `{pack}`{}",
                    self.lost_pack_context()
                )));
            }
        }

        for category in &selection.categories {
            let known = self
                .document
                .packs
                .iter()
                .flat_map(|pack| pack.policies.iter())
                .any(|entry| &entry.category == category);
            if !known {
                return Err(BuiltInPolicyError::new(format!(
                    "unknown built-in policy category `{category}`{}",
                    self.lost_pack_context()
                )));
            }
        }

        for policy_id in &selection.policy_ids {
            if !self.source_by_policy_id.contains_key(policy_id) {
                if let Some(rejected) = self
                    .document
                    .rejected_policies
                    .iter()
                    .find(|rejected| &rejected.id == policy_id)
                {
                    return Err(BuiltInPolicyError::new(format!(
                        "built-in policy `{policy_id}` was rejected: {rejected}"
                    )));
                }
                return Err(BuiltInPolicyError::new(format!(
                    "unknown built-in policy id `{policy_id}`{}",
                    self.lost_pack_context()
                )));
            }
        }

        if selection.packs.is_empty()
            && selection.categories.is_empty()
            && selection.policy_ids.is_empty()
        {
            return Err(BuiltInPolicyError::new(format!(
                "built-in policy exclusions {:?} need a positive selection: name a pack, \
                 category, or policy id to exclude from",
                selection.excluded_policy_ids
            )));
        }

        for policy_id in &selection.excluded_policy_ids {
            if !self.source_by_policy_id.contains_key(policy_id) {
                return Err(BuiltInPolicyError::new(format!(
                    "unknown built-in policy id `{policy_id}` in the exclusions"
                )));
            }
        }

        let selected = self
            .document
            .packs
            .iter()
            .flat_map(|pack| pack.policies.iter().map(move |entry| (pack, entry)))
            .filter(|(pack, entry)| {
                [
                    (&selection.packs, &pack.id),
                    (&selection.categories, &entry.category),
                    (&selection.policy_ids, &entry.id),
                ]
                .into_iter()
                .all(|(dimension, value)| dimension.is_empty() || dimension.contains(value))
            })
            // An opt-in policy runs only when a policy-id selector names it:
            // its meaning depends on reviewed workspace configuration, and a
            // pack- or category-wide selection must not activate it silently.
            .filter(|(_, entry)| {
                entry.activation != PolicyActivation::OptIn
                    || selection.policy_ids.contains(&entry.id)
            })
            .map(|(pack, entry)| SelectedBuiltInPolicy {
                manifest: entry,
                source: self.source_by_policy_id[entry.id.as_str()].as_str(),
                pack_id: pack.id.as_str(),
                selection_provenance: if selection.policy_ids.contains(&entry.id) {
                    super::finding::PolicySelectionProvenance::ExplicitPolicyId
                } else {
                    super::finding::PolicySelectionProvenance::PackCategoryOrDefault
                },
            })
            .collect::<Vec<_>>();
        if selected.is_empty() {
            return Err(BuiltInPolicyError::new(format!(
                "built-in policy selection matches no policy: every named selector exists, \
                 but no policy satisfies all of them together (packs {:?}, categories {:?}, \
                 policy ids {:?})",
                selection.packs, selection.categories, selection.policy_ids
            )));
        }
        for policy_id in &selection.excluded_policy_ids {
            if !selected
                .iter()
                .any(|policy| &policy.manifest.id == policy_id)
            {
                return Err(BuiltInPolicyError::new(format!(
                    "excluded built-in policy id `{policy_id}` is not in the selected policy set \
                     (packs {:?}, categories {:?}, policy ids {:?}); exclude only policies the \
                     positive selectors select",
                    selection.packs, selection.categories, selection.policy_ids
                )));
            }
        }
        let remaining = selected
            .into_iter()
            .filter(|policy| !selection.excluded_policy_ids.contains(&policy.manifest.id))
            .collect::<Vec<_>>();
        if remaining.is_empty() {
            return Err(BuiltInPolicyError::new(format!(
                "built-in policy exclusions remove every selected policy: no policy is left to \
                 run (packs {:?}, categories {:?}, policy ids {:?}, excluded policy ids {:?})",
                selection.packs,
                selection.categories,
                selection.policy_ids,
                selection.excluded_policy_ids
            )));
        }
        Ok(remaining)
    }

    /// The rejections a run of `selection` reports. A selection that names policy IDs selects
    /// only those, and [`Self::select`] has already resolved each to a loaded policy, so a
    /// rejection leaves it incomplete only when the rejected pack or policy also declared a
    /// named ID that is not excluded, which makes that ID ambiguous. Otherwise a rejected pack
    /// that may have held policies leaves it incomplete when the selection names no pack, every
    /// loaded pack, or that pack, and a rejected policy does when the selection's packs and
    /// categories admit it and it is not opt-in. What a rejected pack supplied beside its
    /// policies is judged per consumer policy by [`catalog_identifier_typos_gap`] and
    /// [`catalog_registry_gap`].
    pub fn rejection_notices(
        &self,
        selection: &BuiltInPolicySelection,
    ) -> Vec<BuiltInRejectionNotice> {
        let names_policy_ids = !selection.policy_ids.is_empty();
        // A selection that names every loaded pack, as a default run does or
        // a caller that takes its pack list from the listing, spans the whole
        // catalog, so a rejected pack could have been part of it. A selection
        // of some packs could not have included a pack it does not name; one
        // it names, rejected as a duplicate of a loaded pack, it could.
        let spans_catalog = self
            .document
            .packs
            .iter()
            .all(|pack| selection.packs.contains(&pack.id))
            || selection.packs.is_empty();
        let packs = self
            .document
            .rejected_packs
            .iter()
            .map(|rejection| BuiltInRejectionNotice {
                rejection: BuiltInRejection::Pack(rejection.clone()),
                // Every nonempty dimension constrains the selection, so a pack
                // the selection could not include loses it nothing, even for an
                // ID the pack declared. A rejected pack's own categories are
                // unknown, so a category constraint never excludes it: unknown
                // is not excluded.
                selection_incomplete: rejection.reason.may_lose_policies()
                    && (spans_catalog || selection.packs.contains(&rejection.pack))
                    && (!names_policy_ids
                        || selection
                            .policy_ids
                            .iter()
                            .filter(|id| !selection.excluded_policy_ids.contains(id))
                            .any(|id| rejection.declared_policy_ids.contains(id))),
            });
        let policies =
            self.document
                .rejected_policies
                .iter()
                .map(|rejection| BuiltInRejectionNotice {
                    rejection: BuiltInRejection::Policy(rejection.clone()),
                    // An excluded ID does not run, so it is neither missing
                    // nor ambiguous. A policy outside the selected packs or
                    // categories could not have run either, even when its ID
                    // was requested: its pack and category are recorded.
                    selection_incomplete: !selection.excluded_policy_ids.contains(&rejection.id)
                        && (selection.packs.is_empty()
                            || selection.packs.contains(&rejection.pack))
                        && (selection.categories.is_empty()
                            || selection.categories.contains(&rejection.category))
                        && (selection.policy_ids.contains(&rejection.id)
                            || !names_policy_ids
                                && rejection.activation == PolicyActivation::Default),
                });
        packs.chain(policies).collect()
    }

    /// Error context naming the rejected packs and policies that may have
    /// declared an unknown selector.
    fn lost_pack_context(&self) -> String {
        let lost = self
            .document
            .rejected_packs
            .iter()
            .filter(|rejected| rejected.reason.may_lose_policies())
            .map(ToString::to_string)
            .chain(
                self.document
                    .rejected_policies
                    .iter()
                    .map(ToString::to_string),
            )
            .collect::<Vec<_>>();
        if lost.is_empty() {
            return String::new();
        }
        brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
            format_args!(
                "; these rejected packs and policies may have declared it: {}",
                lost.join("; ")
            ),
            format_args!("; these rejected packs and policies may have declared it"),
            lost.iter(),
        )
        .into_string()
    }
}

const MAX_EXTERNAL_POLICY_DIRECTORY_ENTRIES: usize = 4096;
const MAX_EXTERNAL_POLICY_SOURCE_BYTES: u64 = 16 * 1024 * 1024;

/// Check one pack on its own: its manifest, its sources against their
/// recorded identities, and its identifier typo table. A source that does
/// not match its recorded identity rejects that policy only; the returned
/// manifest no longer lists it. Conflicts with other packs are checked by
/// the caller.
fn admit_policy_pack(
    position: usize,
    pack: &EmbeddedPolicyPack,
) -> Result<
    (
        BuiltInPolicyPackManifest,
        Option<IdentifierTypoTable>,
        Vec<RejectedPolicy>,
    ),
    RejectedPolicyPack,
> {
    let mut manifest =
        serde_json::from_str::<BuiltInPolicyPackManifest>(pack.manifest()).map_err(|error| {
            RejectedPolicyPack {
                pack: format!("#{position}"),
                reason: PolicyPackRejection::InvalidManifest,
                message: format!("invalid built-in manifest: {error}"),
                may_supply: PackSupplies::UNKNOWN,
                declared_policy_ids: Vec::new(),
            }
        })?;
    let reject = |reason, error: BuiltInPolicyError| RejectedPolicyPack {
        pack: manifest.id.clone(),
        reason,
        message: error.to_string(),
        may_supply: PackSupplies::declared_by(&manifest),
        declared_policy_ids: declared_policy_ids(&manifest),
    };
    validate_manifest_shape(&manifest)
        .map_err(|error| reject(PolicyPackRejection::InvalidManifest, error))?;
    let manifest_paths = manifest
        .policies
        .iter()
        .map(|entry| entry.path.as_str())
        .collect::<BTreeSet<_>>();
    let embedded_paths = pack
        .sources()
        .iter()
        .map(|(path, _)| path.as_str())
        .collect::<BTreeSet<_>>();
    if manifest_paths != embedded_paths {
        return Err(reject(
            PolicyPackRejection::InvalidContent,
            BuiltInPolicyError::new(format!(
                "built-in manifest `{}` paths do not exactly match embedded policy sources",
                manifest.id
            )),
        ));
    }
    let typos = pack_identifier_typos(&manifest, pack)
        .map_err(|error| reject(PolicyPackRejection::InvalidContent, error))?;
    let mut rejected_policies = Vec::new();
    for (path, source) in pack.sources() {
        let entry = manifest
            .policies
            .iter()
            .find(|entry| &entry.path == path)
            .expect("manifest paths exactly match embedded sources");
        if let Err((reason, message)) = check_policy_source_identity(&manifest.id, entry, source) {
            rejected_policies.push(RejectedPolicy {
                pack: manifest.id.clone(),
                id: entry.id.clone(),
                path: entry.path.clone(),
                category: entry.category.clone(),
                activation: entry.activation,
                reason,
                message,
            });
        }
    }
    manifest.policies.retain(|entry| {
        !rejected_policies
            .iter()
            .any(|rejected| rejected.path == entry.path)
    });
    Ok((manifest, typos, rejected_policies))
}

/// Check that one embedded source has the identities its manifest entry
/// records.
fn check_policy_source_identity(
    pack_id: &str,
    entry: &BuiltInPolicyManifestEntry,
    source: &str,
) -> Result<(), (PolicyRejection, String)> {
    let path = &entry.path;
    let identity = PolicySourceIdentity::new(format!("builtin:{pack_id}/{path}"));
    let authored_hash = authored_identity(&identity, source)
        .map_err(|error| (PolicyRejection::InvalidPolicySource, error.to_string()))?;
    if authored_hash != entry.authored_hash {
        return Err((
            PolicyRejection::StalePolicyPin,
            format!(
                "built-in policy `{path}` has authored hash `{authored_hash}` but the \
                 manifest records `{}`",
                entry.authored_hash
            ),
        ));
    }
    match resolved_identity(&identity, source) {
        Ok(resolved_hash) => {
            if let Some(recorded) = &entry.resolved_semantic_hash
                && recorded != &resolved_hash
            {
                return Err((
                    PolicyRejection::StalePolicyPin,
                    format!(
                        "built-in policy `{path}` resolves to `{resolved_hash}` but the \
                         manifest records `{recorded}`"
                    ),
                ));
            }
        }
        Err(rejection) if is_deferred_rejection(&rejection) => {
            if entry.resolved_semantic_hash.is_some() {
                return Err((
                    PolicyRejection::StalePolicyPin,
                    format!(
                        "built-in policy `{path}` defers catalog or workspace resolution and \
                         cannot record a resolved semantic hash before activation"
                    ),
                ));
            }
        }
        Err(rejection) => {
            return Err((
                PolicyRejection::InvalidPolicySource,
                format!("failed to load built-in policy `{path}`: {rejection}"),
            ));
        }
    }
    Ok(())
}

/// One catalog document of an accepted pack, kept only while the catalog
/// loads.
struct LoadedCatalogDocument {
    entry: PolicyCatalogFile,
    identity: String,
    source: String,
}

/// Read and check the catalog documents that a pack read from `root`
/// declares. A document that is missing, malformed or not the pinned one, or
/// that cannot join the catalogs of the packs in `accepted` (a collision or a
/// registry limit), rejects the pack; at run time it would fail every
/// catalog-dependent policy (#10941). The pack's documents join `accepted`
/// only when all of them register, so a rejected pack takes no capacity and
/// causes no collision for a later pack.
fn check_pack_catalogs(
    root: &Path,
    manifest: &BuiltInPolicyPackManifest,
    accepted: &mut Vec<LoadedCatalogDocument>,
) -> Result<(), RejectedPolicyPack> {
    let reject = |reason, message: String| RejectedPolicyPack {
        pack: manifest.id.clone(),
        reason,
        message,
        may_supply: PackSupplies::declared_by(manifest),
        declared_policy_ids: declared_policy_ids(manifest),
    };
    if manifest.catalogs.is_empty() {
        return Ok(());
    }
    let capability = WorkspaceRoot::open_installed_packs(root).map_err(|error| {
        reject(
            PolicyPackRejection::InvalidContent,
            format!("cannot open the policy pack root: {error}"),
        )
    })?;
    let mut own = TaintCatalogRegistry::new_without_workspace(CatalogRegistryLimits::default());
    let mut documents = Vec::with_capacity(manifest.catalogs.len());
    for catalog in &manifest.catalogs {
        let path = Path::new(&manifest.id).join(&catalog.path);
        let document = brokk_bifrost_analysis::workspace_document::read_workspace_document(
            &capability,
            &path,
            &["json"],
            super::catalog::MAX_CATALOG_JSON_BYTES as u64,
        )
        .map_err(|error| reject(PolicyPackRejection::InvalidContent, error.to_string()))?;
        let identity = format!("pack:{}/{}", manifest.id, catalog.path);
        register_pack_catalog(&mut own, catalog, &identity, document.source())
            .map_err(|error| reject(PolicyPackRejection::InvalidContent, error.to_string()))?;
        documents.push(LoadedCatalogDocument {
            entry: catalog.clone(),
            identity,
            source: document.source().to_owned(),
        });
    }
    // Register the accepted documents and then this pack's into a fresh
    // registry with a run's limits, in a run's order. A failure leaves
    // `accepted` unchanged.
    let mut combined =
        TaintCatalogRegistry::new_without_workspace(CatalogRegistryLimits::default());
    for document in accepted.iter() {
        register_pack_catalog(
            &mut combined,
            &document.entry,
            &document.identity,
            &document.source,
        )
        .unwrap_or_else(|error| {
            panic!(
                "accepted catalog `{}` registered with the same documents before: {error}",
                document.identity
            )
        });
    }
    for document in &documents {
        register_pack_catalog(
            &mut combined,
            &document.entry,
            &document.identity,
            &document.source,
        )
        .map_err(|error| reject(PolicyPackRejection::Conflict, error.to_string()))?;
    }
    accepted.extend(documents);
    Ok(())
}

/// Parse the identifier typo table a pack ships and check it against the
/// digest its manifest pins. A pack that names a table must supply it, and a
/// pack that supplies one must name it.
fn pack_identifier_typos(
    manifest: &BuiltInPolicyPackManifest,
    pack: &EmbeddedPolicyPack,
) -> Result<Option<IdentifierTypoTable>, BuiltInPolicyError> {
    let (file, document) = match (&manifest.identifier_typos, &pack.identifier_typos) {
        (None, None) => return Ok(None),
        (Some(file), Some(document)) => (file, document),
        _ => {
            return Err(BuiltInPolicyError::new(format!(
                "built-in manifest `{}` identifier_typos does not match the supplied typo table",
                manifest.id
            )));
        }
    };
    let table = IdentifierTypoTable::parse(document).map_err(|error| {
        BuiltInPolicyError::new(format!(
            "built-in manifest `{}` identifier typos `{}`: {error}",
            manifest.id, file.path
        ))
    })?;
    let content_hash = table.content_hash_hex();
    if content_hash != file.content_hash {
        return Err(BuiltInPolicyError::new(format!(
            "built-in manifest `{}` identifier typos `{}` have content hash `{content_hash}` but the manifest records `{}`",
            manifest.id, file.path, file.content_hash
        )));
    }
    Ok(Some(table))
}

#[cfg(any(test, feature = "test-support"))]
fn load_external_policy_catalog(root: &Path) -> Result<BuiltInPolicyCatalog, BuiltInPolicyError> {
    let (packs, rejected) = load_external_policy_packs(root)?;
    Ok(BuiltInPolicyCatalog::from_packs(packs, rejected))
}

/// Read every entry of one configured policy pack root. The error is for a
/// root that cannot be read; an entry that fails is returned as a rejection
/// and the other entries still load.
fn load_external_policy_packs(
    root: &Path,
) -> Result<(Vec<EmbeddedPolicyPack>, Vec<RejectedPolicyPack>), BuiltInPolicyError> {
    let metadata = fs::symlink_metadata(root).map_err(|error| {
        BuiltInPolicyError::new(format!(
            "cannot inspect configured policy pack root `{}`: {error}",
            root.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(BuiltInPolicyError::new(format!(
            "configured policy pack root `{}` must be a real rules directory",
            root.display()
        )));
    }
    let root = root.canonicalize().map_err(|error| {
        BuiltInPolicyError::new(format!(
            "cannot resolve configured policy pack root `{}`: {error}",
            root.display()
        ))
    })?;
    let workspace_root = WorkspaceRoot::open(&root).map_err(|error| {
        BuiltInPolicyError::new(format!(
            "cannot open configured policy pack root `{}`: {error}",
            root.display()
        ))
    })?;

    let mut entries = fs::read_dir(&root)
        .map_err(|error| {
            BuiltInPolicyError::new(format!(
                "cannot list configured policy pack root `{}`: {error}",
                root.display()
            ))
        })?
        .take(MAX_EXTERNAL_POLICY_DIRECTORY_ENTRIES + 1)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            BuiltInPolicyError::new(format!(
                "cannot read configured policy pack root `{}`: {error}",
                root.display()
            ))
        })?;
    if entries.len() > MAX_EXTERNAL_POLICY_DIRECTORY_ENTRIES {
        return Err(BuiltInPolicyError::new(format!(
            "configured policy pack root `{}` contains more than {MAX_EXTERNAL_POLICY_DIRECTORY_ENTRIES} entries",
            root.display()
        )));
    }
    entries.sort_by_key(|entry| entry.file_name());
    if entries.is_empty() {
        return Err(BuiltInPolicyError::new(format!(
            "configured policy pack root `{}` contains no policy packs",
            root.display()
        )));
    }

    let mut packs = Vec::with_capacity(entries.len());
    let mut rejected = Vec::new();
    for entry in &entries {
        match load_external_policy_pack(&workspace_root, &root, entry) {
            Ok(pack) => packs.push(pack),
            Err(rejection) => rejected.push(rejection),
        }
    }
    Ok((packs, rejected))
}

/// Read one entry of a configured policy pack root: `<pack id>/manifest.json`
/// and the files it declares. Under the pack release contract a pack is a
/// directory with a manifest, so an entry without one declares nothing.
fn load_external_policy_pack(
    workspace_root: &WorkspaceRoot,
    root: &Path,
    entry: &fs::DirEntry,
) -> Result<EmbeddedPolicyPack, RejectedPolicyPack> {
    let name = entry.file_name();
    let Some(pack_id) = name.to_str() else {
        return Err(RejectedPolicyPack {
            pack: name.to_string_lossy().into_owned(),
            reason: PolicyPackRejection::UnsupportedEntry,
            message: "the entry name is not UTF-8".to_owned(),
            may_supply: PackSupplies::UNKNOWN,
            declared_policy_ids: Vec::new(),
        });
    };
    // Before the manifest loads, any pack the entry holds is unknown, and so
    // is what it supplies; an entry that declares no pack supplies nothing.
    let reject = |reason: PolicyPackRejection, message: String| RejectedPolicyPack {
        pack: pack_id.to_owned(),
        reason,
        message,
        may_supply: if reason.may_lose_policies() {
            PackSupplies::UNKNOWN
        } else {
            PackSupplies::default()
        },
        declared_policy_ids: Vec::new(),
    };
    let metadata = fs::symlink_metadata(entry.path()).map_err(|error| {
        reject(
            PolicyPackRejection::UnsupportedEntry,
            format!("cannot inspect the entry: {error}"),
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(reject(
            PolicyPackRejection::UnsupportedEntry,
            "the entry is a symlink; a policy pack must be a real directory".to_owned(),
        ));
    }
    if !metadata.is_dir() {
        return Err(reject(
            PolicyPackRejection::NotAPack,
            "the entry is not a directory".to_owned(),
        ));
    }

    let manifest_path = Path::new(pack_id).join("manifest.json");
    let manifest_source =
        read_optional_external_policy_document(workspace_root, &manifest_path, "json")
            .map_err(|error| reject(PolicyPackRejection::InvalidManifest, error.to_string()))?
            .ok_or_else(|| {
                reject(
                    PolicyPackRejection::NotAPack,
                    "the directory has no manifest.json, so it declares no policy pack".to_owned(),
                )
            })?;
    let manifest =
        serde_json::from_str::<BuiltInPolicyPackManifest>(&manifest_source).map_err(|error| {
            reject(
                PolicyPackRejection::InvalidManifest,
                format!("invalid configured policy manifest `{pack_id}/manifest.json`: {error}"),
            )
        })?;
    let reject = |reason, message: String| RejectedPolicyPack {
        pack: pack_id.to_owned(),
        reason,
        message,
        may_supply: PackSupplies::declared_by(&manifest),
        declared_policy_ids: declared_policy_ids(&manifest),
    };
    validate_manifest_shape(&manifest)
        .map_err(|error| reject(PolicyPackRejection::InvalidManifest, error.to_string()))?;
    if manifest.id != pack_id {
        return Err(reject(
            PolicyPackRejection::InvalidManifest,
            format!(
                "configured policy pack directory `{pack_id}` does not match manifest id `{}`",
                manifest.id
            ),
        ));
    }

    let mut pack = EmbeddedPolicyPack::new(manifest_source);
    pack.root = Some(root.to_path_buf());
    for policy in &manifest.policies {
        let source_path = Path::new(pack_id).join(&policy.path);
        let source = validate_external_policy_path(&policy.path)
            .and_then(|()| read_external_policy_document(workspace_root, &source_path, "rqlp"))
            .map_err(|error| reject(PolicyPackRejection::InvalidContent, error.to_string()))?;
        pack = pack.with_source(policy.path.clone(), source);
    }
    if let Some(typos) = &manifest.identifier_typos {
        let source_path = Path::new(pack_id).join(&typos.path);
        let document = read_external_policy_document(workspace_root, &source_path, "txt")
            .map_err(|error| reject(PolicyPackRejection::InvalidContent, error.to_string()))?;
        pack = pack.with_identifier_typos(document);
    }
    Ok(pack)
}

fn validate_external_policy_path(value: &str) -> Result<(), BuiltInPolicyError> {
    if !value.starts_with("policies/")
        || !value.ends_with(".rqlp")
        || value.contains('\\')
        || value.contains(':')
        || value.contains('\0')
    {
        return Err(BuiltInPolicyError::new(format!(
            "configured policy source path `{value}` must be a portable policies/*.rqlp path"
        )));
    }
    Ok(())
}

/// A bundle file path is relative and portable: forward slashes only, and
/// every component a plain name. The workspace reader then refuses symlinks.
fn validate_policy_bundle_path(value: &str) -> Result<(), BuiltInPolicyError> {
    if value.is_empty()
        || value.contains('\\')
        || value.contains(':')
        || value.contains('\0')
        || !Path::new(value)
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
    {
        return Err(BuiltInPolicyError::new(format!(
            "policy bundle path `{value}` must be a portable relative path"
        )));
    }
    Ok(())
}

fn read_external_policy_document(
    root: &WorkspaceRoot,
    relative_path: &Path,
    extension: &str,
) -> Result<String, BuiltInPolicyError> {
    read_optional_external_policy_document(root, relative_path, extension)?.ok_or_else(|| {
        BuiltInPolicyError::new(format!(
            "configured policy source `{}` does not exist",
            relative_path.display()
        ))
    })
}

/// Only initial absence of the leaf is optional. A failed parent lookup or
/// a file disappearing between classification and open is a read failure.
fn read_optional_external_policy_document(
    root: &WorkspaceRoot,
    relative_path: &Path,
    extension: &str,
) -> Result<Option<String>, BuiltInPolicyError> {
    let parent = relative_path
        .parent()
        .expect("policy files have a parent directory");
    let filename = relative_path
        .file_name()
        .and_then(|name| name.to_str())
        .expect("policy paths are assembled from UTF-8 names");
    let directory = if parent.as_os_str().is_empty() {
        root.root_directory()
    } else {
        root.open_directory(parent)
    }
    .map_err(|error| {
        BuiltInPolicyError::new(format!(
            "invalid or unsafe configured policy path `{}`: {error}",
            relative_path.display()
        ))
    })?;
    directory
        .read_document(filename, &[extension], MAX_EXTERNAL_POLICY_SOURCE_BYTES)
        .map(|document| document.map(|doc| doc.source().to_owned()))
        .map_err(|error| {
            BuiltInPolicyError::new(format!(
                "cannot read configured policy source `{}`: {error}",
                relative_path.display()
            ))
        })
}

/// Analyzer-free identity outcomes for one policy source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySourceIdentityResolution {
    /// The source has a complete analyzer-free executable identity.
    Available { semantic_hash: PolicySemanticHash },
    /// The authored identity is available, but executable identity needs a
    /// run catalog registry, workspace model, or workspace-authored endpoint-set closure.
    WorkspaceRequired {
        diagnostic_code: &'static str,
        message: String,
    },
}

/// The two production-registry identities for one policy source.
///
/// This report deliberately carries no source-byte digest. A caller that
/// needs provenance for a file should compute its raw-byte SHA-256 separately;
/// neither that digest nor an observed scan result is a policy identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySourceIdentityReport {
    pub source_identity: PolicySourceIdentity,
    pub authored_hash: PolicySemanticHash,
    pub analyzer_free: PolicySourceIdentityResolution,
}

/// Compute policy identities without opening a workspace or the built-in
/// catalog.
///
/// The authored hash is minted by the same deferred `PolicyRegistry` boundary
/// used for built-in policy authoring. The analyzer-free result is minted by
/// the strict production registration boundary. A qualified locator or
/// workspace-authored endpoint-set import produces an explicit
/// [`PolicySourceIdentityResolution::WorkspaceRequired`] result; every other
/// registry failure is returned to the caller.
pub fn policy_source_identity(
    identity: PolicySourceIdentity,
    source: &[u8],
) -> Result<PolicySourceIdentityReport, PolicyRegistryError> {
    let authored_hash = authored_semantic_hash(&identity, source)?;
    let analyzer_free = match resolved_semantic_hash(&identity, source) {
        Ok(semantic_hash) => PolicySourceIdentityResolution::Available { semantic_hash },
        Err(error) => match workspace_required_resolution(&error) {
            Some((diagnostic_code, message)) => PolicySourceIdentityResolution::WorkspaceRequired {
                diagnostic_code,
                message: message.to_owned(),
            },
            None => return Err(error),
        },
    };
    Ok(PolicySourceIdentityReport {
        source_identity: identity,
        authored_hash,
        analyzer_free,
    })
}

pub(crate) fn policy_needs_catalog_registry(document: &super::RqlpDocument) -> bool {
    if policy_uses_catalogs(document) {
        return true;
    }
    match document {
        super::RqlpDocument::Policy { definition } => match &definition.analysis {
            super::PolicyAnalysis::Taint { spec } => [
                &spec.sources.include_files,
                &spec.sinks.include_files,
                &spec.sanitizers.include_files,
                &spec.transforms.include_files,
                &spec.external_models.include_files,
            ]
            .iter()
            .any(|references| !references.is_empty()),
            _ => false,
        },
        _ => false,
    }
}

fn policy_uses_catalogs(document: &super::RqlpDocument) -> bool {
    match document {
        super::RqlpDocument::Policy { definition } => match &definition.analysis {
            super::PolicyAnalysis::Taint { spec } => [
                &spec.sources.include_sets,
                &spec.sinks.include_sets,
                &spec.sanitizers.include_sets,
                &spec.transforms.include_sets,
                &spec.external_models.include_sets,
            ]
            .iter()
            .any(|references| !references.is_empty()),
            _ => false,
        },
        _ => false,
    }
}

// Admission is sequential. Each decode pass has its own cache so retention
// ends with that pass; cross-pass reuse is deliberately given up.
fn policy_decode_regex_scope() -> brokk_bifrost_rql_api::query::RegexCacheScope {
    #[cfg(debug_assertions)]
    brokk_bifrost_rql_api::query::debug_assert_regex_cache_inactive();
    brokk_bifrost_rql_api::query::regex_cache_scope()
}

fn authored_semantic_hash(
    identity: &PolicySourceIdentity,
    source: &[u8],
) -> Result<PolicySemanticHash, PolicyRegistryError> {
    let _regex_cache = policy_decode_regex_scope();
    let parsed = super::registry::validate_and_parse_policy_source(identity.clone(), source)?;
    if policy_uses_catalogs(parsed.document()) {
        return Ok(PolicySemanticHash::from_authored_catalog_policy(
            parsed.document(),
        ));
    }
    let mut registry = builtin_policy_registry();
    registry
        .register_parsed_policy_deferred(parsed, source)
        .map(|loaded| loaded.semantic_hash())
}

fn resolved_semantic_hash(
    identity: &PolicySourceIdentity,
    source: &[u8],
) -> Result<PolicySemanticHash, PolicyRegistryError> {
    {
        let _regex_cache = policy_decode_regex_scope();
        let parsed = super::parse_rqlp_source(
            std::str::from_utf8(source).map_err(|error| PolicyRegistryError::InvalidUtf8 {
                source: identity.clone(),
                valid_up_to: error.valid_up_to(),
            })?,
            identity.clone(),
        )?;
        if policy_uses_catalogs(parsed.document()) {
            return Err(PolicyRegistryError::from(super::source::source_error(
                "catalogs-require-policy-run",
                0..source.len(),
                "catalog policy identity requires the run's registered catalogs",
            )));
        }
        // Drop this decoded policy before the registry reparses the source.
        drop(parsed);
    }
    let mut registry = builtin_policy_registry();
    let _regex_cache = policy_decode_regex_scope();
    registry
        .register_policy_bytes(identity.clone(), source)
        .map(|loaded| loaded.semantic_hash())
}

fn authored_identity(
    identity: &PolicySourceIdentity,
    source: &str,
) -> Result<String, BuiltInPolicyError> {
    authored_semantic_hash(identity, source.as_bytes())
        .map(|semantic_hash| semantic_hash.to_string())
        .map_err(|error| {
            BuiltInPolicyError::new(format!(
                "failed to load built-in policy `{identity}`: {error}"
            ))
        })
}

/// The analyzer-free executable identity, available only when the source
/// carries no deferred locator. The error keeps the typed locator diagnostic.
fn resolved_identity(
    identity: &PolicySourceIdentity,
    source: &str,
) -> Result<String, PolicyRegistryError> {
    resolved_semantic_hash(identity, source.as_bytes())
        .map(|semantic_hash| semantic_hash.to_string())
}

fn builtin_policy_registry() -> PolicyRegistry {
    let catalogs = Arc::new(TaintCatalogRegistry::new_without_workspace(
        CatalogRegistryLimits::default(),
    ));
    PolicyRegistry::new_without_workspace(catalogs, PolicyRegistryLimits::default())
}

/// Whether an analyzer-free registration failed only because a qualified
/// locator needs an active model or a workspace-authored endpoint-set import
/// needs the workspace. Every other failure is an authoring defect.
fn is_deferred_rejection(error: &PolicyRegistryError) -> bool {
    workspace_required_resolution(error).is_some()
}

fn workspace_required_resolution(error: &PolicyRegistryError) -> Option<(&'static str, &str)> {
    match error {
        PolicyRegistryError::Source(source)
            if is_qualified_locator_code(source.diagnostic.code)
                || source.diagnostic.code == "catalogs-require-policy-run" =>
        {
            Some((source.diagnostic.code, source.diagnostic.message.as_str()))
        }
        PolicyRegistryError::EndpointSetImport { error, .. }
            if error.diagnostic.code == "endpoint-set-import-requires-workspace" =>
        {
            Some((error.diagnostic.code, error.diagnostic.message.as_str()))
        }
        PolicyRegistryError::DeclarationSelectionImport { error, .. }
            if error.diagnostic.code == "declaration-selection-import-requires-workspace" =>
        {
            Some((error.diagnostic.code, error.diagnostic.message.as_str()))
        }
        _ => None,
    }
}

fn validate_manifest_shape(manifest: &BuiltInPolicyPackManifest) -> Result<(), BuiltInPolicyError> {
    if manifest.schema_version != BUILT_IN_MANIFEST_SCHEMA_VERSION {
        return Err(BuiltInPolicyError::new(format!(
            "unsupported built-in manifest schema version {}",
            manifest.schema_version
        )));
    }
    if manifest.version.is_empty() || manifest.name.is_empty() || manifest.description.is_empty() {
        return Err(BuiltInPolicyError::new(
            "built-in manifest version, name, and description must be non-empty",
        ));
    }
    if manifest.policies.is_empty() && manifest.catalogs.is_empty() {
        return Err(BuiltInPolicyError::new(
            "built-in manifest must contain at least one policy or catalog",
        ));
    }

    let mut catalog_paths = HashSet::new();
    for catalog in &manifest.catalogs {
        validate_policy_bundle_path(&catalog.path)?;
        if !catalog.path.ends_with(".json") || !catalog_paths.insert(&catalog.path) {
            return Err(BuiltInPolicyError::new(format!(
                "invalid or duplicate catalog path `{}`",
                catalog.path
            )));
        }
        validate_sha256_field(&catalog.path, "semantic_hash", &catalog.semantic_hash)?;
    }
    if let Some(typos) = &manifest.identifier_typos {
        validate_policy_bundle_path(&typos.path)?;
        if !typos.path.starts_with("data/") || !typos.path.ends_with(".txt") {
            return Err(BuiltInPolicyError::new(format!(
                "identifier typos path `{}` must be a data/*.txt path",
                typos.path
            )));
        }
        validate_sha256_field(&typos.path, "content_hash", &typos.content_hash)?;
    }
    let mut paths = HashSet::new();
    let mut ids = HashSet::new();
    for entry in &manifest.policies {
        if !paths.insert(entry.path.as_str()) {
            return Err(BuiltInPolicyError::new(format!(
                "duplicate built-in policy path `{}`",
                entry.path
            )));
        }
        if !ids.insert(entry.id.as_str()) {
            return Err(BuiltInPolicyError::new(format!(
                "duplicate built-in policy id `{}`",
                entry.id
            )));
        }
        validate_sha256_field(&entry.id, "authored_hash", &entry.authored_hash)?;
        if let Some(resolved) = &entry.resolved_semantic_hash {
            validate_sha256_field(&entry.id, "resolved_semantic_hash", resolved)?;
        }
        let id = PolicyId::new(&entry.id).map_err(|error| {
            BuiltInPolicyError::new(format!(
                "invalid built-in policy id `{}`: {error}",
                entry.id
            ))
        })?;
        if id.as_str() != entry.id {
            return Err(BuiltInPolicyError::new(format!(
                "built-in policy id `{}` is not canonical",
                entry.id
            )));
        }
        // An empty `required_capabilities` states that the policy needs no
        // optional engine capability, the meaning the coordinator and the
        // pack release contract give it (#10941). The field itself is
        // required: a manifest that omits it does not parse.
        if entry.category.is_empty()
            || entry.supported_languages.is_empty()
            || entry.severity_rationale.is_empty()
            || entry.remediation.is_empty()
        {
            return Err(BuiltInPolicyError::new(format!(
                "built-in policy `{}` has incomplete inventory metadata",
                entry.id
            )));
        }
    }
    Ok(())
}

fn validate_sha256_field(
    policy_id: &str,
    field: &str,
    value: &str,
) -> Result<(), BuiltInPolicyError> {
    if !is_lower_sha256(value) {
        return Err(BuiltInPolicyError::new(format!(
            "built-in policy `{policy_id}` must record a lowercase 64-digit {field}"
        )));
    }
    Ok(())
}

pub fn built_in_policy_catalog() -> Result<&'static BuiltInPolicyCatalog, BuiltInPolicyError> {
    if let Some(catalog) = BUILT_IN_CATALOG.get() {
        return Ok(catalog);
    }
    let catalog = BuiltInPolicyCatalog::load()?;
    Ok(BUILT_IN_CATALOG.get_or_init(|| catalog))
}

/// The identifier typo table supplied by the active built-in pack catalog:
/// `Ok(None)` when no loaded pack supplies one, an error when the catalog
/// failed to load. [`catalog_identifier_typos_gap`] says whether the table is
/// the complete union.
pub(crate) fn catalog_identifier_typos()
-> Result<Option<&'static Arc<IdentifierTypoTable>>, BuiltInPolicyError> {
    Ok(built_in_policy_catalog()?.identifier_typos())
}

/// Why the catalog's identifier typo table may be incomplete: the catalog
/// failed to load, or it rejected packs that may have supplied typos. `None`
/// when the table is the union of every configured pack's. Only a policy
/// that reads the table ([`policy_reads_identifier_typos`]) is affected
/// (#10941).
pub(crate) fn catalog_identifier_typos_gap() -> Option<String> {
    let catalog = match built_in_policy_catalog() {
        Ok(catalog) => catalog,
        Err(error) => {
            return Some(format!(
                "the built-in policy catalog failed to load: {error}"
            ));
        }
    };
    let lost = catalog
        .document
        .rejected_packs
        .iter()
        .filter(|rejected| rejected.may_supply.identifier_typos)
        .collect::<Vec<_>>();
    (!lost.is_empty()).then(|| {
        format!(
            "the built-in policy catalog rejected packs that may have supplied identifier typos: {}",
            describe_rejections(lost)
        )
    })
}

/// Whether a loaded policy reads the identifier typo table: some query in
/// its plan applies the `js/misspelled-identifier` language rule. The
/// canonical plan is the policy's executable identity, so every query that
/// can affect its answer appears in it.
pub(crate) fn policy_reads_identifier_typos(policy: &LoadedPolicy) -> bool {
    let label = brokk_bifrost_rql_api::query::JsRule::MisspelledIdentifier.label();
    let plan = policy.to_canonical_semantic_json();
    let mut pending = vec![&plan];
    while let Some(value) = pending.pop() {
        match value {
            serde_json::Value::Object(object) => {
                if object
                    .get("language_rule")
                    .and_then(serde_json::Value::as_str)
                    == Some(label)
                {
                    return true;
                }
                pending.extend(object.values());
            }
            serde_json::Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
    false
}

/// Whether a loaded policy may read every registered catalog: one of its
/// taint-shaped endpoint sets includes `(catalog :any-registered true ...)`.
/// The canonical plan keeps only the entries a wildcard resolved to, so the
/// authored sets are read; endpoint-set closure merges each imported file's
/// `include_sets` into them, so an imported wildcard is seen too. An import
/// that a deferred closure left unresolved counts as a reader. A named
/// catalog that is not registered fails resolution instead.
pub(crate) fn policy_reads_any_registered_catalog(policy: &LoadedPolicy) -> bool {
    let Some(spec) = policy.definition().analysis.taint_shaped_spec() else {
        return false;
    };
    let wildcard = [
        &spec.sources.include_sets,
        &spec.sinks.include_sets,
        &spec.sanitizers.include_sets,
        &spec.transforms.include_sets,
        &spec.external_models.include_sets,
    ]
    .into_iter()
    .flatten()
    .any(|reference| matches!(reference, super::CatalogRef::AnyRegistered { .. }));
    let imports = [
        &spec.sources.include_files,
        &spec.sinks.include_files,
        &spec.sanitizers.include_files,
        &spec.transforms.include_files,
        &spec.external_models.include_files,
    ]
    .into_iter()
    .any(|files| !files.is_empty());
    wildcard || imports
}

/// Why the pack catalogs a run registers may be incomplete: the catalog
/// failed to load, or it rejected packs that may have supplied catalogs.
/// Only a policy that reads every registered catalog
/// ([`policy_reads_any_registered_catalog`]) is affected (#10941).
pub(crate) fn catalog_registry_gap() -> Option<String> {
    let catalog = match built_in_policy_catalog() {
        Ok(catalog) => catalog,
        Err(error) => {
            return Some(format!(
                "the built-in policy catalog failed to load: {error}"
            ));
        }
    };
    let lost = catalog
        .document
        .rejected_packs
        .iter()
        .filter(|rejected| rejected.may_supply.catalogs)
        .collect::<Vec<_>>();
    (!lost.is_empty()).then(|| {
        format!(
            "the built-in policy catalog rejected packs that may have supplied catalogs: {}",
            describe_rejections(lost)
        )
    })
}

pub use brokk_bifrost_policy_api::BuiltInPolicyError;

/// Extracted premium policy archives: each directory holds a
/// `policy-bundle.json` index and the `.rqlp` files it lists. The variable is
/// one directory or an OS path list (the `PATH` syntax).
pub const POLICY_BUNDLE_ROOT_ENV: &str = "BIFROST_POLICY_BUNDLE_ROOT";
pub const POLICY_BUNDLE_SCHEMA_VERSION: u32 = 1;
const POLICY_BUNDLE_INDEX: &str = "policy-bundle.json";

static POLICY_BUNDLES: OnceLock<PolicyBundles> = OnceLock::new();

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBundleIndex {
    schema_version: u32,
    repository: String,
    source_commit: String,
    /// The engine build the bundle was qualified on. It is provenance, not a
    /// requirement, so it is read only to keep unknown fields rejected.
    #[allow(dead_code)]
    bifrost_pin: serde_json::Value,
    files: Vec<PolicyBundleFile>,
    policies: Vec<PolicyBundlePolicy>,
    #[serde(default)]
    catalogs: Vec<PolicyCatalogFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBundleFile {
    path: String,
    sha256: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBundlePolicy {
    id: String,
    path: String,
}

/// Policies from verified policy bundles (policy-bundle schema 1).
///
/// A bundle is not a catalog: its policies carry no catalog metadata and run
/// only when a caller names them by ID, exactly like an explicitly selected
/// policy file. They never join default, pack, or category selection.
#[derive(Debug, Default)]
pub struct PolicyBundles {
    sources: HashMap<String, (PolicySourceIdentity, String)>,
}

impl PolicyBundles {
    fn load() -> Result<Self, BuiltInPolicyError> {
        let Some(roots) = configured_policy_bundle_roots()? else {
            return Ok(Self::default());
        };
        let roots = std::env::split_paths(&roots).collect::<Vec<_>>();
        if roots.iter().any(|root| root.as_os_str().is_empty()) {
            return Err(BuiltInPolicyError::new(format!(
                "{POLICY_BUNDLE_ROOT_ENV} must name policy bundle roots without empty entries"
            )));
        }
        let mut bundles = Self::default();
        for root in &roots {
            bundles.load_bundle(root)?;
        }
        Ok(bundles)
    }

    fn load_bundle(&mut self, root: &Path) -> Result<(), BuiltInPolicyError> {
        let (index, verified) = read_verified_policy_bundle(root)?;
        for policy in &index.policies {
            let source = verified.get(policy.path.as_str()).ok_or_else(|| {
                BuiltInPolicyError::new(format!(
                    "policy bundle policy `{}` names unindexed file `{}`",
                    policy.id, policy.path
                ))
            })?;
            let identity = PolicySourceIdentity::new(format!(
                "{}@{}/{}",
                index.repository, index.source_commit, policy.path
            ));
            let parsed = super::parse_rqlp_source(source, identity.clone()).map_err(|error| {
                BuiltInPolicyError::new(format!(
                    "policy bundle policy `{}` does not parse: {error}",
                    policy.id
                ))
            })?;
            let super::RqlpDocument::Policy { definition } = parsed.document() else {
                return Err(BuiltInPolicyError::new(format!(
                    "policy bundle entry `{}` is not a policy document",
                    policy.id
                )));
            };
            if definition.metadata.id.as_str() != policy.id {
                return Err(BuiltInPolicyError::new(format!(
                    "policy bundle entry `{}` names a document whose id is `{}`",
                    policy.id,
                    definition.metadata.id.as_str()
                )));
            }
            if self
                .sources
                .insert(policy.id.clone(), (identity, source.clone()))
                .is_some()
            {
                return Err(BuiltInPolicyError::new(format!(
                    "policy bundle policy id `{}` is declared more than once",
                    policy.id
                )));
            }
        }
        Ok(())
    }

    /// Move each policy ID that a bundle provides out of `selection` and
    /// return those policies as explicitly selected inputs. A bundle ID that
    /// the catalog also defines is ambiguous and rejected.
    pub fn take_selected(
        &self,
        selection: &mut BuiltInPolicySelection,
    ) -> Result<Vec<super::PolicyEvaluationInput>, BuiltInPolicyError> {
        let mut inputs = Vec::new();
        let mut remaining = Vec::with_capacity(selection.policy_ids.len());
        for id in std::mem::take(&mut selection.policy_ids) {
            let Some((identity, source)) = self.sources.get(&id) else {
                remaining.push(id);
                continue;
            };
            if built_in_policy_catalog()?
                .source_by_policy_id
                .contains_key(&id)
            {
                return Err(BuiltInPolicyError::new(format!(
                    "policy id `{id}` is defined by both a policy bundle and the policy catalog"
                )));
            }
            inputs.push(super::PolicyEvaluationInput::explicitly_selected(
                identity.clone(),
                source.clone(),
            ));
        }
        selection.policy_ids = remaining;
        Ok(inputs)
    }
}

fn read_verified_policy_bundle(
    root: &Path,
) -> Result<(PolicyBundleIndex, HashMap<String, String>), BuiltInPolicyError> {
    let workspace_root = WorkspaceRoot::open(root).map_err(|error| {
        BuiltInPolicyError::new(format!(
            "cannot open policy bundle root `{}`: {error}",
            root.display()
        ))
    })?;
    let index_source =
        read_external_policy_document(&workspace_root, Path::new(POLICY_BUNDLE_INDEX), "json")?;
    let index = serde_json::from_str::<PolicyBundleIndex>(&index_source).map_err(|error| {
        BuiltInPolicyError::new(format!(
            "invalid policy bundle index `{}`: {error}",
            root.join(POLICY_BUNDLE_INDEX).display()
        ))
    })?;
    if index.schema_version != POLICY_BUNDLE_SCHEMA_VERSION {
        return Err(BuiltInPolicyError::new(format!(
            "unsupported policy bundle schema version {} in `{}`",
            index.schema_version,
            root.display()
        )));
    }
    let mut verified = HashMap::with_capacity(index.files.len());
    for file in &index.files {
        validate_policy_bundle_path(&file.path)?;
        let path = Path::new(&file.path);
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .ok_or_else(|| {
                BuiltInPolicyError::new(format!(
                    "policy bundle file `{}` has no extension",
                    file.path
                ))
            })?;
        let source = read_external_policy_document(&workspace_root, path, extension)?;
        let digest = {
            use sha2::{Digest, Sha256};
            brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
                &Sha256::digest(source.as_bytes()).into(),
            )
        };
        if digest != file.sha256 || source.len() as u64 != file.size {
            return Err(BuiltInPolicyError::new(format!(
                "policy bundle file `{}` does not match its indexed SHA-256 and size",
                file.path
            )));
        }
        if verified.insert(file.path.clone(), source).is_some() {
            return Err(BuiltInPolicyError::new(format!(
                "policy bundle file `{}` is indexed more than once",
                file.path
            )));
        }
    }
    Ok((index, verified))
}

/// Read catalog documents through capabilities rooted at the installed pack,
/// independently for every policy run. No catalog bytes enter process caches.
/// Only packs the loaded catalog accepted contribute, with the catalog pins
/// their verified manifests record.
pub(crate) fn register_run_catalogs(
    registry: &mut TaintCatalogRegistry,
) -> Result<(), BuiltInPolicyError> {
    let built_in = built_in_policy_catalog()?;
    for manifest in &built_in.document.packs {
        let Some(root) = built_in.pack_roots.get(&manifest.id) else {
            continue;
        };
        if manifest.catalogs.is_empty() {
            continue;
        }
        let capability = WorkspaceRoot::open_installed_packs(root).map_err(|error| {
            BuiltInPolicyError::new(format!(
                "cannot open configured policy pack root `{}`: {error}",
                root.display()
            ))
        })?;
        for catalog in &manifest.catalogs {
            let path = Path::new(&manifest.id).join(&catalog.path);
            let document = brokk_bifrost_analysis::workspace_document::read_workspace_document(
                &capability,
                &path,
                &["json"],
                super::catalog::MAX_CATALOG_JSON_BYTES as u64,
            )
            .map_err(|error| BuiltInPolicyError::new(error.to_string()))?;
            register_pack_catalog(
                registry,
                catalog,
                &format!("pack:{}/{}", manifest.id, catalog.path),
                document.source(),
            )?;
        }
    }
    if let Some(roots) = configured_policy_bundle_roots()? {
        for root in std::env::split_paths(&roots) {
            let (index, verified) = read_verified_policy_bundle(&root)?;
            for catalog in &index.catalogs {
                validate_policy_bundle_path(&catalog.path)?;
                let source = verified.get(&catalog.path).ok_or_else(|| {
                    BuiltInPolicyError::new(format!(
                        "policy bundle catalog names unindexed file `{}`",
                        catalog.path
                    ))
                })?;
                register_pack_catalog(
                    registry,
                    catalog,
                    &format!(
                        "{}@{}/{}",
                        index.repository, index.source_commit, catalog.path
                    ),
                    source,
                )?;
            }
        }
    }
    Ok(())
}

fn register_pack_catalog(
    registry: &mut TaintCatalogRegistry,
    entry: &PolicyCatalogFile,
    identity: &str,
    source: &str,
) -> Result<(), BuiltInPolicyError> {
    let _regex_cache = policy_decode_regex_scope();
    validate_sha256_field(&entry.path, "semantic_hash", &entry.semantic_hash)?;
    let identity = super::catalog::CatalogSourceIdentity::new(identity)
        .map_err(|error| BuiltInPolicyError::new(error.to_string()))?;
    let actual = registry
        .register_json_bytes(identity, source.as_bytes())
        .map_err(|error| BuiltInPolicyError::new(error.to_string()))?;
    if actual.to_string() != entry.semantic_hash {
        return Err(BuiltInPolicyError::new(format!(
            "catalog `{}` semantic hash mismatch: expected {}, actual {actual}",
            entry.path, entry.semantic_hash
        )));
    }
    Ok(())
}

/// The policy bundles named by `BIFROST_POLICY_BUNDLE_ROOT`, verified once
/// per process.
pub fn policy_bundles() -> Result<&'static PolicyBundles, BuiltInPolicyError> {
    if let Some(bundles) = POLICY_BUNDLES.get() {
        return Ok(bundles);
    }
    let bundles = PolicyBundles::load()?;
    Ok(POLICY_BUNDLES.get_or_init(|| bundles))
}

// Host-facing projections omit the backend-only state used to decide whether
// rejected packs make a selection incomplete. The decision is made here.
impl From<PolicyActivation> for brokk_bifrost_policy_api::CatalogPolicyActivation {
    fn from(value: PolicyActivation) -> Self {
        match value {
            PolicyActivation::Default => Self::Default,
            PolicyActivation::OptIn => Self::OptIn,
        }
    }
}

impl From<&BuiltInPolicyManifestEntry> for brokk_bifrost_policy_api::CatalogPolicyManifest {
    fn from(entry: &BuiltInPolicyManifestEntry) -> Self {
        Self {
            path: entry.path.clone(),
            id: entry.id.clone(),
            authored_hash: entry.authored_hash.clone(),
            resolved_semantic_hash: entry.resolved_semantic_hash.clone(),
            category: entry.category.clone(),
            supported_languages: entry.supported_languages.clone(),
            required_capabilities: entry.required_capabilities.clone(),
            severity_rationale: entry.severity_rationale.clone(),
            remediation: entry.remediation.clone(),
            activation: entry.activation.into(),
        }
    }
}

impl From<&BuiltInPolicyCatalogManifest> for brokk_bifrost_policy_api::CatalogManifest {
    fn from(document: &BuiltInPolicyCatalogManifest) -> Self {
        use brokk_bifrost_policy_api as api;
        Self {
            schema_version: document.schema_version,
            packs: document
                .packs
                .iter()
                .map(|pack| api::CatalogPackManifest {
                    schema_version: pack.schema_version,
                    id: pack.id.clone(),
                    version: pack.version.clone(),
                    name: pack.name.clone(),
                    description: pack.description.clone(),
                    policies: pack.policies.iter().map(Into::into).collect(),
                    catalogs: pack
                        .catalogs
                        .iter()
                        .map(|file| api::CatalogFile {
                            path: file.path.clone(),
                            semantic_hash: file.semantic_hash.clone(),
                        })
                        .collect(),
                    identifier_typos: pack.identifier_typos.as_ref().map(|file| {
                        api::CatalogDataFile {
                            path: file.path.clone(),
                            content_hash: file.content_hash.clone(),
                        }
                    }),
                })
                .collect(),
            rejected_packs: document
                .rejected_packs
                .iter()
                .map(|pack| api::CatalogRejectedPack {
                    pack: pack.pack.clone(),
                    reason: match pack.reason {
                        PolicyPackRejection::NotAPack => api::CatalogPackRejection::NotAPack,
                        PolicyPackRejection::UnsupportedEntry => {
                            api::CatalogPackRejection::UnsupportedEntry
                        }
                        PolicyPackRejection::InvalidManifest => {
                            api::CatalogPackRejection::InvalidManifest
                        }
                        PolicyPackRejection::InvalidContent => {
                            api::CatalogPackRejection::InvalidContent
                        }
                        PolicyPackRejection::Conflict => api::CatalogPackRejection::Conflict,
                    },
                    message: pack.message.clone(),
                })
                .collect(),
            rejected_policies: document
                .rejected_policies
                .iter()
                .map(|policy| api::CatalogRejectedPolicy {
                    pack: policy.pack.clone(),
                    id: policy.id.clone(),
                    path: policy.path.clone(),
                    category: policy.category.clone(),
                    activation: policy.activation.into(),
                    reason: match policy.reason {
                        PolicyRejection::StalePolicyPin => {
                            api::CatalogPolicyRejection::StalePolicyPin
                        }
                        PolicyRejection::InvalidPolicySource => {
                            api::CatalogPolicyRejection::InvalidPolicySource
                        }
                    },
                    message: policy.message.clone(),
                })
                .collect(),
        }
    }
}

struct SelectedCatalogPolicyHandle {
    manifest: brokk_bifrost_policy_api::CatalogPolicyManifest,
    input: brokk_bifrost_policy_api::PolicyEvaluationInput,
}

impl brokk_bifrost_policy_api::SelectedBuiltInPolicyHandle for SelectedCatalogPolicyHandle {
    fn manifest(&self) -> &brokk_bifrost_policy_api::CatalogPolicyManifest {
        &self.manifest
    }

    fn into_policy_input(self: Box<Self>) -> brokk_bifrost_policy_api::PolicyEvaluationInput {
        self.input
    }
}

impl From<BuiltInRejectionNotice> for brokk_bifrost_policy_api::CatalogRejectionNotice {
    fn from(notice: BuiltInRejectionNotice) -> Self {
        use brokk_bifrost_policy_api::CatalogRejectionKind;
        Self {
            kind: match &notice.rejection {
                BuiltInRejection::Pack(_) => CatalogRejectionKind::Pack,
                BuiltInRejection::Policy(_) => CatalogRejectionKind::Policy,
            },
            message: notice.rejection.to_string(),
            selection_incomplete: notice.selection_incomplete,
        }
    }
}

impl brokk_bifrost_policy_api::BuiltInPolicyCatalogHandle for BuiltInPolicyCatalog {
    fn digest(&self) -> &str {
        self.digest()
    }

    fn document(&self) -> brokk_bifrost_policy_api::CatalogManifest {
        self.document().into()
    }

    fn select(
        &self,
        selection: &BuiltInPolicySelection,
    ) -> Result<
        Vec<Box<dyn brokk_bifrost_policy_api::SelectedBuiltInPolicyHandle>>,
        BuiltInPolicyError,
    > {
        self.select(selection).map(|selected| {
            selected
                .into_iter()
                .map(|policy| {
                    Box::new(SelectedCatalogPolicyHandle {
                        manifest: policy.manifest().into(),
                        input: brokk_bifrost_policy_api::PolicyEvaluationInput::selected_builtin(
                            policy,
                        ),
                    })
                        as Box<dyn brokk_bifrost_policy_api::SelectedBuiltInPolicyHandle>
                })
                .collect()
        })
    }

    fn rejection_notices(
        &self,
        selection: &BuiltInPolicySelection,
    ) -> Vec<brokk_bifrost_policy_api::CatalogRejectionNotice> {
        use brokk_bifrost_policy_api::{CatalogRejectionKind, CatalogRejectionNotice};
        self.rejection_notices(selection)
            .into_iter()
            .map(|notice| CatalogRejectionNotice {
                kind: match &notice.rejection {
                    BuiltInRejection::Pack(_) => CatalogRejectionKind::Pack,
                    BuiltInRejection::Policy(_) => CatalogRejectionKind::Policy,
                },
                message: notice.rejection.to_string(),
                selection_incomplete: notice.selection_incomplete,
            })
            .collect()
    }
}

impl brokk_bifrost_policy_api::PolicyBundlesHandle for PolicyBundles {
    fn take_selected(
        &self,
        selection: &mut BuiltInPolicySelection,
    ) -> Result<Vec<brokk_bifrost_policy_api::PolicyEvaluationInput>, BuiltInPolicyError> {
        self.take_selected(selection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PolicySourceHash;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn engine_advertises_every_capability_a_retained_policy_requires() {
        let advertised = crate::ENGINE_POLICY_CAPABILITIES;
        assert!(
            advertised.windows(2).all(|pair| pair[0] < pair[1]),
            "ENGINE_POLICY_CAPABILITIES must be sorted and unique for lookup: {advertised:?}"
        );
        for (pack_id, source) in EMBEDDED_POLICY_PACK_SOURCES {
            let manifest: BuiltInPolicyPackManifest =
                serde_json::from_str(source).expect("retained policy pack manifest");
            for entry in &manifest.policies {
                let missing = entry
                    .required_capabilities
                    .iter()
                    .filter(|label| advertised.binary_search(&label.as_str()).is_err())
                    .collect::<Vec<_>>();
                assert!(
                    missing.is_empty(),
                    "{pack_id} policy {} requires unadvertised capabilities {missing:?}",
                    entry.id
                );
            }
        }
    }

    #[test]
    fn core_without_host_rules_has_no_policy_content() {
        let catalog = BuiltInPolicyCatalog::without_rules();
        assert!(catalog.document().packs.is_empty());
        assert!(catalog.source_by_policy_id.is_empty());
        assert!(
            catalog
                .select(&BuiltInPolicySelection::default())
                .unwrap()
                .is_empty()
        );
        assert!(
            catalog
                .select(&BuiltInPolicySelection {
                    packs: vec![CODE_SMELLS_PACK_ID.to_owned()],
                    ..BuiltInPolicySelection::default()
                })
                .is_err(),
            "an absent product pack must not be implicitly restored"
        );
    }

    /// A built-in-style policy whose only call target is a qualified
    /// semantic-model locator, so the analyzer-free boundary cannot close it.
    const DEFERRED_QUALIFIED_POLICY: &str = r#"(policy
      :schema-version 1
      :id "test.issue-3316.deferred"
      :name "Deferred qualified call locator"
      :message "M"
      :severity warning
      :analysis (analysis
        :type assertion
        (bind :name finding
          :query (rql :schema-version 1
            (resolved-call :resolves-to "subprocess.run" :proof exact
              (call-bindings (call-shape (call :callee (name "run")))))))
        (group :name by-call :by (finding.id)
          (aggregate :name violations :op count))
        (assert :group by-call :value violations :cardinality (exactly 0))))"#;

    fn pack_manifest(
        authored_hash: &str,
        resolved_semantic_hash: Option<&str>,
        path: &str,
        policy_id: &str,
    ) -> String {
        let resolved = match resolved_semantic_hash {
            Some(hash) => format!("\"{hash}\""),
            None => "null".to_owned(),
        };
        format!(
            r#"{{
  "schema_version": 2,
  "id": "test.issue-3316",
  "version": "1.0.0",
  "name": "Issue 3316 fixture",
  "description": "Built-in-style deferred locator fixture.",
  "policies": [
    {{
      "path": "{path}",
      "id": "{policy_id}",
      "authored_hash": "{authored_hash}",
      "resolved_semantic_hash": {resolved},
      "category": "correctness",
      "supported_languages": ["python"],
      "required_capabilities": ["exact-call-target"],
      "severity_rationale": "fixture",
      "remediation": "fixture"
    }}
  ]
}}"#
        )
    }

    fn deferred_catalog(
        resolved_semantic_hash: Option<&str>,
    ) -> Result<BuiltInPolicyCatalog, BuiltInPolicyError> {
        let identity = PolicySourceIdentity::new("builtin:test.issue-3316/policies/deferred.rqlp");
        let authored = authored_identity(&identity, DEFERRED_QUALIFIED_POLICY)?;
        Ok(BuiltInPolicyCatalog::from_embedded_packs(vec![
            EmbeddedPolicyPack::new(pack_manifest(
                &authored,
                resolved_semantic_hash,
                "policies/deferred.rqlp",
                "test.issue-3316.deferred",
            ))
            .with_source("policies/deferred.rqlp", DEFERRED_QUALIFIED_POLICY),
        ]))
    }

    #[test]
    fn catalog_handle_preserves_wire_schema_selection_and_rejections() {
        use brokk_bifrost_policy_api::{
            BuiltInPolicyCatalogHandle, CatalogManifest, CatalogRejectionKind,
        };
        use schemars::JsonSchema;

        fn schema<T: JsonSchema>() -> serde_json::Value {
            serde_json::to_value(
                schemars::generate::SchemaSettings::draft2020_12()
                    .for_serialize()
                    .into_generator()
                    .into_root_schema_for::<T>(),
            )
            .unwrap()
        }

        assert_eq!(
            schema::<BuiltInPolicyCatalogManifest>(),
            schema::<CatalogManifest>()
        );

        let mut catalog = deferred_catalog(None).unwrap();
        let pack = &mut catalog.document.packs[0];
        pack.catalogs.push(PolicyCatalogFile {
            path: "data/catalog.json".into(),
            semantic_hash: "catalog-hash".into(),
        });
        pack.identifier_typos = Some(PolicyDataFile {
            path: "data/typos.txt".into(),
            content_hash: "typos-hash".into(),
        });
        catalog.document.rejected_packs.push(RejectedPolicyPack {
            pack: "rejected.pack".into(),
            reason: PolicyPackRejection::InvalidContent,
            message: "invalid content".into(),
            may_supply: PackSupplies::UNKNOWN,
            declared_policy_ids: vec!["missing.policy".into()],
        });
        catalog.document.rejected_policies.push(RejectedPolicy {
            pack: "test.issue-3316".into(),
            id: "missing.policy".into(),
            path: "policies/missing.rqlp".into(),
            category: "correctness".into(),
            activation: PolicyActivation::Default,
            reason: PolicyRejection::StalePolicyPin,
            message: "stale pin".into(),
        });
        let handle: &dyn BuiltInPolicyCatalogHandle = &catalog;
        assert_eq!(
            serde_json::to_value(catalog.document()).unwrap(),
            serde_json::to_value(handle.document()).unwrap(),
        );

        for selection in [
            BuiltInPolicySelection {
                packs: vec!["test.issue-3316".into()],
                ..Default::default()
            },
            BuiltInPolicySelection {
                policy_ids: vec!["test.issue-3316.deferred".into()],
                ..Default::default()
            },
            BuiltInPolicySelection::default(),
        ] {
            let concrete = catalog.select(&selection).unwrap();
            let projected = handle.select(&selection).unwrap();
            assert_eq!(concrete.len(), projected.len());
            for (original, projected) in concrete.into_iter().zip(projected) {
                assert_eq!(
                    serde_json::to_value(original.manifest()).unwrap(),
                    serde_json::to_value(projected.manifest()).unwrap(),
                );
                assert_eq!(
                    crate::PolicyEvaluationInput::selected_builtin(original),
                    crate::PolicyEvaluationInput::selected_builtin(projected),
                );
            }
            let concrete_notices = catalog.rejection_notices(&selection);
            let projected_notices = handle.rejection_notices(&selection);
            assert_eq!(concrete_notices.len(), projected_notices.len());
            for (original, projected) in concrete_notices.into_iter().zip(projected_notices) {
                assert_eq!(
                    projected.selection_incomplete,
                    original.selection_incomplete
                );
                assert_eq!(projected.message, original.rejection.to_string());
                assert_eq!(
                    projected.kind,
                    match original.rejection {
                        BuiltInRejection::Pack(_) => CatalogRejectionKind::Pack,
                        BuiltInRejection::Policy(_) => CatalogRejectionKind::Policy,
                    }
                );
            }
        }
        let invalid = BuiltInPolicySelection {
            policy_ids: vec!["not.a.policy".into()],
            ..Default::default()
        };
        assert_eq!(
            catalog.select(&invalid).unwrap_err(),
            handle.select(&invalid).err().unwrap()
        );
    }

    #[test]
    fn a_deferred_qualified_locator_keeps_a_deterministic_authored_identity() {
        let identity = PolicySourceIdentity::new("builtin:test.issue-3316/policies/deferred.rqlp");
        let authored = authored_identity(&identity, DEFERRED_QUALIFIED_POLICY)
            .expect("the authored boundary preserves the qualified locator");
        let rejection = resolved_identity(&identity, DEFERRED_QUALIFIED_POLICY)
            .expect_err("the analyzer-free boundary cannot close the locator");
        let PolicyRegistryError::Source(source) = rejection else {
            panic!("expected a typed source diagnostic");
        };
        assert_eq!(source.diagnostic.code, "qualified-call-locator-incomplete");
        assert!(is_deferred_rejection(&PolicyRegistryError::Source(source)));

        let catalog = deferred_catalog(None).expect("the deferred entry loads");
        let selected = catalog
            .select(&BuiltInPolicySelection {
                policy_ids: vec!["test.issue-3316.deferred".to_owned()],
                ..BuiltInPolicySelection::default()
            })
            .expect("select the deferred policy");
        let [selected] = selected.as_slice() else {
            panic!("one deferred policy is selected");
        };
        assert_eq!(selected.authored_hash(), authored);
        assert_eq!(selected.recorded_resolved_semantic_hash(), None);
        assert!(
            selected
                .source()
                .contains(":resolves-to \"subprocess.run\"")
        );

        // Listing is deterministic before activation: two independent builds
        // agree on the document and the package digest.
        let rebuilt = deferred_catalog(None).expect("the deferred entry loads again");
        assert_eq!(catalog.document(), rebuilt.document());
        assert_eq!(catalog.digest(), rebuilt.digest());
    }

    #[test]
    fn public_source_identity_matches_an_existing_policy_golden() {
        let (path, source) = CORRECTNESS_POLICY_SOURCES
            .iter()
            .copied()
            .find(|(path, _)| *path == "policies/resource-lifecycle.rqlp")
            .expect("the checked-in correctness golden source exists");
        let manifest: BuiltInPolicyPackManifest =
            serde_json::from_str(CORRECTNESS_MANIFEST_SOURCE).expect("the checked-in manifest");
        let entry = manifest
            .policies
            .iter()
            .find(|entry| entry.path == path)
            .expect("the source has a manifest identity");
        let report = policy_source_identity(
            PolicySourceIdentity::new(format!("builtin:{CORRECTNESS_PACK_ID}/{path}")),
            source.as_bytes(),
        )
        .expect("the existing golden source closes at both registry boundaries");

        assert_eq!(report.authored_hash.to_string(), entry.authored_hash);
        let PolicySourceIdentityResolution::Available { semantic_hash } = report.analyzer_free
        else {
            panic!("the existing golden source must have an analyzer-free identity");
        };
        assert_eq!(
            semantic_hash.to_string(),
            entry
                .resolved_semantic_hash
                .as_deref()
                .expect("the existing golden records a resolved identity")
        );
    }

    #[test]
    fn source_layout_changes_are_separate_from_semantic_identity() {
        let (_, source) = CORRECTNESS_POLICY_SOURCES
            .iter()
            .copied()
            .find(|(path, _)| *path == "policies/resource-lifecycle.rqlp")
            .expect("the checked-in correctness source exists");
        let variant = format!("; cosmetic source variation\n{source}");
        let identity = PolicySourceIdentity::new("test.identity/resource-lifecycle.rqlp");
        let original = policy_source_identity(identity.clone(), source.as_bytes())
            .expect("the original source closes");
        let changed = policy_source_identity(identity, variant.as_bytes())
            .expect("the source variation closes");

        assert_eq!(original.authored_hash, changed.authored_hash);
        assert_ne!(
            PolicySourceHash::from_source_bytes(source.as_bytes()),
            PolicySourceHash::from_source_bytes(variant.as_bytes())
        );
    }

    #[test]
    fn public_source_identity_reports_workspace_requirement_and_invalid_source() {
        let identity = PolicySourceIdentity::new("test.issue-3316/deferred.rqlp");
        let report = policy_source_identity(identity, DEFERRED_QUALIFIED_POLICY.as_bytes())
            .expect("the deferred source still has an authored identity");
        assert!(matches!(
            report.analyzer_free,
            PolicySourceIdentityResolution::WorkspaceRequired {
                diagnostic_code: "qualified-call-locator-incomplete",
                ..
            }
        ));

        let error = policy_source_identity(
            PolicySourceIdentity::new("test.invalid/document.rqlp"),
            b"(policy",
        )
        .expect_err("an invalid policy document must fail identity computation");
        assert!(matches!(error, PolicyRegistryError::Source(_)));
    }

    #[test]
    fn a_wrong_authored_hash_is_refused() {
        let catalog = BuiltInPolicyCatalog::from_embedded_packs(vec![
            EmbeddedPolicyPack::new(pack_manifest(
                &"0".repeat(64),
                None,
                "policies/deferred.rqlp",
                "test.issue-3316.deferred",
            ))
            .with_source("policies/deferred.rqlp", DEFERRED_QUALIFIED_POLICY),
        ]);
        // The pack loads; only its policy with the stale pin is rejected.
        let [pack] = catalog.document().packs.as_slice() else {
            panic!("the pack loads: {:?}", catalog.document());
        };
        assert!(pack.policies.is_empty(), "{pack:?}");
        assert!(catalog.document().rejected_packs.is_empty());
        let [rejected] = catalog.document().rejected_policies.as_slice() else {
            panic!("a stale authored hash rejects its policy");
        };
        assert_eq!(rejected.id, "test.issue-3316.deferred");
        assert_eq!(rejected.reason, PolicyRejection::StalePolicyPin);
        assert!(rejected.message.contains("authored hash"), "{rejected:?}");
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "regex decode pass must not nest")]
    fn decode_pass_rejects_an_outer_regex_scope() {
        let _outer = brokk_bifrost_rql_api::query::regex_cache_scope();
        let _pass = policy_decode_regex_scope();
    }

    #[test]
    #[hardwon("#21659: catalog loading recompiled identical regexes")]
    fn catalog_compiles_each_regex_once_per_decode_pass() {
        let sources = ["first", "second"].map(|name| {
            let path = format!("policies/{name}.rqlp");
            let id = format!("test.regex-cache.{name}");
            let predicate = if name == "first" {
                "(call :callee (name/regex \"^shared$\") :text/regex \"^other$\")"
            } else {
                "(call :callee (name/regex \"^shared$\"))"
            };
            let source = DEFERRED_QUALIFIED_POLICY
                .replace("test.issue-3316.deferred", &id)
                .replace("(call :callee (name \"run\"))", predicate);
            assert!(source.contains("name/regex \"^shared$\""));
            assert!(source.contains(":resolves-to \"subprocess.run\""));
            (path, id, source)
        });
        let entries = sources
            .iter()
            .map(|(path, id, source)| {
                let identity =
                    PolicySourceIdentity::new(format!("builtin:test.regex-cache/{path}"));
                let authored_hash = authored_identity(&identity, source).unwrap();
                serde_json::json!({
                    "path": path,
                    "id": id,
                    "authored_hash": authored_hash,
                    "resolved_semantic_hash": null,
                    "category": "correctness",
                    "supported_languages": ["python"],
                    "required_capabilities": ["exact-call-target"],
                    "severity_rationale": "fixture",
                    "remediation": "fixture"
                })
            })
            .collect::<Vec<_>>();
        let manifest = serde_json::to_string(&serde_json::json!({
            "schema_version": 2,
            "id": "test.regex-cache",
            "version": "1.0.0",
            "name": "Regex cache fixture",
            "description": "Two deferred policies with repeated regexes and qualified locators.",
            "policies": entries
        }))
        .unwrap();
        let parsed_manifest: BuiltInPolicyPackManifest = serde_json::from_str(&manifest).unwrap();
        for ((_, _, source), entry) in sources.iter().zip(&parsed_manifest.policies) {
            let identity =
                PolicySourceIdentity::new(format!("builtin:{}/{}", parsed_manifest.id, entry.path));
            authored_identity(&identity, source).unwrap();
            assert!(!brokk_bifrost_rql_api::query::regex_cache_active_for_tests());
            let _resolved = resolved_identity(&identity, source);
            assert!(!brokk_bifrost_rql_api::query::regex_cache_active_for_tests());
            check_policy_source_identity(&parsed_manifest.id, entry, source).unwrap();
            assert!(!brokk_bifrost_rql_api::query::regex_cache_active_for_tests());
        }
        let pack = sources.into_iter().fold(
            EmbeddedPolicyPack::new(manifest),
            |pack, (path, _, source)| pack.with_source(path, source),
        );

        brokk_bifrost_rql_api::query::reset_regex_compilation_count_for_tests();
        let catalog = BuiltInPolicyCatalog::from_embedded_packs(vec![pack]);

        assert_eq!(
            brokk_bifrost_rql_api::query::regex_compilation_count_for_tests(),
            9
        );
        assert!(catalog.document().rejected_packs.is_empty());
        assert!(catalog.document().rejected_policies.is_empty());
        assert_eq!(catalog.document().packs[0].policies.len(), 2);
    }

    fn selected_ids(selection: &BuiltInPolicySelection) -> Result<Vec<String>, String> {
        built_in_policy_catalog()
            .expect("valid built-in catalog")
            .select(selection)
            .map(|selected| {
                selected
                    .into_iter()
                    .map(|policy| policy.manifest().id.clone())
                    .collect()
            })
            .map_err(|error| error.to_string())
    }

    #[test]
    #[hardwon("#2923: pack and policy-id filters must intersect")]
    fn a_pack_and_an_id_select_only_that_id() {
        assert_eq!(
            selected_ids(&BuiltInPolicySelection {
                packs: vec![CODE_SMELLS_PACK_ID.to_owned()],
                policy_ids: vec!["bifrost.performance.loop-invariant-sort".to_owned()],
                ..BuiltInPolicySelection::default()
            }),
            Ok(vec!["bifrost.performance.loop-invariant-sort".to_owned()])
        );
    }

    #[test]
    #[hardwon("#2923: category and pack filters must intersect")]
    fn a_category_narrows_within_the_named_pack() {
        let selected = selected_ids(&BuiltInPolicySelection {
            packs: vec![CODE_SMELLS_PACK_ID.to_owned()],
            categories: vec!["correctness".to_owned()],
            ..BuiltInPolicySelection::default()
        })
        .expect("code-smells correctness policies");
        assert_eq!(
            selected,
            vec![
                "bifrost.correctness.contradictory-condition",
                "bifrost.correctness.discarded-pure-result",
                "bifrost.correctness.dynamic-evaluation",
                "bifrost.correctness.identical-conditional-branches",
                "bifrost.correctness.ignored-status-result",
                "bifrost.correctness.repeated-branch-condition",
                "bifrost.correctness.redundant-boolean-branches",
                "bifrost.correctness.unsafe-deserialization",
                "bifrost.correctness.python-absent-member",
                "bifrost.correctness.python-absent-member-conditional",
                "bifrost.correctness.go-nil-dereference",
                "bifrost.correctness.go-wrong-error-on-failure-path",
                "bifrost.correctness.empty-failure-handler",
                "bifrost.correctness.c-self-assignment",
                "bifrost.correctness.local-self-assignment",
                "bifrost.correctness.failed-swap",
                "bifrost.correctness.overwritten-unread-value",
                "bifrost.correctness.loop-body-never-repeats",
                "bifrost.correctness.unreachable-statement",
                "bifrost.correctness.rayon-in-blocking-lazy-init",
            ]
        );
        // The security pack's only policy is in category `security`, so the
        // category dimension alone never reaches it from this request.
        assert!(
            !selected.contains(&"bifrost.security.java.servlet-parameter-to-jdbc".to_owned()),
            "{selected:?}"
        );
    }

    #[test]
    #[hardwon("#2923: category-only selection spans matching packs")]
    fn a_category_alone_spans_every_pack_that_declares_it() {
        assert_eq!(
            selected_ids(&BuiltInPolicySelection {
                categories: vec!["security".to_owned()],
                ..BuiltInPolicySelection::default()
            }),
            Ok(vec![
                "bifrost.security.java.servlet-parameter-to-jdbc".to_owned(),
                "bifrost.security.java.system-getenv-to-runtime-exec".to_owned(),
                "bifrost.security.python.process-input-to-os-system".to_owned(),
            ])
        );
    }

    #[test]
    #[hardwon("#2923: an explicit policy ID selects that policy")]
    fn an_id_alone_still_selects_that_policy() {
        assert_eq!(
            selected_ids(&BuiltInPolicySelection {
                policy_ids: vec!["bifrost.correctness.dynamic-evaluation".to_owned()],
                ..BuiltInPolicySelection::default()
            }),
            Ok(vec!["bifrost.correctness.dynamic-evaluation".to_owned()])
        );
    }

    #[test]
    #[hardwon("#2923: multiple policy IDs select in catalog order")]
    fn several_ids_keep_catalog_order() {
        assert_eq!(
            selected_ids(&BuiltInPolicySelection {
                policy_ids: vec![
                    "bifrost.performance.sleep-in-loop".to_owned(),
                    "bifrost.correctness.dynamic-evaluation".to_owned(),
                ],
                ..BuiltInPolicySelection::default()
            }),
            Ok(vec![
                "bifrost.correctness.dynamic-evaluation".to_owned(),
                "bifrost.performance.sleep-in-loop".to_owned(),
            ])
        );
    }

    #[test]
    #[hardwon("#2923: an empty selector must not evaluate every built-in")]
    fn an_empty_selection_selects_no_built_in_policy() {
        assert_eq!(
            selected_ids(&BuiltInPolicySelection::default()),
            Ok(Vec::new())
        );
    }

    #[test]
    #[hardwon("#2923: a policy ID outside the selected pack must fail")]
    fn an_id_outside_the_named_pack_is_an_error() {
        let error = selected_ids(&BuiltInPolicySelection {
            packs: vec![SECURITY_PACK_ID.to_owned()],
            policy_ids: vec!["bifrost.performance.loop-invariant-sort".to_owned()],
            ..BuiltInPolicySelection::default()
        })
        .expect_err("an id outside the named pack matches nothing");
        assert!(error.contains("matches no policy"), "{error}");
        assert!(error.contains("bifrost.security"), "{error}");
        assert!(
            error.contains("bifrost.performance.loop-invariant-sort"),
            "{error}"
        );
    }

    #[test]
    #[hardwon("#2923: a category outside the selected pack must fail")]
    fn a_category_outside_the_named_pack_is_an_error() {
        let error = selected_ids(&BuiltInPolicySelection {
            packs: vec![SECURITY_PACK_ID.to_owned()],
            categories: vec!["performance".to_owned()],
            ..BuiltInPolicySelection::default()
        })
        .expect_err("no security-pack policy is in category performance");
        assert!(error.contains("matches no policy"), "{error}");
        assert!(error.contains("performance"), "{error}");
    }

    #[test]
    #[hardwon("#2923: unknown selector names must remain errors")]
    fn unknown_selector_names_are_still_errors() {
        assert_eq!(
            selected_ids(&BuiltInPolicySelection {
                packs: vec!["bifrost.nonexistent".to_owned()],
                ..BuiltInPolicySelection::default()
            }),
            Err("unknown built-in policy pack `bifrost.nonexistent`".to_owned())
        );
        assert_eq!(
            selected_ids(&BuiltInPolicySelection {
                categories: vec!["nonexistent".to_owned()],
                ..BuiltInPolicySelection::default()
            }),
            Err("unknown built-in policy category `nonexistent`".to_owned())
        );
        assert_eq!(
            selected_ids(&BuiltInPolicySelection {
                policy_ids: vec!["bifrost.nonexistent.policy".to_owned()],
                ..BuiltInPolicySelection::default()
            }),
            Err("unknown built-in policy id `bifrost.nonexistent.policy`".to_owned())
        );
        // An unknown name is reported even when another dimension already
        // narrows the request to nothing.
        assert_eq!(
            selected_ids(&BuiltInPolicySelection {
                packs: vec![SECURITY_PACK_ID.to_owned()],
                policy_ids: vec!["bifrost.nonexistent.policy".to_owned()],
                ..BuiltInPolicySelection::default()
            }),
            Err("unknown built-in policy id `bifrost.nonexistent.policy`".to_owned())
        );
    }
}

#[cfg(test)]
mod external_policy_runtime_tests {
    use super::*;
    use std::process::Command;
    use tempfile::{TempDir, tempdir};

    const PACK_ID: &str = CORRECTNESS_PACK_ID;
    const CHILD_MARKER: &str = "BIFROST_TEST_EXTERNAL_POLICY_ROOT_CHILD";

    fn write_embedded_pack(root: &Path) -> PathBuf {
        let pack_root = root.join(PACK_ID);
        let manifest = EMBEDDED_POLICY_PACK_SOURCES
            .iter()
            .find(|(id, _)| *id == PACK_ID)
            .map(|(_, manifest)| *manifest)
            .expect("the correctness pack has an embedded manifest");
        let sources = EMBEDDED_POLICY_SOURCES
            .iter()
            .find(|(id, _)| *id == PACK_ID)
            .map(|(_, sources)| *sources)
            .expect("the correctness pack has embedded policy sources");

        fs::create_dir_all(pack_root.join("policies")).expect("create policy directory");
        fs::write(pack_root.join("manifest.json"), manifest).expect("write embedded manifest");
        for (relative_path, source) in sources {
            fs::write(pack_root.join(relative_path), source).expect("write embedded policy");
        }
        pack_root
    }

    fn external_fixture() -> (TempDir, PathBuf) {
        let root = tempdir().expect("temporary rules root");
        let pack_root = write_embedded_pack(root.path());
        (root, pack_root)
    }

    /// The rejection of the fixture's only pack, which must not load.
    fn only_rejection(root: &Path, reason: PolicyPackRejection) -> String {
        let catalog = load_external_policy_catalog(root).expect("a readable rules root loads");
        assert!(
            catalog.document().packs.is_empty(),
            "{:?}",
            catalog.document()
        );
        let [rejected] = catalog.document().rejected_packs.as_slice() else {
            panic!("one rejected pack: {:?}", catalog.document());
        };
        assert_eq!(rejected.pack, PACK_ID);
        assert_eq!(rejected.reason, reason, "{rejected:?}");
        rejected.message.clone()
    }

    #[test]
    fn external_rules_root_loads_serialized_embedded_manifest_and_sources() {
        let (root, _) = external_fixture();
        let catalog = load_external_policy_catalog(root.path()).expect("external rules root");
        assert_eq!(catalog.document().packs.len(), 1);
        assert_eq!(catalog.document().packs[0].id, PACK_ID);
        assert_eq!(catalog.document().packs[0].policies.len(), 1);
    }

    #[test]
    fn external_manifest_uses_native_name_lookup() {
        let (root, pack) = external_fixture();
        let manifest = pack.join("manifest.json");
        fs::rename(&manifest, pack.join("saved")).unwrap();
        fs::rename(pack.join("saved"), pack.join("Manifest.json")).unwrap();
        if manifest.try_exists().unwrap() {
            let catalog = load_external_policy_catalog(root.path()).unwrap();
            assert_eq!(catalog.document().packs[0].id, PACK_ID);
        } else {
            only_rejection(root.path(), PolicyPackRejection::NotAPack);
        }
    }

    #[cfg(unix)]
    #[test]
    fn external_manifest_link_is_invalid_even_if_dangling() {
        use std::os::unix::fs::symlink;

        let (root, pack) = external_fixture();
        let manifest = pack.join("manifest.json");
        fs::rename(&manifest, pack.join("saved.json")).unwrap();
        for target in ["saved.json", "missing.json"] {
            symlink(target, &manifest).unwrap();
            let message = only_rejection(root.path(), PolicyPackRejection::InvalidManifest);
            assert!(
                message.contains("symbolic links are not allowed"),
                "{message}"
            );
            fs::remove_file(&manifest).unwrap();
        }
    }

    #[test]
    fn external_rules_root_loads_the_identifier_typo_table_its_manifest_pins() {
        let (root, pack_root) = external_fixture();
        let manifest_path = pack_root.join("manifest.json");
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest"))
                .expect("parse embedded manifest");
        let document = "# test-only table\nlenght length\nrecieve receive\n";
        let pinned = IdentifierTypoTable::parse(document)
            .expect("typo table parses")
            .content_hash_hex();
        fs::create_dir_all(pack_root.join("data")).expect("create data directory");
        fs::write(pack_root.join("data/identifier-typos.txt"), document).expect("write table");
        let write_manifest = |content_hash: &str| {
            let mut manifest = manifest.clone();
            manifest["identifier_typos"] = serde_json::json!({
                "path": "data/identifier-typos.txt",
                "content_hash": content_hash,
            });
            fs::write(
                &manifest_path,
                serde_json::to_vec(&manifest).expect("serialize manifest"),
            )
            .expect("write manifest");
        };

        write_manifest(&pinned);
        let catalog = load_external_policy_catalog(root.path()).expect("pinned table loads");
        let typos = catalog
            .identifier_typos()
            .expect("the pack supplies a table");
        assert_eq!(typos.len(), 2);
        assert!(typos.known_misspelling("lenght", 0, 6));

        write_manifest(&"0".repeat(64));
        let error = only_rejection(root.path(), PolicyPackRejection::InvalidContent);
        assert!(error.contains("content hash"), "{error}");

        fs::remove_file(pack_root.join("data/identifier-typos.txt")).expect("remove table");
        write_manifest(&pinned);
        let error = only_rejection(root.path(), PolicyPackRejection::InvalidContent);
        assert!(error.contains("does not exist"), "{error}");
    }

    #[test]
    fn external_rules_root_reports_a_missing_declared_source() {
        let (root, pack_root) = external_fixture();
        fs::remove_file(pack_root.join("policies/resource-lifecycle.rqlp"))
            .expect("remove declared source");
        let error = only_rejection(root.path(), PolicyPackRejection::InvalidContent);
        assert!(error.contains("does not exist"), "{error}");
    }

    #[test]
    fn external_rules_root_rejects_a_corrupt_source() {
        let (root, pack_root) = external_fixture();
        fs::write(pack_root.join("policies/resource-lifecycle.rqlp"), [0xff])
            .expect("corrupt serialized source");
        let error = only_rejection(root.path(), PolicyPackRejection::InvalidContent);
        assert!(
            error.contains("cannot read configured policy source"),
            "{error}"
        );
    }

    #[test]
    fn external_rules_root_rejects_manifest_path_traversal() {
        let (root, pack_root) = external_fixture();
        let manifest_path = pack_root.join("manifest.json");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest"))
                .expect("parse embedded manifest");
        manifest["policies"][0]["path"] =
            serde_json::Value::String("policies/../../outside.rqlp".to_owned());
        fs::write(
            manifest_path,
            serde_json::to_vec(&manifest).expect("serialize altered manifest"),
        )
        .expect("write altered manifest");
        let error = only_rejection(root.path(), PolicyPackRejection::InvalidContent);
        assert!(
            error.contains("invalid or unsafe configured policy path"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn external_rules_root_rejects_a_symlinked_policy_source() {
        use std::os::unix::fs::symlink;

        let (root, pack_root) = external_fixture();
        let outside = tempdir().expect("temporary outside directory");
        let outside_source = outside.path().join("source.rqlp");
        fs::write(&outside_source, "not loaded through a symlink").expect("write outside source");
        let source = pack_root.join("policies/resource-lifecycle.rqlp");
        fs::remove_file(&source).expect("remove original source");
        symlink(&outside_source, &source).expect("create source symlink");

        let error = only_rejection(root.path(), PolicyPackRejection::InvalidContent);
        assert!(
            error.contains("cannot read configured policy source"),
            "{error}"
        );
    }

    #[test]
    fn configured_empty_rules_root_fails_closed_in_a_subprocess() {
        if std::env::var_os(CHILD_MARKER).is_some() {
            let error = built_in_policy_catalog().expect_err("configured empty root must fail");
            assert!(
                error.to_string().contains("contains no policy packs"),
                "{error}"
            );
            return;
        }

        let root = tempdir().expect("empty external rules root");
        let output = Command::new(std::env::current_exe().expect("current test executable"))
            .args([
                "--exact",
                "builtin::external_policy_runtime_tests::configured_empty_rules_root_fails_closed_in_a_subprocess",
                "--nocapture",
            ])
            .env(POLICY_PACK_ROOT_ENV, root.path())
            .env(CHILD_MARKER, "1")
            .output()
            .expect("run isolated environment test");
        assert!(
            output.status.success(),
            "child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
