//! Catalog and bundle contracts implemented by the policy backend.

use crate::{PolicyEvaluationInput, SelectedPolicyInput};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuiltInPolicySelection {
    pub packs: Vec<String>,
    pub categories: Vec<String>,
    pub policy_ids: Vec<String>,
    /// Policies removed after the positive selectors resolve. Each one must
    /// name a policy that those selectors selected (issue 3721).
    pub excluded_policy_ids: Vec<String>,
}

impl BuiltInPolicySelection {
    /// True when no selector of any kind was named. An exclusion is a
    /// selector, so it never falls through to the zero-configuration default.
    pub fn is_empty(&self) -> bool {
        self.packs.is_empty()
            && self.categories.is_empty()
            && self.policy_ids.is_empty()
            && self.excluded_policy_ids.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltInPolicyError {
    code: &'static str,
    message: String,
}

impl BuiltInPolicyError {
    const CATALOG_CODE: &'static str = "built-in-policy-catalog-invalid";

    pub fn new(message: impl Into<String>) -> Self {
        Self {
            code: Self::CATALOG_CODE,
            message: message.into(),
        }
    }

    pub fn with_code(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// The typed diagnostic code. Locator failures keep the code raised by the
    /// loaded-policy boundary, such as `qualified-call-locator-inactive-model`
    /// or `qualified-call-locator-ambiguous`.
    pub const fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for BuiltInPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for BuiltInPolicyError {}
/// The deterministic multi-pack catalog returned by CLI and MCP policy
/// listing. Entries are ordered by stable pack ID.
///
/// `schema_version` is the pack manifest schema version every loaded pack
/// declares, so the listing has no version of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "BuiltInPolicyCatalogManifest")]
pub struct CatalogManifest {
    pub schema_version: u32,
    pub packs: Vec<CatalogPackManifest>,
    /// Root entries and supplied packs that did not join the catalog, in load
    /// order. Omitted when every pack loaded, so a clean catalog keeps its
    /// document and digest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_packs: Vec<CatalogRejectedPack>,
    /// Policies of loaded packs that did not join the catalog, in load
    /// order. Omitted when every policy of every loaded pack loaded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_policies: Vec<CatalogRejectedPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "BuiltInPolicyPackManifest")]
pub struct CatalogPackManifest {
    pub schema_version: u32,
    pub id: String,
    pub version: String,
    pub name: String,
    pub description: String,
    pub policies: Vec<CatalogPolicyManifest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub catalogs: Vec<CatalogFile>,
    /// Known identifier misspellings this pack supplies to the run, for
    /// `js/misspelled-identifier` (#10386).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier_typos: Option<CatalogDataFile>,
}

/// A catalog document with its canonical typed semantic content pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "PolicyCatalogFile")]
pub struct CatalogFile {
    pub path: String,
    pub semantic_hash: String,
}

/// A data document a pack ships beside its policies, pinned by the canonical
/// content digest of its parsed form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "PolicyDataFile")]
#[allow(rustdoc::broken_intra_doc_links)]
pub struct CatalogDataFile {
    /// A portable `data/*.txt` path inside the pack.
    pub path: String,
    /// Lower-case hex of the parsed document's content digest, such as
    /// [`IdentifierTypoTable::content_hash_hex`].
    pub content_hash: String,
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
#[schemars(rename = "BuiltInPolicyManifestEntry")]
#[allow(rustdoc::broken_intra_doc_links)]
pub struct CatalogPolicyManifest {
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
    pub activation: CatalogPolicyActivation,
}

/// How a shipped policy joins a run. `Default` policies join every pack and
/// category selection; an `OptIn` policy runs only when a policy-id selector
/// names it, because its meaning depends on reviewed workspace configuration
/// a default run cannot assume.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "PolicyActivation")]
pub enum CatalogPolicyActivation {
    #[default]
    Default,
    OptIn,
}

/// One policy pack root entry, or one supplied pack, that the catalog did not
/// load. Every other pack loads without it (#10941).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "RejectedPolicyPack")]
pub struct CatalogRejectedPack {
    /// The root entry name, or the manifest ID of a supplied pack
    /// (`#<position>` when its manifest does not parse).
    pub pack: String,
    pub reason: CatalogPackRejection,
    pub message: String,
}

/// Why a pack did not join the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "PolicyPackRejection")]
pub enum CatalogPackRejection {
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

/// One policy of a loaded pack that the catalog did not load. The rest of
/// its pack loads (#10941).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "RejectedPolicy")]
pub struct CatalogRejectedPolicy {
    pub pack: String,
    pub id: String,
    pub path: String,
    /// The manifest's category and activation, which decide whether a
    /// pack, category or default selection would have included it.
    pub category: String,
    pub activation: CatalogPolicyActivation,
    pub reason: CatalogPolicyRejection,
    pub message: String,
}

/// Why a policy of a loaded pack did not join the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "PolicyRejection")]
pub enum CatalogPolicyRejection {
    /// The source's authored or resolved identity is not the one the
    /// manifest records, as when the engine's identity of the policy changed
    /// after the pack was pinned.
    StalePolicyPin,
    /// The source does not load in this engine.
    InvalidPolicySource,
}

/// A rejection and its impact on the particular selection, computed by the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogRejectionNotice {
    pub kind: CatalogRejectionKind,
    pub message: String,
    pub selection_incomplete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogRejectionKind {
    Pack,
    Policy,
}

/// A selected source whose provenance remains owned by its backend.
pub trait SelectedBuiltInPolicyHandle: Send + Sync {
    fn manifest(&self) -> &CatalogPolicyManifest;
    fn into_policy_input(self: Box<Self>) -> PolicyEvaluationInput;
}

impl SelectedPolicyInput for Box<dyn SelectedBuiltInPolicyHandle> {
    fn into_policy_input(self) -> PolicyEvaluationInput {
        SelectedBuiltInPolicyHandle::into_policy_input(self)
    }
}

pub trait BuiltInPolicyCatalogHandle: Send + Sync {
    fn digest(&self) -> &str;
    fn document(&self) -> CatalogManifest;
    fn select(
        &self,
        selection: &BuiltInPolicySelection,
    ) -> Result<Vec<Box<dyn SelectedBuiltInPolicyHandle>>, BuiltInPolicyError>;
    fn rejection_notices(&self, selection: &BuiltInPolicySelection) -> Vec<CatalogRejectionNotice>;
}

pub trait PolicyBundlesHandle: Send + Sync {
    fn take_selected(
        &self,
        selection: &mut BuiltInPolicySelection,
    ) -> Result<Vec<PolicyEvaluationInput>, BuiltInPolicyError>;
}

/// Provides the catalog identity recorded with a policy batch.
pub trait SelectionRecordCatalog {
    fn selection_digest(&self) -> &str;
}

/// Provides one selected policy ID for a policy batch record.
pub trait SelectionRecordPolicy {
    fn selection_policy_id(&self) -> &str;
}

impl SelectionRecordCatalog for dyn BuiltInPolicyCatalogHandle + '_ {
    fn selection_digest(&self) -> &str {
        self.digest()
    }
}

impl SelectionRecordPolicy for Box<dyn SelectedBuiltInPolicyHandle> {
    fn selection_policy_id(&self) -> &str {
        &self.manifest().id
    }
}

/// Built-in catalog identity and selected policies recorded by a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuiltInPolicySelectionRecord {
    catalog_digest: String,
    selected_policy_ids: Vec<String>,
    excluded_policy_ids: Vec<String>,
}

impl BuiltInPolicySelectionRecord {
    pub fn new<C: SelectionRecordCatalog + ?Sized, P: SelectionRecordPolicy>(
        catalog: &C,
        selected: &[P],
        excluded_policy_ids: &[String],
    ) -> Self {
        let mut excluded_policy_ids = excluded_policy_ids.to_vec();
        excluded_policy_ids.sort();
        excluded_policy_ids.dedup();
        Self {
            catalog_digest: catalog.selection_digest().to_owned(),
            selected_policy_ids: selected
                .iter()
                .map(|policy| policy.selection_policy_id().to_owned())
                .collect(),
            excluded_policy_ids,
        }
    }

    #[doc(hidden)]
    pub fn retained_size_bytes(&self) -> usize {
        fn extra(values: &Vec<String>) -> usize {
            values.iter().fold(
                values
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>()),
                |size, value| size.saturating_add(value.capacity()),
            )
        }
        std::mem::size_of::<Self>()
            .saturating_add(self.catalog_digest.capacity())
            .saturating_add(extra(&self.selected_policy_ids))
            .saturating_add(extra(&self.excluded_policy_ids))
    }
}

/// Public host name for the catalog document projection.
pub type BuiltInPolicyCatalogManifest = CatalogManifest;

impl crate::RetainedSize for BuiltInPolicySelectionRecord {
    fn retained_size(&self) -> usize {
        self.retained_size_bytes()
    }
}
