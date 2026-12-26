//! Bounded, transactional authority for loaded policies and endpoints.
//!
//! The registry is the only public seam that turns parser-valid RQLP source
//! into [`LoadedPolicy`] and [`LoadedEndpoint`] values. It never discovers
//! files from IDs: workspace access is limited to explicitly supplied paths,
//! referenced RQL selectors, and authored match-directory closures.

mod declaration_selections;
mod endpoint_sets;
use declaration_selections::LoadedDeclarationSelection;
use endpoint_sets::{EndpointSetCacheEntry, EndpointSetClosure};

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str;
use std::sync::Arc;

use brokk_bifrost_analysis::CancellationToken;
use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::workspace_document::{WorkspaceDocumentError, WorkspaceRoot};

#[cfg(any(test, feature = "test-support"))]
use super::catalog::CatalogRegistryLimits;
use super::catalog::{RegisteredTaintCatalog, TaintCatalogRegistry};
use super::composition::policy_port_to_endpoint_binding;
use super::composition::{
    CompositionError, CompositionLimits, compose_taint_policy, compose_typestate_policy,
    validate_scanned_endpoint_collection,
};
use super::definition::*;
use super::loading::{
    EndpointClosureError, EndpointDirectoryError, LoadedRqlpSource, MatchDirectoryLimitError,
    MatchDirectoryLimits, PolicyDocumentLoadError, SelectorLoadError, enumerate_endpoint_directory,
    inline_selector_query, load_endpoint_closure, read_rqlp_document, resolve_parsed_selector,
};
use super::locator::{
    LocatorResolution, RegistrationLocatorMemo, resolve_policy_definition_locators,
    resolve_selector_locators,
};
use super::resolved::*;
use super::source::{
    MAX_RQLP_SOURCE_BYTES, ParsedRqlpDocument, PolicySourceError, PolicySourceIdentity,
    PolicySourceIdentityError, parse_rqlp_source, validate_policy_source_identity,
};

pub const MAX_REGISTERED_POLICIES: usize = brokk_bifrost_policy_api::MAX_POLICIES_PER_BATCH;
pub const MAX_REGISTERED_ENDPOINTS: usize = 4_096;
pub const MAX_MATCH_DIRECTORIES_PER_POLICY: usize = 64;
pub const MAX_POLICY_MATCH_DIRECTORY_DEPTH: usize = 32;
pub const MAX_POLICY_MATCH_DIRECTORY_CANDIDATES: usize = 4_096;
pub const MAX_POLICY_MATCH_DIRECTORY_ENTRIES: usize = 65_536;
pub const MAX_RETAINED_POLICY_SOURCE_AND_SELECTOR_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_ENDPOINT_SET_FILES_PER_POLICY: usize = 256;
pub const MAX_ENDPOINT_SET_IMPORT_DEPTH: usize = 32;
pub const MAX_ENDPOINT_SET_IMPORT_ENTRIES: usize = 4_096;

/// Per-registry lowerings of the schema-v1 hard ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRegistryLimits {
    max_policies: usize,
    max_endpoints: usize,
    max_match_directories_per_policy: usize,
    max_match_directory_depth: usize,
    max_match_directory_candidates: usize,
    max_match_directory_entries: usize,
    max_retained_source_and_selector_bytes: usize,
    max_endpoint_set_files: usize,
    max_endpoint_set_depth: usize,
    max_endpoint_set_entries: usize,
}

impl Default for PolicyRegistryLimits {
    fn default() -> Self {
        Self {
            max_policies: MAX_REGISTERED_POLICIES,
            max_endpoints: MAX_REGISTERED_ENDPOINTS,
            max_match_directories_per_policy: MAX_MATCH_DIRECTORIES_PER_POLICY,
            max_match_directory_depth: MAX_POLICY_MATCH_DIRECTORY_DEPTH,
            max_match_directory_candidates: MAX_POLICY_MATCH_DIRECTORY_CANDIDATES,
            max_match_directory_entries: MAX_POLICY_MATCH_DIRECTORY_ENTRIES,
            max_retained_source_and_selector_bytes: MAX_RETAINED_POLICY_SOURCE_AND_SELECTOR_BYTES,
            max_endpoint_set_files: MAX_ENDPOINT_SET_FILES_PER_POLICY,
            max_endpoint_set_depth: MAX_ENDPOINT_SET_IMPORT_DEPTH,
            max_endpoint_set_entries: MAX_ENDPOINT_SET_IMPORT_ENTRIES,
        }
    }
}

impl PolicyRegistryLimits {
    pub(crate) fn replay_caps(self) -> [(&'static str, u64); 10] {
        let Self {
            max_policies,
            max_endpoints,
            max_match_directories_per_policy,
            max_match_directory_depth,
            max_match_directory_candidates,
            max_match_directory_entries,
            max_retained_source_and_selector_bytes,
            max_endpoint_set_files,
            max_endpoint_set_depth,
            max_endpoint_set_entries,
        } = self;
        [
            ("registry.max_policies", max_policies as u64),
            ("registry.max_endpoints", max_endpoints as u64),
            (
                "registry.max_match_directories_per_policy",
                max_match_directories_per_policy as u64,
            ),
            (
                "registry.max_match_directory_depth",
                max_match_directory_depth as u64,
            ),
            (
                "registry.max_match_directory_candidates",
                max_match_directory_candidates as u64,
            ),
            (
                "registry.max_match_directory_entries",
                max_match_directory_entries as u64,
            ),
            (
                "registry.max_retained_source_and_selector_bytes",
                max_retained_source_and_selector_bytes as u64,
            ),
            (
                "registry.max_endpoint_set_files",
                max_endpoint_set_files as u64,
            ),
            (
                "registry.max_endpoint_set_depth",
                max_endpoint_set_depth as u64,
            ),
            (
                "registry.max_endpoint_set_entries",
                max_endpoint_set_entries as u64,
            ),
        ]
    }

    pub const fn max_endpoint_set_files(self) -> usize {
        self.max_endpoint_set_files
    }

    pub const fn max_endpoint_set_depth(self) -> usize {
        self.max_endpoint_set_depth
    }

    pub const fn max_endpoint_set_entries(self) -> usize {
        self.max_endpoint_set_entries
    }

    pub fn with_max_endpoint_set_files(
        mut self,
        value: usize,
    ) -> Result<Self, PolicyRegistryLimitError> {
        set_registry_limit(
            &mut self.max_endpoint_set_files,
            "max_endpoint_set_files",
            value,
            MAX_ENDPOINT_SET_FILES_PER_POLICY,
        )?;
        Ok(self)
    }

    pub fn with_max_endpoint_set_depth(
        mut self,
        value: usize,
    ) -> Result<Self, PolicyRegistryLimitError> {
        set_registry_limit(
            &mut self.max_endpoint_set_depth,
            "max_endpoint_set_depth",
            value,
            MAX_ENDPOINT_SET_IMPORT_DEPTH,
        )?;
        Ok(self)
    }

    pub fn with_max_endpoint_set_entries(
        mut self,
        value: usize,
    ) -> Result<Self, PolicyRegistryLimitError> {
        set_registry_limit(
            &mut self.max_endpoint_set_entries,
            "max_endpoint_set_entries",
            value,
            MAX_ENDPOINT_SET_IMPORT_ENTRIES,
        )?;
        Ok(self)
    }

    pub const fn max_policies(self) -> usize {
        self.max_policies
    }

    pub const fn max_endpoints(self) -> usize {
        self.max_endpoints
    }

    pub const fn max_match_directories_per_policy(self) -> usize {
        self.max_match_directories_per_policy
    }

    pub const fn max_match_directory_depth(self) -> usize {
        self.max_match_directory_depth
    }

    pub const fn max_match_directory_candidates(self) -> usize {
        self.max_match_directory_candidates
    }

    pub const fn max_match_directory_entries(self) -> usize {
        self.max_match_directory_entries
    }

    pub const fn max_retained_source_and_selector_bytes(self) -> usize {
        self.max_retained_source_and_selector_bytes
    }

    pub fn with_max_endpoints(mut self, value: usize) -> Result<Self, PolicyRegistryLimitError> {
        set_registry_limit(
            &mut self.max_endpoints,
            "max_endpoints",
            value,
            MAX_REGISTERED_ENDPOINTS,
        )?;
        Ok(self)
    }

    pub fn with_max_match_directory_candidates(
        mut self,
        value: usize,
    ) -> Result<Self, PolicyRegistryLimitError> {
        set_registry_limit(
            &mut self.max_match_directory_candidates,
            "max_match_directory_candidates",
            value,
            MAX_POLICY_MATCH_DIRECTORY_CANDIDATES,
        )?;
        Ok(self)
    }

    pub fn with_max_match_directory_entries(
        mut self,
        value: usize,
    ) -> Result<Self, PolicyRegistryLimitError> {
        set_registry_limit(
            &mut self.max_match_directory_entries,
            "max_match_directory_entries",
            value,
            MAX_POLICY_MATCH_DIRECTORY_ENTRIES,
        )?;
        Ok(self)
    }

    pub fn with_max_retained_source_and_selector_bytes(
        mut self,
        value: usize,
    ) -> Result<Self, PolicyRegistryLimitError> {
        set_registry_limit(
            &mut self.max_retained_source_and_selector_bytes,
            "max_retained_source_and_selector_bytes",
            value,
            MAX_RETAINED_POLICY_SOURCE_AND_SELECTOR_BYTES,
        )?;
        Ok(self)
    }
}

fn set_registry_limit(
    target: &mut usize,
    field: &'static str,
    value: usize,
    hard_maximum: usize,
) -> Result<(), PolicyRegistryLimitError> {
    validate_registry_limit(field, value, hard_maximum)?;
    *target = value;
    Ok(())
}

fn validate_registry_limit(
    field: &'static str,
    value: usize,
    hard_maximum: usize,
) -> Result<(), PolicyRegistryLimitError> {
    if !crate::within_policy_limit(value, hard_maximum) {
        return Err(PolicyRegistryLimitError {
            field,
            value,
            hard_maximum,
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRegistryLimitError {
    pub field: &'static str,
    pub value: usize,
    pub hard_maximum: usize,
}

impl fmt::Display for PolicyRegistryLimitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::fmt_limit_error(formatter, &self.field, &self.hard_maximum, &self.value)
    }
}

impl std::error::Error for PolicyRegistryLimitError {}

#[derive(Debug)]
struct RegisteredEndpoint {
    loaded: LoadedEndpoint,
    retained_source_and_selector_bytes: usize,
}

/// Immutable loaded values plus the explicit filesystem/catalog authority
/// under which their semantic hashes were minted.
#[derive(Debug)]
pub struct PolicyRegistry {
    catalogs: Arc<TaintCatalogRegistry>,
    limits: PolicyRegistryLimits,
    workspace_root: Option<WorkspaceRoot>,
    policies: HashMap<PolicyId, LoadedPolicy>,
    endpoints: HashMap<EndpointId, RegisteredEndpoint>,
    retained_endpoint_slots: usize,
    retained_source_and_selector_bytes: usize,
    cancellation: Option<CancellationToken>,
    endpoint_set_cache: Vec<EndpointSetCacheEntry>,
    endpoint_set_parse_count: usize,
    endpoint_set_cache_hits: usize,
    guard_vocabularies:
        brokk_bifrost_rql_api::structural::search::guards::GuardRemovalVocabularyRegistry,
}

impl PolicyRegistry {
    pub fn new_without_workspace(
        catalogs: Arc<TaintCatalogRegistry>,
        limits: PolicyRegistryLimits,
    ) -> Self {
        Self::with_workspace_root(catalogs, limits, None)
    }

    pub fn new_for_workspace(
        workspace_root: PathBuf,
        catalogs: Arc<TaintCatalogRegistry>,
        limits: PolicyRegistryLimits,
    ) -> Result<Self, PolicyRegistryError> {
        if !workspace_root.is_absolute() {
            return Err(PolicyRegistryError::WorkspaceRootMustBeAbsolute);
        }
        let workspace_root = WorkspaceRoot::open(&workspace_root)?;
        Ok(Self::new_with_workspace_root(
            workspace_root,
            catalogs,
            limits,
        ))
    }

    /// Construct a registry over an already opened workspace capability.
    ///
    /// A tree-backed root resolves referenced selectors, endpoint sets and
    /// match directories beneath the project's pinned tree, so a caller
    /// evaluating a committed revision reads that revision's own references
    /// rather than a path on the host's live disk.
    pub fn new_with_workspace_root(
        workspace_root: WorkspaceRoot,
        catalogs: Arc<TaintCatalogRegistry>,
        limits: PolicyRegistryLimits,
    ) -> Self {
        Self::with_workspace_root(catalogs, limits, Some(workspace_root))
    }

    fn with_workspace_root(
        catalogs: Arc<TaintCatalogRegistry>,
        limits: PolicyRegistryLimits,
        workspace_root: Option<WorkspaceRoot>,
    ) -> Self {
        Self {
            catalogs,
            limits,
            workspace_root,
            policies: HashMap::new(),
            endpoints: HashMap::new(),
            retained_endpoint_slots: 0,
            retained_source_and_selector_bytes: 0,
            cancellation: None,
            endpoint_set_cache: Vec::new(),
            endpoint_set_parse_count: 0,
            endpoint_set_cache_hits: 0,
            guard_vocabularies: brokk_bifrost_rql_api::structural::search::guards::GuardRemovalVocabularyRegistry::new(),
        }
    }

    pub fn register_guard_vocabulary(
        &mut self,
        vocabulary: Arc<dyn brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::GuardRemovalVocabulary>,
    ) {
        self.guard_vocabularies.register(vocabulary);
    }

    pub fn with_guard_vocabulary(
        mut self,
        vocabulary: Arc<dyn brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::GuardRemovalVocabulary>,
    ) -> Self {
        self.register_guard_vocabulary(vocabulary);
        self
    }

    fn read_workspace_source(
        &self,
        relative_path: &Path,
    ) -> Result<LoadedRqlpSource, PolicyRegistryError> {
        let root = self
            .workspace_root
            .as_ref()
            .ok_or(PolicyRegistryError::WorkspaceAccessUnavailable)?;
        Ok(read_rqlp_document(root, relative_path)?)
    }

    pub fn load_policy_path(
        &mut self,
        relative_path: impl AsRef<Path>,
    ) -> Result<&LoadedPolicy, PolicyRegistryError> {
        self.check_cancellation()?;
        let loaded = self.read_workspace_source(relative_path.as_ref())?;
        let (_, document, parsed) = loaded.into_parts();
        self.finish_policy_registration(
            parsed,
            document.source().as_bytes(),
            LocatorResolution::Required,
        )
    }

    /// Load one workspace policy after the host has prepared the analyzer
    /// snapshot and active semantic-model overlay used to resolve qualified
    /// locators.
    pub(crate) fn load_policy_path_with_analyzer(
        &mut self,
        relative_path: impl AsRef<Path>,
        analyzer: &dyn IAnalyzer,
    ) -> Result<&LoadedPolicy, PolicyRegistryError> {
        let loaded = self.read_workspace_source(relative_path.as_ref())?;
        let (_, document, parsed) = loaded.into_parts();
        self.finish_policy_registration(
            parsed,
            document.source().as_bytes(),
            LocatorResolution::analyzer_only(analyzer),
        )
    }

    pub fn register_policy_bytes(
        &mut self,
        identity: PolicySourceIdentity,
        bytes: &[u8],
    ) -> Result<&LoadedPolicy, PolicyRegistryError> {
        let parsed = validate_and_parse_policy_source(identity, bytes)?;
        self.finish_policy_registration(parsed, bytes, LocatorResolution::Required)
    }

    /// Register one policy after the host has prepared the analyzer snapshot
    /// and active semantic-model overlay used to resolve qualified locators.
    pub fn register_policy_bytes_with_analyzer(
        &mut self,
        identity: PolicySourceIdentity,
        bytes: &[u8],
        analyzer: &dyn IAnalyzer,
    ) -> Result<&LoadedPolicy, PolicyRegistryError> {
        let parsed = validate_and_parse_policy_source(identity, bytes)?;
        self.finish_policy_registration(parsed, bytes, LocatorResolution::analyzer_only(analyzer))
    }

    /// Register one policy within a single-request registration batch, sharing
    /// a request-scoped locator memo that is dropped when the batch ends.
    pub(crate) fn register_policy_bytes_with_analyzer_and_memo(
        &mut self,
        identity: PolicySourceIdentity,
        bytes: &[u8],
        analyzer: &dyn IAnalyzer,
        memo: &RegistrationLocatorMemo,
    ) -> Result<&LoadedPolicy, PolicyRegistryError> {
        let parsed = validate_and_parse_policy_source(identity, bytes)?;
        self.finish_policy_registration(
            parsed,
            bytes,
            LocatorResolution::analyzer_with_memo(analyzer, memo),
        )
    }

    /// Register one built-in-style policy before any workspace model exists.
    ///
    /// Qualified call and receiver locators stay in the loaded plan instead of
    /// failing the analyzer-free boundary. A host that later holds the pinned
    /// active semantic-model snapshot resolves them once with
    /// [`PolicyRegistry::register_policy_bytes_with_analyzer`]. The loaded
    /// policy's semantic hash is the deterministic authored identity; the
    /// resolved identity is minted only by the analyzer-backed boundary.
    pub fn register_policy_bytes_deferred(
        &mut self,
        identity: PolicySourceIdentity,
        bytes: &[u8],
    ) -> Result<&LoadedPolicy, PolicyRegistryError> {
        let parsed = validate_and_parse_policy_source(identity, bytes)?;
        self.register_parsed_policy_deferred(parsed, bytes)
    }

    pub(super) fn register_parsed_policy_deferred(
        &mut self,
        parsed: ParsedRqlpDocument,
        bytes: &[u8],
    ) -> Result<&LoadedPolicy, PolicyRegistryError> {
        self.finish_policy_registration(parsed, bytes, LocatorResolution::Deferred)
    }

    pub fn load_endpoint_path(
        &mut self,
        relative_path: impl AsRef<Path>,
    ) -> Result<&LoadedEndpoint, PolicyRegistryError> {
        let loaded = self.read_workspace_source(relative_path.as_ref())?;
        let (_, document, parsed) = loaded.into_parts();
        self.finish_endpoint_registration(
            parsed,
            document.source().as_bytes(),
            LocatorResolution::Required,
        )
    }

    pub fn register_endpoint_bytes(
        &mut self,
        identity: PolicySourceIdentity,
        bytes: &[u8],
    ) -> Result<&LoadedEndpoint, PolicyRegistryError> {
        let parsed = validate_and_parse_policy_source(identity, bytes)?;
        self.finish_endpoint_registration(parsed, bytes, LocatorResolution::Required)
    }

    /// Register one endpoint after the host has prepared the analyzer snapshot
    /// and active semantic-model overlay used to resolve qualified locators.
    pub fn register_endpoint_bytes_with_analyzer(
        &mut self,
        identity: PolicySourceIdentity,
        bytes: &[u8],
        analyzer: &dyn IAnalyzer,
    ) -> Result<&LoadedEndpoint, PolicyRegistryError> {
        let parsed = validate_and_parse_policy_source(identity, bytes)?;
        self.finish_endpoint_registration(parsed, bytes, LocatorResolution::analyzer_only(analyzer))
    }

    pub fn policies(&self) -> impl ExactSizeIterator<Item = &LoadedPolicy> {
        let mut policies: Vec<_> = self.policies.values().collect();
        policies.sort_by(|left, right| {
            left.definition()
                .metadata
                .id
                .cmp(&right.definition().metadata.id)
        });
        policies.into_iter()
    }

    /// Keep dependency traversal within the caller's cooperative request budget.
    pub fn set_cancellation(&mut self, cancellation: Option<CancellationToken>) {
        self.cancellation = cancellation;
    }

    /// Parsing work committed by successful endpoint-set dependency closures.
    pub const fn endpoint_set_parse_count(&self) -> usize {
        self.endpoint_set_parse_count
    }

    /// Content- and context-validated endpoint-set parser reuse.
    pub const fn endpoint_set_cache_hits(&self) -> usize {
        self.endpoint_set_cache_hits
    }

    fn check_cancellation(&self) -> Result<(), PolicyRegistryError> {
        if self
            .cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(PolicyRegistryError::Cancelled);
        }
        Ok(())
    }

    pub fn endpoints(&self) -> impl ExactSizeIterator<Item = &LoadedEndpoint> {
        let mut endpoints: Vec<_> = self
            .endpoints
            .values()
            .map(|registered| &registered.loaded)
            .collect();
        endpoints.sort_by(|left, right| left.definition().id.cmp(&right.definition().id));
        endpoints.into_iter()
    }

    fn finish_endpoint_registration(
        &mut self,
        parsed: ParsedRqlpDocument,
        source_bytes: &[u8],
        locators: LocatorResolution<'_>,
    ) -> Result<&LoadedEndpoint, PolicyRegistryError> {
        let closure =
            load_endpoint_closure(self.workspace_root.as_ref(), parsed, source_bytes, locators)?;
        let (loaded, _, retained_bytes) = closure.into_parts();
        let endpoint_id = loaded.definition().id.clone();
        if self.endpoints.contains_key(&endpoint_id) {
            return Err(PolicyRegistryError::DuplicateEndpointId { endpoint_id });
        }
        let attempted_endpoints = self.checked_endpoint_total(1)?;
        let attempted_bytes = self.checked_retained_total(retained_bytes)?;
        self.endpoints.insert(
            endpoint_id.clone(),
            RegisteredEndpoint {
                loaded,
                retained_source_and_selector_bytes: retained_bytes,
            },
        );
        self.retained_endpoint_slots = attempted_endpoints;
        self.retained_source_and_selector_bytes = attempted_bytes;
        Ok(&self
            .endpoints
            .get(&endpoint_id)
            .expect("endpoint was inserted transactionally")
            .loaded)
    }

    fn finish_policy_registration(
        &mut self,
        parsed: ParsedRqlpDocument,
        source_bytes: &[u8],
        locators: LocatorResolution<'_>,
    ) -> Result<&LoadedPolicy, PolicyRegistryError> {
        self.check_cancellation()?;
        let mut definition = match parsed.document() {
            RqlpDocument::Policy { definition } => definition.as_ref().clone(),
            RqlpDocument::Endpoint { .. }
            | RqlpDocument::EndpointSet { .. }
            | RqlpDocument::DeclarationSelection { .. } => {
                return Err(PolicyRegistryError::WrongDocumentKind {
                    expected: PolicyDocumentKind::Policy,
                });
            }
        };
        let policy_id = definition.metadata.id.clone();
        if self.policies.contains_key(&policy_id) {
            return Err(PolicyRegistryError::DuplicatePolicyId { policy_id });
        }
        let attempted_policies = self
            .policies
            .len()
            .checked_add(1)
            .ok_or(PolicyRegistryError::PolicyCountOverflow)?;
        if attempted_policies > self.limits.max_policies {
            return Err(PolicyRegistryError::PolicyLimitExceeded {
                attempted: attempted_policies,
                maximum: self.limits.max_policies,
            });
        }

        let imports =
            self.close_endpoint_sets(&parsed, &mut definition, source_bytes.len(), locators)?;
        let build = self.build_policy(&parsed, definition, source_bytes, locators, &imports)?;
        let attempted_endpoints = self.checked_endpoint_total(build.endpoint_slots)?;
        let attempted_bytes = self.checked_retained_delta(build.retained_bytes)?;
        self.check_cancellation()?;
        self.endpoint_set_cache = imports.cache;
        self.endpoint_set_parse_count += imports.parsed_documents;
        self.endpoint_set_cache_hits += imports.cache_hits;
        self.policies.insert(policy_id.clone(), build.loaded);
        self.retained_endpoint_slots = attempted_endpoints;
        self.retained_source_and_selector_bytes = attempted_bytes;
        Ok(self
            .policies
            .get(&policy_id)
            .expect("policy was inserted transactionally"))
    }

    fn checked_retained_total(&self, additional: usize) -> Result<usize, PolicyRegistryError> {
        self.checked_retained_delta(additional as i128)
    }

    fn checked_retained_delta(&self, delta: i128) -> Result<usize, PolicyRegistryError> {
        let total = self.retained_source_and_selector_bytes as i128 + delta;
        assert!(total >= 0, "released cache bytes were previously reserved");
        let attempted =
            usize::try_from(total).map_err(|_| PolicyRegistryError::RetainedByteCountOverflow)?;
        if attempted > self.limits.max_retained_source_and_selector_bytes {
            return Err(PolicyRegistryError::RetainedByteLimitExceeded {
                attempted,
                maximum: self.limits.max_retained_source_and_selector_bytes,
            });
        }
        Ok(attempted)
    }

    fn checked_endpoint_total(&self, additional: usize) -> Result<usize, PolicyRegistryError> {
        let attempted = self
            .retained_endpoint_slots
            .checked_add(additional)
            .ok_or(PolicyRegistryError::EndpointCountOverflow)?;
        if attempted > self.limits.max_endpoints {
            return Err(PolicyRegistryError::EndpointLimitExceeded {
                attempted,
                maximum: self.limits.max_endpoints,
            });
        }
        Ok(attempted)
    }

    fn build_policy(
        &self,
        parsed: &ParsedRqlpDocument,
        mut definition: PolicyDefinition,
        source_bytes: &[u8],
        locators: LocatorResolution<'_>,
        imports: &EndpointSetClosure,
    ) -> Result<PolicyBuild, PolicyRegistryError> {
        let locators = match &definition.analysis {
            PolicyAnalysis::Taint { .. } | PolicyAnalysis::Flow { .. } => locators.endpoints(),
            _ => locators,
        };
        resolve_policy_definition_locators(&mut definition, locators)?;
        let mut retained_bytes = imports.retained_bytes;
        self.ensure_local_retained_bytes(retained_bytes)?;
        let mut fixed_selectors = BTreeMap::new();
        let mut dependency_selectors = BTreeMap::new();
        let mut candidate_dependencies = Vec::new();
        let mut resolved_without_flow = None;

        let (resolved_taint, resolved_typestate, catalogs, dependencies, manifests, precedence) =
            match &definition.analysis {
                PolicyAnalysis::Assertion { spec } => {
                    if let Some(plan) = &spec.relational {
                        let mut selections: HashMap<
                            WorkspaceRelativePath,
                            LoadedDeclarationSelection,
                        > = HashMap::new();
                        for binding in &plan.bindings {
                            let RowBindingSource::Query(query) = &binding.source;
                            let path =
                                selector_path(relational_binding_selector_path(&binding.name))?;
                            let selector = match query {
                                PolicySelector::DeclarationSelection(reference) => {
                                    let Some(selector) = self.resolve_declaration_selection(
                                        parsed,
                                        path,
                                        reference,
                                        &mut selections,
                                        &mut retained_bytes,
                                        locators,
                                    )?
                                    else {
                                        continue;
                                    };
                                    selector
                                }
                                _ => self.resolve_selector(
                                    parsed,
                                    path,
                                    query,
                                    &mut retained_bytes,
                                    locators,
                                )?,
                            };
                            insert_selector(&mut fixed_selectors, selector)?;
                        }
                    } else {
                        let path = selector_path(ASSERTION_SUBJECT_SELECTOR_PATH)?;
                        let selector = self.resolve_selector(
                            parsed,
                            path,
                            &spec.subject,
                            &mut retained_bytes,
                            locators,
                        )?;
                        insert_selector(&mut fixed_selectors, selector)?;
                    }
                    (
                        None,
                        None,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Default::default(),
                    )
                }
                PolicyAnalysis::Match { spec } => {
                    let path = selector_path("/analysis/selector")?;
                    let selector = self.resolve_selector(
                        parsed,
                        path,
                        &spec.selector,
                        &mut retained_bytes,
                        locators,
                    )?;
                    insert_selector(&mut fixed_selectors, selector)?;
                    for guard in &spec.guards.barriers {
                        for (path, authored) in guard.selectors(TAINT_SET_SEGMENTS) {
                            let resolved = self.resolve_selector(
                                parsed,
                                selector_path(path)?,
                                authored,
                                &mut retained_bytes,
                                locators,
                            )?;
                            insert_selector(&mut fixed_selectors, resolved)?;
                        }
                    }
                    (
                        None,
                        None,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Default::default(),
                    )
                }
                PolicyAnalysis::Taint { spec } | PolicyAnalysis::Flow { spec } => {
                    // Flow and taint decode into one typed model, so one
                    // composition path serves both. The only difference is the
                    // JSON-pointer segments each kind publishes for its entry
                    // sets, which keeps a flow policy's selector paths and
                    // dependency origins free of taint vocabulary.
                    let segments = definition.analysis.set_segments();
                    self.build_local_taint_inputs(
                        parsed,
                        &definition,
                        spec,
                        segments,
                        &mut fixed_selectors,
                        &mut dependency_selectors,
                        &mut candidate_dependencies,
                        &mut retained_bytes,
                        locators,
                        imports,
                    )?;
                    self.build_catalog_taint_inputs(
                        spec,
                        &mut fixed_selectors,
                        &mut dependency_selectors,
                        &mut candidate_dependencies,
                        &mut retained_bytes,
                        locators,
                    )?;
                    let secondary_spec = spec
                        .without_flow
                        .as_ref()
                        .map(|without| without.as_taint_spec(spec));
                    if let Some(secondary) = &secondary_spec {
                        self.build_local_taint_inputs(
                            parsed,
                            &definition,
                            secondary,
                            WITHOUT_FLOW_SET_SEGMENTS,
                            &mut fixed_selectors,
                            &mut dependency_selectors,
                            &mut candidate_dependencies,
                            &mut retained_bytes,
                            locators,
                            imports,
                        )?;
                    }
                    let uses = taint_match_uses(spec)?;
                    let match_inputs = self.build_match_inputs(
                        &uses,
                        &mut dependency_selectors,
                        &mut retained_bytes,
                        locators,
                    )?;
                    candidate_dependencies.extend(match_inputs.dependencies);
                    self.validate_candidate_endpoint_count(
                        &candidate_dependencies,
                        fixed_selectors.len(),
                    )?;
                    let mut composed = compose_taint_policy(
                        &definition.metadata.id,
                        spec,
                        segments,
                        &self.catalogs,
                        &candidate_dependencies,
                        &match_inputs.manifests,
                        self.composition_limits()?,
                        imports.deferred,
                    )?;
                    if let Some(secondary) = &secondary_spec {
                        let secondary_composed = compose_taint_policy(
                            &definition.metadata.id,
                            secondary,
                            WITHOUT_FLOW_SET_SEGMENTS,
                            &self.catalogs,
                            &candidate_dependencies,
                            &[],
                            self.composition_limits()?,
                            // B borrows A's sink binding during the Output solve.
                            // The composition helper's deferred flag permits
                            // this deliberately empty authored sink set.
                            true,
                        )?;
                        composed
                            .endpoint_dependencies
                            .extend(secondary_composed.endpoint_dependencies);
                        resolved_without_flow = Some(secondary_composed.spec);
                    }
                    imports
                        .attach_origins(&mut composed.spec, &mut composed.endpoint_dependencies)?;
                    let catalogs = composed.spec.catalogs.clone();
                    let dependencies = composed.endpoint_dependencies;
                    let manifests = composed.spec.match_manifests.clone();
                    (
                        Some(composed.spec),
                        None,
                        catalogs,
                        dependencies,
                        manifests,
                        composed.precedence,
                    )
                }
                PolicyAnalysis::Typestate { spec } => {
                    self.build_local_typestate_inputs(
                        parsed,
                        &definition,
                        spec,
                        &mut fixed_selectors,
                        &mut dependency_selectors,
                        &mut candidate_dependencies,
                        &mut retained_bytes,
                        locators,
                    )?;
                    let uses = typestate_match_uses(spec)?;
                    let match_inputs = self.build_match_inputs(
                        &uses,
                        &mut dependency_selectors,
                        &mut retained_bytes,
                        locators,
                    )?;
                    candidate_dependencies.extend(match_inputs.dependencies);
                    self.validate_candidate_endpoint_count(&candidate_dependencies, 0)?;
                    let composed = compose_typestate_policy(
                        &definition.metadata.id,
                        spec,
                        &self.catalogs,
                        &candidate_dependencies,
                        &match_inputs.manifests,
                        self.composition_limits()?,
                    )?;
                    let dependencies = composed.spec.endpoint_dependencies.clone();
                    let manifests = composed.spec.match_manifests.clone();
                    (
                        None,
                        Some(composed.spec),
                        Vec::new(),
                        dependencies,
                        manifests,
                        composed.precedence,
                    )
                }
            };

        for dependency in &dependencies {
            let selector = dependency_selectors
                .remove(dependency.selector_path())
                .ok_or_else(|| PolicyRegistryError::MissingDependencySelector {
                    path: dependency.selector_path().clone(),
                })?;
            if !dependency
                .selector_schemas()
                .same_effective_versions(&ResolvedEndpointSelectorSchemas::from_selector(&selector))
                || dependency.selector_path() != &selector.path
            {
                return Err(PolicyRegistryError::DependencySelectorMismatch {
                    path: dependency.selector_path().clone(),
                });
            }
            insert_selector(&mut fixed_selectors, selector)?;
        }
        // An unavailable sink must not disable its siblings. If there are no
        // runnable sink entries at all, retain the existing not_run contract.
        if let (Some(spec), Some(_analyzer)) = (&resolved_taint, locators.analyzer()) {
            let mut first_error = None;
            let mut runnable = false;
            let sink_locators = locators.non_endpoint();
            for sink in &spec.sinks {
                let selector = fixed_selectors
                    .get(&sink.definition.selector_path)
                    .expect("composed sink has a selector");
                let (_, query) = selector.as_query().expect("endpoint is an RQL query");
                let mut query = query.clone();
                match super::locator::resolve_query_locators(
                    &mut query,
                    &mut Vec::new(),
                    sink_locators,
                ) {
                    Ok(()) => runnable = true,
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
            }
            if !runnable && let Some(error) = first_error {
                return Err(error.into());
            }
        }
        if let Some(spec) = &resolved_taint {
            for sanitizer in &spec.sanitizers {
                let selector = fixed_selectors
                    .get(&sanitizer.selector_path)
                    .expect("a composed sanitizer has a resolved selector");
                let (_, query) = selector.as_query().expect("sanitizers select RQL calls");
                validate_sanitizer_query_arity(query, &sanitizer.definition.kind).map_err(
                    |message| PolicyRegistryError::SelectorLoad {
                        message: format!("sanitizer {:?}: {message}", sanitizer.identity),
                    },
                )?;
            }
        }
        let resolved_selectors: Vec<ResolvedPolicySelector> =
            fixed_selectors.into_values().collect();
        let auxiliary_slots = if let Some(spec) = resolved_taint.as_ref() {
            spec.sanitizers
                .len()
                .checked_add(spec.transforms.len())
                .and_then(|count| count.checked_add(spec.external_models.len()))
                .and_then(|count| count.checked_add(spec.store_writes.len()))
                .and_then(|count| count.checked_add(spec.store_reads.len()))
                .ok_or(PolicyRegistryError::EndpointCountOverflow)?
        } else {
            0
        };
        let endpoint_slots = dependencies
            .len()
            .checked_add(auxiliary_slots)
            .ok_or(PolicyRegistryError::EndpointCountOverflow)?;
        let (match_guards, match_guard_load_notes) = if let PolicyAnalysis::Match { spec } =
            &definition.analysis
        {
            if spec.guards.barriers.is_empty() {
                (Vec::new(), Vec::new())
            } else {
                let relation_id = resolved_selectors
                    .iter()
                    .find(|selector| selector.path.as_str() == "/analysis/selector")
                    .and_then(|selector| selector.as_query())
                    .and_then(|(_, query)| query.selected_guard_relation_id());
                let vocabulary = relation_id.and_then(|id| self.guard_vocabularies.get(id));
                let mut guards = Vec::with_capacity(spec.guards.barriers.len());
                let mut notes = Vec::new();
                for guard in &spec.guards.barriers {
                    let selector_path =
                        selector_path(crate::definition::guard_barrier_selector_path(
                            TAINT_SET_SEGMENTS.guard_barriers,
                            &guard.id,
                        ))?;
                    let resolved = crate::resolved::ResolvedTaintGuardBarrier {
                        definition: guard.clone(),
                        selector_path,
                    };
                    let tokens = match vocabulary {
                        None => {
                            notes.push(crate::resolved::MatchGuardLoadNote {
                                guard_id: guard.id.clone(),
                                relation_id,
                                message: format!(
                                    "guard `{}` on match relation `{}` has no registered removal vocabulary; guard will produce no kill",
                                    guard.id.as_str(),
                                    relation_id.unwrap_or("<none>")
                                ),
                            });
                            Vec::new()
                        }
                        Some(vocab) => {
                            let mut resolved_tokens = Vec::new();
                            let known_names = vocab.names().join(", ");
                            for label in &guard.removes {
                                if let Some(token) = vocab.resolve(label.as_str()) {
                                    resolved_tokens.push(token);
                                } else {
                                    notes.push(crate::resolved::MatchGuardLoadNote {
                                        guard_id: guard.id.clone(),
                                        relation_id,
                                        message: format!(
                                            "guard `{}` references unknown removal kind `{}` for relation `{}` (known: [{}]); ignoring unknown kind",
                                            guard.id.as_str(),
                                            label.as_str(),
                                            vocab.producer_id(),
                                            known_names
                                        ),
                                    });
                                }
                            }
                            resolved_tokens
                        }
                    };
                    guards.push(crate::resolved::ResolvedMatchGuardBarrier {
                        definition: resolved,
                        tokens: tokens.into_boxed_slice(),
                    });
                }
                (guards, notes)
            }
        } else {
            (Vec::new(), Vec::new())
        };
        let loaded = LoadedPolicy::try_new(
            definition,
            parsed.identity().clone(),
            source_bytes,
            parsed.schema_resolution(),
            resolved_selectors,
            catalogs,
            dependencies,
            manifests,
            imports.dependencies.clone(),
            precedence,
            resolved_taint,
            resolved_without_flow,
            resolved_typestate,
        )?
        .with_match_guards(match_guards, match_guard_load_notes);
        Ok(PolicyBuild {
            loaded,
            retained_bytes,
            endpoint_slots,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_local_taint_inputs(
        &self,
        parsed: &ParsedRqlpDocument,
        definition: &PolicyDefinition,
        spec: &TaintPolicySpec,
        segments: TaintSetSegments,
        fixed_selectors: &mut BTreeMap<PolicySelectorPath, ResolvedPolicySelector>,
        dependency_selectors: &mut BTreeMap<PolicySelectorPath, ResolvedPolicySelector>,
        dependencies: &mut Vec<ResolvedEndpointDependency>,
        retained_bytes: &mut i128,
        locators: LocatorResolution<'_>,
        imports: &EndpointSetClosure,
    ) -> Result<(), PolicyRegistryError> {
        for source in &spec.sources.entries {
            let base = format!(
                "/analysis/{}/entries/{}",
                segments.sources,
                json_pointer_segment(source.id.as_str())
            );
            let path = selector_path(format!("{base}/selector"))?;
            let selector = self.resolve_imported_selector(
                parsed,
                path,
                &source.selector,
                retained_bytes,
                locators,
                imports,
            )?;
            let identity = ResolvedEndpointIdentity::Local {
                policy_id: definition.metadata.id.clone(),
                entry_id: source.id.clone(),
            };
            let dependency = ResolvedEndpointDependency::from_composed_model(
                identity,
                EndpointDefinitionSchemaResolution::PolicyDocument {
                    resolution: parsed.schema_resolution(),
                },
                &selector,
                ResolvedEndpointModel::new(
                    EndpointRole::Source,
                    source.display_name.clone(),
                    source.categories.clone(),
                    policy_port_to_endpoint_binding(&source.bind),
                    Some(EndpointTaintSemantics::Source {
                        labels: source.labels.clone(),
                        threat_model: source.threat_model,
                        evidence: source.evidence.clone(),
                    }),
                    Vec::new(),
                ),
                vec![EndpointOrigin::PolicyLocal {
                    path: dependency_path(base)?,
                }],
            )?;
            insert_selector(dependency_selectors, selector)?;
            dependencies.push(dependency);
        }
        for sink in &spec.sinks.entries {
            let base = format!(
                "/analysis/{}/entries/{}",
                segments.sinks,
                json_pointer_segment(sink.id.as_str())
            );
            let path = selector_path(format!("{base}/selector"))?;
            let selector = self.resolve_imported_selector(
                parsed,
                path,
                &sink.selector,
                retained_bytes,
                locators,
                imports,
            )?;
            let identity = ResolvedEndpointIdentity::Local {
                policy_id: definition.metadata.id.clone(),
                entry_id: sink.id.clone(),
            };
            let dependency = ResolvedEndpointDependency::from_composed_model(
                identity,
                EndpointDefinitionSchemaResolution::PolicyDocument {
                    resolution: parsed.schema_resolution(),
                },
                &selector,
                ResolvedEndpointModel::new(
                    EndpointRole::Sink,
                    sink.display_name.clone(),
                    sink.categories.clone(),
                    policy_port_to_endpoint_binding(&sink.dangerous_operand),
                    Some(EndpointTaintSemantics::Sink {
                        accepts: sink.accepts.clone(),
                        tags: sink.tags.clone(),
                        impacts: sink.impacts.clone(),
                    }),
                    Vec::new(),
                ),
                vec![EndpointOrigin::PolicyLocal {
                    path: dependency_path(base)?,
                }],
            )?;
            insert_selector(dependency_selectors, selector)?;
            dependencies.push(dependency);
        }
        // A parameter entry point (#2692) is a source-role endpoint: its
        // selector names procedure declarations and its binding names the
        // formal parameter tainted on entry. Minting a full endpoint
        // dependency here gives it the same identity, hashes, and report
        // model as any other source, so findings that originate at the
        // synthesized root project without a special case.
        for entry_point in &spec.entry_points.entries {
            let base = format!(
                "/analysis/{}/entries/{}",
                segments.entry_points,
                json_pointer_segment(entry_point.id.as_str())
            );
            let path = selector_path(format!("{base}/selector"))?;
            let selector = self.resolve_imported_selector(
                parsed,
                path,
                &entry_point.selector,
                retained_bytes,
                locators,
                imports,
            )?;
            let identity = ResolvedEndpointIdentity::Local {
                policy_id: definition.metadata.id.clone(),
                entry_id: entry_point.id.clone(),
            };
            let TaintEntryPointBinding::ParameterSource { parameter, labels } =
                &entry_point.binding
            else {
                // Execution roots have no source dependency to promote this
                // selector later; retain it as a fixed policy input directly.
                insert_selector(fixed_selectors, selector)?;
                continue;
            };
            let dependency = ResolvedEndpointDependency::from_composed_model(
                identity,
                EndpointDefinitionSchemaResolution::PolicyDocument {
                    resolution: parsed.schema_resolution(),
                },
                &selector,
                ResolvedEndpointModel::new(
                    EndpointRole::Source,
                    entry_point.id.as_str().to_owned(),
                    Vec::new(),
                    policy_port_to_endpoint_binding(parameter),
                    Some(EndpointTaintSemantics::Source {
                        labels: labels.clone(),
                        threat_model: None,
                        evidence: None,
                    }),
                    Vec::new(),
                ),
                vec![EndpointOrigin::PolicyLocal {
                    path: dependency_path(base)?,
                }],
            )?;
            insert_selector(dependency_selectors, selector)?;
            dependencies.push(dependency);
        }
        for guard in &spec.guards.barriers {
            for (path, authored) in guard.selectors(segments) {
                let resolved = self.resolve_imported_selector(
                    parsed,
                    selector_path(path)?,
                    authored,
                    retained_bytes,
                    locators,
                    imports,
                )?;
                insert_selector(fixed_selectors, resolved)?;
            }
        }
        for entry in &spec.sanitizers.entries {
            let base = format!(
                "/analysis/{}/entries/{}/selector",
                segments.sanitizers,
                json_pointer_segment(entry.id.as_str())
            );
            for (index, authored) in entry.kind.requirement_selectors() {
                let path = selector_path(sanitizer_requirement_selector_path(&base, index))?;
                let resolved = self.resolve_imported_selector(
                    parsed,
                    path,
                    authored,
                    retained_bytes,
                    locators,
                    imports,
                )?;
                insert_selector(fixed_selectors, resolved)?;
            }
        }
        let entries = spec
            .sanitizers
            .entries
            .iter()
            .map(|entry| (segments.sanitizers, &entry.id, &entry.selector))
            .chain(
                spec.transforms
                    .entries
                    .iter()
                    .map(|entry| (segments.transforms, &entry.id, &entry.selector)),
            )
            .chain(
                spec.external_models
                    .entries
                    .iter()
                    .map(|entry| (segments.external_models, &entry.id, &entry.selector)),
            )
            .chain(
                spec.store_writes
                    .iter()
                    .map(|entry| (segments.stores, &entry.id, &entry.selector)),
            )
            .chain(
                spec.store_reads
                    .iter()
                    .map(|entry| (segments.stores, &entry.id, &entry.selector)),
            );
        for (kind, id, authored) in entries {
            let path = selector_path(format!(
                "/analysis/{kind}/entries/{}/selector",
                json_pointer_segment(id.as_str())
            ))?;
            let selector = self.resolve_imported_selector(
                parsed,
                path,
                authored,
                retained_bytes,
                locators,
                imports,
            )?;
            insert_selector(fixed_selectors, selector)?;
        }
        Ok(())
    }

    fn build_catalog_taint_inputs(
        &self,
        spec: &TaintPolicySpec,
        fixed_selectors: &mut BTreeMap<PolicySelectorPath, ResolvedPolicySelector>,
        dependency_selectors: &mut BTreeMap<PolicySelectorPath, ResolvedPolicySelector>,
        dependencies: &mut Vec<ResolvedEndpointDependency>,
        retained_bytes: &mut i128,
        locators: LocatorResolution<'_>,
    ) -> Result<(), PolicyRegistryError> {
        // Catalog storage is independently bounded, but each loaded policy
        // clones the selected typed definitions and queries. Charge one full
        // canonical catalog projection per referenced identity per policy as
        // a conservative bound over every retained selector source and model.
        let mut charged_catalogs = HashSet::new();
        let mut catalog_dependencies = BTreeMap::new();
        for reference in spec
            .sources
            .include_sets
            .iter()
            .chain(&spec.sinks.include_sets)
            .chain(&spec.sanitizers.include_sets)
            .chain(&spec.entry_points.include_sets)
            .chain(&spec.transforms.include_sets)
            .chain(&spec.external_models.include_sets)
        {
            for catalog in self.catalogs.select(reference)? {
                let identity = resolved_catalog_identity(catalog)?;
                if charged_catalogs.insert(identity) {
                    self.charge_local(retained_bytes, catalog.canonical_json().len())?;
                }
            }
        }
        for reference in &spec.sources.include_sets {
            for catalog in self.catalogs.select(reference)? {
                for source in catalog
                    .definition()
                    .sources
                    .iter()
                    .filter(|entry| reference.includes_categories(&entry.categories))
                {
                    let (identity, selector) = catalog_selector(catalog, &source.id, locators)?;
                    let dependency = ResolvedEndpointDependency::from_composed_model(
                        ResolvedEndpointIdentity::Catalog {
                            catalog: identity.clone(),
                            entry_id: source.id.clone(),
                        },
                        EndpointDefinitionSchemaResolution::CatalogDocument {
                            schema_version: catalog.definition().schema_version,
                        },
                        &selector,
                        ResolvedEndpointModel::new(
                            EndpointRole::Source,
                            source.display_name.clone(),
                            source.categories.clone(),
                            policy_port_to_endpoint_binding(&source.bind),
                            Some(EndpointTaintSemantics::Source {
                                labels: source.labels.clone(),
                                threat_model: source.threat_model,
                                evidence: source.evidence.clone(),
                            }),
                            Vec::new(),
                        ),
                        vec![EndpointOrigin::Catalog { catalog: identity }],
                    )?;
                    insert_selector(dependency_selectors, selector)?;
                    merge_endpoint_dependency(&mut catalog_dependencies, dependency)?;
                }
            }
        }
        for reference in &spec.sinks.include_sets {
            for catalog in self.catalogs.select(reference)? {
                for sink in catalog
                    .definition()
                    .sinks
                    .iter()
                    .filter(|entry| reference.includes_categories(&entry.categories))
                {
                    let (identity, selector) = catalog_selector(catalog, &sink.id, locators)?;
                    let dependency = ResolvedEndpointDependency::from_composed_model(
                        ResolvedEndpointIdentity::Catalog {
                            catalog: identity.clone(),
                            entry_id: sink.id.clone(),
                        },
                        EndpointDefinitionSchemaResolution::CatalogDocument {
                            schema_version: catalog.definition().schema_version,
                        },
                        &selector,
                        ResolvedEndpointModel::new(
                            EndpointRole::Sink,
                            sink.display_name.clone(),
                            sink.categories.clone(),
                            policy_port_to_endpoint_binding(&sink.dangerous_operand),
                            Some(EndpointTaintSemantics::Sink {
                                accepts: sink.accepts.clone(),
                                tags: sink.tags.clone(),
                                impacts: sink.impacts.clone(),
                            }),
                            Vec::new(),
                        ),
                        vec![EndpointOrigin::Catalog { catalog: identity }],
                    )?;
                    insert_selector(dependency_selectors, selector)?;
                    merge_endpoint_dependency(&mut catalog_dependencies, dependency)?;
                }
            }
        }
        dependencies.extend(catalog_dependencies.into_values());
        for reference in &spec.sanitizers.include_sets {
            for catalog in self.catalogs.select(reference)? {
                let identity = resolved_catalog_identity(catalog)?;
                for entry in catalog
                    .definition()
                    .sanitizers
                    .iter()
                    .filter(|entry| reference.includes_categories(&entry.categories))
                {
                    let base = format!(
                        "/dependencies/catalogs/{}@{}/{}/selector",
                        json_pointer_segment(identity.name.as_str()),
                        identity.version,
                        json_pointer_segment(entry.id.as_str())
                    );
                    for (index, authored) in entry.kind.requirement_selectors() {
                        let path =
                            selector_path(sanitizer_requirement_selector_path(&base, index))?;
                        let resolved = inline_selector(
                            path,
                            authored,
                            SelectorOrigin::Catalog {
                                catalog: identity.clone(),
                            },
                            locators,
                        )?;
                        insert_selector(fixed_selectors, resolved)?;
                    }
                }
            }
        }
        self.resolve_catalog_auxiliary_selectors(
            &spec.sanitizers.include_sets,
            |catalog| {
                catalog
                    .definition()
                    .sanitizers
                    .iter()
                    .map(|entry| (&entry.id, &entry.selector, entry.categories.as_slice()))
                    .collect()
            },
            fixed_selectors,
            locators,
        )?;
        self.resolve_catalog_auxiliary_selectors(
            &spec.transforms.include_sets,
            |catalog| {
                catalog
                    .definition()
                    .transforms
                    .iter()
                    .map(|entry| (&entry.id, &entry.selector, entry.categories.as_slice()))
                    .collect()
            },
            fixed_selectors,
            locators,
        )?;
        self.resolve_catalog_auxiliary_selectors(
            &spec.external_models.include_sets,
            |catalog| {
                catalog
                    .definition()
                    .external_models
                    .iter()
                    .map(|entry| (&entry.id, &entry.selector, entry.categories.as_slice()))
                    .collect()
            },
            fixed_selectors,
            locators,
        )?;
        Ok(())
    }

    fn resolve_catalog_auxiliary_selectors(
        &self,
        references: &[CatalogRef],
        entries: impl for<'a> Fn(
            &'a RegisteredTaintCatalog,
        )
            -> Vec<(&'a TaintEntryId, &'a PolicySelector, &'a [PolicyCategoryId])>,
        selectors: &mut BTreeMap<PolicySelectorPath, ResolvedPolicySelector>,
        locators: LocatorResolution<'_>,
    ) -> Result<(), PolicyRegistryError> {
        for reference in references {
            for catalog in self.catalogs.select(reference)? {
                let identity = resolved_catalog_identity(catalog)?;
                for (id, authored, _) in entries(catalog)
                    .into_iter()
                    .filter(|(_, _, categories)| reference.includes_categories(categories))
                {
                    let path = selector_path(format!(
                        "/dependencies/catalogs/{}@{}/{}/selector",
                        json_pointer_segment(identity.name.as_str()),
                        identity.version,
                        json_pointer_segment(id.as_str())
                    ))?;
                    let selector = inline_selector(
                        path,
                        authored,
                        SelectorOrigin::Catalog {
                            catalog: identity.clone(),
                        },
                        locators,
                    )?;
                    insert_selector(selectors, selector)?;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_local_typestate_inputs(
        &self,
        parsed: &ParsedRqlpDocument,
        definition: &PolicyDefinition,
        spec: &TypestatePolicySpec,
        fixed_selectors: &mut BTreeMap<PolicySelectorPath, ResolvedPolicySelector>,
        dependency_selectors: &mut BTreeMap<PolicySelectorPath, ResolvedPolicySelector>,
        dependencies: &mut Vec<ResolvedEndpointDependency>,
        retained_bytes: &mut i128,
        locators: LocatorResolution<'_>,
    ) -> Result<(), PolicyRegistryError> {
        for subject in &spec.subjects.entries {
            let base = format!(
                "/analysis/subjects/entries/{}",
                json_pointer_segment(subject.id.as_str())
            );
            let path = selector_path(format!("{base}/selector"))?;
            let selector =
                self.resolve_selector(parsed, path, &subject.selector, retained_bytes, locators)?;
            let dependency = ResolvedEndpointDependency::from_composed_model(
                ResolvedEndpointIdentity::Local {
                    policy_id: definition.metadata.id.clone(),
                    entry_id: subject.id.clone(),
                },
                EndpointDefinitionSchemaResolution::PolicyDocument {
                    resolution: parsed.schema_resolution(),
                },
                &selector,
                ResolvedEndpointModel::new(
                    EndpointRole::Source,
                    subject.id.as_str().to_string(),
                    Vec::new(),
                    seed_to_endpoint_binding(&subject.subject),
                    None,
                    Vec::new(),
                ),
                vec![EndpointOrigin::PolicyLocal {
                    path: dependency_path(base)?,
                }],
            )?;
            insert_selector(dependency_selectors, selector)?;
            dependencies.push(dependency);
        }
        for transfer in &spec.automaton.transfers {
            let path = selector_path(typestate_transfer_selector_path(&transfer.id))?;
            let selector =
                self.resolve_selector(parsed, path, &transfer.selector, retained_bytes, locators)?;
            insert_selector(fixed_selectors, selector)?;
        }
        for event in &spec.automaton.events {
            if let TypestateEventTrigger::Calls { selector, .. } = &event.trigger {
                let path = selector_path(typestate_event_selector_path(&event.id))?;
                let selector =
                    self.resolve_selector(parsed, path, selector, retained_bytes, locators)?;
                insert_selector(fixed_selectors, selector)?;
            }
        }
        Ok(())
    }

    fn build_match_inputs(
        &self,
        uses: &[MatchUse],
        dependency_selectors: &mut BTreeMap<PolicySelectorPath, ResolvedPolicySelector>,
        retained_bytes: &mut i128,
        locators: LocatorResolution<'_>,
    ) -> Result<MatchBuild, PolicyRegistryError> {
        let directory_count = uses
            .iter()
            .filter(|usage| matches!(usage.set, MatchEndpointSetRef::Directory { .. }))
            .count();
        if directory_count > self.limits.max_match_directories_per_policy {
            return Err(PolicyRegistryError::MatchDirectoryLimitExceeded {
                found: directory_count,
                maximum: self.limits.max_match_directories_per_policy,
            });
        }
        if directory_count > 0 && self.workspace_root.is_none() {
            return Err(PolicyRegistryError::WorkspaceAccessUnavailable);
        }

        let mut directories: BTreeMap<DirectoryCacheKey, DirectoryClosure> = BTreeMap::new();
        let mut candidate_count = 0_usize;
        for usage in uses {
            let MatchEndpointSetRef::Directory { reference } = &usage.set else {
                continue;
            };
            let key = DirectoryCacheKey {
                path: reference.path.clone(),
                scope: reference.scope,
            };
            if directories.contains_key(&key) {
                continue;
            }
            let closure = self.load_directory_closure(&key, usage, retained_bytes, locators)?;
            candidate_count = candidate_count
                .checked_add(closure.endpoints.len())
                .ok_or(PolicyRegistryError::EndpointCountOverflow)?;
            if candidate_count > self.limits.max_match_directory_candidates {
                return Err(PolicyRegistryError::MatchDirectoryCandidateLimitExceeded {
                    found: candidate_count,
                    maximum: self.limits.max_match_directory_candidates,
                });
            }
            directories.insert(key, closure);
        }

        let mut dependencies = BTreeMap::new();
        let mut manifests = Vec::new();
        let mut charged_directory_sources = HashSet::new();
        for usage in uses {
            let MatchEndpointSetRef::Directory { reference } = &usage.set else {
                continue;
            };
            let key = DirectoryCacheKey {
                path: reference.path.clone(),
                scope: reference.scope,
            };
            let closure = directories
                .get(&key)
                .expect("each explicit directory was loaded before selection");
            let mut selected = Vec::new();
            for entry in &closure.endpoints {
                let endpoint = &entry.loaded;
                if endpoint.definition().role != usage.role
                    || !reference
                        .categories
                        .matches_categories(&endpoint.definition().categories)
                {
                    continue;
                }
                let charge_key = (endpoint.source().clone(), endpoint.source_hash());
                if charged_directory_sources.insert(charge_key) {
                    self.charge_local(retained_bytes, entry.retained_bytes)?;
                }
                let selector = rekey_endpoint_selector(endpoint)?;
                let dependency = dependency_from_loaded_endpoint(
                    endpoint,
                    &selector,
                    EndpointOrigin::MatchDirectory {
                        path: usage.path.clone(),
                        source: endpoint.source().clone(),
                    },
                )?;
                selected.push(ResolvedEndpointManifestEntry::from(&dependency));
                insert_selector(dependency_selectors, selector)?;
                merge_endpoint_dependency(&mut dependencies, dependency)?;
            }
            let manifest = ResolvedMatchDirectoryManifest::try_new(
                usage.path.clone(),
                reference.path.clone(),
                reference.scope,
                Some(usage.role),
                reference.categories.clone(),
                selected,
            )
            .map_err(LoadedModelError::from)?;
            if let Some(expected) = reference.manifest_sha256
                && expected != manifest.semantic_hash()
            {
                return Err(PolicyRegistryError::MatchDirectoryManifestMismatch {
                    directory: reference.path.clone(),
                    expected,
                    actual: manifest.semantic_hash(),
                });
            }
            manifests.push(manifest);
        }

        let mut charged_registered = HashSet::new();
        for usage in uses {
            let MatchEndpointSetRef::Exact { endpoint_ids } = &usage.set else {
                continue;
            };
            for endpoint_id in endpoint_ids {
                if let Some(registered) = self.endpoints.get(endpoint_id) {
                    if charged_registered.insert(endpoint_id.clone()) {
                        self.charge_local(
                            retained_bytes,
                            registered.retained_source_and_selector_bytes,
                        )?;
                    }
                    let selector = rekey_endpoint_selector(&registered.loaded)?;
                    let dependency = dependency_from_loaded_endpoint(
                        &registered.loaded,
                        &selector,
                        EndpointOrigin::ExactMatch {
                            path: usage.path.clone(),
                            source: registered.loaded.source().clone(),
                        },
                    )?;
                    insert_selector(dependency_selectors, selector)?;
                    merge_endpoint_dependency(&mut dependencies, dependency)?;
                }
                for closure in directories.values() {
                    for entry in &closure.endpoints {
                        let endpoint = &entry.loaded;
                        if endpoint.definition().id != *endpoint_id {
                            continue;
                        }
                        let charge_key = (endpoint.source().clone(), endpoint.source_hash());
                        if charged_directory_sources.insert(charge_key) {
                            self.charge_local(retained_bytes, entry.retained_bytes)?;
                        }
                        let selector = rekey_endpoint_selector(endpoint)?;
                        let dependency = dependency_from_loaded_endpoint(
                            endpoint,
                            &selector,
                            EndpointOrigin::ExactMatch {
                                path: usage.path.clone(),
                                source: endpoint.source().clone(),
                            },
                        )?;
                        insert_selector(dependency_selectors, selector)?;
                        merge_endpoint_dependency(&mut dependencies, dependency)?;
                    }
                }
            }
        }
        Ok(MatchBuild {
            dependencies: dependencies.into_values().collect(),
            manifests,
        })
    }

    fn load_directory_closure(
        &self,
        key: &DirectoryCacheKey,
        first_usage: &MatchUse,
        retained_bytes: &mut i128,
        locators: LocatorResolution<'_>,
    ) -> Result<DirectoryClosure, PolicyRegistryError> {
        let root = self
            .workspace_root
            .as_ref()
            .ok_or(PolicyRegistryError::WorkspaceAccessUnavailable)?;
        let available = self.available_local_bytes(*retained_bytes)?;
        let limits = MatchDirectoryLimits::default()
            .with_max_depth(self.limits.max_match_directory_depth)?
            .with_max_candidates(self.limits.max_match_directory_candidates)?
            .with_max_entries(self.limits.max_match_directory_entries)?
            .with_max_source_bytes(available)?;
        let directory = enumerate_endpoint_directory(root, &key.path, key.scope, limits)?;
        let mut endpoints = Vec::with_capacity(directory.entries().len());
        let mut validation_dependencies = Vec::with_capacity(directory.entries().len());
        let mut transient_bytes = 0_usize;
        let available = self.available_local_bytes(*retained_bytes)?;
        for source in directory.into_entries() {
            let (_, document, parsed) = source.into_parts();
            let closure =
                load_endpoint_closure(Some(root), parsed, document.source().as_bytes(), locators)?;
            let (endpoint, _, retained) = closure.into_parts();
            transient_bytes = transient_bytes
                .checked_add(retained)
                .ok_or(PolicyRegistryError::RetainedByteCountOverflow)?;
            if transient_bytes > available {
                return Err(PolicyRegistryError::RetainedByteLimitExceeded {
                    attempted: usize::try_from(
                        self.retained_source_and_selector_bytes as i128
                            + *retained_bytes
                            + transient_bytes as i128,
                    )
                    .unwrap_or(usize::MAX),
                    maximum: self.limits.max_retained_source_and_selector_bytes,
                });
            }
            let selector = rekey_endpoint_selector(&endpoint)?;
            validation_dependencies.push(dependency_from_loaded_endpoint(
                &endpoint,
                &selector,
                EndpointOrigin::MatchDirectory {
                    path: first_usage.path.clone(),
                    source: endpoint.source().clone(),
                },
            )?);
            endpoints.push(DirectoryEndpoint {
                loaded: endpoint,
                retained_bytes: retained,
            });
        }
        validate_scanned_endpoint_collection(&validation_dependencies, self.composition_limits()?)?;
        endpoints.sort_by(|left, right| {
            left.loaded
                .definition()
                .id
                .cmp(&right.loaded.definition().id)
        });
        Ok(DirectoryClosure { endpoints })
    }

    fn resolve_selector(
        &self,
        parsed: &ParsedRqlpDocument,
        path: PolicySelectorPath,
        authored: &PolicySelector,
        retained_bytes: &mut i128,
        locators: LocatorResolution<'_>,
    ) -> Result<ResolvedPolicySelector, PolicyRegistryError> {
        // `authored` comes from the definition whose locators `build_policy`
        // already bound. The parsed document is never bound.
        let pre_binding = local_endpoint_selector(parsed, &path)
            .and_then(inline_selector_query)
            .cloned();
        let loaded = resolve_parsed_selector(
            self.workspace_root.as_ref(),
            parsed,
            path,
            authored,
            pre_binding,
            locators,
        )?;
        if let Some(reference) = loaded.referenced.as_ref() {
            self.charge_local(retained_bytes, reference.document().source().len())?;
        }
        Ok(loaded.selector)
    }

    fn composition_limits(&self) -> Result<CompositionLimits, PolicyRegistryError> {
        Ok(CompositionLimits::default()
            .with_max_endpoints_per_role(self.limits.max_endpoints)?
            .with_max_predicate_endpoints(self.limits.max_endpoints)?)
    }

    fn validate_candidate_endpoint_count(
        &self,
        dependencies: &[ResolvedEndpointDependency],
        auxiliary_slots: usize,
    ) -> Result<(), PolicyRegistryError> {
        let attempted = dependencies
            .len()
            .checked_add(auxiliary_slots)
            .ok_or(PolicyRegistryError::EndpointCountOverflow)?;
        if attempted > self.limits.max_endpoints {
            return Err(PolicyRegistryError::EndpointLimitExceeded {
                attempted,
                maximum: self.limits.max_endpoints,
            });
        }
        Ok(())
    }

    fn available_local_bytes(&self, local: i128) -> Result<usize, PolicyRegistryError> {
        let already = self.checked_retained_delta(local)?;
        Ok(self
            .limits
            .max_retained_source_and_selector_bytes
            .checked_sub(already)
            .expect("checked retained total is within its limit"))
    }

    fn ensure_local_retained_bytes(&self, local: i128) -> Result<(), PolicyRegistryError> {
        let _ = self.available_local_bytes(local)?;
        Ok(())
    }

    fn charge_local(&self, local: &mut i128, additional: usize) -> Result<(), PolicyRegistryError> {
        let attempted_local = local
            .checked_add(additional as i128)
            .ok_or(PolicyRegistryError::RetainedByteCountOverflow)?;
        self.ensure_local_retained_bytes(attempted_local)?;
        *local = attempted_local;
        Ok(())
    }
}

struct PolicyBuild {
    loaded: LoadedPolicy,
    retained_bytes: i128,
    endpoint_slots: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DirectoryCacheKey {
    path: WorkspaceRelativePath,
    scope: DirectoryScope,
}

impl PartialOrd for DirectoryCacheKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DirectoryCacheKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.path
            .cmp(&other.path)
            .then_with(|| directory_scope_rank(self.scope).cmp(&directory_scope_rank(other.scope)))
    }
}

struct DirectoryClosure {
    endpoints: Vec<DirectoryEndpoint>,
}

struct DirectoryEndpoint {
    loaded: LoadedEndpoint,
    retained_bytes: usize,
}

struct MatchBuild {
    dependencies: Vec<ResolvedEndpointDependency>,
    manifests: Vec<ResolvedMatchDirectoryManifest>,
}

#[derive(Clone)]
struct MatchUse {
    set: MatchEndpointSetRef,
    role: EndpointRole,
    path: PolicyDependencyPath,
}

fn taint_match_uses(spec: &TaintPolicySpec) -> Result<Vec<MatchUse>, PolicyRegistryError> {
    let mut uses = Vec::new();
    extend_set_uses(
        &mut uses,
        &spec.sources.include_matches,
        EndpointRole::Source,
        "/analysis/sources/include-matches",
    )?;
    extend_set_uses(
        &mut uses,
        &spec.sinks.include_matches,
        EndpointRole::Sink,
        "/analysis/sinks/include-matches",
    )?;
    Ok(uses)
}

fn typestate_match_uses(spec: &TypestatePolicySpec) -> Result<Vec<MatchUse>, PolicyRegistryError> {
    let mut uses = Vec::new();
    extend_set_uses(
        &mut uses,
        &spec.subjects.include_matches,
        EndpointRole::Source,
        "/analysis/subjects/include-matches",
    )?;
    for event in &spec.automaton.events {
        if let TypestateEventTrigger::MatchEndpoints { set, role, .. } = &event.trigger {
            uses.push(MatchUse {
                set: set.clone(),
                role: *role,
                path: dependency_path(format!(
                    "/analysis/automaton/events/{}/matches",
                    json_pointer_segment(event.id.as_str())
                ))?,
            });
        }
    }
    for expectation in &spec.automaton.terminal_expectations {
        if let TypestateTerminalTrigger::MatchEndpoints { set, role, .. } = &expectation.trigger {
            uses.push(MatchUse {
                set: set.clone(),
                role: *role,
                path: dependency_path(format!(
                    "/analysis/automaton/terminal-expectations/{}/on",
                    json_pointer_segment(expectation.id.as_str())
                ))?,
            });
        }
    }
    Ok(uses)
}

fn extend_set_uses(
    result: &mut Vec<MatchUse>,
    sets: &[MatchEndpointSetRef],
    role: EndpointRole,
    base: &str,
) -> Result<(), PolicyRegistryError> {
    for (index, set) in sets.iter().enumerate() {
        result.push(MatchUse {
            set: set.clone(),
            role,
            path: dependency_path(format!("{base}/{index}"))?,
        });
    }
    Ok(())
}

fn parse_policy_bytes(
    identity: PolicySourceIdentity,
    bytes: &[u8],
) -> Result<ParsedRqlpDocument, PolicyRegistryError> {
    if bytes.len() > MAX_RQLP_SOURCE_BYTES {
        return Err(PolicyRegistryError::SourceTooLarge {
            bytes: bytes.len(),
            maximum: MAX_RQLP_SOURCE_BYTES,
        });
    }
    let source = str::from_utf8(bytes).map_err(|error| PolicyRegistryError::InvalidUtf8 {
        source: identity.clone(),
        valid_up_to: error.valid_up_to(),
    })?;
    parse_rqlp_source(source, identity).map_err(Into::into)
}

/// The authored selector of the policy-local endpoint at `path`.
///
/// Only sources, sinks, parameter entry points and typestate subjects become
/// endpoint dependencies, so no other selector reaches an endpoint identity.
fn local_endpoint_selector<'a>(
    parsed: &'a ParsedRqlpDocument,
    path: &PolicySelectorPath,
) -> Option<&'a PolicySelector> {
    fn entry<'a, T>(
        entries: &'a [T],
        segment: &str,
        path: &PolicySelectorPath,
        parts: impl Fn(&'a T) -> (&'a TaintEntryId, &'a PolicySelector),
    ) -> Option<&'a PolicySelector> {
        let id = path
            .as_str()
            .strip_prefix("/analysis/")?
            .strip_prefix(segment)?
            .strip_prefix("/entries/")?
            .strip_suffix("/selector")?
            .replace("~1", "/")
            .replace("~0", "~");
        entries
            .iter()
            .map(parts)
            .find(|(entry_id, _)| entry_id.as_str() == id)
            .map(|(_, selector)| selector)
    }

    let RqlpDocument::Policy { definition } = parsed.document() else {
        return None;
    };
    match &definition.analysis {
        PolicyAnalysis::Taint { spec } | PolicyAnalysis::Flow { spec } => {
            let segments = definition.analysis.set_segments();
            let source = |source: &'a TaintSourceSpec| (&source.id, &source.selector);
            entry(&spec.sources.entries, segments.sources, path, source)
                .or_else(|| {
                    entry(&spec.sinks.entries, segments.sinks, path, |sink| {
                        (&sink.id, &sink.selector)
                    })
                })
                .or_else(|| {
                    entry(
                        &spec.entry_points.entries,
                        segments.entry_points,
                        path,
                        |entry_point| (&entry_point.id, &entry_point.selector),
                    )
                })
                .or_else(|| {
                    let without = spec.without_flow.as_ref()?;
                    entry(
                        &without.sources.entries,
                        WITHOUT_FLOW_SET_SEGMENTS.sources,
                        path,
                        source,
                    )
                })
        }
        PolicyAnalysis::Typestate { spec } => {
            entry(&spec.subjects.entries, "subjects", path, |subject| {
                (&subject.id, &subject.selector)
            })
        }
        PolicyAnalysis::Match { .. } | PolicyAnalysis::Assertion { .. } => None,
    }
}

fn inline_selector(
    path: PolicySelectorPath,
    authored: &PolicySelector,
    origin: SelectorOrigin,
    locators: LocatorResolution<'_>,
) -> Result<ResolvedPolicySelector, PolicyRegistryError> {
    let mut authored = authored.clone();
    let pre_binding_query = inline_selector_query(&authored).cloned();
    resolve_selector_locators(&mut authored, locators)?;
    let PolicySelector::Inline {
        schema,
        query,
        resolved_locators,
    } = authored
    else {
        return Err(PolicyRegistryError::CatalogFileSelector);
    };
    ResolvedPolicySelector::try_new_with_pre_binding(
        path,
        schema,
        query,
        pre_binding_query.expect("an inline selector has a query before binding"),
        origin,
        resolved_locators,
    )
    .map_err(Into::into)
}

fn catalog_selector(
    catalog: &RegisteredTaintCatalog,
    entry_id: &TaintEntryId,
    locators: LocatorResolution<'_>,
) -> Result<(ResolvedCatalogIdentity, ResolvedPolicySelector), PolicyRegistryError> {
    let identity = resolved_catalog_identity(catalog)?;
    let entry = catalog
        .definition()
        .sources
        .iter()
        .find(|entry| entry.id == *entry_id)
        .map(|entry| &entry.selector)
        .or_else(|| {
            catalog
                .definition()
                .sinks
                .iter()
                .find(|entry| entry.id == *entry_id)
                .map(|entry| &entry.selector)
        })
        .ok_or_else(|| PolicyRegistryError::CatalogEntryMissing {
            catalog: identity.clone(),
            entry_id: entry_id.clone(),
        })?;
    let path = selector_path(format!(
        "/dependencies/catalogs/{}@{}/{}/selector",
        json_pointer_segment(identity.name.as_str()),
        identity.version,
        json_pointer_segment(entry_id.as_str())
    ))?;
    let selector = inline_selector(
        path,
        entry,
        SelectorOrigin::Catalog {
            catalog: identity.clone(),
        },
        locators,
    )?;
    Ok((identity, selector))
}

fn resolved_catalog_identity(
    catalog: &RegisteredTaintCatalog,
) -> Result<ResolvedCatalogIdentity, PolicyRegistryError> {
    ResolvedCatalogIdentity::from_catalog(catalog).map_err(Into::into)
}

fn rekey_endpoint_selector(
    endpoint: &LoadedEndpoint,
) -> Result<ResolvedPolicySelector, PolicyRegistryError> {
    let path = selector_path(format!(
        "/dependencies/match-endpoints/{}/selector",
        json_pointer_segment(endpoint.definition().id.as_str())
    ))?;
    let (schema, query) = endpoint.resolved_selector().as_authored_query();
    let (_, pre_binding_query) = endpoint.resolved_selector().as_pre_binding_query();
    ResolvedPolicySelector::try_new_with_pre_binding(
        path,
        *schema,
        query.clone(),
        pre_binding_query.clone(),
        endpoint.resolved_selector().origin.clone(),
        endpoint.resolved_selector().resolved_locators.clone(),
    )
    .map_err(Into::into)
}

fn dependency_from_loaded_endpoint(
    endpoint: &LoadedEndpoint,
    selector: &ResolvedPolicySelector,
    origin: EndpointOrigin,
) -> Result<ResolvedEndpointDependency, PolicyRegistryError> {
    let supersedes = endpoint
        .definition()
        .supersedes
        .iter()
        .cloned()
        .map(|endpoint_id| ResolvedEndpointIdentity::MatchEndpoint { endpoint_id })
        .collect();
    ResolvedEndpointDependency::from_loaded_match_endpoint(
        endpoint,
        selector,
        supersedes,
        vec![origin],
    )
    .map_err(Into::into)
}

fn insert_selector(
    selectors: &mut BTreeMap<PolicySelectorPath, ResolvedPolicySelector>,
    selector: ResolvedPolicySelector,
) -> Result<(), PolicyRegistryError> {
    if let Some(existing) = selectors.get(&selector.path) {
        if existing.semantic_hash == selector.semantic_hash
            && crate::canonical_loaded::resolved_selector_to_json(existing)
                == crate::canonical_loaded::resolved_selector_to_json(&selector)
        {
            return Ok(());
        }
        return Err(PolicyRegistryError::SelectorPathCollision {
            path: selector.path,
        });
    }
    selectors.insert(selector.path.clone(), selector);
    Ok(())
}

fn merge_endpoint_dependency(
    dependencies: &mut BTreeMap<ResolvedEndpointIdentity, ResolvedEndpointDependency>,
    incoming: ResolvedEndpointDependency,
) -> Result<(), PolicyRegistryError> {
    let Some(existing) = dependencies.get_mut(incoming.identity()) else {
        dependencies.insert(incoming.identity().clone(), incoming);
        return Ok(());
    };
    if existing.semantic_hash() != incoming.semantic_hash()
        || existing.analysis_projection_hash() != incoming.analysis_projection_hash()
        || existing.definition_schema().version() != incoming.definition_schema().version()
        || existing.selector_path() != incoming.selector_path()
        || !existing
            .selector_schemas()
            .same_effective_versions(incoming.selector_schemas())
        || existing.model() != incoming.model()
    {
        return Err(PolicyRegistryError::EndpointIdentityCollision {
            identity: incoming.identity().clone(),
        });
    }
    existing.merge_origins(incoming.origins().to_vec());
    let maximum = CompositionLimits::default().max_origins_per_endpoint();
    if existing.origins().len() > maximum {
        return Err(PolicyRegistryError::EndpointOriginLimitExceeded {
            identity: existing.identity().clone(),
            found: existing.origins().len(),
            maximum,
        });
    }
    Ok(())
}

const fn directory_scope_rank(scope: DirectoryScope) -> u8 {
    match scope {
        DirectoryScope::Direct => 0,
        DirectoryScope::Recursive => 1,
    }
}

fn selector_path(path: impl AsRef<str>) -> Result<PolicySelectorPath, PolicyRegistryError> {
    checked_selector_path(path, |path| PolicySelectorPath::new(path))
}

fn dependency_path(path: impl AsRef<str>) -> Result<PolicyDependencyPath, PolicyRegistryError> {
    checked_selector_path(path, |path| PolicyDependencyPath::new(path))
}

fn checked_selector_path<T>(
    path: impl AsRef<str>,
    construct: impl FnOnce(&str) -> Result<T, PolicySelectorPathError>,
) -> Result<T, PolicyRegistryError> {
    construct(path.as_ref()).map_err(Into::into)
}

pub(super) fn validate_and_parse_policy_source(
    identity: PolicySourceIdentity,
    bytes: &[u8],
) -> Result<ParsedRqlpDocument, PolicyRegistryError> {
    validate_policy_source_identity(&identity)?;
    parse_policy_bytes(identity, bytes)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_registry_for_workspace(root: &Path) -> PolicyRegistry {
    PolicyRegistry::new_for_workspace(
        root.to_path_buf(),
        Arc::new(TaintCatalogRegistry::new_without_workspace(
            CatalogRegistryLimits::default(),
        )),
        PolicyRegistryLimits::default(),
    )
    .expect("workspace registry")
}

fn seed_to_endpoint_binding(binding: &TypestateSeedBinding) -> PolicyEndpointBinding {
    match binding {
        TypestateSeedBinding::MatchedValue => PolicyEndpointBinding::MatchedValue,
        TypestateSeedBinding::Receiver => PolicyEndpointBinding::Receiver,
        TypestateSeedBinding::ReturnValue => PolicyEndpointBinding::ReturnValue { path: None },
        TypestateSeedBinding::ResultIndex { index } => {
            PolicyEndpointBinding::ResultIndex { index: *index }
        }
        TypestateSeedBinding::ArgumentIndex { index } => {
            PolicyEndpointBinding::ArgumentIndex { index: *index }
        }
        TypestateSeedBinding::ArgumentName { name } => {
            PolicyEndpointBinding::ArgumentName { name: name.clone() }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDocumentKind {
    Policy,
    Endpoint,
}

impl fmt::Display for PolicyDocumentKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Policy => "policy",
            Self::Endpoint => "endpoint",
        })
    }
}

#[derive(Debug)]
pub enum PolicyRegistryError {
    Cancelled,
    EndpointSetImport {
        source: PolicySourceIdentity,
        error: Box<PolicySourceError>,
    },
    /// A declaration-selection import failed activation (#5931). `source` is
    /// the document the diagnostic range belongs to.
    DeclarationSelectionImport {
        source: PolicySourceIdentity,
        error: Box<PolicySourceError>,
    },
    WorkspaceRootMustBeAbsolute,
    WorkspaceAccessUnavailable,
    Workspace(Box<WorkspaceDocumentError>),
    InvalidSourceIdentity(PolicySourceIdentityError),
    SourceTooLarge {
        bytes: usize,
        maximum: usize,
    },
    InvalidUtf8 {
        source: PolicySourceIdentity,
        valid_up_to: usize,
    },
    Source(Box<PolicySourceError>),
    DocumentLoad {
        message: String,
    },
    EndpointClosure {
        message: String,
    },
    SelectorLoad {
        message: String,
    },
    Directory {
        message: String,
    },
    MatchDirectoryLimits {
        message: String,
    },
    Composition {
        message: String,
    },
    Model(Box<LoadedModelError>),
    SelectorPath(Box<PolicySelectorPathError>),
    Catalog(Box<super::catalog::CatalogRegistryError>),
    WrongDocumentKind {
        expected: PolicyDocumentKind,
    },
    DuplicatePolicyId {
        policy_id: PolicyId,
    },
    DuplicateEndpointId {
        endpoint_id: EndpointId,
    },
    PolicyLimitExceeded {
        attempted: usize,
        maximum: usize,
    },
    EndpointLimitExceeded {
        attempted: usize,
        maximum: usize,
    },
    MatchDirectoryLimitExceeded {
        found: usize,
        maximum: usize,
    },
    MatchDirectoryCandidateLimitExceeded {
        found: usize,
        maximum: usize,
    },
    RetainedByteLimitExceeded {
        attempted: usize,
        maximum: usize,
    },
    MatchDirectoryManifestMismatch {
        directory: WorkspaceRelativePath,
        expected: MatchSetManifestHash,
        actual: MatchSetManifestHash,
    },
    CatalogFileSelector,
    CatalogEntryMissing {
        catalog: ResolvedCatalogIdentity,
        entry_id: TaintEntryId,
    },
    SelectorPathCollision {
        path: PolicySelectorPath,
    },
    MissingDependencySelector {
        path: PolicySelectorPath,
    },
    DependencySelectorMismatch {
        path: PolicySelectorPath,
    },
    EndpointIdentityCollision {
        identity: ResolvedEndpointIdentity,
    },
    EndpointOriginLimitExceeded {
        identity: ResolvedEndpointIdentity,
        found: usize,
        maximum: usize,
    },
    PolicyCountOverflow,
    EndpointCountOverflow,
    RetainedByteCountOverflow,
}

impl fmt::Display for PolicyRegistryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("policy dependency loading was cancelled"),
            Self::EndpointSetImport { source, error } => {
                write!(formatter, "endpoint-set import in `{source}`: {error}")
            }
            Self::DeclarationSelectionImport { source, error } => write!(
                formatter,
                "declaration-selection import in `{source}` failed ({}): {error}",
                error.diagnostic.code
            ),
            Self::WorkspaceRootMustBeAbsolute => {
                formatter.write_str("policy workspace root must be absolute")
            }
            Self::WorkspaceAccessUnavailable => formatter
                .write_str("policy registry has no workspace authority for this path or reference"),
            Self::Workspace(error) => error.fmt(formatter),
            Self::InvalidSourceIdentity(error) => error.fmt(formatter),
            Self::SourceTooLarge { bytes, maximum } => write!(
                formatter,
                "RQLP source contains {bytes} bytes; maximum is {maximum}"
            ),
            Self::InvalidUtf8 {
                source,
                valid_up_to,
            } => write!(
                formatter,
                "RQLP source `{source}` is not UTF-8 at byte {valid_up_to}"
            ),
            Self::Source(error) => error.fmt(formatter),
            Self::DocumentLoad { message }
            | Self::EndpointClosure { message }
            | Self::SelectorLoad { message }
            | Self::Directory { message }
            | Self::MatchDirectoryLimits { message } => formatter.write_str(message),
            Self::Composition { message } => formatter.write_str(message),
            Self::Model(error) => error.fmt(formatter),
            Self::SelectorPath(error) => error.fmt(formatter),
            Self::Catalog(error) => error.fmt(formatter),
            Self::WrongDocumentKind { expected } => {
                write!(formatter, "registration requires a {expected} document")
            }
            Self::DuplicatePolicyId { policy_id } => {
                write!(formatter, "policy ID `{policy_id}` is already registered")
            }
            Self::DuplicateEndpointId { endpoint_id } => {
                write!(
                    formatter,
                    "endpoint ID `{endpoint_id}` is already registered"
                )
            }
            Self::PolicyLimitExceeded { attempted, maximum } => write!(
                formatter,
                "policy registry would contain {attempted} policies; maximum is {maximum}"
            ),
            Self::EndpointLimitExceeded { attempted, maximum } => write!(
                formatter,
                "policy registry would retain {attempted} endpoint values; maximum is {maximum}"
            ),
            Self::MatchDirectoryLimitExceeded { found, maximum } => write!(
                formatter,
                "policy contains {found} match-directory references; maximum is {maximum}"
            ),
            Self::MatchDirectoryCandidateLimitExceeded { found, maximum } => write!(
                formatter,
                "policy match directories contain {found} candidates; maximum is {maximum}"
            ),
            Self::RetainedByteLimitExceeded { attempted, maximum } => write!(
                formatter,
                "policy registry would retain {attempted} source/selector bytes; maximum is {maximum}"
            ),
            Self::MatchDirectoryManifestMismatch {
                directory,
                expected,
                actual,
            } => write!(
                formatter,
                "match-directory `{directory}` manifest pin {expected} does not match {actual}"
            ),
            Self::CatalogFileSelector => {
                formatter.write_str("catalog entries must use inline RQL selectors")
            }
            Self::CatalogEntryMissing { catalog, entry_id } => write!(
                formatter,
                "catalog {} version {} has no endpoint entry `{entry_id}`",
                catalog.name, catalog.version
            ),
            Self::SelectorPathCollision { path } => write!(
                formatter,
                "resolved selector path {path} has conflicting definitions"
            ),
            Self::MissingDependencySelector { path } => {
                write!(
                    formatter,
                    "resolved endpoint dependency is missing selector {path}"
                )
            }
            Self::DependencySelectorMismatch { path } => write!(
                formatter,
                "resolved endpoint dependency selector {path} disagrees with its dependency"
            ),
            Self::EndpointIdentityCollision { identity } => write!(
                formatter,
                "resolved endpoint identity {identity:?} has conflicting definitions"
            ),
            Self::EndpointOriginLimitExceeded {
                identity,
                found,
                maximum,
            } => write!(
                formatter,
                "resolved endpoint {identity:?} has {found} origins; maximum is {maximum}"
            ),
            Self::PolicyCountOverflow => formatter.write_str("policy count overflowed"),
            Self::EndpointCountOverflow => formatter.write_str("endpoint count overflowed"),
            Self::RetainedByteCountOverflow => {
                formatter.write_str("retained source/selector byte count overflowed")
            }
        }
    }
}

impl std::error::Error for PolicyRegistryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EndpointSetImport { error, .. }
            | Self::DeclarationSelectionImport { error, .. } => Some(error.as_ref()),
            Self::Workspace(error) => Some(error.as_ref()),
            Self::InvalidSourceIdentity(error) => Some(error),
            Self::Source(error) => Some(error.as_ref()),
            Self::Model(error) => Some(error.as_ref()),
            Self::SelectorPath(error) => Some(error.as_ref()),
            Self::Catalog(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

macro_rules! boxed_error_conversion {
    ($source:ty, $variant:ident) => {
        impl From<$source> for PolicyRegistryError {
            fn from(error: $source) -> Self {
                Self::$variant(Box::new(error))
            }
        }
    };
}

boxed_error_conversion!(WorkspaceDocumentError, Workspace);
boxed_error_conversion!(PolicySourceError, Source);
boxed_error_conversion!(LoadedModelError, Model);
boxed_error_conversion!(PolicySelectorPathError, SelectorPath);
boxed_error_conversion!(super::catalog::CatalogRegistryError, Catalog);

impl From<MatchDirectoryLimitError> for PolicyRegistryError {
    fn from(error: MatchDirectoryLimitError) -> Self {
        Self::MatchDirectoryLimits {
            message: error.to_string(),
        }
    }
}

impl From<CompositionError> for PolicyRegistryError {
    fn from(error: CompositionError) -> Self {
        Self::Composition {
            message: error.to_string(),
        }
    }
}

impl From<PolicyDocumentLoadError> for PolicyRegistryError {
    fn from(error: PolicyDocumentLoadError) -> Self {
        match error {
            PolicyDocumentLoadError::InvalidSourceIdentity { source, .. } => source.into(),
            error => Self::DocumentLoad {
                message: error.to_string(),
            },
        }
    }
}

impl From<EndpointClosureError> for PolicyRegistryError {
    fn from(error: EndpointClosureError) -> Self {
        match error {
            EndpointClosureError::Source(error) => Self::Source(Box::new(error)),
            error => Self::EndpointClosure {
                message: error.to_string(),
            },
        }
    }
}

impl From<SelectorLoadError> for PolicyRegistryError {
    fn from(error: SelectorLoadError) -> Self {
        Self::SelectorLoad {
            message: error.to_string(),
        }
    }
}

impl From<EndpointDirectoryError> for PolicyRegistryError {
    fn from(error: EndpointDirectoryError) -> Self {
        let message = error.to_string();
        match error {
            EndpointDirectoryError::DepthExceeded { .. }
            | EndpointDirectoryError::CandidateLimitExceeded { .. }
            | EndpointDirectoryError::EntryLimitExceeded { .. }
            | EndpointDirectoryError::SourceByteLimitExceeded { .. } => {
                Self::MatchDirectoryLimits { message }
            }
            _ => Self::Directory { message },
        }
    }
}

impl From<PolicySourceIdentityError> for PolicyRegistryError {
    fn from(error: PolicySourceIdentityError) -> Self {
        Self::InvalidSourceIdentity(error)
    }
}
