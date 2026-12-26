//! Fully loaded, composition-safe policy models.
//!
//! The authoring graph in [`super::definition`] deliberately retains file,
//! catalog, directory, category, and endpoint predicates.  Values in this
//! module are the boundary after those inputs have been reduced to finite,
//! sorted identities and every selector has been lowered to a typed query.

use std::collections::{HashMap, HashSet};
use std::fmt;

use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::schema_version::SchemaVersionResolution;
use brokk_bifrost_rql_api::query::CodeQuery;

use super::canonical_loaded;
use super::catalog::{RegisteredTaintCatalog, endpoint_binding_to_port};
use super::definition::*;
use super::identity::*;
use super::source::PolicySourceIdentity;

pub use brokk_bifrost_policy_api::{
    EndpointDefinitionSchemaResolution, EndpointOrigin, PolicyDependencyPath,
};

/// Provenance of one resolved selector. It never enters semantic hashes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SelectorOrigin {
    Document {
        source: PolicySourceIdentity,
    },
    ReferencedFile {
        reference: WorkspaceRelativePath,
        source: PolicySourceIdentity,
        /// Exact pin on the `(rql-file ...)` wrapper, when authored.
        wrapper_authored_schema_version: Option<u32>,
        /// Exact pin in the referenced `(rql ...)` document envelope, when authored.
        document_authored_schema_version: Option<u32>,
        /// Independent RQL pin in the enclosing analysis, when authored.
        analysis_authored_schema_version: Option<u32>,
    },
    Catalog {
        catalog: ResolvedCatalogIdentity,
    },
    /// The union of one reviewed declaration-selection document's selectors
    /// (#5931). The path is provenance; the query is the selection's meaning.
    DeclarationSelection {
        reference: WorkspaceRelativePath,
        source: PolicySourceIdentity,
    },
}

/// The fully loaded selector body.
#[derive(Debug, Clone)]
pub enum ResolvedPolicySelectorKind {
    Query {
        schema_resolution: SchemaVersionResolution,
        query: CodeQuery,
        authored_query: CodeQuery,
        /// The query before locator binding named any semantic-model record.
        pre_binding_query: CodeQuery,
    },
}

/// A typed selector at its stable policy path after file loading and version
/// resolution.
#[derive(Debug, Clone)]
pub struct ResolvedPolicySelector {
    pub path: PolicySelectorPath,
    pub kind: ResolvedPolicySelectorKind,
    pub semantic_hash: ResolvedSelectorSemanticHash,
    pub origin: SelectorOrigin,
    pub resolved_locators: Vec<ResolvedPolicyLocator>,
}

pub use brokk_bifrost_policy_api::ResolvedEndpointSelectorSchemas;

pub(crate) trait ResolvedEndpointSelectorSchemasExt {
    fn from_selector(selector: &ResolvedPolicySelector) -> Self;
}
impl ResolvedEndpointSelectorSchemasExt for ResolvedEndpointSelectorSchemas {
    fn from_selector(selector: &ResolvedPolicySelector) -> Self {
        let (schema, _) = selector.as_query().expect("selectors are RQL queries");
        Self::Query(*schema)
    }
}

impl ResolvedPolicySelector {
    pub fn try_new(
        path: PolicySelectorPath,
        schema_resolution: SchemaVersionResolution,
        query: CodeQuery,
        origin: SelectorOrigin,
    ) -> Result<Self, LoadedModelError> {
        Self::try_new_with_locators(path, schema_resolution, query, origin, Vec::new())
    }

    pub fn try_new_with_locators(
        path: PolicySelectorPath,
        schema_resolution: SchemaVersionResolution,
        query: CodeQuery,
        origin: SelectorOrigin,
        resolved_locators: Vec<ResolvedPolicyLocator>,
    ) -> Result<Self, LoadedModelError> {
        let pre_binding_query = query.clone();
        Self::try_new_with_pre_binding(
            path,
            schema_resolution,
            query,
            pre_binding_query,
            origin,
            resolved_locators,
        )
    }

    /// Load a selector whose locators may already be bound, and keep the query
    /// as it was before binding.
    pub(crate) fn try_new_with_pre_binding(
        path: PolicySelectorPath,
        schema_resolution: SchemaVersionResolution,
        query: CodeQuery,
        pre_binding_query: CodeQuery,
        origin: SelectorOrigin,
        resolved_locators: Vec<ResolvedPolicyLocator>,
    ) -> Result<Self, LoadedModelError> {
        assert_eq!(
            pre_binding_query.schema_version, query.schema_version,
            "locator binding keeps the selector schema version"
        );
        if query.plan.contains_join() {
            return Err(LoadedModelError::JoinNotSupportedInPolicy { path });
        }
        if u64::from(schema_resolution.version) != query.schema_version {
            return Err(LoadedModelError::SelectorSchemaMismatch {
                path,
                resolution: schema_resolution.version,
                query: query.schema_version,
            });
        }
        let semantic_hash =
            ResolvedSelectorSemanticHash::from_query(schema_resolution.version, &query);
        let effective_query = query.with_intrinsic_language_scopes().into_owned();
        Ok(Self {
            path,
            kind: ResolvedPolicySelectorKind::Query {
                schema_resolution,
                query: effective_query,
                authored_query: query,
                pre_binding_query,
            },
            semantic_hash,
            origin,
            resolved_locators,
        })
    }

    pub(crate) fn as_authored_query(&self) -> (&SchemaVersionResolution, &CodeQuery) {
        match &self.kind {
            ResolvedPolicySelectorKind::Query {
                schema_resolution,
                authored_query,
                ..
            } => (schema_resolution, authored_query),
        }
    }

    /// The query before locator binding.
    ///
    /// Binding names records of the active semantic-model packs, so it changes
    /// with the pack version and with exact or approximate activation. Finding
    /// identities hash this form; keys for cached answers hash the bound one.
    pub(crate) fn as_pre_binding_query(&self) -> (&SchemaVersionResolution, &CodeQuery) {
        match &self.kind {
            ResolvedPolicySelectorKind::Query {
                schema_resolution,
                pre_binding_query,
                ..
            } => (schema_resolution, pre_binding_query),
        }
    }

    pub fn as_query(&self) -> Option<(&SchemaVersionResolution, &CodeQuery)> {
        match &self.kind {
            ResolvedPolicySelectorKind::Query {
                schema_resolution,
                query,
                ..
            } => Some((schema_resolution, query)),
        }
    }
}

pub use brokk_bifrost_policy_api::{ResolvedCatalogIdentity, ResolvedEndpointIdentity};

pub(crate) trait ResolvedCatalogIdentityExt {
    fn from_catalog(catalog: &RegisteredTaintCatalog) -> Result<Self, LoadedModelError>
    where
        Self: Sized;
}

impl ResolvedCatalogIdentityExt for ResolvedCatalogIdentity {
    fn from_catalog(catalog: &RegisteredTaintCatalog) -> Result<Self, LoadedModelError> {
        Self::try_new(
            catalog.identity().name.clone(),
            catalog.identity().version,
            catalog.semantic_hash(),
        )
        .map_err(Into::into)
    }
}

impl From<brokk_bifrost_policy_api::ResolvedCatalogIdentityError> for LoadedModelError {
    fn from(error: brokk_bifrost_policy_api::ResolvedCatalogIdentityError) -> Self {
        match error {
            brokk_bifrost_policy_api::ResolvedCatalogIdentityError::ZeroCatalogVersion => {
                Self::ZeroCatalogVersion
            }
        }
    }
}

pub use brokk_bifrost_policy_api::ResolvedEndpointModel;

fn sort_dedup<T: Ord>(values: &mut Vec<T>) {
    values.sort();
    values.dedup();
}

pub use brokk_bifrost_policy_api::ResolvedEndpointDependency;

pub(crate) trait ResolvedEndpointDependencyExt: Sized {
    fn from_composed_model(
        identity: ResolvedEndpointIdentity,
        definition_schema: EndpointDefinitionSchemaResolution,
        selector: &ResolvedPolicySelector,
        model: ResolvedEndpointModel,
        origins: Vec<EndpointOrigin>,
    ) -> Result<Self, LoadedModelError>;
    fn from_loaded_match_endpoint(
        endpoint: &LoadedEndpoint,
        selector: &ResolvedPolicySelector,
        supersedes: Vec<ResolvedEndpointIdentity>,
        origins: Vec<EndpointOrigin>,
    ) -> Result<Self, LoadedModelError>;
}

impl ResolvedEndpointDependencyExt for ResolvedEndpointDependency {
    /// Mint a local or catalog endpoint from its complete typed composed
    /// projection. No caller supplies either endpoint hash.
    fn from_composed_model(
        identity: ResolvedEndpointIdentity,
        definition_schema: EndpointDefinitionSchemaResolution,
        selector: &ResolvedPolicySelector,
        model: ResolvedEndpointModel,
        origins: Vec<EndpointOrigin>,
    ) -> Result<Self, LoadedModelError> {
        match (&identity, &definition_schema) {
            (
                ResolvedEndpointIdentity::Local { .. },
                EndpointDefinitionSchemaResolution::PolicyDocument { .. },
            )
            | (
                ResolvedEndpointIdentity::Catalog { .. },
                EndpointDefinitionSchemaResolution::CatalogDocument { .. },
            ) => {}
            (ResolvedEndpointIdentity::MatchEndpoint { .. }, _) => {
                return invalid("standalone match endpoints must use from_loaded_match_endpoint");
            }
            _ => {
                return invalid(
                    "local/catalog endpoint identity disagrees with its definition schema",
                );
            }
        }
        validate_role_taint(model.role, model.taint.as_ref())?;
        let semantic_hash = EndpointSemanticHash::from_composed_endpoint(
            &identity,
            &definition_schema,
            selector,
            &model,
        );
        let analysis_projection_hash = EndpointAnalysisProjectionHash::from_composed_endpoint(
            &definition_schema,
            selector,
            &model,
        );
        let selector_schemas = ResolvedEndpointSelectorSchemas::from_selector(selector);
        Ok(Self::new(
            identity,
            definition_schema,
            selector.path.clone(),
            selector_schemas,
            model,
            semantic_hash,
            analysis_projection_hash,
            origins,
        ))
    }

    /// Re-key a separately loaded endpoint into one policy while preserving
    /// the full hashes minted from the endpoint's complete source definition.
    fn from_loaded_match_endpoint(
        endpoint: &LoadedEndpoint,
        selector: &ResolvedPolicySelector,
        mut supersedes: Vec<ResolvedEndpointIdentity>,
        origins: Vec<EndpointOrigin>,
    ) -> Result<Self, LoadedModelError> {
        if endpoint.resolved_selector.semantic_hash != selector.semantic_hash {
            return invalid("re-keyed endpoint selector differs from the loaded endpoint");
        }
        supersedes.sort();
        if contains_duplicates(supersedes.iter().cloned()) {
            return invalid("re-keyed endpoint supersedes identities must be unique");
        }
        let expected_supersedes = endpoint
            .definition
            .supersedes
            .iter()
            .map(|endpoint_id| ResolvedEndpointIdentity::MatchEndpoint {
                endpoint_id: endpoint_id.clone(),
            })
            .collect::<Vec<_>>();
        if !same_set(&supersedes, &expected_supersedes) {
            return invalid("re-keyed endpoint supersedes differ from its loaded definition");
        }
        let model = ResolvedEndpointModel::new(
            endpoint.definition.role,
            endpoint.definition.display_name.clone(),
            endpoint.definition.categories.clone(),
            endpoint.definition.binding.clone(),
            endpoint.definition.taint.clone(),
            supersedes,
        );
        let selector_schemas = ResolvedEndpointSelectorSchemas::from_selector(selector);
        Ok(Self::new(
            ResolvedEndpointIdentity::MatchEndpoint {
                endpoint_id: endpoint.definition.id.clone(),
            },
            EndpointDefinitionSchemaResolution::PolicyDocument {
                resolution: endpoint.schema_resolution,
            },
            selector.path.clone(),
            selector_schemas,
            model,
            endpoint.semantic_hash,
            endpoint.analysis_projection_hash,
            origins,
        ))
    }
}

pub use brokk_bifrost_policy_api::ResolvedEndpointManifestEntry;

pub use brokk_bifrost_policy_api::ResolvedMatchDirectoryManifest;

impl From<brokk_bifrost_policy_api::ResolvedMatchDirectoryManifestError> for LoadedModelError {
    fn from(error: brokk_bifrost_policy_api::ResolvedMatchDirectoryManifestError) -> Self {
        match error {
            brokk_bifrost_policy_api::ResolvedMatchDirectoryManifestError::DuplicateEndpoint => {
                Self::DuplicateManifestEndpoint
            }
        }
    }
}

pub use brokk_bifrost_policy_api::ResolvedEndpointSetDependency;

pub use brokk_bifrost_policy_api::{PolicyPrecedenceManifest, ResolvedPrecedenceEdge};

#[derive(Debug, Clone)]
pub struct ResolvedTaintEndpoint<T> {
    pub identity: ResolvedEndpointIdentity,
    pub semantic_hash: EndpointSemanticHash,
    pub analysis_projection_hash: EndpointAnalysisProjectionHash,
    pub definition: T,
    pub origins: Vec<EndpointOrigin>,
}

impl<T> ResolvedTaintEndpoint<T> {
    pub fn new(
        identity: ResolvedEndpointIdentity,
        semantic_hash: EndpointSemanticHash,
        analysis_projection_hash: EndpointAnalysisProjectionHash,
        definition: T,
        mut origins: Vec<EndpointOrigin>,
    ) -> Self {
        sort_dedup(&mut origins);
        Self {
            identity,
            semantic_hash,
            analysis_projection_hash,
            definition,
            origins,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedTaintSourceDefinition {
    pub display_name: String,
    pub categories: Vec<PolicyCategoryId>,
    pub selector_path: PolicySelectorPath,
    pub bind: PolicyPort,
    pub labels: Vec<TaintLabel>,
    pub threat_model: Option<TaintThreatModel>,
    pub evidence: Option<TaintSourceEvidence>,
}

#[derive(Debug, Clone)]
pub struct ResolvedTaintSinkDefinition {
    pub display_name: String,
    pub categories: Vec<PolicyCategoryId>,
    pub selector_path: PolicySelectorPath,
    pub dangerous_operand: PolicyPort,
    pub accepts: Vec<TaintLabel>,
    pub tags: Vec<TaintTag>,
    pub impacts: Vec<TaintImpact>,
}

trait ResolvedTaintEndpointDefinition {
    fn display_name(&self) -> &str;
    fn categories(&self) -> &[PolicyCategoryId];
    fn selector_path(&self) -> &PolicySelectorPath;
    fn binding(&self) -> &PolicyPort;
}

impl ResolvedTaintEndpointDefinition for ResolvedTaintSourceDefinition {
    fn display_name(&self) -> &str {
        &self.display_name
    }

    fn categories(&self) -> &[PolicyCategoryId] {
        &self.categories
    }

    fn selector_path(&self) -> &PolicySelectorPath {
        &self.selector_path
    }

    fn binding(&self) -> &PolicyPort {
        &self.bind
    }
}

impl ResolvedTaintEndpointDefinition for ResolvedTaintSinkDefinition {
    fn display_name(&self) -> &str {
        &self.display_name
    }

    fn categories(&self) -> &[PolicyCategoryId] {
        &self.categories
    }

    fn selector_path(&self) -> &PolicySelectorPath {
        &self.selector_path
    }

    fn binding(&self) -> &PolicyPort {
        &self.dangerous_operand
    }
}

/// One policy-local or catalog auxiliary taint entry after composition.
///
/// The qualified identity prevents equal entry IDs in different catalogs from
/// aliasing, while `selector_path` closes the entry over the one already
/// lowered query retained by [`LoadedPolicy`].
#[derive(Debug, Clone)]
pub struct ResolvedTaintAuxiliary<T> {
    pub identity: ResolvedEndpointIdentity,
    pub selector_path: PolicySelectorPath,
    pub definition: T,
    pub origins: Vec<EndpointOrigin>,
}

impl<T> ResolvedTaintAuxiliary<T> {
    pub fn new(
        identity: ResolvedEndpointIdentity,
        selector_path: PolicySelectorPath,
        definition: T,
        mut origins: Vec<EndpointOrigin>,
    ) -> Self {
        sort_dedup(&mut origins);
        Self {
            identity,
            selector_path,
            definition,
            origins,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedTaintSanitizerDefinition {
    pub kind: TaintSanitizerKind,
    pub removes: Vec<TaintLabel>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTaintStoreWriteDefinition {
    pub store: TaintStoreName,
    pub key: Option<PolicyPort>,
    pub instance: Option<PolicyPort>,
    pub input: PolicyPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTaintStoreReadDefinition {
    pub store: TaintStoreName,
    pub key: Option<PolicyPort>,
    pub instance: Option<PolicyPort>,
    pub output: PolicyPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTaintTransformDefinition {
    pub input: PolicyPort,
    pub output: PolicyPort,
    pub removes: Vec<TaintLabel>,
    pub adds: Vec<TaintLabel>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTaintExternalModelDefinition {
    pub transfers: Vec<TaintTransferSpec>,
}

#[derive(Debug, Clone)]
pub struct ResolvedFindingCombination {
    pub id: FindingCombinationId,
    pub source_endpoints: Vec<ResolvedEndpointIdentity>,
    pub sink_endpoints: Vec<ResolvedEndpointIdentity>,
    pub message: String,
    pub severity: Option<PolicySeveritySpec>,
    pub add_classifications: Vec<TaxonomyClassificationSpec>,
    pub supersedes: Vec<FindingCombinationId>,
}

impl ResolvedFindingCombination {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: FindingCombinationId,
        mut source_endpoints: Vec<ResolvedEndpointIdentity>,
        mut sink_endpoints: Vec<ResolvedEndpointIdentity>,
        message: String,
        severity: Option<PolicySeveritySpec>,
        mut add_classifications: Vec<TaxonomyClassificationSpec>,
        mut supersedes: Vec<FindingCombinationId>,
    ) -> Self {
        source_endpoints.sort();
        source_endpoints.dedup();
        sink_endpoints.sort();
        sink_endpoints.dedup();
        add_classifications.sort_by(|left, right| {
            (&left.taxonomy, &left.identifier, &left.name).cmp(&(
                &right.taxonomy,
                &right.identifier,
                &right.name,
            ))
        });
        add_classifications.dedup();
        supersedes.sort();
        supersedes.dedup();
        Self {
            id,
            source_endpoints,
            sink_endpoints,
            message,
            severity,
            add_classifications,
            supersedes,
        }
    }
}

/// A resolved policy-specific value-type barrier. It has no selector or ports.
#[derive(Debug, Clone)]
pub struct ResolvedTaintBarrier {
    pub id: TaintEntryId,
    pub value_type: ValueTypePredicate,
    pub origins: Vec<EndpointOrigin>,
}

#[derive(Debug, Clone)]
pub struct ResolvedTaintGuardBarrier {
    pub definition: TaintGuardBarrierSpec,
    pub selector_path: PolicySelectorPath,
}

#[derive(Debug, Clone)]
pub struct ResolvedTaintExecutionRoot {
    pub identity: ResolvedEndpointIdentity,
    pub selector_path: PolicySelectorPath,
}

/// Finite, set-oriented taint input. It never contains a source/sink pair product.
#[derive(Debug, Clone)]
pub struct ResolvedTaintPolicySpec {
    pub mode: MayMode,
    pub call_modeling: CallModelingSpec,
    pub threat_models: Vec<TaintThreatModel>,
    pub sources: Vec<ResolvedTaintEndpoint<ResolvedTaintSourceDefinition>>,
    pub sinks: Vec<ResolvedTaintEndpoint<ResolvedTaintSinkDefinition>>,
    pub sanitizers: Vec<ResolvedTaintAuxiliary<ResolvedTaintSanitizerDefinition>>,
    pub barriers: Vec<ResolvedTaintBarrier>,
    pub guard_barriers: Vec<ResolvedTaintGuardBarrier>,
    /// Framework entry points (#2692). Each is a full source-shaped endpoint
    /// whose `bind` names the tainted formal parameter of the *selected
    /// declaration* rather than a port of a selected call.
    pub entry_points: Vec<ResolvedTaintEndpoint<ResolvedTaintSourceDefinition>>,
    /// Authored body entries with no value carrier or source semantics.
    pub execution_roots: Vec<ResolvedTaintExecutionRoot>,
    pub transforms: Vec<ResolvedTaintAuxiliary<ResolvedTaintTransformDefinition>>,
    pub external_models: Vec<ResolvedTaintAuxiliary<ResolvedTaintExternalModelDefinition>>,
    /// Persistence-store writes. Stores compose only from local entries.
    pub store_writes: Vec<ResolvedTaintAuxiliary<ResolvedTaintStoreWriteDefinition>>,
    /// Persistence-store reads. Stores compose only from local entries.
    pub store_reads: Vec<ResolvedTaintAuxiliary<ResolvedTaintStoreReadDefinition>>,
    pub catalogs: Vec<ResolvedCatalogIdentity>,
    pub match_manifests: Vec<ResolvedMatchDirectoryManifest>,
    pub finding_combinations: Vec<ResolvedFindingCombination>,
}

impl ResolvedTaintPolicySpec {
    /// Whether a source-originated label is authorable at a sink. The solver
    /// proves the concrete path; this check binds the projected label either
    /// to the source declaration or to one of this policy's declared transform
    /// additions, so projection cannot invent an undeclared relabeling.
    pub fn authorizes_reached_label(
        &self,
        source: &ResolvedTaintSourceDefinition,
        label: &TaintLabel,
    ) -> bool {
        source.labels.contains(label)
            || self
                .transforms
                .iter()
                .any(|transform| transform.definition.adds.contains(label))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mode: MayMode,
        call_modeling: CallModelingSpec,
        mut threat_models: Vec<TaintThreatModel>,
        mut sources: Vec<ResolvedTaintEndpoint<ResolvedTaintSourceDefinition>>,
        mut sinks: Vec<ResolvedTaintEndpoint<ResolvedTaintSinkDefinition>>,
        mut sanitizers: Vec<ResolvedTaintAuxiliary<ResolvedTaintSanitizerDefinition>>,
        mut entry_points: Vec<ResolvedTaintEndpoint<ResolvedTaintSourceDefinition>>,
        mut transforms: Vec<ResolvedTaintAuxiliary<ResolvedTaintTransformDefinition>>,
        mut external_models: Vec<ResolvedTaintAuxiliary<ResolvedTaintExternalModelDefinition>>,
        mut store_writes: Vec<ResolvedTaintAuxiliary<ResolvedTaintStoreWriteDefinition>>,
        mut store_reads: Vec<ResolvedTaintAuxiliary<ResolvedTaintStoreReadDefinition>>,
        mut catalogs: Vec<ResolvedCatalogIdentity>,
        mut match_manifests: Vec<ResolvedMatchDirectoryManifest>,
        mut finding_combinations: Vec<ResolvedFindingCombination>,
        mut barriers: Vec<ResolvedTaintBarrier>,
    ) -> Self {
        sources.sort_by(|left, right| left.identity.cmp(&right.identity));
        sinks.sort_by(|left, right| left.identity.cmp(&right.identity));
        sanitizers.sort_by(|left, right| left.identity.cmp(&right.identity));
        barriers.sort_by(|left, right| left.id.cmp(&right.id));
        entry_points.sort_by(|left, right| left.identity.cmp(&right.identity));
        transforms.sort_by(|left, right| left.identity.cmp(&right.identity));
        external_models.sort_by(|left, right| left.identity.cmp(&right.identity));
        store_writes.sort_by(|left, right| left.identity.cmp(&right.identity));
        store_reads.sort_by(|left, right| left.identity.cmp(&right.identity));
        catalogs.sort();
        catalogs.dedup();
        threat_models.sort();
        threat_models.dedup();
        match_manifests.sort_by(|left, right| left.path().cmp(right.path()));
        finding_combinations.sort_by(|left, right| left.id.cmp(&right.id));
        Self {
            mode,
            call_modeling,
            threat_models,
            sources,
            sinks,
            sanitizers,
            barriers,
            guard_barriers: Vec::new(),
            entry_points,
            execution_roots: Vec::new(),
            transforms,
            external_models,
            store_writes,
            store_reads,
            catalogs,
            match_manifests,
            finding_combinations,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedTypestatePolicySpec {
    pub mode: MayMode,
    pub call_modeling: CallModelingSpec,
    pub subjects: Vec<ResolvedTypestateSubject>,
    pub uncertainty: TypestateUncertaintySpec,
    pub automaton: ResolvedTypestateAutomatonSpec,
    pub endpoint_dependencies: Vec<ResolvedEndpointDependency>,
    pub match_manifests: Vec<ResolvedMatchDirectoryManifest>,
    pub authoring_projection_hash: TypestateAuthoringProjectionHash,
}

impl ResolvedTypestatePolicySpec {
    pub fn try_new(
        mode: MayMode,
        call_modeling: CallModelingSpec,
        mut subjects: Vec<ResolvedTypestateSubject>,
        uncertainty: TypestateUncertaintySpec,
        mut automaton: ResolvedTypestateAutomatonSpec,
        mut endpoint_dependencies: Vec<ResolvedEndpointDependency>,
        mut match_manifests: Vec<ResolvedMatchDirectoryManifest>,
    ) -> Result<Self, LoadedModelError> {
        subjects.sort_by(|left, right| left.identity.cmp(&right.identity));
        endpoint_dependencies.sort_by(|left, right| left.identity().cmp(right.identity()));
        match_manifests.sort_by(|left, right| left.path().cmp(right.path()));
        automaton.normalize();
        let mut result = Self {
            mode,
            call_modeling,
            subjects,
            uncertainty,
            automaton,
            endpoint_dependencies,
            match_manifests,
            authoring_projection_hash: TypestateAuthoringProjectionHash::from_bytes([0; 32]),
        };
        result.authoring_projection_hash = TypestateAuthoringProjectionHash::from_spec(&result)?;
        Ok(result)
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedTypestateSubject {
    pub identity: ResolvedEndpointIdentity,
    pub selector_path: PolicySelectorPath,
    pub binding: ResolvedTypestateBinding,
    pub semantic_hash: EndpointSemanticHash,
    pub analysis_projection_hash: EndpointAnalysisProjectionHash,
    pub origins: Vec<EndpointOrigin>,
}

impl ResolvedTypestateSubject {
    pub fn new(
        identity: ResolvedEndpointIdentity,
        selector_path: PolicySelectorPath,
        binding: ResolvedTypestateBinding,
        semantic_hash: EndpointSemanticHash,
        analysis_projection_hash: EndpointAnalysisProjectionHash,
        mut origins: Vec<EndpointOrigin>,
    ) -> Self {
        sort_dedup(&mut origins);
        Self {
            identity,
            selector_path,
            binding,
            semantic_hash,
            analysis_projection_hash,
            origins,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedTypestateBinding {
    MatchedValue,
    Receiver,
    ReturnValue,
    ResultIndex { index: u32 },
    ArgumentIndex { index: u32 },
    ArgumentName { name: String },
}

#[derive(Debug, Clone)]
pub struct ResolvedTypestateTransferSpec {
    pub id: TypestateEventId,
    pub selector_path: PolicySelectorPath,
    pub from: TypestateCallBinding,
}

#[derive(Debug, Clone)]
pub struct ResolvedTypestateAutomatonSpec {
    pub transfers: Vec<ResolvedTypestateTransferSpec>,
    pub event_set: Option<TypestateEventSetSpec>,
    pub states: Vec<TypestateStateId>,
    pub initial: TypestateStateId,
    pub accepting_states: Vec<TypestateStateId>,
    pub error_states: Vec<TypestateStateId>,
    pub events: Vec<ResolvedTypestateEventSpec>,
    pub transitions: Vec<TypestateTransitionSpec>,
    pub terminal_expectations: Vec<ResolvedTypestateTerminalExpectationSpec>,
}

impl ResolvedTypestateAutomatonSpec {
    fn normalize(&mut self) {
        self.states.sort();
        self.states.dedup();
        self.accepting_states.sort();
        self.accepting_states.dedup();
        self.error_states.sort();
        self.error_states.dedup();
        self.transfers.sort_by(|left, right| left.id.cmp(&right.id));
        self.events.sort_by(|left, right| left.id.cmp(&right.id));
        self.transitions.sort_by(|left, right| {
            (&left.from, &left.on, &left.to).cmp(&(&right.from, &right.on, &right.to))
        });
        self.terminal_expectations
            .sort_by(|left, right| left.id.cmp(&right.id));
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedTypestateEventSpec {
    pub id: TypestateEventId,
    pub semantic_effect: Option<String>,
    pub trigger: ResolvedTypestateEventTrigger,
    pub applies_to_subjects: Vec<ResolvedEndpointIdentity>,
    pub supersedes: Vec<TypestateEventId>,
}

impl ResolvedTypestateEventSpec {
    pub fn new(
        id: TypestateEventId,
        trigger: ResolvedTypestateEventTrigger,
        mut applies_to_subjects: Vec<ResolvedEndpointIdentity>,
        mut supersedes: Vec<TypestateEventId>,
    ) -> Self {
        sort_dedup(&mut applies_to_subjects);
        sort_dedup(&mut supersedes);
        Self {
            id,
            semantic_effect: None,
            trigger,
            applies_to_subjects,
            supersedes,
        }
    }

    pub fn with_semantic_effect(mut self, effect: Option<String>) -> Self {
        self.semantic_effect = effect;
        self
    }
}

#[derive(Debug, Clone)]
pub enum ResolvedTypestateEventTrigger {
    Calls {
        selector_path: PolicySelectorPath,
        subject: TypestateCallBinding,
        phase: EndpointObservationPhase,
        argument_condition: Option<TypestateArgumentCondition>,
    },
    MatchEndpoints {
        endpoints: Vec<ResolvedEndpointIdentity>,
        phase: EndpointObservationPhase,
    },
    SemanticEvent {
        event: PolicySemanticEvent,
    },
}

#[derive(Debug, Clone)]
pub struct ResolvedTypestateTerminalExpectationSpec {
    pub id: TypestateExpectationId,
    pub trigger: ResolvedTypestateTerminalTrigger,
    pub applies_to_subjects: Vec<ResolvedEndpointIdentity>,
    pub expected_states: Vec<TypestateStateId>,
    pub supersedes: Vec<TypestateExpectationId>,
}

impl ResolvedTypestateTerminalExpectationSpec {
    pub fn new(
        id: TypestateExpectationId,
        trigger: ResolvedTypestateTerminalTrigger,
        mut applies_to_subjects: Vec<ResolvedEndpointIdentity>,
        mut expected_states: Vec<TypestateStateId>,
        mut supersedes: Vec<TypestateExpectationId>,
    ) -> Self {
        sort_dedup(&mut applies_to_subjects);
        sort_dedup(&mut expected_states);
        sort_dedup(&mut supersedes);
        Self {
            id,
            trigger,
            applies_to_subjects,
            expected_states,
            supersedes,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ResolvedTypestateTerminalTrigger {
    MatchEndpoints {
        endpoints: Vec<ResolvedEndpointIdentity>,
        phase: EndpointObservationPhase,
    },
    SemanticEvent {
        event: PolicySemanticEvent,
    },
}

/// A reusable endpoint document with both presentation and analyzer identities.
#[derive(Debug, Clone)]
pub struct LoadedEndpoint {
    definition: MatchEndpointDefinition,
    source: PolicySourceIdentity,
    source_hash: PolicySourceHash,
    semantic_hash: EndpointSemanticHash,
    analysis_projection_hash: EndpointAnalysisProjectionHash,
    schema_resolution: SchemaVersionResolution,
    resolved_selector: ResolvedPolicySelector,
}

impl LoadedEndpoint {
    /// Registry-only minting seam. Public callers receive immutable loaded
    /// values from `PolicyRegistry`; they cannot attach unverified hashes.
    pub(crate) fn try_new(
        definition: MatchEndpointDefinition,
        source: PolicySourceIdentity,
        source_bytes: &[u8],
        schema_resolution: SchemaVersionResolution,
        resolved_selector: ResolvedPolicySelector,
    ) -> Result<Self, LoadedModelError> {
        if definition.schema_version.version != schema_resolution.version {
            return Err(LoadedModelError::DefinitionSchemaMismatch);
        }
        if resolved_selector.path.as_str() != "/endpoint/selector" {
            return Err(LoadedModelError::UnexpectedEndpointSelectorPath {
                path: resolved_selector.path,
            });
        }
        if resolved_selector
            .as_query()
            .is_some_and(|(_, query)| query.plan.contains_join())
        {
            return Err(LoadedModelError::JoinNotSupportedInPolicy {
                path: resolved_selector.path.clone(),
            });
        }
        validate_role_taint(definition.role, definition.taint.as_ref())?;
        validate_authored_selector_resolution(&definition.selector, &resolved_selector)?;
        let semantic_hash =
            EndpointSemanticHash::from_loaded_endpoint(&definition, &resolved_selector)?;
        let analysis_projection_hash =
            EndpointAnalysisProjectionHash::from_loaded_endpoint(&definition, &resolved_selector)?;
        Ok(Self {
            definition,
            source,
            source_hash: PolicySourceHash::from_source_bytes(source_bytes),
            semantic_hash,
            analysis_projection_hash,
            schema_resolution,
            resolved_selector,
        })
    }

    pub fn definition(&self) -> &MatchEndpointDefinition {
        &self.definition
    }

    pub fn source(&self) -> &PolicySourceIdentity {
        &self.source
    }

    pub const fn source_hash(&self) -> PolicySourceHash {
        self.source_hash
    }

    pub const fn semantic_hash(&self) -> EndpointSemanticHash {
        self.semantic_hash
    }

    pub const fn analysis_projection_hash(&self) -> EndpointAnalysisProjectionHash {
        self.analysis_projection_hash
    }

    pub const fn schema_resolution(&self) -> SchemaVersionResolution {
        self.schema_resolution
    }

    pub fn resolved_selector(&self) -> &ResolvedPolicySelector {
        &self.resolved_selector
    }

    pub fn to_canonical_semantic_json(&self) -> serde_json::Value {
        canonical_loaded::loaded_endpoint_semantic_to_json(
            &self.definition,
            &self.resolved_selector,
        )
        .expect("validated loaded endpoint must retain a closed canonical projection")
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedMatchGuardBarrier {
    pub definition: ResolvedTaintGuardBarrier,
    pub tokens: Box<[brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::GuardRemovalToken]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchGuardLoadNote {
    pub guard_id: TaintEntryId,
    pub relation_id: Option<&'static str>,
    pub message: String,
}

/// A validated policy after every reference and composition dependency is closed.
#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    definition: PolicyDefinition,
    source: PolicySourceIdentity,
    source_hash: PolicySourceHash,
    semantic_hash: PolicySemanticHash,
    schema_resolution: SchemaVersionResolution,
    resolved_selectors: Vec<ResolvedPolicySelector>,
    catalogs: Vec<ResolvedCatalogIdentity>,
    endpoint_dependencies: Vec<ResolvedEndpointDependency>,
    match_directory_manifests: Vec<ResolvedMatchDirectoryManifest>,
    endpoint_set_dependencies: Vec<ResolvedEndpointSetDependency>,
    precedence_manifest: PolicyPrecedenceManifest,
    resolved_taint: Option<ResolvedTaintPolicySpec>,
    resolved_without_flow: Option<ResolvedTaintPolicySpec>,
    resolved_typestate: Option<ResolvedTypestatePolicySpec>,
    match_guards: Vec<ResolvedMatchGuardBarrier>,
    match_guard_load_notes: Vec<MatchGuardLoadNote>,
}

impl LoadedPolicy {
    #[allow(clippy::too_many_arguments)]
    /// Registry-only minting seam. The public authoring graph is intentionally
    /// constructible, but only the loader/registry may close it into semantic
    /// identity after validating every resolved dependency.
    pub(crate) fn try_new(
        definition: PolicyDefinition,
        source: PolicySourceIdentity,
        source_bytes: &[u8],
        schema_resolution: SchemaVersionResolution,
        mut resolved_selectors: Vec<ResolvedPolicySelector>,
        mut catalogs: Vec<ResolvedCatalogIdentity>,
        mut endpoint_dependencies: Vec<ResolvedEndpointDependency>,
        mut match_directory_manifests: Vec<ResolvedMatchDirectoryManifest>,
        mut endpoint_set_dependencies: Vec<ResolvedEndpointSetDependency>,
        mut precedence_manifest: PolicyPrecedenceManifest,
        resolved_taint: Option<ResolvedTaintPolicySpec>,
        resolved_without_flow: Option<ResolvedTaintPolicySpec>,
        resolved_typestate: Option<ResolvedTypestatePolicySpec>,
    ) -> Result<Self, LoadedModelError> {
        if definition.schema_version.version != schema_resolution.version {
            return Err(LoadedModelError::DefinitionSchemaMismatch);
        }
        validate_resolved_analysis(&definition.analysis, &resolved_taint, &resolved_typestate)?;
        let authored_without_flow = match &definition.analysis {
            PolicyAnalysis::Taint { spec } => spec.without_flow.is_some(),
            _ => false,
        };
        if authored_without_flow != resolved_without_flow.is_some() {
            return Err(LoadedModelError::ResolvedAnalysisMismatch);
        }

        resolved_selectors.sort_by(|left, right| left.path.cmp(&right.path));
        if resolved_selectors
            .windows(2)
            .any(|selectors| selectors[0].path == selectors[1].path)
        {
            return Err(LoadedModelError::DuplicateSelectorPath);
        }
        endpoint_dependencies.sort_by(|left, right| left.identity().cmp(right.identity()));
        if endpoint_dependencies
            .windows(2)
            .any(|dependencies| dependencies[0].identity() == dependencies[1].identity())
        {
            return Err(LoadedModelError::DuplicateEndpointIdentity);
        }
        catalogs.sort();
        catalogs.dedup();
        match_directory_manifests.sort_by(|left, right| left.path().cmp(right.path()));
        if match_directory_manifests
            .windows(2)
            .any(|manifests| manifests[0].path() == manifests[1].path())
        {
            return Err(LoadedModelError::DuplicateManifestPath);
        }
        endpoint_set_dependencies.sort_by(|left, right| left.source.cmp(&right.source));
        if endpoint_set_dependencies
            .windows(2)
            .any(|dependencies| dependencies[0].source == dependencies[1].source)
        {
            return Err(LoadedModelError::DuplicateEndpointSetDependencySource);
        }
        precedence_manifest.edges.sort();
        if precedence_manifest
            .edges
            .windows(2)
            .any(|edges| edges[0] == edges[1])
        {
            return Err(LoadedModelError::DuplicatePrecedenceEdge);
        }

        validate_selector_closure(
            &definition,
            &resolved_selectors,
            &endpoint_dependencies,
            resolved_taint.as_ref(),
            resolved_without_flow.as_ref(),
        )?;
        validate_loaded_policy_model(
            &definition,
            &catalogs,
            &resolved_selectors,
            &endpoint_dependencies,
            &match_directory_manifests,
            &endpoint_set_dependencies,
            &precedence_manifest,
            resolved_taint.as_ref(),
            resolved_without_flow.as_ref(),
            resolved_typestate.as_ref(),
        )?;

        let analysis = match (&definition.analysis, &resolved_taint, &resolved_typestate) {
            (PolicyAnalysis::Match { .. }, None, None) => ResolvedPolicyAnalysisRef::Match,
            (PolicyAnalysis::Assertion { .. }, None, None) => ResolvedPolicyAnalysisRef::Assertion,
            (PolicyAnalysis::Taint { .. } | PolicyAnalysis::Flow { .. }, Some(spec), None) => {
                ResolvedPolicyAnalysisRef::Taint { spec }
            }
            (PolicyAnalysis::Typestate { .. }, None, Some(spec)) => {
                ResolvedPolicyAnalysisRef::Typestate { spec }
            }
            _ => return Err(LoadedModelError::ResolvedAnalysisMismatch),
        };
        let semantic_hash = PolicySemanticHash::from_resolved_policy(
            &definition,
            analysis,
            &resolved_selectors,
            &catalogs,
            &endpoint_dependencies,
            &match_directory_manifests,
            &endpoint_set_dependencies,
            &precedence_manifest,
            resolved_without_flow.as_ref(),
        )?;
        Ok(Self {
            definition,
            source,
            source_hash: PolicySourceHash::from_source_bytes(source_bytes),
            semantic_hash,
            schema_resolution,
            resolved_selectors,
            catalogs,
            endpoint_dependencies,
            match_directory_manifests,
            endpoint_set_dependencies,
            precedence_manifest,
            resolved_taint,
            resolved_without_flow,
            resolved_typestate,
            match_guards: Vec::new(),
            match_guard_load_notes: Vec::new(),
        })
    }

    pub(crate) fn with_match_guards(
        mut self,
        match_guards: Vec<ResolvedMatchGuardBarrier>,
        match_guard_load_notes: Vec<MatchGuardLoadNote>,
    ) -> Self {
        self.match_guards = match_guards;
        self.match_guard_load_notes = match_guard_load_notes;
        self
    }

    pub fn match_guards(&self) -> &[ResolvedMatchGuardBarrier] {
        &self.match_guards
    }

    pub fn match_guard_load_notes(&self) -> &[MatchGuardLoadNote] {
        &self.match_guard_load_notes
    }

    pub fn definition(&self) -> &PolicyDefinition {
        &self.definition
    }

    pub fn source(&self) -> &PolicySourceIdentity {
        &self.source
    }

    pub const fn source_hash(&self) -> PolicySourceHash {
        self.source_hash
    }

    pub const fn semantic_hash(&self) -> PolicySemanticHash {
        self.semantic_hash
    }

    pub const fn schema_resolution(&self) -> SchemaVersionResolution {
        self.schema_resolution
    }

    pub fn resolved_selectors(&self) -> &[ResolvedPolicySelector] {
        &self.resolved_selectors
    }

    pub fn catalogs(&self) -> &[ResolvedCatalogIdentity] {
        &self.catalogs
    }

    pub fn endpoint_dependencies(&self) -> &[ResolvedEndpointDependency] {
        &self.endpoint_dependencies
    }

    pub fn match_directory_manifests(&self) -> &[ResolvedMatchDirectoryManifest] {
        &self.match_directory_manifests
    }

    pub fn endpoint_set_dependencies(&self) -> &[ResolvedEndpointSetDependency] {
        &self.endpoint_set_dependencies
    }

    pub const fn precedence_manifest(&self) -> &PolicyPrecedenceManifest {
        &self.precedence_manifest
    }

    pub const fn resolved_taint(&self) -> Option<&ResolvedTaintPolicySpec> {
        self.resolved_taint.as_ref()
    }

    pub const fn resolved_without_flow(&self) -> Option<&ResolvedTaintPolicySpec> {
        self.resolved_without_flow.as_ref()
    }

    pub const fn resolved_typestate(&self) -> Option<&ResolvedTypestatePolicySpec> {
        self.resolved_typestate.as_ref()
    }

    pub fn to_canonical_semantic_json(&self) -> serde_json::Value {
        canonical_loaded::loaded_policy_to_json(self)
            .expect("validated loaded policy must retain a closed canonical projection")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadedModelError {
    DefinitionSchemaMismatch,
    JoinNotSupportedInPolicy {
        path: PolicySelectorPath,
    },
    SelectorSchemaMismatch {
        path: PolicySelectorPath,
        resolution: u32,
        query: u64,
    },
    UnexpectedEndpointSelectorPath {
        path: PolicySelectorPath,
    },
    DuplicateSelectorPath,
    MissingSelectorPath {
        path: PolicySelectorPath,
    },
    UnexpectedSelectorPath {
        path: PolicySelectorPath,
    },
    DuplicateEndpointIdentity,
    DuplicateEndpointSetDependencySource,
    DuplicateManifestEndpoint,
    DuplicateManifestPath,
    DuplicatePrecedenceEdge,
    SelectorHashMismatch {
        path: PolicySelectorPath,
    },
    ManifestHashMismatch {
        path: PolicyDependencyPath,
    },
    InvalidResolvedModel {
        reason: &'static str,
    },
    PrecedenceCycle {
        domain: &'static str,
    },
    ZeroCatalogVersion,
    ResolvedAnalysisMismatch,
    CanonicalProjection(String),
}

impl fmt::Display for LoadedModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JoinNotSupportedInPolicy { path } => write!(
                formatter,
                "selector {path}: join is not yet supported in policy rules (Ref #13942)"
            ),
            Self::DefinitionSchemaMismatch => {
                formatter.write_str("definition schema version differs from its loaded resolution")
            }
            Self::SelectorSchemaMismatch {
                path,
                resolution,
                query,
            } => write!(
                formatter,
                "selector {path} resolves schema {resolution}, but its query carries schema {query}"
            ),
            Self::UnexpectedEndpointSelectorPath { path } => {
                write!(
                    formatter,
                    "endpoint selector must use /endpoint/selector, not {path}"
                )
            }
            Self::DuplicateSelectorPath => {
                formatter.write_str("loaded selectors contain a duplicate semantic path")
            }
            Self::MissingSelectorPath { path } => {
                write!(formatter, "loaded policy is missing selector {path}")
            }
            Self::UnexpectedSelectorPath { path } => {
                write!(
                    formatter,
                    "loaded policy contains unexpected selector {path}"
                )
            }
            Self::DuplicateEndpointIdentity => {
                formatter.write_str("loaded endpoint dependencies contain a duplicate identity")
            }
            Self::DuplicateEndpointSetDependencySource => formatter
                .write_str("loaded endpoint-set dependencies contain a duplicate source identity"),
            Self::DuplicateManifestEndpoint => {
                formatter.write_str("match-directory manifest contains a duplicate endpoint")
            }
            Self::DuplicateManifestPath => formatter
                .write_str("loaded policy contains duplicate match-directory dependency paths"),
            Self::DuplicatePrecedenceEdge => {
                formatter.write_str("precedence manifest contains a duplicate edge")
            }
            Self::SelectorHashMismatch { path } => {
                write!(
                    formatter,
                    "loaded selector {path} has a forged semantic hash"
                )
            }
            Self::ManifestHashMismatch { path } => {
                write!(
                    formatter,
                    "match-directory manifest {path} has a forged semantic hash"
                )
            }
            Self::InvalidResolvedModel { reason } => formatter.write_str(reason),
            Self::PrecedenceCycle { domain } => {
                write!(formatter, "{domain} precedence contains a cycle")
            }
            Self::ZeroCatalogVersion => {
                formatter.write_str("resolved catalog version must be at least 1")
            }
            Self::ResolvedAnalysisMismatch => formatter.write_str(
                "resolved taint/typestate value does not match the authored analysis variant",
            ),
            Self::CanonicalProjection(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for LoadedModelError {}

#[allow(clippy::too_many_arguments)]
fn validate_loaded_policy_model(
    definition: &PolicyDefinition,
    catalogs: &[ResolvedCatalogIdentity],
    selectors: &[ResolvedPolicySelector],
    dependencies: &[ResolvedEndpointDependency],
    manifests: &[ResolvedMatchDirectoryManifest],
    endpoint_set_dependencies: &[ResolvedEndpointSetDependency],
    precedence: &PolicyPrecedenceManifest,
    resolved_taint: Option<&ResolvedTaintPolicySpec>,
    resolved_without_flow: Option<&ResolvedTaintPolicySpec>,
    resolved_typestate: Option<&ResolvedTypestatePolicySpec>,
) -> Result<(), LoadedModelError> {
    for selector in selectors {
        let expected = match &selector.kind {
            ResolvedPolicySelectorKind::Query {
                schema_resolution,
                query,
                authored_query,
                ..
            } => {
                if query.to_canonical_query_plan_json()
                    != authored_query
                        .with_intrinsic_language_scopes()
                        .to_canonical_query_plan_json()
                {
                    return invalid("resolved effective selector differs from authored query");
                }
                if query.plan.contains_join() {
                    return Err(LoadedModelError::JoinNotSupportedInPolicy {
                        path: selector.path.clone(),
                    });
                }
                if u64::from(schema_resolution.version) != query.schema_version {
                    return Err(LoadedModelError::SelectorSchemaMismatch {
                        path: selector.path.clone(),
                        resolution: schema_resolution.version,
                        query: query.schema_version,
                    });
                }
                ResolvedSelectorSemanticHash::from_query(schema_resolution.version, authored_query)
            }
        };
        if selector.semantic_hash != expected {
            return Err(LoadedModelError::SelectorHashMismatch {
                path: selector.path.clone(),
            });
        }
    }

    let selector_by_path: HashMap<_, _> = selectors
        .iter()
        .map(|selector| (&selector.path, selector))
        .collect();
    validate_authored_policy_selectors(definition, &selector_by_path)?;
    let dependency_by_identity: HashMap<_, _> = dependencies
        .iter()
        .map(|dependency| (dependency.identity(), dependency))
        .collect();

    for catalog in catalogs {
        if catalog.version == 0 {
            return invalid("resolved catalog version must be at least 1");
        }
    }
    for dependency in dependencies {
        validate_role_taint(dependency.model().role, dependency.model().taint.as_ref())?;
        if dependency.definition_schema().version() == 0 {
            return invalid("resolved endpoint definition schema must be at least 1");
        }
        if dependency.origins().is_empty() {
            return invalid("resolved endpoint dependency requires provenance");
        }
        if contains_duplicates(dependency.origins().iter().cloned()) {
            return invalid("resolved endpoint origins must be duplicate-free");
        }
        validate_endpoint_set_origins(
            dependency.origins(),
            dependency.selector_path(),
            endpoint_set_dependencies,
        )?;
        if contains_duplicates(dependency.model().categories.iter().cloned()) {
            return invalid("resolved endpoint categories must be duplicate-free");
        }
        if contains_duplicates(dependency.model().supersedes.iter().cloned()) {
            return invalid("resolved endpoint supersedes must be duplicate-free");
        }
        if dependency
            .model()
            .supersedes
            .contains(dependency.identity())
        {
            return invalid("resolved endpoint cannot supersede itself");
        }
        let selector = selector_by_path
            .get(dependency.selector_path())
            .ok_or_else(|| LoadedModelError::MissingSelectorPath {
                path: dependency.selector_path().clone(),
            })?;
        if !ResolvedEndpointSelectorSchemas::from_selector(selector)
            .same_effective_versions(dependency.selector_schemas())
        {
            return invalid("endpoint dependency selector schema does not match its selector");
        }
        for target in &dependency.model().supersedes {
            if !dependency_by_identity.contains_key(target) {
                return invalid("endpoint supersedes target is not in the resolved dependency set");
            }
        }
        if let ResolvedEndpointIdentity::Catalog { catalog, .. } = dependency.identity()
            && !catalogs.contains(catalog)
        {
            return invalid("endpoint dependency references a catalog absent from the policy");
        }
    }

    for dependency in endpoint_set_dependencies {
        if dependency
            .entries
            .windows(2)
            .any(|entries| entries[0] >= entries[1])
        {
            return invalid("endpoint-set dependency entries must be sorted and unique");
        }
    }

    for manifest in manifests {
        if manifest
            .selected()
            .windows(2)
            .any(|entries| entries[0].identity >= entries[1].identity)
        {
            return invalid("match-directory manifest entries must be identity-sorted and unique");
        }
        let expected = MatchSetManifestHash::from_resolved_selection(
            manifest.scope(),
            manifest.role(),
            manifest.categories(),
            manifest.selected(),
        );
        if manifest.semantic_hash() != expected {
            return Err(LoadedModelError::ManifestHashMismatch {
                path: manifest.path().clone(),
            });
        }
        for entry in manifest.selected() {
            let dependency = dependency_by_identity.get(&entry.identity).ok_or(
                LoadedModelError::InvalidResolvedModel {
                    reason: "match-directory manifest endpoint is absent from dependencies",
                },
            )?;
            if dependency.definition_schema().version() != entry.definition_schema.version()
                || !dependency
                    .selector_schemas()
                    .same_effective_versions(&entry.selector_schemas)
                || dependency.semantic_hash() != entry.semantic_hash
                || dependency.analysis_projection_hash() != entry.analysis_projection_hash
            {
                return invalid(
                    "match-directory manifest endpoint differs from its resolved dependency",
                );
            }
        }
    }

    match (&definition.analysis, resolved_taint, resolved_typestate) {
        (PolicyAnalysis::Match { .. } | PolicyAnalysis::Assertion { .. }, None, None) => {
            if !catalogs.is_empty()
                || !dependencies.is_empty()
                || !manifests.is_empty()
                || !endpoint_set_dependencies.is_empty()
                || !precedence.edges.is_empty()
            {
                return invalid("selector-only policies cannot retain composition dependencies");
            }
        }
        (
            PolicyAnalysis::Taint { spec: authored } | PolicyAnalysis::Flow { spec: authored },
            Some(resolved),
            None,
        ) => {
            validate_resolved_taint(
                definition,
                authored,
                resolved,
                catalogs,
                dependencies,
                manifests,
                endpoint_set_dependencies,
                resolved_without_flow,
            )?;
        }
        (PolicyAnalysis::Typestate { spec: authored }, None, Some(resolved)) => {
            validate_resolved_typestate(
                &definition.metadata.id,
                authored,
                resolved,
                dependencies,
                manifests,
                selectors,
                endpoint_set_dependencies,
            )?;
        }
        _ => return Err(LoadedModelError::ResolvedAnalysisMismatch),
    }
    validate_precedence(precedence, dependencies, resolved_taint, resolved_typestate)
}

fn validate_resolved_guard_barriers(
    authored: &PolicyGuardConfiguration,
    resolved: &[ResolvedTaintGuardBarrier],
    segments: TaintSetSegments,
) -> Result<(), LoadedModelError> {
    if authored.barriers.len() != resolved.len()
        || contains_duplicates(resolved.iter().map(|guard| guard.definition.id.clone()))
    {
        return invalid("resolved guard barriers differ from the authored set");
    }
    for guard in &authored.barriers {
        let Some(selected) = resolved
            .iter()
            .find(|selected| selected.definition.id == guard.id)
        else {
            return invalid("authored guard barrier is absent from the resolved plan");
        };
        let expected_path = selector_path(&guard_barrier_selector_path(
            segments.guard_barriers,
            &guard.id,
        ))?;
        if selected.selector_path != expected_path
            || crate::canonical::guard_barrier_to_json(&selected.definition)
                != crate::canonical::guard_barrier_to_json(guard)
        {
            return invalid("resolved guard barrier differs from its authored definition");
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_resolved_taint(
    definition: &PolicyDefinition,
    authored: &TaintPolicySpec,
    resolved: &ResolvedTaintPolicySpec,
    catalogs: &[ResolvedCatalogIdentity],
    dependencies: &[ResolvedEndpointDependency],
    manifests: &[ResolvedMatchDirectoryManifest],
    endpoint_set_dependencies: &[ResolvedEndpointSetDependency],
    resolved_without_flow: Option<&ResolvedTaintPolicySpec>,
) -> Result<(), LoadedModelError> {
    let policy_id = &definition.metadata.id;
    let segments = definition.analysis.set_segments();
    validate_resolved_guard_barriers(&authored.guards, &resolved.guard_barriers, segments)?;
    let mut authored_threat_models = authored.threat_models.clone();
    authored_threat_models.sort();
    authored_threat_models.dedup();
    if authored.mode != resolved.mode
        || authored.call_modeling != resolved.call_modeling
        || authored_threat_models != resolved.threat_models
    {
        return invalid(
            "resolved taint mode/call modeling/threat-model selection differs from the authored policy",
        );
    }
    if resolved.sources.is_empty() && authored.sources.include_files.is_empty()
        || resolved.sinks.is_empty() && authored.sinks.include_files.is_empty()
    {
        return invalid("resolved taint policy requires non-empty source and sink sets");
    }
    if contains_duplicates(
        resolved
            .sanitizers
            .iter()
            .map(|entry| entry.identity.clone())
            .chain(
                resolved
                    .transforms
                    .iter()
                    .map(|entry| entry.identity.clone()),
            )
            .chain(
                resolved
                    .external_models
                    .iter()
                    .map(|entry| entry.identity.clone()),
            )
            .chain(
                resolved
                    .store_writes
                    .iter()
                    .map(|entry| entry.identity.clone()),
            )
            .chain(
                resolved
                    .store_reads
                    .iter()
                    .map(|entry| entry.identity.clone()),
            ),
    ) {
        return invalid("resolved auxiliary taint identities must be globally unique");
    }
    for entry in &resolved.sanitizers {
        validate_resolved_auxiliary(
            entry,
            segments.sanitizers,
            policy_id,
            catalogs,
            endpoint_set_dependencies,
        )?;
    }
    for entry in &resolved.transforms {
        validate_resolved_auxiliary(
            entry,
            segments.transforms,
            policy_id,
            catalogs,
            endpoint_set_dependencies,
        )?;
    }
    for entry in &resolved.external_models {
        validate_resolved_auxiliary(
            entry,
            segments.external_models,
            policy_id,
            catalogs,
            endpoint_set_dependencies,
        )?;
    }
    for entry in &resolved.store_writes {
        validate_resolved_auxiliary(
            entry,
            segments.stores,
            policy_id,
            catalogs,
            endpoint_set_dependencies,
        )?;
    }
    for entry in &resolved.store_reads {
        validate_resolved_auxiliary(
            entry,
            segments.stores,
            policy_id,
            catalogs,
            endpoint_set_dependencies,
        )?;
    }
    let endpoint_identities = resolved
        .sources
        .iter()
        .map(|endpoint| endpoint.identity.clone())
        .chain(
            resolved
                .sinks
                .iter()
                .map(|endpoint| endpoint.identity.clone()),
        )
        .chain(
            resolved
                .entry_points
                .iter()
                .map(|endpoint| endpoint.identity.clone()),
        )
        .chain(resolved_without_flow.into_iter().flat_map(|secondary| {
            secondary
                .sources
                .iter()
                .map(|endpoint| endpoint.identity.clone())
        }))
        .collect::<Vec<_>>();
    if contains_duplicates(endpoint_identities.iter().cloned()) {
        return invalid("resolved taint source/sink identities must be globally unique");
    }
    let dependency_identities = dependencies
        .iter()
        .map(|dependency| dependency.identity().clone())
        .collect::<HashSet<_>>();
    if endpoint_identities.iter().cloned().collect::<HashSet<_>>() != dependency_identities {
        return invalid("resolved taint endpoints and dependency identities must match exactly");
    }

    let dependencies_by_identity: HashMap<_, _> = dependencies
        .iter()
        .map(|dependency| (dependency.identity(), dependency))
        .collect();
    for endpoint in &resolved.sources {
        validate_resolved_taint_source(endpoint, &dependencies_by_identity)?;
    }
    for endpoint in &resolved.sinks {
        validate_resolved_taint_sink(endpoint, &dependencies_by_identity)?;
    }
    if let Some(secondary) = resolved_without_flow {
        let authored_secondary = authored
            .without_flow
            .as_ref()
            .ok_or(LoadedModelError::ResolvedAnalysisMismatch)?;
        if secondary.mode != authored.mode
            || secondary.call_modeling != authored.call_modeling
            || secondary.threat_models != resolved.threat_models
            || !secondary.sinks.is_empty()
            || !secondary.entry_points.is_empty()
            || !secondary.execution_roots.is_empty()
            || !secondary.store_writes.is_empty()
            || !secondary.store_reads.is_empty()
            || secondary.sources.len() != authored_secondary.sources.entries.len()
            || secondary.sanitizers.len() != authored_secondary.sanitizers.entries.len()
            || secondary.barriers.len() != authored_secondary.barriers.entries.len()
            || secondary.transforms.len() != authored_secondary.transforms.entries.len()
            || secondary.external_models.len() != authored_secondary.external_models.entries.len()
        {
            return invalid("resolved without-flow plan differs from the authored clause");
        }
        for endpoint in &secondary.sources {
            validate_resolved_taint_source(endpoint, &dependencies_by_identity)?;
        }
        for source in &authored_secondary.sources.entries {
            let identity = ResolvedEndpointIdentity::Local {
                policy_id: policy_id.clone(),
                entry_id: source.id.clone(),
            };
            let endpoint = secondary
                .sources
                .iter()
                .find(|endpoint| endpoint.identity == identity)
                .ok_or(LoadedModelError::InvalidResolvedModel {
                    reason: "authored without-flow source is absent from the resolved plan",
                })?;
            let path = selector_path(&taint_entry_selector_path(
                WITHOUT_FLOW_SET_SEGMENTS.sources,
                source.id.as_str(),
            ))?;
            if endpoint.definition.display_name != source.display_name
                || !same_set(&endpoint.definition.categories, &source.categories)
                || endpoint.definition.selector_path != path
                || endpoint.definition.bind != source.bind
                || !same_set(&endpoint.definition.labels, &source.labels)
                || endpoint.definition.threat_model != source.threat_model
                || endpoint.definition.evidence != source.evidence
            {
                return invalid(
                    "resolved without-flow source differs from its authored definition",
                );
            }
        }
        validate_resolved_guard_barriers(
            &authored_secondary.guards,
            &secondary.guard_barriers,
            WITHOUT_FLOW_SET_SEGMENTS,
        )?;
        for sanitizer in &authored_secondary.sanitizers.entries {
            let identity = ResolvedEndpointIdentity::Local {
                policy_id: policy_id.clone(),
                entry_id: sanitizer.id.clone(),
            };
            let entry = secondary
                .sanitizers
                .iter()
                .find(|entry| entry.identity == identity)
                .ok_or(LoadedModelError::InvalidResolvedModel {
                    reason: "authored without-flow sanitizer is absent from the resolved plan",
                })?;
            if crate::canonical::sanitizer_kind_to_json(&entry.definition.kind)
                != crate::canonical::sanitizer_kind_to_json(&sanitizer.kind)
                || !same_set(&entry.definition.removes, &sanitizer.removes)
            {
                return invalid(
                    "resolved without-flow sanitizer differs from its authored definition",
                );
            }
        }
        for barrier in &authored_secondary.barriers.entries {
            if !secondary
                .barriers
                .iter()
                .any(|entry| entry.id == barrier.id && entry.value_type == barrier.value_type)
            {
                return invalid(
                    "resolved without-flow barrier differs from its authored definition",
                );
            }
        }
        for transform in &authored_secondary.transforms.entries {
            let identity = ResolvedEndpointIdentity::Local {
                policy_id: policy_id.clone(),
                entry_id: transform.id.clone(),
            };
            let entry = secondary
                .transforms
                .iter()
                .find(|entry| entry.identity == identity)
                .ok_or(LoadedModelError::InvalidResolvedModel {
                    reason: "authored without-flow transform is absent from the resolved plan",
                })?;
            if entry.definition.input != transform.input
                || entry.definition.output != transform.output
                || !same_set(&entry.definition.removes, &transform.removes)
                || !same_set(&entry.definition.adds, &transform.adds)
            {
                return invalid(
                    "resolved without-flow transform differs from its authored definition",
                );
            }
        }
        for model in &authored_secondary.external_models.entries {
            let identity = ResolvedEndpointIdentity::Local {
                policy_id: policy_id.clone(),
                entry_id: model.id.clone(),
            };
            let entry = secondary
                .external_models
                .iter()
                .find(|entry| entry.identity == identity)
                .ok_or(LoadedModelError::InvalidResolvedModel {
                    reason: "authored without-flow external model is absent from the resolved plan",
                })?;
            if !same_unordered(&entry.definition.transfers, &model.transfers) {
                return invalid(
                    "resolved without-flow external model differs from its authored definition",
                );
            }
        }
    }
    if resolved.execution_roots.len()
        != authored
            .entry_points
            .entries
            .iter()
            .filter(|entry| matches!(entry.binding, TaintEntryPointBinding::ExecutionRoot))
            .count()
        || resolved.entry_points.len()
            != authored
                .entry_points
                .entries
                .iter()
                .filter(|entry| {
                    matches!(
                        entry.binding,
                        TaintEntryPointBinding::ParameterSource { .. }
                    )
                })
                .count()
        || contains_duplicates(
            resolved
                .execution_roots
                .iter()
                .map(|root| root.identity.clone()),
        )
    {
        return invalid("resolved entry variants differ from authored entry points");
    }
    for endpoint in &resolved.entry_points {
        validate_resolved_taint_source(endpoint, &dependencies_by_identity)?;
    }

    for entry_point in &authored.entry_points.entries {
        let identity = ResolvedEndpointIdentity::Local {
            policy_id: policy_id.clone(),
            entry_id: entry_point.id.clone(),
        };
        let TaintEntryPointBinding::ParameterSource { parameter, labels } = &entry_point.binding
        else {
            let expected_path = PolicySelectorPath::new(taint_entry_selector_path(
                segments.entry_points,
                entry_point.id.as_str(),
            ))
            .map_err(|error| LoadedModelError::CanonicalProjection(error.to_string()))?;
            if !resolved
                .execution_roots
                .iter()
                .any(|root| root.identity == identity && root.selector_path == expected_path)
            {
                return invalid("authored execution root is absent from the resolved plan");
            }
            continue;
        };
        let Some(endpoint) = resolved
            .entry_points
            .iter()
            .find(|endpoint| endpoint.identity == identity)
        else {
            return invalid(
                "authored local taint entry point is absent from the resolved entry-point set",
            );
        };
        let expected_path = PolicySelectorPath::new(taint_entry_selector_path(
            segments.entry_points,
            entry_point.id.as_str(),
        ))
        .map_err(|error| LoadedModelError::CanonicalProjection(error.to_string()))?;
        if endpoint.definition.display_name != entry_point.id.as_str()
            || !endpoint.definition.categories.is_empty()
            || endpoint.definition.selector_path != expected_path
            || endpoint.definition.bind != *parameter
            || !same_set(&endpoint.definition.labels, labels)
            || endpoint.definition.evidence.is_some()
        {
            return invalid(
                "resolved local taint entry point differs from its authored definition",
            );
        }
    }

    for source in &authored.sources.entries {
        let identity = ResolvedEndpointIdentity::Local {
            policy_id: policy_id.clone(),
            entry_id: source.id.clone(),
        };
        let Some(endpoint) = resolved
            .sources
            .iter()
            .find(|endpoint| endpoint.identity == identity)
        else {
            return invalid("authored local taint source is absent from the resolved source set");
        };
        let expected_path = PolicySelectorPath::new(taint_entry_selector_path(
            segments.sources,
            source.id.as_str(),
        ))
        .map_err(|error| LoadedModelError::CanonicalProjection(error.to_string()))?;
        if endpoint.definition.display_name != source.display_name
            || !same_set(&endpoint.definition.categories, &source.categories)
            || endpoint.definition.selector_path != expected_path
            || endpoint.definition.bind != source.bind
            || !same_set(&endpoint.definition.labels, &source.labels)
            || endpoint.definition.threat_model != source.threat_model
            || endpoint.definition.evidence != source.evidence
        {
            return invalid("resolved local taint source differs from its authored definition");
        }
    }
    for sink in &authored.sinks.entries {
        let identity = ResolvedEndpointIdentity::Local {
            policy_id: policy_id.clone(),
            entry_id: sink.id.clone(),
        };
        let Some(endpoint) = resolved
            .sinks
            .iter()
            .find(|endpoint| endpoint.identity == identity)
        else {
            return invalid("authored local taint sink is absent from the resolved sink set");
        };
        let expected_path =
            PolicySelectorPath::new(taint_entry_selector_path(segments.sinks, sink.id.as_str()))
                .map_err(|error| LoadedModelError::CanonicalProjection(error.to_string()))?;
        if endpoint.definition.display_name != sink.display_name
            || !same_set(&endpoint.definition.categories, &sink.categories)
            || endpoint.definition.selector_path != expected_path
            || endpoint.definition.dangerous_operand != sink.dangerous_operand
            || !same_set(&endpoint.definition.accepts, &sink.accepts)
            || !same_set(&endpoint.definition.tags, &sink.tags)
            || !same_set(&endpoint.definition.impacts, &sink.impacts)
        {
            return invalid("resolved local taint sink differs from its authored definition");
        }
    }

    for authored_entry in &authored.barriers.entries {
        let entry = resolved
            .barriers
            .iter()
            .find(|entry| entry.id == authored_entry.id)
            .ok_or(LoadedModelError::InvalidResolvedModel {
                reason: "authored value-type barrier is absent from the resolved set",
            })?;
        if entry.value_type != authored_entry.value_type {
            return invalid("resolved value-type barrier differs from its authored definition");
        }
    }
    for authored_entry in &authored.sanitizers.entries {
        let identity = ResolvedEndpointIdentity::Local {
            policy_id: policy_id.clone(),
            entry_id: authored_entry.id.clone(),
        };
        let resolved_entry = resolved
            .sanitizers
            .iter()
            .find(|entry| entry.identity == identity)
            .ok_or(LoadedModelError::InvalidResolvedModel {
                reason: "authored local sanitizer is absent from the resolved sanitizer set",
            })?;
        if crate::canonical::sanitizer_kind_to_json(&resolved_entry.definition.kind)
            != crate::canonical::sanitizer_kind_to_json(&authored_entry.kind)
            || !same_set(&resolved_entry.definition.removes, &authored_entry.removes)
        {
            return invalid("resolved local sanitizer differs from its authored definition");
        }
    }
    for authored_entry in &authored.transforms.entries {
        let identity = ResolvedEndpointIdentity::Local {
            policy_id: policy_id.clone(),
            entry_id: authored_entry.id.clone(),
        };
        let resolved_entry = resolved
            .transforms
            .iter()
            .find(|entry| entry.identity == identity)
            .ok_or(LoadedModelError::InvalidResolvedModel {
                reason: "authored local transform is absent from the resolved transform set",
            })?;
        if resolved_entry.definition.input != authored_entry.input
            || resolved_entry.definition.output != authored_entry.output
            || !same_set(&resolved_entry.definition.removes, &authored_entry.removes)
            || !same_set(&resolved_entry.definition.adds, &authored_entry.adds)
        {
            return invalid("resolved local transform differs from its authored definition");
        }
    }
    for authored_entry in &authored.external_models.entries {
        let identity = ResolvedEndpointIdentity::Local {
            policy_id: policy_id.clone(),
            entry_id: authored_entry.id.clone(),
        };
        let resolved_entry = resolved
            .external_models
            .iter()
            .find(|entry| entry.identity == identity)
            .ok_or(LoadedModelError::InvalidResolvedModel {
                reason:
                    "authored local external model is absent from the resolved external-model set",
            })?;
        if !same_unordered(
            &resolved_entry.definition.transfers,
            &authored_entry.transfers,
        ) {
            return invalid("resolved local external model differs from its authored definition");
        }
    }

    // Stores compose only from local entries, so the resolved sets are exactly
    // the authored ones.
    if resolved.store_writes.len() != authored.store_writes.len()
        || resolved.store_reads.len() != authored.store_reads.len()
    {
        return invalid("resolved store entry counts differ from the authored policy");
    }
    for authored_entry in &authored.store_writes {
        let identity = ResolvedEndpointIdentity::Local {
            policy_id: policy_id.clone(),
            entry_id: authored_entry.id.clone(),
        };
        let resolved_entry = resolved
            .store_writes
            .iter()
            .find(|entry| entry.identity == identity)
            .ok_or(LoadedModelError::InvalidResolvedModel {
                reason: "authored local store-write is absent from the resolved store set",
            })?;
        if resolved_entry.definition.store != authored_entry.store
            || resolved_entry.definition.key != authored_entry.key
            || resolved_entry.definition.instance != authored_entry.instance
            || resolved_entry.definition.input != authored_entry.input
        {
            return invalid("resolved local store-write differs from its authored definition");
        }
    }
    for authored_entry in &authored.store_reads {
        let identity = ResolvedEndpointIdentity::Local {
            policy_id: policy_id.clone(),
            entry_id: authored_entry.id.clone(),
        };
        let resolved_entry = resolved
            .store_reads
            .iter()
            .find(|entry| entry.identity == identity)
            .ok_or(LoadedModelError::InvalidResolvedModel {
                reason: "authored local store-read is absent from the resolved store set",
            })?;
        if resolved_entry.definition.store != authored_entry.store
            || resolved_entry.definition.key != authored_entry.key
            || resolved_entry.definition.instance != authored_entry.instance
            || resolved_entry.definition.output != authored_entry.output
        {
            return invalid("resolved local store-read differs from its authored definition");
        }
    }

    let authored_combinations = authored
        .finding_combinations
        .iter()
        .map(|combination| combination.id.clone())
        .collect::<HashSet<_>>();
    let resolved_combinations = resolved
        .finding_combinations
        .iter()
        .map(|combination| combination.id.clone())
        .collect::<Vec<_>>();
    if contains_duplicates(resolved_combinations.iter().cloned())
        || authored_combinations
            != resolved_combinations
                .iter()
                .cloned()
                .collect::<HashSet<_>>()
    {
        return invalid("resolved finding-combination IDs differ from authored IDs");
    }
    for combination in &resolved.finding_combinations {
        if combination.source_endpoints.is_empty() || combination.sink_endpoints.is_empty() {
            return invalid("resolved finding combination requires non-empty source and sink sets");
        }
        if contains_duplicates(combination.source_endpoints.iter().cloned())
            || contains_duplicates(combination.sink_endpoints.iter().cloned())
            || contains_duplicates(combination.supersedes.iter().cloned())
        {
            return invalid("resolved finding-combination sets must be duplicate-free");
        }
        if !combination.source_endpoints.iter().all(|identity| {
            resolved
                .sources
                .iter()
                .any(|source| source.identity == *identity)
        }) || !combination
            .sink_endpoints
            .iter()
            .all(|identity| resolved.sinks.iter().any(|sink| sink.identity == *identity))
        {
            return invalid("resolved finding combination references an endpoint outside its side");
        }
        let authored_combination = authored
            .finding_combinations
            .iter()
            .find(|candidate| candidate.id == combination.id)
            .expect("resolved combination ID closure checked above");
        if combination.message != authored_combination.message
            || combination.severity != authored_combination.severity
            || !same_unordered(
                &combination.add_classifications,
                &authored_combination.add_classifications,
            )
            || !same_set(&combination.supersedes, &authored_combination.supersedes)
        {
            return invalid(
                "resolved finding-combination presentation differs from authored policy",
            );
        }
    }

    if normalized_catalogs(&resolved.catalogs) != normalized_catalogs(catalogs) {
        return invalid("resolved taint catalog manifest differs from the loaded policy");
    }
    for reference in authored
        .sources
        .include_sets
        .iter()
        .chain(authored.sinks.include_sets.iter())
        .chain(authored.sanitizers.include_sets.iter())
        .chain(authored.transforms.include_sets.iter())
        .chain(authored.external_models.include_sets.iter())
    {
        let CatalogRef::Named {
            name,
            version,
            sha256,
        } = reference
        else {
            continue;
        };
        let catalog = catalogs
            .iter()
            .find(|catalog| &catalog.name == name && &catalog.version == version);
        let Some(catalog) = catalog else {
            return invalid("authored catalog reference is absent from the resolved catalog set");
        };
        if sha256.is_some_and(|pin| pin != catalog.semantic_hash) {
            return invalid("authored catalog hash pin differs from the resolved catalog");
        }
    }
    if manifest_hashes(&resolved.match_manifests) != manifest_hashes(manifests) {
        return invalid("resolved taint match manifests differ from the loaded policy");
    }
    Ok(())
}

fn validate_resolved_taint_source(
    endpoint: &ResolvedTaintEndpoint<ResolvedTaintSourceDefinition>,
    dependencies: &HashMap<&ResolvedEndpointIdentity, &ResolvedEndpointDependency>,
) -> Result<(), LoadedModelError> {
    if !taint_endpoint_origins_are_valid(&endpoint.origins) {
        return invalid("resolved taint source requires duplicate-free provenance");
    }
    if endpoint.definition.labels.is_empty()
        || contains_duplicates(endpoint.definition.labels.iter().cloned())
        || contains_duplicates(endpoint.definition.categories.iter().cloned())
    {
        return invalid("resolved taint source labels/categories are invalid");
    }
    let dependency =
        dependencies
            .get(&endpoint.identity)
            .ok_or(LoadedModelError::InvalidResolvedModel {
                reason: "resolved taint source has no endpoint dependency",
            })?;
    let EndpointTaintSemantics::Source {
        labels,
        threat_model,
        evidence,
    } = dependency
        .model()
        .taint
        .as_ref()
        .ok_or(LoadedModelError::InvalidResolvedModel {
            reason: "resolved taint source dependency has no source semantics",
        })?
    else {
        return invalid("resolved taint source dependency has sink semantics");
    };
    if !taint_endpoint_matches_dependency(endpoint, dependency, EndpointRole::Source)
        || !same_set(&endpoint.definition.labels, labels)
        || endpoint.definition.threat_model != *threat_model
        || endpoint.definition.evidence != *evidence
    {
        return invalid("resolved taint source differs from its endpoint dependency");
    }
    Ok(())
}

fn validate_resolved_taint_sink(
    endpoint: &ResolvedTaintEndpoint<ResolvedTaintSinkDefinition>,
    dependencies: &HashMap<&ResolvedEndpointIdentity, &ResolvedEndpointDependency>,
) -> Result<(), LoadedModelError> {
    if !taint_endpoint_origins_are_valid(&endpoint.origins) {
        return invalid("resolved taint sink requires duplicate-free provenance");
    }
    if endpoint.definition.accepts.is_empty()
        || contains_duplicates(endpoint.definition.accepts.iter().cloned())
        || contains_duplicates(endpoint.definition.categories.iter().cloned())
        || contains_duplicates(endpoint.definition.tags.iter().cloned())
        || contains_duplicates(endpoint.definition.impacts.iter().cloned())
    {
        return invalid("resolved taint sink accepts/categories/tags/impacts are invalid");
    }
    let dependency =
        dependencies
            .get(&endpoint.identity)
            .ok_or(LoadedModelError::InvalidResolvedModel {
                reason: "resolved taint sink has no endpoint dependency",
            })?;
    let EndpointTaintSemantics::Sink {
        accepts,
        tags,
        impacts,
    } = dependency
        .model()
        .taint
        .as_ref()
        .ok_or(LoadedModelError::InvalidResolvedModel {
            reason: "resolved taint sink dependency has no sink semantics",
        })?
    else {
        return invalid("resolved taint sink dependency has source semantics");
    };
    if !taint_endpoint_matches_dependency(endpoint, dependency, EndpointRole::Sink)
        || !same_set(&endpoint.definition.accepts, accepts)
        || !same_set(&endpoint.definition.tags, tags)
        || !same_set(&endpoint.definition.impacts, impacts)
    {
        return invalid("resolved taint sink differs from its endpoint dependency");
    }
    Ok(())
}

fn taint_endpoint_origins_are_valid(origins: &[EndpointOrigin]) -> bool {
    !origins.is_empty() && !contains_duplicates(origins.iter().cloned())
}

fn taint_endpoint_matches_dependency<T: ResolvedTaintEndpointDefinition>(
    endpoint: &ResolvedTaintEndpoint<T>,
    dependency: &ResolvedEndpointDependency,
    role: EndpointRole,
) -> bool {
    dependency.model().role == role
        && endpoint.semantic_hash == dependency.semantic_hash()
        && endpoint.analysis_projection_hash == dependency.analysis_projection_hash()
        && endpoint.definition.selector_path() == dependency.selector_path()
        && endpoint.definition.display_name() == dependency.model().display_name
        && same_set(
            endpoint.definition.categories(),
            &dependency.model().categories,
        )
        && endpoint.definition.binding() == &endpoint_binding_to_port(&dependency.model().binding)
        && same_set(&endpoint.origins, dependency.origins())
}

fn validate_resolved_typestate(
    policy_id: &PolicyId,
    authored: &TypestatePolicySpec,
    resolved: &ResolvedTypestatePolicySpec,
    dependencies: &[ResolvedEndpointDependency],
    manifests: &[ResolvedMatchDirectoryManifest],
    selectors: &[ResolvedPolicySelector],
    endpoint_set_dependencies: &[ResolvedEndpointSetDependency],
) -> Result<(), LoadedModelError> {
    if resolved.mode != authored.mode
        || resolved.call_modeling != authored.call_modeling
        || resolved.uncertainty != authored.uncertainty
    {
        return invalid(
            "resolved typestate mode/call modeling/uncertainty differs from the authored policy",
        );
    }
    if resolved.subjects.is_empty() {
        return invalid("resolved typestate policy requires at least one subject");
    }
    if contains_duplicates(
        resolved
            .subjects
            .iter()
            .map(|subject| subject.identity.clone()),
    ) {
        return invalid("resolved typestate subject identities must be unique");
    }
    if !same_dependency_manifest(&resolved.endpoint_dependencies, dependencies) {
        return invalid("resolved typestate dependency manifest differs from the loaded policy");
    }
    if manifest_hashes(&resolved.match_manifests) != manifest_hashes(manifests) {
        return invalid("resolved typestate match manifests differ from the loaded policy");
    }
    let dependency_by_identity: HashMap<_, _> = dependencies
        .iter()
        .map(|dependency| (dependency.identity(), dependency))
        .collect();
    let subject_identities: HashSet<_> = resolved
        .subjects
        .iter()
        .map(|subject| subject.identity.clone())
        .collect();
    for subject in &resolved.subjects {
        validate_endpoint_set_origins(
            &subject.origins,
            &subject.selector_path,
            endpoint_set_dependencies,
        )?;
        let dependency = dependency_by_identity.get(&subject.identity).ok_or(
            LoadedModelError::InvalidResolvedModel {
                reason: "resolved typestate subject has no dependency",
            },
        )?;
        if subject.origins.is_empty()
            || contains_duplicates(subject.origins.iter().cloned())
            || dependency.model().role != EndpointRole::Source
            || matches!(
                dependency.model().taint,
                Some(EndpointTaintSemantics::Sink { .. })
            )
            || &subject.selector_path != dependency.selector_path()
            || subject.semantic_hash != dependency.semantic_hash()
            || subject.analysis_projection_hash != dependency.analysis_projection_hash()
            || resolved_binding_to_endpoint(&subject.binding) != dependency.model().binding
            || !same_set(&subject.origins, dependency.origins())
        {
            return invalid("resolved typestate subject differs from its endpoint dependency");
        }
    }
    for authored_subject in &authored.subjects.entries {
        let identity = ResolvedEndpointIdentity::Local {
            policy_id: policy_id.clone(),
            entry_id: authored_subject.id.clone(),
        };
        if !subject_identities.contains(&identity) {
            return invalid("authored local typestate subject is absent from resolved subjects");
        }
        let resolved_subject = resolved
            .subjects
            .iter()
            .find(|subject| subject.identity == identity)
            .expect("authored subject inclusion checked above");
        if resolved_subject.binding != seed_binding_to_resolved(&authored_subject.subject) {
            return invalid(
                "resolved local typestate subject binding differs from authored binding",
            );
        }
    }

    validate_typestate_automaton(
        &authored.automaton,
        &resolved.automaton,
        &subject_identities,
        &dependency_by_identity,
        selectors,
    )?;
    let expected_hash = TypestateAuthoringProjectionHash::from_spec(resolved)?;
    if resolved.authoring_projection_hash != expected_hash {
        return invalid("resolved typestate authoring projection hash is forged");
    }
    Ok(())
}

fn validate_typestate_automaton(
    authored: &TypestateAutomatonSpec,
    resolved: &ResolvedTypestateAutomatonSpec,
    subject_identities: &HashSet<ResolvedEndpointIdentity>,
    dependencies: &HashMap<&ResolvedEndpointIdentity, &ResolvedEndpointDependency>,
    selectors: &[ResolvedPolicySelector],
) -> Result<(), LoadedModelError> {
    if resolved.states.is_empty()
        || resolved.accepting_states.is_empty()
        || resolved.error_states.is_empty()
        || contains_duplicates(resolved.states.iter().cloned())
        || contains_duplicates(resolved.accepting_states.iter().cloned())
        || contains_duplicates(resolved.error_states.iter().cloned())
    {
        return invalid("resolved typestate state sets are invalid");
    }
    let states: HashSet<_> = resolved.states.iter().cloned().collect();
    let accepting: HashSet<_> = resolved.accepting_states.iter().cloned().collect();
    let errors: HashSet<_> = resolved.error_states.iter().cloned().collect();
    if !states.contains(&resolved.initial)
        || !accepting.is_subset(&states)
        || !errors.is_subset(&states)
        || !accepting.is_disjoint(&errors)
    {
        return invalid("resolved typestate states violate initial/accepting/error closure");
    }
    if !same_set(&resolved.states, &authored.states)
        || resolved.initial != authored.initial
        || !same_set(&resolved.accepting_states, &authored.accepting_states)
        || !same_set(&resolved.error_states, &authored.error_states)
    {
        return invalid("resolved typestate state graph differs from the authored graph");
    }
    if resolved.transfers.len() != authored.transfers.len() {
        return invalid("resolved state transfers differ from authored transfers");
    }
    for transfer in &authored.transfers {
        let path = typestate_transfer_selector_path(&transfer.id);
        if !resolved.transfers.iter().any(|candidate| {
            candidate.id == transfer.id
                && candidate.from == transfer.from
                && candidate.selector_path.as_str() == path
        }) {
            return invalid("resolved state transfer differs from its authored declaration");
        }
    }
    if resolved.event_set != authored.event_set {
        return invalid("resolved typestate event set differs from the authored declaration");
    }

    let event_ids = resolved
        .events
        .iter()
        .map(|event| event.id.clone())
        .collect::<Vec<_>>();
    if contains_duplicates(event_ids.iter().cloned())
        || event_ids.iter().cloned().collect::<HashSet<_>>()
            != authored
                .events
                .iter()
                .map(|event| event.id.clone())
                .collect()
    {
        return invalid("resolved typestate event IDs differ from authored IDs");
    }
    for event in &resolved.events {
        if contains_duplicates(event.applies_to_subjects.iter().cloned())
            || contains_duplicates(event.supersedes.iter().cloned())
            || !event
                .applies_to_subjects
                .iter()
                .all(|identity| subject_identities.contains(identity))
        {
            return invalid("resolved typestate event subject/supersedes set is invalid");
        }
        validate_event_trigger(&event.trigger, dependencies, selectors)?;
        let authored_event = authored
            .events
            .iter()
            .find(|candidate| candidate.id == event.id)
            .expect("resolved event ID closure checked above");
        if !same_set(&event.supersedes, &authored_event.supersedes)
            || event.semantic_effect != authored_event.semantic_effect
            || !event_trigger_matches_authored(
                &event.trigger,
                &authored_event.trigger,
                dependencies,
            )
        {
            return invalid("resolved typestate event differs from its authored declaration");
        }
    }

    let expectation_ids = resolved
        .terminal_expectations
        .iter()
        .map(|expectation| expectation.id.clone())
        .collect::<Vec<_>>();
    if contains_duplicates(expectation_ids.iter().cloned())
        || expectation_ids.iter().cloned().collect::<HashSet<_>>()
            != authored
                .terminal_expectations
                .iter()
                .map(|expectation| expectation.id.clone())
                .collect()
    {
        return invalid("resolved typestate expectation IDs differ from authored IDs");
    }
    for expectation in &resolved.terminal_expectations {
        if expectation.expected_states.is_empty()
            || contains_duplicates(expectation.applies_to_subjects.iter().cloned())
            || contains_duplicates(expectation.expected_states.iter().cloned())
            || contains_duplicates(expectation.supersedes.iter().cloned())
            || !expectation
                .applies_to_subjects
                .iter()
                .all(|identity| subject_identities.contains(identity))
            || !expectation
                .expected_states
                .iter()
                .all(|state| accepting.contains(state))
        {
            return invalid("resolved typestate terminal expectation is invalid");
        }
        validate_terminal_trigger(&expectation.trigger, dependencies)?;
        let authored_expectation = authored
            .terminal_expectations
            .iter()
            .find(|candidate| candidate.id == expectation.id)
            .expect("resolved expectation ID closure checked above");
        if !same_set(
            &expectation.expected_states,
            &authored_expectation.expected_states,
        ) || !same_set(&expectation.supersedes, &authored_expectation.supersedes)
            || !terminal_trigger_matches_authored(
                &expectation.trigger,
                &authored_expectation.trigger,
                dependencies,
            )
        {
            return invalid(
                "resolved typestate terminal expectation differs from authored declaration",
            );
        }
    }

    let event_set: HashSet<_> = event_ids.into_iter().collect();
    let mut transition_keys = HashSet::new();
    for transition in &resolved.transitions {
        if !states.contains(&transition.from)
            || !states.contains(&transition.to)
            || !event_set.contains(&transition.on)
            || !transition_keys.insert((transition.from.clone(), transition.on.clone()))
        {
            return invalid("resolved typestate transition is invalid or nondeterministic");
        }
    }
    if resolved.transitions != authored.transitions {
        return invalid("resolved typestate transitions differ from authored transitions");
    }
    Ok(())
}

fn validate_event_trigger(
    trigger: &ResolvedTypestateEventTrigger,
    dependencies: &HashMap<&ResolvedEndpointIdentity, &ResolvedEndpointDependency>,
    selectors: &[ResolvedPolicySelector],
) -> Result<(), LoadedModelError> {
    match trigger {
        ResolvedTypestateEventTrigger::Calls { selector_path, .. } => {
            if !selectors
                .iter()
                .any(|selector| selector.path == *selector_path)
            {
                return Err(LoadedModelError::MissingSelectorPath {
                    path: selector_path.clone(),
                });
            }
        }
        ResolvedTypestateEventTrigger::MatchEndpoints { endpoints, .. } => {
            if !resolved_endpoints_are_valid(endpoints, dependencies) {
                return invalid("resolved typestate endpoint event is empty or unresolved");
            }
        }
        ResolvedTypestateEventTrigger::SemanticEvent { .. } => {}
    }
    Ok(())
}

fn validate_terminal_trigger(
    trigger: &ResolvedTypestateTerminalTrigger,
    dependencies: &HashMap<&ResolvedEndpointIdentity, &ResolvedEndpointDependency>,
) -> Result<(), LoadedModelError> {
    if let ResolvedTypestateTerminalTrigger::MatchEndpoints { endpoints, .. } = trigger
        && !resolved_endpoints_are_valid(endpoints, dependencies)
    {
        return invalid("resolved typestate endpoint terminal is empty or unresolved");
    }
    Ok(())
}

fn resolved_endpoints_are_valid(
    endpoints: &[ResolvedEndpointIdentity],
    dependencies: &HashMap<&ResolvedEndpointIdentity, &ResolvedEndpointDependency>,
) -> bool {
    !endpoints.is_empty()
        && !contains_duplicates(endpoints.iter().cloned())
        && endpoints
            .iter()
            .all(|identity| dependencies.contains_key(identity))
}

fn event_trigger_matches_authored(
    resolved: &ResolvedTypestateEventTrigger,
    authored: &TypestateEventTrigger,
    dependencies: &HashMap<&ResolvedEndpointIdentity, &ResolvedEndpointDependency>,
) -> bool {
    match (resolved, authored) {
        (
            ResolvedTypestateEventTrigger::Calls {
                subject: resolved_subject,
                phase: resolved_phase,
                argument_condition: resolved_condition,
                ..
            },
            TypestateEventTrigger::Calls {
                subject,
                phase,
                argument_condition: authored_condition,
                ..
            },
        ) => {
            resolved_subject == subject
                && resolved_phase == phase
                && resolved_condition == authored_condition
        }
        (
            ResolvedTypestateEventTrigger::MatchEndpoints { endpoints, phase },
            TypestateEventTrigger::MatchEndpoints {
                role,
                phase: authored_phase,
                ..
            },
        ) => {
            endpoint_trigger_matches_authored(endpoints, phase, role, authored_phase, dependencies)
        }
        (
            ResolvedTypestateEventTrigger::SemanticEvent { event: resolved },
            TypestateEventTrigger::SemanticEvent { event: authored },
        ) => resolved == authored,
        _ => false,
    }
}

fn terminal_trigger_matches_authored(
    resolved: &ResolvedTypestateTerminalTrigger,
    authored: &TypestateTerminalTrigger,
    dependencies: &HashMap<&ResolvedEndpointIdentity, &ResolvedEndpointDependency>,
) -> bool {
    match (resolved, authored) {
        (
            ResolvedTypestateTerminalTrigger::MatchEndpoints { endpoints, phase },
            TypestateTerminalTrigger::MatchEndpoints {
                role,
                phase: authored_phase,
                ..
            },
        ) => {
            endpoint_trigger_matches_authored(endpoints, phase, role, authored_phase, dependencies)
        }
        (
            ResolvedTypestateTerminalTrigger::SemanticEvent { event: resolved },
            TypestateTerminalTrigger::SemanticEvent { event: authored },
        ) => resolved == authored,
        _ => false,
    }
}

fn endpoint_trigger_matches_authored(
    endpoints: &[ResolvedEndpointIdentity],
    phase: &EndpointObservationPhase,
    role: &EndpointRole,
    authored_phase: &EndpointObservationPhase,
    dependencies: &HashMap<&ResolvedEndpointIdentity, &ResolvedEndpointDependency>,
) -> bool {
    phase == authored_phase
        && endpoints.iter().all(|identity| {
            dependencies
                .get(identity)
                .is_some_and(|dependency| dependency.model().role == *role)
        })
}

fn validate_precedence(
    manifest: &PolicyPrecedenceManifest,
    dependencies: &[ResolvedEndpointDependency],
    taint: Option<&ResolvedTaintPolicySpec>,
    typestate: Option<&ResolvedTypestatePolicySpec>,
) -> Result<(), LoadedModelError> {
    let mut expected = Vec::new();
    for dependency in dependencies {
        for dominated in &dependency.model().supersedes {
            expected.push(ResolvedPrecedenceEdge::Endpoint {
                dominant: dependency.identity().clone(),
                dominated: dominated.clone(),
            });
        }
    }
    if let Some(taint) = taint {
        for combination in &taint.finding_combinations {
            for dominated in &combination.supersedes {
                expected.push(ResolvedPrecedenceEdge::FindingCombination {
                    dominant: combination.id.clone(),
                    dominated: dominated.clone(),
                });
            }
        }
    }
    if let Some(typestate) = typestate {
        for event in &typestate.automaton.events {
            for dominated in &event.supersedes {
                expected.push(ResolvedPrecedenceEdge::TypestateEvent {
                    dominant: event.id.clone(),
                    dominated: dominated.clone(),
                });
            }
        }
        for expectation in &typestate.automaton.terminal_expectations {
            for dominated in &expectation.supersedes {
                expected.push(ResolvedPrecedenceEdge::TypestateExpectation {
                    dominant: expectation.id.clone(),
                    dominated: dominated.clone(),
                });
            }
        }
    }
    expected.sort();
    if expected != manifest.edges {
        return invalid("precedence manifest is not the complete resolved supersedes graph");
    }

    validate_edge_domain(
        "endpoint",
        dependencies.iter().map(|item| item.identity().clone()),
        manifest.edges.iter().filter_map(|edge| match edge {
            ResolvedPrecedenceEdge::Endpoint {
                dominant,
                dominated,
            } => Some((dominant.clone(), dominated.clone())),
            _ => None,
        }),
    )?;
    if let Some(taint) = taint {
        validate_edge_domain(
            "finding-combination",
            taint
                .finding_combinations
                .iter()
                .map(|item| item.id.clone()),
            manifest.edges.iter().filter_map(|edge| match edge {
                ResolvedPrecedenceEdge::FindingCombination {
                    dominant,
                    dominated,
                } => Some((dominant.clone(), dominated.clone())),
                _ => None,
            }),
        )?;
    }
    if let Some(typestate) = typestate {
        validate_edge_domain(
            "typestate-event",
            typestate
                .automaton
                .events
                .iter()
                .map(|item| item.id.clone()),
            manifest.edges.iter().filter_map(|edge| match edge {
                ResolvedPrecedenceEdge::TypestateEvent {
                    dominant,
                    dominated,
                } => Some((dominant.clone(), dominated.clone())),
                _ => None,
            }),
        )?;
        validate_edge_domain(
            "typestate-expectation",
            typestate
                .automaton
                .terminal_expectations
                .iter()
                .map(|item| item.id.clone()),
            manifest.edges.iter().filter_map(|edge| match edge {
                ResolvedPrecedenceEdge::TypestateExpectation {
                    dominant,
                    dominated,
                } => Some((dominant.clone(), dominated.clone())),
                _ => None,
            }),
        )?;
    }
    Ok(())
}

fn validate_edge_domain<T>(
    domain: &'static str,
    nodes: impl IntoIterator<Item = T>,
    edges: impl IntoIterator<Item = (T, T)>,
) -> Result<(), LoadedModelError>
where
    T: Clone + Eq + std::hash::Hash,
{
    let nodes = nodes.into_iter().collect::<HashSet<_>>();
    let edges = edges.into_iter().collect::<Vec<_>>();
    let mut indegrees = nodes
        .iter()
        .cloned()
        .map(|node| (node, 0_usize))
        .collect::<HashMap<_, _>>();
    let mut outgoing: HashMap<T, Vec<T>> = HashMap::new();
    for (dominant, dominated) in edges {
        if dominant == dominated || !nodes.contains(&dominant) || !nodes.contains(&dominated) {
            return invalid("precedence edge is self-referential or leaves its domain");
        }
        *indegrees
            .get_mut(&dominated)
            .expect("checked precedence target") += 1;
        outgoing.entry(dominant).or_default().push(dominated);
    }
    let mut stack = indegrees
        .iter()
        .filter_map(|(node, degree)| (*degree == 0).then_some(node.clone()))
        .collect::<Vec<_>>();
    let mut visited = 0;
    while let Some(node) = stack.pop() {
        visited += 1;
        if let Some(targets) = outgoing.get(&node) {
            for target in targets {
                let degree = indegrees
                    .get_mut(target)
                    .expect("checked precedence target");
                *degree -= 1;
                if *degree == 0 {
                    stack.push(target.clone());
                }
            }
        }
    }
    if visited != nodes.len() {
        return Err(LoadedModelError::PrecedenceCycle { domain });
    }
    Ok(())
}

fn validate_role_taint(
    role: EndpointRole,
    taint: Option<&EndpointTaintSemantics>,
) -> Result<(), LoadedModelError> {
    match (role, taint) {
        (
            EndpointRole::Source,
            Some(EndpointTaintSemantics::Source {
                labels, evidence, ..
            }),
        ) => {
            if labels.is_empty() || contains_duplicates(labels.iter().cloned()) {
                return invalid("source endpoint taint labels must be non-empty and unique");
            }
            if evidence.as_ref().is_some_and(|evidence| {
                evidence.trust_boundary.is_none() && evidence.system_entry.is_none()
            }) {
                return invalid("source endpoint evidence must establish at least one fact");
            }
        }
        (
            EndpointRole::Sink,
            Some(EndpointTaintSemantics::Sink {
                accepts,
                tags,
                impacts,
            }),
        ) => {
            if accepts.is_empty()
                || contains_duplicates(accepts.iter().cloned())
                || contains_duplicates(tags.iter().cloned())
                || contains_duplicates(impacts.iter().cloned())
            {
                return invalid("sink endpoint taint sets are incomplete or duplicated");
            }
        }
        (_, None) => {}
        _ => return invalid("endpoint role and taint-semantics variant disagree"),
    }
    Ok(())
}

/// The JSON pointer of one taint-shaped entry's selector, under the segment
/// its analysis kind publishes.
pub(crate) fn taint_entry_selector_path(set_segment: &str, entry_id: &str) -> String {
    format!(
        "/analysis/{set_segment}/entries/{}/selector",
        json_pointer_segment(entry_id)
    )
}

fn validate_authored_policy_selectors(
    definition: &PolicyDefinition,
    selectors: &HashMap<&PolicySelectorPath, &ResolvedPolicySelector>,
) -> Result<(), LoadedModelError> {
    match &definition.analysis {
        PolicyAnalysis::Match { spec } => {
            validate_authored_selector_at("/analysis/selector", &spec.selector, selectors)?;
            for guard in &spec.guards.barriers {
                for (path, selector) in guard.selectors(TAINT_SET_SEGMENTS) {
                    validate_authored_selector_at(&path, selector, selectors)?;
                }
            }
        }
        PolicyAnalysis::Assertion { spec } => {
            if let Some(plan) = &spec.relational {
                for binding in &plan.bindings {
                    let RowBindingSource::Query(query) = &binding.source;
                    validate_authored_selector_at(
                        &relational_binding_selector_path(&binding.name),
                        query,
                        selectors,
                    )?;
                }
            } else {
                validate_authored_selector_at(
                    ASSERTION_SUBJECT_SELECTOR_PATH,
                    &spec.subject,
                    selectors,
                )?;
            }
        }
        PolicyAnalysis::Taint { spec } | PolicyAnalysis::Flow { spec } => {
            let segments = definition.analysis.set_segments();
            for source in &spec.sources.entries {
                validate_authored_selector_at(
                    &taint_entry_selector_path(segments.sources, source.id.as_str()),
                    &source.selector,
                    selectors,
                )?;
            }
            for sink in &spec.sinks.entries {
                validate_authored_selector_at(
                    &taint_entry_selector_path(segments.sinks, sink.id.as_str()),
                    &sink.selector,
                    selectors,
                )?;
            }
            for guard in &spec.guards.barriers {
                for (path, selector) in guard.selectors(segments) {
                    validate_authored_selector_at(&path, selector, selectors)?;
                }
            }
            for entry in &spec.entry_points.entries {
                validate_authored_selector_at(
                    &taint_entry_selector_path(segments.entry_points, entry.id.as_str()),
                    &entry.selector,
                    selectors,
                )?;
            }
            for sanitizer in &spec.sanitizers.entries {
                validate_authored_selector_at(
                    &taint_entry_selector_path(segments.sanitizers, sanitizer.id.as_str()),
                    &sanitizer.selector,
                    selectors,
                )?;
                let base = taint_entry_selector_path(segments.sanitizers, sanitizer.id.as_str());
                for (index, selector) in sanitizer.kind.requirement_selectors() {
                    validate_authored_selector_at(
                        &sanitizer_requirement_selector_path(&base, index),
                        selector,
                        selectors,
                    )?;
                }
            }
            for transform in &spec.transforms.entries {
                validate_authored_selector_at(
                    &taint_entry_selector_path(segments.transforms, transform.id.as_str()),
                    &transform.selector,
                    selectors,
                )?;
            }
            for model in &spec.external_models.entries {
                validate_authored_selector_at(
                    &taint_entry_selector_path(segments.external_models, model.id.as_str()),
                    &model.selector,
                    selectors,
                )?;
            }
            for write in &spec.store_writes {
                validate_authored_selector_at(
                    &taint_entry_selector_path(segments.stores, write.id.as_str()),
                    &write.selector,
                    selectors,
                )?;
            }
            for read in &spec.store_reads {
                validate_authored_selector_at(
                    &taint_entry_selector_path(segments.stores, read.id.as_str()),
                    &read.selector,
                    selectors,
                )?;
            }
            if let Some(without) = &spec.without_flow {
                let segments = WITHOUT_FLOW_SET_SEGMENTS;
                for guard in &without.guards.barriers {
                    for (path, selector) in guard.selectors(segments) {
                        validate_authored_selector_at(&path, selector, selectors)?;
                    }
                }
                for source in &without.sources.entries {
                    validate_authored_selector_at(
                        &taint_entry_selector_path(segments.sources, source.id.as_str()),
                        &source.selector,
                        selectors,
                    )?;
                }
                for sanitizer in &without.sanitizers.entries {
                    let base =
                        taint_entry_selector_path(segments.sanitizers, sanitizer.id.as_str());
                    validate_authored_selector_at(&base, &sanitizer.selector, selectors)?;
                    for (index, selector) in sanitizer.kind.requirement_selectors() {
                        validate_authored_selector_at(
                            &sanitizer_requirement_selector_path(&base, index),
                            selector,
                            selectors,
                        )?;
                    }
                }
                for transform in &without.transforms.entries {
                    validate_authored_selector_at(
                        &taint_entry_selector_path(segments.transforms, transform.id.as_str()),
                        &transform.selector,
                        selectors,
                    )?;
                }
                for model in &without.external_models.entries {
                    validate_authored_selector_at(
                        &taint_entry_selector_path(segments.external_models, model.id.as_str()),
                        &model.selector,
                        selectors,
                    )?;
                }
            }
        }
        PolicyAnalysis::Typestate { spec } => {
            for subject in &spec.subjects.entries {
                validate_authored_selector_at(
                    &format!(
                        "/analysis/subjects/entries/{}/selector",
                        json_pointer_segment(subject.id.as_str())
                    ),
                    &subject.selector,
                    selectors,
                )?;
            }
            for transfer in &spec.automaton.transfers {
                validate_authored_selector_at(
                    &typestate_transfer_selector_path(&transfer.id),
                    &transfer.selector,
                    selectors,
                )?;
            }
            for event in &spec.automaton.events {
                if let TypestateEventTrigger::Calls { selector, .. } = &event.trigger {
                    validate_authored_selector_at(
                        &typestate_event_selector_path(&event.id),
                        selector,
                        selectors,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn validate_authored_selector_at(
    path: &str,
    authored: &PolicySelector,
    selectors: &HashMap<&PolicySelectorPath, &ResolvedPolicySelector>,
) -> Result<(), LoadedModelError> {
    let path = PolicySelectorPath::new(path)
        .map_err(|error| LoadedModelError::CanonicalProjection(error.to_string()))?;
    let Some(resolved) = selectors.get(&path) else {
        // A registry without a workspace defers a declaration-selection
        // import: the authored reference stays the binding's identity and
        // the plan cannot execute until a workspace activation resolves it.
        if matches!(authored, PolicySelector::DeclarationSelection(_)) {
            return Ok(());
        }
        return Err(LoadedModelError::MissingSelectorPath { path });
    };
    validate_authored_selector_resolution(authored, resolved)
}

fn validate_authored_selector_resolution(
    authored: &PolicySelector,
    resolved: &ResolvedPolicySelector,
) -> Result<(), LoadedModelError> {
    match authored {
        PolicySelector::Inline { schema, query, .. } => {
            let ResolvedPolicySelectorKind::Query {
                schema_resolution: resolved_schema,
                authored_query: resolved_query,
                ..
            } = &resolved.kind;
            if resolved_schema.version != schema.version
                || resolved_query.to_canonical_query_plan_json()
                    != query.to_canonical_query_plan_json()
                || !matches!(resolved.origin, SelectorOrigin::Document { .. })
            {
                return invalid("resolved inline selector differs from its authored query");
            }
        }
        PolicySelector::File {
            authored_schema_version,
            analysis_schema_version,
            path,
        } => {
            let SelectorOrigin::ReferencedFile {
                reference,
                wrapper_authored_schema_version,
                document_authored_schema_version,
                analysis_authored_schema_version,
                ..
            } = &resolved.origin
            else {
                return invalid("resolved file selector lacks referenced-file provenance");
            };
            if reference != path
                || wrapper_authored_schema_version != authored_schema_version
                || analysis_authored_schema_version != analysis_schema_version
            {
                return invalid(
                    "resolved file selector provenance differs from its authoring wrapper",
                );
            }
            let expected_origin = if document_authored_schema_version.is_some() {
                brokk_bifrost_analysis::schema_version::SchemaVersionOrigin::ReferencedDocumentExplicit
            } else if authored_schema_version.is_some() || analysis_schema_version.is_some() {
                brokk_bifrost_analysis::schema_version::SchemaVersionOrigin::Explicit
            } else {
                brokk_bifrost_analysis::schema_version::SchemaVersionOrigin::ImplicitCompatible
            };
            let expected_version = document_authored_schema_version
                .or(*authored_schema_version)
                .or(*analysis_schema_version);
            if [
                *authored_schema_version,
                *document_authored_schema_version,
                *analysis_schema_version,
            ]
            .into_iter()
            .flatten()
            .any(|version| Some(version) != expected_version)
            {
                return invalid("resolved file selector has conflicting RQL version constraints");
            }
            let Some((resolved_schema, _)) = resolved.as_query() else {
                return invalid("resolved file selector is not a query");
            };
            if resolved_schema.origin != expected_origin
                || expected_version.is_some_and(|version| version != resolved_schema.version)
            {
                return invalid("resolved file selector version precedence is inconsistent");
            }
        }
        PolicySelector::DeclarationSelection(authored) => {
            let SelectorOrigin::DeclarationSelection { reference, .. } = &resolved.origin else {
                return invalid("resolved declaration selection lacks its document provenance");
            };
            let Some((_, query)) = resolved.as_query() else {
                return invalid("resolved declaration selection is not a query");
            };
            if reference != &authored.path
                || query.validate_row_fields().ok() != authored.shape.validate_row_fields().ok()
            {
                return invalid(
                    "resolved declaration selection differs from its authored reference",
                );
            }
        }
    }
    Ok(())
}

fn resolved_binding_to_endpoint(binding: &ResolvedTypestateBinding) -> PolicyEndpointBinding {
    match binding {
        ResolvedTypestateBinding::MatchedValue => PolicyEndpointBinding::MatchedValue,
        ResolvedTypestateBinding::Receiver => PolicyEndpointBinding::Receiver,
        ResolvedTypestateBinding::ReturnValue => PolicyEndpointBinding::ReturnValue { path: None },
        ResolvedTypestateBinding::ResultIndex { index } => {
            PolicyEndpointBinding::ResultIndex { index: *index }
        }
        ResolvedTypestateBinding::ArgumentIndex { index } => {
            PolicyEndpointBinding::ArgumentIndex { index: *index }
        }
        ResolvedTypestateBinding::ArgumentName { name } => {
            PolicyEndpointBinding::ArgumentName { name: name.clone() }
        }
    }
}

fn seed_binding_to_resolved(binding: &TypestateSeedBinding) -> ResolvedTypestateBinding {
    match binding {
        TypestateSeedBinding::MatchedValue => ResolvedTypestateBinding::MatchedValue,
        TypestateSeedBinding::Receiver => ResolvedTypestateBinding::Receiver,
        TypestateSeedBinding::ReturnValue => ResolvedTypestateBinding::ReturnValue,
        TypestateSeedBinding::ResultIndex { index } => {
            ResolvedTypestateBinding::ResultIndex { index: *index }
        }
        TypestateSeedBinding::ArgumentIndex { index } => {
            ResolvedTypestateBinding::ArgumentIndex { index: *index }
        }
        TypestateSeedBinding::ArgumentName { name } => {
            ResolvedTypestateBinding::ArgumentName { name: name.clone() }
        }
    }
}

fn validate_resolved_auxiliary<T>(
    entry: &ResolvedTaintAuxiliary<T>,
    set: &str,
    policy_id: &PolicyId,
    catalogs: &[ResolvedCatalogIdentity],
    endpoint_set_dependencies: &[ResolvedEndpointSetDependency],
) -> Result<(), LoadedModelError> {
    if entry.origins.is_empty() || contains_duplicates(entry.origins.iter().cloned()) {
        return invalid("resolved auxiliary taint entry requires duplicate-free provenance");
    }
    let (expected_path, expected_origin) = match &entry.identity {
        ResolvedEndpointIdentity::Local {
            policy_id: entry_policy_id,
            entry_id,
        } => {
            if entry_policy_id != policy_id {
                return invalid("resolved local auxiliary belongs to a different policy");
            }
            let base = format!(
                "/analysis/{set}/entries/{}",
                json_pointer_segment(entry_id.as_str())
            );
            (
                selector_path(&format!("{base}/selector"))?,
                EndpointOrigin::PolicyLocal {
                    path: PolicyDependencyPath::new(base).map_err(|error| {
                        LoadedModelError::CanonicalProjection(error.to_string())
                    })?,
                },
            )
        }
        ResolvedEndpointIdentity::Catalog { catalog, entry_id } => {
            if !catalogs.contains(catalog) {
                return invalid("resolved auxiliary references a catalog absent from the policy");
            }
            (
                selector_path(&format!(
                    "/dependencies/catalogs/{}@{}/{}/selector",
                    json_pointer_segment(catalog.name.as_str()),
                    catalog.version,
                    json_pointer_segment(entry_id.as_str())
                ))?,
                EndpointOrigin::Catalog {
                    catalog: catalog.clone(),
                },
            )
        }
        ResolvedEndpointIdentity::MatchEndpoint { .. } => {
            return invalid("match endpoints cannot define auxiliary taint entries");
        }
    };
    if entry.selector_path != expected_path {
        return invalid("resolved auxiliary selector path disagrees with its qualified identity");
    }
    if !entry.origins.contains(&expected_origin) {
        return invalid("resolved auxiliary provenance disagrees with its qualified identity");
    }
    if entry.origins.iter().any(|origin| {
        origin != &expected_origin && !matches!(origin, EndpointOrigin::EndpointSetFile { .. })
    }) {
        return invalid("resolved auxiliary provenance has an unexpected origin");
    }
    validate_endpoint_set_origins(
        &entry.origins,
        &entry.selector_path,
        endpoint_set_dependencies,
    )?;
    Ok(())
}

fn validate_endpoint_set_origins(
    origins: &[EndpointOrigin],
    selector_path: &PolicySelectorPath,
    dependencies: &[ResolvedEndpointSetDependency],
) -> Result<(), LoadedModelError> {
    let expected_path = selector_path.as_str().strip_suffix("/selector").ok_or(
        LoadedModelError::InvalidResolvedModel {
            reason: "resolved endpoint selector path must end with /selector",
        },
    )?;
    for origin in origins {
        let EndpointOrigin::EndpointSetFile { path, source } = origin else {
            continue;
        };
        let Some(manifest) = dependencies
            .iter()
            .find(|dependency| dependency.source == *source)
        else {
            return invalid("endpoint-set origin has no matching dependency manifest");
        };
        if path.as_str() != expected_path || !manifest.entries.iter().any(|entry| entry == path) {
            return invalid("endpoint-set origin path does not match its resolved entry");
        }
    }
    Ok(())
}

fn normalized_catalogs(catalogs: &[ResolvedCatalogIdentity]) -> Vec<ResolvedCatalogIdentity> {
    let mut catalogs = catalogs.to_vec();
    catalogs.sort();
    catalogs.dedup();
    catalogs
}

fn manifest_hashes(manifests: &[ResolvedMatchDirectoryManifest]) -> Vec<MatchSetManifestHash> {
    let mut hashes = manifests
        .iter()
        .map(|manifest| manifest.semantic_hash())
        .collect::<Vec<_>>();
    hashes.sort();
    hashes.dedup();
    hashes
}

fn same_dependency_manifest(
    left: &[ResolvedEndpointDependency],
    right: &[ResolvedEndpointDependency],
) -> bool {
    let mut left = left
        .iter()
        .map(|dependency| {
            (
                dependency.identity(),
                dependency.semantic_hash(),
                dependency.analysis_projection_hash(),
            )
        })
        .collect::<Vec<_>>();
    let mut right = right
        .iter()
        .map(|dependency| {
            (
                dependency.identity(),
                dependency.semantic_hash(),
                dependency.analysis_projection_hash(),
            )
        })
        .collect::<Vec<_>>();
    left.sort();
    right.sort();
    left == right
}

fn same_set<T>(left: &[T], right: &[T]) -> bool
where
    T: Clone + Ord,
{
    let mut left = left.to_vec();
    let mut right = right.to_vec();
    left.sort();
    right.sort();
    left == right
}

fn same_unordered<T: PartialEq>(left: &[T], right: &[T]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .all(|value| right.iter().filter(|candidate| *candidate == value).count() == 1)
}

fn contains_duplicates<T>(values: impl IntoIterator<Item = T>) -> bool
where
    T: Eq + std::hash::Hash,
{
    let mut seen = HashSet::new();
    values.into_iter().any(|value| !seen.insert(value))
}

fn invalid<T>(reason: &'static str) -> Result<T, LoadedModelError> {
    Err(LoadedModelError::InvalidResolvedModel { reason })
}

fn validate_resolved_analysis(
    analysis: &PolicyAnalysis,
    taint: &Option<ResolvedTaintPolicySpec>,
    typestate: &Option<ResolvedTypestatePolicySpec>,
) -> Result<(), LoadedModelError> {
    let valid = matches!(
        (analysis, taint, typestate),
        (
            PolicyAnalysis::Match { .. } | PolicyAnalysis::Assertion { .. },
            None,
            None
        ) | (
            PolicyAnalysis::Taint { .. } | PolicyAnalysis::Flow { .. },
            Some(_),
            None
        ) | (PolicyAnalysis::Typestate { .. }, None, Some(_))
    );
    valid
        .then_some(())
        .ok_or(LoadedModelError::ResolvedAnalysisMismatch)
}

fn validate_selector_closure(
    definition: &PolicyDefinition,
    selectors: &[ResolvedPolicySelector],
    dependencies: &[ResolvedEndpointDependency],
    resolved_taint: Option<&ResolvedTaintPolicySpec>,
    resolved_without_flow: Option<&ResolvedTaintPolicySpec>,
) -> Result<(), LoadedModelError> {
    let mut expected = expected_selector_paths(definition)?;
    expected.extend(
        dependencies
            .iter()
            .map(|dependency| dependency.selector_path().clone()),
    );
    if let Some(spec) = resolved_taint {
        expected.extend(
            spec.sanitizers
                .iter()
                .map(|entry| entry.selector_path.clone()),
        );
        for entry in &spec.sanitizers {
            for (index, _) in entry.definition.kind.requirement_selectors() {
                expected.push(selector_path(&sanitizer_requirement_selector_path(
                    entry.selector_path.as_str(),
                    index,
                ))?);
            }
        }
        expected.extend(
            spec.transforms
                .iter()
                .map(|entry| entry.selector_path.clone()),
        );
        expected.extend(
            spec.external_models
                .iter()
                .map(|entry| entry.selector_path.clone()),
        );
        expected.extend(
            spec.store_writes
                .iter()
                .map(|entry| entry.selector_path.clone()),
        );
        expected.extend(
            spec.store_reads
                .iter()
                .map(|entry| entry.selector_path.clone()),
        );
    }
    if let Some(spec) = resolved_without_flow {
        expected.extend(
            spec.sanitizers
                .iter()
                .map(|entry| entry.selector_path.clone()),
        );
        for entry in &spec.sanitizers {
            for (index, _) in entry.definition.kind.requirement_selectors() {
                expected.push(selector_path(&sanitizer_requirement_selector_path(
                    entry.selector_path.as_str(),
                    index,
                ))?);
            }
        }
        expected.extend(
            spec.transforms
                .iter()
                .map(|entry| entry.selector_path.clone()),
        );
        expected.extend(
            spec.external_models
                .iter()
                .map(|entry| entry.selector_path.clone()),
        );
    }
    let expected: HashSet<_> = expected.into_iter().collect();
    let actual: HashSet<_> = selectors
        .iter()
        .map(|selector| selector.path.clone())
        .collect();
    let deferred = deferrable_selector_paths(definition)?;
    if let Some(path) = expected
        .difference(&actual)
        .filter(|path| !deferred.contains(*path))
        .min()
        .cloned()
    {
        return Err(LoadedModelError::MissingSelectorPath { path });
    }
    if let Some(path) = actual.difference(&expected).min().cloned() {
        return Err(LoadedModelError::UnexpectedSelectorPath { path });
    }
    Ok(())
}

/// Bindings over a declaration-selection import, whose selector a registry
/// without a workspace leaves unresolved (#5931).
fn deferrable_selector_paths(
    definition: &PolicyDefinition,
) -> Result<HashSet<PolicySelectorPath>, LoadedModelError> {
    let PolicyAnalysis::Assertion { spec } = &definition.analysis else {
        return Ok(HashSet::new());
    };
    spec.relational
        .iter()
        .flat_map(|plan| &plan.bindings)
        .filter(|binding| {
            matches!(
                binding.source,
                RowBindingSource::Query(PolicySelector::DeclarationSelection(_))
            )
        })
        .map(|binding| selector_path(&relational_binding_selector_path(&binding.name)))
        .collect()
}

fn expected_selector_paths(
    definition: &PolicyDefinition,
) -> Result<Vec<PolicySelectorPath>, LoadedModelError> {
    let mut paths = Vec::new();
    match &definition.analysis {
        PolicyAnalysis::Match { spec } => {
            paths.push(selector_path("/analysis/selector")?);
            for guard in &spec.guards.barriers {
                for (path, _) in guard.selectors(TAINT_SET_SEGMENTS) {
                    paths.push(selector_path(&path)?);
                }
            }
        }
        PolicyAnalysis::Assertion { spec } => {
            if let Some(plan) = &spec.relational {
                for binding in &plan.bindings {
                    if matches!(binding.source, RowBindingSource::Query(_)) {
                        paths.push(selector_path(&relational_binding_selector_path(
                            &binding.name,
                        ))?);
                    }
                }
            } else {
                paths.push(selector_path(ASSERTION_SUBJECT_SELECTOR_PATH)?)
            }
        }
        PolicyAnalysis::Taint { spec } | PolicyAnalysis::Flow { spec } => {
            let segments = definition.analysis.set_segments();
            for guard in &spec.guards.barriers {
                for (path, _) in guard.selectors(segments) {
                    paths.push(selector_path(&path)?);
                }
            }
            extend_taint_paths(&mut paths, segments.sources, &spec.sources.entries)?;
            extend_taint_paths(&mut paths, segments.sinks, &spec.sinks.entries)?;
            extend_taint_paths(&mut paths, segments.sanitizers, &spec.sanitizers.entries)?;
            extend_taint_paths(
                &mut paths,
                segments.entry_points,
                &spec.entry_points.entries,
            )?;
            for entry in &spec.sanitizers.entries {
                let base = taint_entry_selector_path(segments.sanitizers, entry.id.as_str());
                for (index, _) in entry.kind.requirement_selectors() {
                    paths.push(selector_path(&sanitizer_requirement_selector_path(
                        &base, index,
                    ))?);
                }
            }
            extend_taint_paths(&mut paths, segments.transforms, &spec.transforms.entries)?;
            extend_taint_paths(
                &mut paths,
                segments.external_models,
                &spec.external_models.entries,
            )?;
            extend_taint_paths(&mut paths, segments.stores, &spec.store_writes)?;
            extend_taint_paths(&mut paths, segments.stores, &spec.store_reads)?;
            if let Some(without) = &spec.without_flow {
                let segments = WITHOUT_FLOW_SET_SEGMENTS;
                for guard in &without.guards.barriers {
                    for (path, _) in guard.selectors(segments) {
                        paths.push(selector_path(&path)?);
                    }
                }
                extend_taint_paths(&mut paths, segments.sources, &without.sources.entries)?;
                extend_taint_paths(&mut paths, segments.sanitizers, &without.sanitizers.entries)?;
                for entry in &without.sanitizers.entries {
                    let base = taint_entry_selector_path(segments.sanitizers, entry.id.as_str());
                    for (index, _) in entry.kind.requirement_selectors() {
                        paths.push(selector_path(&sanitizer_requirement_selector_path(
                            &base, index,
                        ))?);
                    }
                }
                extend_taint_paths(&mut paths, segments.transforms, &without.transforms.entries)?;
                extend_taint_paths(
                    &mut paths,
                    segments.external_models,
                    &without.external_models.entries,
                )?;
            }
        }
        PolicyAnalysis::Typestate { spec } => {
            for subject in &spec.subjects.entries {
                paths.push(selector_path(&format!(
                    "/analysis/subjects/entries/{}/selector",
                    json_pointer_segment(subject.id.as_str())
                ))?);
            }
            for transfer in &spec.automaton.transfers {
                paths.push(selector_path(&typestate_transfer_selector_path(
                    &transfer.id,
                ))?);
            }
            for event in &spec.automaton.events {
                if matches!(event.trigger, TypestateEventTrigger::Calls { .. }) {
                    paths.push(selector_path(&typestate_event_selector_path(&event.id))?);
                }
            }
        }
    }
    Ok(paths)
}

trait SelectorEntry {
    fn selector_entry_id(&self) -> &TaintEntryId;
}

macro_rules! impl_selector_entry {
    ($($type:ty),+ $(,)?) => {
        $(
            impl SelectorEntry for $type {
                fn selector_entry_id(&self) -> &TaintEntryId {
                    &self.id
                }
            }
        )+
    };
}

impl_selector_entry!(
    TaintEntryPointSpec,
    TaintSourceSpec,
    TaintSinkSpec,
    TaintSanitizerSpec,
    TaintTransformSpec,
    TaintExternalModelSpec,
    TaintStoreWriteSpec,
    TaintStoreReadSpec,
);

fn extend_taint_paths<T: SelectorEntry>(
    paths: &mut Vec<PolicySelectorPath>,
    set: &str,
    entries: &[T],
) -> Result<(), LoadedModelError> {
    for entry in entries {
        paths.push(selector_path(&taint_entry_selector_path(
            set,
            entry.selector_entry_id().as_str(),
        ))?);
    }
    Ok(())
}

fn selector_path(path: &str) -> Result<PolicySelectorPath, LoadedModelError> {
    PolicySelectorPath::new(path)
        .map_err(|error| LoadedModelError::CanonicalProjection(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::super::source::parse_rqlp_source;
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17663: execution narrowing must preserve selector identity"
    )]
    fn intrinsic_scopes_keep_authored_policy_identity() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        ));
        let (_, _, template) = match_policy_parts(source);
        let schema = *template.as_query().unwrap().0;
        let authored = CodeQuery::from_sexp("(python-commented-out-code (comment))").unwrap();
        let selector = ResolvedPolicySelector::try_new(
            template.path,
            schema,
            authored.clone(),
            template.origin,
        )
        .unwrap();
        assert_eq!(
            selector.semantic_hash,
            ResolvedSelectorSemanticHash::from_query(schema.version, &authored)
        );
        let effective = selector.as_query().unwrap().1;
        assert_ne!(
            effective.to_canonical_query_plan_json(),
            authored.to_canonical_query_plan_json()
        );
        assert_eq!(
            super::super::canonical_loaded::resolved_selector_to_json(&selector)["query"],
            authored.to_canonical_query_plan_json()
        );
        let (schema, rekey_input) = selector.as_authored_query();
        let rekeyed = ResolvedPolicySelector::try_new(
            selector.path.clone(),
            *schema,
            rekey_input.clone(),
            selector.origin.clone(),
        )
        .unwrap();
        assert_eq!(rekeyed.semantic_hash, selector.semantic_hash);
        assert_eq!(
            rekeyed.as_query().unwrap().1.to_canonical_json(),
            effective.to_canonical_json()
        );
    }

    #[test]
    fn resolved_selector_rejects_nested_join_before_hashing() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        ));
        let (_, resolution, mut selector) = match_policy_parts(source);
        let query = CodeQuery::from_sexp(
            r#"(union
            (enclosing-decl (method))
            (left-of (join :kind inner :on (id callee_id)
                :left (enclosing-decl (method))
                :right (call-sites-from (enclosing-decl (method))))))"#,
        )
        .unwrap();
        let path = selector.path.clone();
        let schema = selector.as_query().unwrap().0.to_owned();
        let error = ResolvedPolicySelector::try_new(
            path.clone(),
            schema,
            query.clone(),
            selector.origin.clone(),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            LoadedModelError::JoinNotSupportedInPolicy { .. }
        ));
        selector.kind = ResolvedPolicySelectorKind::Query {
            schema_resolution: schema,
            authored_query: query.clone(),
            pre_binding_query: query.clone(),
            query,
        };
        let (definition, _, _) = match_policy_parts(source);
        let error = LoadedPolicy::try_new(
            definition,
            PolicySourceIdentity::new("policy.rqlp"),
            source.as_bytes(),
            resolution,
            vec![selector],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            PolicyPrecedenceManifest::default(),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            LoadedModelError::JoinNotSupportedInPolicy { .. }
        ));
    }

    #[test]
    fn loaded_policy_rejects_a_forged_selector_hash() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        ));
        let (definition, resolution, mut selector) = match_policy_parts(source);
        selector.semantic_hash = ResolvedSelectorSemanticHash::from_bytes([0; 32]);

        let error = LoadedPolicy::try_new(
            definition,
            PolicySourceIdentity::new("policy.rqlp"),
            source.as_bytes(),
            resolution,
            vec![selector],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            PolicyPrecedenceManifest::default(),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            LoadedModelError::SelectorHashMismatch { .. }
        ));
    }

    #[test]
    fn loaded_endpoint_rechecks_role_and_taint_coherence() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/endpoints/http-request-parameter.rqlp"
        ));
        let identity = PolicySourceIdentity::new("endpoint.rqlp");
        let parsed = parse_rqlp_source(source, identity.clone()).unwrap();
        let resolution = parsed.schema_resolution();
        let RqlpDocument::Endpoint { definition } = parsed.into_document() else {
            panic!("fixture must be an endpoint");
        };
        let mut definition = *definition;
        let PolicySelector::Inline { schema, query, .. } = &definition.selector else {
            panic!("fixture selector must be inline");
        };
        let selector = ResolvedPolicySelector::try_new(
            PolicySelectorPath::new("/endpoint/selector").unwrap(),
            *schema,
            query.clone(),
            SelectorOrigin::Document {
                source: identity.clone(),
            },
        )
        .unwrap();
        definition.role = EndpointRole::Sink;

        let error = LoadedEndpoint::try_new(
            definition,
            identity,
            source.as_bytes(),
            resolution,
            selector,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            LoadedModelError::InvalidResolvedModel { .. }
        ));
    }

    #[test]
    fn loaded_policy_rejects_duplicate_manifest_dependency_paths() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        ));
        let (definition, resolution, selector) = match_policy_parts(source);
        let path = PolicyDependencyPath::new("/dependencies/match-directories/shared").unwrap();
        let categories = CategoryPredicate::Any {
            categories: vec![PolicyCategoryId::new("input.user-controlled").unwrap()],
        };
        let first = ResolvedMatchDirectoryManifest::try_new(
            path.clone(),
            WorkspaceRelativePath::new("policies/first").unwrap(),
            DirectoryScope::Recursive,
            Some(EndpointRole::Source),
            categories.clone(),
            Vec::new(),
        )
        .unwrap();
        let second = ResolvedMatchDirectoryManifest::try_new(
            path,
            WorkspaceRelativePath::new("policies/second").unwrap(),
            DirectoryScope::Recursive,
            Some(EndpointRole::Source),
            categories,
            Vec::new(),
        )
        .unwrap();

        let error = LoadedPolicy::try_new(
            definition,
            PolicySourceIdentity::new("policy.rqlp"),
            source.as_bytes(),
            resolution,
            vec![selector],
            Vec::new(),
            Vec::new(),
            vec![first, second],
            Vec::new(),
            PolicyPrecedenceManifest::default(),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(error, LoadedModelError::DuplicateManifestPath);
    }

    fn match_policy_parts(
        source: &str,
    ) -> (
        PolicyDefinition,
        SchemaVersionResolution,
        ResolvedPolicySelector,
    ) {
        let identity = PolicySourceIdentity::new("policy.rqlp");
        let parsed = parse_rqlp_source(source, identity.clone()).unwrap();
        let resolution = parsed.schema_resolution();
        let RqlpDocument::Policy { definition } = parsed.into_document() else {
            panic!("fixture must be a policy");
        };
        let definition = *definition;
        let PolicyAnalysis::Match { spec } = &definition.analysis else {
            panic!("fixture must be a match policy");
        };
        let PolicySelector::Inline { schema, query, .. } = &spec.selector else {
            panic!("fixture selector must be inline");
        };
        let selector = ResolvedPolicySelector::try_new(
            PolicySelectorPath::new("/analysis/selector").unwrap(),
            *schema,
            query.clone(),
            SelectorOrigin::Document { source: identity },
        )
        .unwrap();
        (definition, resolution, selector)
    }

    #[test]
    fn precedence_cycle_detection_is_domain_typed() {
        let first = EndpointId::new("bifrost.sources.first").unwrap();
        let second = EndpointId::new("bifrost.sources.second").unwrap();
        let error = validate_edge_domain(
            "endpoint",
            [first.clone(), second.clone()],
            [(first.clone(), second.clone()), (second, first)],
        )
        .unwrap_err();
        assert_eq!(
            error,
            LoadedModelError::PrecedenceCycle { domain: "endpoint" }
        );
    }

    #[test]
    fn catalog_only_auxiliary_taint_entries_contribute_selector_paths() {
        let catalog = ResolvedCatalogIdentity::try_new(
            PolicyId::new("test.catalog").unwrap(),
            1,
            TaintCatalogHash::from_bytes([7; 32]),
        )
        .unwrap();
        let auxiliary = |entry_id: &str, selector_path: &str| {
            (
                ResolvedEndpointIdentity::Catalog {
                    catalog: catalog.clone(),
                    entry_id: TaintEntryId::new(entry_id).unwrap(),
                },
                PolicySelectorPath::new(selector_path).unwrap(),
                vec![EndpointOrigin::Catalog {
                    catalog: catalog.clone(),
                }],
            )
        };
        let (identity, selector_path, origins) = auxiliary(
            "catalog-sanitizer",
            "/dependencies/catalogs/test.catalog@1/catalog-sanitizer/selector",
        );
        let sanitizer = ResolvedTaintAuxiliary::new(
            identity,
            selector_path,
            ResolvedTaintSanitizerDefinition {
                kind: TaintSanitizerKind::Transfer {
                    input: PolicyPort::ArgumentIndex { index: 0 },
                    output: PolicyPort::ReturnValue { path: None },
                },
                removes: vec![TaintLabel::new("unsafe").unwrap()],
            },
            origins,
        );
        let (identity, selector_path, origins) = auxiliary(
            "catalog-transform",
            "/dependencies/catalogs/test.catalog@1/catalog-transform/selector",
        );
        let transform = ResolvedTaintAuxiliary::new(
            identity,
            selector_path,
            ResolvedTaintTransformDefinition {
                input: PolicyPort::ArgumentIndex { index: 0 },
                output: PolicyPort::ReturnValue { path: None },
                removes: vec![TaintLabel::new("encoded").unwrap()],
                adds: vec![TaintLabel::new("unsafe").unwrap()],
            },
            origins,
        );
        let (identity, selector_path, origins) = auxiliary(
            "catalog-model",
            "/dependencies/catalogs/test.catalog@1/catalog-model/selector",
        );
        let model = ResolvedTaintAuxiliary::new(
            identity,
            selector_path,
            ResolvedTaintExternalModelDefinition {
                transfers: vec![TaintTransferSpec {
                    from: PolicyPort::ArgumentIndex { index: 0 },
                    to: PolicyPort::ReturnValue { path: None },
                    labels: vec![TaintLabel::new("unsafe").unwrap()],
                    effect: TaintTransferEffect::Propagate,
                }],
            },
            origins,
        );
        let spec = ResolvedTaintPolicySpec::new(
            MayMode::May,
            CallModelingSpec::default(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![sanitizer],
            Vec::new(),
            vec![transform],
            vec![model],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        let paths = [
            spec.sanitizers[0].selector_path.as_str(),
            spec.transforms[0].selector_path.as_str(),
            spec.external_models[0].selector_path.as_str(),
        ]
        .into_iter()
        .collect::<HashSet<_>>();

        assert!(paths.contains("/dependencies/catalogs/test.catalog@1/catalog-sanitizer/selector"));
        assert!(paths.contains("/dependencies/catalogs/test.catalog@1/catalog-transform/selector"));
        assert!(paths.contains("/dependencies/catalogs/test.catalog@1/catalog-model/selector"));
    }
}

#[cfg(test)]
#[path = "resolved/validation_tests.rs"]
mod validation_tests;
