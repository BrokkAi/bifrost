//! Validated policy query results, provenance and finding evidence.

use crate::{
    AssertionFindingEvidence, FindingIdentityStability, FlowFindingEvidence, MAX_EVIDENCE_BYTES,
    MatchFindingAnchor, MatchResultDomain, PolicyAnalysisType, PolicySourceLocation,
    ReportValueError, RetainedSize, StableSemanticIdentity, TaintFindingEvidence,
    TypestateFindingEvidence, retained_extra, retained_size_with_extras, tighten_string,
    tighten_vec, validate_report_identifier, validate_report_prose,
};
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonAncestryBasis;
use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowReferenceFacets;
use serde::{Deserialize, Deserializer, Serialize, de};
use std::mem::size_of;

#[doc(hidden)]
pub const MAX_QUERY_PROVENANCE: usize = 16;
#[doc(hidden)]
pub const MAX_QUERY_BRANCH_DEPTH: usize = 128;
#[doc(hidden)]
pub const MAX_QUERY_PROVENANCE_STEPS: usize = 1_024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatchFindingEvidence {
    result_domain: MatchResultDomain,
    anchor: MatchFindingAnchor,
    terminal: PolicyQueryResultRef,
    provenance: Vec<PolicyQueryProvenance>,
    provenance_truncated: bool,
}

impl MatchFindingEvidence {
    pub fn try_new(
        result_domain: MatchResultDomain,
        anchor: MatchFindingAnchor,
        mut terminal: PolicyQueryResultRef,
        mut provenance: Vec<PolicyQueryProvenance>,
        provenance_truncated: bool,
    ) -> Result<Self, ReportValueError> {
        if result_domain != anchor.result_domain() {
            return Err(ReportValueError::AnchorDomainMismatch);
        }
        terminal.validate()?;
        let Some((terminal_domain, terminal_path, _)) = terminal.terminal_shape() else {
            return Err(ReportValueError::UnsupportedTerminalResult);
        };
        if result_domain != terminal_domain {
            return Err(ReportValueError::TerminalDomainMismatch);
        }
        if terminal_path != anchor.path().as_str() {
            return Err(ReportValueError::TerminalAnchorPathMismatch);
        }
        terminal.tighten_owned_storage();
        if provenance.len() > MAX_QUERY_PROVENANCE {
            return Err(ReportValueError::TooManyItems {
                field: "query_provenance",
                max_items: MAX_QUERY_PROVENANCE,
            });
        }
        tighten_vec(&mut provenance);
        let evidence = Self {
            result_domain,
            anchor,
            terminal,
            provenance,
            provenance_truncated,
        };
        if u64::try_from(evidence.retained_size()).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "match_evidence",
                max_bytes: MAX_EVIDENCE_BYTES,
            });
        }
        Ok(evidence)
    }

    pub const fn result_domain(&self) -> MatchResultDomain {
        self.result_domain
    }

    pub const fn anchor(&self) -> &MatchFindingAnchor {
        &self.anchor
    }

    pub const fn terminal(&self) -> &PolicyQueryResultRef {
        &self.terminal
    }

    pub fn provenance(&self) -> &[PolicyQueryProvenance] {
        &self.provenance
    }

    pub const fn provenance_truncated(&self) -> bool {
        self.provenance_truncated
    }
}

impl MatchFindingEvidence {
    #[doc(hidden)]
    pub fn omit_optional_detail(&mut self) -> bool {
        let changed = !self.provenance.is_empty();
        self.provenance_truncated |= changed;
        self.provenance = Vec::new();
        changed
    }
}

impl RetainedSize for MatchFindingEvidence {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.anchor),
                retained_extra(&self.terminal),
                retained_extra(&self.provenance),
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyFindingEvidence {
    Match { evidence: MatchFindingEvidence },
    Taint { evidence: TaintFindingEvidence },
    Typestate { evidence: TypestateFindingEvidence },
    Assertion { evidence: AssertionFindingEvidence },
    Flow { evidence: FlowFindingEvidence },
}

impl PolicyFindingEvidence {
    pub const fn identity_stability(&self) -> FindingIdentityStability {
        match self {
            Self::Match { evidence } => evidence.anchor().stability(),
            Self::Taint { evidence } => evidence.anchor().stability(),
            Self::Typestate { evidence } => evidence.anchor().stability(),
            Self::Assertion { evidence } => evidence.anchor().stability(),
            Self::Flow { evidence } => evidence.anchor().stability(),
        }
    }
}

impl PolicyFindingEvidence {
    pub const fn analysis_type(&self) -> PolicyAnalysisType {
        match self {
            Self::Match { .. } => PolicyAnalysisType::Match,
            Self::Taint { .. } => PolicyAnalysisType::Taint,
            Self::Typestate { .. } => PolicyAnalysisType::Typestate,
            Self::Assertion { .. } => PolicyAnalysisType::Assertion,
            Self::Flow { .. } => PolicyAnalysisType::Flow,
        }
    }
}

impl RetainedSize for PolicyFindingEvidence {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Match { evidence } => retained_extra(evidence),
            Self::Taint { evidence } => retained_extra(evidence),
            Self::Typestate { evidence } => retained_extra(evidence),
            Self::Assertion { evidence } => retained_extra(evidence),
            Self::Flow { evidence } => retained_extra(evidence),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyQueryProvenance {
    branch: Vec<u32>,
    seed: PolicyQueryResultRef,
    steps: Vec<PolicyQueryProvenanceStep>,
}

impl PolicyQueryProvenance {
    pub fn try_new(
        mut branch: Vec<u32>,
        mut seed: PolicyQueryResultRef,
        mut steps: Vec<PolicyQueryProvenanceStep>,
    ) -> Result<Self, ReportValueError> {
        if branch.len() > MAX_QUERY_BRANCH_DEPTH {
            return Err(ReportValueError::TooManyItems {
                field: "query_provenance_branch",
                max_items: MAX_QUERY_BRANCH_DEPTH,
            });
        }
        if steps.len() > MAX_QUERY_PROVENANCE_STEPS {
            return Err(ReportValueError::TooManyItems {
                field: "query_provenance_steps",
                max_items: MAX_QUERY_PROVENANCE_STEPS,
            });
        }
        seed.validate()?;
        seed.tighten_owned_storage();
        for step in &mut steps {
            step.validate()?;
            step.tighten_owned_storage();
        }
        tighten_vec(&mut branch);
        tighten_vec(&mut steps);
        let provenance = Self {
            branch,
            seed,
            steps,
        };
        if u64::try_from(provenance.retained_size()).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "query_provenance",
                max_bytes: MAX_EVIDENCE_BYTES,
            });
        }
        Ok(provenance)
    }

    pub fn branch(&self) -> &[u32] {
        &self.branch
    }

    pub const fn seed(&self) -> &PolicyQueryResultRef {
        &self.seed
    }

    pub fn steps(&self) -> &[PolicyQueryProvenanceStep] {
        &self.steps
    }
}

impl RetainedSize for PolicyQueryProvenance {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.branch),
                retained_extra(&self.seed),
                retained_extra(&self.steps),
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyQueryProvenanceStep {
    operation: String,
    result: PolicyQueryResultRef,
    via: Option<PolicyQueryResultRef>,
}

impl PolicyQueryProvenanceStep {
    pub fn try_new(
        operation: impl Into<String>,
        result: PolicyQueryResultRef,
        via: Option<PolicyQueryResultRef>,
    ) -> Result<Self, ReportValueError> {
        let mut operation = operation.into();
        tighten_string(&mut operation);
        let mut value = Self {
            operation,
            result,
            via,
        };
        value.validate()?;
        value.tighten_owned_storage();
        Ok(value)
    }

    fn validate(&self) -> Result<(), ReportValueError> {
        validate_report_identifier(&self.operation)?;
        self.result.validate()?;
        if let Some(via) = &self.via {
            via.validate()?;
        }
        Ok(())
    }

    fn tighten_owned_storage(&mut self) {
        tighten_string(&mut self.operation);
        self.result.tighten_owned_storage();
        if let Some(via) = &mut self.via {
            via.tighten_owned_storage();
        }
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub const fn result(&self) -> &PolicyQueryResultRef {
        &self.result
    }

    pub const fn via(&self) -> Option<&PolicyQueryResultRef> {
        self.via.as_ref()
    }
}

impl RetainedSize for PolicyQueryProvenanceStep {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.operation.capacity())
            .saturating_add(retained_extra(&self.result))
            .saturating_add(retained_extra(&self.via))
    }
}

/// Bounded reviewed dependency/configuration evidence carried by a policy witness.
/// The flag describes supplied static evidence, never runtime safety.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDependencyMitigation {
    pub dependency_id: String,
    pub owner: String,
    pub mapping_id: String,
    pub mitigated: bool,
    pub effective_configuration: Option<serde_json::Value>,
    pub configuration_contributors: Vec<PolicySourceLocation>,
}

impl PolicyDependencyMitigation {
    fn validate(&self) -> Result<(), ReportValueError> {
        validate_report_identifier(&self.dependency_id)?;
        validate_report_identifier(&self.mapping_id)?;
        validate_report_prose(&self.owner)?;
        if self.configuration_contributors.len() > 4096 {
            return Err(ReportValueError::TooManyItems {
                field: "configuration_contributors",
                max_items: 4096,
            });
        }
        for location in &self.configuration_contributors {
            require_span_bearing(location)?;
        }
        Ok(())
    }

    fn tighten_storage(&mut self) {
        tighten_string(&mut self.dependency_id);
        tighten_string(&mut self.owner);
        tighten_string(&mut self.mapping_id);
        tighten_vec(&mut self.configuration_contributors);
    }
}

impl RetainedSize for PolicyDependencyMitigation {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.dependency_id.capacity())
            .saturating_add(self.owner.capacity())
            .saturating_add(self.mapping_id.capacity())
            .saturating_add(retained_extra(&self.effective_configuration))
            .saturating_add(retained_extra(&self.configuration_contributors))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyQueryResultRef {
    PythonHierarchyFact {
        id: String,
        root_id: String,
        declaration_id: Option<String>,
        owner_id: Option<String>,
        target_id: Option<String>,
        target_owner_id: Option<String>,
        fact_kind: String,
        outcome: String,
        coverage: String,
        reason: Option<String>,
        location: PolicySourceLocation,
        ancestry_basis: PythonAncestryBasis,
    },
    DependencyEvidence {
        location: PolicySourceLocation,
        id: String,
        ecosystem: String,
        package: String,
        evidence_kind: String,
        scope: String,
        source_digest: String,
        version_requirement: Option<String>,
        exact_version: Option<String>,
        source: Option<String>,
        declared_by: Option<String>,
    },
    ConfigurationFact {
        location: PolicySourceLocation,
        id: String,
        fact_id: String,
    },
    GenerationSite {
        location: PolicySourceLocation,
        id: String,
        ast_id: Option<String>,
        kind: String,
    },
    Export {
        location: PolicySourceLocation,
        id: String,
        form: String,
        exported_name: String,
        target_fq_name: Option<String>,
        local_definition: Option<PolicyExportLocalDefinition>,
    },
    /// A cross-domain row (#3284). `location` anchors the row: the code row
    /// when one is carried, otherwise the configuration fact. A correlated
    /// row also carries the configuration fact's own exact
    /// `configuration_location`, so the finding keeps both sides' evidence.
    CrossDomain {
        location: PolicySourceLocation,
        id: String,
        operator: String,
        domain: String,
        code_id: Option<String>,
        configuration_id: Option<String>,
        configuration_location: Option<PolicySourceLocation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dependency_mitigation: Option<PolicyDependencyMitigation>,
    },
    Directive {
        location: PolicySourceLocation,
    },
    StructuralMatch {
        kind: String,
        location: PolicySourceLocation,
        identity: Option<StableSemanticIdentity>,
    },
    Binding {
        id: String,
        ast_id: Option<String>,
        name: String,
        location: PolicySourceLocation,
    },
    LexicalScope {
        id: String,
        ast_id: Option<String>,
        index: u32,
        location: PolicySourceLocation,
    },
    Occurrence {
        id: String,
        ast_id: String,
        class: String,
        role: String,
        namespace: String,
        location: PolicySourceLocation,
    },
    Declaration {
        kind: String,
        fq_name: String,
        location: PolicySourceLocation,
        identity: Option<StableSemanticIdentity>,
    },
    File {
        #[serde(
            serialize_with = "crate::serialize_workspace_relative_path",
            deserialize_with = "deserialize_workspace_path"
        )]
        path: WorkspaceRelativePath,
    },
    ReferenceSite {
        location: PolicySourceLocation,
        target_fq_name: String,
        target_identity: Option<StableSemanticIdentity>,
        usage_kind: Option<String>,
        reference_facets: UnitRowReferenceFacets,
        proof: PolicyQueryProof,
    },
    ReferenceEdge {
        location: PolicySourceLocation,
        id: String,
        ast_id: Option<String>,
        target_fq_name: String,
        reference_facets: UnitRowReferenceFacets,
        proof: PolicyQueryProof,
    },
    CallSite {
        location: PolicySourceLocation,
        caller_fq_name: String,
        caller_identity: Option<StableSemanticIdentity>,
        callee_fq_name: String,
        callee_identity: Option<StableSemanticIdentity>,
        proof: PolicyQueryProof,
    },
    ExpressionSite {
        location: PolicySourceLocation,
        input_kind: String,
        parameter_index: Option<u32>,
        parameter_name: Option<String>,
    },
    JsxAttributeValue {
        location: PolicySourceLocation,
        ast_id: String,
        element_identity: String,
        coverage: String,
    },
    MemberTargetAnalysis {
        location: PolicySourceLocation,
        outcome: String,
        coverage: String,
        capture: Option<String>,
    },
    FieldWriteValue {
        location: PolicySourceLocation,
        assignment_ast_id: String,
        rhs_ast_id: String,
        receiver_identity_id: String,
        member_target_id: String,
        proof: String,
        completeness: String,
        coverage: String,
    },
    ReceiverAnalysis {
        location: PolicySourceLocation,
        analysis_kind: String,
        outcome: String,
        capture: Option<String>,
    },
    Unsupported {
        query_result_kind: String,
        location: Option<PolicySourceLocation>,
    },
    /// A canonical AST source owner, not a selected procedure interpretation.
    Procedure {
        source_owner: StableSemanticIdentity,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PolicyExportLocalDefinition {
    Defined {
        binding_name: String,
        binding_kind: String,
        binding_location: PolicySourceLocation,
    },
    Undefined,
    Unknown,
}

impl PolicyExportLocalDefinition {
    fn validate(&self) -> Result<(), ReportValueError> {
        match self {
            Self::Defined {
                binding_name,
                binding_kind,
                binding_location,
            } => {
                validate_report_prose(binding_name)?;
                validate_report_identifier(binding_kind)?;
                require_span_bearing(binding_location)?;
            }
            Self::Undefined | Self::Unknown => {}
        }
        Ok(())
    }

    fn tighten(&mut self) {
        if let Self::Defined {
            binding_name,
            binding_kind,
            ..
        } = self
        {
            tighten_string(binding_name);
            tighten_string(binding_kind);
        }
    }

    fn retained_extra(&self) -> usize {
        match self {
            Self::Defined {
                binding_name,
                binding_kind,
                binding_location,
            } => retained_extra(binding_name)
                .saturating_add(retained_extra(binding_kind))
                .saturating_add(retained_extra(binding_location)),
            Self::Undefined | Self::Unknown => 0,
        }
    }
}

// Both retained-size accounting and validation walk authored TypeRefs without
// recursively serializing them or allocating a second JSON representation.
fn python_ancestry_type_refs(
    basis: &PythonAncestryBasis,
) -> impl Iterator<Item = &brokk_bifrost_analysis::analyzer::semantic_model::TypeRef> {
    use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
    let mut pending = basis
        .claims
        .iter()
        .flat_map(|claim| &claim.declared_bases)
        .collect::<Vec<_>>();
    std::iter::from_fn(move || {
        let reference = pending.pop()?;
        match reference {
            TypeRef::Projection {
                owner,
                trait_type,
                arguments,
                ..
            } => {
                pending.push(owner);
                pending.extend(trait_type.as_deref());
                pending.extend(arguments);
            }
            TypeRef::Unknown | TypeRef::TypeParameter { .. } => {}
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                pending.extend(arguments)
            }
            TypeRef::Array { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::Slice { element }
            | TypeRef::Channel { element, .. }
            | TypeRef::FixedArray { element, .. } => pending.push(element),
            TypeRef::Map { key, value } => pending.extend([key.as_ref(), value.as_ref()]),
            TypeRef::Wildcard { bound, .. } => pending.extend(bound.as_deref()),
            TypeRef::Tuple { elements } => pending.extend(elements),
            TypeRef::Function { parameters, result } => {
                pending.extend(parameters.iter().map(|parameter| &parameter.r#type));
                pending.extend(result.as_deref());
            }
        }
        Some(reference)
    })
}

fn python_ancestry_retained_bytes(basis: &PythonAncestryBasis) -> usize {
    use brokk_bifrost_analysis::analyzer::semantic_model::{Parameter, TypeRef};
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModeledClassIdentity, PythonRuntimeBaseClaim,
    };
    let mut bytes = basis
        .claims
        .capacity()
        .saturating_mul(size_of::<PythonRuntimeBaseClaim>());
    for claim in &basis.claims {
        for identity in std::iter::once(&claim.declared_class)
            .chain(claim.class.iter())
            .chain(claim.bases.iter().flatten())
        {
            bytes = bytes
                .saturating_add(identity.qualified_name.capacity())
                .saturating_add(identity.symbol_id.capacity());
        }
        bytes = bytes
            .saturating_add(
                claim
                    .bases
                    .capacity()
                    .saturating_mul(size_of::<Option<PythonModeledClassIdentity>>()),
            )
            .saturating_add(
                claim
                    .declared_bases
                    .capacity()
                    .saturating_mul(size_of::<TypeRef>()),
            );
        let p = &claim.provenance;
        for text in [
            &p.active_model_set_hash,
            &p.pack_digest,
            &p.pack_id,
            &p.pack_version,
            &p.producer,
            &p.producer_version,
            &p.record_id,
            &p.activation.status,
            &p.activation.reason,
            &p.activation.source_kind,
            &p.activation.source_id,
        ] {
            bytes = bytes.saturating_add(text.capacity());
        }
        bytes = bytes.saturating_add(p.rule_id.as_ref().map_or(0, String::capacity));
        let evidence = &p.activation.matched_evidence;
        bytes = bytes
            .saturating_add(evidence.language.capacity())
            .saturating_add(evidence.ecosystem.capacity());
        for coordinate in [&evidence.package, &evidence.module, &evidence.toolchain]
            .into_iter()
            .flatten()
        {
            bytes = bytes
                .saturating_add(coordinate.name.capacity())
                .saturating_add(coordinate.version.as_ref().map_or(0, String::capacity));
        }
        for text in [
            &evidence.target,
            &evidence.configuration,
            &evidence.artifact_sha256,
        ]
        .into_iter()
        .flatten()
        {
            bytes = bytes.saturating_add(text.capacity());
        }
    }
    // Iterative traversal counts the actual retained capacities, including
    // unsupported authored shapes retained by an incomplete provider answer.
    for reference in python_ancestry_type_refs(basis) {
        match reference {
            TypeRef::Projection {
                trait_type,
                name,
                arguments,
                ..
            } => {
                bytes = bytes
                    .saturating_add(name.capacity())
                    .saturating_add(arguments.capacity().saturating_mul(size_of::<TypeRef>()))
                    .saturating_add(size_of::<TypeRef>());
                if trait_type.is_some() {
                    bytes = bytes.saturating_add(size_of::<TypeRef>());
                }
            }
            TypeRef::Unknown => {}
            TypeRef::Named {
                name, arguments, ..
            }
            | TypeRef::Declared {
                id: name,
                arguments,
                ..
            } => {
                bytes = bytes
                    .saturating_add(name.capacity())
                    .saturating_add(arguments.capacity().saturating_mul(size_of::<TypeRef>()));
            }
            TypeRef::TypeParameter { name } => bytes = bytes.saturating_add(name.capacity()),
            TypeRef::Array { .. }
            | TypeRef::ByRef { .. }
            | TypeRef::Pointer { .. }
            | TypeRef::Slice { .. }
            | TypeRef::Channel { .. } => {
                bytes = bytes.saturating_add(size_of::<TypeRef>());
            }
            TypeRef::FixedArray { length, .. } => {
                bytes = bytes
                    .saturating_add(size_of::<TypeRef>())
                    .saturating_add(length.capacity());
            }
            TypeRef::Map { .. } => {
                bytes = bytes.saturating_add(size_of::<TypeRef>().saturating_mul(2));
            }
            TypeRef::Wildcard { bound, .. } => {
                if bound.is_some() {
                    bytes = bytes.saturating_add(size_of::<TypeRef>());
                }
            }
            TypeRef::Tuple { elements } => {
                bytes =
                    bytes.saturating_add(elements.capacity().saturating_mul(size_of::<TypeRef>()));
            }
            TypeRef::Function { parameters, result } => {
                bytes = bytes
                    .saturating_add(parameters.capacity().saturating_mul(size_of::<Parameter>()));
                for parameter in parameters {
                    bytes =
                        bytes.saturating_add(parameter.name.as_ref().map_or(0, String::capacity));
                }
                if result.is_some() {
                    bytes = bytes.saturating_add(size_of::<TypeRef>());
                }
            }
        }
    }
    bytes
}

fn validate_python_ancestry_basis(basis: &PythonAncestryBasis) -> Result<(), ReportValueError> {
    use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
    let required_text = |text: &str| {
        if text.is_empty() {
            return Err(ReportValueError::EmptyIdentifier);
        }
        // Semantic-model artifact text already excludes NUL; keep that
        // identity boundary without imposing policy-ID spelling on model IDs.
        if text.contains('\0') {
            return Err(ReportValueError::InvalidIdentifier);
        }
        validate_report_prose(text)
    };
    let digest = |text: &str| {
        required_text(text)?;
        crate::parse_lower_sha256(text)
            .map(|_| ())
            .map_err(|_| ReportValueError::InvalidIdentifier)
    };
    if u64::try_from(python_ancestry_retained_bytes(basis)).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES
    {
        return Err(ReportValueError::TooManyBytes {
            field: "python_ancestry_basis",
            max_bytes: MAX_EVIDENCE_BYTES,
        });
    }
    for claim in &basis.claims {
        if claim.declared_bases.len() != claim.bases.len() {
            return Err(ReportValueError::InvalidIdentifier);
        }
        for identity in std::iter::once(&claim.declared_class)
            .chain(claim.class.iter())
            .chain(claim.bases.iter().flatten())
        {
            required_text(&identity.symbol_id)?;
            required_text(&identity.qualified_name)?;
        }
        let provenance = &claim.provenance;
        digest(&provenance.active_model_set_hash)?;
        digest(&provenance.pack_digest)?;
        for text in [
            &provenance.pack_id,
            &provenance.pack_version,
            &provenance.producer,
            &provenance.producer_version,
            &provenance.record_id,
            &provenance.activation.source_kind,
            &provenance.activation.source_id,
        ] {
            required_text(text)?;
        }
        if let Some(rule_id) = &provenance.rule_id {
            required_text(rule_id)?;
        }
        if provenance.activation.status != "active" {
            return Err(ReportValueError::InvalidIdentifier);
        }
        validate_report_prose(&provenance.activation.reason)?;
        let evidence = &provenance.activation.matched_evidence;
        required_text(&evidence.language)?;
        required_text(&evidence.ecosystem)?;
        for coordinate in [&evidence.package, &evidence.module, &evidence.toolchain]
            .into_iter()
            .flatten()
        {
            required_text(&coordinate.name)?;
            if let Some(version) = &coordinate.version {
                required_text(version)?;
            }
            // Matched versions originate in the existing typed catalog
            // coordinate. Reuse that field's parser without imposing a new
            // spelling grammar on package/module names or producer versions.
            let _checked = brokk_bifrost_analysis::analyzer::semantic_model::CatalogCoordinate {
                name: coordinate.name.clone(),
                version: coordinate
                    .version
                    .as_deref()
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| ReportValueError::InvalidIdentifier)?,
            };
        }
        for text in [&evidence.target, &evidence.configuration]
            .into_iter()
            .flatten()
        {
            required_text(text)?;
        }
        if let Some(artifact) = &evidence.artifact_sha256 {
            digest(artifact)?;
        }
        // Authored proof/completeness and ambiguity are evidence, not reasons
        // to discard an otherwise well-formed active contributor.
    }
    for reference in python_ancestry_type_refs(basis) {
        match reference {
            TypeRef::Projection { name, .. }
            | TypeRef::Named { name, .. }
            | TypeRef::TypeParameter { name } => required_text(name)?,
            TypeRef::Declared { id, .. } => required_text(id)?,
            TypeRef::FixedArray { length, .. } => required_text(length)?,
            TypeRef::Function { parameters, .. } => {
                for parameter in parameters {
                    if let Some(name) = &parameter.name {
                        required_text(name)?;
                    }
                }
            }
            TypeRef::Unknown
            | TypeRef::Array { .. }
            | TypeRef::ByRef { .. }
            | TypeRef::Pointer { .. }
            | TypeRef::Slice { .. }
            | TypeRef::Channel { .. }
            | TypeRef::Map { .. }
            | TypeRef::Wildcard { .. }
            | TypeRef::Tuple { .. } => {}
        }
    }
    Ok(())
}

impl PolicyQueryResultRef {
    pub fn file(path: WorkspaceRelativePath) -> Self {
        Self::File { path }
    }

    pub const fn result_domain(&self) -> Option<MatchResultDomain> {
        match self {
            Self::DependencyEvidence { .. } => Some(MatchResultDomain::DependencyEvidence),
            Self::ConfigurationFact { .. } => Some(MatchResultDomain::ConfigurationFact),
            Self::GenerationSite { .. } => Some(MatchResultDomain::GenerationSite),
            Self::Export { .. } => Some(MatchResultDomain::Export),
            Self::CrossDomain { .. } => Some(MatchResultDomain::CrossDomain),
            Self::Directive { .. } => Some(MatchResultDomain::Directive),
            Self::StructuralMatch { .. } | Self::PythonHierarchyFact { .. } => {
                Some(MatchResultDomain::StructuralMatch)
            }
            Self::Binding { .. } => Some(MatchResultDomain::Binding),
            Self::LexicalScope { .. } => Some(MatchResultDomain::LexicalScope),
            Self::Occurrence { .. } => Some(MatchResultDomain::Occurrence),
            Self::Declaration { .. } => Some(MatchResultDomain::Declaration),
            Self::File { .. } => Some(MatchResultDomain::File),
            Self::ReferenceSite { .. } => Some(MatchResultDomain::ReferenceSite),
            Self::ReferenceEdge { .. } => Some(MatchResultDomain::ReferenceEdge),
            Self::CallSite { .. } => Some(MatchResultDomain::CallSite),
            Self::ExpressionSite { .. } => Some(MatchResultDomain::ExpressionSite),
            Self::JsxAttributeValue { .. } => Some(MatchResultDomain::JsxAttributeValue),
            Self::FieldWriteValue { .. } => Some(MatchResultDomain::FieldWriteValue),
            Self::MemberTargetAnalysis { .. }
            | Self::ReceiverAnalysis { .. }
            | Self::Unsupported { .. }
            | Self::Procedure { .. } => None,
        }
    }

    pub const fn location(&self) -> Option<&PolicySourceLocation> {
        match self {
            Self::DependencyEvidence { location, .. }
            | Self::ConfigurationFact { location, .. }
            | Self::GenerationSite { location, .. }
            | Self::Export { location, .. }
            | Self::CrossDomain { location, .. }
            | Self::Directive { location }
            | Self::StructuralMatch { location, .. }
            | Self::PythonHierarchyFact { location, .. }
            | Self::Binding { location, .. }
            | Self::LexicalScope { location, .. }
            | Self::Occurrence { location, .. }
            | Self::Declaration { location, .. }
            | Self::ReferenceSite { location, .. }
            | Self::ReferenceEdge { location, .. }
            | Self::CallSite { location, .. }
            | Self::ExpressionSite { location, .. }
            | Self::JsxAttributeValue { location, .. }
            | Self::MemberTargetAnalysis { location, .. }
            | Self::FieldWriteValue { location, .. }
            | Self::ReceiverAnalysis { location, .. } => Some(location),
            Self::File { .. } | Self::Procedure { .. } => None,
            Self::Unsupported { location, .. } => location.as_ref(),
        }
    }

    pub fn path(&self) -> Option<&str> {
        match self {
            Self::File { path } => Some(path.as_str()),
            Self::Procedure { source_owner } => Some(source_owner.path().as_str()),
            _ => self.location().map(PolicySourceLocation::path),
        }
    }

    pub fn validate(&self) -> Result<(), ReportValueError> {
        match self {
            Self::Procedure { source_owner } => {
                if source_owner.derivation()
                    != Some(crate::StableIdentityDerivation::CanonicalAstIdentity)
                {
                    return Err(ReportValueError::InvalidIdentifier);
                }
            }
            Self::DependencyEvidence {
                location,
                id,
                ecosystem,
                package,
                evidence_kind,
                scope,
                source_digest,
                version_requirement,
                exact_version,
                source,
                declared_by,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                for text in [ecosystem, package, evidence_kind, scope, source_digest] {
                    validate_report_prose(text)?;
                }
                for text in [version_requirement, exact_version, source, declared_by]
                    .into_iter()
                    .flatten()
                {
                    validate_report_prose(text)?;
                }
            }
            Self::ConfigurationFact {
                location,
                id,
                fact_id,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                validate_report_identifier(fact_id)?;
            }
            Self::GenerationSite {
                location,
                id,
                ast_id,
                kind,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                if let Some(ast_id) = ast_id {
                    validate_report_identifier(ast_id)?;
                }
                validate_report_identifier(kind)?;
            }
            Self::Export {
                location,
                id,
                form,
                exported_name,
                target_fq_name,
                local_definition,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                validate_report_identifier(form)?;
                validate_report_prose(exported_name)?;
                if let Some(target_fq_name) = target_fq_name {
                    validate_report_prose(target_fq_name)?;
                }
                if let Some(local_definition) = local_definition {
                    local_definition.validate()?;
                }
            }
            Self::CrossDomain {
                location: _,
                id,
                operator,
                domain,
                code_id,
                configuration_id,
                configuration_location,
                dependency_mitigation,
            } => {
                if let Some(mitigation) = dependency_mitigation {
                    mitigation.validate()?;
                }
                validate_report_identifier(id)?;
                validate_report_identifier(operator)?;
                validate_report_identifier(domain)?;
                for identifier in [code_id, configuration_id].into_iter().flatten() {
                    validate_report_identifier(identifier)?;
                }
                if let Some(location) = configuration_location {
                    require_span_bearing(location)?;
                }
            }
            Self::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                location,
                ancestry_basis,
            } => {
                require_span_bearing(location)?;
                validate_report_prose(id)?;
                validate_report_prose(root_id)?;
                for id in [declaration_id, owner_id, target_id, target_owner_id]
                    .into_iter()
                    .flatten()
                {
                    validate_report_prose(id)?;
                }
                validate_report_identifier(fact_kind)?;
                validate_report_identifier(outcome)?;
                if !matches!(coverage.as_str(), "complete" | "open") {
                    return Err(ReportValueError::InvalidIdentifier);
                }
                if let Some(reason) = reason {
                    validate_report_identifier(reason)?;
                }
                validate_python_ancestry_basis(ancestry_basis)?;
            }
            Self::Directive { location } => require_span_bearing(location)?,
            Self::StructuralMatch {
                kind,
                location,
                identity,
            }
            | Self::Declaration {
                kind,
                location,
                identity,
                ..
            } => {
                validate_report_identifier(kind)?;
                require_span_bearing(location)?;
                validate_identity_path(identity.as_ref(), location)?;
            }
            Self::Binding {
                id,
                ast_id,
                name,
                location,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                if let Some(ast_id) = ast_id {
                    validate_report_identifier(ast_id)?;
                }
                validate_report_prose(name)?;
            }
            Self::LexicalScope {
                id,
                ast_id,
                location,
                ..
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                if let Some(ast_id) = ast_id {
                    validate_report_identifier(ast_id)?;
                }
            }
            Self::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
                location,
            } => {
                require_span_bearing(location)?;
                for identifier in [id, ast_id, class, role, namespace] {
                    validate_report_identifier(identifier)?;
                }
            }
            Self::File { .. } => {}
            Self::ReferenceEdge {
                location,
                id,
                ast_id,
                target_fq_name,
                reference_facets,
                ..
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                if let Some(ast_id) = ast_id {
                    validate_report_identifier(ast_id)?;
                }
                validate_report_prose(target_fq_name)?;
                for label in reference_facets
                    .known
                    .iter()
                    .chain(&reference_facets.undecided)
                {
                    validate_report_identifier(label)?;
                }
            }
            Self::ReferenceSite {
                location,
                target_fq_name,
                usage_kind,
                reference_facets,
                ..
            } => {
                require_span_bearing(location)?;
                validate_report_prose(target_fq_name)?;
                if let Some(usage_kind) = usage_kind {
                    validate_report_identifier(usage_kind)?;
                }
                for label in reference_facets
                    .known
                    .iter()
                    .chain(&reference_facets.undecided)
                {
                    validate_report_identifier(label)?;
                }
            }
            Self::CallSite {
                location,
                caller_fq_name,
                caller_identity,
                callee_fq_name,
                ..
            } => {
                require_span_bearing(location)?;
                validate_identity_path(caller_identity.as_ref(), location)?;
                validate_report_prose(caller_fq_name)?;
                validate_report_prose(callee_fq_name)?;
            }
            Self::ExpressionSite {
                location,
                input_kind,
                parameter_name,
                ..
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(input_kind)?;
                if let Some(parameter_name) = parameter_name {
                    validate_report_prose(parameter_name)?;
                }
            }
            Self::JsxAttributeValue {
                location,
                ast_id,
                element_identity,
                coverage,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(ast_id)?;
                validate_report_identifier(element_identity)?;
                validate_report_identifier(coverage)?;
            }
            Self::MemberTargetAnalysis {
                location,
                outcome,
                coverage,
                capture,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(outcome)?;
                validate_report_identifier(coverage)?;
                if let Some(capture) = capture {
                    validate_report_prose(capture)?;
                }
            }
            Self::FieldWriteValue {
                location,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                proof,
                completeness,
                coverage,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(assignment_ast_id)?;
                validate_report_identifier(rhs_ast_id)?;
                // Receiver and member identities are opaque analyzer ids, not
                // report identifiers: a source declaration id is
                // `decl:v1:<hex>`, a modeled member is its dotted name.
                validate_report_prose(receiver_identity_id)?;
                validate_report_prose(member_target_id)?;
                validate_report_identifier(proof)?;
                validate_report_identifier(completeness)?;
                validate_report_identifier(coverage)?;
            }
            Self::ReceiverAnalysis {
                location,
                analysis_kind,
                outcome,
                capture,
                ..
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(analysis_kind)?;
                validate_report_identifier(outcome)?;
                if let Some(capture) = capture {
                    validate_report_prose(capture)?;
                }
            }
            Self::Unsupported {
                query_result_kind, ..
            } => validate_report_identifier(query_result_kind)?,
        }
        if let Self::Declaration { fq_name, .. } = self {
            validate_report_prose(fq_name)?;
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn terminal_shape(
        &self,
    ) -> Option<(MatchResultDomain, &str, Option<&PolicySourceLocation>)> {
        Some((self.result_domain()?, self.path()?, self.location()))
    }

    fn tighten_owned_storage(&mut self) {
        match self {
            Self::Procedure { .. } => {}
            Self::DependencyEvidence {
                id,
                ecosystem,
                package,
                evidence_kind,
                scope,
                source_digest,
                version_requirement,
                exact_version,
                source,
                declared_by,
                ..
            } => {
                for text in [id, ecosystem, package, evidence_kind, scope, source_digest] {
                    tighten_string(text);
                }
                for text in [version_requirement, exact_version, source, declared_by]
                    .into_iter()
                    .flatten()
                {
                    tighten_string(text);
                }
            }
            Self::ConfigurationFact { id, fact_id, .. } => {
                tighten_string(id);
                tighten_string(fact_id);
            }
            Self::GenerationSite {
                id, ast_id, kind, ..
            } => {
                tighten_string(id);
                if let Some(ast_id) = ast_id {
                    tighten_string(ast_id);
                }
                tighten_string(kind);
            }
            Self::Export {
                id,
                form,
                exported_name,
                target_fq_name,
                local_definition,
                ..
            } => {
                tighten_string(id);
                tighten_string(form);
                tighten_string(exported_name);
                if let Some(target_fq_name) = target_fq_name {
                    tighten_string(target_fq_name);
                }
                if let Some(local_definition) = local_definition {
                    local_definition.tighten();
                }
            }
            Self::CrossDomain {
                id,
                operator,
                domain,
                code_id,
                configuration_id,
                dependency_mitigation,
                ..
            } => {
                if let Some(mitigation) = dependency_mitigation {
                    mitigation.tighten_storage();
                }
                tighten_string(id);
                tighten_string(operator);
                tighten_string(domain);
                for identifier in [code_id, configuration_id].into_iter().flatten() {
                    tighten_string(identifier);
                }
            }
            Self::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                ..
            } => {
                tighten_string(id);
                tighten_string(root_id);
                for id in [declaration_id, owner_id, target_id, target_owner_id]
                    .into_iter()
                    .flatten()
                {
                    tighten_string(id);
                }
                tighten_string(fact_kind);
                tighten_string(outcome);
                tighten_string(coverage);
                if let Some(reason) = reason {
                    tighten_string(reason);
                }
            }
            Self::Directive { .. } => {}
            Self::StructuralMatch { kind, .. } => tighten_string(kind),
            Self::Binding {
                id, ast_id, name, ..
            } => {
                tighten_string(id);
                if let Some(ast_id) = ast_id {
                    tighten_string(ast_id);
                }
                tighten_string(name);
            }
            Self::LexicalScope { id, ast_id, .. } => {
                tighten_string(id);
                if let Some(ast_id) = ast_id {
                    tighten_string(ast_id);
                }
            }
            Self::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
                ..
            } => {
                for identifier in [id, ast_id, class, role, namespace] {
                    tighten_string(identifier);
                }
            }
            Self::Declaration { kind, fq_name, .. } => {
                tighten_string(kind);
                tighten_string(fq_name);
            }
            Self::File { .. } => {}
            Self::ReferenceEdge {
                id,
                ast_id,
                target_fq_name,
                ..
            } => {
                tighten_string(id);
                if let Some(ast_id) = ast_id {
                    tighten_string(ast_id);
                }
                tighten_string(target_fq_name);
            }
            Self::ReferenceSite {
                target_fq_name,
                usage_kind,
                ..
            } => {
                tighten_string(target_fq_name);
                if let Some(usage_kind) = usage_kind {
                    tighten_string(usage_kind);
                }
            }
            Self::CallSite {
                caller_fq_name,
                callee_fq_name,
                ..
            } => {
                tighten_string(caller_fq_name);
                tighten_string(callee_fq_name);
            }
            Self::ExpressionSite {
                input_kind,
                parameter_name,
                ..
            } => {
                tighten_string(input_kind);
                if let Some(parameter_name) = parameter_name {
                    tighten_string(parameter_name);
                }
            }
            Self::JsxAttributeValue {
                ast_id,
                element_identity,
                coverage,
                ..
            } => {
                tighten_string(ast_id);
                tighten_string(element_identity);
                tighten_string(coverage);
            }
            Self::MemberTargetAnalysis {
                outcome,
                coverage,
                capture,
                ..
            } => {
                tighten_string(outcome);
                tighten_string(coverage);
                if let Some(capture) = capture {
                    tighten_string(capture);
                }
            }
            Self::FieldWriteValue {
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                proof,
                completeness,
                coverage,
                ..
            } => {
                tighten_string(assignment_ast_id);
                tighten_string(rhs_ast_id);
                tighten_string(receiver_identity_id);
                tighten_string(member_target_id);
                tighten_string(proof);
                tighten_string(completeness);
                tighten_string(coverage);
            }
            Self::ReceiverAnalysis {
                analysis_kind,
                outcome,
                capture,
                ..
            } => {
                tighten_string(analysis_kind);
                tighten_string(outcome);
                if let Some(capture) = capture {
                    tighten_string(capture);
                }
            }
            Self::Unsupported {
                query_result_kind, ..
            } => tighten_string(query_result_kind),
        }
    }
}

impl RetainedSize for PolicyQueryResultRef {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Procedure { source_owner } => retained_extra(source_owner),
            Self::DependencyEvidence {
                location,
                id,
                ecosystem,
                package,
                evidence_kind,
                scope,
                source_digest,
                version_requirement,
                exact_version,
                source,
                declared_by,
            } => retained_extra(location)
                .saturating_add(
                    [id, ecosystem, package, evidence_kind, scope, source_digest]
                        .iter()
                        .map(|s| s.capacity())
                        .sum::<usize>(),
                )
                .saturating_add(
                    [version_requirement, exact_version, source, declared_by]
                        .iter()
                        .filter_map(|s| s.as_ref())
                        .map(|s| s.capacity())
                        .sum::<usize>(),
                ),
            Self::ConfigurationFact {
                location,
                id,
                fact_id,
            } => retained_extra(location)
                .saturating_add(id.capacity())
                .saturating_add(fact_id.capacity()),
            Self::GenerationSite {
                location,
                id,
                ast_id,
                kind,
            } => retained_extra(location)
                .saturating_add(id.capacity())
                .saturating_add(retained_extra(ast_id))
                .saturating_add(kind.capacity()),
            Self::Export {
                location,
                id,
                form,
                exported_name,
                target_fq_name,
                local_definition,
            } => retained_extra(location)
                .saturating_add(id.capacity())
                .saturating_add(form.capacity())
                .saturating_add(exported_name.capacity())
                .saturating_add(retained_extra(target_fq_name))
                .saturating_add(
                    local_definition
                        .as_ref()
                        .map_or(0, PolicyExportLocalDefinition::retained_extra),
                ),
            Self::CrossDomain {
                location,
                id,
                operator,
                domain,
                code_id,
                configuration_id,
                configuration_location,
                dependency_mitigation,
            } => retained_extra(location)
                .saturating_add(id.capacity())
                .saturating_add(operator.capacity())
                .saturating_add(domain.capacity())
                .saturating_add(retained_extra(code_id))
                .saturating_add(retained_extra(configuration_id))
                .saturating_add(retained_extra(configuration_location))
                .saturating_add(retained_extra(dependency_mitigation)),
            Self::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                location,
                ancestry_basis,
            } => id
                .capacity()
                .saturating_add(root_id.capacity())
                .saturating_add(retained_extra(declaration_id))
                .saturating_add(retained_extra(owner_id))
                .saturating_add(retained_extra(target_id))
                .saturating_add(retained_extra(target_owner_id))
                .saturating_add(fact_kind.capacity())
                .saturating_add(outcome.capacity())
                .saturating_add(coverage.capacity())
                .saturating_add(retained_extra(reason))
                .saturating_add(retained_extra(location))
                .saturating_add(python_ancestry_retained_bytes(ancestry_basis)),
            Self::Directive { location } => retained_extra(location),
            Self::StructuralMatch {
                kind,
                location,
                identity,
            } => kind
                .capacity()
                .saturating_add(retained_extra(location))
                .saturating_add(retained_extra(identity)),
            Self::Binding {
                id,
                ast_id,
                name,
                location,
            } => id
                .capacity()
                .saturating_add(retained_extra(ast_id))
                .saturating_add(name.capacity())
                .saturating_add(retained_extra(location)),
            Self::LexicalScope {
                id,
                ast_id,
                location,
                ..
            } => id
                .capacity()
                .saturating_add(retained_extra(ast_id))
                .saturating_add(retained_extra(location)),
            Self::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
                location,
            } => [id, ast_id, class, role, namespace]
                .iter()
                .map(|value| value.capacity())
                .sum::<usize>()
                .saturating_add(retained_extra(location)),
            Self::Declaration {
                kind,
                fq_name,
                location,
                identity,
            } => kind
                .capacity()
                .saturating_add(fq_name.capacity())
                .saturating_add(retained_extra(location))
                .saturating_add(retained_extra(identity)),
            Self::File { path } => retained_extra(path),
            Self::ReferenceEdge {
                location,
                id,
                ast_id,
                target_fq_name,
                reference_facets,
                ..
            } => retained_extra(location)
                .saturating_add(id.capacity())
                .saturating_add(retained_extra(ast_id))
                .saturating_add(target_fq_name.capacity())
                .saturating_add(retained_extra(&reference_facets.known))
                .saturating_add(retained_extra(&reference_facets.undecided)),
            Self::ReferenceSite {
                location,
                target_fq_name,
                target_identity,
                usage_kind,
                reference_facets,
                ..
            } => retained_extra(location)
                .saturating_add(target_fq_name.capacity())
                .saturating_add(retained_extra(target_identity))
                .saturating_add(retained_extra(usage_kind))
                .saturating_add(retained_extra(&reference_facets.known))
                .saturating_add(retained_extra(&reference_facets.undecided)),
            Self::CallSite {
                location,
                caller_fq_name,
                caller_identity,
                callee_fq_name,
                callee_identity,
                ..
            } => retained_extra(location)
                .saturating_add(caller_fq_name.capacity())
                .saturating_add(retained_extra(caller_identity))
                .saturating_add(callee_fq_name.capacity())
                .saturating_add(retained_extra(callee_identity)),
            Self::ExpressionSite {
                location,
                input_kind,
                parameter_name,
                ..
            } => retained_extra(location)
                .saturating_add(input_kind.capacity())
                .saturating_add(retained_extra(parameter_name)),
            Self::JsxAttributeValue {
                location,
                ast_id,
                element_identity,
                coverage,
            } => retained_extra(location)
                .saturating_add(ast_id.capacity())
                .saturating_add(element_identity.capacity())
                .saturating_add(coverage.capacity()),
            Self::MemberTargetAnalysis {
                location,
                outcome,
                coverage,
                capture,
            } => retained_extra(location)
                .saturating_add(outcome.capacity())
                .saturating_add(coverage.capacity())
                .saturating_add(retained_extra(capture)),
            Self::FieldWriteValue {
                location,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                proof,
                completeness,
                coverage,
            } => retained_extra(location)
                .saturating_add(assignment_ast_id.capacity())
                .saturating_add(rhs_ast_id.capacity())
                .saturating_add(receiver_identity_id.capacity())
                .saturating_add(member_target_id.capacity())
                .saturating_add(proof.capacity())
                .saturating_add(completeness.capacity())
                .saturating_add(coverage.capacity()),
            Self::ReceiverAnalysis {
                location,
                analysis_kind,
                outcome,
                capture,
            } => retained_extra(location)
                .saturating_add(analysis_kind.capacity())
                .saturating_add(outcome.capacity())
                .saturating_add(retained_extra(capture)),
            Self::Unsupported {
                query_result_kind,
                location,
            } => query_result_kind
                .capacity()
                .saturating_add(retained_extra(location)),
        })
    }
}

/// Read one workspace-relative path back through its own validating parser.
///
/// A stored path that is absolute, carries a platform prefix, or names a
/// component no workspace path may name is a load error: the finding it belongs
/// to would locate itself somewhere the workspace does not reach.
fn deserialize_workspace_path<'de, D>(deserializer: D) -> Result<WorkspaceRelativePath, D::Error>
where
    D: Deserializer<'de>,
{
    let wire = String::deserialize(deserializer)?;
    WorkspaceRelativePath::new(&wire).map_err(de::Error::custom)
}

fn require_span_bearing(location: &PolicySourceLocation) -> Result<(), ReportValueError> {
    if location.is_artifact_only() {
        return Err(ReportValueError::ResultLocationMustHaveSpan);
    }
    Ok(())
}

fn validate_identity_path(
    identity: Option<&StableSemanticIdentity>,
    location: &PolicySourceLocation,
) -> Result<(), ReportValueError> {
    if identity.is_some_and(|identity| identity.path().as_str() != location.path()) {
        return Err(ReportValueError::StableIdentityPathMismatch);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyQueryProof {
    Exact,
    Resolved,
    NameBased,
    Ambiguous,
    Unknown,
}

impl<'de> Deserialize<'de> for PolicyQueryProvenanceStep {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            operation: String,
            result: PolicyQueryResultRef,
            via: Option<PolicyQueryResultRef>,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new(wire.operation, wire.result, wire.via).map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for PolicyQueryProvenance {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            branch: Vec<u32>,
            seed: PolicyQueryResultRef,
            steps: Vec<PolicyQueryProvenanceStep>,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new(wire.branch, wire.seed, wire.steps).map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for MatchFindingEvidence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            result_domain: MatchResultDomain,
            anchor: MatchFindingAnchor,
            terminal: PolicyQueryResultRef,
            provenance: Vec<PolicyQueryProvenance>,
            provenance_truncated: bool,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new(
            wire.result_domain,
            wire.anchor,
            wire.terminal,
            wire.provenance,
            wire.provenance_truncated,
        )
        .map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for PolicyFindingEvidence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // Only the two families whose work is partitioned into evaluation units
        // are read back. Taint, flow and typestate evidence has no
        // deserialization at all -- their families are evaluated whole, so no
        // stored product ever carries one, and an evidence tree nothing can
        // produce is not a shape to accept.
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum Wire {
            Match {
                evidence: Box<MatchFindingEvidence>,
            },
            Assertion {
                evidence: Box<AssertionFindingEvidence>,
            },
        }

        Ok(match Wire::deserialize(deserializer)? {
            Wire::Match { evidence } => Self::Match {
                evidence: *evidence,
            },
            Wire::Assertion { evidence } => Self::Assertion {
                evidence: *evidence,
            },
        })
    }
}

impl RetainedSize for PolicyQueryProof {}
