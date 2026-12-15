use super::ir::{
    AbsentMemberProofFilter, ArityConstraint, AssignmentRelationFilter, AssignmentRelationKind,
    BindingFilter, BindingOfOptions, BindingSeed, BranchRelationFilter, BranchRelationKind,
    CallArgumentSelector, CallIdentity, CallInputSelector, CallSiteTraversalFilter,
    CallTraversalFilter, CandidateFilter, CandidateOutcomeLabel, CodeQuery, CodeQueryPlan,
    CodeQueryPlanSource, CodeQueryResultDetail, CodeQuerySeed, ConfigurationCodeMatch,
    ConfigurationCodeRelation, ConfigurationCompletenessFilter, ConfigurationFactsFilter,
    ConfigurationFactsSeed, ConfigurationKeyRelation, ConfigurationNodeKindFilter,
    ConfigurationRouteFilter, ConfigurationRouteSegmentFilter, ControlRelationFilter,
    CountPredicate, CppProvenanceFilter, CrossDomainCorrelation, CrossDomainRelation,
    CrossDomainRequirement, DEFAULT_LIMIT, DeclarationModifier, DeclarationStateFilter,
    DecoratorBindingFilter, DependencyConfigurationRelation, DependencyEvidenceFilter,
    DependencyEvidenceSeed, EdgeFilter, EnclosingPattern, ExportFilter, ExportSeed,
    FailureUseConsumer, FailureUseProvenance, FieldWriteValueTraversal, FlowRelationFilter,
    GenerationSiteFilter, GenerationSiteSeed, HierarchyTraversal, JsxAttributeValueTraversal,
    KeyedReadKeySelector, KeyedReadValueTraversal, LanguageRule, MAX_ARITY,
    MAX_BINDING_NAME_LENGTH, MAX_CAPTURE_LENGTH, MAX_CONFIGURATION_FILTER_ENTRIES,
    MAX_CONFIGURATION_KEY_LENGTH, MAX_CONFIGURATION_ROUTE_SEGMENTS, MAX_CONFIGURATION_VALUE_LENGTH,
    MAX_CORRELATION_DOCUMENTS, MAX_DECORATOR_BINDING_FILTER_LENGTH, MAX_ENVIRONMENT_FILTER_ENTRIES,
    MAX_KIND_LIST_ENTRIES, MAX_KWARG_NAME_LENGTH, MAX_KWARGS, MAX_LANGUAGE_FILTERS,
    MAX_OCCURRENCE_FILTER_ENTRIES, MAX_PATTERN_DEPTH, MAX_PATTERN_NODES, MAX_QUERY_BRANCHES,
    MAX_QUERY_PLAN_DEPTH, MAX_QUERY_PLAN_NODES, MAX_QUERY_STEPS, MAX_ROLE_LIST_ENTRIES,
    MAX_ROW_PREDICATE_SET_MEMBERS, MAX_ROW_PREDICATES, MAX_ROW_PROJECTION_COLUMNS,
    MAX_STRING_PREDICATE_LENGTH, MAX_WHERE_GLOBS, OccurrenceFilter, OccurrenceSeed, PathFilter,
    PathSeed, Pattern, QueryError, QueryPathEntry, QueryPathScope, QueryRowLiteral,
    QueryRowPredicate, QueryRowPredicateOp, QueryRowPredicateOperand, QueryRowProjectionColumn,
    QueryStep, ReceiverTraversalFilter, ReferenceTraversalFilter, ResolvedCallFilter,
    ResolvedCallProof, ResolvedCallReceiverType, ResolvedValueAccess, ResolvedValueFilter,
    ResultContractFailureUseFilter, RewritePathFilter, ScopeFilter, ScopeSeed, SegmentsOfOptions,
    SetOperator, StateEventFilter, StringPredicate, TaintTraversal, TypestateTraversal,
    UNATTRIBUTED_TIER_LABEL, ValueFlowTraversal, WitnessTraversal, intersect_language_scopes,
};
use super::schema::{
    ALL_QUERY_PLAN_SOURCES, ALL_QUERY_STEP_OPS, CodeQueryExecutionMode, MEMBER_FORM_LABELS,
    PatternField, QueryField, QueryStepField, StringPredicateField,
    call_traversal_completeness_from_label, configuration_member_role_from_label,
    configuration_provenance_from_label, configuration_scalar_kind_from_label,
    jsx_element_identity_from_label, reference_kind_from_label, rql_schema_version_registry,
    usage_kind_from_label, usage_proof_from_label, usage_surface_from_label,
};
use super::{child_path, index_path};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::cpp_class_facts::CppClassFactKind;
use brokk_bifrost_core::analyzer::cpp_facts::CppProvenanceRule;
use brokk_bifrost_core::analyzer::statement_facts::StatementFactKind;
use brokk_bifrost_core::analyzer::structural::body_relations::{BodyOwner, BodyState};
use brokk_bifrost_core::analyzer::structural::control_relation::{
    ControlExitPartition, ControlRelationKind,
};
use brokk_bifrost_core::analyzer::structural::edges::{OwnerRelation, SiteClass};
use brokk_bifrost_core::analyzer::structural::facts::AssignmentSequenceKind;
use brokk_bifrost_core::analyzer::structural::flow_state::{
    FlowCertainty, FlowRelation as FlowRelationLabel, FlowSubjectKind, StateEventClass,
    StateEventReadCause,
};
use brokk_bifrost_core::analyzer::structural::kinds::{ALL_KINDS, NormalizedKind, Role};
use brokk_bifrost_core::analyzer::structural::materialization::{
    DeclarationOrigin, ExportForm, GenerationInputClass, GenerationKind,
};
use brokk_bifrost_core::analyzer::structural::occurrences::{
    Namespace, OccurrenceClass, OccurrenceRole,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    ALL_DECLARED_VISIBILITIES, BindingKind, BoundaryStatus, DeclaredVisibility, HoistingClass,
    PrecedenceTier, RejectionReason,
};
use brokk_bifrost_core::analyzer::structural::rewrite_path::{
    RewriteDomainKind, RewriteOutcomeKind,
};
use brokk_bifrost_core::schema_version::SchemaVersionRegistry;
use serde_json::{Map, Value};
use std::num::NonZeroUsize;

impl CodeQuery {
    pub fn from_json(value: &Value) -> Result<Self, QueryError> {
        Self::from_json_with_schema_registry(value, rql_schema_version_registry())
    }

    pub(super) fn from_json_with_schema_registry(
        value: &Value,
        schema_versions: &SchemaVersionRegistry,
    ) -> Result<Self, QueryError> {
        let query = Self::from_json_unvalidated_with_schema_registry(value, schema_versions)?;
        query.validate_steps()?;
        Ok(query)
    }

    pub(super) fn from_json_unvalidated_with_schema_registry(
        value: &Value,
        schema_versions: &SchemaVersionRegistry,
    ) -> Result<Self, QueryError> {
        let object = as_object(value, "")?;
        let mut budget = QueryBudget::default();
        let fields = collect_query_fields(object, "")?;
        let schema_version =
            decode_schema_version(fields.schema_version, "schema_version", schema_versions)?;

        let limit = match fields.limit {
            None => DEFAULT_LIMIT,
            Some(value) => decode_limit(value, "limit")?,
        };
        let result_detail = match fields.result_detail {
            None => CodeQueryResultDetail::Compact,
            Some(value) => decode_result_detail(value, "result_detail")?,
        };
        let execution_mode = match fields.execution_mode {
            None => CodeQueryExecutionMode::default(),
            Some(value) => decode_execution_mode(value, "execution_mode")?,
        };

        let query = Self {
            schema_version,
            plan: decode_plan(fields, "", &mut budget, true, 0)?,
            limit,
            result_detail,
            execution_mode,
        };
        Ok(query)
    }
}

#[derive(Default)]
struct QueryBudget {
    pattern_nodes: usize,
    plan_nodes: usize,
}

fn as_object<'a>(value: &'a Value, path: &str) -> Result<&'a Map<String, Value>, QueryError> {
    value.as_object().ok_or_else(|| {
        QueryError::new(
            path,
            format!("expected an object, got {}", type_name(value)),
        )
    })
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

#[derive(Clone, Copy, Default)]
struct QueryFields<'a> {
    where_globs: Option<&'a Value>,
    languages: Option<&'a Value>,
    root: Option<&'a Value>,
    union: Option<&'a Value>,
    intersect: Option<&'a Value>,
    except: Option<&'a Value>,
    inside: Option<&'a Value>,
    inside_decl: Option<&'a Value>,
    inside_iteration: Option<&'a Value>,
    not_inside: Option<&'a Value>,
    occurrences: Option<&'a Value>,
    scopes: Option<&'a Value>,
    bindings: Option<&'a Value>,
    generation_sites: Option<&'a Value>,
    exports: Option<&'a Value>,
    dependency_evidence: Option<&'a Value>,
    configuration_facts: Option<&'a Value>,
    call_reachability: Option<&'a Value>,
    correlate: Option<&'a Value>,
    require_both: Option<&'a Value>,
    join: Option<&'a Value>,
    paths: Option<&'a Value>,
    steps: Option<&'a Value>,
    limit: Option<&'a Value>,
    result_detail: Option<&'a Value>,
    execution_mode: Option<&'a Value>,
    schema_version: Option<&'a Value>,
}

impl<'a> QueryFields<'a> {
    /// The value this query authored for one plan source, if any.
    fn source(&self, source: QueryField) -> Option<&'a Value> {
        match source {
            QueryField::Match => self.root,
            QueryField::Occurrences => self.occurrences,
            QueryField::Scopes => self.scopes,
            QueryField::Bindings => self.bindings,
            QueryField::GenerationSites => self.generation_sites,
            QueryField::Exports => self.exports,
            QueryField::DependencyEvidence => self.dependency_evidence,
            QueryField::ConfigurationFacts => self.configuration_facts,
            QueryField::CallReachability => self.call_reachability,
            QueryField::Correlate => self.correlate,
            QueryField::RequireBoth => self.require_both,
            QueryField::Join => self.join,
            QueryField::Paths => self.paths,
            QueryField::Union => self.union,
            QueryField::Intersect => self.intersect,
            QueryField::Except => self.except,
            other => unreachable!("{} is not a query plan source", other.label()),
        }
    }
}

fn collect_query_fields<'a>(
    object: &'a Map<String, Value>,
    path: &str,
) -> Result<QueryFields<'a>, QueryError> {
    let mut fields = QueryFields::default();
    for (key, value) in object {
        let Some(field) = QueryField::from_label(key) else {
            return Err(QueryError::new(
                child_path(path, key),
                "unknown field in query object",
            ));
        };
        match field {
            QueryField::Where => fields.where_globs = Some(value),
            QueryField::Languages => fields.languages = Some(value),
            QueryField::Match => fields.root = Some(value),
            QueryField::Union => fields.union = Some(value),
            QueryField::Intersect => fields.intersect = Some(value),
            QueryField::Except => fields.except = Some(value),
            QueryField::Inside => fields.inside = Some(value),
            QueryField::InsideDecl => fields.inside_decl = Some(value),
            QueryField::InsideIteration => fields.inside_iteration = Some(value),
            QueryField::NotInside => fields.not_inside = Some(value),
            QueryField::Occurrences => fields.occurrences = Some(value),
            QueryField::Scopes => fields.scopes = Some(value),
            QueryField::Bindings => fields.bindings = Some(value),
            QueryField::GenerationSites => fields.generation_sites = Some(value),
            QueryField::Exports => fields.exports = Some(value),
            QueryField::DependencyEvidence => fields.dependency_evidence = Some(value),
            QueryField::ConfigurationFacts => fields.configuration_facts = Some(value),
            QueryField::CallReachability => fields.call_reachability = Some(value),
            QueryField::Correlate => fields.correlate = Some(value),
            QueryField::RequireBoth => fields.require_both = Some(value),
            QueryField::Join => fields.join = Some(value),
            QueryField::Paths => fields.paths = Some(value),
            QueryField::Steps => fields.steps = Some(value),
            QueryField::Limit => fields.limit = Some(value),
            QueryField::ResultDetail => fields.result_detail = Some(value),
            QueryField::ExecutionMode => fields.execution_mode = Some(value),
            QueryField::SchemaVersion => fields.schema_version = Some(value),
        }
    }
    Ok(fields)
}

fn decode_plan(
    fields: QueryFields<'_>,
    path: &str,
    budget: &mut QueryBudget,
    root: bool,
    depth: usize,
) -> Result<CodeQueryPlan, QueryError> {
    if depth > MAX_QUERY_PLAN_DEPTH {
        return Err(QueryError::new(
            path,
            format!("query plan depth must be at most {MAX_QUERY_PLAN_DEPTH}"),
        ));
    }
    budget.plan_nodes += 1;
    if budget.plan_nodes > MAX_QUERY_PLAN_NODES {
        return Err(QueryError::new(
            path,
            format!("query plan may contain at most {MAX_QUERY_PLAN_NODES} nodes"),
        ));
    }
    if !root {
        for (label, value) in [
            ("schema_version", fields.schema_version),
            ("limit", fields.limit),
            ("result_detail", fields.result_detail),
            ("execution_mode", fields.execution_mode),
        ] {
            if value.is_some() {
                return Err(QueryError::new(
                    child_path(path, label),
                    "field is allowed only on the root query",
                ));
            }
        }
    }

    let present = ALL_QUERY_PLAN_SOURCES
        .iter()
        .filter_map(|source| fields.source(*source).map(|value| (*source, value)))
        .collect::<Vec<_>>();
    if present.is_empty() {
        let labels = ALL_QUERY_PLAN_SOURCES
            .iter()
            .map(|source| source.label())
            .collect::<Vec<_>>();
        let (last, leading) = labels
            .split_last()
            .expect("query plan declares its sources");
        return Err(QueryError::new(
            child_path(path, "match"),
            format!("one of {}, or {last} is required", leading.join(", ")),
        ));
    }
    if present.len() > 1 {
        return Err(QueryError::new(
            child_path(path, present[1].0.label()),
            format!(
                "query plan source is mutually exclusive with {}",
                present[0].0.label()
            ),
        ));
    }

    let source = if let Some(value) = fields.root {
        let match_path = child_path(path, "match");
        let root_pattern = decode_pattern(value, &match_path, budget, 0, false)?;
        if root_pattern.kinds.is_empty()
            && root_pattern.name.is_none()
            && root_pattern.text.is_none()
        {
            return Err(QueryError::new(
                match_path,
                "root pattern must constrain at least one of \"kind\", \"name\", or \"text\"",
            ));
        }
        let inside_path = child_path(path, "inside");
        let inside = fields
            .inside
            .map(|value| decode_pattern(value, &inside_path, budget, 0, false))
            .transpose()?;
        if let Some(pattern) = &inside
            && pattern.is_empty()
        {
            return Err(QueryError::new(inside_path, "pattern must not be empty"));
        }
        let inside_decl_path = child_path(path, "inside_decl");
        let inside_decl = fields
            .inside_decl
            .map(|value| decode_pattern(value, &inside_decl_path, budget, 0, false))
            .transpose()?;
        if let Some(pattern) = &inside_decl
            && pattern.is_empty()
        {
            return Err(QueryError::new(
                inside_decl_path,
                "pattern must not be empty",
            ));
        }
        let inside_iteration_path = child_path(path, "inside_iteration");
        let inside_iteration = fields
            .inside_iteration
            .map(|value| decode_pattern(value, &inside_iteration_path, budget, 0, false))
            .transpose()?;
        if let Some(pattern) = &inside_iteration
            && pattern.is_empty()
        {
            return Err(QueryError::new(
                inside_iteration_path,
                "pattern must not be empty",
            ));
        }
        let not_inside_path = child_path(path, "not_inside");
        let not_inside = fields
            .not_inside
            .map(|value| decode_pattern(value, &not_inside_path, budget, 0, false))
            .transpose()?;
        if let Some(pattern) = &not_inside
            && pattern.is_empty()
        {
            return Err(QueryError::new(
                not_inside_path,
                "pattern must not be empty",
            ));
        }
        super::ir::validate_each_capture_scopes(
            [&root_pattern]
                .into_iter()
                .chain(inside.iter())
                .chain(inside_decl.iter())
                .chain(inside_iteration.iter())
                .chain(not_inside.iter()),
            path,
        )?;
        CodeQueryPlanSource::Seed(Box::new(CodeQuerySeed {
            where_globs: fields
                .where_globs
                .map(|value| decode_path_scope(value, &child_path(path, "where")))
                .transpose()?
                .unwrap_or_default(),
            languages: fields
                .languages
                .map(|value| decode_languages(value, &child_path(path, "languages")))
                .transpose()?
                .unwrap_or_default(),
            root: root_pattern,
            inside,
            inside_decl,
            inside_iteration,
            not_inside,
        }))
    } else if let Some(value) = fields.occurrences {
        let occurrences_path = child_path(path, "occurrences");
        for (label, value) in [
            ("inside", fields.inside),
            ("inside_decl", fields.inside_decl),
            ("inside_iteration", fields.inside_iteration),
            ("not_inside", fields.not_inside),
        ] {
            if value.is_some() {
                return Err(QueryError::new(
                    child_path(path, label),
                    "structural containment requires a match source; use occurrences_in over a structural query",
                ));
            }
        }
        let object = as_object(value, &occurrences_path)?;
        CodeQueryPlanSource::Occurrences(Box::new(OccurrenceSeed {
            where_globs: fields
                .where_globs
                .map(|value| decode_path_scope(value, &child_path(path, "where")))
                .transpose()?
                .unwrap_or_default(),
            languages: fields
                .languages
                .map(|value| decode_languages(value, &child_path(path, "languages")))
                .transpose()?
                .unwrap_or_default(),
            filter: decode_occurrence_filter(object, &occurrences_path)?,
        }))
    } else if let Some(value) = fields.scopes {
        let scopes_path = child_path(path, "scopes");
        reject_structural_containment(&fields, path, "scope_of")?;
        let object = as_object(value, &scopes_path)?;
        CodeQueryPlanSource::Scopes(Box::new(ScopeSeed {
            where_globs: fields
                .where_globs
                .map(|value| decode_path_scope(value, &child_path(path, "where")))
                .transpose()?
                .unwrap_or_default(),
            languages: fields
                .languages
                .map(|value| decode_languages(value, &child_path(path, "languages")))
                .transpose()?
                .unwrap_or_default(),
            filter: decode_scope_filter(object, &scopes_path)?,
        }))
    } else if let Some(value) = fields.bindings {
        let bindings_path = child_path(path, "bindings");
        reject_structural_containment(&fields, path, "bindings_in")?;
        let object = as_object(value, &bindings_path)?;
        CodeQueryPlanSource::Bindings(Box::new(BindingSeed {
            where_globs: fields
                .where_globs
                .map(|value| decode_path_scope(value, &child_path(path, "where")))
                .transpose()?
                .unwrap_or_default(),
            languages: fields
                .languages
                .map(|value| decode_languages(value, &child_path(path, "languages")))
                .transpose()?
                .unwrap_or_default(),
            filter: decode_binding_filter(object, &bindings_path)?,
        }))
    } else if let Some(value) = fields.paths {
        let paths_path = child_path(path, "paths");
        reject_structural_containment(&fields, path, "segments_of")?;
        let object = as_object(value, &paths_path)?;
        CodeQueryPlanSource::Paths(Box::new(PathSeed {
            where_globs: fields
                .where_globs
                .map(|value| decode_path_scope(value, &child_path(path, "where")))
                .transpose()?
                .unwrap_or_default(),
            languages: fields
                .languages
                .map(|value| decode_languages(value, &child_path(path, "languages")))
                .transpose()?
                .unwrap_or_default(),
            filter: decode_path_filter(object, &paths_path)?,
        }))
    } else if let Some(value) = fields.generation_sites {
        let sites_path = child_path(path, "generation_sites");
        reject_structural_containment(&fields, path, "generated_by")?;
        let object = as_object(value, &sites_path)?;
        CodeQueryPlanSource::GenerationSites(Box::new(GenerationSiteSeed {
            where_globs: fields
                .where_globs
                .map(|value| decode_path_scope(value, &child_path(path, "where")))
                .transpose()?
                .unwrap_or_default(),
            languages: fields
                .languages
                .map(|value| decode_languages(value, &child_path(path, "languages")))
                .transpose()?
                .unwrap_or_default(),
            filter: decode_generation_site_filter(object, &sites_path)?,
        }))
    } else if let Some(value) = fields.exports {
        let exports_path = child_path(path, "exports");
        reject_structural_containment(&fields, path, "export_target")?;
        let object = as_object(value, &exports_path)?;
        CodeQueryPlanSource::Exports(Box::new(ExportSeed {
            where_globs: fields
                .where_globs
                .map(|value| decode_path_scope(value, &child_path(path, "where")))
                .transpose()?
                .unwrap_or_default(),
            languages: fields
                .languages
                .map(|value| decode_languages(value, &child_path(path, "languages")))
                .transpose()?
                .unwrap_or_default(),
            filter: decode_export_filter(object, &exports_path)?,
        }))
    } else if let Some(value) = fields.dependency_evidence {
        let evidence_path = child_path(path, "dependency_evidence");
        reject_structural_containment(&fields, path, "dependency_evidence")?;
        if fields.languages.is_some() {
            return Err(QueryError::new(
                child_path(path, "languages"),
                "dependency evidence has an ecosystem axis, not a programming-language axis",
            ));
        }
        let object = as_object(value, &evidence_path)?;
        CodeQueryPlanSource::DependencyEvidence(Box::new(DependencyEvidenceSeed {
            where_globs: fields
                .where_globs
                .map(|value| decode_path_scope(value, &child_path(path, "where")))
                .transpose()?
                .unwrap_or_default(),
            filter: decode_dependency_evidence_filter(object, &evidence_path)?,
        }))
    } else if let Some(value) = fields.configuration_facts {
        let configuration_path = child_path(path, "configuration_facts");
        reject_structural_containment(&fields, path, "configuration_facts")?;
        if fields.languages.is_some() {
            return Err(QueryError::new(
                child_path(path, "languages"),
                "configuration facts do not have a programming-language axis",
            ));
        }
        let object = as_object(value, &configuration_path)?;
        CodeQueryPlanSource::ConfigurationFacts(Box::new(ConfigurationFactsSeed {
            where_globs: fields
                .where_globs
                .map(|value| decode_path_scope(value, &child_path(path, "where")))
                .transpose()?
                .unwrap_or_default(),
            filter: decode_configuration_facts_filter(object, &configuration_path)?,
        }))
    } else if let Some(value) = fields.call_reachability {
        let relation_path = child_path(path, "call_reachability");
        reject_structural_containment(&fields, path, "call_reachability")?;
        let body = as_object(value, &relation_path)?;
        for key in body.keys() {
            if super::schema::CallReachabilityField::from_label(key).is_none() {
                return Err(QueryError::new(
                    child_path(&relation_path, key),
                    "unknown call-reachability field",
                ));
            }
        }
        let mut child = |label: &str| -> Result<CodeQueryPlan, QueryError> {
            let child_path = child_path(&relation_path, label);
            let value = body
                .get(label)
                .ok_or_else(|| QueryError::new(&child_path, "required call-reachability input"))?;
            decode_plan(
                collect_query_fields(as_object(value, &child_path)?, &child_path)?,
                &child_path,
                budget,
                false,
                depth + 1,
            )
        };
        let sources = child("sources")?;
        let sinks = child("sinks")?;
        let authored_depth = body
            .get("depth")
            .map(|value| {
                value
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .and_then(std::num::NonZeroUsize::new)
                    .ok_or_else(|| {
                        QueryError::new(
                            child_path(&relation_path, "depth"),
                            "depth must be a positive integer",
                        )
                    })
            })
            .transpose()?;
        let mut source = CodeQueryPlanSource::CallReachability(Box::new(super::CallReachability {
            sources,
            sinks,
            depth: authored_depth,
        }));
        conjoin_shared_scope(&mut source, &fields, path)?;
        source
    } else if let Some(value) = fields.correlate {
        let correlate_path = child_path(path, "correlate");
        reject_structural_containment(&fields, path, "correlate")?;
        let inputs = decode_cross_domain_inputs(value, &correlate_path, budget, depth)?;
        let relation_path = child_path(&correlate_path, "relation");
        let relation = inputs.relation.ok_or_else(|| {
            QueryError::new(
                &relation_path,
                "correlate requires a registered relation; use require_both to require both inputs without relating their rows",
            )
        })?;
        let mut source = CodeQueryPlanSource::Correlate(Box::new(CrossDomainCorrelation {
            relation: decode_cross_domain_relation(relation, &relation_path)?,
            code: inputs.code,
            configuration: inputs.configuration,
        }));
        conjoin_shared_scope(&mut source, &fields, path)?;
        source
    } else if let Some(value) = fields.require_both {
        let require_path = child_path(path, "require_both");
        reject_structural_containment(&fields, path, "require_both")?;
        let inputs = decode_cross_domain_inputs(value, &require_path, budget, depth)?;
        if inputs.relation.is_some() {
            return Err(QueryError::new(
                child_path(&require_path, "relation"),
                "require_both never relates rows; use correlate with a registered relation to pair them",
            ));
        }
        let mut source = CodeQueryPlanSource::RequireBoth(Box::new(CrossDomainRequirement {
            code: inputs.code,
            configuration: inputs.configuration,
        }));
        conjoin_shared_scope(&mut source, &fields, path)?;
        source
    } else if let Some(value) = fields.join {
        let join_path = child_path(path, "join");
        reject_structural_containment(&fields, path, "join")?;
        let body = as_object(value, &join_path)?;
        for key in body.keys() {
            if !matches!(key.as_str(), "kind" | "on" | "left" | "right") {
                return Err(QueryError::new(
                    child_path(&join_path, key),
                    "unknown join field",
                ));
            }
        }
        let kind_path = child_path(&join_path, "kind");
        let kind = match body.get("kind").and_then(Value::as_str) {
            Some("inner") => super::JoinKind::Inner,
            Some("anti") => super::JoinKind::Anti,
            _ => {
                return Err(QueryError::new(
                    kind_path,
                    "join kind must be inner or anti",
                ));
            }
        };
        let on_path = child_path(&join_path, "on");
        let on = body
            .get("on")
            .and_then(Value::as_array)
            .filter(|on| on.len() == 2)
            .ok_or_else(|| QueryError::new(&on_path, "join on requires two field paths"))?;
        let field = |index: usize| -> Result<String, QueryError> {
            on[index]
                .as_str()
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| {
                    QueryError::new(
                        index_path(&on_path, index),
                        "expected a nonempty field path",
                    )
                })
        };
        let on = [field(0)?, field(1)?];
        let mut child = |label: &str| -> Result<CodeQueryPlan, QueryError> {
            let input_path = child_path(&join_path, label);
            let value = body
                .get(label)
                .ok_or_else(|| QueryError::new(&input_path, "required join input"))?;
            decode_plan(
                collect_query_fields(as_object(value, &input_path)?, &input_path)?,
                &input_path,
                budget,
                false,
                depth + 1,
            )
        };
        let left = child("left")?;
        let right = child("right")?;
        let mut source = CodeQueryPlanSource::Join(Box::new(super::JoinPlan {
            kind,
            on,
            left,
            right,
        }));
        conjoin_shared_scope(&mut source, &fields, path)?;
        source
    } else {
        for (label, value) in [
            ("inside", fields.inside),
            ("inside_decl", fields.inside_decl),
            ("inside_iteration", fields.inside_iteration),
            ("not_inside", fields.not_inside),
        ] {
            if value.is_some() {
                return Err(QueryError::new(
                    child_path(path, label),
                    "structural scope field requires a match source",
                ));
            }
        }
        let (op, value) = if let Some(value) = fields.union {
            (SetOperator::Union, value)
        } else if let Some(value) = fields.intersect {
            (SetOperator::Intersect, value)
        } else {
            (
                SetOperator::Except,
                fields.except.expect("set source is present"),
            )
        };
        let op_path = child_path(path, op.label());
        let entries = value.as_array().ok_or_else(|| {
            QueryError::new(&op_path, "expected an array of query branch objects")
        })?;
        if entries.len() < 2 {
            return Err(QueryError::new(
                &op_path,
                format!("{} requires at least two branches", op.label()),
            ));
        }
        if entries.len() > MAX_QUERY_BRANCHES {
            return Err(QueryError::new(
                &op_path,
                format!("at most {MAX_QUERY_BRANCHES} branches are allowed"),
            ));
        }
        let mut branches = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            let branch_path = index_path(&op_path, index);
            let object = as_object(entry, &branch_path)?;
            let branch_fields = collect_query_fields(object, &branch_path)?;
            branches.push(decode_plan(
                branch_fields,
                &branch_path,
                budget,
                false,
                depth + 1,
            )?);
        }
        let mut set = CodeQueryPlanSource::Set { op, branches };
        conjoin_shared_scope(&mut set, &fields, path)?;
        set
    };

    let steps_path = child_path(path, "steps");
    let steps = fields
        .steps
        .map(|value| decode_steps(value, &steps_path))
        .transpose()?
        .unwrap_or_default();
    Ok(CodeQueryPlan { source, steps })
}

/// Decode the shared `class` / `role` / `namespace` filter block.
///
/// Both spellings — an array of labels and a single label string — are accepted
/// so the JSON frontend mirrors the RQL one, which lowers `:role binder` and
/// `:role [binder value_reference]` to the same shape.
fn decode_occurrence_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<OccurrenceFilter, QueryError> {
    fn decode_axis<T: PartialEq>(
        object: &Map<String, Value>,
        path: &str,
        field: &str,
        noun: &str,
        from_label: impl Fn(&str) -> Option<T>,
    ) -> Result<Vec<T>, QueryError> {
        let Some(value) = object.get(field) else {
            return Ok(Vec::new());
        };
        let field_path = child_path(path, field);
        let entries: Vec<&Value> = match value {
            Value::Array(entries) => entries.iter().collect(),
            Value::String(_) => vec![value],
            _ => {
                return Err(QueryError::new(
                    field_path,
                    format!("expected a {noun} label or an array of {noun} labels"),
                ));
            }
        };
        if entries.is_empty() {
            return Err(QueryError::new(
                field_path,
                format!("{field} must not be empty"),
            ));
        }
        if entries.len() > MAX_OCCURRENCE_FILTER_ENTRIES {
            return Err(QueryError::new(
                field_path,
                format!("at most {MAX_OCCURRENCE_FILTER_ENTRIES} {noun} labels are allowed"),
            ));
        }
        let mut decoded = Vec::with_capacity(entries.len());
        for (index, entry) in entries.into_iter().enumerate() {
            let entry_path = index_path(&field_path, index);
            let label = entry
                .as_str()
                .ok_or_else(|| QueryError::new(&entry_path, format!("expected a {noun} label")))?;
            let decoded_entry = from_label(label)
                .ok_or_else(|| QueryError::new(&entry_path, format!("unknown {noun} {label:?}")))?;
            if !decoded.contains(&decoded_entry) {
                decoded.push(decoded_entry);
            }
        }
        Ok(decoded)
    }

    for key in object.keys() {
        if !matches!(key.as_str(), "class" | "role" | "namespace" | "op") {
            return Err(QueryError::new(
                child_path(path, key),
                "unknown field in occurrence filter object",
            ));
        }
    }

    Ok(OccurrenceFilter {
        classes: decode_axis(object, path, "class", "occurrence class", |label| {
            OccurrenceClass::from_label(label)
        })?,
        roles: decode_axis(object, path, "role", "occurrence role", |label| {
            OccurrenceRole::from_label(label)
        })?,
        namespaces: decode_axis(object, path, "namespace", "namespace", |label| {
            Namespace::from_label(label)
        })?,
    })
}

/// A non-structural seed cannot take structural containment patterns, for the
/// same reason the occurrence seed cannot: containment over its rows is a real
/// step, so the containment verifier exists exactly once.
fn reject_structural_containment(
    fields: &QueryFields<'_>,
    path: &str,
    alternative_step: &str,
) -> Result<(), QueryError> {
    for (label, value) in [
        ("inside", fields.inside),
        ("inside_decl", fields.inside_decl),
        ("inside_iteration", fields.inside_iteration),
        ("not_inside", fields.not_inside),
    ] {
        if value.is_some() {
            return Err(QueryError::new(
                child_path(path, label),
                format!(
                    "structural containment requires a match source; use {alternative_step} over a structural query"
                ),
            ));
        }
    }
    Ok(())
}

/// Conjoin a composite source's own `where` and `languages` fields into every
/// seed it reads.
fn conjoin_shared_scope(
    source: &mut CodeQueryPlanSource,
    fields: &QueryFields<'_>,
    path: &str,
) -> Result<(), QueryError> {
    if let Some(shared_scope) = fields
        .where_globs
        .map(|value| decode_path_scope(value, &child_path(path, "where")))
        .transpose()?
    {
        conjoin_source_scope(source, Some(&shared_scope), None, path)?;
    }
    if let Some(shared_languages) = fields
        .languages
        .map(|value| decode_languages(value, &child_path(path, "languages")))
        .transpose()?
    {
        conjoin_source_scope(source, None, Some(&shared_languages), path)?;
    }
    Ok(())
}

/// The authored fields of one `correlate` or `require_both` object.
struct CrossDomainInputs<'a> {
    relation: Option<&'a Value>,
    code: CodeQueryPlan,
    configuration: CodeQueryPlan,
}

fn decode_cross_domain_inputs<'a>(
    value: &'a Value,
    path: &str,
    budget: &mut QueryBudget,
    depth: usize,
) -> Result<CrossDomainInputs<'a>, QueryError> {
    use super::schema::CrossDomainField;
    let object = as_object(value, path)?;
    let mut relation = None;
    let mut code = None;
    let mut configuration = None;
    for (key, value) in object {
        match CrossDomainField::from_label(key) {
            Some(CrossDomainField::Relation) => relation = Some(value),
            Some(CrossDomainField::Code) => code = Some(value),
            Some(CrossDomainField::Configuration) => configuration = Some(value),
            None => {
                return Err(QueryError::new(
                    child_path(path, key),
                    "unknown cross-domain field; expected relation, code, or configuration",
                ));
            }
        }
    }
    let mut input = |value: Option<&Value>, label: &str| {
        let input_path = child_path(path, label);
        let value = value.ok_or_else(|| {
            QueryError::new(
                &input_path,
                format!("a cross-domain operator requires a {label} query"),
            )
        })?;
        let object = as_object(value, &input_path)?;
        let input_fields = collect_query_fields(object, &input_path)?;
        decode_plan(input_fields, &input_path, budget, false, depth + 1)
    };
    let code = input(code, "code")?;
    let configuration = input(configuration, "configuration")?;
    Ok(CrossDomainInputs {
        relation,
        code,
        configuration,
    })
}

fn decode_cross_domain_relation(
    value: &Value,
    path: &str,
) -> Result<CrossDomainRelation, QueryError> {
    use super::schema::{
        ALL_CROSS_DOMAIN_RELATION_FIELDS, ConfigurationCodeRelationField,
        ConfigurationKeyRelationField, CrossDomainRelationField,
    };
    let object = as_object(value, path)?;
    let registered = ALL_CROSS_DOMAIN_RELATION_FIELDS
        .iter()
        .map(|relation| relation.label())
        .collect::<Vec<_>>();
    let mut entries = object.iter();
    let (Some((label, body)), None) = (entries.next(), entries.next()) else {
        return Err(QueryError::new(
            path,
            format!("a relation names exactly one registered relation: {registered:?}"),
        ));
    };
    let relation_path = child_path(path, label);
    match CrossDomainRelationField::from_label(label) {
        Some(CrossDomainRelationField::ConfigurationKey) => {
            let body = as_object(body, &relation_path)?;
            let mut documents = None;
            for (key, value) in body {
                match ConfigurationKeyRelationField::from_label(key) {
                    Some(ConfigurationKeyRelationField::Documents) => documents = Some(value),
                    None => {
                        return Err(QueryError::new(
                            child_path(&relation_path, key),
                            "unknown configuration_key field; expected documents",
                        ));
                    }
                }
            }
            let documents_path = child_path(&relation_path, "documents");
            let entries = documents
                .ok_or_else(|| {
                    QueryError::new(
                        &documents_path,
                        "configuration_key requires the documents the binding reads",
                    )
                })?
                .as_array()
                .ok_or_else(|| {
                    QueryError::new(&documents_path, "expected an array of document paths")
                })?;
            if entries.is_empty() || entries.len() > MAX_CORRELATION_DOCUMENTS {
                return Err(QueryError::new(
                    &documents_path,
                    format!(
                        "configuration_key declares from 1 through {MAX_CORRELATION_DOCUMENTS} documents"
                    ),
                ));
            }
            let mut documents = entries
                .iter()
                .enumerate()
                .map(|(index, entry)| {
                    entry.as_str().map(str::to_owned).ok_or_else(|| {
                        QueryError::new(
                            index_path(&documents_path, index),
                            "expected a workspace-relative document path string",
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            documents.sort();
            documents.dedup();
            Ok(CrossDomainRelation::ConfigurationKey(
                ConfigurationKeyRelation { documents },
            ))
        }
        Some(CrossDomainRelationField::ConfigurationCode) => {
            let body = as_object(body, &relation_path)?;
            let mut match_kind = None;
            let mut absence = false;
            for (key, value) in body {
                match ConfigurationCodeRelationField::from_label(key) {
                    Some(ConfigurationCodeRelationField::Match) => {
                        let field_path = child_path(&relation_path, key);
                        let label = value.as_str().ok_or_else(|| {
                            QueryError::new(
                                &field_path,
                                "expected a configuration-code match label",
                            )
                        })?;
                        match_kind = Some(ConfigurationCodeMatch::from_label(label).ok_or_else(|| {
                            QueryError::new(
                                &field_path,
                                format!(
                                    "unknown configuration-code match {label:?}; expected one of {}",
                                    ConfigurationCodeMatch::ALL
                                        .iter()
                                        .map(|kind| kind.label())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ),
                            )
                        })?);
                    }
                    Some(ConfigurationCodeRelationField::Absence) => {
                        let field_path = child_path(&relation_path, key);
                        absence = value
                            .as_bool()
                            .ok_or_else(|| QueryError::new(&field_path, "expected a boolean"))?;
                    }
                    None => {
                        return Err(QueryError::new(
                            child_path(&relation_path, key),
                            "unknown configuration_code field; expected match or absence",
                        ));
                    }
                }
            }
            let match_kind = match_kind.ok_or_else(|| {
                QueryError::new(
                    child_path(&relation_path, "match"),
                    "configuration_code requires a match kind",
                )
            })?;
            Ok(CrossDomainRelation::ConfigurationCode(
                ConfigurationCodeRelation {
                    match_kind,
                    absence,
                },
            ))
        }
        Some(CrossDomainRelationField::DependencyConfiguration) => {
            use super::schema::DependencyConfigurationRelationField;
            let body = as_object(body, &relation_path)?;
            for key in body.keys() {
                if DependencyConfigurationRelationField::from_label(key).is_none() {
                    return Err(QueryError::new(
                        child_path(&relation_path, key),
                        "unknown dependency_configuration field",
                    ));
                }
            }
            let required_string = |field: &str| -> Result<String, QueryError> {
                body.get(field)
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        QueryError::new(child_path(&relation_path, field), "required string field")
                    })
            };
            let required_strings = |field: &str| -> Result<Vec<String>, QueryError> {
                let field_path = child_path(&relation_path, field);
                let entries = body
                    .get(field)
                    .and_then(Value::as_array)
                    .ok_or_else(|| QueryError::new(&field_path, "required array of strings"))?;
                entries
                    .iter()
                    .enumerate()
                    .map(|(index, value)| {
                        value.as_str().map(str::to_owned).ok_or_else(|| {
                            QueryError::new(index_path(&field_path, index), "expected string")
                        })
                    })
                    .collect()
            };
            let overrides_path = child_path(&relation_path, "overrides");
            let overrides = match body.get("overrides") {
                None => Vec::new(),
                Some(value) => value
                    .as_array()
                    .ok_or_else(|| {
                        QueryError::new(
                            &overrides_path,
                            "expected array of lower-to-higher document pairs",
                        )
                    })?
                    .iter()
                    .enumerate()
                    .map(|(index, edge)| {
                        let edge_path = index_path(&overrides_path, index);
                        let edge =
                            edge.as_array()
                                .filter(|edge| edge.len() == 2)
                                .ok_or_else(|| {
                                    QueryError::new(
                                        &edge_path,
                                        "override edge requires exactly two document strings",
                                    )
                                })?;
                        let endpoint = |index: usize| {
                            edge[index].as_str().map(str::to_owned).ok_or_else(|| {
                                QueryError::new(
                                    index_path(&edge_path, index),
                                    "expected document string",
                                )
                            })
                        };
                        Ok([endpoint(0)?, endpoint(1)?])
                    })
                    .collect::<Result<Vec<_>, QueryError>>()?,
            };
            let mut relation = DependencyConfigurationRelation {
                owner: required_string("owner")?,
                ecosystem: required_string("ecosystem")?,
                version_ranges: required_strings("version_ranges")?,
                documents: required_strings("documents")?,
                overrides,
                values: required_strings("values")?,
            };
            super::ir::validate_dependency_configuration_relation(&relation, &relation_path)?;
            relation.documents.sort();
            relation.documents.dedup();
            Ok(CrossDomainRelation::DependencyConfiguration(relation))
        }
        None => Err(QueryError::new(
            relation_path,
            format!("unknown cross-domain relation; expected one of {registered:?}"),
        )),
    }
}

/// Decode one constrained-value axis that accepts either a single label or an
/// array of labels. Shared by every lexical-environment filter for the same
/// reason the occurrence decoder shares its own: one place validates a label.
fn decode_environment_axis<T: PartialEq>(
    object: &Map<String, Value>,
    path: &str,
    field: &str,
    noun: &str,
    from_label: impl Fn(&str) -> Option<T>,
) -> Result<Vec<T>, QueryError> {
    let Some(value) = object.get(field) else {
        return Ok(Vec::new());
    };
    let field_path = child_path(path, field);
    let entries: Vec<&Value> = match value {
        Value::Array(entries) => entries.iter().collect(),
        Value::String(_) => vec![value],
        _ => {
            return Err(QueryError::new(
                field_path,
                format!("expected a {noun} label or an array of {noun} labels"),
            ));
        }
    };
    if entries.is_empty() {
        return Err(QueryError::new(
            field_path,
            format!("{field} must not be empty"),
        ));
    }
    if entries.len() > MAX_ENVIRONMENT_FILTER_ENTRIES {
        return Err(QueryError::new(
            field_path,
            format!("at most {MAX_ENVIRONMENT_FILTER_ENTRIES} {noun} labels are allowed"),
        ));
    }
    let mut decoded = Vec::with_capacity(entries.len());
    for (index, entry) in entries.into_iter().enumerate() {
        let entry_path = index_path(&field_path, index);
        let label = entry
            .as_str()
            .ok_or_else(|| QueryError::new(&entry_path, format!("expected a {noun} label")))?;
        let decoded_entry = from_label(label)
            .ok_or_else(|| QueryError::new(&entry_path, format!("unknown {noun} {label:?}")))?;
        if !decoded.contains(&decoded_entry) {
            decoded.push(decoded_entry);
        }
    }
    Ok(decoded)
}

fn reject_unknown_filter_fields(
    object: &Map<String, Value>,
    path: &str,
    accepted: &[&str],
    noun: &str,
) -> Result<(), QueryError> {
    for key in object.keys() {
        if !accepted.contains(&key.as_str()) {
            return Err(QueryError::new(
                child_path(path, key),
                format!("unknown field in {noun} filter object"),
            ));
        }
    }
    Ok(())
}

pub(super) fn decode_scope_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<ScopeFilter, QueryError> {
    reject_unknown_filter_fields(object, path, &["kind"], "lexical scope")?;
    Ok(ScopeFilter {
        kinds: decode_environment_axis(object, path, "kind", "normalized kind", |label| {
            NormalizedKind::from_label(label)
        })?,
    })
}

pub(super) fn decode_path_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<PathFilter, QueryError> {
    reject_unknown_filter_fields(object, path, &["min_segments"], "qualified path")?;
    let min_segments = match object.get("min_segments") {
        Some(value) => {
            let count = value.as_u64().filter(|count| *count > 0).ok_or_else(|| {
                QueryError::new(
                    child_path(path, "min_segments"),
                    "min_segments must be a positive integer",
                )
            })?;
            Some(u32::try_from(count).map_err(|_| {
                QueryError::new(
                    child_path(path, "min_segments"),
                    "min_segments must fit in 32 bits",
                )
            })?)
        }
        None => None,
    };
    Ok(PathFilter { min_segments })
}

pub(super) fn decode_binding_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<BindingFilter, QueryError> {
    reject_unknown_filter_fields(object, path, &["kind", "name", "hoisting", "op"], "binding")?;
    let names = decode_environment_axis(object, path, "name", "binding name", |label| {
        (!label.is_empty() && label.len() <= MAX_BINDING_NAME_LENGTH).then(|| label.to_string())
    })?;
    Ok(BindingFilter {
        kinds: decode_environment_axis(object, path, "kind", "binding kind", |label| {
            BindingKind::from_label(label)
        })?,
        names,
        hoisting: decode_environment_axis(object, path, "hoisting", "hoisting class", |label| {
            HoistingClass::from_label(label)
        })?,
    })
}

pub(super) fn decode_decorator_binding_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<DecoratorBindingFilter, QueryError> {
    reject_unknown_filter_fields(
        object,
        path,
        &["module", "imported_name", "annotation_type", "op"],
        "decorator-binding",
    )?;
    let decode_exact = |field: &str| -> Result<Option<String>, QueryError> {
        object
            .get(field)
            .map(|value| {
                let field_path = child_path(path, field);
                let text = value.as_str().ok_or_else(|| {
                    QueryError::new(&field_path, "expected an exact string filter value")
                })?;
                if text.is_empty() || text.len() > MAX_DECORATOR_BINDING_FILTER_LENGTH {
                    return Err(QueryError::new(
                        &field_path,
                        format!(
                            "exact filter value must be between 1 and {MAX_DECORATOR_BINDING_FILTER_LENGTH} bytes"
                        ),
                    ));
                }
                Ok(text.to_owned())
            })
            .transpose()
    };
    Ok(DecoratorBindingFilter {
        module: decode_exact("module")?,
        imported_name: decode_exact("imported_name")?,
        annotation_type: decode_exact("annotation_type")?,
    })
}

fn decode_enclosing_pattern(value: &Value, path: &str) -> Result<EnclosingPattern, QueryError> {
    let pattern = decode_pattern(value, path, &mut QueryBudget::default(), 0, false)?;
    super::ir::validate_each_capture_scopes([&pattern], path)?;
    Ok(EnclosingPattern {
        canonical: super::json::pattern_to_json(&pattern),
        pattern,
    })
}

pub(super) fn decode_edge_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<EdgeFilter, QueryError> {
    reject_unknown_filter_fields(
        object,
        path,
        &[
            "reference_kinds",
            "enclosing",
            "proof",
            "surface",
            "usage",
            "relation",
            "site_class",
            "op",
        ],
        "reference edge",
    )?;
    let proof = object
        .get("proof")
        .map(|value| {
            let field_path = child_path(path, "proof");
            let label = value
                .as_str()
                .ok_or_else(|| QueryError::new(&field_path, "expected proven or unproven"))?;
            usage_proof_from_label(label)
                .ok_or_else(|| QueryError::new(&field_path, "expected proven or unproven"))
        })
        .transpose()?;
    let surface = object
        .get("surface")
        .map(|value| {
            let field_path = child_path(path, "surface");
            let label = value.as_str().ok_or_else(|| {
                QueryError::new(&field_path, "expected external_usages or lsp_references")
            })?;
            usage_surface_from_label(label).ok_or_else(|| {
                QueryError::new(&field_path, "expected external_usages or lsp_references")
            })
        })
        .transpose()?;
    Ok(EdgeFilter {
        reference_kinds: decode_environment_axis(
            object,
            path,
            "reference_kinds",
            "reference kind",
            reference_kind_from_label,
        )?,
        enclosing: object
            .get("enclosing")
            .map(|value| {
                decode_enclosing_pattern(value, &child_path(path, "enclosing")).map(Box::new)
            })
            .transpose()?,
        proof,
        surface,
        usage_kinds: decode_environment_axis(
            object,
            path,
            "usage",
            "usage kind",
            usage_kind_from_label,
        )?,
        relations: decode_environment_axis(
            object,
            path,
            "relation",
            "owner relation",
            OwnerRelation::from_label,
        )?,
        site_classes: decode_environment_axis(
            object,
            path,
            "site_class",
            "site class",
            SiteClass::from_label,
        )?,
    })
}

pub(super) fn decode_state_event_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<StateEventFilter, QueryError> {
    let classes = QueryStepField::StateEventClasses.label();
    let subjects = QueryStepField::StateEventSubjects.label();
    let read_causes = QueryStepField::StateEventReadCauses.label();
    reject_unknown_filter_fields(
        object,
        path,
        &[classes, subjects, read_causes, "op"],
        "state event",
    )?;
    Ok(StateEventFilter {
        classes: decode_environment_axis(
            object,
            path,
            classes,
            "state event class",
            StateEventClass::from_label,
        )?,
        subjects: decode_environment_axis(
            object,
            path,
            subjects,
            "flow subject kind",
            FlowSubjectKind::from_label,
        )?,
        read_causes: decode_environment_axis(
            object,
            path,
            read_causes,
            "state-event read cause",
            StateEventReadCause::from_label,
        )?,
    })
}

pub(super) fn decode_flow_relation_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<FlowRelationFilter, QueryError> {
    let relations = QueryStepField::FlowRelations.label();
    let certainties = QueryStepField::FlowCertainties.label();
    reject_unknown_filter_fields(
        object,
        path,
        &[relations, certainties, "op"],
        "flow relation",
    )?;
    Ok(FlowRelationFilter {
        relations: decode_environment_axis(
            object,
            path,
            relations,
            "flow relation",
            FlowRelationLabel::from_label,
        )?,
        certainties: decode_environment_axis(
            object,
            path,
            certainties,
            "flow certainty",
            FlowCertainty::from_label,
        )?,
    })
}

pub(super) fn decode_result_contract_failure_use_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<ResultContractFailureUseFilter, QueryError> {
    let provenances = QueryStepField::FailureUseProvenances.label();
    let consumers = QueryStepField::FailureUseConsumers.label();
    reject_unknown_filter_fields(
        object,
        path,
        &[provenances, consumers, "op"],
        "result-contract failure use",
    )?;
    Ok(ResultContractFailureUseFilter {
        provenances: decode_environment_axis(
            object,
            path,
            provenances,
            "failure-use provenance",
            FailureUseProvenance::from_label,
        )?,
        consumers: decode_environment_axis(
            object,
            path,
            consumers,
            "failure-use consumer",
            FailureUseConsumer::from_label,
        )?,
    })
}

pub(super) fn decode_branch_relation_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<BranchRelationFilter, QueryError> {
    let field = QueryStepField::BranchRelations.label();
    reject_unknown_filter_fields(object, path, &[field, "op"], "branch relation")?;
    Ok(BranchRelationFilter {
        relations: decode_environment_axis(
            object,
            path,
            field,
            "branch relation",
            BranchRelationKind::from_label,
        )?,
    })
}

fn decode_cpp_provenance_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<CppProvenanceFilter, QueryError> {
    let field = QueryStepField::CppProvenance.label();
    reject_unknown_filter_fields(object, path, &[field, "op"], "C/C++ provenance")?;
    Ok(CppProvenanceFilter {
        rules: decode_environment_axis(
            object,
            path,
            field,
            "C/C++ provenance rule",
            CppProvenanceRule::from_label,
        )?,
    })
}

pub(super) fn decode_control_relation_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<ControlRelationFilter, QueryError> {
    let relations = QueryStepField::ControlRelations.label();
    let partitions = QueryStepField::ControlExitPartitions.label();
    reject_unknown_filter_fields(
        object,
        path,
        &[relations, partitions, "op"],
        "control relation",
    )?;
    Ok(ControlRelationFilter {
        relations: decode_environment_axis(
            object,
            path,
            relations,
            "control relation",
            ControlRelationKind::from_label,
        )?,
        exit_partitions: decode_environment_axis(
            object,
            path,
            partitions,
            "control exit partition",
            ControlExitPartition::from_label,
        )?,
    })
}

fn decode_assignment_relation_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<AssignmentRelationFilter, QueryError> {
    let field = QueryStepField::AssignmentRelations.label();
    reject_unknown_filter_fields(object, path, &[field, "op"], "assignment relation")?;
    Ok(AssignmentRelationFilter {
        relations: decode_environment_axis(
            object,
            path,
            field,
            "assignment relation",
            AssignmentRelationKind::from_label,
        )?,
    })
}

pub(super) fn decode_rewrite_path_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<RewritePathFilter, QueryError> {
    let domains = QueryStepField::RewriteDomains.label();
    let outcomes = QueryStepField::RewriteOutcomes.label();
    reject_unknown_filter_fields(object, path, &[domains, outcomes, "op"], "rewrite path")?;
    Ok(RewritePathFilter {
        domains: decode_environment_axis(
            object,
            path,
            domains,
            "rewrite domain",
            RewriteDomainKind::from_label,
        )?,
        outcomes: decode_environment_axis(
            object,
            path,
            outcomes,
            "rewrite outcome",
            RewriteOutcomeKind::from_label,
        )?,
    })
}

pub(super) fn decode_candidate_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<CandidateFilter, QueryError> {
    reject_unknown_filter_fields(
        object,
        path,
        &["tier", "outcome", "boundary", "op"],
        "resolution candidate",
    )?;
    // `unattributed` is a value of the tier axis rather than the absence of a
    // filter, because a trace row whose seam could not name a tier is a real
    // answer an author must be able to select without it colliding with a tier.
    #[derive(PartialEq)]
    enum TierEntry {
        Unattributed,
        Named(PrecedenceTier),
    }
    let tier_entries = decode_environment_axis(object, path, "tier", "precedence tier", |label| {
        if label == UNATTRIBUTED_TIER_LABEL {
            Some(TierEntry::Unattributed)
        } else {
            PrecedenceTier::from_label(label).map(TierEntry::Named)
        }
    })?;
    #[derive(PartialEq)]
    enum OutcomeEntry {
        Coarse(CandidateOutcomeLabel),
        Reason(RejectionReason),
    }
    let outcome_entries = decode_environment_axis(
        object,
        path,
        "outcome",
        "candidate outcome",
        |label| match label {
            "selected" => Some(OutcomeEntry::Coarse(CandidateOutcomeLabel::Selected)),
            "rejected" => Some(OutcomeEntry::Coarse(CandidateOutcomeLabel::Rejected)),
            _ => RejectionReason::from_label(label).map(OutcomeEntry::Reason),
        },
    )?;
    Ok(CandidateFilter {
        unattributed_tier: tier_entries.contains(&TierEntry::Unattributed),
        tiers: tier_entries
            .into_iter()
            .filter_map(|entry| match entry {
                TierEntry::Named(tier) => Some(tier),
                TierEntry::Unattributed => None,
            })
            .collect(),
        outcomes: outcome_entries
            .iter()
            .filter_map(|entry| match entry {
                OutcomeEntry::Coarse(outcome) => Some(*outcome),
                OutcomeEntry::Reason(_) => None,
            })
            .collect(),
        rejection_reasons: outcome_entries
            .iter()
            .filter_map(|entry| match entry {
                OutcomeEntry::Reason(reason) => Some(*reason),
                OutcomeEntry::Coarse(_) => None,
            })
            .collect(),
        boundaries: decode_environment_axis(
            object,
            path,
            "boundary",
            "boundary status",
            BoundaryStatus::from_label,
        )?,
    })
}

pub(super) fn decode_generation_site_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<GenerationSiteFilter, QueryError> {
    reject_unknown_filter_fields(object, path, &["kind", "input"], "generation site")?;
    Ok(GenerationSiteFilter {
        kinds: decode_environment_axis(object, path, "kind", "generation kind", |label| {
            GenerationKind::from_label(label)
        })?,
        inputs: decode_environment_axis(
            object,
            path,
            "input",
            "generation input class",
            GenerationInputClass::from_label,
        )?,
    })
}

pub(super) fn decode_export_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<ExportFilter, QueryError> {
    reject_unknown_filter_fields(object, path, &["form", "name"], "export")?;
    Ok(ExportFilter {
        forms: decode_environment_axis(object, path, "form", "export form", |label| {
            ExportForm::from_label(label)
        })?,
        names: decode_environment_axis(object, path, "name", "exported name", |label| {
            (!label.is_empty() && label.len() <= MAX_BINDING_NAME_LENGTH).then(|| label.to_string())
        })?,
    })
}

fn decode_configuration_enum_axis<T: PartialEq>(
    object: &Map<String, Value>,
    path: &str,
    field: &str,
    noun: &str,
    from_label: impl Fn(&str) -> Option<T>,
) -> Result<Vec<T>, QueryError> {
    let Some(value) = object.get(field) else {
        return Ok(Vec::new());
    };
    let field_path = child_path(path, field);
    let entries = value.as_array().ok_or_else(|| {
        QueryError::new(&field_path, format!("expected an array of {noun} labels"))
    })?;
    if entries.len() > MAX_CONFIGURATION_FILTER_ENTRIES {
        return Err(QueryError::new(
            &field_path,
            format!("at most {MAX_CONFIGURATION_FILTER_ENTRIES} {noun} labels are allowed"),
        ));
    }
    let mut decoded = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = index_path(&field_path, index);
        let label = entry
            .as_str()
            .ok_or_else(|| QueryError::new(&entry_path, format!("expected a {noun} label")))?;
        let decoded_entry = from_label(label)
            .ok_or_else(|| QueryError::new(&entry_path, format!("unknown {noun} {label:?}")))?;
        if !decoded.contains(&decoded_entry) {
            decoded.push(decoded_entry);
        }
    }
    Ok(decoded)
}

fn decode_configuration_keys(
    object: &Map<String, Value>,
    path: &str,
) -> Result<Vec<String>, QueryError> {
    let Some(value) = object.get("keys") else {
        return Ok(Vec::new());
    };
    let field_path = child_path(path, "keys");
    let entries = value
        .as_array()
        .ok_or_else(|| QueryError::new(&field_path, "expected an array of configuration keys"))?;
    if entries.len() > MAX_CONFIGURATION_FILTER_ENTRIES {
        return Err(QueryError::new(
            &field_path,
            format!("at most {MAX_CONFIGURATION_FILTER_ENTRIES} configuration keys are allowed"),
        ));
    }
    let mut keys = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = index_path(&field_path, index);
        let key = entry
            .as_str()
            .ok_or_else(|| QueryError::new(&entry_path, "expected a configuration key string"))?;
        // An empty authored key is a document state that JSON, TOML, and Java
        // `.properties` all admit, so it must stay selectable.
        if key.len() > MAX_CONFIGURATION_KEY_LENGTH {
            return Err(QueryError::new(
                &entry_path,
                format!("configuration key length must be at most {MAX_CONFIGURATION_KEY_LENGTH}"),
            ));
        }
        if !keys.contains(&key.to_string()) {
            keys.push(key.to_string());
        }
    }
    Ok(keys)
}

fn decode_configuration_values(
    object: &Map<String, Value>,
    path: &str,
    field: &str,
) -> Result<Vec<String>, QueryError> {
    let Some(value) = object.get(field) else {
        return Ok(Vec::new());
    };
    let field_path = child_path(path, field);
    let entries = value
        .as_array()
        .ok_or_else(|| QueryError::new(&field_path, "expected an array of configuration values"))?;
    if entries.len() > MAX_CONFIGURATION_FILTER_ENTRIES {
        return Err(QueryError::new(
            &field_path,
            format!("at most {MAX_CONFIGURATION_FILTER_ENTRIES} configuration values are allowed"),
        ));
    }
    let mut values = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = index_path(&field_path, index);
        let value = entry.as_str().ok_or_else(|| {
            QueryError::new(&entry_path, "expected a configuration scalar value string")
        })?;
        if value.len() > MAX_CONFIGURATION_VALUE_LENGTH {
            return Err(QueryError::new(
                &entry_path,
                format!(
                    "configuration scalar value length must be at most {MAX_CONFIGURATION_VALUE_LENGTH}"
                ),
            ));
        }
        if !values.iter().any(|candidate| candidate == value) {
            values.push(value.to_string());
        }
    }
    Ok(values)
}

fn decode_configuration_numeric_bound(
    object: &Map<String, Value>,
    path: &str,
    field: &str,
) -> Result<Option<String>, QueryError> {
    let Some(value) = object.get(field) else {
        return Ok(None);
    };
    let field_path = child_path(path, field);
    let value = value.as_str().ok_or_else(|| {
        QueryError::new(
            &field_path,
            "expected a decimal numeric bound string whose exponent fits a 64-bit integer",
        )
    })?;
    if value.len() > MAX_CONFIGURATION_VALUE_LENGTH {
        return Err(QueryError::new(
            &field_path,
            format!(
                "configuration numeric bound length must be at most {MAX_CONFIGURATION_VALUE_LENGTH}"
            ),
        ));
    }
    // The configuration number grammar decides, so a bound the evaluation
    // cannot compare never reaches it.
    if brokk_bifrost_analysis::analyzer::configuration::ConfigurationNumber::parse(value).is_none()
    {
        return Err(QueryError::new(
            &field_path,
            "expected a decimal numeric bound string whose exponent fits a 64-bit integer",
        ));
    }
    Ok(Some(value.to_string()))
}

fn decode_configuration_fact_ordinals(
    object: &Map<String, Value>,
    path: &str,
) -> Result<Vec<u32>, QueryError> {
    let Some(value) = object.get("fact_ordinals") else {
        return Ok(Vec::new());
    };
    let field_path = child_path(path, "fact_ordinals");
    let entries = value
        .as_array()
        .ok_or_else(|| QueryError::new(&field_path, "expected an array of fact ordinals"))?;
    if entries.len() > MAX_CONFIGURATION_FILTER_ENTRIES {
        return Err(QueryError::new(
            &field_path,
            format!("at most {MAX_CONFIGURATION_FILTER_ENTRIES} fact ordinals are allowed"),
        ));
    }
    let mut ordinals = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = index_path(&field_path, index);
        let ordinal = entry
            .as_u64()
            .and_then(|ordinal| u32::try_from(ordinal).ok())
            .ok_or_else(|| {
                QueryError::new(
                    &entry_path,
                    "fact ordinal must be a non-negative 32-bit integer",
                )
            })?;
        if !ordinals.contains(&ordinal) {
            ordinals.push(ordinal);
        }
    }
    Ok(ordinals)
}

fn decode_configuration_nonnegative_integer(
    object: &Map<String, Value>,
    path: &str,
    field: &str,
) -> Result<Option<u32>, QueryError> {
    let Some(value) = object.get(field) else {
        return Ok(None);
    };
    let field_path = child_path(path, field);
    let value = value
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| QueryError::new(&field_path, "expected a non-negative 32-bit integer"))?;
    Ok(Some(value))
}

fn decode_configuration_route_segment(
    value: &Value,
    path: &str,
) -> Result<ConfigurationRouteSegmentFilter, QueryError> {
    let object = as_object(value, path)?;
    let Some(kind) = object.get("kind").and_then(Value::as_str) else {
        return Err(QueryError::new(
            child_path(path, "kind"),
            "expected a route segment kind",
        ));
    };
    let segment = match kind {
        "key" => {
            let Some(key) = object.get("key").and_then(Value::as_str) else {
                return Err(QueryError::new(
                    child_path(path, "key"),
                    "a key route segment requires an exact key",
                ));
            };
            if key.len() > MAX_CONFIGURATION_KEY_LENGTH {
                return Err(QueryError::new(
                    child_path(path, "key"),
                    format!("route key length must be at most {MAX_CONFIGURATION_KEY_LENGTH}"),
                ));
            }
            ConfigurationRouteSegmentFilter::Key(key.to_string())
        }
        "index" => {
            let ordinal = object
                .get("ordinal")
                .and_then(Value::as_u64)
                .and_then(|ordinal| u32::try_from(ordinal).ok())
                .ok_or_else(|| {
                    QueryError::new(
                        child_path(path, "ordinal"),
                        "an index route segment requires a non-negative 32-bit ordinal",
                    )
                })?;
            ConfigurationRouteSegmentFilter::Index(ordinal)
        }
        "any" => ConfigurationRouteSegmentFilter::Any,
        _ => {
            return Err(QueryError::new(
                child_path(path, "kind"),
                "unknown route segment kind; expected key, index, or any",
            ));
        }
    };
    let required_fields: &[&str] = match segment {
        ConfigurationRouteSegmentFilter::Key(_) => &["kind", "key"],
        ConfigurationRouteSegmentFilter::Index(_) => &["kind", "ordinal"],
        ConfigurationRouteSegmentFilter::Any => &["kind"],
    };
    for key in object.keys() {
        if !required_fields.contains(&key.as_str()) {
            return Err(QueryError::new(
                child_path(path, key),
                format!("unknown field in a {kind} route segment"),
            ));
        }
    }
    Ok(segment)
}

fn decode_configuration_routes(
    object: &Map<String, Value>,
    path: &str,
) -> Result<Vec<ConfigurationRouteFilter>, QueryError> {
    let Some(value) = object.get("routes") else {
        return Ok(Vec::new());
    };
    let field_path = child_path(path, "routes");
    let alternatives = value
        .as_array()
        .ok_or_else(|| QueryError::new(&field_path, "expected an array of route alternatives"))?;
    if alternatives.len() > MAX_CONFIGURATION_FILTER_ENTRIES {
        return Err(QueryError::new(
            &field_path,
            format!("at most {MAX_CONFIGURATION_FILTER_ENTRIES} route alternatives are allowed"),
        ));
    }
    let mut routes = Vec::with_capacity(alternatives.len());
    for (alternative_index, alternative) in alternatives.iter().enumerate() {
        let alternative_path = index_path(&field_path, alternative_index);
        let segments = alternative.as_array().ok_or_else(|| {
            QueryError::new(&alternative_path, "expected an array of route segments")
        })?;
        if segments.len() > MAX_CONFIGURATION_ROUTE_SEGMENTS {
            return Err(QueryError::new(
                &alternative_path,
                format!("at most {MAX_CONFIGURATION_ROUTE_SEGMENTS} route segments are allowed"),
            ));
        }
        let mut route = Vec::with_capacity(segments.len());
        for (segment_index, segment) in segments.iter().enumerate() {
            route.push(decode_configuration_route_segment(
                segment,
                &index_path(&alternative_path, segment_index),
            )?);
        }
        routes.push(ConfigurationRouteFilter(route));
    }
    Ok(routes)
}

const CONFIGURATION_FACTS_FILTER_FIELDS: &[&str] = &[
    "formats",
    "node_kinds",
    "roles",
    "scalar_kinds",
    "keys",
    "values",
    "values_ignore_case",
    "value_regex",
    "value_lt",
    "value_le",
    "value_gt",
    "value_ge",
    "xml_parent_keys",
    "xml_preceding_sibling_keys",
    "xml_sibling_attribute_keys",
    "xml_sibling_attribute_values",
    "xml_sibling_attribute_values_ignore_case",
    "xml_reference_source_keys",
    "xml_reference_target_keys",
    "xml_reference_target_element_keys",
    "xml_reference_target_child_keys",
    "xml_peer_element_keys",
    "xml_peer_attribute_keys",
    "xml_peer_child_keys",
    "xml_peer_min_shared_children",
    "routes",
    "fact_ordinals",
    "provenances",
    "completenesses",
];

pub(super) fn decode_configuration_facts_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<ConfigurationFactsFilter, QueryError> {
    reject_unknown_filter_fields(
        object,
        path,
        CONFIGURATION_FACTS_FILTER_FIELDS,
        "configuration facts",
    )?;
    Ok(ConfigurationFactsFilter {
        absence_scope: super::ir::ConfigurationAbsenceScope::Document,
        formats: decode_configuration_enum_axis(
            object,
            path,
            "formats",
            "configuration format",
            super::domain::ConfigurationFormat::from_label,
        )?,
        node_kinds: decode_configuration_enum_axis(
            object,
            path,
            "node_kinds",
            "configuration node kind",
            ConfigurationNodeKindFilter::from_label,
        )?,
        roles: decode_configuration_enum_axis(
            object,
            path,
            "roles",
            "configuration role",
            configuration_member_role_from_label,
        )?,
        scalar_kinds: decode_configuration_enum_axis(
            object,
            path,
            "scalar_kinds",
            "configuration scalar kind",
            configuration_scalar_kind_from_label,
        )?,
        keys: decode_configuration_keys(object, path)?,
        values: decode_configuration_values(object, path, "values")?,
        values_ignore_case: decode_configuration_values(object, path, "values_ignore_case")?,
        value_regex: object
            .get("value_regex")
            .map(|value| {
                let field_path = child_path(path, "value_regex");
                let source = value
                    .as_str()
                    .ok_or_else(|| QueryError::new(&field_path, "expected a regex string"))?;
                reject_too_long(source, &field_path, MAX_STRING_PREDICATE_LENGTH, "regex")?;
                super::compile_regex_retained(source)
                    .map(super::ir::ConfigurationValueRegex)
                    .map_err(|error| {
                        QueryError::new(&field_path, format!("invalid regex: {error}"))
                    })
            })
            .transpose()?,
        value_lt: decode_configuration_numeric_bound(object, path, "value_lt")?,
        value_le: decode_configuration_numeric_bound(object, path, "value_le")?,
        value_gt: decode_configuration_numeric_bound(object, path, "value_gt")?,
        value_ge: decode_configuration_numeric_bound(object, path, "value_ge")?,
        xml_parent_keys: decode_configuration_values(object, path, "xml_parent_keys")?,
        xml_preceding_sibling_keys: decode_configuration_values(
            object,
            path,
            "xml_preceding_sibling_keys",
        )?,
        xml_sibling_attribute_keys: decode_configuration_values(
            object,
            path,
            "xml_sibling_attribute_keys",
        )?,
        xml_sibling_attribute_values: decode_configuration_values(
            object,
            path,
            "xml_sibling_attribute_values",
        )?,
        xml_sibling_attribute_values_ignore_case: decode_configuration_values(
            object,
            path,
            "xml_sibling_attribute_values_ignore_case",
        )?,
        xml_reference_source_keys: decode_configuration_values(
            object,
            path,
            "xml_reference_source_keys",
        )?,
        xml_reference_target_keys: decode_configuration_values(
            object,
            path,
            "xml_reference_target_keys",
        )?,
        xml_reference_target_element_keys: decode_configuration_values(
            object,
            path,
            "xml_reference_target_element_keys",
        )?,
        xml_reference_target_child_keys: decode_configuration_values(
            object,
            path,
            "xml_reference_target_child_keys",
        )?,
        xml_peer_element_keys: decode_configuration_values(object, path, "xml_peer_element_keys")?,
        xml_peer_attribute_keys: decode_configuration_values(
            object,
            path,
            "xml_peer_attribute_keys",
        )?,
        xml_peer_child_keys: decode_configuration_values(object, path, "xml_peer_child_keys")?,
        xml_peer_min_shared_children: decode_configuration_nonnegative_integer(
            object,
            path,
            "xml_peer_min_shared_children",
        )?,
        routes: decode_configuration_routes(object, path)?,
        fact_ordinals: decode_configuration_fact_ordinals(object, path)?,
        provenances: decode_configuration_enum_axis(
            object,
            path,
            "provenances",
            "configuration provenance",
            configuration_provenance_from_label,
        )?,
        completenesses: decode_configuration_enum_axis(
            object,
            path,
            "completenesses",
            "configuration completeness",
            ConfigurationCompletenessFilter::from_label,
        )?,
    })
}

pub(super) fn decode_declaration_state_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<DeclarationStateFilter, QueryError> {
    reject_unknown_filter_fields(
        object,
        path,
        &["origin", "declaration_only", "config_gated", "op"],
        "declaration state",
    )?;
    let decode_bool = |field: &str| -> Result<Option<bool>, QueryError> {
        object
            .get(field)
            .map(|value| {
                value
                    .as_bool()
                    .ok_or_else(|| QueryError::new(child_path(path, field), "expected a boolean"))
            })
            .transpose()
    };
    Ok(DeclarationStateFilter {
        origins: decode_environment_axis(object, path, "origin", "declaration origin", |label| {
            DeclarationOrigin::from_label(label)
        })?,
        declaration_only: decode_bool("declaration_only")?,
        config_gated: decode_bool("config_gated")?,
    })
}

pub(super) fn decode_path_scope(value: &Value, path: &str) -> Result<QueryPathScope, QueryError> {
    let entries = value
        .as_array()
        .ok_or_else(|| QueryError::new(path, "expected glob strings or nested glob groups"))?;
    if entries.iter().all(Value::is_string) {
        return Ok(QueryPathScope::from_flat(decode_path_entries(
            entries, path,
        )?));
    }

    let mut groups = Vec::with_capacity(entries.len());
    for (group_index, entry) in entries.iter().enumerate() {
        let group_path = index_path(path, group_index);
        let group = entry.as_array().ok_or_else(|| {
            QueryError::new(
                &group_path,
                "expected a glob string or an array of glob strings",
            )
        })?;
        if group.is_empty() {
            return Err(QueryError::new(
                &group_path,
                "where group must not be empty",
            ));
        }
        groups.push(decode_path_entries(group, &group_path)?);
    }
    QueryPathScope::try_from_groups(groups)
        .map_err(|error| QueryError::new(path, error.to_string()))
}

fn decode_path_entries(values: &[Value], path: &str) -> Result<Vec<QueryPathEntry>, QueryError> {
    if values.len() > MAX_WHERE_GLOBS {
        return Err(QueryError::new(
            path,
            format!("at most {MAX_WHERE_GLOBS} globs are allowed"),
        ));
    }
    let mut entries = Vec::with_capacity(values.len());
    for (index, entry) in values.iter().enumerate() {
        let entry_path = index_path(path, index);
        let text = entry
            .as_str()
            .ok_or_else(|| QueryError::new(&entry_path, "expected a glob string"))?;
        let compiled = super::ir::compile_path_entry(text)
            .map_err(|error| QueryError::new(&entry_path, error))?;
        entries.push(compiled);
    }
    Ok(entries)
}

pub(super) fn conjoin_plan_scope(
    plan: &mut CodeQueryPlan,
    scope: Option<&QueryPathScope>,
    languages: Option<&[Language]>,
    path: &str,
) -> Result<(), QueryError> {
    conjoin_source_scope(&mut plan.source, scope, languages, path)
}

fn conjoin_source_scope(
    source: &mut CodeQueryPlanSource,
    scope: Option<&QueryPathScope>,
    languages: Option<&[Language]>,
    path: &str,
) -> Result<(), QueryError> {
    // The third element says whether the shared language scope reaches this
    // source: a cross-domain operator applies it to its code input only,
    // because configuration has no programming-language axis.
    let mut pending = vec![(source, path.to_string(), languages)];
    while let Some((source, path, languages)) = pending.pop() {
        let (local_scope, local_languages) = match source {
            CodeQueryPlanSource::Seed(seed) => (&mut seed.where_globs, &mut seed.languages),
            CodeQueryPlanSource::Occurrences(seed) => (&mut seed.where_globs, &mut seed.languages),
            CodeQueryPlanSource::Scopes(seed) => (&mut seed.where_globs, &mut seed.languages),
            CodeQueryPlanSource::Bindings(seed) => (&mut seed.where_globs, &mut seed.languages),
            CodeQueryPlanSource::Paths(seed) => (&mut seed.where_globs, &mut seed.languages),
            CodeQueryPlanSource::GenerationSites(seed) => {
                (&mut seed.where_globs, &mut seed.languages)
            }
            CodeQueryPlanSource::Exports(seed) => (&mut seed.where_globs, &mut seed.languages),
            CodeQueryPlanSource::DependencyEvidence(seed) => {
                if let Some(shared) = scope {
                    seed.where_globs = seed
                        .where_globs
                        .combine(shared)
                        .map_err(|e| QueryError::new(child_path(&path, "where"), e.to_string()))?;
                }
                if languages.is_some() {
                    return Err(QueryError::new(
                        child_path(&path, "languages"),
                        "dependency evidence has an ecosystem axis",
                    ));
                }
                continue;
            }
            CodeQueryPlanSource::ConfigurationFacts(seed) => {
                if let Some(shared) = scope {
                    seed.where_globs = seed.where_globs.combine(shared).map_err(|error| {
                        QueryError::new(child_path(&path, "where"), error.to_string())
                    })?;
                }
                if languages.is_some() {
                    return Err(QueryError::new(
                        child_path(&path, "languages"),
                        "configuration facts do not have a programming-language axis",
                    ));
                }
                continue;
            }
            CodeQueryPlanSource::Set { op, branches } => {
                let branch_path = child_path(&path, op.label());
                pending.extend(
                    branches
                        .iter_mut()
                        .enumerate()
                        .rev()
                        .map(|(index, branch)| {
                            (
                                &mut branch.source,
                                index_path(&branch_path, index),
                                languages,
                            )
                        }),
                );
                continue;
            }
            CodeQueryPlanSource::CallReachability(relation) => {
                let operator_path = child_path(&path, "call_reachability");
                pending.push((
                    &mut relation.sources.source,
                    child_path(&operator_path, "sources"),
                    languages,
                ));
                pending.push((
                    &mut relation.sinks.source,
                    child_path(&operator_path, "sinks"),
                    languages,
                ));
                continue;
            }
            CodeQueryPlanSource::Correlate(correlation) => {
                let operator_path = child_path(&path, "correlate");
                pending.push((
                    &mut correlation.configuration.source,
                    child_path(&operator_path, "configuration"),
                    None,
                ));
                pending.push((
                    &mut correlation.code.source,
                    child_path(&operator_path, "code"),
                    languages,
                ));
                continue;
            }
            CodeQueryPlanSource::RequireBoth(requirement) => {
                let operator_path = child_path(&path, "require_both");
                pending.push((
                    &mut requirement.configuration.source,
                    child_path(&operator_path, "configuration"),
                    None,
                ));
                pending.push((
                    &mut requirement.code.source,
                    child_path(&operator_path, "code"),
                    languages,
                ));
                continue;
            }
            CodeQueryPlanSource::Join(join) => {
                let operator_path = child_path(&path, "join");
                pending.push((
                    &mut join.right.source,
                    child_path(&operator_path, "right"),
                    languages,
                ));
                pending.push((
                    &mut join.left.source,
                    child_path(&operator_path, "left"),
                    languages,
                ));
                continue;
            }
        };
        if let Some(shared) = scope {
            *local_scope = local_scope
                .combine(shared)
                .map_err(|error| QueryError::new(child_path(&path, "where"), error.to_string()))?;
        }
        if let Some(shared) = languages {
            *local_languages =
                intersect_language_scopes(local_languages, shared).map_err(|error| {
                    QueryError::new(child_path(&path, "languages"), error.to_string())
                })?;
        }
    }
    Ok(())
}

pub(super) fn decode_languages(value: &Value, path: &str) -> Result<Vec<Language>, QueryError> {
    let entries = value
        .as_array()
        .ok_or_else(|| QueryError::new(path, "expected an array of language labels"))?;
    if entries.len() > MAX_LANGUAGE_FILTERS {
        return Err(QueryError::new(
            path,
            format!("at most {MAX_LANGUAGE_FILTERS} language filters are allowed"),
        ));
    }
    let mut languages = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = index_path(path, index);
        let text = entry
            .as_str()
            .ok_or_else(|| QueryError::new(&entry_path, "expected a language label string"))?;
        let expanded = super::schema::expand_language_labels(&[text])
            .map_err(|message| QueryError::new(&entry_path, message))?;
        for language in expanded {
            if !languages.contains(&language) {
                languages.push(language);
            }
        }
    }
    Ok(languages)
}

fn decode_limit(value: &Value, path: &str) -> Result<usize, QueryError> {
    let limit = value
        .as_u64()
        .ok_or_else(|| QueryError::new(path, "expected a positive integer"))?;
    if limit == 0 {
        return Err(QueryError::new(path, "limit must be at least 1"));
    }
    usize::try_from(limit)
        .map_err(|_| QueryError::new(path, "limit exceeds platform integer range"))
}

fn decode_schema_version(
    value: Option<&Value>,
    path: &str,
    schema_versions: &SchemaVersionRegistry,
) -> Result<u64, QueryError> {
    let authored_version = value
        .map(|value| {
            let version = match value {
                Value::String(version) => version
                    .parse::<u64>()
                    .ok()
                    .filter(|parsed| parsed.to_string() == *version),
                // Keep authored numeric queries readable while canonical JSON and
                // the MCP tool schema use strings.
                _ => value.as_u64(),
            }
            .ok_or_else(|| {
                QueryError::new(path, "expected a schema version string such as \"1\"")
            })?;
            u32::try_from(version).map_err(|_| {
                QueryError::new(
                    path,
                    "schema version must fit in an unsigned 32-bit integer",
                )
            })
        })
        .transpose()?;
    schema_versions
        .resolve(authored_version)
        .map(|resolution| u64::from(resolution.version))
        .map_err(|error| QueryError::new(path, error.to_string()))
}

fn decode_call_identity(
    object: &Map<String, Value>,
    path: &str,
    field: &str,
    required: bool,
) -> Result<Option<CallIdentity>, QueryError> {
    let field_path = child_path(path, field);
    let Some(value) = object.get(field) else {
        return if required {
            Err(QueryError::new(field_path, "required field is missing"))
        } else {
            Ok(None)
        };
    };
    let identity = value.as_object().ok_or_else(|| {
        QueryError::new(
            &field_path,
            "expected an object containing exactly one call identity kind",
        )
    })?;
    let callable_name = match identity.get("callable_name") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|name| !name.is_empty() && name.len() <= MAX_STRING_PREDICATE_LENGTH)
                .ok_or_else(|| {
                    QueryError::new(&field_path, "expected a non-empty bounded callable name")
                })?
                .to_owned(),
        ),
    };
    if identity.len() - usize::from(identity.contains_key("callable_name")) != 1 {
        return Err(QueryError::new(
            &field_path,
            "call identity requires exactly one identity kind",
        ));
    }
    let (kind, value) = identity
        .iter()
        .find(|(key, _)| key.as_str() != "callable_name")
        .expect("one identity entry");
    let value_path = child_path(&field_path, kind);
    let identity = value
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= MAX_STRING_PREDICATE_LENGTH)
        .ok_or_else(|| QueryError::new(&value_path, "expected a non-empty bounded string"))?;
    match kind.as_str() {
        "stable" => Ok(Some(CallIdentity::Stable(identity.to_owned()))),
        "qualified" => Ok(Some(CallIdentity::Qualified {
            value: identity.to_owned(),
            source_range: None,
            resolved: None,
        })),
        "workspace_declaration" => Ok(Some(CallIdentity::Qualified {
            value: identity.to_owned(),
            source_range: None,
            resolved: Some(super::ir::ResolvedCallIdentity {
                kind: super::ir::ResolvedCallIdentityKind::WorkspaceDeclaration,
                identity: identity.to_owned(),
                callable_name: callable_name.clone(),
            }),
        })),
        "active_semantic_model" => Ok(Some(CallIdentity::Qualified {
            value: identity.to_owned(),
            source_range: None,
            resolved: Some(super::ir::ResolvedCallIdentity {
                kind: super::ir::ResolvedCallIdentityKind::ActiveSemanticModel,
                identity: identity.to_owned(),
                callable_name: callable_name.clone(),
            }),
        })),
        "possible_semantic_model" => Ok(Some(CallIdentity::Qualified {
            value: identity.to_owned(),
            source_range: None,
            resolved: Some(super::ir::ResolvedCallIdentity {
                kind: super::ir::ResolvedCallIdentityKind::PossibleSemanticModel,
                identity: identity.to_owned(),
                callable_name: callable_name.clone(),
            }),
        })),
        _ => Err(QueryError::new(
            value_path,
            "call identity key must be stable, qualified, workspace_declaration, active_semantic_model, or possible_semantic_model",
        )),
    }
}

fn decode_receiver_type(
    object: &Map<String, Value>,
    path: &str,
) -> Result<Option<ResolvedCallReceiverType>, QueryError> {
    let field_path = child_path(path, "receiver_type");
    let Some(value) = object.get("receiver_type") else {
        return Ok(None);
    };
    let receiver = value.as_object().ok_or_else(|| {
        QueryError::new(
            &field_path,
            "expected an exact call identity or an assignable_to receiver family",
        )
    })?;
    if receiver.contains_key("assignable_to") {
        if receiver
            .keys()
            .any(|key| key != "assignable_to" && key != "resolved_identities")
        {
            return Err(QueryError::new(
                &field_path,
                "assignable_to receiver family accepts only assignable_to and resolved_identities",
            ));
        }
        let root = decode_call_identity(receiver, &field_path, "assignable_to", true)?
            .expect("required receiver family root decoded");
        let identities_path = child_path(&field_path, "resolved_identities");
        let mut resolved_identities = match receiver.get("resolved_identities") {
            None => Vec::new(),
            Some(Value::Array(values)) => values
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    value
                        .as_str()
                        .filter(|identity| {
                            !identity.is_empty() && identity.len() <= MAX_STRING_PREDICATE_LENGTH
                        })
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            QueryError::new(
                                index_path(&identities_path, index),
                                "expected a non-empty bounded stable identity",
                            )
                        })
                })
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => {
                return Err(QueryError::new(
                    identities_path,
                    "resolved_identities must be an array of stable identities",
                ));
            }
        };
        resolved_identities.sort();
        resolved_identities.dedup();
        return Ok(Some(ResolvedCallReceiverType::AssignableTo {
            root,
            resolved_identities,
        }));
    }
    decode_call_identity(object, path, "receiver_type", false)
        .map(|identity| identity.map(ResolvedCallReceiverType::Exact))
}

fn decode_row_name(value: &Value, path: &str, what: &str) -> Result<String, QueryError> {
    let Some(name) = value.as_str() else {
        return Err(QueryError::new(path, format!("{what} must be a string")));
    };
    if !super::ir::is_valid_row_field_name(name) {
        return Err(QueryError::new(
            path,
            format!(
                "{what} must contain from 1 through {} bytes",
                super::ir::MAX_ROW_FIELD_NAME_LENGTH
            ),
        ));
    }
    Ok(name.to_owned())
}

fn decode_row_literal(value: &Value, path: &str) -> Result<QueryRowLiteral, QueryError> {
    let object = as_object(value, path)?;
    if object.len() != 1 {
        return Err(QueryError::new(
            path,
            "row literal must contain exactly one of string, string_list, integer_list, integer, boolean, or enum",
        ));
    }
    if let Some(value) = object.get("string") {
        return value
            .as_str()
            .map(|value| QueryRowLiteral::String(value.to_owned()))
            .ok_or_else(|| QueryError::new(child_path(path, "string"), "expected a string"));
    }
    if let Some(value) = object.get("string_list") {
        let values = value.as_array().ok_or_else(|| {
            QueryError::new(
                child_path(path, "string_list"),
                "expected an array of strings",
            )
        })?;
        let mut strings = Vec::with_capacity(values.len());
        for (index, value) in values.iter().enumerate() {
            strings.push(value.as_str().map(str::to_owned).ok_or_else(|| {
                QueryError::new(
                    format!("{}.string_list[{index}]", path),
                    "expected a string",
                )
            })?);
        }
        return Ok(QueryRowLiteral::StringList(strings));
    }
    if let Some(value) = object.get("integer_list") {
        let values = value.as_array().ok_or_else(|| {
            QueryError::new(
                child_path(path, "integer_list"),
                "expected an array of non-negative integers",
            )
        })?;
        let mut integers = Vec::with_capacity(values.len());
        for (index, value) in values.iter().enumerate() {
            integers.push(value.as_u64().ok_or_else(|| {
                QueryError::new(
                    format!("{}.integer_list[{index}]", path),
                    "expected a non-negative integer",
                )
            })?);
        }
        return Ok(QueryRowLiteral::IntegerList(integers));
    }
    if let Some(value) = object.get("integer") {
        return value.as_u64().map(QueryRowLiteral::Integer).ok_or_else(|| {
            QueryError::new(
                child_path(path, "integer"),
                "expected a non-negative integer",
            )
        });
    }
    if let Some(value) = object.get("boolean") {
        return value
            .as_bool()
            .map(QueryRowLiteral::Boolean)
            .ok_or_else(|| QueryError::new(child_path(path, "boolean"), "expected a boolean"));
    }
    if let Some(value) = object.get("site_null") {
        return if value == &Value::Bool(true) {
            Ok(QueryRowLiteral::SiteNull)
        } else {
            Err(QueryError::new(
                child_path(path, "site_null"),
                "expected true",
            ))
        };
    }
    if let Some(value) = object.get("enum") {
        return value
            .as_str()
            .filter(|value| !value.is_empty())
            .map(|value| QueryRowLiteral::ConstrainedEnum(value.to_owned()))
            .ok_or_else(|| {
                QueryError::new(
                    child_path(path, "enum"),
                    "expected a non-empty constrained-enum label",
                )
            });
    }
    Err(QueryError::new(
        path,
        "unknown row literal; expected string, string_list, integer_list, integer, boolean, or enum",
    ))
}

fn decode_row_predicates(value: &Value, path: &str) -> Result<Vec<QueryRowPredicate>, QueryError> {
    let entries = value.as_array().ok_or_else(|| {
        QueryError::new(path, "row predicates must be an array of predicate objects")
    })?;
    if entries.is_empty() || entries.len() > MAX_ROW_PREDICATES {
        return Err(QueryError::new(
            path,
            format!("row predicates must contain from 1 through {MAX_ROW_PREDICATES} entries"),
        ));
    }
    let mut predicates = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = index_path(path, index);
        let object = as_object(entry, &entry_path)?;
        for key in object.keys() {
            if !matches!(key.as_str(), "field" | "op" | "value" | "values") {
                return Err(QueryError::new(
                    child_path(&entry_path, key),
                    "unknown field in row predicate",
                ));
            }
        }
        let field = decode_row_name(
            object.get("field").ok_or_else(|| {
                QueryError::new(
                    child_path(&entry_path, "field"),
                    "required field is missing",
                )
            })?,
            &child_path(&entry_path, "field"),
            "row predicate field",
        )?;
        let op_path = child_path(&entry_path, "op");
        let op_label = object
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| QueryError::new(&op_path, "required operator string is missing"))?;
        let op = QueryRowPredicateOp::from_label(&op_label.replace('_', "-")).ok_or_else(|| {
            QueryError::new(
                &op_path,
                format!(
                    "row predicate operator must be one of {}",
                    QueryRowPredicateOp::ALL
                        .iter()
                        .map(|op| op.label().replace('-', "_"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        })?;
        let operand = match op {
            QueryRowPredicateOp::IsNull | QueryRowPredicateOp::IsNotNull => {
                if object.contains_key("value") || object.contains_key("values") {
                    return Err(QueryError::new(
                        &entry_path,
                        "null row predicates take no operand",
                    ));
                }
                QueryRowPredicateOperand::None
            }
            QueryRowPredicateOp::In => {
                if object.contains_key("value") {
                    return Err(QueryError::new(
                        child_path(&entry_path, "value"),
                        "in takes values, not value",
                    ));
                }
                let values_path = child_path(&entry_path, "values");
                let values = object
                    .get("values")
                    .and_then(Value::as_array)
                    .ok_or_else(|| QueryError::new(&values_path, "in requires a literal array"))?;
                if values.is_empty() || values.len() > MAX_ROW_PREDICATE_SET_MEMBERS {
                    return Err(QueryError::new(
                        &values_path,
                        format!(
                            "row membership set must contain from 1 through {MAX_ROW_PREDICATE_SET_MEMBERS} literals"
                        ),
                    ));
                }
                QueryRowPredicateOperand::Set(
                    values
                        .iter()
                        .enumerate()
                        .map(|(index, value)| {
                            decode_row_literal(value, &index_path(&values_path, index))
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                )
            }
            _ => {
                if object.contains_key("values") {
                    return Err(QueryError::new(
                        child_path(&entry_path, "values"),
                        "comparison takes value, not values",
                    ));
                }
                let value_path = child_path(&entry_path, "value");
                let value = object.get("value").ok_or_else(|| {
                    QueryError::new(&value_path, "comparison requires an operand")
                })?;
                if let Some(field) = value
                    .as_object()
                    .filter(|object| object.len() == 1)
                    .and_then(|object| object.get("field"))
                {
                    QueryRowPredicateOperand::Field(decode_row_name(
                        field,
                        &child_path(&value_path, "field"),
                        "row operand field",
                    )?)
                } else {
                    QueryRowPredicateOperand::Literal(decode_row_literal(value, &value_path)?)
                }
            }
        };
        predicates.push(QueryRowPredicate { field, op, operand });
    }
    Ok(predicates)
}

fn decode_row_projection_columns(
    value: &Value,
    path: &str,
) -> Result<Vec<QueryRowProjectionColumn>, QueryError> {
    let entries = value.as_array().ok_or_else(|| {
        QueryError::new(path, "row projection columns must be an array of objects")
    })?;
    if entries.is_empty() || entries.len() > MAX_ROW_PROJECTION_COLUMNS {
        return Err(QueryError::new(
            path,
            format!(
                "row projection columns must contain from 1 through {MAX_ROW_PROJECTION_COLUMNS} entries"
            ),
        ));
    }
    let mut columns = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = index_path(path, index);
        let object = as_object(entry, &entry_path)?;
        for key in object.keys() {
            if !matches!(key.as_str(), "source" | "name") {
                return Err(QueryError::new(
                    child_path(&entry_path, key),
                    "unknown field in row projection column",
                ));
            }
        }
        let source = decode_row_name(
            object.get("source").ok_or_else(|| {
                QueryError::new(
                    child_path(&entry_path, "source"),
                    "required field is missing",
                )
            })?,
            &child_path(&entry_path, "source"),
            "row projection source",
        )?;
        let name = decode_row_name(
            object.get("name").ok_or_else(|| {
                QueryError::new(child_path(&entry_path, "name"), "required field is missing")
            })?,
            &child_path(&entry_path, "name"),
            "row projection output",
        )?;
        columns.push(QueryRowProjectionColumn { source, name });
    }
    Ok(columns)
}

/// The `depth` of a traversal step: an integer from 0 through 8.
fn decode_traversal_depth(
    object: &Map<String, Value>,
    entry_path: &str,
    default: u8,
    operator: &str,
) -> Result<u8, QueryError> {
    object
        .get(QueryStepField::Depth.label())
        .map_or(Ok(default), |value| {
            value
                .as_u64()
                .filter(|depth| *depth <= u64::from(super::schema::MAX_GUARDED_PATH_DEPTH))
                .map(|depth| depth as u8)
                .ok_or_else(|| {
                    QueryError::new(
                        child_path(entry_path, "depth"),
                        format!("{operator} depth must be an integer from 0 through 8"),
                    )
                })
        })
}

fn decode_guarded_path_label<T: serde::de::DeserializeOwned>(
    object: &Map<String, Value>,
    path: &str,
    field: QueryStepField,
    default: T,
    labels: &[&str],
) -> Result<T, QueryError> {
    object.get(field.json_label()).map_or(Ok(default), |value| {
        T::deserialize(value).map_err(|_| {
            QueryError::new(
                child_path(path, field.json_label()),
                format!("expected one of {}", labels.join(", ")),
            )
        })
    })
}

fn decode_steps(value: &Value, path: &str) -> Result<Vec<QueryStep>, QueryError> {
    let entries = value
        .as_array()
        .ok_or_else(|| QueryError::new(path, "expected an array of step objects"))?;
    if entries.len() > MAX_QUERY_STEPS {
        return Err(QueryError::new(
            path,
            format!("at most {MAX_QUERY_STEPS} query steps are allowed"),
        ));
    }

    let mut steps = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry_path = index_path(path, index);
        let object = as_object(entry, &entry_path)?;
        let op_path = child_path(&entry_path, "op");
        let label = object
            .get("op")
            .ok_or_else(|| QueryError::new(&op_path, "required field is missing"))?
            .as_str()
            .ok_or_else(|| QueryError::new(&op_path, "expected a step name string"))?;
        let op = super::schema::QueryStepOp::from_label(label).ok_or_else(|| {
            let expected = ALL_QUERY_STEP_OPS
                .iter()
                .map(|op| op.label())
                .collect::<Vec<_>>()
                .join(", ");
            QueryError::new(
                &op_path,
                format!("unknown query step {label:?}; expected {expected}"),
            )
        })?;
        let mut step = match op {
            super::schema::QueryStepOp::Filter => QueryStep::Filter(Vec::new()),
            super::schema::QueryStepOp::Project => QueryStep::Project(Vec::new()),
            super::schema::QueryStepOp::LeftOf => QueryStep::LeftOf,
            super::schema::QueryStepOp::RightOf => QueryStep::RightOf,
            super::schema::QueryStepOp::CaptureAnchor => QueryStep::CaptureAnchor(String::new()),
            super::schema::QueryStepOp::IdenticalCaptures => QueryStep::IdenticalCaptures {
                left: String::new(),
                right: String::new(),
            },
            super::schema::QueryStepOp::ConfigurationAbsence => {
                QueryStep::ConfigurationAbsence(Box::default())
            }
            super::schema::QueryStepOp::StatementFacts => {
                QueryStep::StatementFacts(StatementFactKind::AllocaInLoop)
            }
            super::schema::QueryStepOp::Typestate => {
                let protocol_ref_path = child_path(&entry_path, "protocol_ref");
                let protocol_ref = object
                    .get("protocol_ref")
                    .ok_or_else(|| {
                        QueryError::new(&protocol_ref_path, "required field is missing")
                    })?
                    .as_str()
                    .ok_or_else(|| {
                        QueryError::new(&protocol_ref_path, "expected a protocol reference string")
                    })?
                    .parse()
                    .map_err(|error: crate::refs::ProtocolRefError| {
                        QueryError::new(protocol_ref_path, error.to_string())
                    })?;
                QueryStep::Typestate(TypestateTraversal { protocol_ref })
            }
            super::schema::QueryStepOp::ValueFlow => {
                let plan_ref_path = child_path(&entry_path, "plan_ref");
                let plan_ref = object
                    .get("plan_ref")
                    .ok_or_else(|| QueryError::new(&plan_ref_path, "required field is missing"))?
                    .as_str()
                    .ok_or_else(|| {
                        QueryError::new(
                            &plan_ref_path,
                            "expected a value-flow plan reference string",
                        )
                    })?
                    .parse()
                    .map_err(|error: crate::refs::ValueFlowPlanRefError| {
                        QueryError::new(plan_ref_path, error.to_string())
                    })?;
                QueryStep::ValueFlow(ValueFlowTraversal { plan_ref })
            }
            super::schema::QueryStepOp::Taint => {
                let taint_ref_path = child_path(&entry_path, "taint_ref");
                let taint_ref = object
                    .get("taint_ref")
                    .ok_or_else(|| QueryError::new(&taint_ref_path, "required field is missing"))?
                    .as_str()
                    .ok_or_else(|| {
                        QueryError::new(&taint_ref_path, "expected a taint result reference string")
                    })?
                    .parse()
                    .map_err(|error: crate::refs::TaintResultRefError| {
                        QueryError::new(taint_ref_path, error.to_string())
                    })?;
                QueryStep::Taint(TaintTraversal { taint_ref })
            }
            super::schema::QueryStepOp::Witness => QueryStep::Witness(WitnessTraversal::default()),
            super::schema::QueryStepOp::ExactExternalCallee => QueryStep::ExactExternalCallee(
                decode_call_identity(object, &entry_path, "resolves_to", false)?,
            ),
            super::schema::QueryStepOp::ResolvedCall => {
                QueryStep::ResolvedCall(ResolvedCallFilter {
                    resolves_to: CallIdentity::Stable(String::new()),
                    proof: ResolvedCallProof::Exact,
                    receiver_type: None,
                })
            }
            super::schema::QueryStepOp::ResolvedValue => {
                QueryStep::ResolvedValue(ResolvedValueFilter {
                    resolves_to: CallIdentity::Stable(String::new()),
                    proof: ResolvedCallProof::Exact,
                    access: None,
                })
            }
            super::schema::QueryStepOp::SiblingArgument => QueryStep::SiblingArgument {
                selector: CallArgumentSelector::FormalIndex(0),
                predicates: Vec::new(),
            },
            super::schema::QueryStepOp::CallArgument => {
                QueryStep::CallArgument(CallArgumentSelector::FormalIndex(0))
            }
            super::schema::QueryStepOp::ContractCases => {
                let kind = decode_guarded_path_label(
                    object,
                    &entry_path,
                    QueryStepField::ContractCaseKind,
                    crate::structural::ContractCaseKindFilter::All,
                    crate::structural::ContractCaseKindFilter::LABELS,
                )?;
                let depth = decode_traversal_depth(object, &entry_path, 1, "contract-cases")?;
                QueryStep::ContractCases { kind, depth }
            }
            super::schema::QueryStepOp::ValueTransfers => {
                let direction = decode_guarded_path_label(
                    object,
                    &entry_path,
                    QueryStepField::ValueTransferDirection,
                    crate::structural::ValueTransferDirection::Upstream,
                    crate::structural::ValueTransferDirection::LABELS,
                )?;
                let port = decode_guarded_path_label(
                    object,
                    &entry_path,
                    QueryStepField::ValueTransferPort,
                    crate::structural::ValueTransferPort::Return,
                    crate::structural::ValueTransferPort::LABELS,
                )?;
                let depth = decode_traversal_depth(object, &entry_path, 2, "value-transfers")?;
                QueryStep::ValueTransfers {
                    direction,
                    port,
                    depth,
                }
            }
            super::schema::QueryStepOp::GuardedPaths => {
                let direction = decode_guarded_path_label(
                    object,
                    &entry_path,
                    QueryStepField::GuardedPathDirection,
                    crate::structural::GuardedPathDirection::Outgoing,
                    crate::structural::GuardedPathDirection::LABELS,
                )?;
                let event = decode_guarded_path_label(
                    object,
                    &entry_path,
                    QueryStepField::GuardedPathEvent,
                    crate::structural::GuardedPathEventFilter::All,
                    crate::structural::GuardedPathEventFilter::LABELS,
                )?;
                let depth = decode_traversal_depth(object, &entry_path, 1, "guarded-paths")?;
                QueryStep::GuardedPaths {
                    direction,
                    event,
                    depth,
                }
            }
            super::schema::QueryStepOp::ProgramPointById => {
                let id_path = child_path(&entry_path, "id");
                let id = object
                    .get("id")
                    .ok_or_else(|| QueryError::new(&id_path, "required field is missing"))?
                    .as_str()
                    .ok_or_else(|| {
                        QueryError::new(&id_path, "expected a program-point ID string")
                    })?;
                QueryStep::ProgramPointById { id: id.to_owned() }
            }
            _ => QueryStep::from_label(label)
                .expect("option-free and defaultable query steps construct from their labels"),
        };
        let guarded_paths = matches!(step, QueryStep::GuardedPaths { .. });
        let contract_cases = matches!(step, QueryStep::ContractCases { .. });
        let value_transfers = matches!(step, QueryStep::ValueTransfers { .. });
        let hierarchy = matches!(step, QueryStep::Supertypes(_) | QueryStep::Subtypes(_));
        let reference = matches!(
            step,
            QueryStep::ReferencesOf(_) | QueryStep::UsedBy(_) | QueryStep::Uses(_)
        );
        let call = matches!(step, QueryStep::Callers(_) | QueryStep::Callees(_));
        let call_site = matches!(
            step,
            QueryStep::CallSitesTo(_) | QueryStep::CallSitesFrom(_)
        );
        let call_input = matches!(step, QueryStep::CallInput(_));
        let exact_external_callee = matches!(step, QueryStep::ExactExternalCallee(_));
        let resolved_call = matches!(step, QueryStep::ResolvedCall(_));
        let resolved_value = matches!(step, QueryStep::ResolvedValue(_));
        let sibling_argument = matches!(step, QueryStep::SiblingArgument { .. });
        let call_argument = matches!(step, QueryStep::CallArgument(_));
        let row_filter = matches!(step, QueryStep::Filter(_));
        let row_project = matches!(step, QueryStep::Project(_));
        let capture_anchor = matches!(step, QueryStep::CaptureAnchor(_));
        let identical_captures = matches!(step, QueryStep::IdenticalCaptures { .. });
        let program_point_by_id = matches!(step, QueryStep::ProgramPointById { .. });
        let configuration_absence = matches!(step, QueryStep::ConfigurationAbsence(_));
        let statement_facts = matches!(step, QueryStep::StatementFacts(_));
        let cpp_facts = matches!(step, QueryStep::CppFacts(_));
        let jsx_attribute_value = matches!(step, QueryStep::JsxAttributeValue(_));
        let field_write_value = matches!(step, QueryStep::FieldWriteValue(_));
        let keyed_read_value = matches!(step, QueryStep::KeyedReadValue(_));
        let receiver = matches!(
            step,
            QueryStep::ReceiverTargets(_) | QueryStep::PointsTo(_) | QueryStep::MemberTargets(_)
        );
        let typestate = matches!(step, QueryStep::Typestate(_));
        let value_flow = matches!(step, QueryStep::ValueFlow(_));
        let taint = matches!(step, QueryStep::Taint(_));
        let witness = matches!(step, QueryStep::Witness(_));
        let occurrence = matches!(
            step,
            QueryStep::OccurrencesOf(_) | QueryStep::OccurrencesIn(_)
        );
        let binding = matches!(step, QueryStep::BindingsIn(_));
        let decorator_binding = matches!(step, QueryStep::DecoratorBindings(_));
        let candidate = matches!(step, QueryStep::CandidatesOf(_));
        let binding_of = matches!(step, QueryStep::BindingOf(_));
        let declaration_state = matches!(step, QueryStep::DeclarationStateOf(_));
        let edge = matches!(step, QueryStep::EdgesOf(_) | QueryStep::EdgesFrom(_));
        let state_event = matches!(step, QueryStep::StateEventsOf(_));
        let flow_relation = matches!(step, QueryStep::FlowRelationsOf(_));
        let control_relation = matches!(step, QueryStep::ControlRelations(_));
        let assignment_relation = matches!(step, QueryStep::AssignmentRelations(_));
        let branch_relation = matches!(step, QueryStep::BranchRelations(_));
        let cpp_provenance = matches!(step, QueryStep::CppProvenance(_));
        let rewrite_path = matches!(step, QueryStep::RewritePathsOf(_));
        let failure_use = matches!(step, QueryStep::ResultContractFailureUses(_));
        let segments = matches!(step, QueryStep::SegmentsOf(_));
        let absent_member = matches!(step, QueryStep::AbsentMember(_));
        for key in object.keys() {
            if configuration_absence
                && (key == "scope" || CONFIGURATION_FACTS_FILTER_FIELDS.contains(&key.as_str()))
            {
                continue;
            }
            let field = if contract_cases && key == QueryStepField::ContractCaseKind.json_label() {
                Some(QueryStepField::ContractCaseKind)
            } else if value_transfers && key == QueryStepField::ValueTransferDirection.json_label()
            {
                Some(QueryStepField::ValueTransferDirection)
            } else if cpp_facts && key == QueryStepField::CppFactKind.json_label() {
                Some(QueryStepField::CppFactKind)
            } else if statement_facts && key == QueryStepField::StatementFactKind.json_label() {
                Some(QueryStepField::StatementFactKind)
            } else {
                QueryStepField::from_label(key)
            };
            match field {
                Some(QueryStepField::Op) => {}
                Some(
                    QueryStepField::Depth
                    | QueryStepField::GuardedPathDirection
                    | QueryStepField::GuardedPathEvent,
                ) if guarded_paths => {}
                Some(QueryStepField::Depth) if contract_cases => {}
                Some(QueryStepField::Depth | QueryStepField::ValueTransferPort)
                    if value_transfers => {}
                Some(QueryStepField::ValueTransferDirection)
                    if value_transfers && key == "direction" => {}
                Some(QueryStepField::ContractCaseKind) if contract_cases && key == "kind" => {}
                Some(QueryStepField::Depth | QueryStepField::Transitive) if hierarchy => {}
                Some(
                    QueryStepField::Depth | QueryStepField::Proof | QueryStepField::Completeness,
                ) if call => {}
                Some(QueryStepField::Proof) if call_site => {}
                Some(
                    QueryStepField::Receiver
                    | QueryStepField::ParameterIndex
                    | QueryStepField::ParameterName,
                ) if call_input => {}
                Some(
                    QueryStepField::ResolvesTo
                    | QueryStepField::CallProof
                    | QueryStepField::ReceiverType,
                ) if resolved_call => {}
                Some(
                    QueryStepField::ResolvesTo | QueryStepField::CallProof | QueryStepField::Access,
                ) if resolved_value => {}
                Some(QueryStepField::ResolvesTo) if exact_external_callee => {}
                Some(
                    QueryStepField::FormalName
                    | QueryStepField::FormalIndex
                    | QueryStepField::FormalAnnotationType,
                ) if call_argument || sibling_argument => {}
                Some(QueryStepField::RowWhere) if row_filter || sibling_argument => {}
                Some(QueryStepField::Columns) if row_project => {}
                Some(QueryStepField::ProgramPointId) if program_point_by_id => {}
                Some(QueryStepField::StatementFactKind) if statement_facts => {}
                Some(QueryStepField::StatementFactKind) => {
                    return Err(QueryError::new(
                        child_path(&entry_path, key),
                        "statement_fact_kind is only valid for statement_facts",
                    ));
                }
                Some(QueryStepField::CppFactKind)
                    if cpp_facts && key == QueryStepField::CppFactKind.json_label() => {}
                Some(
                    QueryStepField::Identity
                    | QueryStepField::ElementName
                    | QueryStepField::PropertyName,
                ) if jsx_attribute_value => {}
                Some(QueryStepField::ReceiverIdentityId | QueryStepField::MemberTargetId)
                    if field_write_value => {}
                Some(
                    QueryStepField::Runtime
                    | QueryStepField::Global
                    | QueryStepField::Container
                    | QueryStepField::Property
                    | QueryStepField::Index
                    | QueryStepField::KeyKind
                    | QueryStepField::IndexMin
                    | QueryStepField::IndexMax
                    | QueryStepField::SourceOrigin,
                ) if keyed_read_value => {}
                Some(QueryStepField::Capture) if receiver || capture_anchor => {}
                Some(QueryStepField::MemberForms | QueryStepField::TrivialProperty)
                    if matches!(step, QueryStep::MemberTargets(_)) => {}
                Some(QueryStepField::LeftCapture | QueryStepField::RightCapture)
                    if identical_captures => {}
                Some(QueryStepField::ProtocolRef) if typestate => {}
                Some(QueryStepField::PlanRef) if value_flow => {}
                Some(QueryStepField::TaintRef) if taint => {}
                Some(QueryStepField::MaxSteps | QueryStepField::MaxBytes) if witness => {}
                Some(
                    QueryStepField::OccurrenceClasses
                    | QueryStepField::OccurrenceRoles
                    | QueryStepField::OccurrenceNamespaces,
                ) if occurrence => {}
                Some(
                    QueryStepField::BindingKinds
                    | QueryStepField::BindingNames
                    | QueryStepField::BindingHoisting,
                ) if binding => {}
                Some(
                    QueryStepField::DecoratorModule
                    | QueryStepField::DecoratorImportedName
                    | QueryStepField::DecoratorAnnotationType,
                ) if decorator_binding => {}
                Some(
                    QueryStepField::CandidateTiers
                    | QueryStepField::CandidateOutcomes
                    | QueryStepField::CandidateBoundaries,
                ) if candidate => {}
                Some(QueryStepField::IncludeShadowed) if binding_of => {}
                Some(QueryStepField::FindingProof) if absent_member => {}
                Some(QueryStepField::Resolved) if segments => {}
                Some(
                    QueryStepField::DeclarationOrigins
                    | QueryStepField::DeclarationOnly
                    | QueryStepField::ConfigGated,
                ) if declaration_state => {}
                Some(
                    QueryStepField::ReferenceKinds
                    | QueryStepField::Proof
                    | QueryStepField::Surface,
                ) if reference => {}
                Some(QueryStepField::Enclosing) if matches!(step, QueryStep::ReferencesOf(_)) => {}
                Some(
                    QueryStepField::ReferenceKinds
                    | QueryStepField::Enclosing
                    | QueryStepField::Proof
                    | QueryStepField::Surface
                    | QueryStepField::EdgeUsageKinds
                    | QueryStepField::EdgeRelations
                    | QueryStepField::EdgeSiteClasses,
                ) if edge => {}
                Some(
                    QueryStepField::StateEventClasses
                    | QueryStepField::StateEventSubjects
                    | QueryStepField::StateEventReadCauses,
                ) if state_event => {}
                Some(QueryStepField::FlowRelations | QueryStepField::FlowCertainties)
                    if flow_relation => {}
                Some(QueryStepField::RewriteDomains | QueryStepField::RewriteOutcomes)
                    if rewrite_path => {}
                Some(QueryStepField::ControlRelations | QueryStepField::ControlExitPartitions)
                    if control_relation => {}
                Some(QueryStepField::AssignmentRelations) if assignment_relation => {}
                Some(QueryStepField::BranchRelations) if branch_relation => {}
                Some(QueryStepField::CppProvenance) if cpp_provenance => {}
                Some(
                    QueryStepField::FailureUseProvenances | QueryStepField::FailureUseConsumers,
                ) if failure_use => {}
                Some(
                    QueryStepField::Depth
                    | QueryStepField::GuardedPathDirection
                    | QueryStepField::GuardedPathEvent
                    | QueryStepField::ContractCaseKind
                    | QueryStepField::ValueTransferDirection
                    | QueryStepField::ValueTransferPort
                    | QueryStepField::Transitive
                    | QueryStepField::ReferenceKinds
                    | QueryStepField::Enclosing
                    | QueryStepField::Proof
                    | QueryStepField::Completeness
                    | QueryStepField::Surface
                    | QueryStepField::Receiver
                    | QueryStepField::ParameterIndex
                    | QueryStepField::ParameterName
                    | QueryStepField::Identity
                    | QueryStepField::ElementName
                    | QueryStepField::PropertyName
                    | QueryStepField::Capture
                    | QueryStepField::LeftCapture
                    | QueryStepField::RightCapture
                    | QueryStepField::ReceiverIdentityId
                    | QueryStepField::MemberTargetId
                    | QueryStepField::Runtime
                    | QueryStepField::Global
                    | QueryStepField::Container
                    | QueryStepField::Property
                    | QueryStepField::Index
                    | QueryStepField::KeyKind
                    | QueryStepField::IndexMin
                    | QueryStepField::IndexMax
                    | QueryStepField::SourceOrigin
                    | QueryStepField::ProtocolRef
                    | QueryStepField::PlanRef
                    | QueryStepField::TaintRef
                    | QueryStepField::MaxSteps
                    | QueryStepField::MaxBytes
                    | QueryStepField::OccurrenceClasses
                    | QueryStepField::OccurrenceRoles
                    | QueryStepField::OccurrenceNamespaces
                    | QueryStepField::BindingKinds
                    | QueryStepField::BindingNames
                    | QueryStepField::BindingHoisting
                    | QueryStepField::DecoratorModule
                    | QueryStepField::DecoratorImportedName
                    | QueryStepField::DecoratorAnnotationType
                    | QueryStepField::IncludeShadowed
                    | QueryStepField::CandidateTiers
                    | QueryStepField::CandidateOutcomes
                    | QueryStepField::CandidateBoundaries
                    | QueryStepField::DeclarationOrigins
                    | QueryStepField::DeclarationOnly
                    | QueryStepField::ConfigGated
                    | QueryStepField::MemberForms
                    | QueryStepField::TrivialProperty
                    | QueryStepField::EdgeUsageKinds
                    | QueryStepField::EdgeRelations
                    | QueryStepField::EdgeSiteClasses
                    | QueryStepField::StateEventClasses
                    | QueryStepField::StateEventSubjects
                    | QueryStepField::StateEventReadCauses
                    | QueryStepField::FlowRelations
                    | QueryStepField::FlowCertainties
                    | QueryStepField::RewriteDomains
                    | QueryStepField::RewriteOutcomes
                    | QueryStepField::ControlRelations
                    | QueryStepField::AssignmentRelations
                    | QueryStepField::BranchRelations
                    | QueryStepField::CppProvenance
                    | QueryStepField::ControlExitPartitions
                    | QueryStepField::FailureUseProvenances
                    | QueryStepField::FailureUseConsumers
                    | QueryStepField::Resolved
                    | QueryStepField::ResolvesTo
                    | QueryStepField::CallProof
                    | QueryStepField::Access
                    | QueryStepField::FindingProof
                    | QueryStepField::ReceiverType
                    | QueryStepField::FormalName
                    | QueryStepField::FormalIndex
                    | QueryStepField::FormalAnnotationType
                    | QueryStepField::RowWhere
                    | QueryStepField::Columns
                    | QueryStepField::ProgramPointId
                    | QueryStepField::CppFactKind,
                )
                | None => {
                    return Err(QueryError::new(
                        child_path(&entry_path, key),
                        "unknown field in query step object",
                    ));
                }
            }
        }
        if row_filter {
            step = QueryStep::Filter(decode_row_predicates(
                object.get("where").ok_or_else(|| {
                    QueryError::new(
                        child_path(&entry_path, "where"),
                        "required field is missing",
                    )
                })?,
                &child_path(&entry_path, "where"),
            )?);
        } else if row_project {
            step = QueryStep::Project(decode_row_projection_columns(
                object.get("columns").ok_or_else(|| {
                    QueryError::new(
                        child_path(&entry_path, "columns"),
                        "required field is missing",
                    )
                })?,
                &child_path(&entry_path, "columns"),
            )?);
        } else if configuration_absence {
            let mut filter_object = object.clone();
            filter_object.remove("op");
            let scope = match filter_object.remove("scope") {
                None => super::ir::ConfigurationAbsenceScope::Document,
                Some(Value::String(scope)) if scope == "document" => {
                    super::ir::ConfigurationAbsenceScope::Document
                }
                Some(Value::String(scope)) if scope == "subtree" => {
                    super::ir::ConfigurationAbsenceScope::Subtree
                }
                _ => {
                    return Err(QueryError::new(
                        child_path(&entry_path, "scope"),
                        "expected document or subtree",
                    ));
                }
            };
            let mut filter = decode_configuration_facts_filter(&filter_object, &entry_path)?;
            filter.absence_scope = scope;
            step = QueryStep::ConfigurationAbsence(Box::new(filter));
        } else if statement_facts {
            let field = QueryStepField::StatementFactKind.json_label();
            let kind_path = child_path(&entry_path, field);
            let label = object
                .get(field)
                .ok_or_else(|| QueryError::new(&kind_path, "required field is missing"))?
                .as_str()
                .ok_or_else(|| QueryError::new(&kind_path, "expected a statement fact label"))?;
            let kind = StatementFactKind::from_label(label).ok_or_else(|| {
                QueryError::new(
                    &kind_path,
                    format!(
                        "unknown statement fact {label:?}; expected one of: {}",
                        StatementFactKind::ALL
                            .iter()
                            .map(|kind| kind.label())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })?;
            step = QueryStep::StatementFacts(kind);
        } else if cpp_facts {
            let field = QueryStepField::CppFactKind.json_label();
            let path = child_path(&entry_path, field);
            let kind = object
                .get(field)
                .and_then(Value::as_str)
                .and_then(CppClassFactKind::from_label)
                .ok_or_else(|| {
                    QueryError::new(
                        path,
                        format!(
                            "{field} must be one of {}",
                            CppClassFactKind::ALL
                                .iter()
                                .map(|kind| kind.label())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    )
                })?;
            step = QueryStep::CppFacts(kind);
        } else if resolved_call {
            let resolves_to = decode_call_identity(object, &entry_path, "resolves_to", true)?
                .expect("required call identity decoded");
            let proof_path = child_path(&entry_path, "call_proof");
            let proof = match object.get("call_proof").and_then(Value::as_str) {
                Some("exact") => ResolvedCallProof::Exact,
                Some("declared") => ResolvedCallProof::Declared,
                Some(_) => {
                    return Err(QueryError::new(
                        proof_path,
                        "call_proof must be exact or declared",
                    ));
                }
                None => return Err(QueryError::new(proof_path, "required field is missing")),
            };
            let receiver_type = decode_receiver_type(object, &entry_path)?;
            step = QueryStep::ResolvedCall(ResolvedCallFilter {
                resolves_to,
                proof,
                receiver_type,
            });
        } else if resolved_value {
            let resolves_to = decode_call_identity(object, &entry_path, "resolves_to", true)?
                .expect("required value identity decoded");
            let proof_path = child_path(&entry_path, "call_proof");
            let proof = match object.get("call_proof").and_then(Value::as_str) {
                Some("exact") => ResolvedCallProof::Exact,
                Some(_) => {
                    return Err(QueryError::new(
                        proof_path,
                        "resolved_value proof must be exact",
                    ));
                }
                None => return Err(QueryError::new(proof_path, "required field is missing")),
            };
            let access = object
                .get("access")
                .map(|value| {
                    value
                        .as_str()
                        .and_then(ResolvedValueAccess::from_label)
                        .ok_or_else(|| {
                            QueryError::new(
                                child_path(&entry_path, "access"),
                                "access must be read, write, or any",
                            )
                        })
                })
                .transpose()?;
            step = QueryStep::ResolvedValue(ResolvedValueFilter {
                resolves_to,
                proof,
                access,
            });
        } else if call_argument || sibling_argument {
            let selector_count = ["formal_name", "formal_index", "formal_annotation_type"]
                .into_iter()
                .filter(|field| object.contains_key(*field))
                .count();
            if selector_count != 1 {
                return Err(QueryError::new(
                    &entry_path,
                    "call_argument requires exactly one of formal_name, formal_index or formal_annotation_type",
                ));
            }
            let selector = if let Some(value) = object.get("formal_annotation_type") {
                let path = child_path(&entry_path, "formal_annotation_type");
                let name = value
                    .as_str()
                    .filter(|name| {
                        !name.is_empty() && name.len() <= MAX_DECORATOR_BINDING_FILTER_LENGTH
                    })
                    .ok_or_else(|| {
                        QueryError::new(
                            path,
                            format!(
                                "expected a qualified name between 1 and {MAX_DECORATOR_BINDING_FILTER_LENGTH} bytes"
                            ),
                        )
                    })?;
                CallArgumentSelector::FormalAnnotationType(name.to_owned())
            } else if let Some(value) = object.get("formal_name") {
                let path = child_path(&entry_path, "formal_name");
                let shape = QueryStepField::FormalName.value_shape();
                let name = value
                    .as_str()
                    .filter(|name| shape.accepts_string(name))
                    .ok_or_else(|| {
                        let (minimum, maximum) = shape
                            .string_length_bounds()
                            .expect("formal-name shape has string bounds");
                        QueryError::new(
                            path,
                            format!("expected a string between {minimum} and {maximum} bytes"),
                        )
                    })?;
                CallArgumentSelector::FormalName(name.to_owned())
            } else {
                let path = child_path(&entry_path, "formal_index");
                let index = object["formal_index"]
                    .as_u64()
                    .and_then(|raw| usize::try_from(raw).ok())
                    .ok_or_else(|| QueryError::new(path, "expected a non-negative integer"))?;
                CallArgumentSelector::FormalIndex(index)
            };
            step = if sibling_argument {
                if matches!(selector, CallArgumentSelector::FormalAnnotationType(_)) {
                    return Err(QueryError::new(
                        &entry_path,
                        "sibling_argument requires a formal name or index",
                    ));
                }
                let predicates = decode_row_predicates(
                    object.get("where").ok_or_else(|| {
                        QueryError::new(&entry_path, "sibling_argument requires where")
                    })?,
                    &child_path(&entry_path, "where"),
                )?;
                for (index, predicate) in predicates.iter().enumerate() {
                    let suffix = if predicate.field != "site.value" {
                        Some("field")
                    } else if predicate.op != QueryRowPredicateOp::Eq {
                        Some("op")
                    } else if !matches!(&predicate.operand, QueryRowPredicateOperand::Literal(_)) {
                        Some("value")
                    } else {
                        None
                    };
                    if let Some(suffix) = suffix {
                        let path = child_path(
                            &index_path(&child_path(&entry_path, "where"), index),
                            suffix,
                        );
                        return Err(QueryError::new(
                            path,
                            "sibling_argument requires site.value equality to a literal",
                        ));
                    }
                }
                QueryStep::SiblingArgument {
                    selector,
                    predicates,
                }
            } else {
                QueryStep::CallArgument(selector)
            };
        } else if occurrence {
            let filter = decode_occurrence_filter(object, &entry_path)?;
            step = match step {
                QueryStep::OccurrencesOf(_) => QueryStep::OccurrencesOf(filter),
                QueryStep::OccurrencesIn(_) => QueryStep::OccurrencesIn(filter),
                _ => unreachable!("occurrence step filtered above"),
            };
        } else if binding {
            step = QueryStep::BindingsIn(decode_binding_filter(object, &entry_path)?);
        } else if decorator_binding {
            step =
                QueryStep::DecoratorBindings(decode_decorator_binding_filter(object, &entry_path)?);
        } else if candidate {
            step = QueryStep::CandidatesOf(decode_candidate_filter(object, &entry_path)?);
        } else if declaration_state {
            step = QueryStep::DeclarationStateOf(decode_declaration_state_filter(
                object,
                &entry_path,
            )?);
        } else if segments {
            let resolved = match object.get("resolved") {
                Some(value) => {
                    if value.as_bool() != Some(true) {
                        return Err(QueryError::new(
                            child_path(&entry_path, "resolved"),
                            "resolved must be true when present",
                        ));
                    }
                    true
                }
                None => false,
            };
            step = QueryStep::SegmentsOf(SegmentsOfOptions { resolved });
        } else if absent_member {
            let field = QueryStepField::FindingProof.label();
            let proof = match object.get(field) {
                Some(value) => value
                    .as_str()
                    .and_then(AbsentMemberProofFilter::from_label)
                    .ok_or_else(|| {
                        QueryError::new(
                            child_path(&entry_path, field),
                            format!(
                                "{field} must be one of {}",
                                AbsentMemberProofFilter::ALL
                                    .map(|proof| proof.label())
                                    .join(", ")
                            ),
                        )
                    })?,
                None => AbsentMemberProofFilter::default(),
            };
            step = QueryStep::AbsentMember(proof);
        } else if binding_of {
            let include_shadowed = match object.get("include_shadowed") {
                Some(value) => {
                    if value.as_bool() != Some(true) {
                        return Err(QueryError::new(
                            child_path(&entry_path, "include_shadowed"),
                            "include_shadowed must be true when present",
                        ));
                    }
                    true
                }
                None => false,
            };
            step = QueryStep::BindingOf(BindingOfOptions { include_shadowed });
        } else if state_event {
            step = QueryStep::StateEventsOf(decode_state_event_filter(object, &entry_path)?);
        } else if flow_relation {
            step = QueryStep::FlowRelationsOf(decode_flow_relation_filter(object, &entry_path)?);
        } else if branch_relation {
            step = QueryStep::BranchRelations(decode_branch_relation_filter(object, &entry_path)?);
        } else if cpp_provenance {
            step = QueryStep::CppProvenance(decode_cpp_provenance_filter(object, &entry_path)?);
        } else if control_relation {
            step =
                QueryStep::ControlRelations(decode_control_relation_filter(object, &entry_path)?);
        } else if assignment_relation {
            step = QueryStep::AssignmentRelations(decode_assignment_relation_filter(
                object,
                &entry_path,
            )?);
        } else if rewrite_path {
            step = QueryStep::RewritePathsOf(decode_rewrite_path_filter(object, &entry_path)?);
        } else if failure_use {
            step = QueryStep::ResultContractFailureUses(decode_result_contract_failure_use_filter(
                object,
                &entry_path,
            )?);
        } else if edge {
            let filter = decode_edge_filter(object, &entry_path)?;
            step = match step {
                QueryStep::EdgesOf(_) => QueryStep::EdgesOf(filter),
                QueryStep::EdgesFrom(_) => QueryStep::EdgesFrom(filter),
                _ => unreachable!("edge step filtered above"),
            };
        } else if witness {
            let decode_bound = |field: &str| -> Result<Option<usize>, QueryError> {
                object
                    .get(field)
                    .map(|value| {
                        let path = child_path(&entry_path, field);
                        value
                            .as_u64()
                            .and_then(|raw| usize::try_from(raw).ok())
                            .ok_or_else(|| QueryError::new(path, "expected a non-negative integer"))
                    })
                    .transpose()
            };
            step = QueryStep::Witness(WitnessTraversal {
                max_steps: decode_bound("max_steps")?,
                max_bytes: decode_bound("max_bytes")?,
            });
        } else if hierarchy {
            let depth = object.get("depth");
            let transitive = object.get("transitive");
            if depth.is_some() && transitive.is_some() {
                return Err(QueryError::new(
                    child_path(&entry_path, "transitive"),
                    "depth and transitive are mutually exclusive",
                ));
            }
            let traversal = if let Some(value) = depth {
                let raw = value.as_u64().ok_or_else(|| {
                    QueryError::new(
                        child_path(&entry_path, "depth"),
                        "expected a positive integer",
                    )
                })?;
                let depth = usize::try_from(raw)
                    .ok()
                    .and_then(NonZeroUsize::new)
                    .ok_or_else(|| {
                        QueryError::new(
                            child_path(&entry_path, "depth"),
                            "depth must be a positive platform-sized integer",
                        )
                    })?;
                HierarchyTraversal::Depth(depth)
            } else if let Some(value) = transitive {
                if value.as_bool() != Some(true) {
                    return Err(QueryError::new(
                        child_path(&entry_path, "transitive"),
                        "transitive must be true when present",
                    ));
                }
                HierarchyTraversal::Transitive
            } else {
                HierarchyTraversal::Direct
            };
            step = match step {
                QueryStep::Supertypes(_) => QueryStep::Supertypes(traversal),
                QueryStep::Subtypes(_) => QueryStep::Subtypes(traversal),
                _ => unreachable!("hierarchy step filtered above"),
            };
        } else if reference {
            if !matches!(step, QueryStep::ReferencesOf(_)) && object.contains_key("enclosing") {
                return Err(QueryError::new(
                    child_path(&entry_path, "enclosing"),
                    "enclosing is only supported on references_of, edges_of, and edges_from",
                ));
            }
            let reference_kinds = match object.get("reference_kinds") {
                Some(value) => {
                    let values = value.as_array().ok_or_else(|| {
                        QueryError::new(
                            child_path(&entry_path, "reference_kinds"),
                            "expected an array of reference-kind strings",
                        )
                    })?;
                    if values.is_empty() {
                        return Err(QueryError::new(
                            child_path(&entry_path, "reference_kinds"),
                            "reference_kinds must not be empty",
                        ));
                    }
                    let mut kinds = Vec::with_capacity(values.len());
                    for (kind_index, value) in values.iter().enumerate() {
                        let path =
                            index_path(&child_path(&entry_path, "reference_kinds"), kind_index);
                        let label = value.as_str().ok_or_else(|| {
                            QueryError::new(&path, "expected a reference-kind string")
                        })?;
                        let kind = reference_kind_from_label(label).ok_or_else(|| {
                            QueryError::new(&path, format!("unknown reference kind {label:?}"))
                        })?;
                        if !kinds.contains(&kind) {
                            kinds.push(kind);
                        }
                    }
                    kinds
                }
                None => Vec::new(),
            };
            let proof = object
                .get("proof")
                .map(|value| {
                    let path = child_path(&entry_path, "proof");
                    let label = value
                        .as_str()
                        .ok_or_else(|| QueryError::new(&path, "expected proven or unproven"))?;
                    usage_proof_from_label(label)
                        .ok_or_else(|| QueryError::new(&path, "expected proven or unproven"))
                })
                .transpose()?;
            let surface = object
                .get("surface")
                .map(|value| {
                    let path = child_path(&entry_path, "surface");
                    let label = value.as_str().ok_or_else(|| {
                        QueryError::new(&path, "expected external_usages or lsp_references")
                    })?;
                    usage_surface_from_label(label).ok_or_else(|| {
                        QueryError::new(&path, "expected external_usages or lsp_references")
                    })
                })
                .transpose()?
                .unwrap_or_default();
            let filter = ReferenceTraversalFilter {
                reference_kinds,
                enclosing: if matches!(step, QueryStep::ReferencesOf(_)) {
                    object
                        .get("enclosing")
                        .map(|value| {
                            decode_enclosing_pattern(value, &child_path(&entry_path, "enclosing"))
                                .map(Box::new)
                        })
                        .transpose()?
                } else {
                    None
                },
                proof,
                surface,
            };
            step = match step {
                QueryStep::ReferencesOf(_) => QueryStep::ReferencesOf(filter),
                QueryStep::UsedBy(_) => QueryStep::UsedBy(filter),
                QueryStep::Uses(_) => QueryStep::Uses(filter),
                _ => unreachable!("reference step filtered above"),
            };
        } else if call {
            let depth = object
                .get("depth")
                .map(|value| {
                    let path = child_path(&entry_path, "depth");
                    value
                        .as_u64()
                        .and_then(|raw| usize::try_from(raw).ok())
                        .and_then(NonZeroUsize::new)
                        .ok_or_else(|| QueryError::new(path, "expected a positive integer"))
                })
                .transpose()?
                .unwrap_or(NonZeroUsize::MIN);
            let proof = decode_optional_proof(object.get("proof"), &entry_path)?;
            let completeness = object
                .get("completeness")
                .map(|value| {
                    let path = child_path(&entry_path, "completeness");
                    let label = value.as_str().ok_or_else(|| {
                        QueryError::new(&path, "expected exhaustive or proven_subset")
                    })?;
                    call_traversal_completeness_from_label(label).ok_or_else(|| {
                        QueryError::new(path, "expected exhaustive or proven_subset")
                    })
                })
                .transpose()?
                .unwrap_or_default();
            if matches!(
                completeness,
                super::schema::CallTraversalCompleteness::ProvenSubset
            ) {
                if !matches!(step, QueryStep::Callers(_)) {
                    return Err(QueryError::new(
                        child_path(&entry_path, "completeness"),
                        "proven_subset is currently supported only for callers",
                    ));
                }
                if proof != Some(brokk_bifrost_core::analyzer::usages::model::UsageProof::Proven) {
                    return Err(QueryError::new(
                        child_path(&entry_path, "completeness"),
                        "proven_subset requires proof to be proven",
                    ));
                }
            }
            let filter = CallTraversalFilter {
                depth,
                proof,
                completeness,
            };
            step = match step {
                QueryStep::Callers(_) => QueryStep::Callers(filter),
                QueryStep::Callees(_) => QueryStep::Callees(filter),
                _ => unreachable!("call step filtered above"),
            };
        } else if call_site {
            let filter = CallSiteTraversalFilter {
                proof: decode_optional_proof(object.get("proof"), &entry_path)?,
            };
            step = match step {
                QueryStep::CallSitesTo(_) => QueryStep::CallSitesTo(filter),
                QueryStep::CallSitesFrom(_) => QueryStep::CallSitesFrom(filter),
                _ => unreachable!("call-site step filtered above"),
            };
        } else if call_input {
            let selector_count = ["receiver", "parameter_index", "parameter_name"]
                .into_iter()
                .filter(|field| object.contains_key(*field))
                .count();
            if selector_count != 1 {
                return Err(QueryError::new(
                    &entry_path,
                    "call_input requires exactly one of receiver, parameter_index, or parameter_name",
                ));
            }
            let selector = if let Some(value) = object.get("receiver") {
                if value.as_bool() != Some(true) {
                    return Err(QueryError::new(
                        child_path(&entry_path, "receiver"),
                        "receiver must be true when present",
                    ));
                }
                CallInputSelector::Receiver
            } else if let Some(value) = object.get("parameter_index") {
                let path = child_path(&entry_path, "parameter_index");
                let index = value
                    .as_u64()
                    .and_then(|raw| usize::try_from(raw).ok())
                    .ok_or_else(|| QueryError::new(path, "expected a non-negative integer"))?;
                CallInputSelector::ParameterIndex(index)
            } else {
                let path = child_path(&entry_path, "parameter_name");
                let shape = QueryStepField::ParameterName.value_shape();
                let name = object["parameter_name"]
                    .as_str()
                    .filter(|name| shape.accepts_string(name))
                    .ok_or_else(|| {
                        let (minimum, maximum) = shape
                            .string_length_bounds()
                            .expect("parameter-name shape has string bounds");
                        QueryError::new(
                            path,
                            format!("expected a string between {minimum} and {maximum} bytes"),
                        )
                    })?;
                CallInputSelector::ParameterName(name.to_owned())
            };
            step = QueryStep::CallInput(selector);
        } else if jsx_attribute_value {
            let identity = object
                .get("identity")
                .map(|value| {
                    let path = child_path(&entry_path, "identity");
                    let label = value.as_str().ok_or_else(|| {
                        QueryError::new(&path, "expected intrinsic, component, or unknown")
                    })?;
                    jsx_element_identity_from_label(label).ok_or_else(|| {
                        QueryError::new(&path, "expected intrinsic, component, or unknown")
                    })
                })
                .transpose()?;
            let decode_name = |field: &str| {
                object
                    .get(field)
                    .map(|value| {
                        value.as_str().map(str::to_owned).ok_or_else(|| {
                            QueryError::new(child_path(&entry_path, field), "expected a string")
                        })
                    })
                    .transpose()
            };
            step = QueryStep::JsxAttributeValue(JsxAttributeValueTraversal {
                identity,
                element_name: decode_name("element_name")?,
                property_name: decode_name("property_name")?,
            });
        } else if field_write_value {
            let decode_identity = |field: &str| {
                object
                    .get(field)
                    .map(|value| {
                        value
                            .as_str()
                            .filter(|value| !value.is_empty())
                            .map(str::to_owned)
                            .ok_or_else(|| {
                                QueryError::new(
                                    child_path(&entry_path, field),
                                    "expected a non-empty exact identity string",
                                )
                            })
                    })
                    .transpose()
            };
            step = QueryStep::FieldWriteValue(FieldWriteValueTraversal {
                receiver_identity_id: decode_identity("receiver_identity_id")?,
                member_target_id: decode_identity("member_target_id")?,
            });
        } else if keyed_read_value {
            let required_string = |field: &str| -> Result<String, QueryError> {
                let path = child_path(&entry_path, field);
                object
                    .get(field)
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        QueryError::new(path, "required field must be a non-empty string")
                    })
            };
            let runtime = required_string("runtime")?;
            let global = required_string("global")?;
            let container = required_string("container")?;
            // The reviewed vocabulary table is the whole accepted set, so an
            // unmodeled triple is a query error rather than an empty result.
            let Some(root) = crate::query::schema::RuntimeKeyedReadRoot::for_labels(
                &runtime, &global, &container,
            ) else {
                let (field, accepted) =
                    if !crate::query::schema::RuntimeKeyedReadRoot::family_labels()
                        .contains(&runtime.as_str())
                    {
                        (
                            "runtime",
                            crate::query::schema::RuntimeKeyedReadRoot::family_labels(),
                        )
                    } else if !crate::query::schema::RuntimeKeyedReadRoot::global_labels(&runtime)
                        .contains(&global.as_str())
                    {
                        (
                            "global",
                            crate::query::schema::RuntimeKeyedReadRoot::global_labels(&runtime),
                        )
                    } else {
                        (
                            "container",
                            crate::query::schema::RuntimeKeyedReadRoot::container_labels(
                                &runtime, &global,
                            ),
                        )
                    };
                return Err(QueryError::new(
                    child_path(&entry_path, field),
                    format!("{field} must be one of {}", accepted.join(", ")),
                ));
            };
            let property = object
                .get("property")
                .map(|value| {
                    let path = child_path(&entry_path, "property");
                    value
                        .as_str()
                        .filter(|value| value.len() <= MAX_BINDING_NAME_LENGTH)
                        .map(str::to_owned)
                        .ok_or_else(|| QueryError::new(path, "property must be a bounded string"))
                })
                .transpose()?;
            let index = object
                .get("index")
                .map(|value| {
                    let path = child_path(&entry_path, "index");
                    value.as_u64().map(u128::from).ok_or_else(|| {
                        QueryError::new(path, "index must be a non-negative integer")
                    })
                })
                .transpose()?;
            let key_kind = object
                .get("key_kind")
                .map(|value| {
                    let path = child_path(&entry_path, "key_kind");
                    value
                        .as_str()
                        .and_then(crate::query::schema::RuntimeKeyKind::from_label)
                        .ok_or_else(|| {
                            QueryError::new(
                                path,
                                "key_kind must be static-property or static-index",
                            )
                        })
                })
                .transpose()?;
            let decode_bound = |field: &str| -> Result<Option<u128>, QueryError> {
                object
                    .get(field)
                    .map(|value| {
                        let path = child_path(&entry_path, field);
                        value.as_u64().map(u128::from).ok_or_else(|| {
                            QueryError::new(path, "index bound must be a non-negative integer")
                        })
                    })
                    .transpose()
            };
            let index_min = decode_bound("index_min")?;
            let index_max = decode_bound("index_max")?;
            if key_kind.is_some() && (property.is_some() || index.is_some()) {
                return Err(QueryError::new(
                    &entry_path,
                    "keyed_read_value accepts either one exact property/index or key_kind, not both",
                ));
            }
            if property.is_some() == index.is_some() && key_kind.is_none() {
                return Err(QueryError::new(
                    &entry_path,
                    "keyed_read_value requires exactly one of property or index",
                ));
            }
            if key_kind.is_none() && (index_min.is_some() || index_max.is_some()) {
                return Err(QueryError::new(
                    &entry_path,
                    "index bounds require key_kind static-index",
                ));
            }
            let key = if let Some(key_kind) = key_kind {
                if (index_min.is_some() || index_max.is_some())
                    && key_kind != crate::query::schema::RuntimeKeyKind::StaticIndex
                {
                    return Err(QueryError::new(
                        child_path(&entry_path, "key_kind"),
                        "index bounds require key_kind static-index",
                    ));
                }
                if index_min.is_some_and(|min| index_max.is_some_and(|max| min > max)) {
                    return Err(QueryError::new(
                        child_path(&entry_path, "index_min"),
                        "index_min must not exceed index_max",
                    ));
                }
                Some(match key_kind {
                    crate::query::schema::RuntimeKeyKind::StaticProperty => {
                        KeyedReadKeySelector::StaticProperty
                    }
                    crate::query::schema::RuntimeKeyKind::StaticIndex => {
                        KeyedReadKeySelector::StaticIndexRange {
                            min: index_min,
                            max: index_max,
                        }
                    }
                })
            } else if let Some(property) = property {
                Some(KeyedReadKeySelector::ExactProperty(property))
            } else {
                index.map(KeyedReadKeySelector::ExactIndex)
            };
            let offending_index_field = match key.as_ref() {
                Some(KeyedReadKeySelector::ExactIndex(index))
                    if *index > u128::from(u32::MAX - 1) =>
                {
                    Some("index")
                }
                Some(KeyedReadKeySelector::StaticIndexRange { min, max }) => {
                    if min.is_some_and(|min| min > u128::from(u32::MAX - 1)) {
                        Some("index_min")
                    } else if max.is_some_and(|max| max > u128::from(u32::MAX - 1)) {
                        Some("index_max")
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(field) = offending_index_field
                && container == "argv"
            {
                return Err(QueryError::new(
                    child_path(&entry_path, field),
                    "argv index must be at most 4294967294",
                ));
            }
            let key = key.expect("one exact or family key selector was validated above");
            let selector_is_property = matches!(
                key,
                KeyedReadKeySelector::ExactProperty(_) | KeyedReadKeySelector::StaticProperty
            );
            if (root.key_kind == crate::query::schema::RuntimeKeyKind::StaticProperty)
                != selector_is_property
            {
                return Err(QueryError::new(
                    child_path(&entry_path, "container"),
                    format!("{container} requires a {} selector", root.key_kind.label()),
                ));
            }
            let pristine_input = match object.get("source_origin") {
                None => false,
                Some(value) if value.as_str() == Some("pristine_input") => true,
                Some(_) => {
                    return Err(QueryError::new(
                        child_path(&entry_path, "source_origin"),
                        "source_origin must be pristine_input",
                    ));
                }
            };
            step = QueryStep::KeyedReadValue(KeyedReadValueTraversal {
                runtime,
                global,
                container,
                key: Some(key),
                pristine_input,
            });
        } else if identical_captures {
            let read_capture = |field: &str| -> Result<String, QueryError> {
                let field_path = child_path(&entry_path, field);
                let shape = QueryStepField::Capture.value_shape();
                object
                    .get(field)
                    .ok_or_else(|| QueryError::new(&field_path, "required field is missing"))?
                    .as_str()
                    .filter(|name| shape.accepts_string(name))
                    .map(str::to_owned)
                    .ok_or_else(|| QueryError::new(field_path, "expected a valid capture name"))
            };
            step = QueryStep::IdenticalCaptures {
                left: read_capture("left")?,
                right: read_capture("right")?,
            };
        } else if capture_anchor {
            let path = child_path(&entry_path, "capture");
            let shape = QueryStepField::Capture.value_shape();
            let capture = object
                .get("capture")
                .ok_or_else(|| QueryError::new(&path, "required field is missing"))?
                .as_str()
                .filter(|name| shape.accepts_string(name))
                .map(str::to_owned)
                .ok_or_else(|| {
                    let (minimum, maximum) = shape
                        .string_length_bounds()
                        .expect("capture-name shape has string bounds");
                    QueryError::new(
                        path,
                        format!("expected a string between {minimum} and {maximum} bytes"),
                    )
                })?;
            step = QueryStep::CaptureAnchor(capture);
        } else if receiver {
            let capture = object
                .get("capture")
                .map(|value| {
                    let path = child_path(&entry_path, "capture");
                    let shape = QueryStepField::Capture.value_shape();
                    value
                        .as_str()
                        .filter(|name| shape.accepts_string(name))
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            let (minimum, maximum) = shape
                                .string_length_bounds()
                                .expect("capture-name shape has string bounds");
                            QueryError::new(
                                path,
                                format!("expected a string between {minimum} and {maximum} bytes"),
                            )
                        })
                })
                .transpose()?;
            let member_form = decode_environment_axis(
                object,
                &entry_path,
                "member_form",
                "member form",
                |label| {
                    MEMBER_FORM_LABELS
                        .iter()
                        .copied()
                        .find(|known| *known == label)
                },
            )?;
            let trivial_property = object
                .get("trivial_property")
                .map(|value| {
                    value.as_bool().ok_or_else(|| {
                        QueryError::new(
                            child_path(&entry_path, "trivial_property"),
                            "expected a boolean",
                        )
                    })
                })
                .transpose()?;
            let filter = ReceiverTraversalFilter {
                capture,
                member_form,
                trivial_property,
            };
            step = match step {
                QueryStep::ReceiverTargets(_) => QueryStep::ReceiverTargets(filter),
                QueryStep::PointsTo(_) => QueryStep::PointsTo(filter),
                QueryStep::MemberTargets(_) => QueryStep::MemberTargets(filter),
                _ => unreachable!("receiver step filtered above"),
            };
        }
        steps.push(step);
    }
    Ok(steps)
}

fn decode_optional_proof(
    value: Option<&Value>,
    path: &str,
) -> Result<Option<brokk_bifrost_core::analyzer::usages::model::UsageProof>, QueryError> {
    value
        .map(|value| {
            let path = child_path(path, "proof");
            let label = value
                .as_str()
                .ok_or_else(|| QueryError::new(&path, "expected proven or unproven"))?;
            usage_proof_from_label(label)
                .ok_or_else(|| QueryError::new(path, "expected proven or unproven"))
        })
        .transpose()
}

fn decode_result_detail(value: &Value, path: &str) -> Result<CodeQueryResultDetail, QueryError> {
    let label = value
        .as_str()
        .ok_or_else(|| QueryError::new(path, "expected \"compact\" or \"full\""))?;
    CodeQueryResultDetail::from_label(label).ok_or_else(|| {
        QueryError::new(
            path,
            format!("unknown result detail {label:?}; expected \"compact\" or \"full\""),
        )
    })
}

fn decode_execution_mode(value: &Value, path: &str) -> Result<CodeQueryExecutionMode, QueryError> {
    let label = value.as_str().ok_or_else(|| {
        QueryError::new(path, "expected \"results\", \"explain\", or \"profile\"")
    })?;
    CodeQueryExecutionMode::from_label(label).ok_or_else(|| {
        QueryError::new(
            path,
            format!(
                "unknown execution mode {label:?}; expected \"results\", \"explain\", or \"profile\""
            ),
        )
    })
}

fn reject_too_long(text: &str, path: &str, max_len: usize, label: &str) -> Result<(), QueryError> {
    if text.len() <= max_len {
        return Ok(());
    }
    Err(QueryError::new(
        path,
        format!("{label} must be at most {max_len} bytes"),
    ))
}

#[derive(Default)]
struct PatternFields<'a> {
    kind: Option<&'a Value>,
    not_kind: Option<&'a Value>,
    name: Option<&'a Value>,
    is_async: Option<&'a Value>,
    unsafe_context: Option<&'a Value>,
    modifier: Option<&'a Value>,
    type_kind: Option<&'a Value>,
    string_value: Option<&'a Value>,
    language_rule: Option<&'a Value>,
    body_state: Option<&'a Value>,
    body_owner: Option<&'a Value>,
    text: Option<&'a Value>,
    comment_block_text: Option<&'a Value>,
    boolean_value: Option<&'a Value>,
    parenthesized: Option<&'a Value>,
    integer_value: Option<&'a Value>,
    duplicate_key: Option<&'a Value>,
    integer_has_any_bits: Option<&'a Value>,
    integer_has_all_bits: Option<&'a Value>,
    integer_has_no_bits: Option<&'a Value>,
    assignment_target_kind: Option<&'a Value>,
    assignment_value_kind: Option<&'a Value>,
    assignment_target_unstarred_count: Option<&'a Value>,
    assignment_value_unstarred_count: Option<&'a Value>,
    assignment_target_starred: Option<&'a Value>,
    assignment_value_starred: Option<&'a Value>,
    assignment_unstarred_count_mismatch: Option<&'a Value>,
    index: Option<&'a Value>,
    arity: Option<&'a Value>,
    count: Option<&'a Value>,
    visibility: Option<&'a Value>,
    parameter_type: Option<&'a Value>,
    capture: Option<&'a Value>,
    has: Option<&'a Value>,
    each: Option<&'a Value>,
    argument_mode: Option<&'a Value>,
    local_value: Option<&'a Value>,
    qualifying_type: Option<&'a Value>,
    not_has: Option<&'a Value>,
    not: Option<&'a Value>,
    all: Option<&'a Value>,
    any: Option<&'a Value>,
    roles: Vec<(Role, &'a Value)>,
}

fn collect_pattern_fields<'a>(
    object: &'a Map<String, Value>,
    path: &str,
) -> Result<PatternFields<'a>, QueryError> {
    let mut fields = PatternFields::default();
    for (key, value) in object {
        if let Some(field) = PatternField::from_label(key) {
            match field {
                PatternField::Kind => fields.kind = Some(value),
                PatternField::NotKind => fields.not_kind = Some(value),
                PatternField::Name => fields.name = Some(value),
                PatternField::Async => fields.is_async = Some(value),
                PatternField::UnsafeContext => fields.unsafe_context = Some(value),
                PatternField::Modifier => fields.modifier = Some(value),
                PatternField::TypeKind => fields.type_kind = Some(value),
                PatternField::StringValue => fields.string_value = Some(value),
                PatternField::LanguageRule => fields.language_rule = Some(value),
                PatternField::BodyState => fields.body_state = Some(value),
                PatternField::BodyOwner => fields.body_owner = Some(value),
                PatternField::Text => fields.text = Some(value),
                PatternField::CommentBlockText => fields.comment_block_text = Some(value),
                PatternField::BooleanValue => fields.boolean_value = Some(value),
                PatternField::Parenthesized => fields.parenthesized = Some(value),
                PatternField::IntegerValue => fields.integer_value = Some(value),
                PatternField::DuplicateKey => fields.duplicate_key = Some(value),
                PatternField::IntegerHasAnyBits => fields.integer_has_any_bits = Some(value),
                PatternField::IntegerHasAllBits => fields.integer_has_all_bits = Some(value),
                PatternField::IntegerHasNoBits => fields.integer_has_no_bits = Some(value),
                PatternField::AssignmentTargetKind => fields.assignment_target_kind = Some(value),
                PatternField::AssignmentValueKind => fields.assignment_value_kind = Some(value),
                PatternField::AssignmentTargetUnstarredCount => {
                    fields.assignment_target_unstarred_count = Some(value)
                }
                PatternField::AssignmentValueUnstarredCount => {
                    fields.assignment_value_unstarred_count = Some(value)
                }
                PatternField::AssignmentTargetStarred => {
                    fields.assignment_target_starred = Some(value)
                }
                PatternField::AssignmentValueStarred => {
                    fields.assignment_value_starred = Some(value)
                }
                PatternField::AssignmentUnstarredCountMismatch => {
                    fields.assignment_unstarred_count_mismatch = Some(value)
                }
                PatternField::Index => fields.index = Some(value),
                PatternField::Arity => fields.arity = Some(value),
                PatternField::Count => fields.count = Some(value),
                PatternField::Visibility => fields.visibility = Some(value),
                PatternField::ParameterType => fields.parameter_type = Some(value),
                PatternField::Capture => fields.capture = Some(value),
                PatternField::Has => fields.has = Some(value),
                PatternField::Each => fields.each = Some(value),
                PatternField::ArgumentMode => fields.argument_mode = Some(value),
                PatternField::QualifyingType => fields.qualifying_type = Some(value),
                PatternField::LocalValue => fields.local_value = Some(value),
                PatternField::NotHas => fields.not_has = Some(value),
                PatternField::Not => fields.not = Some(value),
                PatternField::All => fields.all = Some(value),
                PatternField::Any => fields.any = Some(value),
            }
        } else if let Some(role) = Role::from_label(key) {
            fields.roles.push((role, value));
        } else {
            return Err(QueryError::new(
                child_path(path, key),
                "unknown field in pattern object",
            ));
        }
    }
    Ok(fields)
}

fn decode_instantiated_type(
    value: &Value,
    path: &str,
    budget: &mut QueryBudget,
    depth: usize,
) -> Result<super::ir::InstantiatedType, QueryError> {
    use super::schema::InstantiatedTypeField;
    if depth > MAX_PATTERN_DEPTH || budget.pattern_nodes >= MAX_PATTERN_NODES {
        return Err(QueryError::new(
            path,
            "instantiated-type nesting or node budget exceeded",
        ));
    }
    budget.pattern_nodes += 1;
    let object = as_object(value, path)?;
    for key in object.keys() {
        if InstantiatedTypeField::from_label(key).is_none() {
            return Err(QueryError::new(
                child_path(path, key),
                "unknown instantiated-type field",
            ));
        }
    }
    let identity =
        decode_call_identity(object, path, InstantiatedTypeField::Identity.label(), true)?
            .expect("required identity");
    if matches!(
        &identity,
        CallIdentity::Qualified {
            resolved: Some(super::ir::ResolvedCallIdentity {
                kind: super::ir::ResolvedCallIdentityKind::PossibleSemanticModel,
                ..
            }),
            ..
        }
    ) {
        return Err(QueryError::new(
            child_path(path, "identity"),
            "a type identity must be canonical, not a possible callable family",
        ));
    }
    let arguments = match object.get(InstantiatedTypeField::Arguments.label()) {
        None => Vec::new(),
        Some(value) => value
            .as_array()
            .ok_or_else(|| QueryError::new(child_path(path, "arguments"), "expected an array"))?
            .iter()
            .enumerate()
            .map(|(index, value)| {
                decode_instantiated_type(
                    value,
                    &index_path(&child_path(path, "arguments"), index),
                    budget,
                    depth + 1,
                )
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    let mut resolved_identities = Vec::new();
    if let Some(value) = object.get(InstantiatedTypeField::ResolvedIdentities.label()) {
        let values = value.as_array().ok_or_else(|| {
            QueryError::new(child_path(path, "resolved_identities"), "expected an array")
        })?;
        if values.len() > MAX_PATTERN_NODES {
            return Err(QueryError::new(path, "too many resolved type identities"));
        }
        for (index, value) in values.iter().enumerate() {
            let object = Map::from_iter([("identity".to_owned(), value.clone())]);
            match decode_call_identity(
                &object,
                &index_path(&child_path(path, "resolved_identities"), index),
                "identity",
                true,
            )? {
                Some(CallIdentity::Qualified {
                    resolved: Some(identity),
                    ..
                }) if identity.kind
                    != super::ir::ResolvedCallIdentityKind::PossibleSemanticModel =>
                {
                    resolved_identities.push(identity)
                }
                _ => {
                    return Err(QueryError::new(
                        path,
                        "resolved type identity must be a workspace declaration or active semantic-model identity",
                    ));
                }
            }
        }
    }
    Ok(super::ir::InstantiatedType {
        identity,
        arguments,
        resolved_identities,
    })
}

fn decode_pattern(
    value: &Value,
    path: &str,
    budget: &mut QueryBudget,
    depth: usize,
    list_role_child: bool,
) -> Result<Pattern, QueryError> {
    if depth > MAX_PATTERN_DEPTH {
        return Err(QueryError::new(
            path,
            format!("pattern nesting must be at most {MAX_PATTERN_DEPTH} levels"),
        ));
    }
    budget.pattern_nodes += 1;
    if budget.pattern_nodes > MAX_PATTERN_NODES {
        return Err(QueryError::new(
            path,
            format!("query may contain at most {MAX_PATTERN_NODES} pattern nodes"),
        ));
    }
    let object = as_object(value, path)?;
    let fields = collect_pattern_fields(object, path)?;

    let kinds = match fields.kind {
        None => Vec::new(),
        Some(value) => decode_kind_list(value, &child_path(path, "kind"))?,
    };
    let not_kinds = match fields.not_kind {
        None => Vec::new(),
        Some(value) => decode_kind_list(value, &child_path(path, "not_kind"))?,
    };

    let name = fields
        .name
        .map(|value| decode_string_predicate(value, &child_path(path, "name"), true))
        .transpose()?;

    let text = fields
        .text
        .map(|value| decode_string_predicate(value, &child_path(path, "text"), false))
        .transpose()?;

    let comment_block_text = fields
        .comment_block_text
        .map(|value| decode_string_predicate(value, &child_path(path, "comment_block_text"), false))
        .transpose()?;
    if comment_block_text.is_some() && !kinds.contains(&NormalizedKind::Comment) {
        return Err(QueryError::new(
            child_path(path, "comment_block_text"),
            "comment_block_text requires the comment kind",
        ));
    }

    let boolean_value = fields
        .boolean_value
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                QueryError::new(
                    child_path(path, "boolean_value"),
                    "expected a boolean literal",
                )
            })
        })
        .transpose()?;

    let unsafe_context = fields
        .unsafe_context
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                QueryError::new(
                    child_path(path, "unsafe_context"),
                    "expected a boolean literal",
                )
            })
        })
        .transpose()?;
    if unsafe_context.is_some()
        && (kinds.is_empty()
            || kinds
                .iter()
                .any(|kind| !kind.satisfies(NormalizedKind::Call)))
    {
        return Err(QueryError::new(
            child_path(path, "unsafe_context"),
            "unsafe_context is only supported on call patterns",
        ));
    }
    let is_async = fields
        .is_async
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                QueryError::new(child_path(path, "async"), "expected a boolean literal")
            })
        })
        .transpose()?;

    let type_kind = fields
        .type_kind
        .map(|value| {
            let path = child_path(path, "type_kind");
            let label = value
                .as_str()
                .ok_or_else(|| QueryError::new(&path, "expected a type-kind label"))?;
            if !crate::query::schema::DECLARATION_TYPE_KINDS.contains(&label) {
                return Err(QueryError::new(
                    &path,
                    format!("unknown type kind {label:?}"),
                ));
            }
            Ok(label.to_owned())
        })
        .transpose()?;

    let modifier = fields
        .modifier
        .map(|value| {
            let modifier_path = child_path(path, "modifier");
            let label = value
                .as_str()
                .ok_or_else(|| QueryError::new(&modifier_path, "expected a modifier label"))?;
            DeclarationModifier::from_label(label).ok_or_else(|| {
                QueryError::new(
                    &modifier_path,
                    format!(
                        "unknown modifier {label:?}; expected one of: {}",
                        DeclarationModifier::ALL
                            .iter()
                            .map(|modifier| modifier.label())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })
        })
        .transpose()?;

    let string_value = fields
        .string_value
        .map(|value| decode_string_predicate(value, &child_path(path, "string_value"), true))
        .transpose()?;

    let language_rule = fields
        .language_rule
        .map(|value| {
            let rule_path = child_path(path, "language_rule");
            let label = value
                .as_str()
                .ok_or_else(|| QueryError::new(&rule_path, "expected a language rule label"))?;
            LanguageRule::from_label(label).ok_or_else(|| {
                QueryError::new(
                    &rule_path,
                    format!(
                        "unknown language rule {label:?}; expected one of: {}",
                        LanguageRule::all_labels().join(", ")
                    ),
                )
            })
        })
        .transpose()?;

    let body_state = fields
        .body_state
        .map(|value| {
            let body_path = child_path(path, "body_state");
            let label = value
                .as_str()
                .ok_or_else(|| QueryError::new(&body_path, "expected a body-state label"))?;
            BodyState::from_label(label).ok_or_else(|| {
                QueryError::new(
                    &body_path,
                    format!(
                        "unknown body state {label:?}; expected one of: {}",
                        BodyState::ALL
                            .iter()
                            .map(|state| state.label())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })
        })
        .transpose()?;

    let body_owner = fields
        .body_owner
        .map(|value| {
            let owner_path = child_path(path, "body_owner");
            let label = value
                .as_str()
                .ok_or_else(|| QueryError::new(&owner_path, "expected a body-owner label"))?;
            BodyOwner::from_label(label).ok_or_else(|| {
                QueryError::new(
                    &owner_path,
                    format!(
                        "unknown body owner {label:?}; expected one of: {}",
                        BodyOwner::ALL
                            .iter()
                            .map(|owner| owner.label())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })
        })
        .transpose()?;
    if body_owner.is_some() && body_state.is_none() {
        return Err(QueryError::new(
            child_path(path, "body_owner"),
            "body_owner requires body_state",
        ));
    }

    let parenthesized = fields
        .parenthesized
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                QueryError::new(
                    child_path(path, "parenthesized"),
                    "expected a boolean literal",
                )
            })
        })
        .transpose()?;

    let integer_value = fields
        .integer_value
        .map(|value| decode_canonical_integer_decimal(value, &child_path(path, "integer_value")))
        .transpose()?;
    let duplicate_key = fields
        .duplicate_key
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                QueryError::new(
                    child_path(path, "duplicate_key"),
                    "expected a boolean literal",
                )
            })
        })
        .transpose()?;
    let integer_has_any_bits = fields
        .integer_has_any_bits
        .map(|value| decode_permission_bit_mask(value, &child_path(path, "integer_has_any_bits")))
        .transpose()?;
    let integer_has_all_bits = fields
        .integer_has_all_bits
        .map(|value| decode_permission_bit_mask(value, &child_path(path, "integer_has_all_bits")))
        .transpose()?;
    let integer_has_no_bits = fields
        .integer_has_no_bits
        .map(|value| decode_permission_bit_mask(value, &child_path(path, "integer_has_no_bits")))
        .transpose()?;

    let assignment_target_kind = fields
        .assignment_target_kind
        .map(|value| {
            decode_assignment_sequence_kind(value, &child_path(path, "assignment_target_kind"))
        })
        .transpose()?;
    let assignment_value_kind = fields
        .assignment_value_kind
        .map(|value| {
            decode_assignment_sequence_kind(value, &child_path(path, "assignment_value_kind"))
        })
        .transpose()?;
    let assignment_target_unstarred_count = fields
        .assignment_target_unstarred_count
        .map(|value| {
            decode_assignment_sequence_count(
                value,
                &child_path(path, "assignment_target_unstarred_count"),
            )
        })
        .transpose()?;
    let assignment_value_unstarred_count = fields
        .assignment_value_unstarred_count
        .map(|value| {
            decode_assignment_sequence_count(
                value,
                &child_path(path, "assignment_value_unstarred_count"),
            )
        })
        .transpose()?;
    let assignment_target_starred = fields
        .assignment_target_starred
        .map(|value| decode_bool(value, &child_path(path, "assignment_target_starred")))
        .transpose()?;
    let assignment_value_starred = fields
        .assignment_value_starred
        .map(|value| decode_bool(value, &child_path(path, "assignment_value_starred")))
        .transpose()?;
    let assignment_unstarred_count_mismatch = fields
        .assignment_unstarred_count_mismatch
        .map(|value| {
            decode_bool(
                value,
                &child_path(path, "assignment_unstarred_count_mismatch"),
            )
        })
        .transpose()?;

    let index = fields
        .index
        .map(|value| {
            let index_path = child_path(path, "index");
            if !list_role_child {
                return Err(QueryError::new(
                    &index_path,
                    "index is valid only on a child of an ordered list role",
                ));
            }
            let index = value.as_u64().ok_or_else(|| {
                QueryError::new(&index_path, "index must be a non-negative integer")
            })?;
            if index > u64::from(MAX_ARITY) {
                return Err(QueryError::new(
                    &index_path,
                    format!("index must be at most {MAX_ARITY}"),
                ));
            }
            Ok(index as u32)
        })
        .transpose()?;

    let arity = fields
        .arity
        .map(|value| decode_arity_constraint(value, &child_path(path, "arity")))
        .transpose()?;
    let count = fields
        .count
        .map(|value| {
            let count_path = child_path(path, "count");
            let object = as_object(value, &count_path)?;
            reject_unknown_filter_fields(
                object,
                &count_path,
                &["role", "pattern", "min", "max"],
                "count",
            )?;
            let role_path = child_path(&count_path, "role");
            let role = object
                .get("role")
                .and_then(Value::as_str)
                .and_then(Role::from_label)
                .filter(|role| Role::list_target_roles().contains(role))
                .ok_or_else(|| QueryError::new(&role_path, "count role must be a list role"))?;
            let pattern_path = child_path(&count_path, "pattern");
            let child = object
                .get("pattern")
                .ok_or_else(|| QueryError::new(&pattern_path, "count requires a pattern"))?;
            let child = decode_pattern(child, &pattern_path, budget, depth + 1, false)?;
            if !object.contains_key("min") && !object.contains_key("max") {
                return Err(QueryError::new(&count_path, "count requires min or max"));
            }
            let min = object
                .get("min")
                .map(|value| decode_count_bound(value, &child_path(&count_path, "min")))
                .transpose()?
                .unwrap_or(0);
            let max = object
                .get("max")
                .map(|value| decode_count_bound(value, &child_path(&count_path, "max")))
                .transpose()?;
            if max.is_some_and(|max| min > max) {
                return Err(QueryError::new(
                    &count_path,
                    "count min must not exceed max",
                ));
            }
            Ok(CountPredicate::new(role, child, min, max))
        })
        .transpose()?;

    let visibility = match fields.visibility {
        None => Vec::new(),
        Some(value) => decode_visibility_list(value, &child_path(path, "visibility"))?,
    };
    let parameter_type = fields
        .parameter_type
        .map(|value| decode_string_predicate(value, &child_path(path, "parameter_type"), true))
        .transpose()?;
    reject_callable_signature_on_non_callable(
        &kinds,
        !visibility.is_empty(),
        parameter_type.is_some(),
        is_async.is_some(),
        path,
    )?;

    let capture = fields
        .capture
        .map(|value| {
            let capture_path = child_path(path, "capture");
            let label = value
                .as_str()
                .ok_or_else(|| QueryError::new(&capture_path, "expected a string label"))?;
            if label.is_empty() {
                return Err(QueryError::new(
                    &capture_path,
                    "capture label must not be empty",
                ));
            }
            reject_too_long(label, &capture_path, MAX_CAPTURE_LENGTH, "capture label")?;
            Ok(label.to_string())
        })
        .transpose()?;

    let has = decode_boxed_sub_pattern(fields.has, path, "has", budget, depth + 1)?;
    let each = decode_boxed_sub_pattern(fields.each, path, "each", budget, depth + 1)?;
    let argument_modes = fields
        .argument_mode
        .map(|value| decode_argument_modes(value, &child_path(path, "argument_mode")))
        .transpose()?
        .unwrap_or_default();
    let qualifying_type = fields
        .qualifying_type
        .map(|value| {
            if kinds.is_empty()
                || kinds
                    .iter()
                    .any(|kind| !kind.satisfies(NormalizedKind::Call))
            {
                return Err(QueryError::new(
                    child_path(path, "qualifying_type"),
                    "qualifying_type requires kind call",
                ));
            }
            decode_instantiated_type(
                value,
                &child_path(path, "qualifying_type"),
                budget,
                depth + 1,
            )
        })
        .transpose()?;
    let local_value =
        decode_boxed_sub_pattern(fields.local_value, path, "local_value", budget, depth + 1)?;
    let not_has = decode_boxed_sub_pattern(fields.not_has, path, "not_has", budget, depth + 1)?;
    let not = decode_boxed_sub_pattern(fields.not, path, "not", budget, depth + 1)?;
    let all = decode_pattern_list(fields.all, path, "all", budget, depth + 1)?;
    let any = decode_pattern_list(fields.any, path, "any", budget, depth + 1)?;

    let mut pattern = Pattern {
        kinds,
        not_kinds,
        name,
        is_async,
        unsafe_context,
        modifier,
        type_kind,
        string_value,
        language_rule,
        body_state,
        body_owner,
        text,
        comment_block_text,
        boolean_value,
        parenthesized,
        integer_value,
        duplicate_key,
        integer_has_any_bits,
        integer_has_all_bits,
        integer_has_no_bits,
        assignment_target_kind,
        assignment_value_kind,
        assignment_target_unstarred_count,
        assignment_value_unstarred_count,
        assignment_target_starred,
        assignment_value_starred,
        assignment_unstarred_count_mismatch,
        index,
        arity,
        count,
        visibility,
        parameter_type,
        capture,
        has,
        each,
        argument_modes,
        qualifying_type,
        local_value,
        not_has,
        not,
        all,
        any,
        ..Pattern::default()
    };

    decode_role_fields(&fields.roles, path, &mut pattern, budget, depth + 1)?;
    Ok(pattern)
}

/// Decode an `arity` value: a non-negative integer (exact), or an object with
/// optional `min`/`max` non-negative-integer bounds (inclusive range). At
/// least one bound must be present and `min <= max` when both are, so the
/// decoded constraint is always satisfiable.
fn decode_arity_constraint(value: &Value, path: &str) -> Result<ArityConstraint, QueryError> {
    match value {
        Value::Number(_) => Ok(ArityConstraint::exact(decode_arity_bound(value, path)?)),
        Value::Object(object) => {
            reject_unknown_filter_fields(object, path, &["min", "max"], "arity")?;
            let min = object
                .get("min")
                .map(|value| decode_arity_bound(value, &child_path(path, "min")))
                .transpose()?;
            let max = object
                .get("max")
                .map(|value| decode_arity_bound(value, &child_path(path, "max")))
                .transpose()?;
            if min.is_none() && max.is_none() {
                return Err(QueryError::new(
                    path,
                    "arity range must set at least one of \"min\" or \"max\"",
                ));
            }
            if let (Some(min), Some(max)) = (min, max)
                && min > max
            {
                return Err(QueryError::new(
                    path,
                    format!("arity \"min\" {min} must not exceed \"max\" {max}"),
                ));
            }
            Ok(ArityConstraint { min, max })
        }
        _ => Err(QueryError::new(
            path,
            "arity must be a non-negative integer or a { \"min\", \"max\" } range object",
        )),
    }
}

/// Decode a single arity bound: a JSON non-negative integer within [`MAX_ARITY`].
fn decode_arity_bound(value: &Value, path: &str) -> Result<u32, QueryError> {
    let count = value
        .as_u64()
        .ok_or_else(|| QueryError::new(path, "arity bound must be a non-negative integer"))?;
    if count > u64::from(MAX_ARITY) {
        return Err(QueryError::new(
            path,
            format!("arity bound must be at most {MAX_ARITY}"),
        ));
    }
    Ok(count as u32)
}

fn decode_count_bound(value: &Value, path: &str) -> Result<u32, QueryError> {
    value
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| QueryError::new(path, "count bound must be a non-negative 32-bit integer"))
}

fn decode_bool(value: &Value, path: &str) -> Result<bool, QueryError> {
    value
        .as_bool()
        .ok_or_else(|| QueryError::new(path, "expected a boolean literal"))
}

fn decode_canonical_integer_decimal(value: &Value, path: &str) -> Result<String, QueryError> {
    let value = value
        .as_str()
        .ok_or_else(|| QueryError::new(path, "expected a quoted canonical decimal integer"))?;
    reject_too_long(value, path, MAX_STRING_PREDICATE_LENGTH, "integer value")?;
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || !((bytes[0] == b'0' && bytes.len() == 1)
            || (matches!(bytes[0], b'1'..=b'9')
                && bytes[1..].iter().all(|byte| byte.is_ascii_digit())))
    {
        return Err(QueryError::new(
            path,
            "integer_value must be a canonical non-negative decimal string",
        ));
    }
    Ok(value.to_owned())
}

fn decode_permission_bit_mask(value: &Value, path: &str) -> Result<u32, QueryError> {
    let mask = value
        .as_u64()
        .ok_or_else(|| QueryError::new(path, "permission bit mask must be a positive integer"))?;
    if mask == 0 || mask > u64::from(u32::MAX) {
        return Err(QueryError::new(
            path,
            format!("permission bit mask must be between 1 and {}", u32::MAX),
        ));
    }
    Ok(mask as u32)
}

fn decode_assignment_sequence_kind(
    value: &Value,
    path: &str,
) -> Result<AssignmentSequenceKind, QueryError> {
    let label = value
        .as_str()
        .ok_or_else(|| QueryError::new(path, "expected \"list\" or \"tuple\""))?;
    AssignmentSequenceKind::from_label(label)
        .ok_or_else(|| QueryError::new(path, "expected \"list\" or \"tuple\""))
}

fn decode_assignment_sequence_count(value: &Value, path: &str) -> Result<u32, QueryError> {
    let count = value
        .as_u64()
        .ok_or_else(|| QueryError::new(path, "expected a non-negative integer"))?;
    if count > u64::from(MAX_ARITY) {
        return Err(QueryError::new(
            path,
            format!("assignment sequence count must be at most {MAX_ARITY}"),
        ));
    }
    Ok(count as u32)
}

/// Decode a `kind` / `not_kind` value: a single kind label or a non-empty
/// array of them.
fn decode_kind_list(value: &Value, path: &str) -> Result<Vec<NormalizedKind>, QueryError> {
    match value {
        Value::String(label) => Ok(vec![decode_kind_label(label, path)?]),
        Value::Array(entries) => {
            if entries.is_empty() {
                return Err(QueryError::new(path, "kind array must not be empty"));
            }
            if entries.len() > MAX_KIND_LIST_ENTRIES {
                return Err(QueryError::new(
                    path,
                    format!("kind array may contain at most {MAX_KIND_LIST_ENTRIES} entries"),
                ));
            }
            let mut kinds = Vec::with_capacity(entries.len());
            for (index, entry) in entries.iter().enumerate() {
                let entry_path = index_path(path, index);
                let label = entry
                    .as_str()
                    .ok_or_else(|| QueryError::new(&entry_path, "expected a kind label string"))?;
                kinds.push(decode_kind_label(label, &entry_path)?);
            }
            Ok(kinds)
        }
        _ => Err(QueryError::new(
            path,
            "expected a kind label string or an array of kind labels",
        )),
    }
}

fn decode_kind_label(label: &str, path: &str) -> Result<NormalizedKind, QueryError> {
    NormalizedKind::from_label(label).ok_or_else(|| {
        QueryError::new(
            path,
            format!(
                "unknown kind {label:?}; expected one of: {}",
                ALL_KINDS
                    .iter()
                    .map(|kind| kind.label())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    })
}

/// Decode `visibility`: one label or a non-empty array of labels.
fn decode_visibility_list(
    value: &Value,
    path: &str,
) -> Result<Vec<DeclaredVisibility>, QueryError> {
    match value {
        Value::String(label) => Ok(vec![decode_visibility_label(label, path)?]),
        Value::Array(entries) => {
            if entries.is_empty() {
                return Err(QueryError::new(path, "visibility array must not be empty"));
            }
            if entries.len() > ALL_DECLARED_VISIBILITIES.len() {
                return Err(QueryError::new(
                    path,
                    format!(
                        "visibility array may contain at most {} entries",
                        ALL_DECLARED_VISIBILITIES.len()
                    ),
                ));
            }
            let mut visibilities = Vec::with_capacity(entries.len());
            for (index, entry) in entries.iter().enumerate() {
                let entry_path = index_path(path, index);
                let label = entry.as_str().ok_or_else(|| {
                    QueryError::new(&entry_path, "expected a visibility label string")
                })?;
                visibilities.push(decode_visibility_label(label, &entry_path)?);
            }
            Ok(visibilities)
        }
        _ => Err(QueryError::new(
            path,
            "expected a visibility label string or an array of visibility labels",
        )),
    }
}

fn decode_visibility_label(label: &str, path: &str) -> Result<DeclaredVisibility, QueryError> {
    let canonical = label.replace('-', "_");
    DeclaredVisibility::from_label(&canonical).ok_or_else(|| {
        QueryError::new(
            path,
            format!(
                "unknown visibility '{label}'; expected one of: {}",
                ALL_DECLARED_VISIBILITIES
                    .iter()
                    .map(|visibility| visibility.label())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    })
}

fn reject_callable_signature_on_non_callable(
    kinds: &[NormalizedKind],
    constrains_visibility: bool,
    constrains_parameter_type: bool,
    constrains_async: bool,
    path: &str,
) -> Result<(), QueryError> {
    if !constrains_visibility && !constrains_parameter_type && !constrains_async {
        return Ok(());
    }
    if kinds.is_empty() {
        return Ok(());
    }
    let invalid: Vec<&str> = kinds
        .iter()
        .filter(|kind| !kind.satisfies(NormalizedKind::Callable))
        .map(|kind| kind.label())
        .collect();
    if invalid.is_empty() {
        return Ok(());
    }
    let field = if constrains_visibility {
        "visibility"
    } else if constrains_parameter_type {
        "parameter_type"
    } else {
        "async"
    };
    Err(QueryError::new(
        child_path(path, field),
        format!(
            "{field} is only valid on callable kinds (function, method, constructor, lambda, callable); not valid for {}",
            invalid.join(", ")
        ),
    ))
}

fn decode_string_predicate(
    value: &Value,
    path: &str,
    allow_exact_shorthand: bool,
) -> Result<StringPredicate, QueryError> {
    match value {
        Value::String(text) if allow_exact_shorthand => {
            reject_too_long(text, path, MAX_STRING_PREDICATE_LENGTH, "exact string")?;
            Ok(StringPredicate::Exact(text.clone()))
        }
        Value::Object(object) => {
            for key in object.keys() {
                let Some(field) = StringPredicateField::from_label(key) else {
                    return Err(QueryError::new(
                        child_path(path, key),
                        "unknown field in string predicate object",
                    ));
                };
                match field {
                    StringPredicateField::Regex => {}
                }
            }
            let regex_path = child_path(path, "regex");
            let source = object
                .get("regex")
                .ok_or_else(|| QueryError::new(&regex_path, "required field is missing"))?
                .as_str()
                .ok_or_else(|| QueryError::new(&regex_path, "expected a regex string"))?;
            reject_too_long(source, &regex_path, MAX_STRING_PREDICATE_LENGTH, "regex")?;
            let compiled = super::compile_regex_retained(source)
                .map_err(|error| QueryError::new(&regex_path, format!("invalid regex: {error}")))?;
            Ok(StringPredicate::Regex(compiled))
        }
        _ if allow_exact_shorthand => Err(QueryError::new(
            path,
            "expected a string (exact match) or { \"regex\": ... }",
        )),
        _ => Err(QueryError::new(path, "expected { \"regex\": ... }")),
    }
}

fn decode_boxed_sub_pattern(
    value: Option<&Value>,
    path: &str,
    field: &str,
    budget: &mut QueryBudget,
    depth: usize,
) -> Result<Option<Box<Pattern>>, QueryError> {
    match value {
        None => Ok(None),
        Some(value) => {
            let field_path = child_path(path, field);
            let pattern = decode_pattern(value, &field_path, budget, depth, false)?;
            if pattern.is_empty() {
                return Err(QueryError::new(&field_path, "pattern must not be empty"));
            }
            Ok(Some(Box::new(pattern)))
        }
    }
}

fn decode_pattern_list(
    value: Option<&Value>,
    path: &str,
    field: &str,
    budget: &mut QueryBudget,
    depth: usize,
) -> Result<Vec<Pattern>, QueryError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let field_path = child_path(path, field);
    let entries = value
        .as_array()
        .ok_or_else(|| QueryError::new(&field_path, "expected an array of patterns"))?;
    if entries.is_empty() {
        return Err(QueryError::new(
            &field_path,
            "pattern list must contain at least one pattern",
        ));
    }
    entries
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let item_path = index_path(&field_path, index);
            let pattern = decode_pattern(value, &item_path, budget, depth, false)?;
            if pattern.is_empty() {
                return Err(QueryError::new(&item_path, "pattern must not be empty"));
            }
            Ok(pattern)
        })
        .collect()
}

/// Decode the role fields (`callee`, `args`, `left`, ...) into `pattern`,
/// enforcing that each present role is valid for the pattern's declared kind.
fn decode_role_fields(
    roles: &[(Role, &Value)],
    path: &str,
    pattern: &mut Pattern,
    budget: &mut QueryBudget,
    depth: usize,
) -> Result<(), QueryError> {
    let present_roles = roles.iter().map(|(role, _)| *role).collect::<Vec<_>>();
    if present_roles.is_empty() {
        return Ok(());
    }

    if pattern.kinds.is_empty() {
        return Err(QueryError::new(
            child_path(path, present_roles[0].label()),
            format!(
                "role {:?} requires the pattern to declare a \"kind\"",
                present_roles[0].label()
            ),
        ));
    }
    // A role must be satisfiable by at least one of the declared kinds;
    // otherwise the pattern is provably empty and almost certainly a mistake.
    for role in &present_roles {
        if !pattern.kinds.iter().any(|&kind| role.valid_for(kind)) {
            let kind_labels = pattern
                .kinds
                .iter()
                .map(|kind| kind.label())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(QueryError::new(
                child_path(path, role.label()),
                format!(
                    "role {:?} is not valid for kind(s) {kind_labels}",
                    role.label(),
                ),
            ));
        }
    }

    for &role in Role::single_target_roles() {
        if let Some(value) = role_value(roles, role) {
            let role_path = child_path(path, role.label());
            let sub_pattern = Box::new(decode_pattern(value, &role_path, budget, depth, false)?);
            match role {
                Role::Callee => pattern.callee = Some(sub_pattern),
                Role::Receiver => pattern.receiver = Some(sub_pattern),
                Role::Left => pattern.left = Some(sub_pattern),
                Role::Right => pattern.right = Some(sub_pattern),
                Role::Operator => pattern.operator = Some(sub_pattern),
                Role::Module => pattern.module = Some(sub_pattern),
                Role::Object => pattern.object = Some(sub_pattern),
                Role::Field => pattern.field = Some(sub_pattern),
                Role::Iterable => pattern.iterable = Some(sub_pattern),
                Role::Tag => pattern.tag = Some(sub_pattern),
                Role::Value => pattern.value = Some(sub_pattern),
                Role::Key => pattern.key = Some(sub_pattern),
                Role::Test => pattern.test = Some(sub_pattern),
                Role::Type => pattern.type_operand = Some(sub_pattern),
                Role::Operand => pattern.operand = Some(sub_pattern),
                Role::Consequence => pattern.consequence = Some(sub_pattern),
                Role::Alternative => pattern.alternative = Some(sub_pattern),
                Role::Body => pattern.body = Some(sub_pattern),
                Role::Label => pattern.label = Some(sub_pattern),
                Role::Binding => pattern.binding = Some(sub_pattern),
                Role::InitializerOf => pattern.initializer_of = Some(sub_pattern),
                Role::Block => pattern.block = Some(sub_pattern),

                Role::Arg
                | Role::Kwarg
                | Role::Decorator
                | Role::Element
                | Role::Attributes
                | Role::Children
                | Role::Indices
                | Role::Dimensions
                | Role::Parameters
                | Role::Members
                | Role::Part
                | Role::TypeArguments
                | Role::LoopPerIteration
                | Role::LoopOncePerEntry => {
                    unreachable!("non-single role")
                }
            }
        }
    }

    for &role in Role::list_target_roles() {
        if let Some(value) = role_value(roles, role) {
            let role_path = child_path(path, role.label());
            let entries = value
                .as_array()
                .ok_or_else(|| QueryError::new(&role_path, "expected an array of patterns"))?;
            if entries.len() > MAX_ROLE_LIST_ENTRIES {
                return Err(QueryError::new(
                    &role_path,
                    format!("role array may contain at most {MAX_ROLE_LIST_ENTRIES} entries"),
                ));
            }
            let mut patterns = Vec::with_capacity(entries.len());
            for (index, entry) in entries.iter().enumerate() {
                patterns.push(decode_pattern(
                    entry,
                    &index_path(&role_path, index),
                    budget,
                    depth,
                    true,
                )?);
            }
            match role {
                Role::Arg => pattern.args = patterns,
                Role::Decorator => pattern.decorators = patterns,
                Role::Element => pattern.elements = patterns,
                Role::Attributes => pattern.attributes = patterns,
                Role::Children => pattern.children = patterns,
                Role::Part => pattern.parts = patterns,
                Role::Indices => pattern.indices = patterns,
                Role::Dimensions => pattern.dimensions = patterns,
                Role::Parameters => pattern.parameters = patterns,
                Role::Members => pattern.members = patterns,

                Role::TypeArguments => pattern.type_arguments = patterns,
                Role::LoopPerIteration | Role::LoopOncePerEntry => {
                    return Err(QueryError::new(
                        &role_path,
                        "internal role cannot be queried",
                    ));
                }
                Role::Callee
                | Role::Receiver
                | Role::Kwarg
                | Role::Left
                | Role::Right
                | Role::Operator
                | Role::Module
                | Role::Object
                | Role::Field
                | Role::Iterable
                | Role::Tag
                | Role::Value
                | Role::Key
                | Role::Test
                | Role::Type
                | Role::Operand
                | Role::Consequence
                | Role::Alternative
                | Role::Body
                | Role::Label
                | Role::Binding
                | Role::InitializerOf
                | Role::Block => unreachable!("non-list role"),
            }
        }
    }

    if let Some(value) = role_value(roles, Role::Kwarg) {
        let role_path = child_path(path, Role::Kwarg.label());
        let entries = as_object(value, &role_path)?;
        if entries.len() > MAX_KWARGS {
            return Err(QueryError::new(
                &role_path,
                format!("kwargs may contain at most {MAX_KWARGS} entries"),
            ));
        }
        let mut kwargs = Vec::with_capacity(entries.len());
        for (keyword, entry) in entries {
            let keyword_path = child_path(&role_path, keyword);
            reject_too_long(keyword, &keyword_path, MAX_KWARG_NAME_LENGTH, "keyword")?;
            kwargs.push((
                keyword.clone(),
                decode_pattern(entry, &keyword_path, budget, depth, false)?,
            ));
        }
        pattern.kwargs = kwargs;
    }

    Ok(())
}

fn role_value<'a>(roles: &[(Role, &'a Value)], expected: Role) -> Option<&'a Value> {
    roles
        .iter()
        .find_map(|(role, value)| (*role == expected).then_some(*value))
}

fn decode_dependency_evidence_filter(
    object: &Map<String, Value>,
    path: &str,
) -> Result<DependencyEvidenceFilter, QueryError> {
    for key in object.keys() {
        if super::schema::DependencyEvidenceFilterField::from_label(key).is_none() {
            return Err(QueryError::new(
                child_path(path, key),
                "unknown dependency evidence filter field",
            ));
        }
    }
    let filter: DependencyEvidenceFilter = serde_json::from_value(Value::Object(object.clone()))
        .map_err(|e| QueryError::new(path, e.to_string()))?;
    validate_dependency_evidence_filter(&filter, path)?;
    Ok(filter)
}
pub(super) fn validate_dependency_evidence_filter(
    filter: &DependencyEvidenceFilter,
    path: &str,
) -> Result<(), QueryError> {
    for (field, values) in [
        ("ecosystems", &filter.ecosystems),
        ("packages", &filter.packages),
        ("kinds", &filter.kinds),
        ("exact_versions", &filter.exact_versions),
        ("version_ranges", &filter.version_ranges),
        ("sources", &filter.sources),
        ("declared_by", &filter.declared_by),
        ("scopes", &filter.scopes),
        ("features", &filter.features),
        ("lock_associations", &filter.lock_associations),
    ] {
        if values.len() > 128 || values.iter().any(String::is_empty) {
            return Err(QueryError::new(
                child_path(path, field),
                "expected at most 128 nonempty strings",
            ));
        }
    }
    for (index, kind) in filter.kinds.iter().enumerate() {
        if brokk_bifrost_analysis::analyzer::semantic_model::DependencyEvidenceKind::from_label(
            kind,
        )
        .is_none()
        {
            return Err(QueryError::new(
                index_path(&child_path(path, "kinds"), index),
                "unknown dependency evidence kind",
            ));
        }
    }
    for (index, scope) in filter.scopes.iter().enumerate() {
        if !brokk_bifrost_analysis::analyzer::topology::DependencyScope::LABELS
            .contains(&scope.as_str())
        {
            return Err(QueryError::new(
                index_path(&child_path(path, "scopes"), index),
                "unknown dependency scope",
            ));
        }
    }
    brokk_bifrost_analysis::dependency_query_contracts::validate_dependency_constraints(
        &filter.ecosystems,
        &filter.version_ranges,
        &filter.features,
        &filter.lock_associations,
    )
    .map_err(|(field, index, message)| {
        let field_path = child_path(path, field);
        QueryError::new(
            index.map_or_else(
                || field_path.clone(),
                |index| index_path(&field_path, index),
            ),
            message,
        )
    })?;
    Ok(())
}

fn decode_argument_modes(
    value: &Value,
    path: &str,
) -> Result<Vec<brokk_bifrost_core::analyzer::structural::facts::ArgumentMode>, QueryError> {
    use brokk_bifrost_core::analyzer::structural::facts::ArgumentMode;
    let entries = value
        .as_array()
        .ok_or_else(|| QueryError::new(path, "argument_mode must be a nonempty array"))?;
    if entries.is_empty() || entries.len() > 5 {
        return Err(QueryError::new(
            path,
            "argument_mode must list one to five modes",
        ));
    }
    let mut modes = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let mode = match entry.as_str() {
            Some("plain") => ArgumentMode::Plain,
            Some("spread") => ArgumentMode::Spread,
            Some("ref") => ArgumentMode::Ref,
            Some("out") => ArgumentMode::Out,
            Some("in") => ArgumentMode::In,
            _ => {
                return Err(QueryError::new(
                    index_path(path, index),
                    "expected plain, spread, ref, out, or in",
                ));
            }
        };
        if modes.contains(&mode) {
            return Err(QueryError::new(
                index_path(path, index),
                "duplicate argument mode",
            ));
        }
        modes.push(mode);
    }
    Ok(modes)
}
