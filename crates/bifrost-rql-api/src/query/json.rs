use super::ir::{
    AbsentMemberProofFilter, ArityConstraint, AssignmentRelationFilter, BindingFilter, BindingSeed,
    BranchRelationFilter, CallArgumentSelector, CallIdentity, CallInputSelector, CandidateFilter,
    CodeQuery, CodeQueryPlan, CodeQueryPlanSource, CodeQuerySeed, ConfigurationCompletenessFilter,
    ConfigurationFactsFilter, ConfigurationFactsSeed, ConfigurationNodeKindFilter,
    ConfigurationRouteSegmentFilter, ControlRelationFilter, CppProvenanceFilter,
    CrossDomainRelation, DeclarationStateFilter, DecoratorBindingFilter, EdgeFilter, ExportFilter,
    ExportSeed, FlowRelationFilter, GenerationSiteFilter, GenerationSiteSeed, HierarchyTraversal,
    KeyedReadKeySelector, OccurrenceFilter, OccurrenceSeed, PathSeed, Pattern, QueryPathEntry,
    QueryPathScope, QueryStep, ResultContractFailureUseFilter, RewritePathFilter, ScopeFilter,
    ScopeSeed, StateEventFilter, StringPredicate, UNATTRIBUTED_TIER_LABEL,
};
use super::schema::{
    CallTraversalCompleteness, QueryStepField, configuration_member_role_label,
    configuration_provenance_label, configuration_scalar_kind_label, reference_kind_label,
    usage_proof_label, usage_surface_label,
};
use brokk_bifrost_core::analyzer::structural::facts::ArgumentMode;
use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use serde_json::{Map, Value, json};

impl CodeQuery {
    /// The canonical JSON form of this query. Used by `--print-json` style
    /// debugging and by tests asserting that both frontends parse to the same
    /// query (`parse(json).to_canonical_json() == parse(sexp).to_canonical_json()`).
    pub fn to_canonical_json(&self) -> Value {
        let Value::Object(mut object) = self.to_canonical_query_plan_json() else {
            unreachable!("canonical query plans are JSON objects");
        };
        object.insert(
            "schema_version".to_string(),
            json!(self.schema_version.to_string()),
        );
        object.insert("limit".to_string(), json!(self.limit));
        object.insert(
            "result_detail".to_string(),
            json!(self.result_detail.label()),
        );
        object.insert(
            "execution_mode".to_string(),
            json!(self.execution_mode.label()),
        );
        Value::Object(object)
    }

    /// Canonical typed query-plan meaning without execution/output controls.
    ///
    /// Policy selectors use this projection because policy evaluation owns its
    /// result budget and detail level independently of the authored selector.
    /// The version stays numeric in this semantic projection to preserve policy
    /// identity independently of the string version used by the JSON frontend.
    pub fn to_canonical_query_plan_json(&self) -> Value {
        let mut object = plan_to_json(&self.plan);
        object.insert("schema_version".to_string(), json!(self.schema_version));
        Value::Object(object)
    }
}

pub fn plan_to_json(plan: &CodeQueryPlan) -> Map<String, Value> {
    let mut object = match &plan.source {
        CodeQueryPlanSource::Seed(seed) => seed_to_json(seed),
        CodeQueryPlanSource::Occurrences(seed) => occurrence_seed_to_json(seed),
        CodeQueryPlanSource::Scopes(seed) => scope_seed_to_json(seed),
        CodeQueryPlanSource::Bindings(seed) => binding_seed_to_json(seed),
        CodeQueryPlanSource::GenerationSites(seed) => generation_site_seed_to_json(seed),
        CodeQueryPlanSource::Exports(seed) => export_seed_to_json(seed),
        CodeQueryPlanSource::DependencyEvidence(seed) => dependency_evidence_seed_to_json(seed),
        CodeQueryPlanSource::ConfigurationFacts(seed) => configuration_facts_seed_to_json(seed),
        CodeQueryPlanSource::Paths(seed) => path_seed_to_json(seed),
        CodeQueryPlanSource::Set { op, branches } => {
            let mut object = Map::new();
            object.insert(
                op.label().to_string(),
                Value::Array(
                    branches
                        .iter()
                        .map(|branch| Value::Object(plan_to_json(branch)))
                        .collect(),
                ),
            );
            object
        }
        CodeQueryPlanSource::CallReachability(relation) => {
            let mut body = Map::new();
            body.insert(
                "sources".into(),
                Value::Object(plan_to_json(&relation.sources)),
            );
            body.insert("sinks".into(), Value::Object(plan_to_json(&relation.sinks)));
            if let Some(depth) = relation.depth {
                body.insert("depth".into(), json!(depth.get()));
            }
            let mut object = Map::new();
            object.insert("call_reachability".into(), Value::Object(body));
            object
        }
        CodeQueryPlanSource::Correlate(correlation) => {
            let body = match &correlation.relation {
                CrossDomainRelation::ConfigurationKey(relation) => {
                    json!({ "documents": relation.documents })
                }
                CrossDomainRelation::ConfigurationCode(relation) => json!({
                    "match": relation.match_kind.label(),
                    "absence": relation.absence,
                }),
                CrossDomainRelation::DependencyConfiguration(relation) => json!({
                    "owner": relation.owner, "ecosystem": relation.ecosystem,
                    "version_ranges": relation.version_ranges, "documents": relation.documents,
                    "overrides": relation.overrides, "values": relation.values,
                }),
            };
            let mut relation = Map::new();
            relation.insert(correlation.relation.label().to_string(), body);
            let mut object = Map::new();
            object.insert(
                "correlate".to_string(),
                json!({
                    "relation": relation,
                    "code": Value::Object(plan_to_json(&correlation.code)),
                    "configuration": Value::Object(plan_to_json(&correlation.configuration)),
                }),
            );
            object
        }
        CodeQueryPlanSource::RequireBoth(requirement) => {
            let mut object = Map::new();
            object.insert(
                "require_both".to_string(),
                json!({
                    "code": Value::Object(plan_to_json(&requirement.code)),
                    "configuration": Value::Object(plan_to_json(&requirement.configuration)),
                }),
            );
            object
        }
        CodeQueryPlanSource::Join(join) => {
            let mut object = Map::new();
            object.insert(
                "join".into(),
                json!({
                    "kind": join.kind.label(),
                    "on": join.on,
                    "left": Value::Object(plan_to_json(&join.left)),
                    "right": Value::Object(plan_to_json(&join.right)),
                }),
            );
            object
        }
    };
    if !plan.steps.is_empty() {
        object.insert(
            "steps".to_string(),
            Value::Array(plan.steps.iter().map(query_step_to_json).collect()),
        );
    }
    object
}

pub(super) fn seed_to_json(seed: &CodeQuerySeed) -> Map<String, Value> {
    let mut object = environment_seed_scope_json(&seed.where_globs, &seed.languages);
    object.insert("match".to_string(), pattern_to_json(&seed.root));
    if let Some(pattern) = &seed.inside {
        object.insert("inside".to_string(), pattern_to_json(pattern));
    }
    if let Some(pattern) = &seed.inside_decl {
        object.insert("inside_decl".to_string(), pattern_to_json(pattern));
    }
    if let Some(pattern) = &seed.inside_iteration {
        object.insert("inside_iteration".to_string(), pattern_to_json(pattern));
    }
    if let Some(pattern) = &seed.not_inside {
        object.insert("not_inside".to_string(), pattern_to_json(pattern));
    }
    object
}

pub(super) fn occurrence_filter_to_json(filter: &OccurrenceFilter) -> Map<String, Value> {
    let mut object = Map::new();
    if !filter.classes.is_empty() {
        object.insert(
            "class".to_string(),
            Value::Array(
                filter
                    .classes
                    .iter()
                    .map(|class| json!(class.label()))
                    .collect(),
            ),
        );
    }
    if !filter.roles.is_empty() {
        object.insert(
            "role".to_string(),
            Value::Array(
                filter
                    .roles
                    .iter()
                    .map(|role| json!(role.label()))
                    .collect(),
            ),
        );
    }
    if !filter.namespaces.is_empty() {
        object.insert(
            "namespace".to_string(),
            Value::Array(
                filter
                    .namespaces
                    .iter()
                    .map(|namespace| json!(namespace.label()))
                    .collect(),
            ),
        );
    }
    object
}

fn occurrence_seed_to_json(seed: &OccurrenceSeed) -> Map<String, Value> {
    let mut object = environment_seed_scope_json(&seed.where_globs, &seed.languages);
    object.insert(
        "occurrences".to_string(),
        Value::Object(occurrence_filter_to_json(&seed.filter)),
    );
    object
}

impl OccurrenceSeed {
    pub fn to_canonical_json(&self) -> Value {
        Value::Object(occurrence_seed_to_json(self))
    }

    pub fn canonical_cache_key(&self) -> String {
        serde_json::to_string(&self.to_canonical_json())
            .expect("canonical occurrence seed is serializable")
    }
}

pub(super) fn path_scope_to_json(scope: &QueryPathScope) -> Value {
    if scope.groups().len() == 1 {
        return path_entry_group_to_json(&scope.groups()[0]);
    }
    Value::Array(
        scope
            .groups()
            .iter()
            .map(|group| path_entry_group_to_json(group))
            .collect(),
    )
}

fn insert_labeled_array<T>(
    object: &mut Map<String, Value>,
    field: &str,
    values: &[T],
    label_for: impl Fn(&T) -> &'static str,
) {
    if !values.is_empty() {
        object.insert(
            field.to_string(),
            Value::Array(
                values
                    .iter()
                    .map(|value| Value::String(label_for(value).to_string()))
                    .collect(),
            ),
        );
    }
}

fn path_entry_group_to_json(group: &[QueryPathEntry]) -> Value {
    Value::Array(
        group
            .iter()
            .map(|entry| Value::String(entry.as_str().to_string()))
            .collect(),
    )
}

pub(super) fn scope_filter_to_json(filter: &ScopeFilter) -> Map<String, Value> {
    let mut object = Map::new();
    insert_labeled_array(&mut object, "kind", &filter.kinds, |kind| kind.label());
    object
}

pub(super) fn binding_filter_to_json(filter: &BindingFilter) -> Map<String, Value> {
    let mut object = Map::new();
    insert_labeled_array(&mut object, "kind", &filter.kinds, |kind| kind.label());
    if !filter.names.is_empty() {
        object.insert(
            "name".to_string(),
            Value::Array(filter.names.iter().map(|name| json!(name)).collect()),
        );
    }
    if !filter.hoisting.is_empty() {
        object.insert(
            "hoisting".to_string(),
            Value::Array(
                filter
                    .hoisting
                    .iter()
                    .map(|class| json!(class.label()))
                    .collect(),
            ),
        );
    }
    object
}

pub(super) fn decorator_binding_filter_to_json(
    filter: &DecoratorBindingFilter,
) -> Map<String, Value> {
    let mut object = Map::new();
    if let Some(module) = &filter.module {
        object.insert("module".to_string(), Value::String(module.clone()));
    }
    if let Some(imported_name) = &filter.imported_name {
        object.insert(
            "imported_name".to_string(),
            Value::String(imported_name.clone()),
        );
    }
    if let Some(annotation_type) = &filter.annotation_type {
        object.insert(
            "annotation_type".to_string(),
            Value::String(annotation_type.clone()),
        );
    }
    object
}

pub(super) fn state_event_filter_to_json(filter: &StateEventFilter) -> Map<String, Value> {
    let mut object = Map::new();
    if !filter.classes.is_empty() {
        object.insert(
            QueryStepField::StateEventClasses.label().to_string(),
            Value::Array(
                filter
                    .classes
                    .iter()
                    .map(|class| json!(class.label()))
                    .collect(),
            ),
        );
    }
    if !filter.subjects.is_empty() {
        object.insert(
            QueryStepField::StateEventSubjects.label().to_string(),
            Value::Array(
                filter
                    .subjects
                    .iter()
                    .map(|subject| json!(subject.label()))
                    .collect(),
            ),
        );
    }
    if !filter.read_causes.is_empty() {
        object.insert(
            QueryStepField::StateEventReadCauses.label().to_string(),
            Value::Array(
                filter
                    .read_causes
                    .iter()
                    .map(|cause| json!(cause.label()))
                    .collect(),
            ),
        );
    }
    object
}

pub(super) fn flow_relation_filter_to_json(filter: &FlowRelationFilter) -> Map<String, Value> {
    let mut object = Map::new();
    insert_labeled_array(
        &mut object,
        QueryStepField::FlowRelations.label(),
        &filter.relations,
        |relation| relation.label(),
    );
    insert_labeled_array(
        &mut object,
        QueryStepField::FlowCertainties.label(),
        &filter.certainties,
        |certainty| certainty.label(),
    );
    object
}

pub(super) fn result_contract_failure_use_filter_to_json(
    filter: &ResultContractFailureUseFilter,
) -> Map<String, Value> {
    let mut object = Map::new();
    if !filter.provenances.is_empty() {
        object.insert(
            QueryStepField::FailureUseProvenances.label().to_string(),
            Value::Array(
                filter
                    .provenances
                    .iter()
                    .map(|provenance| json!(provenance.label()))
                    .collect(),
            ),
        );
    }
    if !filter.consumers.is_empty() {
        object.insert(
            QueryStepField::FailureUseConsumers.label().to_string(),
            Value::Array(
                filter
                    .consumers
                    .iter()
                    .map(|consumer| json!(consumer.label()))
                    .collect(),
            ),
        );
    }
    object
}

pub(super) fn branch_relation_filter_to_json(filter: &BranchRelationFilter) -> Map<String, Value> {
    let mut object = Map::new();
    insert_labeled_array(
        &mut object,
        QueryStepField::BranchRelations.label(),
        &filter.relations,
        |relation| relation.label(),
    );
    object
}

pub(super) fn cpp_provenance_filter_to_json(filter: &CppProvenanceFilter) -> Map<String, Value> {
    let mut object = Map::new();
    if !filter.rules.is_empty() {
        object.insert(
            QueryStepField::CppProvenance.label().to_string(),
            Value::Array(
                filter
                    .rules
                    .iter()
                    .map(|rule| json!(rule.label()))
                    .collect(),
            ),
        );
    }
    object
}

pub(super) fn control_relation_filter_to_json(
    filter: &ControlRelationFilter,
) -> Map<String, Value> {
    let mut object = Map::new();
    insert_labeled_array(
        &mut object,
        QueryStepField::ControlRelations.label(),
        &filter.relations,
        |relation| relation.label(),
    );
    insert_labeled_array(
        &mut object,
        QueryStepField::ControlExitPartitions.label(),
        &filter.exit_partitions,
        |partition| partition.label(),
    );
    object
}

fn assignment_relation_filter_to_json(filter: &AssignmentRelationFilter) -> Map<String, Value> {
    let mut object = Map::new();
    insert_labeled_array(
        &mut object,
        QueryStepField::AssignmentRelations.label(),
        &filter.relations,
        |relation| relation.label(),
    );
    object
}

pub(super) fn rewrite_path_filter_to_json(filter: &RewritePathFilter) -> Map<String, Value> {
    let mut object = Map::new();
    if !filter.domains.is_empty() {
        object.insert(
            QueryStepField::RewriteDomains.label().to_string(),
            Value::Array(
                filter
                    .domains
                    .iter()
                    .map(|domain| json!(domain.label()))
                    .collect(),
            ),
        );
    }
    if !filter.outcomes.is_empty() {
        object.insert(
            QueryStepField::RewriteOutcomes.label().to_string(),
            Value::Array(
                filter
                    .outcomes
                    .iter()
                    .map(|outcome| json!(outcome.label()))
                    .collect(),
            ),
        );
    }
    object
}

pub(super) fn edge_filter_to_json(filter: &EdgeFilter) -> Map<String, Value> {
    let mut object = Map::new();
    if let Some(enclosing) = &filter.enclosing {
        object.insert("enclosing".to_string(), enclosing.canonical.clone());
    }
    if !filter.reference_kinds.is_empty() {
        object.insert(
            "reference_kinds".to_string(),
            Value::Array(
                filter
                    .reference_kinds
                    .iter()
                    .map(|kind| json!(reference_kind_label(*kind)))
                    .collect(),
            ),
        );
    }
    if let Some(proof) = filter.proof {
        object.insert("proof".to_string(), json!(usage_proof_label(proof)));
    }
    if let Some(surface) = filter.surface {
        object.insert("surface".to_string(), json!(usage_surface_label(surface)));
    }
    if !filter.usage_kinds.is_empty() {
        object.insert(
            "usage".to_string(),
            Value::Array(
                filter
                    .usage_kinds
                    .iter()
                    .map(|kind| json!(kind.wire_label()))
                    .collect(),
            ),
        );
    }
    if !filter.relations.is_empty() {
        object.insert(
            "relation".to_string(),
            Value::Array(
                filter
                    .relations
                    .iter()
                    .map(|relation| json!(relation.label()))
                    .collect(),
            ),
        );
    }
    if !filter.site_classes.is_empty() {
        object.insert(
            "site_class".to_string(),
            Value::Array(
                filter
                    .site_classes
                    .iter()
                    .map(|class| json!(class.label()))
                    .collect(),
            ),
        );
    }
    object
}

pub(super) fn candidate_filter_to_json(filter: &CandidateFilter) -> Map<String, Value> {
    let mut object = Map::new();
    if !filter.tiers.is_empty() || filter.unattributed_tier {
        // `unattributed` renders first because the registry lists it first, so
        // one canonical JSON exists for one authored filter whatever the order
        // the author spelled the labels in.
        let mut tiers: Vec<Value> = Vec::new();
        if filter.unattributed_tier {
            tiers.push(json!(UNATTRIBUTED_TIER_LABEL));
        }
        tiers.extend(filter.tiers.iter().map(|tier| json!(tier.label())));
        object.insert("tier".to_string(), Value::Array(tiers));
    }
    if !filter.outcomes.is_empty() || !filter.rejection_reasons.is_empty() {
        let mut outcomes: Vec<Value> = filter
            .outcomes
            .iter()
            .map(|outcome| json!(outcome.label()))
            .collect();
        outcomes.extend(
            filter
                .rejection_reasons
                .iter()
                .map(|reason| json!(reason.label())),
        );
        object.insert("outcome".to_string(), Value::Array(outcomes));
    }
    if !filter.boundaries.is_empty() {
        object.insert(
            "boundary".to_string(),
            Value::Array(
                filter
                    .boundaries
                    .iter()
                    .map(|status| json!(status.label()))
                    .collect(),
            ),
        );
    }
    object
}

fn scope_seed_to_json(seed: &ScopeSeed) -> Map<String, Value> {
    let mut object = environment_seed_scope_json(&seed.where_globs, &seed.languages);
    object.insert(
        "scopes".to_string(),
        Value::Object(scope_filter_to_json(&seed.filter)),
    );
    object
}

fn binding_seed_to_json(seed: &BindingSeed) -> Map<String, Value> {
    let mut object = environment_seed_scope_json(&seed.where_globs, &seed.languages);
    object.insert(
        "bindings".to_string(),
        Value::Object(binding_filter_to_json(&seed.filter)),
    );
    object
}

fn generation_site_seed_to_json(seed: &GenerationSiteSeed) -> Map<String, Value> {
    let mut object = environment_seed_scope_json(&seed.where_globs, &seed.languages);
    object.insert(
        "generation_sites".to_string(),
        Value::Object(generation_site_filter_to_json(&seed.filter)),
    );
    object
}

fn export_seed_to_json(seed: &ExportSeed) -> Map<String, Value> {
    let mut object = environment_seed_scope_json(&seed.where_globs, &seed.languages);
    object.insert(
        "exports".to_string(),
        Value::Object(export_filter_to_json(&seed.filter)),
    );
    object
}

pub(super) fn generation_site_filter_to_json(filter: &GenerationSiteFilter) -> Map<String, Value> {
    let mut object = Map::new();
    insert_labeled_array(&mut object, "kind", &filter.kinds, |kind| kind.label());
    insert_labeled_array(&mut object, "input", &filter.inputs, |input| input.label());
    object
}

pub(super) fn export_filter_to_json(filter: &ExportFilter) -> Map<String, Value> {
    let mut object = Map::new();
    if !filter.forms.is_empty() {
        object.insert(
            "form".to_string(),
            Value::Array(
                filter
                    .forms
                    .iter()
                    .map(|form| json!(form.label()))
                    .collect(),
            ),
        );
    }
    if !filter.names.is_empty() {
        object.insert(
            "name".to_string(),
            Value::Array(filter.names.iter().map(|name| json!(name)).collect()),
        );
    }
    object
}

pub fn configuration_facts_seed_to_json(seed: &ConfigurationFactsSeed) -> Map<String, Value> {
    let mut object = Map::new();
    if !seed.where_globs.is_empty() {
        object.insert("where".to_string(), path_scope_to_json(&seed.where_globs));
    }
    object.insert(
        "configuration_facts".to_string(),
        Value::Object(configuration_facts_filter_to_json(&seed.filter)),
    );
    object
}

pub(super) fn configuration_facts_filter_to_json(
    filter: &ConfigurationFactsFilter,
) -> Map<String, Value> {
    let mut object = Map::new();
    if !filter.formats.is_empty() {
        object.insert(
            "formats".to_string(),
            configuration_labels(&filter.formats, super::domain::ConfigurationFormat::label),
        );
    }
    if !filter.node_kinds.is_empty() {
        object.insert(
            "node_kinds".to_string(),
            configuration_labels(&filter.node_kinds, ConfigurationNodeKindFilter::label),
        );
    }
    if !filter.roles.is_empty() {
        object.insert(
            "roles".to_string(),
            configuration_labels(&filter.roles, configuration_member_role_label),
        );
    }
    if !filter.scalar_kinds.is_empty() {
        object.insert(
            "scalar_kinds".to_string(),
            configuration_labels(&filter.scalar_kinds, configuration_scalar_kind_label),
        );
    }
    if !filter.keys.is_empty() {
        object.insert(
            "keys".to_string(),
            Value::Array(filter.keys.iter().map(|key| json!(key)).collect()),
        );
    }
    if !filter.values.is_empty() {
        object.insert(
            "values".to_string(),
            Value::Array(filter.values.iter().map(|value| json!(value)).collect()),
        );
    }
    if !filter.values_ignore_case.is_empty() {
        object.insert(
            "values_ignore_case".to_string(),
            Value::Array(
                filter
                    .values_ignore_case
                    .iter()
                    .map(|value| json!(value))
                    .collect(),
            ),
        );
    }
    if let Some(regex) = &filter.value_regex {
        object.insert("value_regex".to_string(), json!(regex.0.as_str()));
    }
    for (field, value) in [
        ("value_lt", filter.value_lt.as_ref()),
        ("value_le", filter.value_le.as_ref()),
        ("value_gt", filter.value_gt.as_ref()),
        ("value_ge", filter.value_ge.as_ref()),
    ] {
        if let Some(value) = value {
            object.insert(field.to_string(), json!(value));
        }
    }
    for (field, values) in [
        ("xml_parent_keys", &filter.xml_parent_keys),
        (
            "xml_preceding_sibling_keys",
            &filter.xml_preceding_sibling_keys,
        ),
        (
            "xml_sibling_attribute_keys",
            &filter.xml_sibling_attribute_keys,
        ),
        (
            "xml_sibling_attribute_values",
            &filter.xml_sibling_attribute_values,
        ),
        (
            "xml_sibling_attribute_values_ignore_case",
            &filter.xml_sibling_attribute_values_ignore_case,
        ),
        (
            "xml_reference_source_keys",
            &filter.xml_reference_source_keys,
        ),
        (
            "xml_reference_target_keys",
            &filter.xml_reference_target_keys,
        ),
        (
            "xml_reference_target_element_keys",
            &filter.xml_reference_target_element_keys,
        ),
        (
            "xml_reference_target_child_keys",
            &filter.xml_reference_target_child_keys,
        ),
        ("xml_peer_element_keys", &filter.xml_peer_element_keys),
        ("xml_peer_attribute_keys", &filter.xml_peer_attribute_keys),
        ("xml_peer_child_keys", &filter.xml_peer_child_keys),
    ] {
        if !values.is_empty() {
            object.insert(
                field.to_string(),
                Value::Array(values.iter().map(|value| json!(value)).collect()),
            );
        }
    }
    if let Some(value) = filter.xml_peer_min_shared_children {
        object.insert("xml_peer_min_shared_children".to_string(), json!(value));
    }
    if !filter.routes.is_empty() {
        object.insert(
            "routes".to_string(),
            Value::Array(
                filter
                    .routes
                    .iter()
                    .map(|route| {
                        Value::Array(
                            route
                                .0
                                .iter()
                                .map(configuration_route_segment_to_json)
                                .collect(),
                        )
                    })
                    .collect(),
            ),
        );
    }
    if !filter.fact_ordinals.is_empty() {
        object.insert(
            "fact_ordinals".to_string(),
            Value::Array(
                filter
                    .fact_ordinals
                    .iter()
                    .map(|ordinal| json!(ordinal))
                    .collect(),
            ),
        );
    }
    if !filter.provenances.is_empty() {
        object.insert(
            "provenances".to_string(),
            configuration_labels(&filter.provenances, configuration_provenance_label),
        );
    }
    if !filter.completenesses.is_empty() {
        object.insert(
            "completenesses".to_string(),
            configuration_labels(
                &filter.completenesses,
                ConfigurationCompletenessFilter::label,
            ),
        );
    }
    object
}

fn configuration_labels<T>(values: &[T], label: impl Fn(T) -> &'static str) -> Value
where
    T: Copy,
{
    Value::Array(values.iter().map(|value| json!(label(*value))).collect())
}

fn configuration_route_segment_to_json(segment: &ConfigurationRouteSegmentFilter) -> Value {
    match segment {
        ConfigurationRouteSegmentFilter::Key(key) => json!({
            "kind": "key",
            "key": key,
        }),
        ConfigurationRouteSegmentFilter::Index(ordinal) => json!({
            "kind": "index",
            "ordinal": ordinal,
        }),
        ConfigurationRouteSegmentFilter::Any => json!({ "kind": "any" }),
    }
}

pub(super) fn declaration_state_filter_to_json(
    filter: &DeclarationStateFilter,
) -> Map<String, Value> {
    let mut object = Map::new();
    if !filter.origins.is_empty() {
        object.insert(
            "origin".to_string(),
            Value::Array(
                filter
                    .origins
                    .iter()
                    .map(|origin| json!(origin.label()))
                    .collect(),
            ),
        );
    }
    if let Some(declaration_only) = filter.declaration_only {
        object.insert(
            "declaration_only".to_string(),
            Value::Bool(declaration_only),
        );
    }
    if let Some(config_gated) = filter.config_gated {
        object.insert("config_gated".to_string(), Value::Bool(config_gated));
    }
    object
}

fn path_seed_to_json(seed: &PathSeed) -> Map<String, Value> {
    let mut object = environment_seed_scope_json(&seed.where_globs, &seed.languages);
    let mut filter = Map::new();
    if let Some(min_segments) = seed.filter.min_segments {
        filter.insert("min_segments".to_string(), json!(min_segments));
    }
    object.insert("paths".to_string(), Value::Object(filter));
    object
}

/// The `where`/`languages` prefix every non-structural seed renders identically.
fn environment_seed_scope_json(
    where_globs: &QueryPathScope,
    languages: &[brokk_bifrost_core::analyzer::Language],
) -> Map<String, Value> {
    let mut object = Map::new();
    if !where_globs.is_empty() {
        object.insert("where".to_string(), path_scope_to_json(where_globs));
    }
    if !languages.is_empty() {
        object.insert(
            "languages".to_string(),
            Value::Array(
                languages
                    .iter()
                    .map(|language| Value::String(language.config_label().to_string()))
                    .collect(),
            ),
        );
    }
    object
}

impl ScopeSeed {
    pub fn to_canonical_json(&self) -> Value {
        Value::Object(scope_seed_to_json(self))
    }

    pub fn canonical_cache_key(&self) -> String {
        serde_json::to_string(&self.to_canonical_json())
            .expect("canonical scope seed is serializable")
    }
}

impl BindingSeed {
    pub fn to_canonical_json(&self) -> Value {
        Value::Object(binding_seed_to_json(self))
    }

    pub fn canonical_cache_key(&self) -> String {
        serde_json::to_string(&self.to_canonical_json())
            .expect("canonical binding seed is serializable")
    }
}

impl GenerationSiteSeed {
    pub fn to_canonical_json(&self) -> Value {
        Value::Object(generation_site_seed_to_json(self))
    }

    pub fn canonical_cache_key(&self) -> String {
        serde_json::to_string(&self.to_canonical_json())
            .expect("canonical generation-site seed is serializable")
    }
}

impl PathSeed {
    pub fn to_canonical_json(&self) -> Value {
        Value::Object(path_seed_to_json(self))
    }

    pub fn canonical_cache_key(&self) -> String {
        serde_json::to_string(&self.to_canonical_json())
            .expect("canonical generation-site seed is serializable")
    }
}

impl ExportSeed {
    pub fn to_canonical_json(&self) -> Value {
        Value::Object(export_seed_to_json(self))
    }

    pub fn canonical_cache_key(&self) -> String {
        serde_json::to_string(&self.to_canonical_json())
            .expect("canonical export seed is serializable")
    }
}

impl CodeQuerySeed {
    pub fn to_canonical_json(&self) -> Value {
        Value::Object(seed_to_json(self))
    }

    pub fn canonical_cache_key(&self) -> String {
        serde_json::to_string(&self.to_canonical_json())
            .expect("canonical CodeQuery seed is serializable")
    }
}

fn query_step_to_json(step: &QueryStep) -> Value {
    let mut object = Map::new();
    object.insert("op".to_string(), json!(step.label()));
    match step {
        QueryStep::Filter(predicates) => {
            object.insert(
                "where".to_string(),
                Value::Array(predicates.iter().map(row_predicate_to_json).collect()),
            );
        }
        QueryStep::Project(columns) => {
            object.insert(
                "columns".to_string(),
                Value::Array(
                    columns
                        .iter()
                        .map(|column| json!({ "source": column.source, "name": column.name }))
                        .collect(),
                ),
            );
        }
        QueryStep::CaptureAnchor(capture) => {
            object.insert("capture".to_string(), json!(capture));
        }
        QueryStep::IdenticalCaptures { left, right } => {
            object.insert("left".to_string(), json!(left));
            object.insert("right".to_string(), json!(right));
        }
        QueryStep::ProgramPointById { id } => {
            object.insert(
                QueryStepField::ProgramPointId.label().to_string(),
                json!(id),
            );
        }
        QueryStep::ConfigurationAbsence(filter) => {
            object.extend(configuration_facts_filter_to_json(filter));
            if filter.absence_scope == super::ir::ConfigurationAbsenceScope::Subtree {
                object.insert("scope".to_string(), json!("subtree"));
            }
        }
        QueryStep::StatementFacts(kind) => {
            object.insert(
                QueryStepField::StatementFactKind.label().to_string(),
                json!(kind.label()),
            );
        }
        QueryStep::CppFacts(kind) => {
            object.insert("kind".to_string(), json!(kind.label()));
        }
        QueryStep::Supertypes(HierarchyTraversal::Depth(depth))
        | QueryStep::Subtypes(HierarchyTraversal::Depth(depth)) => {
            object.insert("depth".to_string(), json!(depth.get()));
        }
        QueryStep::Supertypes(HierarchyTraversal::Transitive)
        | QueryStep::Subtypes(HierarchyTraversal::Transitive) => {
            object.insert("transitive".to_string(), Value::Bool(true));
        }
        QueryStep::Supertypes(HierarchyTraversal::Direct)
        | QueryStep::Subtypes(HierarchyTraversal::Direct)
        | QueryStep::EnclosingDecl
        | QueryStep::ProcedureOf
        | QueryStep::ProgramPointOf
        | QueryStep::CfgEntry
        | QueryStep::CfgExits
        | QueryStep::CfgSuccessorEdges
        | QueryStep::CfgPredecessorEdges
        | QueryStep::CfgEdgeSource
        | QueryStep::CfgEdgeTarget
        | QueryStep::LeftOf
        | QueryStep::RightOf
        | QueryStep::FileOf
        | QueryStep::ImportsOf
        | QueryStep::ImportersOf
        | QueryStep::PythonImportSite
        | QueryStep::PythonImportCycles
        | QueryStep::Members
        | QueryStep::Owner
        | QueryStep::OccurrenceTarget
        | QueryStep::ScopeOf
        | QueryStep::ScopeAncestors
        | QueryStep::BindingOccurrence
        | QueryStep::CandidateTarget
        | QueryStep::Generates
        | QueryStep::GeneratedBy
        | QueryStep::ImplementationOf
        | QueryStep::StubsOf
        | QueryStep::ExportTarget
        | QueryStep::EdgeTarget
        | QueryStep::FlowSource
        | QueryStep::FlowTarget
        | QueryStep::TargetOf
        | QueryStep::FileTargetOwnershipOf
        | QueryStep::SourceSetOf
        | QueryStep::BuildConfigurationOf
        | QueryStep::TopologyEdgesOf
        | QueryStep::GuardsOf
        | QueryStep::LocksHeldAt
        | QueryStep::FailureHandlerState
        | QueryStep::SegmentTarget
        | QueryStep::ReceiverOutcome
        | QueryStep::ReceiverEvidence
        | QueryStep::PointsToCandidates
        | QueryStep::CallShape
        | QueryStep::CallResults
        | QueryStep::ResultSubjectUses
        | QueryStep::CallArgumentGroups
        | QueryStep::CallArguments
        | QueryStep::CallBindings
        | QueryStep::CppBadStrncpySize
        | QueryStep::CppNetworkToHostFunctionAsArrayBound
        | QueryStep::CppNonConstantFormat
        | QueryStep::CppWrongNumberFormatArguments
        | QueryStep::CppTooManyFormatArguments
        | QueryStep::CppWrongTypeFormatArgument
        | QueryStep::CppNonPortablePrintf
        | QueryStep::CppOverflowingSnprintf
        | QueryStep::CallEffects
        | QueryStep::ResultContractCalls
        | QueryStep::CallResultContracts
        | QueryStep::CallResultObligations
        | QueryStep::ProcedureReturnProfile
        | QueryStep::RustMarkerImplsOf
        | QueryStep::RustPointerFindings
        | QueryStep::PythonIteratorReturnProtocol
        | QueryStep::PythonBuiltinIdentity
        | QueryStep::PythonUninitializedVariable
        | QueryStep::PythonVariableOf
        | QueryStep::PythonVariableDefinitions
        | QueryStep::PythonVariableUses
        | QueryStep::PythonVariablePeers
        | QueryStep::PythonVariableNestedLoops
        | QueryStep::PythonRaiseNotImplemented
        | QueryStep::PythonUnsafeCyclicImport
        | QueryStep::PythonCommentedOutCode
        | QueryStep::PythonDocumentation
        | QueryStep::PythonUselessClass
        | QueryStep::PythonAttributeShadowsMethod
        | QueryStep::PythonModificationOfDefaultValue
        | QueryStep::PythonOverlyComplexDelete
        | QueryStep::CallResultUse
        | QueryStep::PythonAssertionContext
        | QueryStep::TupleReturnAssignment
        | QueryStep::PythonImplicitStringConcatenation
        | QueryStep::TupleReturnGroups
        | QueryStep::LambdaForwarding
        | QueryStep::PythonFormatIssues
        | QueryStep::PythonUrlConstruction
        | QueryStep::PythonRaiseLegality
        | QueryStep::PythonSpecialMethodRaise
        | QueryStep::ResultContractUses
        | QueryStep::ResultContractOperationUses
        | QueryStep::NilnessOperations
        | QueryStep::SwitchCoverage
        | QueryStep::ClassSet
        | QueryStep::DetachedTaskTransfers
        | QueryStep::ProcedureEffects
        | QueryStep::CallableSignature
        | QueryStep::LiteralOccurrences
        | QueryStep::CallableMetrics
        | QueryStep::SignatureParameters
        | QueryStep::CallableApplicability
        | QueryStep::OverloadSelection
        | QueryStep::DirectivesOf
        | QueryStep::CppExpressions => {}
        QueryStep::BindingInitializerCallsOf
        | QueryStep::SelectedPropertyRelationsOf
        | QueryStep::FieldWritesOf
        | QueryStep::FieldReadsOf => {}
        // The default tier is omitted so a query written before the filter
        // existed keeps its canonical form and semantic hash.
        QueryStep::AbsentMember(proof) => {
            if *proof != AbsentMemberProofFilter::default() {
                object.insert(
                    QueryStepField::FindingProof.label().to_string(),
                    json!(proof.label()),
                );
            }
        }
        QueryStep::DecoratorBindings(filter) => {
            object.extend(decorator_binding_filter_to_json(filter));
        }
        QueryStep::MemberSelection
        | QueryStep::CandidateHierarchy
        | QueryStep::DispatchOutcome
        | QueryStep::DispatchTargets
        | QueryStep::MemberFamily
        | QueryStep::FamilyEdges
        | QueryStep::ClassHierarchy
        | QueryStep::ClassBases
        | QueryStep::ClassMro
        | QueryStep::MroMembers
        | QueryStep::PythonOverrides
        | QueryStep::PythonCallRelations
        | QueryStep::PythonOverrideSignatures
        | QueryStep::BindingUses
        | QueryStep::PythonComparisonConstants
        | QueryStep::PythonComparisonUsingIs
        | QueryStep::PythonComparisonUsingIsNonPortable
        | QueryStep::IdenticalOperands
        | QueryStep::PythonMissingSelf => {}
        QueryStep::DeclarationStateOf(filter) => {
            object.extend(declaration_state_filter_to_json(filter));
        }
        QueryStep::EdgesOf(filter) | QueryStep::EdgesFrom(filter) => {
            object.extend(edge_filter_to_json(filter));
        }
        QueryStep::StateEventsOf(filter) => {
            object.extend(state_event_filter_to_json(filter));
        }
        QueryStep::FlowRelationsOf(filter) => {
            object.extend(flow_relation_filter_to_json(filter));
        }
        QueryStep::ResultContractFailureUses(filter) => {
            object.extend(result_contract_failure_use_filter_to_json(filter));
        }
        QueryStep::BranchRelations(filter) => {
            object.extend(branch_relation_filter_to_json(filter));
        }
        QueryStep::CppInconsistentLoopDirection | QueryStep::CppUnsafeArrayForDaysOfTheYear => {}
        QueryStep::CppProvenance(filter) => {
            object.extend(cpp_provenance_filter_to_json(filter));
        }
        QueryStep::ContractCases { kind, depth } => {
            object.insert(
                QueryStepField::ContractCaseKind.json_label().to_owned(),
                json!(kind.label()),
            );
            object.insert(QueryStepField::Depth.label().to_owned(), json!(depth));
        }
        QueryStep::ValueTransfers {
            direction,
            port,
            depth,
        } => {
            object.insert(
                QueryStepField::ValueTransferDirection
                    .json_label()
                    .to_owned(),
                json!(direction.label()),
            );
            object.insert(
                QueryStepField::ValueTransferPort.json_label().to_owned(),
                json!(port.label()),
            );
            object.insert(QueryStepField::Depth.label().to_owned(), json!(depth));
        }
        QueryStep::GuardedPaths {
            direction,
            event,
            depth,
        } => {
            object.insert(
                QueryStepField::GuardedPathDirection.label().to_owned(),
                json!(direction.label()),
            );
            object.insert(
                QueryStepField::GuardedPathEvent.label().to_owned(),
                json!(event.label()),
            );
            object.insert(QueryStepField::Depth.label().to_owned(), json!(depth));
        }
        QueryStep::LoopRelations => {}
        QueryStep::StatementReachability => {}
        QueryStep::PendingCleanupFlows => {}
        QueryStep::ControlRelations(filter) => {
            object.extend(control_relation_filter_to_json(filter));
        }
        QueryStep::AssignmentRelations(filter) => {
            object.extend(assignment_relation_filter_to_json(filter));
        }
        QueryStep::RewritePathsOf(filter) => {
            object.extend(rewrite_path_filter_to_json(filter));
        }
        QueryStep::OccurrencesOf(filter) | QueryStep::OccurrencesIn(filter) => {
            object.extend(occurrence_filter_to_json(filter));
        }
        QueryStep::BindingsIn(filter) => {
            object.extend(binding_filter_to_json(filter));
        }
        QueryStep::CandidatesOf(filter) => {
            object.extend(candidate_filter_to_json(filter));
        }
        QueryStep::BindingOf(options) => {
            if options.include_shadowed {
                object.insert("include_shadowed".to_string(), Value::Bool(true));
            }
        }
        QueryStep::SegmentsOf(options) => {
            if options.resolved {
                object.insert("resolved".to_string(), Value::Bool(true));
            }
        }
        QueryStep::Typestate(traversal) => {
            object.insert(
                "protocol_ref".to_string(),
                json!(traversal.protocol_ref.to_string()),
            );
        }
        QueryStep::ValueFlow(traversal) => {
            object.insert(
                "plan_ref".to_string(),
                json!(traversal.plan_ref.to_string()),
            );
        }
        QueryStep::Taint(traversal) => {
            object.insert(
                "taint_ref".to_string(),
                json!(traversal.taint_ref.to_string()),
            );
        }
        QueryStep::Witness(traversal) => {
            if let Some(max_steps) = traversal.max_steps {
                object.insert("max_steps".to_string(), json!(max_steps));
            }
            if let Some(max_bytes) = traversal.max_bytes {
                object.insert("max_bytes".to_string(), json!(max_bytes));
            }
        }
        QueryStep::ReferencesOf(filter) | QueryStep::UsedBy(filter) | QueryStep::Uses(filter) => {
            if let Some(enclosing) = &filter.enclosing {
                object.insert("enclosing".to_string(), enclosing.canonical.clone());
            }
            if !filter.reference_kinds.is_empty() {
                object.insert(
                    "reference_kinds".to_string(),
                    Value::Array(
                        filter
                            .reference_kinds
                            .iter()
                            .map(|kind| json!(reference_kind_label(*kind)))
                            .collect(),
                    ),
                );
            }
            if let Some(proof) = filter.proof {
                object.insert("proof".to_string(), json!(usage_proof_label(proof)));
            }
            if filter.surface != Default::default() {
                object.insert(
                    "surface".to_string(),
                    json!(usage_surface_label(filter.surface)),
                );
            }
        }
        QueryStep::Callers(filter) | QueryStep::Callees(filter) => {
            if filter.depth.get() != 1 {
                object.insert("depth".to_string(), json!(filter.depth.get()));
            }
            if let Some(proof) = filter.proof {
                object.insert("proof".to_string(), json!(usage_proof_label(proof)));
            }
            if filter.completeness != CallTraversalCompleteness::Exhaustive {
                object.insert(
                    "completeness".to_string(),
                    json!(filter.completeness.label()),
                );
            }
        }
        QueryStep::CallSitesTo(filter) | QueryStep::CallSitesFrom(filter) => {
            if let Some(proof) = filter.proof {
                object.insert("proof".to_string(), json!(usage_proof_label(proof)));
            }
        }
        QueryStep::CallInput(selector) => match selector {
            CallInputSelector::Receiver => {
                object.insert("receiver".to_string(), Value::Bool(true));
            }
            CallInputSelector::ParameterIndex(index) => {
                object.insert("parameter_index".to_string(), json!(index));
            }
            CallInputSelector::ParameterName(name) => {
                object.insert("parameter_name".to_string(), json!(name));
            }
        },
        QueryStep::ExactExternalCallee(identity) => {
            if let Some(identity) = identity {
                object.insert("resolves_to".to_string(), call_identity_to_json(identity));
            }
        }
        QueryStep::ResolvedCall(filter) => {
            object.insert(
                "resolves_to".to_string(),
                call_identity_to_json(&filter.resolves_to),
            );
            object.insert(
                "call_proof".to_string(),
                json!(match filter.proof {
                    super::ir::ResolvedCallProof::Exact => "exact",
                    super::ir::ResolvedCallProof::Declared => "declared",
                }),
            );
            if let Some(receiver_type) = &filter.receiver_type {
                let receiver_type = match receiver_type {
                    super::ir::ResolvedCallReceiverType::Exact(identity) => {
                        call_identity_to_json(identity)
                    }
                    super::ir::ResolvedCallReceiverType::AssignableTo {
                        root,
                        resolved_identities,
                    } => json!({
                        "assignable_to": call_identity_to_json(root),
                        "resolved_identities": resolved_identities,
                    }),
                };
                object.insert("receiver_type".to_string(), receiver_type);
            }
        }
        QueryStep::ResolvedValue(filter) => {
            object.insert(
                "resolves_to".to_string(),
                call_identity_to_json(&filter.resolves_to),
            );
            object.insert("call_proof".to_string(), json!("exact"));
            if let Some(access) = filter.access {
                object.insert("access".to_string(), json!(access.label()));
            }
        }
        QueryStep::SiblingArgument {
            selector,
            predicates,
        } => {
            match selector {
                CallArgumentSelector::FormalName(name) => {
                    object.insert("formal_name".to_owned(), json!(name));
                }
                CallArgumentSelector::FormalIndex(index) => {
                    object.insert("formal_index".to_owned(), json!(index));
                }
                CallArgumentSelector::FormalAnnotationType(_) => {
                    unreachable!("sibling selector validated")
                }
            }
            object.insert(
                "where".to_owned(),
                Value::Array(predicates.iter().map(row_predicate_to_json).collect()),
            );
        }
        QueryStep::CallArgument(selector) => match selector {
            CallArgumentSelector::FormalName(name) => {
                object.insert("formal_name".to_string(), json!(name));
            }
            CallArgumentSelector::FormalIndex(index) => {
                object.insert("formal_index".to_string(), json!(index));
            }
            CallArgumentSelector::FormalAnnotationType(name) => {
                object.insert("formal_annotation_type".to_string(), json!(name));
            }
        },
        QueryStep::JsxAttributeValue(traversal) => {
            if let Some(identity) = traversal.identity {
                object.insert("identity".to_string(), json!(identity.label()));
            }
            if let Some(element_name) = &traversal.element_name {
                object.insert("element_name".to_string(), json!(element_name));
            }
            if let Some(property_name) = &traversal.property_name {
                object.insert("property_name".to_string(), json!(property_name));
            }
        }
        QueryStep::ReceiverTargets(filter)
        | QueryStep::PointsTo(filter)
        | QueryStep::MemberTargets(filter) => {
            if let Some(capture) = &filter.capture {
                object.insert("capture".to_string(), json!(capture));
            }
            if !filter.member_form.is_empty() {
                object.insert("member_form".to_string(), json!(filter.member_form));
            }
            if let Some(trivial_property) = filter.trivial_property {
                object.insert("trivial_property".to_string(), json!(trivial_property));
            }
        }
        QueryStep::FieldWriteValue(filter) => {
            if let Some(receiver_identity_id) = &filter.receiver_identity_id {
                object.insert(
                    "receiver_identity_id".to_string(),
                    json!(receiver_identity_id),
                );
            }
            if let Some(member_target_id) = &filter.member_target_id {
                object.insert("member_target_id".to_string(), json!(member_target_id));
            }
        }
        QueryStep::KeyedReadValue(filter) => {
            object.insert("runtime".to_string(), json!(filter.runtime));
            object.insert("global".to_string(), json!(filter.global));
            object.insert("container".to_string(), json!(filter.container));
            match filter.key.as_ref() {
                Some(KeyedReadKeySelector::ExactProperty(property)) => {
                    object.insert("property".to_string(), json!(property));
                }
                Some(KeyedReadKeySelector::ExactIndex(index)) => {
                    object.insert("index".to_string(), json!(index));
                }
                Some(KeyedReadKeySelector::StaticProperty) => {
                    object.insert("key_kind".to_string(), json!("static-property"));
                }
                Some(KeyedReadKeySelector::StaticIndexRange { min, max }) => {
                    object.insert("key_kind".to_string(), json!("static-index"));
                    if let Some(min) = min {
                        object.insert("index_min".to_string(), json!(min));
                    }
                    if let Some(max) = max {
                        object.insert("index_max".to_string(), json!(max));
                    }
                }
                None => {}
            }
            if filter.pristine_input {
                object.insert("source_origin".to_string(), json!("pristine_input"));
            }
        }
    }
    Value::Object(object)
}

fn row_literal_to_json(literal: &super::ir::QueryRowLiteral) -> Value {
    match literal {
        super::ir::QueryRowLiteral::String(value) => json!({ "string": value }),
        super::ir::QueryRowLiteral::StringList(values) => json!({ "string_list": values }),
        super::ir::QueryRowLiteral::IntegerList(values) => json!({ "integer_list": values }),
        super::ir::QueryRowLiteral::Integer(value) => json!({ "integer": value }),
        super::ir::QueryRowLiteral::Boolean(value) => json!({ "boolean": value }),
        super::ir::QueryRowLiteral::SiteNull => json!({ "site_null": true }),
        super::ir::QueryRowLiteral::ConstrainedEnum(value) => json!({ "enum": value }),
    }
}

fn row_predicate_to_json(predicate: &super::ir::QueryRowPredicate) -> Value {
    let mut object = Map::new();
    object.insert("field".to_string(), json!(predicate.field));
    object.insert(
        "op".to_string(),
        json!(predicate.op.label().replace('-', "_")),
    );
    match &predicate.operand {
        super::ir::QueryRowPredicateOperand::Literal(value) => {
            object.insert("value".to_string(), row_literal_to_json(value));
        }
        super::ir::QueryRowPredicateOperand::Field(field) => {
            object.insert("value".to_string(), json!({ "field": field }));
        }
        super::ir::QueryRowPredicateOperand::Set(values) => {
            object.insert(
                "values".to_string(),
                Value::Array(values.iter().map(row_literal_to_json).collect()),
            );
        }
        super::ir::QueryRowPredicateOperand::None => {}
    }
    Value::Object(object)
}

fn instantiated_type_to_json(value: &super::ir::InstantiatedType) -> Value {
    let mut object = Map::new();
    object.insert(
        "identity".to_owned(),
        call_identity_to_json(&value.identity),
    );
    if !value.arguments.is_empty() {
        object.insert(
            "arguments".to_owned(),
            Value::Array(
                value
                    .arguments
                    .iter()
                    .map(instantiated_type_to_json)
                    .collect(),
            ),
        );
    }
    if !value.resolved_identities.is_empty() {
        object.insert(
            "resolved_identities".to_owned(),
            Value::Array(
                value
                    .resolved_identities
                    .iter()
                    .map(|identity| {
                        call_identity_to_json(&CallIdentity::Qualified {
                            value: String::new(),
                            source_range: None,
                            resolved: Some(identity.clone()),
                        })
                    })
                    .collect(),
            ),
        );
    }
    Value::Object(object)
}

fn call_identity_to_json(identity: &CallIdentity) -> Value {
    match identity {
        CallIdentity::Stable(identity) => json!({ "stable": identity }),
        CallIdentity::Qualified {
            value,
            resolved: None,
            ..
        } => json!({ "qualified": value }),
        CallIdentity::Qualified {
            resolved: Some(resolved),
            ..
        } => {
            let mut value = match resolved.kind {
                super::ir::ResolvedCallIdentityKind::WorkspaceDeclaration => {
                    json!({ "workspace_declaration": resolved.identity })
                }
                super::ir::ResolvedCallIdentityKind::ActiveSemanticModel => {
                    json!({ "active_semantic_model": resolved.identity })
                }
                super::ir::ResolvedCallIdentityKind::PossibleSemanticModel => {
                    json!({ "possible_semantic_model": resolved.identity })
                }
            };
            if let Some(name) = &resolved.callable_name {
                value
                    .as_object_mut()
                    .expect("identity object")
                    .insert("callable_name".to_owned(), json!(name));
            }
            value
        }
    }
}

impl QueryStep {
    pub fn to_canonical_json(&self) -> Value {
        query_step_to_json(self)
    }
}

fn kind_list_to_json(kinds: &[NormalizedKind]) -> Value {
    if kinds.len() == 1 {
        json!(kinds[0].label())
    } else {
        Value::Array(kinds.iter().map(|kind| json!(kind.label())).collect())
    }
}

fn visibility_list_to_json(visibilities: &[DeclaredVisibility]) -> Value {
    if visibilities.len() == 1 {
        json!(visibilities[0].label())
    } else {
        Value::Array(
            visibilities
                .iter()
                .map(|visibility| json!(visibility.label()))
                .collect(),
        )
    }
}

pub(super) fn pattern_to_json(pattern: &Pattern) -> Value {
    let mut object = Map::new();
    if !pattern.kinds.is_empty() {
        object.insert("kind".to_string(), kind_list_to_json(&pattern.kinds));
    }
    if !pattern.not_kinds.is_empty() {
        object.insert(
            "not_kind".to_string(),
            kind_list_to_json(&pattern.not_kinds),
        );
    }
    if let Some(predicate) = &pattern.name {
        object.insert("name".to_string(), string_predicate_to_json(predicate));
    }
    if let Some(predicate) = &pattern.string_value {
        object.insert(
            "string_value".to_string(),
            string_predicate_to_json(predicate),
        );
    }
    if let Some(predicate) = &pattern.text {
        object.insert("text".to_string(), string_predicate_to_json(predicate));
    }
    if let Some(value) = pattern.boolean_value {
        object.insert("boolean_value".to_string(), Value::Bool(value));
    }
    if let Some(value) = pattern.parenthesized {
        object.insert("parenthesized".to_string(), Value::Bool(value));
    }
    if let Some(value) = &pattern.integer_value {
        object.insert("integer_value".to_string(), Value::String(value.clone()));
    }
    if let Some(value) = pattern.duplicate_key {
        object.insert("duplicate_key".to_string(), Value::Bool(value));
    }
    if let Some(value) = pattern.integer_has_any_bits {
        object.insert("integer_has_any_bits".to_string(), json!(value));
    }
    if let Some(value) = pattern.integer_has_all_bits {
        object.insert("integer_has_all_bits".to_string(), json!(value));
    }
    if let Some(value) = pattern.integer_has_no_bits {
        object.insert("integer_has_no_bits".to_string(), json!(value));
    }
    if let Some(value) = pattern.index {
        object.insert("index".to_string(), json!(value));
    }
    if let Some(value) = pattern.unsafe_context {
        object.insert("unsafe_context".to_string(), Value::Bool(value));
    }
    if let Some(value) = pattern.is_async {
        object.insert("async".to_string(), Value::Bool(value));
    }
    if let Some(value) = pattern.modifier {
        object.insert("modifier".to_string(), json!(value.label()));
    }
    if let Some(value) = &pattern.type_kind {
        object.insert("type_kind".to_string(), json!(value));
    }
    if let Some(value) = pattern.assignment_target_kind {
        object.insert(
            "assignment_target_kind".to_string(),
            Value::String(value.label().to_string()),
        );
    }
    if let Some(value) = pattern.assignment_value_kind {
        object.insert(
            "assignment_value_kind".to_string(),
            Value::String(value.label().to_string()),
        );
    }
    if let Some(value) = pattern.assignment_target_unstarred_count {
        object.insert(
            "assignment_target_unstarred_count".to_string(),
            json!(value),
        );
    }
    if let Some(value) = pattern.assignment_value_unstarred_count {
        object.insert("assignment_value_unstarred_count".to_string(), json!(value));
    }
    if let Some(value) = pattern.assignment_target_starred {
        object.insert("assignment_target_starred".to_string(), Value::Bool(value));
    }
    if let Some(value) = pattern.assignment_value_starred {
        object.insert("assignment_value_starred".to_string(), Value::Bool(value));
    }
    if let Some(value) = pattern.assignment_unstarred_count_mismatch {
        object.insert(
            "assignment_unstarred_count_mismatch".to_string(),
            Value::Bool(value),
        );
    }
    if let Some(rule) = pattern.language_rule {
        object.insert("language_rule".to_string(), json!(rule.label()));
    }
    if let Some(state) = pattern.body_state {
        object.insert("body_state".to_string(), json!(state.label()));
    }
    if let Some(owner) = pattern.body_owner {
        object.insert("body_owner".to_string(), json!(owner.label()));
    }
    if let Some(arity) = &pattern.arity {
        object.insert("arity".to_string(), arity_to_json(arity));
    }
    if let Some(count) = &pattern.count {
        let mut spec = Map::new();
        spec.insert("role".to_string(), json!(count.role.label()));
        spec.insert("pattern".to_string(), pattern_to_json(&count.pattern));
        if count.min != 0 || count.max.is_none() {
            spec.insert("min".to_string(), json!(count.min));
        }
        if let Some(max) = count.max {
            spec.insert("max".to_string(), json!(max));
        }
        object.insert("count".to_string(), Value::Object(spec));
    }
    if !pattern.visibility.is_empty() {
        object.insert(
            "visibility".to_string(),
            visibility_list_to_json(&pattern.visibility),
        );
    }
    if let Some(predicate) = &pattern.parameter_type {
        object.insert(
            "parameter_type".to_string(),
            string_predicate_to_json(predicate),
        );
    }
    if let Some(capture) = &pattern.capture {
        object.insert("capture".to_string(), json!(capture));
    }
    if let Some(sub) = &pattern.has {
        object.insert("has".to_string(), pattern_to_json(sub));
    }
    if let Some(sub) = &pattern.each {
        object.insert("each".to_string(), pattern_to_json(sub));
    }
    if !pattern.argument_modes.is_empty() {
        object.insert(
            "argument_mode".to_string(),
            Value::Array(
                pattern
                    .argument_modes
                    .iter()
                    .map(|mode| {
                        json!(match mode {
                            ArgumentMode::Plain => "plain",
                            ArgumentMode::Spread => "spread",
                            ArgumentMode::Ref => "ref",
                            ArgumentMode::Out => "out",
                            ArgumentMode::In => "in",
                        })
                    })
                    .collect(),
            ),
        );
    }
    if let Some(constraint) = &pattern.qualifying_type {
        object.insert(
            "qualifying_type".to_owned(),
            instantiated_type_to_json(constraint),
        );
    }
    if let Some(sub) = &pattern.local_value {
        object.insert("local_value".to_string(), pattern_to_json(sub));
    }
    if let Some(sub) = &pattern.not_has {
        object.insert("not_has".to_string(), pattern_to_json(sub));
    }
    if let Some(sub) = &pattern.not {
        object.insert("not".to_string(), pattern_to_json(sub));
    }
    if !pattern.all.is_empty() {
        object.insert(
            "all".to_string(),
            Value::Array(pattern.all.iter().map(pattern_to_json).collect()),
        );
    }
    if !pattern.any.is_empty() {
        object.insert(
            "any".to_string(),
            Value::Array(pattern.any.iter().map(pattern_to_json).collect()),
        );
    }
    for &role in Role::single_target_roles() {
        if let Some(sub) = pattern.single_role_pattern(role) {
            object.insert(role.label().to_string(), pattern_to_json(sub));
        }
    }
    for &role in Role::list_target_roles() {
        let patterns = pattern.list_role_patterns(role);
        if !patterns.is_empty() {
            object.insert(
                role.label().to_string(),
                Value::Array(patterns.iter().map(pattern_to_json).collect()),
            );
        }
    }
    if !pattern.kwargs.is_empty() {
        let mut kwargs = Map::new();
        for (keyword, sub) in &pattern.kwargs {
            kwargs.insert(keyword.clone(), pattern_to_json(sub));
        }
        object.insert(Role::Kwarg.label().to_string(), Value::Object(kwargs));
    }
    Value::Object(object)
}

fn string_predicate_to_json(predicate: &StringPredicate) -> Value {
    match predicate {
        StringPredicate::Exact(text) => json!(text),
        StringPredicate::Regex(regex) => json!({ "regex": regex.as_str() }),
    }
}

/// Render an arity constraint as the exact-count number when both inclusive
/// bounds coincide, or a `{ "min", "max" }` object that omits an open side.
fn arity_to_json(arity: &ArityConstraint) -> Value {
    if let (Some(min), Some(max)) = (arity.min, arity.max)
        && min == max
    {
        return json!(min);
    }
    let mut object = Map::new();
    if let Some(min) = arity.min {
        object.insert("min".to_string(), json!(min));
    }
    if let Some(max) = arity.max {
        object.insert("max".to_string(), json!(max));
    }
    Value::Object(object)
}

pub fn dependency_evidence_seed_to_json(
    seed: &super::DependencyEvidenceSeed,
) -> Map<String, Value> {
    let mut object = Map::new();
    if !seed.where_globs.is_empty() {
        object.insert("where".into(), path_scope_to_json(&seed.where_globs));
    }
    object.insert(
        "dependency_evidence".into(),
        serde_json::to_value(&seed.filter).expect("dependency filters serialize"),
    );
    object
}

#[cfg(test)]
mod identity_contracts;
