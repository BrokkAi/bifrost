//! Deterministic JSON projections of parsed RQLP authoring documents.
//!
//! Normalized authored JSON preserves file, catalog, and directory references.
//! A second, fallible projection is available only for a closed inline/local
//! document. Neither projection computes or claims a final loaded-policy hash;
//! dependencies remain the workspace loader's responsibility.

use std::{cmp::Ordering, collections::HashSet, fmt};

use brokk_bifrost_analysis::analyzer::usages::UsageHitSurface;
use serde_json::{Map, Value, json};

use super::definition::*;
use super::source::ParsedRqlpDocument;

impl ParsedRqlpDocument {
    /// Project this parser-validated, closed inline/local document into
    /// canonical semantic JSON.
    pub fn to_inline_local_canonical_semantic_json(
        &self,
    ) -> Result<Value, InlineLocalSemanticProjectionError> {
        self.document().to_inline_local_canonical_semantic_json()
    }
}

impl RqlpDocument {
    /// Project this parsed document into deterministic normalized authoring
    /// JSON without resolving any workspace or catalog dependency. This is a
    /// non-validating debug/authoring projection and is never a semantic-hash
    /// input; callers that construct the public authoring graph directly can
    /// therefore serialize incomplete or invalid values here.
    pub fn to_normalized_authored_json(&self) -> Value {
        match self {
            Self::Policy { definition } => policy_definition_to_json(definition),
            Self::Endpoint { definition } => endpoint_definition_to_json(definition),
            Self::EndpointSet { definition } => endpoint_set_document_to_json(definition),
            Self::DeclarationSelection { definition } => {
                declaration_selection_document_to_json(definition)
            }
        }
    }

    /// Project a closed, fully inline/local document into canonical semantic
    /// JSON. This deliberately returns an error while any workspace selector,
    /// catalog, endpoint-set, or cross-document precedence dependency remains.
    ///
    /// This projection is semantic content only. It neither computes nor
    /// claims a final loaded-policy semantic hash; that identity remains the
    /// responsibility of the workspace loader after composition.
    pub(crate) fn to_inline_local_canonical_semantic_json(
        &self,
    ) -> Result<Value, InlineLocalSemanticProjectionError> {
        ensure_inline_local_document(self)?;
        let mut value = self.to_normalized_authored_json();
        remove_inline_selector_source_tags(&mut value);
        Ok(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InlineLocalSemanticProjectionError {
    FileSelector { path: String },
    EndpointSetFile { path: String },
    CatalogReference { name: String, version: u32 },
    WildcardCatalogReference,
    MatchDirectory { path: String },
    ExactEndpointSet { endpoint_ids: Vec<String> },
    MatchEndpointReference { endpoint_id: String },
    DanglingLocalEndpointReference { entry_id: String },
    DanglingSelectorReference { path: String },
    EndpointSupersedes { endpoint_id: String },
    EndpointPredicateRequiresComposition,
}

impl fmt::Display for InlineLocalSemanticProjectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileSelector { path } => {
                write!(formatter, "RQL file selector `{path}` has not been loaded")
            }
            Self::EndpointSetFile { path } => {
                write!(formatter, "endpoint-set file `{path}` has not been loaded")
            }
            Self::WildcardCatalogReference => {
                formatter.write_str("wildcard catalog has not been composed")
            }
            Self::CatalogReference { name, version } => {
                write!(
                    formatter,
                    "catalog `{name}` version {version} has not been composed"
                )
            }
            Self::MatchDirectory { path } => {
                write!(formatter, "endpoint directory `{path}` has not been loaded")
            }
            Self::ExactEndpointSet { endpoint_ids } => write!(
                formatter,
                "exact endpoint set [{}] has not been resolved",
                endpoint_ids.join(", ")
            ),
            Self::MatchEndpointReference { endpoint_id } => write!(
                formatter,
                "match endpoint `{endpoint_id}` has not been resolved"
            ),
            Self::DanglingLocalEndpointReference { entry_id } => write!(
                formatter,
                "local endpoint `{entry_id}` is not declared by this policy"
            ),
            Self::DanglingSelectorReference { path } => {
                write!(
                    formatter,
                    "selector evidence reference `{path}` is not declared"
                )
            }
            Self::EndpointSupersedes { endpoint_id } => write!(
                formatter,
                "superseded endpoint `{endpoint_id}` has not been resolved"
            ),
            Self::EndpointPredicateRequiresComposition => formatter.write_str(
                "endpoint predicates require loaded endpoint identities and composition",
            ),
        }
    }
}

impl std::error::Error for InlineLocalSemanticProjectionError {}

fn ensure_inline_local_document(
    document: &RqlpDocument,
) -> Result<(), InlineLocalSemanticProjectionError> {
    match document {
        RqlpDocument::Policy { definition } => ensure_inline_local_policy(definition),
        RqlpDocument::Endpoint { definition } => {
            ensure_inline_selector(&definition.selector)?;
            if let Some(endpoint_id) = definition.supersedes.first() {
                return Err(InlineLocalSemanticProjectionError::EndpointSupersedes {
                    endpoint_id: endpoint_id.to_string(),
                });
            }
            Ok(())
        }
        RqlpDocument::EndpointSet { definition } => {
            ensure_inline_local_taint(&definition.spec, &HashSet::new())
        }
        // Every declaration is an inline selector by construction.
        RqlpDocument::DeclarationSelection { .. } => Ok(()),
    }
}

fn ensure_inline_local_policy(
    definition: &PolicyDefinition,
) -> Result<(), InlineLocalSemanticProjectionError> {
    let selector_paths = policy_selector_paths(definition);
    let local_endpoint_ids = match &definition.analysis {
        PolicyAnalysis::Match { spec } => {
            ensure_inline_selector(&spec.selector)?;
            for guard in &spec.guards.barriers {
                for (_, selector) in guard.selectors(TAINT_SET_SEGMENTS) {
                    ensure_inline_selector(selector)?;
                }
            }
            HashSet::new()
        }
        PolicyAnalysis::Taint { spec } | PolicyAnalysis::Flow { spec } => {
            let local_endpoint_ids = taint_local_endpoint_ids(spec);
            ensure_inline_local_taint(spec, &local_endpoint_ids)?;
            local_endpoint_ids
        }
        PolicyAnalysis::Typestate { spec } => {
            let local_endpoint_ids = spec
                .subjects
                .entries
                .iter()
                .map(|subject| subject.id.as_str())
                .collect::<HashSet<_>>();
            ensure_inline_local_typestate(spec, &local_endpoint_ids)?;
            local_endpoint_ids
        }
        PolicyAnalysis::Assertion { spec } => {
            if let Some(plan) = &spec.relational {
                for binding in &plan.bindings {
                    let RowBindingSource::Query(selector) = &binding.source;
                    ensure_inline_selector(selector)?;
                }
            } else {
                ensure_inline_selector(&spec.subject)?;
            }
            HashSet::new()
        }
    };

    if let Some(classification) = &definition.classification
        && let Some(cvss) = &classification.cvss
    {
        for rule in &cvss.metric_rules {
            for reference in rule.evidence_refs() {
                match reference {
                    PolicyEvidenceRef::PolicySelf => {}
                    PolicyEvidenceRef::Endpoint { endpoint } => {
                        ensure_local_endpoint_ref(endpoint, &local_endpoint_ids)?;
                    }
                    PolicyEvidenceRef::Selector { path }
                        if !selector_paths.contains(path.as_str()) =>
                    {
                        return Err(
                            InlineLocalSemanticProjectionError::DanglingSelectorReference {
                                path: path.to_string(),
                            },
                        );
                    }
                    PolicyEvidenceRef::Selector { .. } => {}
                }
            }
        }
    }
    Ok(())
}

fn policy_selector_paths(definition: &PolicyDefinition) -> HashSet<String> {
    let mut paths = HashSet::new();
    match &definition.analysis {
        PolicyAnalysis::Match { spec } => {
            paths.insert("/analysis/selector".to_string());
            for guard in &spec.guards.barriers {
                paths.extend(
                    guard
                        .selectors(TAINT_SET_SEGMENTS)
                        .into_iter()
                        .map(|(path, _)| path),
                );
            }
        }
        PolicyAnalysis::Taint { spec } | PolicyAnalysis::Flow { spec } => {
            let segments = definition.analysis.set_segments();
            for guard in &spec.guards.barriers {
                paths.extend(guard.selectors(segments).into_iter().map(|(path, _)| path));
            }
            if let Some(without) = &spec.without_flow {
                for guard in &without.guards.barriers {
                    paths.extend(
                        guard
                            .selectors(WITHOUT_FLOW_SET_SEGMENTS)
                            .into_iter()
                            .map(|(path, _)| path),
                    );
                }
            }
            extend_taint_selector_paths(&mut paths, segments.sources, &spec.sources.entries);
            extend_taint_selector_paths(&mut paths, segments.sinks, &spec.sinks.entries);
            extend_taint_selector_paths(&mut paths, segments.sanitizers, &spec.sanitizers.entries);
            for entry in &spec.sanitizers.entries {
                let base = format!(
                    "/analysis/{}/entries/{}/selector",
                    segments.sanitizers,
                    json_pointer_segment(entry.id.as_str())
                );
                for (index, _) in entry.kind.requirement_selectors() {
                    paths.insert(sanitizer_requirement_selector_path(&base, index));
                }
            }
            extend_taint_selector_paths(
                &mut paths,
                segments.entry_points,
                &spec.entry_points.entries,
            );
            extend_taint_selector_paths(&mut paths, segments.transforms, &spec.transforms.entries);
            extend_taint_selector_paths(
                &mut paths,
                segments.external_models,
                &spec.external_models.entries,
            );
            extend_taint_selector_paths(&mut paths, segments.stores, &spec.store_writes);
            extend_taint_selector_paths(&mut paths, segments.stores, &spec.store_reads);
        }
        PolicyAnalysis::Typestate { spec } => {
            paths.extend(spec.subjects.entries.iter().map(|subject| {
                format!(
                    "/analysis/subjects/entries/{}/selector",
                    json_pointer_segment(subject.id.as_str())
                )
            }));
            paths.extend(
                spec.automaton
                    .transfers
                    .iter()
                    .map(|transfer| typestate_transfer_selector_path(&transfer.id)),
            );
            paths.extend(
                spec.automaton
                    .events
                    .iter()
                    .filter(|event| matches!(event.trigger, TypestateEventTrigger::Calls { .. }))
                    .map(|event| typestate_event_selector_path(&event.id)),
            );
        }
        PolicyAnalysis::Assertion { spec } => {
            if let Some(plan) = &spec.relational {
                paths.extend(
                    plan.bindings
                        .iter()
                        .filter(|binding| matches!(binding.source, RowBindingSource::Query(_)))
                        .map(|binding| relational_binding_selector_path(&binding.name)),
                );
            } else {
                paths.insert(ASSERTION_SUBJECT_SELECTOR_PATH.to_string());
            }
        }
    }
    paths
}

fn extend_taint_selector_paths<T: TaintSelectorEntry>(
    paths: &mut HashSet<String>,
    set_name: &str,
    entries: &[T],
) {
    paths.extend(entries.iter().map(|entry| {
        super::resolved::taint_entry_selector_path(set_name, entry.entry_id().as_str())
    }));
}

trait TaintSelectorEntry {
    fn entry_id(&self) -> &TaintEntryId;
}

macro_rules! impl_taint_selector_entry {
    ($($type:ty),+ $(,)?) => {
        $(
            impl TaintSelectorEntry for $type {
                fn entry_id(&self) -> &TaintEntryId {
                    &self.id
                }
            }
        )+
    };
}

impl_taint_selector_entry!(
    TaintSourceSpec,
    TaintSinkSpec,
    TaintSanitizerSpec,
    TaintEntryPointSpec,
    TaintTransformSpec,
    TaintExternalModelSpec,
    TaintStoreWriteSpec,
    TaintStoreReadSpec,
);

fn ensure_inline_local_taint(
    spec: &TaintPolicySpec,
    local_endpoint_ids: &HashSet<&str>,
) -> Result<(), InlineLocalSemanticProjectionError> {
    ensure_local_endpoint_set(&spec.sources)?;
    ensure_local_endpoint_set(&spec.sinks)?;
    ensure_local_endpoint_set(&spec.sanitizers)?;
    ensure_local_endpoint_set(&spec.barriers)?;
    ensure_local_endpoint_set(&spec.entry_points)?;
    ensure_local_endpoint_set(&spec.transforms)?;
    ensure_local_endpoint_set(&spec.external_models)?;

    for source in &spec.sources.entries {
        ensure_inline_selector(&source.selector)?;
    }
    for sink in &spec.sinks.entries {
        ensure_inline_selector(&sink.selector)?;
    }
    for guard in &spec.guards.barriers {
        for (_, selector) in guard.selectors(TAINT_SET_SEGMENTS) {
            ensure_inline_selector(selector)?;
        }
    }
    for sanitizer in &spec.sanitizers.entries {
        ensure_inline_selector(&sanitizer.selector)?;
        for (_, selector) in sanitizer.kind.requirement_selectors() {
            ensure_inline_selector(selector)?;
        }
    }
    for entry_point in &spec.entry_points.entries {
        ensure_inline_selector(&entry_point.selector)?;
    }
    for transform in &spec.transforms.entries {
        ensure_inline_selector(&transform.selector)?;
    }
    for model in &spec.external_models.entries {
        ensure_inline_selector(&model.selector)?;
    }
    for write in &spec.store_writes {
        ensure_inline_selector(&write.selector)?;
    }
    for read in &spec.store_reads {
        ensure_inline_selector(&read.selector)?;
    }
    if let Some(reference) = spec.store_include_files.first() {
        return Err(InlineLocalSemanticProjectionError::EndpointSetFile {
            path: reference.path.as_str().to_string(),
        });
    }
    for combination in &spec.finding_combinations {
        ensure_local_endpoint_predicate(&combination.source, local_endpoint_ids)?;
        ensure_local_endpoint_predicate(&combination.sink, local_endpoint_ids)?;
    }
    Ok(())
}

fn ensure_inline_local_typestate(
    spec: &TypestatePolicySpec,
    local_endpoint_ids: &HashSet<&str>,
) -> Result<(), InlineLocalSemanticProjectionError> {
    for reference in &spec.subjects.include_matches {
        ensure_resolved_match_endpoint_set(reference)?;
    }
    for subject in &spec.subjects.entries {
        ensure_inline_selector(&subject.selector)?;
    }
    for transfer in &spec.automaton.transfers {
        ensure_inline_selector(&transfer.selector)?;
    }
    for event in &spec.automaton.events {
        match &event.trigger {
            TypestateEventTrigger::Calls { selector, .. } => ensure_inline_selector(selector)?,
            TypestateEventTrigger::MatchEndpoints { set, .. } => {
                ensure_resolved_match_endpoint_set(set)?
            }
            TypestateEventTrigger::SemanticEvent { .. } => {}
        }
        if let Some(predicate) = &event.applies_to_subjects {
            ensure_local_endpoint_predicate(predicate, local_endpoint_ids)?;
        }
    }
    for expectation in &spec.automaton.terminal_expectations {
        if let TypestateTerminalTrigger::MatchEndpoints { set, .. } = &expectation.trigger {
            ensure_resolved_match_endpoint_set(set)?;
        }
        if let Some(predicate) = &expectation.applies_to_subjects {
            ensure_local_endpoint_predicate(predicate, local_endpoint_ids)?;
        }
    }
    Ok(())
}

fn ensure_local_endpoint_set<T>(
    set: &TaintEndpointSet<T>,
) -> Result<(), InlineLocalSemanticProjectionError> {
    if let Some(reference) = set.include_files.first() {
        return Err(InlineLocalSemanticProjectionError::EndpointSetFile {
            path: reference.path.as_str().to_string(),
        });
    }
    if let Some(reference) = set.include_sets.first() {
        return Err(catalog_projection_error(reference));
    }
    if let Some(reference) = set.include_matches.first() {
        ensure_resolved_match_endpoint_set(reference)?;
    }
    Ok(())
}

fn ensure_resolved_match_endpoint_set(
    reference: &MatchEndpointSetRef,
) -> Result<(), InlineLocalSemanticProjectionError> {
    match reference {
        MatchEndpointSetRef::Directory { reference } => {
            Err(InlineLocalSemanticProjectionError::MatchDirectory {
                path: reference.path.as_str().to_string(),
            })
        }
        MatchEndpointSetRef::Exact { endpoint_ids } => {
            Err(InlineLocalSemanticProjectionError::ExactEndpointSet {
                endpoint_ids: endpoint_ids.iter().map(ToString::to_string).collect(),
            })
        }
    }
}

fn ensure_local_endpoint_predicate(
    predicate: &EndpointPredicate,
    local_endpoint_ids: &HashSet<&str>,
) -> Result<(), InlineLocalSemanticProjectionError> {
    match predicate {
        EndpointPredicate::Exact { endpoints } => {
            for endpoint in endpoints {
                ensure_local_endpoint_ref(endpoint, local_endpoint_ids)?;
            }
        }
        EndpointPredicate::Categories { .. } => {}
    }
    Err(InlineLocalSemanticProjectionError::EndpointPredicateRequiresComposition)
}

fn ensure_local_endpoint_ref(
    reference: &EndpointRef,
    local_endpoint_ids: &HashSet<&str>,
) -> Result<(), InlineLocalSemanticProjectionError> {
    match reference {
        EndpointRef::Local { entry_id } if local_endpoint_ids.contains(entry_id.as_str()) => Ok(()),
        EndpointRef::Local { entry_id } => Err(
            InlineLocalSemanticProjectionError::DanglingLocalEndpointReference {
                entry_id: entry_id.to_string(),
            },
        ),
        EndpointRef::Catalog { catalog, .. } => Err(catalog_projection_error(catalog)),
        EndpointRef::MatchEndpoint { endpoint_id } => {
            Err(InlineLocalSemanticProjectionError::MatchEndpointReference {
                endpoint_id: endpoint_id.to_string(),
            })
        }
    }
}

fn taint_local_endpoint_ids(spec: &TaintPolicySpec) -> HashSet<&str> {
    spec.sources
        .entries
        .iter()
        .map(|entry| entry.id.as_str())
        .chain(spec.sinks.entries.iter().map(|entry| entry.id.as_str()))
        .chain(
            spec.sanitizers
                .entries
                .iter()
                .map(|entry| entry.id.as_str()),
        )
        .chain(
            spec.entry_points
                .entries
                .iter()
                .map(|entry| entry.id.as_str()),
        )
        .chain(
            spec.transforms
                .entries
                .iter()
                .map(|entry| entry.id.as_str()),
        )
        .chain(
            spec.external_models
                .entries
                .iter()
                .map(|entry| entry.id.as_str()),
        )
        .chain(spec.store_writes.iter().map(|entry| entry.id.as_str()))
        .chain(spec.store_reads.iter().map(|entry| entry.id.as_str()))
        .collect()
}

fn ensure_inline_selector(
    selector: &PolicySelector,
) -> Result<(), InlineLocalSemanticProjectionError> {
    match selector {
        PolicySelector::Inline { .. } => Ok(()),
        PolicySelector::File { path, .. }
        | PolicySelector::DeclarationSelection(DeclarationSelectionReference { path, .. }) => {
            Err(InlineLocalSemanticProjectionError::FileSelector {
                path: path.as_str().to_string(),
            })
        }
    }
}

fn remove_inline_selector_source_tags(value: &mut Value) {
    match value {
        Value::Array(values) => {
            for value in values {
                remove_inline_selector_source_tags(value);
            }
        }
        Value::Object(object) => {
            let is_inline_selector = object.len() == 3
                && object.get("type").and_then(Value::as_str) == Some("inline")
                && object.contains_key("schema_version")
                && object.contains_key("query");
            if is_inline_selector {
                object.remove("type");
            }
            for value in object.values_mut() {
                remove_inline_selector_source_tags(value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn policy_definition_to_json(definition: &PolicyDefinition) -> Value {
    let mut object = Map::new();
    insert(&mut object, "type", json!("policy"));
    insert(
        &mut object,
        "schema_version",
        json!(definition.schema_version.version),
    );
    insert(&mut object, "id", json!(definition.metadata.id.as_str()));
    insert(&mut object, "name", json!(definition.metadata.name));
    insert(
        &mut object,
        "message",
        policy_message_to_json(&definition.metadata.message),
    );
    insert(
        &mut object,
        "severity",
        policy_severity_to_json(&definition.metadata.severity),
    );
    insert_option(
        &mut object,
        "description",
        definition
            .metadata
            .description
            .as_ref()
            .map(|value| json!(value)),
    );
    insert_option(
        &mut object,
        "help_uri",
        definition
            .metadata
            .help_uri
            .as_ref()
            .map(|value| json!(value)),
    );
    insert(
        &mut object,
        "tags",
        string_set(definition.metadata.tags.iter().map(String::as_str)),
    );
    insert_option(
        &mut object,
        "coverage",
        definition
            .metadata
            .proven_subset_reason
            .as_ref()
            .map(|reason| json!({"type": "proven_subset", "reason": reason})),
    );
    insert_option(
        &mut object,
        "certainty",
        definition
            .metadata
            .certainty_reason
            .as_ref()
            .map(|reason| json!({"type": "possible", "reason": reason})),
    );
    insert(
        &mut object,
        "analysis",
        policy_analysis_to_json(&definition.analysis),
    );
    // Omitted when the policy did not declare it, and when it declared the
    // default. Either way the projection -- and therefore the semantic hash --
    // of every policy authored before the record existed is unchanged.
    insert_option(
        &mut object,
        "on_unknown",
        (definition.on_unknown.verdict != UnknownVerdict::Abstain)
            .then(|| json!({ "verdict": definition.on_unknown.verdict.label() })),
    );
    insert_option(
        &mut object,
        "completion",
        definition
            .completion_on_depth_bound_reached
            .then(|| json!({ "inconclusive_on": ["depth_bound_reached"] })),
    );
    insert_option(
        &mut object,
        "classification",
        definition
            .classification
            .as_ref()
            .map(classification_to_json),
    );
    insert(
        &mut object,
        "report",
        report_options_to_json(&definition.report),
    );
    Value::Object(object)
}

fn endpoint_definition_to_json(definition: &MatchEndpointDefinition) -> Value {
    let mut object = Map::new();
    insert(&mut object, "type", json!("endpoint"));
    insert(
        &mut object,
        "schema_version",
        json!(definition.schema_version.version),
    );
    insert(&mut object, "id", json!(definition.id.as_str()));
    insert(&mut object, "name", json!(definition.name));
    insert(&mut object, "display_name", json!(definition.display_name));
    insert_option(
        &mut object,
        "description",
        definition.description.as_ref().map(|value| json!(value)),
    );
    insert_option(
        &mut object,
        "help_uri",
        definition.help_uri.as_ref().map(|value| json!(value)),
    );
    insert(&mut object, "role", json!((definition.role).label()));
    insert(
        &mut object,
        "categories",
        id_set(definition.categories.iter().map(PolicyCategoryId::as_str)),
    );
    insert(
        &mut object,
        "selector",
        selector_to_json(&definition.selector),
    );
    insert(
        &mut object,
        "binding",
        endpoint_binding_to_json(&definition.binding),
    );
    insert_option(
        &mut object,
        "taint",
        definition.taint.as_ref().map(endpoint_taint_to_json),
    );
    insert(
        &mut object,
        "supersedes",
        id_set(definition.supersedes.iter().map(EndpointId::as_str)),
    );
    Value::Object(object)
}

fn declaration_selection_document_to_json(definition: &DeclarationSelectionDocument) -> Value {
    let mut object = Map::new();
    insert(&mut object, "type", json!("declaration-selection-document"));
    insert(
        &mut object,
        "schema_version",
        json!(definition.schema_version.version),
    );
    insert(
        &mut object,
        "language",
        json!(definition.language.config_label()),
    );
    insert(
        &mut object,
        "declarations",
        Value::Array(
            definition
                .declarations
                .iter()
                .map(|(schema, query)| {
                    json!({
                        "type": "inline",
                        "schema_version": schema.version,
                        "query": query.to_canonical_query_plan_json(),
                    })
                })
                .collect(),
        ),
    );
    Value::Object(object)
}

fn endpoint_set_document_to_json(definition: &EndpointSetDocument) -> Value {
    let mut object = Map::new();
    insert(&mut object, "type", json!("endpoint-set-document"));
    insert(
        &mut object,
        "schema_version",
        json!(definition.schema_version.version),
    );
    insert(&mut object, "kind", json!(definition.kind.label()));
    let set = match definition.kind {
        EndpointSetKind::Sources => endpoint_set_to_json(
            &definition.spec.sources,
            |left, right| left.id.cmp(&right.id),
            taint_source_to_json,
        ),
        EndpointSetKind::Origins => endpoint_set_to_json(
            &definition.spec.sources,
            |left, right| left.id.cmp(&right.id),
            flow_origin_to_json,
        ),
        EndpointSetKind::Sinks => endpoint_set_to_json(
            &definition.spec.sinks,
            |left, right| left.id.cmp(&right.id),
            taint_sink_to_json,
        ),
        EndpointSetKind::Observations => endpoint_set_to_json(
            &definition.spec.sinks,
            |left, right| left.id.cmp(&right.id),
            flow_observation_to_json,
        ),
        EndpointSetKind::Barriers => endpoint_set_to_json(
            &definition.spec.barriers,
            |left, right| left.id.cmp(&right.id),
            taint_barrier_to_json,
        ),
        EndpointSetKind::Sanitizers => endpoint_set_to_json(
            &definition.spec.sanitizers,
            |left, right| left.id.cmp(&right.id),
            taint_sanitizer_to_json,
        ),
        EndpointSetKind::Kills => endpoint_set_to_json(
            &definition.spec.sanitizers,
            |left, right| left.id.cmp(&right.id),
            flow_kill_to_json,
        ),
        EndpointSetKind::EntryPoints => endpoint_set_to_json(
            &definition.spec.entry_points,
            |left, right| left.id.cmp(&right.id),
            taint_entry_point_to_json,
        ),
        EndpointSetKind::Transforms => endpoint_set_to_json(
            &definition.spec.transforms,
            |left, right| left.id.cmp(&right.id),
            taint_transform_to_json,
        ),
        EndpointSetKind::FlowTransforms => endpoint_set_to_json(
            &definition.spec.transforms,
            |left, right| left.id.cmp(&right.id),
            flow_transform_to_json,
        ),
        EndpointSetKind::ExternalModels => endpoint_set_to_json(
            &definition.spec.external_models,
            |left, right| left.id.cmp(&right.id),
            taint_external_model_to_json,
        ),
        EndpointSetKind::Stores => {
            let mut stores = Map::new();
            insert(
                &mut stores,
                "writes",
                sorted_typed_values(
                    definition.spec.store_writes.iter(),
                    |left, right| left.id.cmp(&right.id),
                    taint_store_write_to_json,
                ),
            );
            insert(
                &mut stores,
                "reads",
                sorted_typed_values(
                    definition.spec.store_reads.iter(),
                    |left, right| left.id.cmp(&right.id),
                    taint_store_read_to_json,
                ),
            );
            insert(
                &mut stores,
                "include_files",
                endpoint_set_file_refs_to_json(&definition.spec.store_include_files),
            );
            Value::Object(stores)
        }
    };
    insert(&mut object, "set", set);
    Value::Object(object)
}

/// The authored canonical projection of one analysis record, exposed so the
/// loaded-model projection can overlay resolved selectors on top of it rather
/// than restating the assertion shape.
pub(crate) fn policy_analysis_authored_json(analysis: &PolicyAnalysis) -> Value {
    policy_analysis_to_json(analysis)
}

fn policy_analysis_to_json(analysis: &PolicyAnalysis) -> Value {
    match analysis {
        PolicyAnalysis::Match { spec } => {
            let mut object = tagged("match");
            insert_option(
                &mut object,
                "barrier_out_at_sinks",
                spec.barrier_out_at_sinks.then_some(json!(true)),
            );
            insert(&mut object, "selector", selector_to_json(&spec.selector));
            if !spec.guards.barriers.is_empty() {
                insert(
                    &mut object,
                    "guard_barriers",
                    sorted_typed_values(
                        spec.guards.barriers.iter(),
                        |left, right| left.id.cmp(&right.id),
                        guard_barrier_to_json,
                    ),
                );
            }
            Value::Object(object)
        }
        PolicyAnalysis::Taint { spec } => {
            let mut object = tagged("taint");
            insert(&mut object, "mode", json!(spec.mode.label()));
            insert(
                &mut object,
                "call_modeling",
                call_modeling_to_json(spec.call_modeling),
            );
            insert(
                &mut object,
                "threat_models",
                string_set(spec.threat_models.iter().map(|model| model.label())),
            );
            insert(
                &mut object,
                "sources",
                endpoint_set_to_json(
                    &spec.sources,
                    |left, right| left.id.cmp(&right.id),
                    taint_source_to_json,
                ),
            );
            insert(
                &mut object,
                "sinks",
                endpoint_set_to_json(
                    &spec.sinks,
                    |left, right| left.id.cmp(&right.id),
                    taint_sink_to_json,
                ),
            );
            insert(
                &mut object,
                "sanitizers",
                endpoint_set_to_json(
                    &spec.sanitizers,
                    |left, right| left.id.cmp(&right.id),
                    taint_sanitizer_to_json,
                ),
            );
            insert(
                &mut object,
                "entry_points",
                endpoint_set_to_json(
                    &spec.entry_points,
                    |left, right| left.id.cmp(&right.id),
                    taint_entry_point_to_json,
                ),
            );
            insert(
                &mut object,
                "transforms",
                endpoint_set_to_json(
                    &spec.transforms,
                    |left, right| left.id.cmp(&right.id),
                    taint_transform_to_json,
                ),
            );
            insert(
                &mut object,
                "external_models",
                endpoint_set_to_json(
                    &spec.external_models,
                    |left, right| left.id.cmp(&right.id),
                    taint_external_model_to_json,
                ),
            );
            if !spec.barriers.entries.is_empty()
                || !spec.barriers.include_files.is_empty()
                || !spec.barriers.include_sets.is_empty()
                || !spec.barriers.include_matches.is_empty()
            {
                insert(
                    &mut object,
                    "barriers",
                    endpoint_set_to_json(
                        &spec.barriers,
                        |left, right| left.id.cmp(&right.id),
                        taint_barrier_to_json,
                    ),
                );
            }
            if !spec.guards.barriers.is_empty() {
                insert(
                    &mut object,
                    "guard_barriers",
                    sorted_typed_values(
                        spec.guards.barriers.iter(),
                        |left, right| left.id.cmp(&right.id),
                        guard_barrier_to_json,
                    ),
                );
            }
            // `stores` is omitted entirely when the policy declares none,
            // which keeps every document authored before persistence stores
            // existed byte-identical under this projection, and therefore
            // keeps its semantic hash, its baselines and its suppressions
            // valid.
            if !(spec.store_writes.is_empty()
                && spec.store_reads.is_empty()
                && spec.store_include_files.is_empty())
            {
                let mut stores = Map::new();
                insert(
                    &mut stores,
                    "writes",
                    sorted_typed_values(
                        spec.store_writes.iter(),
                        |left, right| left.id.cmp(&right.id),
                        taint_store_write_to_json,
                    ),
                );
                insert(
                    &mut stores,
                    "reads",
                    sorted_typed_values(
                        spec.store_reads.iter(),
                        |left, right| left.id.cmp(&right.id),
                        taint_store_read_to_json,
                    ),
                );
                if !spec.store_include_files.is_empty() {
                    insert(
                        &mut stores,
                        "include_files",
                        endpoint_set_file_refs_to_json(&spec.store_include_files),
                    );
                }
                insert(&mut object, "stores", Value::Object(stores));
            }
            insert(
                &mut object,
                "finding_combinations",
                sorted_typed_values(
                    spec.finding_combinations.iter(),
                    |left, right| left.id.cmp(&right.id),
                    finding_combination_to_json,
                ),
            );
            if let Some(without) = &spec.without_flow {
                let mut secondary = Map::new();
                insert(
                    &mut secondary,
                    "sources",
                    endpoint_set_to_json(
                        &without.sources,
                        |left, right| left.id.cmp(&right.id),
                        taint_source_to_json,
                    ),
                );
                insert(
                    &mut secondary,
                    "sanitizers",
                    endpoint_set_to_json(
                        &without.sanitizers,
                        |left, right| left.id.cmp(&right.id),
                        taint_sanitizer_to_json,
                    ),
                );
                insert(
                    &mut secondary,
                    "barriers",
                    endpoint_set_to_json(
                        &without.barriers,
                        |left, right| left.id.cmp(&right.id),
                        taint_barrier_to_json,
                    ),
                );
                insert(
                    &mut secondary,
                    "transforms",
                    endpoint_set_to_json(
                        &without.transforms,
                        |left, right| left.id.cmp(&right.id),
                        taint_transform_to_json,
                    ),
                );
                insert(
                    &mut secondary,
                    "external_models",
                    endpoint_set_to_json(
                        &without.external_models,
                        |left, right| left.id.cmp(&right.id),
                        taint_external_model_to_json,
                    ),
                );
                if !without.guards.barriers.is_empty() {
                    insert(
                        &mut secondary,
                        "guard_barriers",
                        sorted_typed_values(
                            without.guards.barriers.iter(),
                            |left, right| left.id.cmp(&right.id),
                            guard_barrier_to_json,
                        ),
                    );
                }
                insert(&mut object, "without_flow", Value::Object(secondary));
            }
            Value::Object(object)
        }
        PolicyAnalysis::Flow { spec } => {
            // The flow projection publishes only what a flow author wrote.
            // The synthetic label and category the decoder mints are constants
            // of the analysis kind, not authored facts, so leaving them out
            // keeps the semantic hash sensitive to exactly the flow-relevant
            // fields.
            let mut object = tagged("flow");
            insert(&mut object, "mode", json!(spec.mode.label()));
            insert(
                &mut object,
                "call_modeling",
                call_modeling_to_json(spec.call_modeling),
            );
            insert(
                &mut object,
                "origins",
                flow_endpoint_set_to_json(
                    &spec.sources,
                    |left, right| left.id.cmp(&right.id),
                    flow_origin_to_json,
                ),
            );
            insert(
                &mut object,
                "observations",
                flow_endpoint_set_to_json(
                    &spec.sinks,
                    |left, right| left.id.cmp(&right.id),
                    flow_observation_to_json,
                ),
            );
            insert(
                &mut object,
                "kills",
                flow_endpoint_set_to_json(
                    &spec.sanitizers,
                    |left, right| left.id.cmp(&right.id),
                    flow_kill_to_json,
                ),
            );
            if !(spec.transforms.entries.is_empty() && spec.transforms.include_files.is_empty()) {
                insert(
                    &mut object,
                    "transforms",
                    flow_endpoint_set_to_json(
                        &spec.transforms,
                        |left, right| left.id.cmp(&right.id),
                        flow_transform_to_json,
                    ),
                );
            }
            Value::Object(object)
        }
        PolicyAnalysis::Typestate { spec } => {
            let mut object = tagged("typestate");
            insert(&mut object, "mode", json!(spec.mode.label()));
            insert(
                &mut object,
                "call_modeling",
                call_modeling_to_json(spec.call_modeling),
            );
            insert(
                &mut object,
                "subjects",
                typestate_subject_set_to_json(&spec.subjects),
            );
            insert(
                &mut object,
                "uncertainty",
                typestate_uncertainty_to_json(&spec.uncertainty),
            );
            insert(
                &mut object,
                "automaton",
                typestate_automaton_to_json(&spec.automaton),
            );
            Value::Object(object)
        }
        PolicyAnalysis::Assertion { spec } => {
            let mut object = tagged("assertion");
            if let Some(plan) = &spec.relational {
                insert(&mut object, "plan", relational_assertion_plan_to_json(plan));
            } else {
                insert(&mut object, "subject", selector_to_json(&spec.subject));
                insert(
                    &mut object,
                    "asserts",
                    // Assert order is authored order, not a set: reordering the
                    // list is a different document even though the invariants are
                    // independent, and the semantic hash must say so.
                    Value::Array(spec.asserts.iter().map(policy_assert_to_json).collect()),
                );
            }
            Value::Object(object)
        }
    }
}

/// The canonical projection of one relational plan.
fn relational_assertion_plan_to_json(plan: &RelationalAssertionPlan) -> Value {
    let mut object = Map::new();
    insert(
        &mut object,
        "bindings",
        Value::Array(plan.bindings.iter().map(row_binding_to_json).collect()),
    );
    insert(
        &mut object,
        "joins",
        Value::Array(plan.joins.iter().map(row_join_to_json).collect()),
    );
    insert(
        &mut object,
        "groups",
        Value::Array(plan.groups.iter().map(row_group_to_json).collect()),
    );
    insert(
        &mut object,
        "assertions",
        Value::Array(plan.assertions.iter().map(row_assertion_to_json).collect()),
    );
    insert(
        &mut object,
        "limits",
        json!({
            "max_source_rows": plan.limits.max_source_rows,
            "max_expanded_rows": plan.limits.max_expanded_rows,
            "max_join_comparisons": plan.limits.max_join_comparisons,
            "max_joined_rows": plan.limits.max_joined_rows,
            "max_groups": plan.limits.max_groups,
            "max_values_per_group": plan.limits.max_values_per_group,
        }),
    );
    Value::Object(object)
}

fn row_binding_to_json(binding: &RowBinding) -> Value {
    match &binding.source {
        RowBindingSource::Query(selector) => json!({
            "name": binding.name.as_str(),
            "query": selector_to_json(selector),
        }),
    }
}

fn row_join_to_json(join: &RowJoin) -> Value {
    json!({
        "left": join.left.as_str(),
        "right": join.right.as_str(),
        "kind": join.kind.label(),
        "on": join.on.iter().map(|condition| {
            json!([condition.left_field, condition.right_field])
        }).collect::<Vec<_>>(),
    })
}

fn row_group_to_json(group: &RowGroup) -> Value {
    json!({
        "name": group.name.as_str(),
        "by": group.by.iter().map(row_field_ref_to_json).collect::<Vec<_>>(),
        "aggregates": group.aggregates.iter().map(row_aggregate_to_json).collect::<Vec<_>>(),
    })
}

fn row_aggregate_to_json(aggregate: &RowAggregate) -> Value {
    json!({
        "name": aggregate.name.as_str(),
        "op": aggregate.op.label(),
        "value": aggregate.value.as_ref().map(row_field_ref_to_json),
        "left": aggregate.sets.as_ref().map(|(left, _)| row_field_ref_to_json(left)).or_else(|| aggregate.sequences.as_ref().map(|pair| row_ordered_sequence_to_json(&pair.left))),
        "right": aggregate.sets.as_ref().map(|(_, right)| row_field_ref_to_json(right)).or_else(|| aggregate.sequences.as_ref().map(|pair| row_ordered_sequence_to_json(&pair.right))),
        "where": aggregate.predicate.iter().map(row_predicate_to_json).collect::<Vec<_>>(),
    })
}

fn row_ordered_sequence_to_json(sequence: &crate::definition::RowOrderedSequence) -> Value {
    json!({
        "position": row_field_ref_to_json(&sequence.position),
        "value": row_field_ref_to_json(&sequence.value),
    })
}

/// The canonical projection of one row test.
///
/// The literal comparison keeps exactly the `field`/`op`/`value` object it
/// always projected, so an existing document's bytes do not move. Each other
/// operand family publishes its own key -- `operand` for a compared field,
/// `values` for a membership set, neither for a null test -- so no two
/// families can project the same object.
fn row_predicate_to_json(predicate: &RowPredicate) -> Value {
    let mut object = Map::new();
    insert(
        &mut object,
        "field",
        row_field_ref_to_json(&predicate.field),
    );
    insert(&mut object, "op", json!(predicate.op.label()));
    match &predicate.operand {
        RowPredicateOperand::Literal(value) => {
            insert(&mut object, "value", row_literal_to_json(value));
        }
        RowPredicateOperand::Field(field) => {
            insert(&mut object, "operand", row_field_ref_to_json(field));
        }
        RowPredicateOperand::Set(values) => {
            insert(
                &mut object,
                "values",
                Value::Array(values.iter().map(row_literal_to_json).collect()),
            );
        }
        RowPredicateOperand::ResolvedIdentitySet(values) => {
            insert(&mut object, "resolved_identities", json!(values));
        }
        RowPredicateOperand::None => {}
    }
    Value::Object(object)
}

fn row_literal_to_json(literal: &RowLiteral) -> Value {
    match literal {
        RowLiteral::String(value) | RowLiteral::ConstrainedEnum(value) => json!(value),
        RowLiteral::StringList(values) => json!(values),
        RowLiteral::IntegerList(values) => json!(values),
        RowLiteral::Integer(value) => json!(value),
        RowLiteral::Boolean(value) => json!(value),
    }
}

pub(crate) fn resolved_locator_to_json(locator: &ResolvedPolicyLocator) -> Value {
    let role = match locator.role {
        ResolvedPolicyLocatorRole::Callable => "callable",
        ResolvedPolicyLocatorRole::ReceiverType => "receiver_type",
        ResolvedPolicyLocatorRole::Value => "value",
    };
    let kind = match locator.kind {
        ResolvedPolicyLocatorKind::WorkspaceDeclaration => "workspace_declaration",
        ResolvedPolicyLocatorKind::ActiveSemanticModel => "active_semantic_model",
        ResolvedPolicyLocatorKind::PossibleSemanticModel => "possible_semantic_model",
    };
    let constraint = match locator.constraint {
        ReceiverTypeConstraintKind::Exact => "exact",
        ReceiverTypeConstraintKind::AssignableTo => "assignable_to",
    };
    let mut value = json!({
        "role": role,
        "kind": kind,
        "identity": locator.identity,
        "constraint": constraint,
        "provenance": locator.provenance,
    });
    if let Some(name) = &locator.callable_name {
        value
            .as_object_mut()
            .expect("locator is an object")
            .insert("callable_name".to_owned(), json!(name));
    }
    value
}

fn row_assertion_to_json(assertion: &RowAssertion) -> Value {
    let mut value = json!({
        "id": assertion.id.as_str(),
        "group": assertion.group.as_str(),
        "aggregate": assertion.aggregate.as_str(),
        "cardinality": {
            "kind": assertion.cardinality.label(),
            "count": assertion.cardinality.count(),
        },
    });
    if let Some(reason) = &assertion.declared_inconclusive {
        value
            .as_object_mut()
            .expect("assertion is an object")
            .insert(
                "on_violation".to_owned(),
                json!({"type": "inconclusive", "reason": reason}),
            );
    }
    value
}

fn row_field_ref_to_json(field: &RowFieldRef) -> Value {
    json!({
        "binding": field.binding.as_str(),
        "field": field.field,
    })
}

/// The canonical projection of one assert record.
///
/// Every family is tagged with its `kind`, including the occurrence family that
/// once was the only one: an untagged projection would let two documents with
/// different record heads project the same object as soon as a future family
/// happened to share a field set, and the semantic hash is what that would
/// silently collapse.
fn policy_assert_to_json(assertion: &PolicyAssert) -> Value {
    match assertion {
        PolicyAssert::Occurrence(assertion) => occurrence_assert_to_json(assertion),
        PolicyAssert::Resolution(assertion) => resolution_assert_to_json(assertion),
        PolicyAssert::BindingScope(assertion) => binding_scope_assert_to_json(assertion),
        PolicyAssert::ValueOrigin(assertion) => value_origin_assert_to_json(assertion),
        PolicyAssert::OriginShape(assertion) => origin_shape_assert_to_json(assertion),
        PolicyAssert::Boundary(assertion) => boundary_assert_to_json(assertion),
        PolicyAssert::Generation(assertion) => generation_assert_to_json(assertion),
        PolicyAssert::DeclarationState(assertion) => declaration_state_assert_to_json(assertion),
        PolicyAssert::EdgeParity(assertion) => edge_parity_assert_to_json(assertion),
        PolicyAssert::EdgeClass(assertion) => edge_class_assert_to_json(assertion),
        PolicyAssert::Canonical(assertion) => canonical_assert_to_json(assertion),
        PolicyAssert::Route(assertion) => route_assert_to_json(assertion),
        PolicyAssert::RoundTrip(assertion) => round_trip_assert_to_json(assertion),
        PolicyAssert::FlowEstablishment(assertion) => flow_establishment_assert_to_json(assertion),
        PolicyAssert::RewriteTermination(assertion) => {
            rewrite_termination_assert_to_json(assertion)
        }
    }
}

fn assertion_object(kind: &str, id: &str, at: &str) -> Map<String, Value> {
    let mut object = Map::new();
    insert(&mut object, "kind", json!(kind));
    insert(&mut object, "id", json!(id));
    insert(&mut object, "at", json!(at));
    object
}

fn insert_assertion_role(object: &mut Map<String, Value>, role: &str) {
    insert(object, "role", json!(role));
}

fn edge_assertion_object(
    kind: &str,
    id: &str,
    at: &str,
    role: &str,
    surface: Option<UsageHitSurface>,
) -> Map<String, Value> {
    let mut object = assertion_object(kind, id, at);
    insert_assertion_role(&mut object, role);
    insert(
        &mut object,
        "surface",
        surface.map_or(Value::Null, |surface| {
            json!(brokk_bifrost_rql_api::query::schema::usage_surface_label(
                surface
            ))
        }),
    );
    object
}

fn flow_establishment_assert_to_json(assertion: &FlowEstablishmentAssert) -> Value {
    let mut object = assertion_object("flow_establishment", assertion.id.as_str(), &assertion.at);
    insert_assertion_role(&mut object, assertion.role.label());
    insert(&mut object, "require", json!(assertion.require.label()));
    insert(
        &mut object,
        "forbid_same_evaluation",
        json!(assertion.forbid_same_evaluation),
    );
    Value::Object(object)
}

fn rewrite_termination_assert_to_json(assertion: &RewriteTerminationAssert) -> Value {
    let mut object = serde_json::Map::new();
    insert(&mut object, "kind", json!("rewrite_termination"));
    insert(&mut object, "id", json!(assertion.id.as_str()));
    insert(&mut object, "domain", json!(assertion.domain.label()));
    insert(
        &mut object,
        "scope",
        match &assertion.scope {
            Some(scope) => json!(scope),
            None => Value::Null,
        },
    );
    Value::Object(object)
}

fn generation_assert_to_json(assertion: &GenerationAssert) -> Value {
    let mut object = serde_json::Map::new();
    insert(&mut object, "kind", json!("generation"));
    insert(&mut object, "id", json!(assertion.id.as_str()));
    insert(&mut object, "at", json!(assertion.at));
    insert(
        &mut object,
        "generation_kind",
        match assertion.kind {
            Some(kind) => json!(kind.label()),
            None => Value::Null,
        },
    );
    insert(
        &mut object,
        "cardinality",
        match assertion.cardinality {
            Some(cardinality) => json!({
                "mode": cardinality.label(),
                "count": cardinality.count(),
            }),
            None => Value::Null,
        },
    );
    insert(
        &mut object,
        "forbid_dynamic",
        json!(assertion.forbid_dynamic),
    );
    Value::Object(object)
}

fn declaration_state_assert_to_json(assertion: &DeclarationStateAssert) -> Value {
    let mut object = serde_json::Map::new();
    insert(&mut object, "kind", json!("declaration_state"));
    insert(&mut object, "id", json!(assertion.id.as_str()));
    insert(&mut object, "at", json!(assertion.at));
    insert(
        &mut object,
        "expect_origin",
        match assertion.expect_origin {
            Some(origin) => json!(origin.label()),
            None => Value::Null,
        },
    );
    insert(
        &mut object,
        "declaration_only",
        match assertion.declaration_only {
            Some(value) => json!(value),
            None => Value::Null,
        },
    );
    insert(
        &mut object,
        "config_gated",
        match assertion.config_gated {
            Some(value) => json!(value),
            None => Value::Null,
        },
    );
    Value::Object(object)
}

fn edge_parity_assert_to_json(assertion: &EdgeParityAssert) -> Value {
    Value::Object(edge_assertion_object(
        "edge_parity",
        assertion.id.as_str(),
        &assertion.at,
        assertion.role.label(),
        assertion.surface,
    ))
}

fn edge_class_assert_to_json(assertion: &EdgeClassAssert) -> Value {
    use brokk_bifrost_rql_api::query::schema::reference_kind_label;
    let mut object = edge_assertion_object(
        "edge_class",
        assertion.id.as_str(),
        &assertion.at,
        assertion.role.label(),
        assertion.surface,
    );
    insert(
        &mut object,
        "axis",
        json!(assertion.constraint.axis_label()),
    );
    let (require, forbid): (Vec<Value>, Vec<Value>) = match &assertion.constraint {
        EdgeClassConstraint::Relation { require, forbid } => (
            require.iter().map(|value| json!(value.label())).collect(),
            forbid.iter().map(|value| json!(value.label())).collect(),
        ),
        EdgeClassConstraint::Usage { require, forbid } => (
            require
                .iter()
                .map(|value| json!(value.wire_label()))
                .collect(),
            forbid
                .iter()
                .map(|value| json!(value.wire_label()))
                .collect(),
        ),
        EdgeClassConstraint::SiteClass { require, forbid } => (
            require.iter().map(|value| json!(value.label())).collect(),
            forbid.iter().map(|value| json!(value.label())).collect(),
        ),
        EdgeClassConstraint::Kind { require, forbid } => (
            require
                .iter()
                .map(|value| json!(reference_kind_label(*value)))
                .collect(),
            forbid
                .iter()
                .map(|value| json!(reference_kind_label(*value)))
                .collect(),
        ),
    };
    insert(&mut object, "require", Value::Array(require));
    insert(&mut object, "forbid", Value::Array(forbid));
    Value::Object(object)
}

fn canonical_assert_to_json(assertion: &CanonicalAssert) -> Value {
    let mut object = assertion_object("canonical", assertion.id.as_str(), &assertion.at);
    insert_assertion_role(&mut object, assertion.role.label());
    insert(&mut object, "equals", json!(assertion.equals));
    insert(
        &mut object,
        "equals_role",
        json!(assertion.equals_role.label()),
    );
    insert(&mut object, "distinct", json!(assertion.distinct));
    Value::Object(object)
}

fn route_assert_to_json(assertion: &RouteAssert) -> Value {
    let mut object = assertion_object("route", assertion.id.as_str(), &assertion.at);
    insert_assertion_role(&mut object, assertion.role.label());
    insert(&mut object, "to", json!(assertion.to));
    insert(&mut object, "to_role", json!(assertion.to_role.label()));
    insert(
        &mut object,
        "via",
        match assertion.via {
            Some(hop) => json!(hop.label()),
            None => Value::Null,
        },
    );
    insert(
        &mut object,
        "forbid",
        match assertion.forbid {
            Some(hop) => json!(hop.label()),
            None => Value::Null,
        },
    );
    Value::Object(object)
}

fn round_trip_assert_to_json(assertion: &RoundTripAssert) -> Value {
    let mut object = assertion_object("round_trip", assertion.id.as_str(), &assertion.at);
    insert_assertion_role(&mut object, assertion.role.label());
    Value::Object(object)
}

fn resolution_assert_to_json(assertion: &ResolutionAssert) -> Value {
    let mut object = assertion_object("resolution", assertion.id.as_str(), &assertion.at);
    insert_assertion_role(&mut object, assertion.role.label());
    insert(
        &mut object,
        "expect_tier",
        json!(assertion.expect_tier.label()),
    );
    insert(&mut object, "at_least", json!(assertion.at_least));
    insert(
        &mut object,
        "forbid_tier",
        match assertion.forbid_tier {
            Some(tier) => json!(tier.label()),
            None => Value::Null,
        },
    );
    insert(
        &mut object,
        "require_unique",
        json!(assertion.require_unique),
    );
    Value::Object(object)
}

fn binding_scope_assert_to_json(assertion: &BindingScopeAssert) -> Value {
    let mut object = assertion_object("binding_scope", assertion.id.as_str(), &assertion.at);
    insert_assertion_role(&mut object, assertion.role.label());
    insert(
        &mut object,
        "declared",
        json!(assertion.containment.label()),
    );
    insert(&mut object, "relative_to", json!(assertion.relative_to));
    Value::Object(object)
}

fn origin_shape_assert_to_json(assertion: &OriginShapeAssert) -> Value {
    let mut object = assertion_object("origin_shape", assertion.id.as_str(), &assertion.at);
    insert(&mut object, "anchor", json!(assertion.anchor));
    insert_assertion_role(&mut object, assertion.role.label());
    insert(&mut object, "shape", json!(assertion.shape.label()));
    insert(&mut object, "max_elements", json!(assertion.max_elements));
    Value::Object(object)
}

fn value_origin_assert_to_json(assertion: &ValueOriginAssert) -> Value {
    let mut object = assertion_object("value_origin", assertion.id.as_str(), &assertion.at);
    insert_assertion_role(&mut object, assertion.role.label());
    insert(
        &mut object,
        "established",
        json!(assertion.containment.label()),
    );
    insert(&mut object, "relative_to", json!(assertion.relative_to));
    Value::Object(object)
}

fn boundary_assert_to_json(assertion: &BoundaryAssert) -> Value {
    let mut object = assertion_object("boundary", assertion.id.as_str(), &assertion.at);
    insert_assertion_role(&mut object, assertion.role.label());
    insert(
        &mut object,
        "forbid_fallback_past",
        json!(assertion.forbid_fallback_past.label()),
    );
    Value::Object(object)
}

fn occurrence_assert_to_json(assertion: &OccurrenceAssert) -> Value {
    let mut object = assertion_object("occurrence", assertion.id.as_str(), &assertion.at);
    insert_assertion_role(&mut object, assertion.role.label());
    insert(&mut object, "expect", json!(assertion.expect.label()));
    insert(
        &mut object,
        "cardinality",
        json!({
            "bound": assertion.cardinality.label(),
            "count": assertion.cardinality.count(),
        }),
    );
    insert(
        &mut object,
        "namespace",
        match assertion.namespace {
            Some(namespace) => json!(namespace.label()),
            None => Value::Null,
        },
    );
    insert(
        &mut object,
        "require_target",
        json!(assertion.require_target),
    );
    Value::Object(object)
}

fn policy_message_to_json(message: &PolicyMessageSpec) -> Value {
    match message {
        PolicyMessageSpec::Static { text } => json!({ "type": "static", "text": text }),
        PolicyMessageSpec::Generated { relation } => json!({
            "type": "generated",
            "relation": generated_relation_label(*relation),
        }),
    }
}

pub(crate) fn policy_severity_to_json(severity: &PolicySeveritySpec) -> Value {
    match severity {
        PolicySeveritySpec::Fixed { level } => {
            json!({ "type": "fixed", "level": (*level).label() })
        }
        PolicySeveritySpec::Unrated => json!({ "type": "unrated" }),
        PolicySeveritySpec::Cvss { when_unscored } => json!({
            "type": "cvss",
            "when_unscored": when_unscored.label(),
        }),
    }
}

pub(crate) fn selector_to_json(selector: &PolicySelector) -> Value {
    match selector {
        PolicySelector::Inline { .. } => {
            let (schema_version, query) = inline_selector_fields(selector);
            json!({
                "type": "inline",
                "schema_version": schema_version,
                "query": query,
            })
        }
        PolicySelector::File {
            authored_schema_version,
            analysis_schema_version,
            path,
        } => {
            let mut object = tagged("file");
            insert_option(
                &mut object,
                "authored_schema_version",
                authored_schema_version
                    .or(*analysis_schema_version)
                    .map(|version| json!(version)),
            );
            insert(&mut object, "path", json!(path.as_str()));
            Value::Object(object)
        }
        PolicySelector::DeclarationSelection(reference) => {
            let mut object = tagged("declaration_selection");
            insert(&mut object, "path", json!(reference.path.as_str()));
            insert(
                &mut object,
                "language",
                json!(reference.language.config_label()),
            );
            insert(&mut object, "output", json!(reference.output.label()));
            Value::Object(object)
        }
    }
}

pub(crate) fn inline_selector_fields(selector: &PolicySelector) -> (u32, Value) {
    let PolicySelector::Inline { schema, query, .. } = selector else {
        unreachable!("catalog validation rejects file selectors")
    };
    (schema.version, query.to_canonical_query_plan_json())
}

pub(crate) fn endpoint_binding_to_json(binding: &PolicyEndpointBinding) -> Value {
    match binding {
        PolicyEndpointBinding::MatchedValue => binding_tag_to_json("matched_value"),
        PolicyEndpointBinding::Receiver => binding_tag_to_json("receiver"),
        PolicyEndpointBinding::ReturnValue { path } => {
            let mut value = binding_tag_to_json("return_value");
            if let Some(path) = path {
                value["path"] = json!(path);
            }
            value
        }
        PolicyEndpointBinding::ResultIndex { index } => {
            binding_index_to_json("result_index", *index)
        }
        PolicyEndpointBinding::ArgumentIndex { index } => {
            binding_index_to_json("argument_index", *index)
        }
        PolicyEndpointBinding::ArgumentName { name } => binding_name_to_json("argument_name", name),
        PolicyEndpointBinding::FieldOf { base, name } => {
            json!({"type": "field", "name": name, "of": endpoint_binding_to_json(base)})
        }
    }
}

pub(crate) fn binding_tag_to_json(kind: &str) -> Value {
    Value::Object(tagged(kind))
}

pub(crate) fn binding_index_to_json(kind: &str, index: u32) -> Value {
    json!({ "type": kind, "index": index })
}

pub(crate) fn binding_name_to_json(kind: &str, name: &str) -> Value {
    json!({ "type": kind, "name": name })
}

fn endpoint_taint_to_json(taint: &EndpointTaintSemantics) -> Value {
    match taint {
        EndpointTaintSemantics::Source {
            labels, evidence, ..
        } => {
            let mut object = tagged("source");
            insert(
                &mut object,
                "labels",
                id_set(labels.iter().map(TaintLabel::as_str)),
            );
            insert_option(
                &mut object,
                "evidence",
                evidence.as_ref().map(taint_source_evidence_to_json),
            );
            Value::Object(object)
        }
        EndpointTaintSemantics::Sink {
            accepts,
            tags,
            impacts,
        } => {
            let mut object = tagged("sink");
            insert(
                &mut object,
                "accepts",
                id_set(accepts.iter().map(TaintLabel::as_str)),
            );
            insert(
                &mut object,
                "tags",
                id_set(tags.iter().map(TaintTag::as_str)),
            );
            insert(
                &mut object,
                "impacts",
                id_set(impacts.iter().map(TaintImpact::as_str)),
            );
            Value::Object(object)
        }
    }
}

fn report_options_to_json(report: &PolicyReportOptions) -> Value {
    json!({
        "witness": {
            "max_steps": report.witness.max_steps,
            "max_bytes": report.witness.max_bytes,
        },
        "witnesses_per_finding": report.witnesses_per_finding,
        "origins_per_finding": report.origins_per_finding,
    })
}

fn endpoint_set_to_json<T>(
    set: &TaintEndpointSet<T>,
    compare_entries: fn(&T, &T) -> Ordering,
    entry_to_json: fn(&T) -> Value,
) -> Value {
    let mut object = Map::new();
    insert(
        &mut object,
        "include_sets",
        sorted_typed_values(
            set.include_sets.iter(),
            compare_catalog_refs,
            catalog_ref_to_json,
        ),
    );
    insert(
        &mut object,
        "include_matches",
        sorted_typed_values(
            set.include_matches.iter(),
            compare_match_endpoint_set_refs,
            match_endpoint_set_ref_to_json,
        ),
    );
    if !set.include_files.is_empty() {
        insert(
            &mut object,
            "include_files",
            endpoint_set_file_refs_to_json(&set.include_files),
        );
    }
    insert(
        &mut object,
        "entries",
        sorted_typed_values(set.entries.iter(), compare_entries, entry_to_json),
    );
    Value::Object(object)
}

fn flow_endpoint_set_to_json<T>(
    set: &TaintEndpointSet<T>,
    compare_entries: fn(&T, &T) -> Ordering,
    entry_to_json: fn(&T) -> Value,
) -> Value {
    if set.include_sets.is_empty() && set.include_matches.is_empty() && set.include_files.is_empty()
    {
        return sorted_typed_values(set.entries.iter(), compare_entries, entry_to_json);
    }
    endpoint_set_to_json(set, compare_entries, entry_to_json)
}

fn endpoint_set_file_refs_to_json(references: &[EndpointSetFileRef]) -> Value {
    sorted_typed_values(
        references.iter(),
        |left, right| {
            left.path
                .cmp(&right.path)
                .then_with(|| left.sha256.cmp(&right.sha256))
        },
        |reference| {
            let mut object = Map::new();
            insert(&mut object, "path", json!(reference.path.as_str()));
            insert_option(
                &mut object,
                "sha256",
                reference.sha256.map(|hash| json!(hash.to_string())),
            );
            Value::Object(object)
        },
    )
}

fn catalog_projection_error(reference: &CatalogRef) -> InlineLocalSemanticProjectionError {
    match reference {
        CatalogRef::Named { name, version, .. } => {
            InlineLocalSemanticProjectionError::CatalogReference {
                name: name.to_string(),
                version: *version,
            }
        }
        CatalogRef::AnyRegistered { .. } => {
            InlineLocalSemanticProjectionError::WildcardCatalogReference
        }
    }
}

fn catalog_ref_to_json(reference: &CatalogRef) -> Value {
    match reference {
        CatalogRef::Named {
            name,
            version,
            sha256,
        } => {
            let mut object = Map::new();
            insert(&mut object, "name", json!(name.as_str()));
            insert(&mut object, "version", json!(version));
            insert_option(
                &mut object,
                "sha256",
                sha256.map(|hash| json!(hash.to_string())),
            );
            Value::Object(object)
        }
        CatalogRef::AnyRegistered { predicate } => {
            json!({"any_registered": true, "categories": category_predicate_to_json(predicate)})
        }
    }
}

fn match_endpoint_set_ref_to_json(reference: &MatchEndpointSetRef) -> Value {
    match reference {
        MatchEndpointSetRef::Directory { reference } => {
            json!({ "type": "directory", "reference": match_directory_ref_to_json(reference) })
        }
        MatchEndpointSetRef::Exact { endpoint_ids } => json!({
            "type": "exact",
            "endpoint_ids": id_set(endpoint_ids.iter().map(EndpointId::as_str)),
        }),
    }
}

fn match_directory_ref_to_json(reference: &MatchDirectoryRef) -> Value {
    let mut object = Map::new();
    insert(&mut object, "path", json!(reference.path.as_str()));
    insert(&mut object, "scope", json!((reference.scope).label()));
    insert(
        &mut object,
        "categories",
        category_predicate_to_json(&reference.categories),
    );
    insert_option(
        &mut object,
        "manifest_sha256",
        reference
            .manifest_sha256
            .map(|hash| json!(hash.to_string())),
    );
    Value::Object(object)
}

pub(super) fn category_predicate_to_json(predicate: &CategoryPredicate) -> Value {
    match predicate {
        CategoryPredicate::Any { categories } => json!({
            "type": "any",
            "categories": id_set(categories.iter().map(PolicyCategoryId::as_str)),
        }),
        CategoryPredicate::All { categories } => json!({
            "type": "all",
            "categories": id_set(categories.iter().map(PolicyCategoryId::as_str)),
        }),
    }
}

fn finding_combination_to_json(combination: &FindingCombinationSpec) -> Value {
    let mut object = Map::new();
    insert(&mut object, "id", json!(combination.id.as_str()));
    insert(
        &mut object,
        "source",
        endpoint_predicate_to_json(&combination.source),
    );
    insert(
        &mut object,
        "sink",
        endpoint_predicate_to_json(&combination.sink),
    );
    insert(&mut object, "message", json!(combination.message));
    insert_option(
        &mut object,
        "severity",
        combination.severity.as_ref().map(policy_severity_to_json),
    );
    insert(
        &mut object,
        "add_classifications",
        sorted_typed_values(
            combination.add_classifications.iter(),
            compare_taxonomy_classifications,
            taxonomy_classification_to_json,
        ),
    );
    insert(
        &mut object,
        "supersedes",
        id_set(
            combination
                .supersedes
                .iter()
                .map(FindingCombinationId::as_str),
        ),
    );
    Value::Object(object)
}

fn endpoint_predicate_to_json(predicate: &EndpointPredicate) -> Value {
    match predicate {
        EndpointPredicate::Categories { predicate } => json!({
            "type": "categories",
            "predicate": category_predicate_to_json(predicate),
        }),
        EndpointPredicate::Exact { endpoints } => json!({
            "type": "exact",
            "endpoints": sorted_typed_values(
                endpoints.iter(),
                compare_endpoint_refs,
                endpoint_ref_to_json,
            ),
        }),
    }
}

fn endpoint_ref_to_json(reference: &EndpointRef) -> Value {
    match reference {
        EndpointRef::Local { entry_id } => {
            json!({ "type": "local", "entry_id": entry_id.as_str() })
        }
        EndpointRef::Catalog { catalog, entry_id } => json!({
            "type": "catalog",
            "catalog": catalog_ref_to_json(catalog),
            "entry_id": entry_id.as_str(),
        }),
        EndpointRef::MatchEndpoint { endpoint_id } => json!({
            "type": "match_endpoint",
            "endpoint_id": endpoint_id.as_str(),
        }),
    }
}

pub(crate) fn policy_port_to_json(port: &PolicyPort) -> Value {
    match port {
        PolicyPort::MatchedValue => binding_tag_to_json("matched_value"),
        PolicyPort::Receiver => binding_tag_to_json("receiver"),
        PolicyPort::ReturnValue { path } => {
            let mut value = binding_tag_to_json("return_value");
            if let Some(path) = path {
                value["path"] = json!(path);
            }
            value
        }
        PolicyPort::ResultIndex { index } => binding_index_to_json("result_index", *index),
        PolicyPort::ArgumentIndex { index } => binding_index_to_json("argument_index", *index),
        PolicyPort::ArgumentName { name } => binding_name_to_json("argument_name", name),
        PolicyPort::FieldOf { base, name } => {
            json!({ "type": "field", "name": name, "of": policy_port_to_json(base) })
        }
    }
}

fn taint_source_to_json(source: &TaintSourceSpec) -> Value {
    let mut object = Map::new();
    insert(&mut object, "id", json!(source.id.as_str()));
    insert(&mut object, "display_name", json!(source.display_name));
    insert(
        &mut object,
        "categories",
        id_set(source.categories.iter().map(PolicyCategoryId::as_str)),
    );
    insert(&mut object, "selector", selector_to_json(&source.selector));
    insert(&mut object, "bind", policy_port_to_json(&source.bind));
    insert(
        &mut object,
        "labels",
        id_set(source.labels.iter().map(TaintLabel::as_str)),
    );
    insert_option(
        &mut object,
        "threat_model",
        source.threat_model.map(|model| json!(model.label())),
    );
    insert_option(
        &mut object,
        "evidence",
        source.evidence.as_ref().map(taint_source_evidence_to_json),
    );
    Value::Object(object)
}

fn taint_source_evidence_to_json(evidence: &TaintSourceEvidence) -> Value {
    let mut object = Map::new();
    insert_option(
        &mut object,
        "trust_boundary",
        evidence.trust_boundary.map(|value| json!((value).label())),
    );
    insert_option(
        &mut object,
        "system_entry",
        evidence.system_entry.map(|value| json!((value).label())),
    );
    Value::Object(object)
}

fn taint_sink_to_json(sink: &TaintSinkSpec) -> Value {
    json!({
        "id": sink.id.as_str(),
        "display_name": sink.display_name,
        "categories": id_set(sink.categories.iter().map(PolicyCategoryId::as_str)),
        "selector": selector_to_json(&sink.selector),
        "dangerous_operand": policy_port_to_json(&sink.dangerous_operand),
        "accepts": id_set(sink.accepts.iter().map(TaintLabel::as_str)),
        "tags": id_set(sink.tags.iter().map(TaintTag::as_str)),
        "impacts": id_set(sink.impacts.iter().map(TaintImpact::as_str)),
    })
}

fn flow_origin_to_json(origin: &TaintSourceSpec) -> Value {
    json!({
        "id": origin.id.as_str(),
        "display_name": origin.display_name,
        "selector": selector_to_json(&origin.selector),
        "bind": policy_port_to_json(&origin.bind),
    })
}

fn flow_observation_to_json(observation: &TaintSinkSpec) -> Value {
    json!({
        "id": observation.id.as_str(),
        "display_name": observation.display_name,
        "selector": selector_to_json(&observation.selector),
        "observed_operand": policy_port_to_json(&observation.dangerous_operand),
    })
}

fn flow_kill_to_json(kill: &TaintSanitizerSpec) -> Value {
    let mut fields = sanitizer_kind_to_json(&kill.kind)
        .as_object()
        .expect("sanitizer kind is an object")
        .clone();
    insert(&mut fields, "id", json!(kill.id.as_str()));
    insert(&mut fields, "selector", selector_to_json(&kill.selector));
    Value::Object(fields)
}

fn flow_transform_to_json(transform: &TaintTransformSpec) -> Value {
    let mut fields = taint_port_operation_fields_to_json(
        &transform.id,
        &transform.selector,
        &transform.input,
        &transform.output,
    );
    if !transform.categories.is_empty() {
        insert(
            &mut fields,
            "categories",
            id_set(transform.categories.iter().map(PolicyCategoryId::as_str)),
        );
    }
    Value::Object(fields)
}

fn taint_entry_point_to_json(entry_point: &TaintEntryPointSpec) -> Value {
    let mut value = json!({
        "id": entry_point.id.as_str(),
        "selector": selector_to_json(&entry_point.selector),
    });
    if let TaintEntryPointBinding::ParameterSource { parameter, labels } = &entry_point.binding {
        value["parameter"] = policy_port_to_json(parameter);
        value["labels"] = id_set(labels.iter().map(TaintLabel::as_str));
    }
    value
}

pub(crate) fn value_type_predicate_to_json(predicate: ValueTypePredicate) -> Value {
    match predicate {
        ValueTypePredicate::IntrinsicNumeric => json!({ "type": "intrinsic", "kind": "numeric" }),
        ValueTypePredicate::IntrinsicBool => json!({ "type": "intrinsic", "kind": "bool" }),
        ValueTypePredicate::FieldlessEnum => json!({ "type": "enum", "fieldless": true }),
    }
}

pub(crate) fn guard_barrier_to_json(guard: &TaintGuardBarrierSpec) -> Value {
    let predicate = match &guard.predicate {
        TaintGuardPredicate::Comparison(spec) => {
            json!({"type": "comparison", "relation": spec.relation.label(), "operand": spec.operand.label()})
        }
        TaintGuardPredicate::Call {
            selector,
            operand,
            requires,
        } => {
            let mut requirements = requires
                .iter()
                .map(sanitizer_requirement_to_json)
                .collect::<Vec<_>>();
            requirements.sort_by_cached_key(|value| {
                serde_json_canonicalizer::to_vec(value).expect("guard requirements encode as JSON")
            });
            requirements.dedup();
            json!({
                "type": "call", "selector": selector_to_json(selector), "operand": sanitizer_operand_to_json(*operand),
                "requires": requirements,
            })
        }
    };
    let mut value = json!({"id": guard.id.as_str(), "predicate": predicate, "clean_when": guard.clean_when,
        "removes": id_set(guard.removes.iter().map(TaintLabel::as_str))});
    if let Some(assumption) = guard.assume_operand {
        value["assume_operand"] = json!(assumption.label());
    }
    value
}

fn taint_barrier_to_json(barrier: &TaintBarrierSpec) -> Value {
    json!({ "id": barrier.id.as_str(), "value_type": value_type_predicate_to_json(barrier.value_type) })
}

pub(crate) fn sanitizer_operand_to_json(operand: TaintSanitizerOperand) -> Value {
    match operand {
        TaintSanitizerOperand::Receiver => json!({"type": "receiver"}),
        TaintSanitizerOperand::Argument { index } => json!({"type": "argument", "index": index}),
    }
}

pub(crate) fn sanitizer_requirement_to_json(requirement: &TaintSanitizerRequirement) -> Value {
    let mut fields = Map::new();
    insert(
        &mut fields,
        "operand",
        sanitizer_operand_to_json(requirement.operand),
    );
    match &requirement.condition {
        TaintSanitizerCondition::Constant => insert(&mut fields, "constant", json!(true)),
        TaintSanitizerCondition::Equals(literal) => insert(&mut fields, "equals", literal.clone()),
        TaintSanitizerCondition::ResultOf(selector) => {
            insert(&mut fields, "result_of", selector_to_json(selector))
        }
    }
    Value::Object(fields)
}

pub(crate) fn sanitizer_kind_to_json(kind: &TaintSanitizerKind) -> Value {
    match kind {
        TaintSanitizerKind::Transfer { input, output } => {
            json!({"input": policy_port_to_json(input), "output": policy_port_to_json(output)})
        }
        TaintSanitizerKind::Conditional {
            when,
            sanitizes,
            requires,
        } => {
            let mut result = json!({"result": match when.result {
                TaintSanitizerResult::True => "true", TaintSanitizerResult::False => "false",
                TaintSanitizerResult::Nil => "nil", TaintSanitizerResult::NonNil => "non-nil",
            }});
            if let Some(index) = when.index {
                result["index"] = json!(index);
            }
            let mut fields = Map::new();
            insert(&mut fields, "when", result);
            insert(
                &mut fields,
                "sanitizes",
                sanitizer_operand_to_json(*sanitizes),
            );
            if !requires.is_empty() {
                let mut requirements = requires
                    .iter()
                    .map(sanitizer_requirement_to_json)
                    .collect::<Vec<_>>();
                requirements.sort_by_cached_key(|value| {
                    serde_json_canonicalizer::to_vec(value)
                        .expect("sanitizer requirements encode as JSON")
                });
                insert(&mut fields, "requires", Value::Array(requirements));
            }
            Value::Object(fields)
        }
    }
}

fn taint_sanitizer_to_json(sanitizer: &TaintSanitizerSpec) -> Value {
    let mut fields = sanitizer_kind_to_json(&sanitizer.kind)
        .as_object()
        .expect("sanitizer kind is an object")
        .clone();
    insert(&mut fields, "id", json!(sanitizer.id.as_str()));
    insert(
        &mut fields,
        "selector",
        selector_to_json(&sanitizer.selector),
    );
    insert(
        &mut fields,
        "removes",
        id_set(sanitizer.removes.iter().map(TaintLabel::as_str)),
    );
    if !sanitizer.categories.is_empty() {
        insert(
            &mut fields,
            "categories",
            id_set(sanitizer.categories.iter().map(PolicyCategoryId::as_str)),
        );
    }
    Value::Object(fields)
}

fn taint_store_write_to_json(write: &TaintStoreWriteSpec) -> Value {
    let mut object = taint_store_common_fields_to_json(
        &write.id,
        &write.selector,
        write.store.as_str(),
        write.key.as_ref(),
        write.instance.as_ref(),
    );
    insert(&mut object, "input", policy_port_to_json(&write.input));
    Value::Object(object)
}

fn taint_store_read_to_json(read: &TaintStoreReadSpec) -> Value {
    let mut object = taint_store_common_fields_to_json(
        &read.id,
        &read.selector,
        read.store.as_str(),
        read.key.as_ref(),
        read.instance.as_ref(),
    );
    insert(&mut object, "output", policy_port_to_json(&read.output));
    Value::Object(object)
}

fn taint_store_common_fields_to_json(
    id: &TaintEntryId,
    selector: &PolicySelector,
    store: &str,
    key: Option<&PolicyPort>,
    instance: Option<&PolicyPort>,
) -> Map<String, Value> {
    let mut object = Map::new();
    insert(&mut object, "id", json!(id.as_str()));
    insert(&mut object, "selector", selector_to_json(selector));
    insert(&mut object, "store", json!(store));
    insert_option(&mut object, "key", key.map(policy_port_to_json));
    insert_option(&mut object, "instance", instance.map(policy_port_to_json));
    object
}

fn taint_transform_to_json(transform: &TaintTransformSpec) -> Value {
    let mut fields = taint_port_operation_fields_to_json(
        &transform.id,
        &transform.selector,
        &transform.input,
        &transform.output,
    );
    insert(
        &mut fields,
        "removes",
        id_set(transform.removes.iter().map(TaintLabel::as_str)),
    );
    insert(
        &mut fields,
        "adds",
        id_set(transform.adds.iter().map(TaintLabel::as_str)),
    );
    if !transform.categories.is_empty() {
        insert(
            &mut fields,
            "categories",
            id_set(transform.categories.iter().map(PolicyCategoryId::as_str)),
        );
    }
    Value::Object(fields)
}

fn taint_port_operation_fields_to_json(
    id: &TaintEntryId,
    selector: &PolicySelector,
    input: &PolicyPort,
    output: &PolicyPort,
) -> Map<String, Value> {
    let mut fields = taint_port_fields_to_json(
        selector_to_json(selector),
        policy_port_to_json(input),
        policy_port_to_json(output),
    );
    insert(&mut fields, "id", json!(id.as_str()));
    fields
}

pub(crate) fn taint_port_fields_to_json(
    selector: Value,
    input: Value,
    output: Value,
) -> Map<String, Value> {
    Map::from_iter([
        ("selector".to_owned(), selector),
        ("input".to_owned(), input),
        ("output".to_owned(), output),
    ])
}

fn taint_external_model_to_json(model: &TaintExternalModelSpec) -> Value {
    let mut value = json!({ "id": model.id.as_str(), "selector": selector_to_json(&model.selector),
        "transfers": sorted_values(model.transfers.iter().map(taint_transfer_to_json)), });
    if !model.categories.is_empty() {
        value["categories"] = id_set(model.categories.iter().map(PolicyCategoryId::as_str));
    }
    value
}

pub(crate) fn taint_transfer_to_json(transfer: &TaintTransferSpec) -> Value {
    json!({
        "from": policy_port_to_json(&transfer.from),
        "to": policy_port_to_json(&transfer.to),
        "labels": id_set(transfer.labels.iter().map(TaintLabel::as_str)),
        "effect": taint_transfer_effect_to_json(&transfer.effect),
    })
}

fn taint_transfer_effect_to_json(effect: &TaintTransferEffect) -> Value {
    match effect {
        TaintTransferEffect::Propagate => Value::Object(tagged("propagate")),
        TaintTransferEffect::Sanitize { removes } => json!({
            "type": "sanitize",
            "removes": id_set(removes.iter().map(TaintLabel::as_str)),
        }),
        TaintTransferEffect::Transform { removes, adds } => json!({
            "type": "transform",
            "removes": id_set(removes.iter().map(TaintLabel::as_str)),
            "adds": id_set(adds.iter().map(TaintLabel::as_str)),
        }),
    }
}

fn typestate_subject_set_to_json(subjects: &TypestateSubjectSet) -> Value {
    json!({
        "include_matches": sorted_typed_values(
            subjects.include_matches.iter(),
            compare_match_endpoint_set_refs,
            match_endpoint_set_ref_to_json,
        ),
        "entries": sorted_typed_values(
            subjects.entries.iter(),
            |left, right| left.id.cmp(&right.id),
            typestate_subject_to_json,
        ),
    })
}

fn typestate_subject_to_json(subject: &TypestateSubjectSpec) -> Value {
    json!({
        "id": subject.id.as_str(),
        "selector": selector_to_json(&subject.selector),
        "subject": typestate_seed_binding_to_json(&subject.subject),
    })
}

fn typestate_seed_binding_to_json(binding: &TypestateSeedBinding) -> Value {
    match binding {
        TypestateSeedBinding::MatchedValue => binding_tag_to_json("matched_value"),
        TypestateSeedBinding::Receiver => binding_tag_to_json("receiver"),
        TypestateSeedBinding::ReturnValue => binding_tag_to_json("return_value"),
        TypestateSeedBinding::ResultIndex { index } => {
            binding_index_to_json("result_index", *index)
        }
        TypestateSeedBinding::ArgumentIndex { index } => {
            binding_index_to_json("argument_index", *index)
        }
        TypestateSeedBinding::ArgumentName { name } => binding_name_to_json("argument_name", name),
    }
}

fn typestate_uncertainty_to_json(uncertainty: &TypestateUncertaintySpec) -> Value {
    json!({
        "escape": uncertainty.escape.label(),
    })
}

fn call_modeling_to_json(call_modeling: CallModelingSpec) -> Value {
    json!({
        "unmodeled": call_modeling.unmodeled.label(),
    })
}

fn typestate_automaton_to_json(automaton: &TypestateAutomatonSpec) -> Value {
    let mut value = typestate_automaton_projection_to_json(
        id_set(automaton.states.iter().map(TypestateStateId::as_str)),
        automaton.initial.as_str(),
        id_set(
            automaton
                .accepting_states
                .iter()
                .map(TypestateStateId::as_str),
        ),
        id_set(automaton.error_states.iter().map(TypestateStateId::as_str)),
        sorted_typed_values(
            automaton.events.iter(),
            |left, right| left.id.cmp(&right.id),
            typestate_event_to_json,
        ),
        sorted_typed_values(
            automaton.transitions.iter(),
            compare_typestate_transitions,
            typestate_transition_to_json,
        ),
        sorted_typed_values(
            automaton.terminal_expectations.iter(),
            |left, right| left.id.cmp(&right.id),
            typestate_terminal_expectation_to_json,
        ),
    );
    if !automaton.transfers.is_empty() {
        value["transfers"] = sorted_typed_values(
            automaton.transfers.iter(),
            |left, right| left.id.cmp(&right.id),
            |transfer| json!({ "id": transfer.id.as_str(), "calls": { "selector": selector_to_json(&transfer.selector), "from": typestate_call_binding_to_json(&transfer.from), "to": "return-value" } }),
        );
    }
    if let Some(set) = &automaton.event_set {
        value["event_set"] =
            json!({"name": set.name, "version": set.version, "effects": set.effects});
    }
    value
}

pub(crate) fn typestate_automaton_projection_to_json(
    states: Value,
    initial: &str,
    accepting_states: Value,
    error_states: Value,
    events: Value,
    transitions: Value,
    terminal_expectations: Value,
) -> Value {
    json!({
        "states": states,
        "initial": initial,
        "accepting_states": accepting_states,
        "error_states": error_states,
        "events": events,
        "transitions": transitions,
        "terminal_expectations": terminal_expectations,
    })
}

fn typestate_event_to_json(event: &TypestateEventSpec) -> Value {
    let mut object = Map::new();
    insert(&mut object, "id", json!(event.id.as_str()));
    insert_option(
        &mut object,
        "semantic_effect",
        event.semantic_effect.as_ref().map(|effect| json!(effect)),
    );
    insert(
        &mut object,
        "trigger",
        typestate_event_trigger_to_json(&event.trigger),
    );
    insert_option(
        &mut object,
        "applies_to_subjects",
        event
            .applies_to_subjects
            .as_ref()
            .map(endpoint_predicate_to_json),
    );
    insert(
        &mut object,
        "supersedes",
        id_set(event.supersedes.iter().map(TypestateEventId::as_str)),
    );
    Value::Object(object)
}

fn typestate_event_trigger_to_json(trigger: &TypestateEventTrigger) -> Value {
    match trigger {
        TypestateEventTrigger::Calls {
            selector,
            subject,
            phase,
            argument_condition,
        } => {
            let mut object = Map::from_iter([
                ("type".to_string(), Value::String("calls".to_string())),
                ("selector".to_string(), selector_to_json(selector)),
                (
                    "subject".to_string(),
                    typestate_call_binding_to_json(subject),
                ),
                (
                    "phase".to_string(),
                    Value::String(endpoint_observation_phase_label(*phase).to_string()),
                ),
            ]);
            if let Some(condition) = argument_condition {
                object.insert(
                    "condition".to_string(),
                    argument_condition_to_json(*condition),
                );
            }
            Value::Object(object)
        }
        TypestateEventTrigger::MatchEndpoints { set, role, phase } => {
            match_endpoint_trigger_to_json(set, *role, *phase)
        }
        TypestateEventTrigger::SemanticEvent { event } => json!({
            "type": "semantic_event",
            "event": policy_semantic_event_to_json(*event),
        }),
    }
}

fn argument_condition_to_json(condition: TypestateArgumentCondition) -> Value {
    json!({
        "argument_index": condition.index,
        "equals": condition.equals,
    })
}

pub(crate) fn typestate_call_binding_to_json(binding: &TypestateCallBinding) -> Value {
    match binding {
        TypestateCallBinding::Receiver => binding_tag_to_json("receiver"),
        TypestateCallBinding::ReturnValue => binding_tag_to_json("return_value"),
        TypestateCallBinding::ResultIndex { index } => {
            binding_index_to_json("result_index", *index)
        }
        TypestateCallBinding::ArgumentIndex { index } => {
            binding_index_to_json("argument_index", *index)
        }
        TypestateCallBinding::ArgumentName { name } => binding_name_to_json("argument_name", name),
    }
}

pub(crate) fn policy_semantic_event_to_json(event: PolicySemanticEvent) -> Value {
    match event {
        PolicySemanticEvent::NormalProcedureExit { scope } => json!({
            "type": "normal_procedure_exit",
            "scope": (scope).label(),
        }),
        PolicySemanticEvent::ExceptionalProcedureExit { scope } => json!({
            "type": "exceptional_procedure_exit",
            "scope": (scope).label(),
        }),
        PolicySemanticEvent::SuspensionBoundary { scope } => json!({
            "type": "suspension_boundary",
            "scope": (scope).label(),
        }),
    }
}

fn typestate_transition_to_json(transition: &TypestateTransitionSpec) -> Value {
    json!({
        "from": transition.from.as_str(),
        "on": transition.on.as_str(),
        "to": transition.to.as_str(),
    })
}

fn typestate_terminal_expectation_to_json(expectation: &TypestateTerminalExpectationSpec) -> Value {
    let mut object = Map::new();
    insert(&mut object, "id", json!(expectation.id.as_str()));
    insert(
        &mut object,
        "trigger",
        typestate_terminal_trigger_to_json(&expectation.trigger),
    );
    insert_option(
        &mut object,
        "applies_to_subjects",
        expectation
            .applies_to_subjects
            .as_ref()
            .map(endpoint_predicate_to_json),
    );
    insert(
        &mut object,
        "expected_states",
        id_set(
            expectation
                .expected_states
                .iter()
                .map(TypestateStateId::as_str),
        ),
    );
    insert(
        &mut object,
        "supersedes",
        id_set(
            expectation
                .supersedes
                .iter()
                .map(TypestateExpectationId::as_str),
        ),
    );
    Value::Object(object)
}

fn typestate_terminal_trigger_to_json(trigger: &TypestateTerminalTrigger) -> Value {
    match trigger {
        TypestateTerminalTrigger::MatchEndpoints { set, role, phase } => {
            match_endpoint_trigger_to_json(set, *role, *phase)
        }
        TypestateTerminalTrigger::SemanticEvent { event } => json!({
            "type": "semantic_event",
            "event": policy_semantic_event_to_json(*event),
        }),
    }
}

fn match_endpoint_trigger_to_json(
    set: &MatchEndpointSetRef,
    role: EndpointRole,
    phase: EndpointObservationPhase,
) -> Value {
    json!({
        "type": "match_endpoints",
        "set": match_endpoint_set_ref_to_json(set),
        "role": role.label(),
        "phase": endpoint_observation_phase_label(phase),
    })
}

fn classification_to_json(classification: &PolicyClassificationSpec) -> Value {
    let mut object = Map::new();
    insert(
        &mut object,
        "fallback",
        taxonomy_classification_to_json(&classification.fallback),
    );
    // Refinements are intentionally ordered: later evaluation applies them in
    // authored order and canonical authoring JSON must preserve that contract.
    insert(
        &mut object,
        "refinements",
        Value::Array(
            classification
                .refinements
                .iter()
                .map(classification_refinement_to_json)
                .collect(),
        ),
    );
    insert_option(
        &mut object,
        "cvss",
        classification.cvss.as_ref().map(cvss_policy_to_json),
    );
    Value::Object(object)
}

fn classification_refinement_to_json(refinement: &ClassificationRefinementSpec) -> Value {
    json!({
        "when": classification_predicate_to_json(&refinement.when),
        "add": sorted_typed_values(
            refinement.add.iter(),
            compare_taxonomy_classifications,
            taxonomy_classification_to_json,
        ),
    })
}

fn taxonomy_classification_to_json(classification: &TaxonomyClassificationSpec) -> Value {
    let mut object = Map::new();
    insert(&mut object, "taxonomy", json!(classification.taxonomy));
    insert(&mut object, "identifier", json!(classification.identifier));
    insert_option(
        &mut object,
        "name",
        classification.name.as_ref().map(|value| json!(value)),
    );
    Value::Object(object)
}

fn classification_predicate_to_json(predicate: &ClassificationPredicate) -> Value {
    match predicate {
        ClassificationPredicate::All { predicates } => json!({
            "type": "all",
            "predicates": sorted_values(predicates.iter().map(classification_predicate_to_json)),
        }),
        ClassificationPredicate::Any { predicates } => json!({
            "type": "any",
            "predicates": sorted_values(predicates.iter().map(classification_predicate_to_json)),
        }),
        ClassificationPredicate::AnalysisType { analysis_type } => json!({
            "type": "analysis_type",
            "analysis_type": analysis_type.label(),
        }),
        ClassificationPredicate::SourceCategories { quantifier, values } => json!({
            "type": "source_categories",
            "quantifier": any_or_all_label(*quantifier),
            "values": id_set(values.iter().map(PolicyCategoryId::as_str)),
        }),
        ClassificationPredicate::SinkCategories { quantifier, values } => json!({
            "type": "sink_categories",
            "quantifier": any_or_all_label(*quantifier),
            "values": id_set(values.iter().map(PolicyCategoryId::as_str)),
        }),
        ClassificationPredicate::SourceLabels { quantifier, values } => json!({
            "type": "source_labels",
            "quantifier": any_or_all_label(*quantifier),
            "values": id_set(values.iter().map(TaintLabel::as_str)),
        }),
        ClassificationPredicate::SinkTags { quantifier, values } => json!({
            "type": "sink_tags",
            "quantifier": any_or_all_label(*quantifier),
            "values": id_set(values.iter().map(TaintTag::as_str)),
        }),
        ClassificationPredicate::SinkImpacts { quantifier, values } => json!({
            "type": "sink_impacts",
            "quantifier": any_or_all_label(*quantifier),
            "values": id_set(values.iter().map(TaintImpact::as_str)),
        }),
        ClassificationPredicate::FindingCombination { id } => json!({
            "type": "finding_combination",
            "id": id.as_str(),
        }),
        ClassificationPredicate::TypestateExpectation { id } => json!({
            "type": "typestate_expectation",
            "id": id.as_str(),
        }),
    }
}

fn cvss_policy_to_json(cvss: &CvssPolicySpec) -> Value {
    json!({
        "version": cvss.version.wire_label(),
        "emit": cvss_emit_policy_label(cvss.emit),
        // Rule precedence is intentionally authored order.
        "metric_rules": cvss
            .metric_rules
            .iter()
            .map(cvss_metric_rule_to_json)
            .collect::<Vec<_>>(),
    })
}

fn cvss_metric_rule_to_json(rule: &CvssMetricRule) -> Value {
    json!({
        "metric": rule.metric().first_label(),
        "value": rule.value().first_label(),
        "when": cvss_evidence_predicate_to_json(rule.when()),
        "basis": policy_cvss_basis_label(rule.basis()),
        "scope": cvss_evidence_scope_to_json(rule.scope()),
        "evidence_refs": sorted_typed_values(
            rule.evidence_refs().iter(),
            compare_policy_evidence_refs,
            policy_evidence_ref_to_json,
        ),
        "rationale": rule.rationale(),
        "assumptions": string_set(rule.assumptions().iter().map(String::as_str)),
    })
}

fn cvss_evidence_predicate_to_json(predicate: &CvssEvidencePredicate) -> Value {
    match predicate {
        CvssEvidencePredicate::All { predicates } => json!({
            "type": "all",
            "predicates": sorted_values(predicates.iter().map(cvss_evidence_predicate_to_json)),
        }),
        CvssEvidencePredicate::Any { predicates } => json!({
            "type": "any",
            "predicates": sorted_values(predicates.iter().map(cvss_evidence_predicate_to_json)),
        }),
        CvssEvidencePredicate::AnalysisType { analysis_type } => json!({
            "type": "analysis_type",
            "analysis_type": analysis_type.label(),
        }),
        CvssEvidencePredicate::SourceEvidence { evidence } => json!({
            "type": "source_evidence",
            "evidence": taint_source_evidence_to_json(evidence),
        }),
        CvssEvidencePredicate::SourceCategories { quantifier, values } => json!({
            "type": "source_categories",
            "quantifier": any_or_all_label(*quantifier),
            "values": id_set(values.iter().map(PolicyCategoryId::as_str)),
        }),
        CvssEvidencePredicate::SinkCategories { quantifier, values } => json!({
            "type": "sink_categories",
            "quantifier": any_or_all_label(*quantifier),
            "values": id_set(values.iter().map(PolicyCategoryId::as_str)),
        }),
        CvssEvidencePredicate::SourceLabels { quantifier, values } => json!({
            "type": "source_labels",
            "quantifier": any_or_all_label(*quantifier),
            "values": id_set(values.iter().map(TaintLabel::as_str)),
        }),
        CvssEvidencePredicate::SinkTags { quantifier, values } => json!({
            "type": "sink_tags",
            "quantifier": any_or_all_label(*quantifier),
            "values": id_set(values.iter().map(TaintTag::as_str)),
        }),
        CvssEvidencePredicate::SinkImpacts { quantifier, values } => json!({
            "type": "sink_impacts",
            "quantifier": any_or_all_label(*quantifier),
            "values": id_set(values.iter().map(TaintImpact::as_str)),
        }),
    }
}

fn cvss_evidence_scope_to_json(scope: CvssEvidenceScope) -> Value {
    match scope {
        CvssEvidenceScope::Global => Value::Object(tagged("global")),
        CvssEvidenceScope::System { system } => json!({
            "type": "system",
            "system": system.label(),
        }),
    }
}

fn policy_evidence_ref_to_json(reference: &PolicyEvidenceRef) -> Value {
    match reference {
        PolicyEvidenceRef::PolicySelf => Value::Object(tagged("policy_self")),
        PolicyEvidenceRef::Endpoint { endpoint } => json!({
            "type": "endpoint",
            "endpoint": endpoint_ref_to_json(endpoint),
        }),
        PolicyEvidenceRef::Selector { path } => json!({
            "type": "selector",
            "path": path.as_str(),
        }),
    }
}

fn tagged(label: &str) -> Map<String, Value> {
    let mut object = Map::new();
    insert(&mut object, "type", json!(label));
    object
}

fn insert(object: &mut Map<String, Value>, key: &str, value: Value) {
    object.insert(key.to_string(), value);
}

fn insert_option(object: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(value) = value {
        insert(object, key, value);
    }
}

fn id_set<'a>(values: impl Iterator<Item = &'a str>) -> Value {
    string_set(values)
}

fn string_set<'a>(values: impl Iterator<Item = &'a str>) -> Value {
    let mut values = values.map(str::to_string).collect::<Vec<_>>();
    values.sort_unstable();
    values.dedup();
    Value::Array(values.into_iter().map(Value::String).collect())
}

fn sorted_typed_values<'a, T: 'a>(
    values: impl Iterator<Item = &'a T>,
    mut compare: impl FnMut(&T, &T) -> Ordering,
    encode: impl Fn(&T) -> Value,
) -> Value {
    let values = values
        .map(|value| {
            let encoded = encode(value);
            let tie_breaker = serde_json::to_string(&encoded)
                .expect("serializing a serde_json::Value cannot fail");
            (value, encoded, tie_breaker)
        })
        .collect::<Vec<_>>();
    sorted_encoded_array(
        values,
        |left, right| compare(left.0, right.0).then_with(|| left.2.cmp(&right.2)),
        |(_, encoded, _)| encoded,
    )
}

fn sorted_values(values: impl Iterator<Item = Value>) -> Value {
    let values = values
        .map(|value| {
            let sort_key =
                serde_json::to_string(&value).expect("serializing a serde_json::Value cannot fail");
            (sort_key, value)
        })
        .collect::<Vec<_>>();
    sorted_encoded_array(
        values,
        |left, right| left.0.cmp(&right.0),
        |(_, value)| value,
    )
}

fn sorted_encoded_array<T>(
    mut values: Vec<T>,
    compare: impl FnMut(&T, &T) -> Ordering,
    encode: impl FnMut(T) -> Value,
) -> Value {
    values.sort_unstable_by(compare);
    let mut values = values.into_iter().map(encode).collect::<Vec<_>>();
    values.dedup();
    Value::Array(values)
}

fn compare_catalog_refs(left: &CatalogRef, right: &CatalogRef) -> Ordering {
    match (left, right) {
        (
            CatalogRef::Named {
                name: left_name,
                version: left_version,
                sha256: left_hash,
            },
            CatalogRef::Named {
                name: right_name,
                version: right_version,
                sha256: right_hash,
            },
        ) => left_name
            .cmp(right_name)
            .then_with(|| left_version.cmp(right_version))
            .then_with(|| left_hash.cmp(right_hash)),
        (
            CatalogRef::AnyRegistered { predicate: left },
            CatalogRef::AnyRegistered { predicate: right },
        ) => compare_category_predicates(left, right),
        (CatalogRef::Named { .. }, CatalogRef::AnyRegistered { .. }) => Ordering::Less,
        (CatalogRef::AnyRegistered { .. }, CatalogRef::Named { .. }) => Ordering::Greater,
    }
}

fn compare_match_endpoint_set_refs(
    left: &MatchEndpointSetRef,
    right: &MatchEndpointSetRef,
) -> Ordering {
    match (left, right) {
        (
            MatchEndpointSetRef::Directory { reference: left },
            MatchEndpointSetRef::Directory { reference: right },
        ) => compare_match_directory_refs(left, right),
        (MatchEndpointSetRef::Directory { .. }, MatchEndpointSetRef::Exact { .. }) => {
            Ordering::Less
        }
        (MatchEndpointSetRef::Exact { .. }, MatchEndpointSetRef::Directory { .. }) => {
            Ordering::Greater
        }
        (
            MatchEndpointSetRef::Exact { endpoint_ids: left },
            MatchEndpointSetRef::Exact {
                endpoint_ids: right,
            },
        ) => sorted_identifier_refs(left.iter().map(EndpointId::as_str)).cmp(
            &sorted_identifier_refs(right.iter().map(EndpointId::as_str)),
        ),
    }
}

fn compare_match_directory_refs(left: &MatchDirectoryRef, right: &MatchDirectoryRef) -> Ordering {
    left.path
        .cmp(&right.path)
        .then_with(|| (left.scope).label().cmp((right.scope).label()))
        .then_with(|| compare_category_predicates(&left.categories, &right.categories))
        .then_with(|| left.manifest_sha256.cmp(&right.manifest_sha256))
}

fn compare_category_predicates(left: &CategoryPredicate, right: &CategoryPredicate) -> Ordering {
    let (left_kind, left_categories) = match left {
        CategoryPredicate::Any { categories } => (0_u8, categories),
        CategoryPredicate::All { categories } => (1_u8, categories),
    };
    let (right_kind, right_categories) = match right {
        CategoryPredicate::Any { categories } => (0_u8, categories),
        CategoryPredicate::All { categories } => (1_u8, categories),
    };
    left_kind.cmp(&right_kind).then_with(|| {
        sorted_identifier_refs(left_categories.iter().map(PolicyCategoryId::as_str)).cmp(
            &sorted_identifier_refs(right_categories.iter().map(PolicyCategoryId::as_str)),
        )
    })
}

fn compare_endpoint_refs(left: &EndpointRef, right: &EndpointRef) -> Ordering {
    match (left, right) {
        (EndpointRef::Local { entry_id: left }, EndpointRef::Local { entry_id: right }) => {
            left.cmp(right)
        }
        (EndpointRef::Local { .. }, _) => Ordering::Less,
        (_, EndpointRef::Local { .. }) => Ordering::Greater,
        (
            EndpointRef::Catalog {
                catalog: left_catalog,
                entry_id: left_entry,
            },
            EndpointRef::Catalog {
                catalog: right_catalog,
                entry_id: right_entry,
            },
        ) => compare_catalog_refs(left_catalog, right_catalog)
            .then_with(|| left_entry.cmp(right_entry)),
        (EndpointRef::Catalog { .. }, EndpointRef::MatchEndpoint { .. }) => Ordering::Less,
        (EndpointRef::MatchEndpoint { .. }, EndpointRef::Catalog { .. }) => Ordering::Greater,
        (
            EndpointRef::MatchEndpoint { endpoint_id: left },
            EndpointRef::MatchEndpoint { endpoint_id: right },
        ) => left.cmp(right),
    }
}

fn compare_taxonomy_classifications(
    left: &TaxonomyClassificationSpec,
    right: &TaxonomyClassificationSpec,
) -> Ordering {
    left.taxonomy
        .cmp(&right.taxonomy)
        .then_with(|| left.identifier.cmp(&right.identifier))
        .then_with(|| left.name.cmp(&right.name))
}

fn compare_typestate_transitions(
    left: &TypestateTransitionSpec,
    right: &TypestateTransitionSpec,
) -> Ordering {
    left.from
        .cmp(&right.from)
        .then_with(|| left.on.cmp(&right.on))
        .then_with(|| left.to.cmp(&right.to))
}

fn compare_policy_evidence_refs(left: &PolicyEvidenceRef, right: &PolicyEvidenceRef) -> Ordering {
    match (left, right) {
        (PolicyEvidenceRef::PolicySelf, PolicyEvidenceRef::PolicySelf) => Ordering::Equal,
        (PolicyEvidenceRef::PolicySelf, _) => Ordering::Less,
        (_, PolicyEvidenceRef::PolicySelf) => Ordering::Greater,
        (
            PolicyEvidenceRef::Endpoint { endpoint: left },
            PolicyEvidenceRef::Endpoint { endpoint: right },
        ) => compare_endpoint_refs(left, right),
        (PolicyEvidenceRef::Endpoint { .. }, PolicyEvidenceRef::Selector { .. }) => Ordering::Less,
        (PolicyEvidenceRef::Selector { .. }, PolicyEvidenceRef::Endpoint { .. }) => {
            Ordering::Greater
        }
        (
            PolicyEvidenceRef::Selector { path: left },
            PolicyEvidenceRef::Selector { path: right },
        ) => left.cmp(right),
    }
}

pub(crate) fn sorted_identifier_refs<'a>(values: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut values = values.collect::<Vec<_>>();
    values.sort_unstable();
    values.dedup();
    values
}

const fn generated_relation_label(value: GeneratedRelation) -> &'static str {
    match value {
        GeneratedRelation::CanReach => "can_reach",
    }
}

const fn endpoint_observation_phase_label(value: EndpointObservationPhase) -> &'static str {
    value.label()
}

const fn any_or_all_label(value: AnyOrAll) -> &'static str {
    match value {
        AnyOrAll::Any => "any",
        AnyOrAll::All => "all",
    }
}

const fn cvss_emit_policy_label(value: CvssEmitPolicy) -> &'static str {
    match value {
        CvssEmitPolicy::WhenBaseComplete => "when_base_complete",
    }
}

const fn policy_cvss_basis_label(value: PolicyCvssBasis) -> &'static str {
    match value {
        PolicyCvssBasis::PolicyAssertion => "policy_assertion",
    }
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
    use brokk_bifrost_analysis::schema_version::{SchemaVersionOrigin, SchemaVersionResolution};
    use brokk_bifrost_rql_api::query::CodeQuery;
    use serde_json::json;

    use super::*;

    fn schema(version: u32) -> SchemaVersionResolution {
        SchemaVersionResolution {
            version,
            origin: SchemaVersionOrigin::ImplicitCompatible,
        }
    }

    fn inline_selector() -> PolicySelector {
        PolicySelector::Inline {
            schema: schema(1),
            query: CodeQuery::from_json(&json!({
                "schema_version": 1,
                "match": {
                    "kind": "call",
                    "callee": { "name": "eval" },
                },
            }))
            .unwrap(),
            resolved_locators: Vec::new(),
        }
    }

    fn metadata() -> PolicyMetadata {
        PolicyMetadata {
            id: PolicyId::new("bifrost.security.example").unwrap(),
            name: "Example".to_string(),
            message: PolicyMessageSpec::Static {
                text: "Example finding".to_string(),
            },
            severity: PolicySeveritySpec::Fixed {
                level: PolicyLevel::Warning,
            },
            description: None,
            help_uri: None,
            proven_subset_reason: None,
            certainty_reason: None,
            tags: vec![
                "security".to_string(),
                "audit".to_string(),
                "security".to_string(),
            ],
        }
    }

    #[test]
    fn match_projection_flattens_metadata_materializes_defaults_and_strips_query_controls() {
        let document = RqlpDocument::Policy {
            definition: Box::new(PolicyDefinition {
                schema_version: schema(1),
                metadata: metadata(),
                analysis: PolicyAnalysis::Match {
                    spec: MatchPolicySpec {
                        guards: Default::default(),
                        barrier_out_at_sinks: false,
                        selector: inline_selector(),
                    },
                },
                on_unknown: OnUnknownSpec::default(),
                completion_on_depth_bound_reached: false,
                classification: None,
                report: PolicyReportOptions::default(),
            }),
        };

        let actual = document.to_normalized_authored_json();
        assert_eq!(
            actual,
            json!({
                "type": "policy",
                "schema_version": 1,
                "id": "bifrost.security.example",
                "name": "Example",
                "message": { "type": "static", "text": "Example finding" },
                "severity": { "type": "fixed", "level": "warning" },
                "tags": ["audit", "security"],
                "analysis": {
                    "type": "match",
                    "selector": {
                        "type": "inline",
                        "schema_version": 1,
                        "query": {
                            "schema_version": 1,
                            "match": { "kind": "call", "callee": { "name": "eval" } },
                        },
                    },
                },
                "report": {
                    "witness": { "max_steps": 64, "max_bytes": 16384 },
                    "witnesses_per_finding": 8,
                    "origins_per_finding": 8,
                },
            })
        );
        assert!(actual.pointer("/analysis/selector/query/limit").is_none());
        assert!(
            actual
                .pointer("/analysis/selector/query/result_detail")
                .is_none()
        );

        let semantic = document.to_inline_local_canonical_semantic_json().unwrap();
        assert_eq!(
            semantic.pointer("/analysis/selector/schema_version"),
            Some(&json!(1))
        );
        assert!(semantic.pointer("/analysis/selector/type").is_none());
    }
    #[test]
    fn endpoint_projection_keeps_unresolved_file_selector_and_normalizes_sets() {
        let document = RqlpDocument::Endpoint {
            definition: Box::new(MatchEndpointDefinition {
                schema_version: schema(1),
                id: EndpointId::new("bifrost.sources.request").unwrap(),
                name: "Request value".to_string(),
                display_name: "user-controlled I/O".to_string(),
                description: None,
                help_uri: Some("https://example.invalid/source".to_string()),
                role: EndpointRole::Source,
                categories: vec![
                    PolicyCategoryId::new("io.user").unwrap(),
                    PolicyCategoryId::new("io.user").unwrap(),
                ],
                selector: PolicySelector::File {
                    authored_schema_version: Some(1),
                    analysis_schema_version: None,
                    path: WorkspaceRelativePath::new("queries/request.rql").unwrap(),
                },
                binding: PolicyEndpointBinding::ArgumentIndex { index: 0 },
                taint: Some(EndpointTaintSemantics::Source {
                    labels: vec![TaintLabel::new("user-input").unwrap()],
                    threat_model: None,
                    evidence: Some(TaintSourceEvidence {
                        trust_boundary: Some(TaintTrustBoundary::External),
                        system_entry: None,
                    }),
                }),
                supersedes: vec![],
            }),
        };

        assert_eq!(
            document.to_normalized_authored_json(),
            json!({
                "type": "endpoint",
                "schema_version": 1,
                "id": "bifrost.sources.request",
                "name": "Request value",
                "display_name": "user-controlled I/O",
                "help_uri": "https://example.invalid/source",
                "role": "source",
                "categories": ["io.user"],
                "selector": {
                    "type": "file",
                    "authored_schema_version": 1,
                    "path": "queries/request.rql",
                },
                "binding": { "type": "argument_index", "index": 0 },
                "taint": {
                    "type": "source",
                    "labels": ["user-input"],
                    "evidence": { "trust_boundary": "external" },
                },
                "supersedes": [],
            })
        );
        assert!(matches!(
            document.to_inline_local_canonical_semantic_json(),
            Err(InlineLocalSemanticProjectionError::FileSelector { path })
                if path == "queries/request.rql"
        ));
    }
    #[test]
    fn taint_projection_covers_generated_message_composition_and_data_bearing_ports() {
        let mut metadata = metadata();
        metadata.message = PolicyMessageSpec::Generated {
            relation: GeneratedRelation::CanReach,
        };
        metadata.severity = PolicySeveritySpec::Cvss {
            when_unscored: FindingSeverity::Warning,
        };
        let document = RqlpDocument::Policy {
            definition: Box::new(PolicyDefinition {
                schema_version: schema(1),
                metadata,
                analysis: PolicyAnalysis::Taint {
                    spec: TaintPolicySpec {
                        barriers: TaintEndpointSet::default(),
                        guards: PolicyGuardConfiguration::default(),
                        mode: MayMode::May,
                        call_modeling: CallModelingSpec {
                            unmodeled:
                                brokk_bifrost_flow::dataflow::UnmodeledCallBehavior::Optimistic,
                        },
                        threat_models: vec![],
                        sources: TaintEndpointSet {
                            include_sets: vec![],
                            include_matches: vec![MatchEndpointSetRef::Exact {
                                endpoint_ids: vec![
                                    EndpointId::new("bifrost.sources.request").unwrap(),
                                ],
                            }],
                            include_files: vec![],
                            entries: vec![],
                        },
                        sinks: TaintEndpointSet::default(),
                        sanitizers: TaintEndpointSet::default(),
                        entry_points: TaintEndpointSet::default(),
                        transforms: TaintEndpointSet::default(),
                        external_models: TaintEndpointSet::default(),
                        store_writes: vec![],
                        store_reads: vec![],
                        store_include_files: vec![],
                        finding_combinations: vec![],
                        without_flow: None,
                    },
                },
                on_unknown: OnUnknownSpec::default(),
                completion_on_depth_bound_reached: false,
                classification: None,
                report: PolicyReportOptions::default(),
            }),
        };

        let actual = document.to_normalized_authored_json();
        assert_eq!(
            actual.pointer("/message"),
            Some(&json!({ "type": "generated", "relation": "can_reach" }))
        );
        assert_eq!(
            actual.pointer("/analysis"),
            Some(&json!({
                "type": "taint",
                "mode": "may",
                "call_modeling": { "unmodeled": "optimistic" },
                "threat_models": [],
                "sources": {
                    "include_sets": [],
                    "include_matches": [{
                        "type": "exact",
                        "endpoint_ids": ["bifrost.sources.request"],
                    }],
                    "entries": [],
                },
                "sinks": { "include_sets": [], "include_matches": [], "entries": [] },
                "sanitizers": { "include_sets": [], "include_matches": [], "entries": [] },
                "entry_points": { "include_sets": [], "include_matches": [], "entries": [] },
                "transforms": { "include_sets": [], "include_matches": [], "entries": [] },
                "external_models": { "include_sets": [], "include_matches": [], "entries": [] },
                "finding_combinations": [],
            }))
        );
        assert_eq!(
            policy_port_to_json(&PolicyPort::ReturnValue { path: None }),
            json!({ "type": "return_value" })
        );
        assert!(matches!(
            document.to_inline_local_canonical_semantic_json(),
            Err(InlineLocalSemanticProjectionError::ExactEndpointSet { endpoint_ids })
                if endpoint_ids == ["bifrost.sources.request"]
        ));

        let mut dangling = document.clone();
        let RqlpDocument::Policy { definition } = &mut dangling else {
            unreachable!()
        };
        let PolicyAnalysis::Taint { spec } = &mut definition.analysis else {
            unreachable!()
        };
        spec.sources.include_matches.clear();
        spec.finding_combinations.push(FindingCombinationSpec {
            id: FindingCombinationId::new("dangling").unwrap(),
            source: EndpointPredicate::Exact {
                endpoints: vec![EndpointRef::Local {
                    entry_id: TaintEntryId::new("missing-source").unwrap(),
                }],
            },
            sink: EndpointPredicate::Categories {
                predicate: CategoryPredicate::All {
                    categories: vec![PolicyCategoryId::new("sink").unwrap()],
                },
            },
            message: "Dangling".to_string(),
            severity: None,
            add_classifications: vec![],
            supersedes: vec![],
        });
        assert!(matches!(
            dangling.to_inline_local_canonical_semantic_json(),
            Err(InlineLocalSemanticProjectionError::DanglingLocalEndpointReference {
                entry_id
            }) if entry_id == "missing-source"
        ));
    }
    #[test]
    fn typestate_projection_normalizes_transitions_and_keeps_terminal_shapes() {
        let open = TypestateStateId::new("open").unwrap();
        let closed = TypestateStateId::new("closed").unwrap();
        let close = TypestateEventId::new("close").unwrap();
        let document = RqlpDocument::Policy {
            definition: Box::new(PolicyDefinition {
                schema_version: schema(1),
                metadata: metadata(),
                analysis: PolicyAnalysis::Typestate {
                    spec: TypestatePolicySpec {
                        mode: MayMode::May,
                        call_modeling: CallModelingSpec::default(),
                        subjects: TypestateSubjectSet::default(),
                        uncertainty: TypestateUncertaintySpec {
                            escape: InconclusivePolicy::Inconclusive,
                        },
                        automaton: TypestateAutomatonSpec {
                            transfers: Vec::new(),
                            event_set: None,
                            states: vec![closed.clone(), open.clone()],
                            initial: open.clone(),
                            accepting_states: vec![closed.clone()],
                            error_states: vec![],
                            events: vec![],
                            transitions: vec![
                                TypestateTransitionSpec {
                                    from: open.clone(),
                                    on: close.clone(),
                                    to: closed.clone(),
                                },
                                TypestateTransitionSpec {
                                    from: closed.clone(),
                                    on: close,
                                    to: closed.clone(),
                                },
                            ],
                            terminal_expectations: vec![TypestateTerminalExpectationSpec {
                                id: TypestateExpectationId::new("closed-at-exit").unwrap(),
                                trigger: TypestateTerminalTrigger::SemanticEvent {
                                    event: PolicySemanticEvent::NormalProcedureExit {
                                        scope: TypestateExitScope::AnalysisRoot,
                                    },
                                },
                                applies_to_subjects: None,
                                expected_states: vec![closed],
                                supersedes: vec![],
                            }],
                        },
                    },
                },
                on_unknown: OnUnknownSpec::default(),
                completion_on_depth_bound_reached: false,
                classification: None,
                report: PolicyReportOptions::default(),
            }),
        };

        let actual = document.to_normalized_authored_json();
        assert_eq!(
            actual.pointer("/analysis"),
            Some(&json!({
                "type": "typestate",
                "mode": "may",
                "call_modeling": { "unmodeled": "paranoid" },
                "subjects": { "include_matches": [], "entries": [] },
                "uncertainty": {
                    "escape": "inconclusive",
                },
                "automaton": {
                    "states": ["closed", "open"],
                    "initial": "open",
                    "accepting_states": ["closed"],
                    "error_states": [],
                    "events": [],
                    "transitions": [
                        { "from": "closed", "on": "close", "to": "closed" },
                        { "from": "open", "on": "close", "to": "closed" },
                    ],
                    "terminal_expectations": [{
                        "id": "closed-at-exit",
                        "trigger": {
                            "type": "semantic_event",
                            "event": {
                                "type": "normal_procedure_exit",
                                "scope": "analysis_root",
                            },
                        },
                        "expected_states": ["closed"],
                        "supersedes": [],
                    }],
                },
            }))
        );

        let mut dangling = document.clone();
        let RqlpDocument::Policy { definition } = &mut dangling else {
            unreachable!()
        };
        let PolicyAnalysis::Typestate { spec } = &mut definition.analysis else {
            unreachable!()
        };
        spec.automaton.terminal_expectations[0].applies_to_subjects =
            Some(EndpointPredicate::Exact {
                endpoints: vec![EndpointRef::Local {
                    entry_id: TaintEntryId::new("missing-subject").unwrap(),
                }],
            });
        assert!(matches!(
            dangling.to_inline_local_canonical_semantic_json(),
            Err(InlineLocalSemanticProjectionError::DanglingLocalEndpointReference {
                entry_id
            }) if entry_id == "missing-subject"
        ));
    }
    #[test]
    fn typestate_suspension_boundary_uses_a_distinct_canonical_event_type() {
        assert_eq!(
            policy_semantic_event_to_json(PolicySemanticEvent::SuspensionBoundary {
                scope: TypestateExitScope::AnalysisRoot,
            }),
            json!({
                "type": "suspension_boundary",
                "scope": "analysis_root",
            })
        );
    }

    #[test]
    fn classification_and_cvss_projection_use_ordered_rules_and_first_labels() {
        let metric = CvssMetric::Base {
            metric: CvssBaseMetric::Av,
        };
        let value = CvssMetricValue::try_new(metric, CvssMetricValueToken::N).unwrap();
        let classification = PolicyClassificationSpec {
            fallback: TaxonomyClassificationSpec {
                taxonomy: "CWE".to_string(),
                identifier: "CWE-20".to_string(),
                name: None,
            },
            refinements: vec![ClassificationRefinementSpec {
                when: ClassificationPredicate::AnalysisType {
                    analysis_type: PolicyAnalysisType::Taint,
                },
                add: vec![TaxonomyClassificationSpec {
                    taxonomy: "CWE".to_string(),
                    identifier: "CWE-74".to_string(),
                    name: Some("Injection".to_string()),
                }],
            }],
            cvss: Some(CvssPolicySpec {
                version: CvssVersion::V4_0,
                emit: CvssEmitPolicy::WhenBaseComplete,
                metric_rules: vec![
                    CvssMetricRule::try_new(
                        CvssBaseMetric::Av,
                        value,
                        CvssEvidencePredicate::AnalysisType {
                            analysis_type: PolicyAnalysisType::Taint,
                        },
                        PolicyCvssBasis::PolicyAssertion,
                        CvssEvidenceScope::System {
                            system: CvssSystemScope::VulnerableSystem,
                        },
                        vec![PolicyEvidenceRef::PolicySelf],
                        "Network-reachable input".to_string(),
                        vec!["deployed".to_string()],
                    )
                    .unwrap(),
                ],
            }),
        };

        assert_eq!(
            classification_to_json(&classification),
            json!({
                "fallback": { "taxonomy": "CWE", "identifier": "CWE-20" },
                "refinements": [{
                    "when": { "type": "analysis_type", "analysis_type": "taint" },
                    "add": [{
                        "taxonomy": "CWE",
                        "identifier": "CWE-74",
                        "name": "Injection",
                    }],
                }],
                "cvss": {
                    "version": "4.0",
                    "emit": "when_base_complete",
                    "metric_rules": [{
                        "metric": "AV",
                        "value": "N",
                        "when": { "type": "analysis_type", "analysis_type": "taint" },
                        "basis": "policy_assertion",
                        "scope": { "type": "system", "system": "vulnerable_system" },
                        "evidence_refs": [{ "type": "policy_self" }],
                        "rationale": "Network-reachable input",
                        "assumptions": ["deployed"],
                    }],
                },
            })
        );
    }
    #[test]
    fn normalized_projection_excludes_version_origin_and_tags_unit_sum_variants() {
        let query = CodeQuery::from_sexp("(call)").unwrap();
        let inferred = PolicySelector::Inline {
            schema: schema(2),
            query: query.clone(),
            resolved_locators: Vec::new(),
        };
        let explicit = PolicySelector::Inline {
            schema: SchemaVersionResolution {
                version: 2,
                origin: SchemaVersionOrigin::Explicit,
            },
            query,
            resolved_locators: Vec::new(),
        };
        assert_eq!(selector_to_json(&inferred), selector_to_json(&explicit));
        assert_eq!(
            policy_severity_to_json(&PolicySeveritySpec::Unrated),
            json!({ "type": "unrated" })
        );
        assert_eq!(
            taint_transfer_effect_to_json(&TaintTransferEffect::Propagate),
            json!({ "type": "propagate" })
        );
        assert_eq!(
            cvss_evidence_scope_to_json(CvssEvidenceScope::Global),
            json!({ "type": "global" })
        );
    }
    #[test]
    fn semantic_guard_rejects_a_forged_dangling_selector_evidence_reference() {
        let value = CvssMetricValue::try_new(
            CvssMetric::Base {
                metric: CvssBaseMetric::Av,
            },
            CvssMetricValueToken::N,
        )
        .unwrap();
        let definition = PolicyDefinition {
            schema_version: schema(1),
            metadata: metadata(),
            analysis: PolicyAnalysis::Match {
                spec: MatchPolicySpec {
                    guards: Default::default(),
                    barrier_out_at_sinks: false,
                    selector: inline_selector(),
                },
            },
            on_unknown: OnUnknownSpec::default(),
            completion_on_depth_bound_reached: false,
            classification: Some(PolicyClassificationSpec {
                fallback: TaxonomyClassificationSpec {
                    taxonomy: "Bifrost".to_string(),
                    identifier: "example".to_string(),
                    name: None,
                },
                refinements: Vec::new(),
                cvss: Some(CvssPolicySpec {
                    version: CvssVersion::V4_0,
                    emit: CvssEmitPolicy::WhenBaseComplete,
                    metric_rules: vec![
                        CvssMetricRule::try_new(
                            CvssBaseMetric::Av,
                            value,
                            CvssEvidencePredicate::AnalysisType {
                                analysis_type: PolicyAnalysisType::Match,
                            },
                            PolicyCvssBasis::PolicyAssertion,
                            CvssEvidenceScope::System {
                                system: CvssSystemScope::VulnerableSystem,
                            },
                            vec![PolicyEvidenceRef::Selector {
                                path: PolicySelectorPath::new("/analysis/missing").unwrap(),
                            }],
                            "Network path".to_string(),
                            Vec::new(),
                        )
                        .unwrap(),
                    ],
                }),
            }),
            report: PolicyReportOptions::default(),
        };

        assert_eq!(
            ensure_inline_local_policy(&definition),
            Err(
                InlineLocalSemanticProjectionError::DanglingSelectorReference {
                    path: "/analysis/missing".to_string(),
                }
            )
        );
    }
    #[test]
    fn typed_sets_sort_by_stable_identity_before_json_field_order() {
        let values = [
            TaxonomyClassificationSpec {
                taxonomy: "z-taxonomy".to_string(),
                identifier: "a-id".to_string(),
                name: None,
            },
            TaxonomyClassificationSpec {
                taxonomy: "a-taxonomy".to_string(),
                identifier: "z-id".to_string(),
                name: None,
            },
            TaxonomyClassificationSpec {
                taxonomy: "a-taxonomy".to_string(),
                identifier: "z-id".to_string(),
                name: None,
            },
        ];
        assert_eq!(
            sorted_typed_values(
                values.iter(),
                compare_taxonomy_classifications,
                taxonomy_classification_to_json,
            ),
            json!([
                { "taxonomy": "a-taxonomy", "identifier": "z-id" },
                { "taxonomy": "z-taxonomy", "identifier": "a-id" },
            ])
        );
    }

    /// The relational plan family every byte-stability and hash-sensitivity
    /// test below varies one construct of.
    ///
    /// The bindings are two occurrence relations, so every field the variants
    /// name -- `ast_id`, `role`, the nullable `target_id`, the integer
    /// `target_count` -- comes from the same published row registry.
    fn relational_policy(plan: &str) -> String {
        format!(
            r#"(policy
  :id "test.relational.canonical"
  :name "Relational canonical"
  :message "M"
  :severity warning
  :analysis (analysis
    :type assertion
{plan}))"#
        )
    }

    /// The plan every existing relational document projects today: bindings,
    /// one inner join, one group with an equality-filtered count, one
    /// assertion.
    const LEGACY_PLAN: &str = r#"    (bind :name site :query (rql (occurrences :role [member_position])))
    (bind :name cand :query (rql (occurrences :role [member_position])))
    (join :left site :right cand :on ((ast_id ast_id)))
    (group :name by-site :by (site.ast_id)
      (aggregate :name reads :op count :where ((cand.role eq member_position))))
    (assert :group by-site :value reads :cardinality (exactly 1))"#;

    fn canonical_semantic_bytes(source: &str) -> Vec<u8> {
        let parsed = crate::parse_rqlp_source(
            source,
            crate::PolicySourceIdentity::new("test:relational-canonical"),
        )
        .expect("the relational policy parses");
        let value = parsed
            .document()
            .to_inline_local_canonical_semantic_json()
            .expect("an inline relational policy is a closed document");
        serde_json_canonicalizer::to_vec(&value)
            .expect("validated policy values have a canonical JSON encoding")
    }

    fn canonical_semantic_sha256(source: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(canonical_semantic_bytes(source));
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// A document that uses none of the new constructs must project exactly
    /// the bytes it projected before they existed.
    ///
    /// The semantic hash of every relational policy is the digest of these
    /// bytes, so one added key would invalidate every stored baseline and
    /// suppression. The pinned digest is the guard; the key-set assertion is
    /// what tells a future reader which key moved.
    #[test]
    fn an_existing_relational_document_projects_byte_identical_canonical_json() {
        let source =
            relational_policy(LEGACY_PLAN).replacen("(policy", "(policy :schema-version 1", 1);
        // Both values were read from the projection as it stood before the
        // filter, project, and extended predicate constructs existed.
        assert_eq!(
            canonical_semantic_bytes(&source).len(),
            1201,
            "the canonical projection of a pre-derivation relational plan changed length"
        );
        assert_eq!(
            canonical_semantic_sha256(&source),
            "10ecdf3ee9638a40adfe8d9d243512c31f7dbb5a98105eeb193e6de39748d2a5",
            "the canonical projection of a pre-derivation relational plan moved"
        );

        let parsed = crate::parse_rqlp_source(
            &source,
            crate::PolicySourceIdentity::new("test:relational-canonical"),
        )
        .expect("the relational policy parses");
        let value = parsed
            .document()
            .to_inline_local_canonical_semantic_json()
            .expect("an inline relational policy is a closed document");
        let plan = value
            .pointer("/analysis/plan")
            .and_then(Value::as_object)
            .expect("a relational analysis projects a plan");
        let mut plan_keys = plan.keys().map(String::as_str).collect::<Vec<_>>();
        plan_keys.sort_unstable();
        assert_eq!(
            plan_keys,
            vec!["assertions", "bindings", "groups", "joins", "limits"],
            "a plan with no derivations must not publish a derivations key"
        );
        let predicate = value
            .pointer("/analysis/plan/groups/0/aggregates/0/where/0")
            .and_then(Value::as_object)
            .expect("the group aggregate projects its predicate");
        let mut predicate_keys = predicate.keys().map(String::as_str).collect::<Vec<_>>();
        predicate_keys.sort_unstable();
        assert_eq!(
            predicate_keys,
            vec!["field", "op", "value"],
            "an equality predicate over a literal keeps the object it always projected"
        );
    }

    /// The subject every origin-shape variant below shares: a call written
    /// under a loop, with both nodes captured.
    fn origin_shape_policy(asserts: &str) -> String {
        format!(
            r#"(policy
  :id "test.origin-shape.canonical"
  :name "Origin shape canonical"
  :message "M"
  :severity note
  :analysis (analysis
    :type assertion
    :subject (rql (inside-decl (loop :capture "region")
                               (call :callee (name "open") :capture "smell")))
    :asserts [{asserts}]))"#
        )
    }

    /// A document that predates the origin-shape record (#2647), used both as
    /// the "unchanged" pin and as the base every variant is compared against.
    const PRE_ORIGIN_SHAPE_ASSERT: &str = r#"(assert-value-origin :id base :at "smell" :role value_reference :established outside :relative-to "region")"#;

    /// Every new construct is a semantic difference, so each one must move the
    /// hash. A construct that did not would let two policies that mean
    /// different things share one identity, one baseline and one suppression.
    #[test]
    fn declared_inconclusive_reason_is_part_of_canonical_identity() {
        let source = relational_policy(LEGACY_PLAN);
        assert_eq!(
            canonical_semantic_sha256(&source.replacen("(policy", "(policy :schema-version 1", 1)),
            "10ecdf3ee9638a40adfe8d9d243512c31f7dbb5a98105eeb193e6de39748d2a5"
        );
        let declared = source.replace(
            ":cardinality (exactly 1)",
            ":cardinality (exactly 1) :on-violation (inconclusive :reason \"first\")",
        );
        assert_ne!(
            canonical_semantic_sha256(&declared),
            canonical_semantic_sha256(&declared.replace("first", "second"))
        );
    }

    #[test]
    fn each_new_relational_construct_changes_the_semantic_hash() {
        let base = canonical_semantic_sha256(&relational_policy(LEGACY_PLAN));
        let variants: &[(&str, String)] = &[
            (
                "join kind",
                relational_policy(
                    // A semi join does not carry the right relation columns,
                    // so the fold reads the left one instead.
                    &LEGACY_PLAN
                        .replace(
                            "(join :left site :right cand :on ((ast_id ast_id)))",
                            "(join :left site :right cand :kind semi :on ((ast_id ast_id)))",
                        )
                        .replace(
                            "(cand.role eq member_position)",
                            "(site.role eq member_position)",
                        ),
                ),
            ),
            (
                "predicate operator",
                relational_policy(&LEGACY_PLAN.replace(
                    "(cand.role eq member_position)",
                    "(cand.role ne member_position)",
                )),
            ),
            (
                "field-to-field operand",
                relational_policy(&LEGACY_PLAN.replace(
                    "(cand.role eq member_position)",
                    "(cand.ast_id eq site.ast_id)",
                )),
            ),
            (
                "membership operand",
                relational_policy(&LEGACY_PLAN.replace(
                    "(cand.role eq member_position)",
                    "(cand.role in (member_position value_reference))",
                )),
            ),
            (
                "null test",
                relational_policy(&LEGACY_PLAN.replace(
                    "(cand.role eq member_position)",
                    "(cand.target_id is-not-null)",
                )),
            ),
            (
                "negated null test",
                relational_policy(
                    &LEGACY_PLAN
                        .replace("(cand.role eq member_position)", "(cand.target_id is-null)"),
                ),
            ),
            (
                "aggregate operation",
                relational_policy(&LEGACY_PLAN.replace(
                    ":name reads :op count :where",
                    ":name reads :op max :value cand.target_count :where",
                )),
            ),
        ];

        let mut seen = vec![("base", base)];
        for (what, source) in variants {
            let hash = canonical_semantic_sha256(source);
            for (other, other_hash) in &seen {
                assert_ne!(
                    &hash, other_hash,
                    "the {what} variant projects the same canonical JSON as the {other} plan"
                );
            }
            seen.push((what, hash));
        }
    }
    /// The semantic hash is the finding identity, the baseline key, and the
    /// suppression key. Adding the origin-shape record must therefore be
    /// invisible to documents that do not use it, and every field of it that
    /// changes what the assert means must move the hash of documents that do.
    #[test]
    fn the_origin_shape_record_is_hash_sensitive_and_leaves_other_documents_alone() {
        // Pinned before the record existed: a document that uses none of the
        // new vocabulary must project exactly the bytes it always projected.
        let untouched = origin_shape_policy(PRE_ORIGIN_SHAPE_ASSERT).replacen(
            "(policy",
            "(policy :schema-version 1",
            1,
        );
        assert_eq!(
            canonical_semantic_bytes(&untouched).len(),
            642,
            "the canonical projection of a document without the origin-shape record changed length"
        );
        assert_eq!(
            canonical_semantic_sha256(&untouched),
            "1fb3c8a0d8fd70f36173f26e2ae6c782645060de3541d72502a44c921f110354",
            "the canonical projection of a document without the origin-shape record moved"
        );

        let with_record = |max_elements: u32| {
            origin_shape_policy(&format!(
                r#"(assert-origin-shape :id small :at "region" :anchor "smell" :role value_reference :shape collection-literal :max-elements {max_elements})"#
            ))
        };
        let eight = with_record(8);
        assert_ne!(
            canonical_semantic_sha256(&eight),
            canonical_semantic_sha256(&untouched),
            "the origin-shape record is semantic content, not decoration"
        );
        assert_ne!(
            canonical_semantic_sha256(&eight),
            canonical_semantic_sha256(&with_record(9)),
            "`:max-elements` decides which loops the assert excludes, so it must move the hash"
        );

        // The projected object is what the digest is taken over, so name the
        // keys a future reader would have to account for.
        let parsed = crate::parse_rqlp_source(
            &eight,
            crate::PolicySourceIdentity::new("test:origin-shape-canonical"),
        )
        .expect("the origin-shape policy parses");
        let value = parsed
            .document()
            .to_inline_local_canonical_semantic_json()
            .expect("an inline assertion policy is a closed document");
        let assertion = value
            .pointer("/analysis/asserts/0")
            .and_then(Value::as_object)
            .expect("an assertion analysis projects its asserts");
        let mut assertion_keys = assertion.keys().map(String::as_str).collect::<Vec<_>>();
        assertion_keys.sort_unstable();
        assert_eq!(
            assertion_keys,
            vec![
                "anchor",
                "at",
                "id",
                "kind",
                "max_elements",
                "role",
                "shape"
            ],
            "the origin-shape projection publishes exactly its decoded fields"
        );
        assert_eq!(assertion["kind"], json!("origin_shape"));
        assert_eq!(assertion["max_elements"], json!(8));
        assert_eq!(assertion["shape"], json!("collection-literal"));
    }
}
