use crate::analyzer::semantic_model::model::*;

use brokk_bifrost_core::analyzer::canonical_hash::is_lower_sha256;

use brokk_bifrost_core::analyzer::identifier::validate_identifier;

use crate::analyzer::semantic_model::DeferredYieldsPayload;

use brokk_bifrost_semantic_api::analyzer::semantic::workspace_document::has_portable_windows_path_prefix;
use brokk_bifrost_semantic_api::analyzer::semantic_model::model::has_uncovered_callable_formal;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Bounds the per-claim version lists, so overlap and coverage checks stay
/// small: a claim names a handful of audited releases, not a registry dump.
pub(super) const MAX_MACRO_CLAIM_VERSIONS: usize = 256;

/// Bounds claims times selector versions across a pack, which bounds the
/// overlap index and its checks. Real packs state a few macros over a few
/// audited releases.
pub(super) const MAX_PACK_MACRO_CLAIM_VERSIONS: usize = 65_536;

/// A macro-effect selector fixes one exact version only through an explicit
/// `=major.minor.patch` requirement. Ranges, partial exacts and wildcards are
/// not accepted: they would claim releases inside a span that nobody audited.
fn macro_exact_version(requirement: &VersionReq) -> Option<Version> {
    let [comparator] = requirement.comparators.as_slice() else {
        return None;
    };
    if comparator.op != semver::Op::Exact
        || comparator.minor.is_none()
        || comparator.patch.is_none()
    {
        return None;
    }
    Some(Version {
        major: comparator.major,
        minor: comparator.minor?,
        patch: comparator.patch?,
        pre: comparator.pre.clone(),
        build: semver::BuildMetadata::EMPTY,
    })
}

/// The exact audited versions shared by every claim in one claim-only shard.
/// Versions are a set, so overlap checks are lookups.
struct MacroClaimSelector {
    package_name: String,
    versions: Vec<Version>,
}

pub(crate) fn rust_reexport_target_segment_valid(segment: &str) -> bool {
    !segment.is_empty() && !segment.contains('.')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub path: String,
    pub message: String,
}

impl Diagnostic {
    pub(crate) fn error(
        code: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: DiagnosticSeverity::Error,
            code: code.into(),
            path: path.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct ValidationLimits {
    pub max_shards: usize,
    pub max_records_per_shard: usize,
    pub max_records_per_pack: usize,
    pub max_text_bytes: usize,
    pub max_depth: usize,
}

/// Largest successful admission thresholds observed by the ordinary validator.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ValidationCensus {
    pub max_text_bytes: usize,
    pub max_depth: usize,
}

impl ValidationCensus {
    pub fn merge(&mut self, other: Self) {
        self.max_text_bytes = self.max_text_bytes.max(other.max_text_bytes);
        self.max_depth = self.max_depth.max(other.max_depth);
    }
}

fn valid_go_import_path(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('/')
        && !value.contains('\\')
        && !value.chars().any(char::is_whitespace)
        && !value.chars().any(char::is_control)
        && value
            .split('/')
            .all(|component| !component.is_empty() && component != "." && component != "..")
}

fn valid_go_source_range(range: SourceByteRange) -> bool {
    range.start < range.end
}

fn contains_source_range(outer: SourceByteRange, inner: SourceByteRange) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

fn contains_strict_source_range(outer: SourceByteRange, inner: SourceByteRange) -> bool {
    outer.start < inner.start && inner.end < outer.end
}

/// Authored input may omit pins, but cannot declare an engine production key.
pub fn check_authored_selectors(pack: &AuthoredSemanticModelPack) -> Vec<Diagnostic> {
    let mut errors = Vec::new();
    for shard in &pack.shards {
        for selector in &shard.activation {
            if !authored_selector_fields_valid(selector) {
                errors.push(Diagnostic::error(
                    "selector.provenance",
                    &shard.id,
                    "authored selectors may use only artifact_sha256",
                ));
            }
        }
        if let Some(values) = &shard.callable_values {
            for (index, identity) in values.anonymous_callables.iter().enumerate() {
                if !shard.activation.iter().any(|selector| {
                    selector.artifact_sha256.as_deref() == Some(&identity.artifact_sha256)
                }) {
                    errors.push(Diagnostic::error(
                        "callable_values.anonymous_artifact",
                        format!(
                            "$.shards[{}/callable_values].anonymous_callables[{index}].artifact_sha256",
                            shard.id
                        ),
                        "anonymous callable digest must match an artifact-pinned authored selector",
                    ));
                }
            }
        }
        if let Some(values) = &shard.runtime_values {
            for (index, exposure) in values.exposures.iter().enumerate() {
                if !shard.activation.iter().any(|selector| {
                    runtime_artifact_matches_selector(&exposure.runtime, selector)
                        && selector
                            .configurations
                            .contains(&exposure.runtime_profile_digest)
                }) {
                    errors.push(Diagnostic::error("runtime.activation_profile_unbound", format!("$.shards[{}/runtime_values].exposures[{index}]", shard.id), "authored runtime artifact, digest and profile must be bound by one selector"));
                }
            }
        }
    }
    errors
}

/// Engine production must bind its full input and its own extraction identity.
pub fn check_generated_selectors(pack: &AuthoredSemanticModelPack) -> Vec<Diagnostic> {
    let mut errors = Vec::new();
    let Some(extraction) = &pack.extraction else {
        return vec![Diagnostic::error(
            "selector.provenance",
            "$.extraction",
            "generated dependency requires extraction input evidence",
        )];
    };
    for shard in &pack.shards {
        for selector in &shard.activation {
            if !generated_selector_fields_valid(selector) {
                errors.push(Diagnostic::error(
                    "selector.provenance",
                    &shard.id,
                    "generated selectors require only production_input_digest",
                ));
            }
        }
        if let Some(values) = &shard.callable_values {
            for (index, identity) in values.anonymous_callables.iter().enumerate() {
                if identity.artifact_sha256 != extraction.digest()
                    || !shard.activation.iter().any(generated_selector_fields_valid)
                {
                    errors.push(Diagnostic::error("callable_values.anonymous_artifact", format!("$.shards[{}/callable_values].anonymous_callables[{index}].artifact_sha256", shard.id), "generated anonymous callable digest must match its extraction input and production selector"));
                }
            }
        }
        if let Some(values) = &shard.runtime_values {
            for (index, exposure) in values.exposures.iter().enumerate() {
                let runtime = &exposure.runtime;
                if !shard.activation.iter().any(|selector| {
                    generated_selector_fields_valid(selector)
                        && selector
                            .configurations
                            .contains(&exposure.runtime_profile_digest)
                        && match (
                            runtime.runtime_artifact.as_deref(),
                            runtime.runtime_artifact_digest.as_deref(),
                        ) {
                            (Some(artifact), Some(digest)) => {
                                digest == extraction.digest()
                                    && runtime_artifact_coordinate_matches(artifact, selector)
                            }
                            _ => selector.package.is_none(),
                        }
                }) {
                    errors.push(Diagnostic::error("runtime.activation_profile_unbound", format!("$.shards[{}/runtime_values].exposures[{index}]", shard.id), "generated runtime artifact must match its extraction input and production selector"));
                }
            }
        }
    }
    errors
}

pub fn authored_selector_fields_valid(selector: &ActivationSelector) -> bool {
    selector.production_input_digest.is_none()
}

pub fn generated_selector_fields_valid(selector: &ActivationSelector) -> bool {
    selector.artifact_sha256.is_none() && selector.production_input_digest.is_some()
}

/// Check enclosing binders over the complete declaration set.
pub(crate) fn validate_enclosing_scopes(types: &[&TypeFact]) -> Vec<Diagnostic> {
    enclosing_scope_diagnostics(types)
}

fn enclosing_scope_diagnostics(types: &[&TypeFact]) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let types_by_name = types
        .iter()
        .map(|fact| (fact.name.as_str(), *fact))
        .collect::<HashMap<_, _>>();
    // Any inventory can carry evidence about a nested type. Collect every
    // static assertion instead of choosing a listing by insertion order; this
    // also fails closed if another inventory contradicts that assertion.
    let static_nested = types
        .iter()
        .flat_map(|owner| owner.jvm_inventory.iter())
        .flat_map(|inventory| &inventory.nested_types)
        .filter(|nested| nested.is_static)
        .map(|nested| nested.owner_fqn.as_str())
        .collect::<HashSet<_>>();
    for owner in types {
        let scope = &owner.enclosing_type_parameters;
        let path = format!("$.types[{}].enclosing_type_parameters", owner.id);
        for parameter in scope {
            // Names are used only for the specified dotted-prefix validation
            // predicate, never to infer an owner for bound lookup.
            let declaring_owner = owner.name.rmatch_indices('.').find_map(|(index, _)| {
                types_by_name
                    .get(&owner.name[..index])
                    .copied()
                    .filter(|outer| outer.type_parameters.contains(parameter))
            });
            if owner.type_parameters.contains(parameter) || declaring_owner.is_none() {
                diagnostics.push(Diagnostic::error(
                    "type.invalid_enclosing_parameter",
                    &path,
                    format!(
                        "{} has no unshadowed enclosing declaration for {parameter}",
                        owner.name
                    ),
                ));
                continue;
            }
            let Some(declaring_owner) = declaring_owner else {
                continue;
            };
            let static_kind = matches!(
                owner.type_kind,
                TypeKind::Interface | TypeKind::Annotation | TypeKind::Enum | TypeKind::Record
            ) || owner
                .name
                .rmatch_indices('.')
                .filter_map(|(index, _)| {
                    let prefix = &owner.name[..index];
                    (prefix.len() >= declaring_owner.name.len())
                        .then(|| types_by_name.get(prefix).copied())
                        .flatten()
                })
                .any(|outer| {
                    matches!(outer.type_kind, TypeKind::Interface | TypeKind::Annotation)
                        || (outer.name != declaring_owner.name
                            && matches!(outer.type_kind, TypeKind::Enum | TypeKind::Record))
                });
            if static_kind {
                diagnostics.push(Diagnostic::error(
                    "type.static_enclosing_scope",
                    &path,
                    format!("{} crosses an implicitly static type boundary", owner.name),
                ));
                continue;
            }
            let prefixes = std::iter::once(owner.name.as_str()).chain(
                owner
                    .name
                    .rmatch_indices('.')
                    .map(|(index, _)| &owner.name[..index]),
            );
            if let Some(boundary) = prefixes
                .take_while(|name| name.len() > declaring_owner.name.len())
                .find(|name| static_nested.contains(name))
            {
                diagnostics.push(Diagnostic::error(
                    "type.static_enclosing_scope",
                    &path,
                    format!("{boundary} has a static enclosing boundary"),
                ));
            }
        }
    }
    diagnostics
}

pub(crate) fn validate_pack(
    pack: &AuthoredSemanticModelPack,
    limits: ValidationLimits,
) -> Vec<Diagnostic> {
    validate_pack_internal(pack, limits, true).0
}

#[doc(hidden)]
pub fn validate_pack_locally(
    pack: &AuthoredSemanticModelPack,
    limits: ValidationLimits,
) -> Vec<Diagnostic> {
    validate_pack_internal(pack, limits, false).0
}

pub fn validate_pack_locally_with_census(
    pack: &AuthoredSemanticModelPack,
    limits: ValidationLimits,
) -> (Vec<Diagnostic>, ValidationCensus) {
    let (diagnostics, _, census, _) = validate_pack_internal(pack, limits, false);
    (diagnostics, census)
}

// The artifact decoder needs the construction-time refusal fact. Diagnostics
// alone cannot prove that a failed validation is a content defect (#14415).
pub(crate) fn validate_pack_locally_with_refusals(
    pack: &AuthoredSemanticModelPack,
    limits: ValidationLimits,
) -> (Vec<Diagnostic>, ValidationCensus, bool) {
    let (diagnostics, _, census, refused) = validate_pack_internal(pack, limits, false);
    (diagnostics, census, refused)
}

#[doc(hidden)]
pub fn validate_csmi_profile_evidence(pack: &AuthoredSemanticModelPack) -> Vec<Diagnostic> {
    let mut diagnostics =
        crate::analyzer::semantic_model::csmi::python::validate_profile_evidence(pack);
    diagnostics
        .extend(crate::analyzer::semantic_model::csmi::python::validate_native_identities(pack));
    diagnostics
}

/// Validates `pack` at its declared schema version and also returns the
/// lowest version whose gates admit every field the pack uses.
pub(crate) fn validate_pack_internal(
    pack: &AuthoredSemanticModelPack,
    limits: ValidationLimits,
    validate_references: bool,
) -> (Vec<Diagnostic>, u32, ValidationCensus, bool) {
    let mut validator = Validator {
        language: pack.language.clone(),
        go_packages_by_type_id: HashMap::new(),
        go_local_types: HashSet::new(),
        go_current_package: None,
        diagnostics: Vec::new(),
        refused: false,
        limits,
        census: ValidationCensus::default(),
        stable_ids: HashMap::new(),
        declaration_ids: HashSet::new(),
        anonymous_callable_ids: HashSet::new(),
        type_ids: HashSet::new(),
        type_kinds_by_id: HashMap::new(),
        type_kinds_by_name: HashMap::new(),
        member_ids: HashSet::new(),
        member_owners: HashMap::new(),
        member_family_complete: HashMap::new(),
        member_operations: HashMap::new(),
        procedure_ids: HashSet::new(),
        procedure_targets: HashMap::new(),
        ruby_member_domains: HashMap::new(),
        type_parameters_by_id: HashMap::new(),
        trait_ids: HashSet::new(),
        pack_completeness: pack.completeness,
        pack_id_bytes: pack.pack_id.len(),
        schema_version: pack.schema_version,
        required_schema_version: VERSION_INDEPENDENT_COMPATIBILITY_SCHEMA_VERSION,
        generated_pack: pack.extraction.is_some() || pack.safety.generated_code_only,
        validate_references,
    };
    // #10572: JVM is_sealed changes meaning at schema 43: it describes
    // PermittedSubclasses only, instead of the legacy sealed-or-final bit.
    // Minimization must preserve that meaning, even without explicit finality.
    if pack.schema_version >= CLASS_FINALITY_MIN_SCHEMA_VERSION
        && pack.extraction.as_ref().is_some_and(|extraction| {
            matches!(
                extraction.kind,
                ArtifactExtractionKind::JavaClassJar
                    | ArtifactExtractionKind::JavaSourceJar
                    | ArtifactExtractionKind::JdkJmodSet
                    | ArtifactExtractionKind::JdkSourceZip
            )
        })
        && pack.shards.iter().any(|shard| {
            matches!(&shard.payload,
            AuthoredPayload::DeclarationFacts { types, .. } if !types.is_empty())
        })
    {
        validator.required_schema_version = CLASS_FINALITY_MIN_SCHEMA_VERSION;
    }
    validator.validate(pack);
    validator
        .diagnostics
        .extend(crate::analyzer::semantic_model::csmi::python::validate_native_identities(pack));
    if validate_references {
        validator
            .diagnostics
            .extend(crate::analyzer::semantic_model::csmi::python::validate_profile_evidence(pack));
    }
    validator
        .diagnostics
        .sort_by(|left, right| (&left.path, &left.code).cmp(&(&right.path, &right.code)));
    (
        validator.diagnostics,
        validator.required_schema_version,
        validator.census,
        validator.refused,
    )
}

/// Collect declared type IDs in non-hierarchy fields of modeled facts.
use crate::analyzer::semantic_model::artifact::{
    collect_declared_type_refs as collect_type, collect_implemented_trait_refs as collect_trait,
    collect_self_pattern_refs as collect_pattern,
};
pub fn collect_member_type_refs(fact: &MemberFact, refs: &mut HashSet<String>) {
    for ty in fact
        .implemented_trait
        .iter()
        .chain(&fact.value_type)
        .chain(&fact.proxied_type)
        .chain(&fact.extension_receiver)
        .chain(&fact.extension_receiver_constraints)
        .chain(&fact.exact_return_classes)
        .chain(fact.inherent_impl_self_arguments.iter().flatten())
    {
        collect_type(ty, refs);
    }
    if let Some(RustSelfForm::Other { pattern }) = &fact.self_form {
        collect_pattern(pattern, refs);
    }
    for bound in fact.inherent_impl_bounds.iter().flatten() {
        collect_type(&bound.subject, refs);
        collect_trait(&bound.bound, refs);
    }
    if let Some(signature) = &fact.signature {
        for bound in signature.bounds.iter().flatten() {
            collect_type(&bound.subject, refs);
            collect_trait(&bound.bound, refs);
        }
        for parameter in &signature.parameters {
            collect_type(&parameter.r#type, refs);
        }
        if let Some(returns) = &signature.returns {
            collect_type(returns, refs);
        }
    }
    if let Some(ImplicitOperation::ConversionOperator { target }) = &fact.implicit_operation {
        collect_type(target, refs);
    }
}
pub fn collect_type_fact_refs(fact: &TypeFact, refs: &mut HashSet<String>) {
    if let Some(target) = &fact.alias_target {
        collect_type(target, refs);
    }
    if let Some(layout) = &fact.tuple_fields {
        for slot in &layout.fields {
            if let TupleFieldSlot::Public { id, r#type, .. } = slot {
                refs.insert(id.clone());
                collect_type(r#type, refs);
            }
        }
    }
    for default in fact.type_parameter_defaults.iter().flatten() {
        if let GenericParameterDefault::Type { r#type } = default {
            collect_type(r#type, refs);
        }
    }
    for implementation in &fact.implemented_traits {
        collect_trait(implementation, refs);
    }
    for implementation in &fact.generic_trait_impls {
        collect_pattern(&implementation.self_pattern, refs);
        for bound in &implementation.bounds {
            collect_type(&bound.subject, refs);
            collect_trait(&bound.bound, refs);
        }
        collect_trait(&implementation.implementation, refs);
    }
    for ty in fact.runtime_bases.iter().flatten() {
        collect_type(ty, refs);
    }
    for constraint in &fact.type_parameter_constraints {
        for ty in &constraint.constraint.referenced_types {
            collect_type(ty, refs);
        }
    }
    for entry in fact.declaration_type_parameter_bounds.iter().flatten() {
        for bound in entry.bounds.iter().flatten() {
            collect_type(&bound.subject, refs);
            collect_trait(&bound.bound, refs);
        }
    }
    if let Some(underlying) = &fact.underlying_type {
        for ty in &underlying.referenced_types {
            collect_type(ty, refs);
        }
    }
    if let Some(TypeValueSemantics {
        copy: Some(TypeCopySemantics::ViaMember { member }),
        ..
    }) = &fact.value_semantics
    {
        refs.insert(member.clone());
    }
    if let Some(effects) = fact
        .value_semantics
        .as_ref()
        .and_then(|value| value.drop_effects.as_ref())
    {
        for ty in effects.payloads.iter().chain(&effects.field_types) {
            collect_type(ty, refs);
        }
    }
    for embedded in &fact.embedded_types {
        collect_type(&embedded.target, refs);
    }
}

/// Reject hidden declarations split from their owned members or relations.
/// Call on the complete decoded shard inventory at compiled-pack admission.
pub fn validate_hidden_declaration_shards(shards: &[AuthoredShard]) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut hidden_shards = HashMap::new();
    for (shard_index, shard) in shards.iter().enumerate() {
        if let AuthoredPayload::DeclarationFacts { types, .. } = &shard.payload {
            for fact in types
                .iter()
                .filter(|fact| fact.jvm_hierarchy_only.is_some())
            {
                hidden_shards.insert(fact.id.as_str(), shard_index);
            }
        }
    }
    if hidden_shards.is_empty() {
        return diagnostics;
    }
    for (shard_index, shard) in shards.iter().enumerate() {
        if let AuthoredPayload::DeclarationFacts { types, members, .. } = &shard.payload {
            for (index, fact) in types
                .iter()
                .enumerate()
                .filter(|(_, fact)| fact.jvm_hierarchy_only.is_none())
            {
                let mut refs = HashSet::new();
                collect_type_fact_refs(fact, &mut refs);
                if let Some(inventory) = &fact.jvm_inventory {
                    for member in &inventory.additional_members {
                        collect_member_type_refs(member, &mut refs);
                    }
                }
                if refs
                    .iter()
                    .any(|id| hidden_shards.contains_key(id.as_str()))
                {
                    diagnostics.push(Diagnostic::error(
                        "declaration.jvm_hidden_type_reference",
                        format!("$.shards[{shard_index}].payload.types[{index}]"),
                        "visible type facts may reference hidden type IDs only in hierarchy edges",
                    ));
                }
            }
            for (index, fact) in members
                .iter()
                .enumerate()
                .filter(|(_, fact)| !hidden_shards.contains_key(fact.owner.as_str()))
            {
                let mut refs = HashSet::new();
                collect_member_type_refs(fact, &mut refs);
                if refs
                    .iter()
                    .any(|id| hidden_shards.contains_key(id.as_str()))
                {
                    diagnostics.push(Diagnostic::error(
                        "declaration.jvm_hidden_type_reference",
                        format!("$.shards[{shard_index}].payload.members[{index}]"),
                        "visible member facts may not reference hidden type IDs",
                    ));
                }
            }
        }
    }
    let mut hidden_declarations = hidden_shards.clone();
    for (shard_index, shard) in shards.iter().enumerate() {
        if let AuthoredPayload::DeclarationFacts { types, .. } = &shard.payload {
            for fact in types
                .iter()
                .filter(|fact| fact.jvm_hierarchy_only.is_some())
            {
                if let Some(inventory) = &fact.jvm_inventory {
                    for member in &inventory.additional_members {
                        hidden_declarations.insert(member.id.as_str(), shard_index);
                    }
                }
            }
        }
    }
    for (shard_index, shard) in shards.iter().enumerate() {
        if let AuthoredPayload::DeclarationFacts { members, .. } = &shard.payload {
            for (index, member) in members.iter().enumerate() {
                if let Some(&owner_shard) = hidden_shards.get(member.owner.as_str()) {
                    hidden_declarations.insert(member.id.as_str(), owner_shard);
                    if owner_shard != shard_index {
                        diagnostics.push(Diagnostic::error(
                            "declaration.jvm_hidden_member_shard",
                            format!("$.shards[{shard_index}].payload.members[{index}].owner"),
                            "a hidden owner's members must be in its declaring shard",
                        ));
                    }
                }
            }
        }
    }
    // Members are not declaration containers in the hidden projection. A
    // nested member would otherwise escape the hidden-owner filter.
    for (shard_index, shard) in shards.iter().enumerate() {
        if let AuthoredPayload::DeclarationFacts { members, .. } = &shard.payload {
            for (index, member) in members.iter().enumerate() {
                if hidden_declarations.contains_key(member.owner.as_str())
                    && !hidden_shards.contains_key(member.owner.as_str())
                {
                    diagnostics.push(Diagnostic::error(
                        "declaration.jvm_hidden_member_owner",
                        format!("$.shards[{shard_index}].payload.members[{index}].owner"),
                        "a member cannot be owned by a hidden member",
                    ));
                }
            }
        }
    }
    for (shard_index, shard) in shards.iter().enumerate() {
        if let AuthoredPayload::DeclarationFacts { types, .. } = &shard.payload {
            for (type_index, fact) in types.iter().enumerate() {
                if let Some(inventory) = &fact.jvm_inventory {
                    for (index, member) in inventory.additional_members.iter().enumerate() {
                        if let Some(&owner_shard) = hidden_declarations.get(member.owner.as_str())
                            && (owner_shard != shard_index || member.owner != fact.id)
                        {
                            diagnostics.push(Diagnostic::error(
                                "declaration.jvm_hidden_member_owner",
                                format!("$.shards[{shard_index}].payload.types[{type_index}].jvm_inventory.additional_members[{index}].owner"),
                                "a hidden member must belong to its declaring hidden owner",
                            ));
                        }
                    }
                }
            }
        }
    }
    for (shard_index, shard) in shards.iter().enumerate() {
        if let AuthoredPayload::DeclarationFacts { relations, .. } = &shard.payload {
            for (index, relation) in relations.iter().enumerate() {
                for (field, target) in [("from", &relation.from), ("to", &relation.to)] {
                    if hidden_declarations
                        .get(target.as_str())
                        .is_some_and(|owner| *owner != shard_index)
                    {
                        diagnostics.push(Diagnostic::error(
                "declaration.jvm_hidden_relation_shard",
                format!("$.shards[{shard_index}].payload.relations[{index}].{field}"),
                "a relation involving a hidden declaration must be in its declaring shard",
                ));
                    }
                }
            }
        }
    }

    diagnostics
}

// Whole-pack check: Declared targets identify types, never member declarations.
pub(crate) fn validate_alias_target_types(types: &[&TypeFact]) -> Option<Diagnostic> {
    let type_ids: HashSet<_> = types.iter().map(|fact| fact.id.as_str()).collect();
    for fact in types {
        let Some(target) = &fact.alias_target else {
            continue;
        };
        let mut references = HashSet::new();
        crate::analyzer::semantic_model::artifact::collect_declared_type_refs(
            target,
            &mut references,
        );
        let mut invalid: Vec<_> = references
            .into_iter()
            .filter(|id| !type_ids.contains(id.as_str()))
            .collect();
        invalid.sort();
        if !invalid.is_empty() {
            return Some(Diagnostic::error(
                "declaration.alias_target_not_type",
                format!("$.types[{}].alias_target", fact.id),
                format!("alias targets must reference type declarations: {invalid:?}"),
            ));
        }
    }
    None
}

/// A borrowed target shared by authored and compiled pack validation.
#[doc(hidden)]
pub struct SummaryFormalTarget<'a> {
    pub id: &'a str,
    pub path: &'a str,
    pub symbol: &'a str,
    pub has_receiver: bool,
    pub variadic: bool,
    pub parameter_count: u32,
    pub formals: &'a [AuthoredProcedureFormal],
}

const MAX_FORMAL_MISMATCH_DIAGNOSTICS: usize = 256;

#[derive(Clone)]
struct TwoWitness<'a, T> {
    first: Option<(T, &'a str)>,
    second: Option<(T, &'a str)>,
}
impl<T> Default for TwoWitness<'_, T> {
    fn default() -> Self {
        Self {
            first: None,
            second: None,
        }
    }
}
impl<'a, T: Copy + Eq> TwoWitness<'a, T> {
    fn insert(&mut self, value: T, id: &'a str) {
        match self.first {
            None => self.first = Some((value, id)),
            Some((first, _)) if first != value && self.second.is_none() => {
                self.second = Some((value, id))
            }
            _ => {}
        }
    }
    fn merge(&mut self, other: &Self) {
        if let Some((value, id)) = other.first {
            self.insert(value, id);
        }
        if let Some((value, id)) = other.second {
            self.insert(value, id);
        }
    }
    fn conflict(&self, actual: &T) -> Option<&'a str> {
        self.first
            .filter(|(v, _)| v != actual)
            .or_else(|| self.second.filter(|(v, _)| v != actual))
            .map(|(_, id)| id)
    }
}
#[derive(Clone, Default)]
struct ParamDemand<'a> {
    kind: TwoWitness<
        'a,
        Option<
            brokk_bifrost_semantic_api::analyzer::semantic::lexical_definitions::FormalVariadicKind,
        >,
    >,
    passing: TwoWitness<'a, ParameterPassingMode>,
    unnamed: Option<&'a str>,
    optional: TwoWitness<'a, bool>,
    name: TwoWitness<'a, &'a str>,
}
#[cfg(test)]
thread_local! { static FORMAL_VISITS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) }; }
#[derive(Clone)]
struct FamilyDemand<'a> {
    requires_receiver: Option<&'a str>,
    forbids_receiver: Option<&'a str>,
    requires_variadic: Option<&'a str>,
    forbids_variadic: Option<&'a str>,
    params: Vec<ParamDemand<'a>>,
}
impl<'a> FamilyDemand<'a> {
    fn new(arity: usize) -> Self {
        Self {
            requires_receiver: None,
            forbids_receiver: None,
            requires_variadic: None,
            forbids_variadic: None,
            params: vec![ParamDemand::default(); arity],
        }
    }
    fn merge(&mut self, other: &Self) {
        self.requires_receiver = self.requires_receiver.or(other.requires_receiver);
        self.forbids_receiver = self.forbids_receiver.or(other.forbids_receiver);
        self.requires_variadic = self.requires_variadic.or(other.requires_variadic);
        self.forbids_variadic = self.forbids_variadic.or(other.forbids_variadic);
        for (a, b) in self.params.iter_mut().zip(&other.params) {
            a.kind.merge(&b.kind);
            a.passing.merge(&b.passing);
            a.unnamed = a.unnamed.or(b.unnamed);
            a.optional.merge(&b.optional);
            a.name.merge(&b.name);
        }
    }
    fn insert(&mut self, language: &str, member: &'a MemberFact) {
        #[cfg(test)]
        FORMAL_VISITS.with(|count| {
            let (members, params) = count.get();
            count.set((
                members + 1,
                params
                    + member
                        .signature
                        .as_ref()
                        .expect("indexed signature")
                        .parameters
                        .len(),
            ));
        });
        let id = member.id.as_str();
        if member.member_kind == MemberKind::Method && (!member.is_static || language == "ruby") {
            self.requires_receiver.get_or_insert(id);
        }
        if member.member_kind == MemberKind::Function && member.receiver.is_none() {
            self.forbids_receiver.get_or_insert(id);
        }
        let params = &member
            .signature
            .as_ref()
            .expect("indexed signature")
            .parameters;
        if params.iter().any(|p| p.variadic) {
            self.requires_variadic.get_or_insert(id);
        } else {
            self.forbids_variadic.get_or_insert(id);
        }
        for (d, p) in self.params.iter_mut().zip(params) {
            d.kind.insert(p.variadic_kind(), id);
            if !p.variadic {
                d.passing.insert(p.passing_mode, id);
                d.optional.insert(p.optional, id);
                if let Some(name) = p.name.as_deref().filter(|name| !name.trim().is_empty()) {
                    d.name.insert(name, id);
                } else {
                    d.unnamed.get_or_insert(id);
                }
            }
        }
    }
}
/// Activation controls availability, but declarations and summaries in one pack must agree across shards.
#[doc(hidden)]
pub fn validate_summary_formals_against_declarations<'a>(
    language: &str,
    schema_version: u32,
    types: &[&TypeFact],
    members: &[&'a MemberFact],
    summaries: impl IntoIterator<Item = (String, SummaryFormalTarget<'a>)>,
) -> Vec<Diagnostic> {
    use brokk_bifrost_semantic_api::analyzer::semantic::dispatch_identity::{
        authored_procedure_target_identity_for_pack, split_ruby_member_domain,
    };
    use brokk_bifrost_semantic_api::analyzer::semantic::lexical_definitions::FormalVariadicKind;
    if schema_version < PROCEDURE_FORMALS_MIN_SCHEMA_VERSION || members.is_empty() {
        return Vec::new();
    }
    let summaries: Vec<_> = summaries
        .into_iter()
        .filter_map(|(prefix, target)| {
            if target.formals.len() != target.parameter_count as usize {
                return None;
            }
            let (owner, name) = authored_procedure_target_identity_for_pack(
                language,
                schema_version,
                target.path,
                target.symbol,
            )?;
            let domain = (language == "ruby"
                && schema_version >= RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION)
                .then(|| split_ruby_member_domain(target.symbol).map(|(_, _, is_static)| is_static))
                .flatten();
            Some((prefix, target, owner, name, domain))
        })
        .collect();
    if summaries.is_empty() {
        return Vec::new();
    }
    let names: HashSet<&str> = summaries
        .iter()
        .map(|(_, _, owner, _, _)| owner.as_ref())
        .collect();
    let wanted: HashSet<(&str, usize)> = summaries
        .iter()
        .map(|(_, target, _, name, _)| (*name, target.formals.len()))
        .collect();
    let mut owner_rank = HashMap::new();
    let mut owner_spellings: HashMap<&str, Vec<usize>> = HashMap::new();
    for owner in types {
        if !std::iter::once(&owner.name)
            .chain(&owner.aliases)
            .any(|name| names.contains(name.as_str()))
        {
            continue;
        }
        let next = owner_rank.len();
        let rank = *owner_rank.entry(owner.id.as_str()).or_insert(next);
        for name in std::iter::once(&owner.name).chain(&owner.aliases) {
            if names.contains(name.as_str()) {
                owner_spellings.entry(name).or_default().push(rank);
            }
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    struct OwnerGroupId(usize);
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    struct FamilyId(usize);
    let mut owner_groups = Vec::new();
    let mut owner_group_intern = HashMap::new();
    let mut spelling_group = HashMap::new();
    for (name, mut ranks) in owner_spellings {
        ranks.sort_unstable();
        ranks.dedup();
        let id = *owner_group_intern.entry(ranks.clone()).or_insert_with(|| {
            let id = OwnerGroupId(owner_groups.len());
            owner_groups.push(ranks);
            id
        });
        spelling_group.insert(name, id);
    }
    let mut raw_buckets: HashMap<(usize, &str, usize), Vec<usize>> = HashMap::new();
    for (member_idx, member) in members.iter().copied().enumerate() {
        if !matches!(
            member.member_kind,
            MemberKind::Method | MemberKind::Constructor | MemberKind::Function
        ) {
            continue;
        }
        let (Some(signature), Some(&rank)) =
            (&member.signature, owner_rank.get(member.owner.as_str()))
        else {
            continue;
        };
        let arity = signature.parameters.len();
        let mut seen = HashSet::new();
        for name in std::iter::once(&member.name).chain(&member.aliases) {
            if wanted.contains(&(name.as_str(), arity)) && seen.insert(name.as_str()) {
                raw_buckets
                    .entry((rank, name, arity))
                    .or_default()
                    .push(member_idx);
            }
        }
    }
    let mut families = Vec::new();
    let mut family_intern = HashMap::new();
    let mut buckets = HashMap::new();
    let mut owners_for_name: HashMap<(&str, usize), Vec<usize>> = HashMap::new();
    for ((rank, name, arity), indices) in raw_buckets {
        let family = *family_intern.entry(indices.clone()).or_insert_with(|| {
            let id = FamilyId(families.len());
            families.push(indices);
            id
        });
        buckets.insert((rank, name, arity), family);
        owners_for_name.entry((name, arity)).or_default().push(rank);
    }
    for ranks in owners_for_name.values_mut() {
        ranks.sort_unstable();
        ranks.dedup();
    }
    #[derive(Clone, Copy)]
    enum ResolvedDemand {
        Empty,
        Single(FamilyId, Option<bool>),
        Merged(usize),
    }
    let mut family_demands: HashMap<(FamilyId, Option<bool>), FamilyDemand<'a>> = HashMap::new();
    let mut merged_demands = Vec::new();
    let mut merged_cache: HashMap<(Vec<FamilyId>, usize, Option<bool>), usize> = HashMap::new();
    let mut group_cache = HashMap::new();
    let mut empty_demands: HashMap<usize, FamilyDemand<'a>> = HashMap::new();
    let mut diagnostics = Vec::new();
    for (prefix, target, owner, name, domain) in &summaries {
        let arity = target.formals.len();
        let Some(&group) = spelling_group.get(owner.as_ref()) else {
            continue;
        };
        let resolved = *group_cache
            .entry((group, *name, arity, *domain))
            .or_insert_with(|| {
                let group_ranks = &owner_groups[group.0];
                let Some(name_ranks) = owners_for_name.get(&(*name, arity)) else {
                    return ResolvedDemand::Empty;
                };
                let matched: Vec<_> = if group_ranks.len() <= name_ranks.len() {
                    group_ranks
                        .iter()
                        .filter_map(|rank| buckets.get(&(*rank, *name, arity)).copied())
                        .collect()
                } else {
                    name_ranks
                        .iter()
                        .filter(|rank| group_ranks.binary_search(rank).is_ok())
                        .filter_map(|rank| buckets.get(&(*rank, *name, arity)).copied())
                        .collect()
                };
                for &family in &matched {
                    family_demands.entry((family, *domain)).or_insert_with(|| {
                        let mut demand = FamilyDemand::new(arity);
                        for &index in &families[family.0] {
                            let member = members[index];
                            if domain.is_none_or(|value| member.is_static == value) {
                                demand.insert(language, member);
                            }
                        }
                        demand
                    });
                }
                match matched.len() {
                    0 => ResolvedDemand::Empty,
                    1 => ResolvedDemand::Single(matched[0], *domain),
                    _ => {
                        let key = (matched, arity, *domain);
                        let idx = *merged_cache.entry(key.clone()).or_insert_with(|| {
                            let mut demand = FamilyDemand::new(arity);
                            for family in &key.0 {
                                demand.merge(&family_demands[&(*family, *domain)]);
                            }
                            let idx = merged_demands.len();
                            merged_demands.push(demand);
                            idx
                        });
                        ResolvedDemand::Merged(idx)
                    }
                }
            });
        let demand = match resolved {
            ResolvedDemand::Empty => empty_demands
                .entry(arity)
                .or_insert_with(|| FamilyDemand::new(arity)),
            ResolvedDemand::Single(family, domain) => &family_demands[&(family, domain)],
            ResolvedDemand::Merged(index) => &merged_demands[index],
        };
        fn emit(
            diagnostics: &mut Vec<Diagnostic>,
            prefix: &str,
            target_id: &str,
            id: Option<&str>,
            suffix: impl FnOnce() -> String,
            detail: impl FnOnce() -> String,
        ) {
            if let Some(id) = id
                && diagnostics.len() < MAX_FORMAL_MISMATCH_DIAGNOSTICS
            {
                diagnostics.push(Diagnostic::error(
                    "summary.formals_declaration_mismatch",
                    format!("{prefix}.target{}", suffix()),
                    format!(
                        "summary {target_id} conflicts with member {id}: {}",
                        detail()
                    ),
                ));
            }
        }
        macro_rules! emit {
            ($id:expr, $suffix:expr, $detail:expr $(,)?) => {
                emit(
                    &mut diagnostics,
                    prefix,
                    target.id,
                    $id,
                    || ($suffix).to_string(),
                    || $detail,
                )
            };
        }
        emit!(
            if target.has_receiver {
                demand.forbids_receiver
            } else {
                demand.requires_receiver
            },
            ".has_receiver",
            format!(
                "receiver declaration and summary disagree: {}",
                target.has_receiver
            ),
        );
        emit!(
            if target.variadic {
                demand.forbids_variadic
            } else {
                demand.requires_variadic
            },
            ".variadic",
            format!(
                "variadic declaration and summary disagree: {}",
                target.variadic
            ),
        );
        for (i, (formal, p)) in target.formals.iter().zip(&demand.params).enumerate() {
            if schema_version >= PROCEDURE_VARIADIC_FORMALS_MIN_SCHEMA_VERSION {
                let kind = match formal.variadic_kind {
                    None => None,
                    Some(AuthoredProcedureFormalVariadicKind::Positional) => {
                        Some(FormalVariadicKind::Positional)
                    }
                    Some(AuthoredProcedureFormalVariadicKind::Keyword) => {
                        Some(FormalVariadicKind::Keyword)
                    }
                    Some(AuthoredProcedureFormalVariadicKind::Both) => {
                        Some(FormalVariadicKind::Both)
                    }
                };
                emit!(
                    p.kind.conflict(&kind),
                    format!(".formals[{i}].variadic_kind"),
                    format!("formal {i}: variadic kind disagrees"),
                );
            }
            let passing = match formal.passing_mode {
                AuthoredProcedureFormalPassingMode::PositionalOnly => {
                    ParameterPassingMode::PositionalOnly
                }
                AuthoredProcedureFormalPassingMode::PositionalOrNamed => {
                    ParameterPassingMode::PositionalOrNamed
                }
                AuthoredProcedureFormalPassingMode::NamedOnly => ParameterPassingMode::NamedOnly,
            };
            emit!(
                p.passing.conflict(&passing),
                format!(".formals[{i}].passing_mode"),
                format!("formal {i}: passing mode disagrees"),
            );
            let id = p.name.conflict(&formal.name.as_str()).or_else(|| {
                (passing != ParameterPassingMode::PositionalOnly)
                    .then_some(p.unnamed)
                    .flatten()
            });
            emit!(
                id,
                format!(".formals[{i}].name"),
                format!("formal {i}: name disagrees"),
            );
            emit!(
                p.optional.conflict(&formal.optional),
                format!(".formals[{i}].optional"),
                format!("formal {i}: optionality disagrees"),
            );
        }
        if diagnostics.len() >= MAX_FORMAL_MISMATCH_DIAGNOSTICS {
            break;
        }
    }
    diagnostics
}

#[doc(hidden)]
pub fn validate_compiled_summary_formals(
    language: &str,
    schema_version: u32,
    shards: &[&crate::analyzer::semantic_model::artifact::CompiledShard],
) -> Vec<Diagnostic> {
    use crate::analyzer::semantic_model::artifact::CompiledPayload;
    let types = shards
        .iter()
        .flat_map(|shard| match shard.payload() {
            CompiledPayload::DeclarationFacts { types, .. } => types.as_slice(),
            _ => &[],
        })
        .map(AsRef::as_ref)
        .collect::<Vec<_>>();
    let members = shards
        .iter()
        .flat_map(|shard| match shard.payload() {
            CompiledPayload::DeclarationFacts { members, .. } => members.as_slice(),
            _ => &[],
        })
        .map(AsRef::as_ref)
        .collect::<Vec<_>>();
    let summaries = shards
        .iter()
        .flat_map(|shard| match shard.payload() {
            CompiledPayload::ProcedureSummaries { summaries } => summaries.as_slice(),
            _ => &[],
        })
        .map(|summary| {
            let target = &summary.target;
            (
                format!("$.summaries[{}]", summary.id),
                SummaryFormalTarget {
                    id: &summary.id,
                    path: &target.path,
                    symbol: &target.symbol,
                    has_receiver: target.has_receiver,
                    variadic: target.variadic,
                    parameter_count: target.parameter_count,
                    formals: &target.formals,
                },
            )
        });
    validate_summary_formals_against_declarations(
        language,
        schema_version,
        &types,
        &members,
        summaries,
    )
}

// Whole compiled-pack check: per-shard validation cannot see owner kind/arity
// or cross-shard type references when a member and its owner live in different shards.
pub(crate) fn validate_inherent_impl_headers_across_shards(
    types: &[&TypeFact],
    members: &[&MemberFact],
) -> Option<Diagnostic> {
    let types_by_id: HashMap<_, _> = types.iter().map(|fact| (fact.id.as_str(), *fact)).collect();
    for fact in members {
        if let Some(arguments) = &fact.inherent_impl_self_arguments {
            let path = format!("$.members[{}].inherent_impl_self_arguments", fact.id);
            let Some(owner) = types_by_id.get(fact.owner.as_str()).copied() else {
                return Some(Diagnostic::error(
                    "declaration.inherent_impl_self_arguments_owner",
                    path,
                    "inherent_impl_self_arguments requires a nominal Rust type owner",
                ));
            };
            if matches!(
                owner.type_kind,
                TypeKind::Trait | TypeKind::Module | TypeKind::TypeAlias
            ) {
                return Some(Diagnostic::error(
                    "declaration.inherent_impl_self_arguments_owner",
                    path,
                    "inherent_impl_self_arguments describes the impl block of a Rust inherent callable; a trait implementation member records implemented_trait instead",
                ));
            }
            if owner.type_parameters.len() != arguments.len() {
                return Some(Diagnostic::error(
                    "declaration.inherent_impl_self_arguments_arity",
                    path,
                    "inherent_impl_self_arguments records one argument for each type parameter of the owner",
                ));
            }
            let mut references = HashSet::new();
            for argument in arguments {
                crate::analyzer::semantic_model::artifact::collect_declared_type_refs(
                    argument,
                    &mut references,
                );
            }
            let mut invalid: Vec<_> = references
                .into_iter()
                .filter(|id| !types_by_id.contains_key(id.as_str()))
                .collect();
            invalid.sort();
            if !invalid.is_empty() {
                return Some(Diagnostic::error(
                    "declaration.unknown_type_reference",
                    path,
                    format!(
                        "inherent_impl_self_arguments must reference type declarations: {invalid:?}"
                    ),
                ));
            }
        }
        if let Some(bounds) = &fact.inherent_impl_bounds {
            let path = format!("$.members[{}].inherent_impl_bounds", fact.id);
            let Some(owner) = types_by_id.get(fact.owner.as_str()).copied() else {
                return Some(Diagnostic::error(
                    "declaration.inherent_impl_bounds_owner",
                    path,
                    "inherent_impl_bounds requires a nominal Rust type owner",
                ));
            };
            if matches!(
                owner.type_kind,
                TypeKind::Trait | TypeKind::Module | TypeKind::TypeAlias
            ) {
                return Some(Diagnostic::error(
                    "declaration.inherent_impl_bounds_owner",
                    path,
                    "inherent_impl_bounds describes the impl block of a Rust inherent callable; a trait implementation member records implemented_trait instead",
                ));
            }
            if fact.inherent_impl_self_arguments.is_none() && !owner.type_parameters.is_empty() {
                return Some(Diagnostic::error(
                    "declaration.inherent_impl_bounds_without_self_arguments",
                    path,
                    "inherent_impl_bounds on a generic owner requires inherent_impl_self_arguments to bind the impl parameters",
                ));
            }
            let mut references = HashSet::new();
            for bound in bounds {
                crate::analyzer::semantic_model::artifact::collect_declared_type_refs(
                    &bound.subject,
                    &mut references,
                );
                crate::analyzer::semantic_model::artifact::collect_declared_type_refs(
                    &bound.bound.trait_type,
                    &mut references,
                );
                for assoc in &bound.bound.associated_types {
                    crate::analyzer::semantic_model::artifact::collect_declared_type_refs(
                        &assoc.r#type,
                        &mut references,
                    );
                }
            }
            let mut invalid: Vec<_> = references
                .into_iter()
                .filter(|id| !types_by_id.contains_key(id.as_str()))
                .collect();
            invalid.sort();
            if !invalid.is_empty() {
                return Some(Diagnostic::error(
                    "declaration.unknown_type_reference",
                    path,
                    format!("inherent_impl_bounds must reference type declarations: {invalid:?}"),
                ));
            }
        }
    }
    None
}

// Shared by authored validation and whole compiled-pack admission. Per-shard
// validation cannot see cycles whose edges cross shard boundaries.
pub(crate) fn validate_alias_cycles(types: &[&TypeFact]) -> Option<Diagnostic> {
    let aliases: HashSet<_> = types
        .iter()
        .filter(|fact| fact.type_kind == TypeKind::TypeAlias)
        .map(|fact| fact.id.as_str())
        .collect();
    let mut edges = HashMap::new();
    for fact in types {
        let Some(target) = &fact.alias_target else {
            continue;
        };
        let mut references = HashSet::new();
        crate::analyzer::semantic_model::artifact::collect_declared_type_refs(
            target,
            &mut references,
        );
        let mut outgoing: Vec<_> = references
            .into_iter()
            .filter(|id| aliases.contains(id.as_str()))
            .collect();
        outgoing.sort();
        edges.insert(fact.id.as_str(), outgoing);
    }
    let mut roots: Vec<_> = edges.keys().copied().collect();
    roots.sort();
    let mut active = HashSet::new();
    let mut done = HashSet::new();
    for root in roots {
        let mut stack = vec![(root, false)];
        while let Some((id, exiting)) = stack.pop() {
            if exiting {
                active.remove(id);
                done.insert(id);
                continue;
            }
            if done.contains(id) {
                continue;
            }
            if !active.insert(id) {
                return Some(Diagnostic::error(
                    "declaration.alias_target_cycle",
                    format!("$.types[{id}].alias_target"),
                    "alias targets must not contain a declaration-reference cycle",
                ));
            }
            stack.push((id, true));
            if let Some(children) = edges.get(id) {
                stack.extend(children.iter().rev().map(|child| (child.as_str(), false)));
            }
        }
    }
    None
}

struct Validator {
    language: String,
    go_packages_by_type_id: HashMap<String, String>,
    go_local_types: HashSet<(String, String)>,
    go_current_package: Option<String>,
    diagnostics: Vec<Diagnostic>,
    refused: bool,
    limits: ValidationLimits,
    census: ValidationCensus,
    stable_ids: HashMap<String, String>,
    declaration_ids: HashSet<String>,
    anonymous_callable_ids: HashSet<String>,
    type_ids: HashSet<String>,
    type_kinds_by_id: HashMap<String, TypeKind>,
    type_kinds_by_name: HashMap<String, Option<TypeKind>>,
    member_ids: HashSet<String>,
    member_owners: HashMap<String, String>,
    member_family_complete: HashMap<String, bool>,
    member_operations: HashMap<String, Option<ImplicitOperation>>,
    procedure_ids: HashSet<String>,
    procedure_targets: HashMap<(String, String), String>,
    ruby_member_domains: HashMap<(String, String), u8>,
    type_parameters_by_id: HashMap<String, Vec<String>>,
    /// Declarations of Rust traits: their members' signatures may name `Self`.
    trait_ids: HashSet<String>,
    pack_completeness: Completeness,
    pack_id_bytes: usize,
    schema_version: u32,
    /// The highest schema version whose gated fields this pack uses, never
    /// below the version-independent floor. See `predates_schema`.
    required_schema_version: u32,
    /// The pack is generator output: it carries an extraction receipt or
    /// declares itself generated code only. Authored review claims are refused.
    generated_pack: bool,
    validate_references: bool,
}

impl Validator {
    fn fenced_completeness(&mut self, path: &str, completeness: Completeness) {
        if completeness == Completeness::Fenced
            && self.predates_schema(FENCED_COMPLETENESS_MIN_SCHEMA_VERSION)
        {
            self.error(
                "pack.fenced_completeness_schema_version",
                path,
                "fenced completeness requires schema version 27",
            );
        }
    }

    fn validate(&mut self, pack: &AuthoredSemanticModelPack) {
        self.fenced_completeness("$.completeness", pack.completeness);
        if !SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS.contains(&pack.schema_version) {
            self.error(
                "schema.unsupported_version",
                "$.schema_version",
                format!(
                    "expected one of schema versions {SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS:?}, found {}",
                    pack.schema_version
                ),
            );
        }
        let types = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        if self.language == "ruby"
            && self.schema_version >= RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION
        {
            let owners = types
                .iter()
                .map(|owner| (owner.id.as_str(), *owner))
                .collect::<HashMap<_, _>>();
            for shard in &pack.shards {
                if let AuthoredPayload::DeclarationFacts { members, .. } = &shard.payload {
                    for member in members
                        .iter()
                        .filter(|member| member.member_kind == MemberKind::Method)
                    {
                        if let Some(owner) = owners.get(member.owner.as_str()) {
                            for name in std::iter::once(&owner.name).chain(owner.aliases.iter()) {
                                *self
                                    .ruby_member_domains
                                    .entry((name.clone(), member.name.clone()))
                                    .or_default() |= if member.is_static { 2 } else { 1 };
                            }
                        }
                    }
                }
            }
        }
        if self.validate_references {
            self.diagnostics.extend(validate_alias_target_types(&types));
        }
        self.diagnostics.extend(validate_alias_cycles(&types));
        for owner in &types {
            let scope = &owner.enclosing_type_parameters;
            let legacy = owner
                .jvm_inventory
                .as_ref()
                .is_some_and(|inventory| !inventory.enclosing_type_parameters.is_empty());
            let path = format!("$.types[{}].enclosing_type_parameters", owner.id);
            if !scope.is_empty()
                && self.predates_schema(JVM_ENCLOSING_TYPE_PARAMETERS_MIN_SCHEMA_VERSION)
            {
                self.error(
                    "type.enclosing_scope_schema_version",
                    &path,
                    "enclosing scope requires schema 51",
                );
            }
            if legacy && self.schema_version >= JVM_ENCLOSING_TYPE_PARAMETERS_MIN_SCHEMA_VERSION {
                self.error(
                    "type.legacy_enclosing_scope",
                    &path,
                    "schema 51 forbids the legacy enclosing scope carrier",
                );
            }
            self.unique_names(&path, scope);
            if !self.validate_references {
                for parameter in scope {
                    if owner.type_parameters.contains(parameter) {
                        self.error(
                            "type.invalid_enclosing_parameter",
                            &path,
                            format!(
                                "{} has no unshadowed enclosing declaration for {parameter}",
                                owner.name
                            ),
                        );
                    }
                }
            }
        }
        if self.validate_references {
            self.diagnostics.extend(validate_enclosing_scopes(&types));
        }
        let types_by_name = types
            .iter()
            .map(|fact| (fact.name.as_str(), *fact))
            .collect::<HashMap<_, _>>();
        let enclosing_types = types
            .iter()
            .flat_map(|outer| {
                outer.jvm_inventory.iter().flat_map(move |inventory| {
                    inventory.nested_types.iter().map(move |nested| {
                        (
                            nested.owner_fqn.as_str(),
                            (outer.name.as_str(), nested.is_static),
                        )
                    })
                })
            })
            .collect::<HashMap<_, _>>();
        for owner in &types {
            let Some(inventory) = &owner.jvm_inventory else {
                continue;
            };
            if inventory.enclosing_type_parameters.is_empty() {
                continue;
            }
            if self.predates_schema(21) {
                self.error(
                    "jvm_inventory.schema_version",
                    format!(
                        "$.types[{}].jvm_inventory.enclosing_type_parameters",
                        owner.id
                    ),
                    "enclosing type parameters require schema 21",
                );
            }
            self.unique_names(
                &format!(
                    "$.types[{}].jvm_inventory.enclosing_type_parameters",
                    owner.id
                ),
                &inventory.enclosing_type_parameters,
            );
            let mut declared = HashSet::new();
            let mut current = owner.name.as_str();
            let mut visited = HashSet::new();
            while let Some((outer_name, is_static)) = enclosing_types.get(current) {
                let Some(outer) = types_by_name.get(outer_name) else {
                    break;
                };
                if !visited.insert(outer.id.as_str()) {
                    break;
                }
                let non_static = !is_static;
                if !non_static {
                    if current != owner.name {
                        break;
                    }
                    self.error(
                        "jvm_inventory.invalid_enclosing_type",
                        format!(
                            "$.types[{}].jvm_inventory.enclosing_type_parameters",
                            owner.id
                        ),
                        format!("{current} is not a non-static nested type of {outer_name}"),
                    );
                    break;
                }
                declared.extend(outer.type_parameters.iter().map(String::as_str));
                current = outer_name;
            }
            // A split archive may omit the enclosing type. Cross-check when
            // that type is present in this model. This is sound for the JVM
            // producer because it retains a nested type only with its whole
            // enclosing chain (apply_enclosing_visibility). The model records
            // no outer link of its own, so it cannot tell a chain that ended at
            // a top-level type from an omitted outer. One residual case: an
            // outer skipped by the producer's byte or record budget but read
            // by its enclosing-scope resolver leaves a parameter this pack
            // cannot account for, and the pack is rejected here.
            if enclosing_types
                .get(owner.name.as_str())
                .is_some_and(|(outer, _)| types_by_name.contains_key(outer))
            {
                for parameter in &inventory.enclosing_type_parameters {
                    if !declared.contains(parameter.as_str()) {
                        self.error(
                            "jvm_inventory.unknown_enclosing_parameter",
                            format!(
                                "$.types[{}].jvm_inventory.enclosing_type_parameters",
                                owner.id
                            ),
                            format!(
                                "enclosing chain of {} does not declare {parameter}",
                                owner.name
                            ),
                        );
                    }
                }
            }
        }
        if let Some(extraction) = &pack.extraction {
            if !extraction.verified_sysroot.is_empty()
                && (self.predates_schema(RUST_SYSROOT_RECEIPT_MIN_SCHEMA_VERSION)
                    || pack.producer.name != "bifrost-rustdoc-json"
                    || extraction.kind != ArtifactExtractionKind::RustdocJsonSet)
            {
                self.error(
                    "extraction.sysroot_authority",
                    "$.extraction",
                    "verified sysroot receipts require schema 38 and Rustdoc source-set production",
                );
            }
            if self.predates_schema(19) {
                self.error(
                    "extraction.schema_version",
                    "$.extraction",
                    "artifact extraction requires schema 19",
                );
            }
            if extraction
                .verified_sysroot
                .iter()
                .any(|receipt| !receipt.provenance.toolchain.release_channel_is_consistent())
            {
                self.error(
                    "extraction.sysroot_toolchain",
                    "$.extraction",
                    "sysroot release and channel disagree",
                );
            }
            if !brokk_bifrost_core::analyzer::canonical_hash::is_lower_sha256(extraction.digest()) {
                self.error(
                    "extraction.digest",
                    "$.extraction",
                    "extraction inputs require a lowercase SHA-256 digest",
                );
            }
        }
        self.stable_id("$.pack_id", &pack.pack_id);
        self.version("$.version", &pack.version);
        self.text("$.producer.name", &pack.producer.name);
        self.version("$.producer.version", &pack.producer.version);
        self.stable_component("$.language", &pack.language);
        self.stable_component("$.ecosystem", &pack.ecosystem);
        if let Some(requirement) = &pack.compatibility.bifrost {
            self.text("$.compatibility.bifrost", requirement);
        }
        if SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS.contains(&pack.schema_version)
            && let Err(error) = pack.compatibility.validate_for_schema(pack.schema_version)
        {
            let (code, message) = match error {
                CompatibilityError::InvalidLegacyRequirement => (
                    "version.invalid_requirement",
                    "expected a semantic-version requirement",
                ),
                _ => ("compatibility.schema_shape", "invalid compatibility shape"),
            };
            self.error(
                code,
                "$.compatibility.bifrost",
                format!("{message}: {error}"),
            );
        }
        for (index, toolchain) in pack.compatibility.toolchains.iter().enumerate() {
            self.stable_component(
                &format!("$.compatibility.toolchains[{index}].name"),
                &toolchain.name,
            );
            self.version_requirement(
                &format!("$.compatibility.toolchains[{index}].requirement"),
                &toolchain.requirement,
            );
        }
        self.text("$.provenance.source", &pack.provenance.source);
        if let Some(revision) = &pack.provenance.revision {
            self.text("$.provenance.revision", revision);
        }
        if pack.provenance.rust_artifact_approximation.is_some()
            && self.predates_schema(RUST_ARTIFACT_APPROXIMATION_MIN_SCHEMA_VERSION)
        {
            self.error(
                "provenance.rust_artifact_approximation_schema_version",
                "$.provenance.rust_artifact_approximation",
                "Rust artifact approximation provenance requires schema 28",
            );
        }
        if (!pack.rust_external_reexports.is_empty()
            || pack.rust_external_reexports_truncated
            || pack.rust_external_reexports_glob_incomplete)
            && self.predates_schema(RUST_EXTERNAL_REEXPORTS_MIN_SCHEMA_VERSION)
        {
            self.error(
                "rust_external_reexports.schema_version",
                "$.rust_external_reexports",
                "Rust external reexports require schema 29",
            );
        }
        for (index, route) in pack.rust_external_reexports.iter().enumerate() {
            let path = format!("$.rust_external_reexports[{index}]");
            let (facade, target) = match route {
                RustExternalReexport::ExplicitUse {
                    facade_path,
                    target,
                    ..
                } => (facade_path, target),
                RustExternalReexport::GlobUse {
                    facade_module_path,
                    target_module,
                    ..
                } => (facade_module_path, target_module),
                RustExternalReexport::InlinedItem {
                    facade_path,
                    original,
                    ..
                } => (facade_path, original),
            };
            self.rust_reexport_path(&format!("{path}.facade_path"), facade);
            self.rust_reexport_target(&format!("{path}.target"), target);
            if let RustExternalReexport::GlobUse {
                explicit_competitors,
                glob_competitors,
                ..
            } = route
            {
                for (part, name) in explicit_competitors.iter().enumerate() {
                    self.text(&format!("{path}.explicit_competitors[{part}]"), name);
                    if name.contains('.') {
                        self.error(
                            "rust_external_reexports.competitor",
                            format!("{path}.explicit_competitors[{part}]"),
                            "competitor must be one segment",
                        );
                    }
                }
                for (part, target) in glob_competitors.iter().enumerate() {
                    self.rust_reexport_target(&format!("{path}.glob_competitors[{part}]"), target);
                }
            }
        }
        self.text("$.license", &pack.license);
        if let Err(error) = spdx::Expression::parse(&pack.license) {
            self.error(
                "license.invalid_spdx",
                "$.license",
                format!("invalid SPDX expression: {error}"),
            );
        }
        if pack
            .carried_sources
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            self.error(
                "carried_sources.unsorted",
                "$.carried_sources",
                "carried sources must be unique ascending paths",
            );
        }
        for (index, path) in pack.carried_sources.iter().enumerate() {
            self.locator_path(&format!("$.carried_sources[{index}]"), path);
        }
        if pack.shards.len() > self.limits.max_shards {
            self.refuse(
                "limit.shards",
                "$.shards",
                format!("pack has more than {} shards", self.limits.max_shards),
            );
        }
        if pack.shards.is_empty() {
            self.error(
                "pack.no_shards",
                "$.shards",
                "a semantic-model pack must contain at least one shard",
            );
        }

        self.diagnostics
            .extend(validate_hidden_declaration_shards(&pack.shards));

        for shard in &pack.shards {
            if let AuthoredPayload::DeclarationFacts { types, members, .. } = &shard.payload {
                self.declaration_ids
                    .extend(types.iter().map(|fact| fact.id.clone()));
                self.type_ids
                    .extend(types.iter().map(|fact| fact.id.clone()));
                for fact in types {
                    if self.language == "go" {
                        let parts =
                            brokk_bifrost_core::analyzer::language_knowledge::go_model_type_name_parts(&fact.name);
                        if fact.type_kind != TypeKind::Module
                            && let Some((package, simple)) = parts
                        {
                            self.go_local_types
                                .insert((package.to_owned(), simple.to_owned()));
                        }
                        let package = brokk_bifrost_core::analyzer::language_knowledge::go_model_owner_package(
                            &fact.name,
                            fact.type_kind == TypeKind::Module,
                        );
                        if let Some(package) = package {
                            self.go_packages_by_type_id
                                .insert(fact.id.clone(), package.to_owned());
                        }
                    }
                    self.type_kinds_by_id
                        .insert(fact.id.clone(), fact.type_kind);
                    self.type_kinds_by_name
                        .entry(fact.name.clone())
                        .and_modify(|kind| *kind = None)
                        .or_insert(Some(fact.type_kind));
                }
                self.declaration_ids
                    .extend(members.iter().map(|fact| fact.id.clone()));
                self.member_ids
                    .extend(members.iter().map(|fact| fact.id.clone()));
                self.member_owners.extend(
                    members
                        .iter()
                        .map(|fact| (fact.id.clone(), fact.owner.clone())),
                );
                self.member_family_complete.extend(
                    members
                        .iter()
                        .map(|fact| (fact.id.clone(), fact.callable_family_complete)),
                );
                self.member_operations.extend(
                    members
                        .iter()
                        .map(|fact| (fact.id.clone(), fact.implicit_operation.clone())),
                );
                self.trait_ids.extend(
                    types
                        .iter()
                        .filter(|fact| fact.type_kind == TypeKind::Trait)
                        .map(|fact| fact.id.clone()),
                );
                self.type_parameters_by_id.extend(types.iter().map(|fact| {
                    let mut parameters = fact.type_parameters.clone();
                    parameters.extend(fact.effective_enclosing_type_parameters().iter().cloned());
                    (fact.id.clone(), parameters)
                }));
            }
            if let AuthoredPayload::ProcedureSummaries { summaries } = &shard.payload {
                self.procedure_ids
                    .extend(summaries.iter().map(|summary| summary.id.clone()));
            }
            if let Some(runtime_values) = &shard.runtime_values {
                self.runtime_values(
                    &format!("$.shards[{}/runtime_values]", shard.id),
                    runtime_values,
                    &shard.activation,
                );
            }
            if let Some(runtime_contracts) = &shard.runtime_contracts {
                self.runtime_contracts(
                    &format!("$.shards[{}/runtime_contracts]", shard.id),
                    runtime_contracts,
                    &shard.activation,
                );
            }
            if let Some(collection_flows) = &shard.collection_flows {
                self.collection_flows(
                    &format!("$.shards[{}/collection_flows]", shard.id),
                    collection_flows,
                );
            }
            if let Some(deferred_yields) = &shard.deferred_yields {
                self.deferred_yields(
                    &format!("$.shards[{}/deferred_yields]", shard.id),
                    deferred_yields,
                );
            }
        }
        let mut anonymous_id_counts = HashMap::<&str, usize>::new();
        for identity in pack
            .shards
            .iter()
            .filter_map(|shard| shard.callable_values.as_ref())
            .flat_map(|payload| payload.anonymous_callables.iter())
        {
            *anonymous_id_counts.entry(&identity.id).or_default() += 1;
        }
        for shard in &pack.shards {
            let Some(payload) = &shard.callable_values else {
                continue;
            };
            for (index, identity) in payload.anonymous_callables.iter().enumerate() {
                let identity_path = format!(
                    "$.shards[{}/callable_values].anonymous_callables[{index}]",
                    shard.id
                );
                let id_path = format!("{identity_path}.id");
                self.stable_id(&id_path, &identity.id);
                let structurally_valid =
                    self.anonymous_callable_identity(&identity_path, identity, &shard.activation);
                if anonymous_id_counts.get(identity.id.as_str()).copied() != Some(1) {
                    self.error(
                        "callable_values.anonymous_duplicate_id",
                        id_path,
                        format!(
                            "anonymous callable ID `{}` must identify exactly one source identity in the pack",
                            identity.id
                        ),
                    );
                    continue;
                }
                let collides = self.declaration_ids.contains(&identity.id)
                    || self.procedure_ids.contains(&identity.id)
                    || self
                        .stable_ids
                        .get(&identity.id)
                        .is_some_and(|first_path| first_path != &id_path);
                if collides {
                    self.error(
                        "callable_values.anonymous_id_collision",
                        id_path,
                        "anonymous callable ID collides with another pack identity",
                    );
                    continue;
                }
                if structurally_valid {
                    self.anonymous_callable_ids.insert(identity.id.clone());
                    self.declaration_ids.insert(identity.id.clone());
                }
            }
        }
        let callable_members = pack
            .shards
            .iter()
            .filter_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => Some(members),
                _ => None,
            })
            .flatten()
            .filter(|member| {
                matches!(
                    member.member_kind,
                    MemberKind::Constructor | MemberKind::Method | MemberKind::Function
                )
            })
            .map(|member| (member.id.as_str(), member))
            .collect::<HashMap<_, _>>();
        let anonymous_callable_ids = self.anonymous_callable_ids.clone();
        for shard in &pack.shards {
            if let Some(callable_values) = &shard.callable_values {
                self.callable_values(
                    &format!("$.shards[{}/callable_values]", shard.id),
                    callable_values,
                    &callable_members,
                    &anonymous_callable_ids,
                );
            }
        }
        if pack.shards.iter().any(|shard| {
            shard.deferred_yields.is_some()
                || shard.conditional_type_refinements.is_some()
                || shard.runtime_contracts.is_some()
                || shard.callable_values.is_some()
        }) {
            if let Some(depth) = native_profile_depth_within(pack, self.limits.max_depth) {
                self.census.max_depth = self.census.max_depth.max(depth);
                if self.validate_references {
                    self.diagnostics
                        .extend(validate_native_profile_contracts(pack));
                } else {
                    let model = native_contract_model(pack);
                    self.diagnostics.extend(
                        crate::analyzer::semantic_model::csmi::validate_native_deferred_yield_model(&model)
                            .into_iter()
                            .chain(crate::analyzer::semantic_model::csmi::validate_native_conditional_type_payloads(
                                &model,
                            ))
                            .map(|diagnostic| {
                                Diagnostic::error(
                                    diagnostic.code,
                                    diagnostic.path,
                                    diagnostic.message,
                                )
                            }),
                    );
                }
            } else {
                self.refuse(
                    "limit.deferred_depth",
                    "$.shards",
                    "standard-profile type or shape nesting exceeds the configured depth budget",
                );
            }
        }
        if let Some(evidence) = &pack.cpp_portability {
            self.cpp_portability(evidence);
        }

        let mut total_records = pack.rust_external_reexports.len();
        for route in &pack.rust_external_reexports {
            if let RustExternalReexport::GlobUse {
                explicit_competitors,
                glob_competitors,
                ..
            } = route
            {
                total_records = total_records
                    .saturating_add(explicit_competitors.len())
                    .saturating_add(glob_competitors.len());
            }
        }
        // Versions already claimed per package and macro path. The pack-wide
        // budget on claims times versions bounds both the memory of this index
        // and the work of the overlap check, which looks each version up once.
        let mut macro_claims = HashMap::<(String, Vec<String>), HashSet<Version>>::new();
        let mut macro_claim_versions = 0usize;
        for (index, shard) in pack.shards.iter().enumerate() {
            let path = format!("$.shards[{index}]");
            self.stable_id(&format!("{path}.id"), &shard.id);
            if shard.activation.is_empty() {
                self.error(
                    "selector.missing",
                    format!("{path}.activation"),
                    "a shard must declare at least one activation selector",
                );
            }
            for (selector_index, selector) in shard.activation.iter().enumerate() {
                self.selector(
                    &format!("{path}.activation[{selector_index}]"),
                    selector,
                    &pack.compatibility.toolchains,
                );
            }
            let records = shard
                .payload
                .record_count()
                .saturating_add(
                    shard
                        .runtime_values
                        .as_ref()
                        .map_or(0, RuntimeValuesPayload::record_count),
                )
                .saturating_add(
                    shard
                        .runtime_contracts
                        .as_ref()
                        .map_or(0, RuntimeContractsPayload::record_count),
                )
                .saturating_add(
                    shard
                        .collection_flows
                        .as_ref()
                        .map_or(0, CollectionFlowsPayload::record_count),
                );
            let records = records
                .saturating_add(
                    shard
                        .deferred_yields
                        .as_ref()
                        .map_or(0, DeferredYieldsPayload::record_count),
                )
                .saturating_add(
                    shard
                        .conditional_type_refinements
                        .as_ref()
                        .map_or(0, ConditionalTypeRefinementsPayload::record_count),
                )
                .saturating_add(
                    shard
                        .callable_values
                        .as_ref()
                        .map_or(0, CallableValuesPayload::record_count),
                );
            let records =
                records.saturating_add(shard.macro_effects.as_ref().map_or(0, |claims| {
                    claims
                        .iter()
                        .fold(0usize, |n, claim| n.saturating_add(claim.record_count()))
                }));
            if let Some(claims) = &shard.macro_effects
                && let Some(selector) = self.macro_effects(&path, pack, shard, claims)
            {
                macro_claim_versions = macro_claim_versions
                    .saturating_add(claims.len().saturating_mul(selector.versions.len()));
                if macro_claim_versions > MAX_PACK_MACRO_CLAIM_VERSIONS {
                    self.error(
                        "macro_effects.claim_versions_budget",
                        format!("{path}.macro_effects"),
                        format!("a pack may state at most {MAX_PACK_MACRO_CLAIM_VERSIONS} macro-claim versions in total (claims times selector versions)"),
                    );
                } else {
                    for claim in claims {
                        let previous = macro_claims
                            .entry((selector.package_name.clone(), claim.exported_path.clone()))
                            .or_default();
                        // A claim's own selectors are checked for duplicates by the
                        // exact-set validator; compare only against earlier claims.
                        if selector
                            .versions
                            .iter()
                            .any(|version| previous.contains(version))
                        {
                            self.error("macro_effects.overlapping_claims", format!("{path}.macro_effects"), "claims in one pack must not overlap for the same package and macro path");
                        }
                        previous.extend(selector.versions.iter().cloned());
                    }
                }
            }
            if shard.callable_values.is_some()
                && self.predates_schema(CALLABLE_VALUES_MIN_SCHEMA_VERSION)
            {
                self.error(
                    "schema.callable_values_version",
                    format!("{path}.callable_values"),
                    format!(
                        "callable-values transport requires schema version {CALLABLE_VALUES_MIN_SCHEMA_VERSION}"
                    ),
                );
            }
            if records == 0 {
                self.error(
                    "shard.empty_payload",
                    format!("{path}.payload"),
                    "a shard payload must contain at least one record",
                );
            }
            total_records = total_records.saturating_add(records);
            if records > self.limits.max_records_per_shard {
                self.refuse(
                    "limit.shard_records",
                    format!("{path}.payload"),
                    format!(
                        "shard has more than {} records",
                        self.limits.max_records_per_shard
                    ),
                );
            }
            self.payload(&format!("{path}.payload"), &shard.payload);
        }
        if total_records > self.limits.max_records_per_pack {
            self.refuse(
                "limit.pack_records",
                "$.shards",
                format!(
                    "pack has more than {} total records",
                    self.limits.max_records_per_pack
                ),
            );
        }
        if self.validate_references && !self.refused {
            let members = pack
                .shards
                .iter()
                .flat_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { members, .. } => members.as_slice(),
                    _ => &[],
                })
                .collect::<Vec<_>>();
            let summaries = pack.shards.iter().enumerate().flat_map(|(si, shard)| {
                match &shard.payload {
                    AuthoredPayload::ProcedureSummaries { summaries } => summaries.as_slice(),
                    _ => &[],
                }
                .iter()
                .enumerate()
                .map(move |(sj, summary)| {
                    let target = &summary.target;
                    (
                        format!("$.shards[{si}].payload.summaries[{sj}]"),
                        SummaryFormalTarget {
                            id: &summary.id,
                            path: &target.path,
                            symbol: &target.symbol,
                            has_receiver: target.has_receiver,
                            variadic: target.variadic,
                            parameter_count: target.parameter_count,
                            formals: &target.formals,
                        },
                    )
                })
            });
            self.diagnostics
                .extend(validate_summary_formals_against_declarations(
                    &self.language,
                    self.schema_version,
                    &types,
                    &members,
                    summaries,
                ));
        }
    }

    fn anonymous_callable_identity(
        &mut self,
        path: &str,
        identity: &AnonymousCallableIdentity,
        _activation: &[ActivationSelector],
    ) -> bool {
        let mut valid = true;
        if self.language != "go" {
            self.error(
                "callable_values.anonymous_language",
                path,
                "anonymous callable source identities are supported only for Go packs",
            );
            valid = false;
        }
        self.text(
            &format!("{path}.artifact_sha256"),
            &identity.artifact_sha256,
        );
        if !is_lower_sha256(&identity.artifact_sha256) {
            self.error(
                "callable_values.anonymous_artifact",
                format!("{path}.artifact_sha256"),
                "anonymous callable artifact identity must be a lowercase SHA-256 digest",
            );
            valid = false;
        }

        self.text(
            &format!("{path}.package_import_path"),
            &identity.package_identity,
        );
        if !valid_go_import_path(&identity.package_identity) {
            self.error(
                "callable_values.anonymous_package",
                format!("{path}.package_import_path"),
                "Go package import path must be relative, canonical, and contain no empty, dot, or parent components",
            );
            valid = false;
        }

        self.locator_path(&format!("{path}.anchor.file"), &identity.anchor.file);
        if identity.anchor.kind != SourceDeclarationKind::FunctionLiteral {
            self.error(
                "callable_values.anonymous_anchor_kind",
                format!("{path}.anchor.kind"),
                "anonymous callable anchor must identify a Go function literal",
            );
            valid = false;
        }
        if !valid_go_source_range(identity.anchor.byte_range) {
            self.error(
                "callable_values.anonymous_range",
                format!("{path}.anchor.byte_range"),
                "source ranges must be non-empty half-open byte ranges",
            );
            valid = false;
        }

        self.census.max_depth = self
            .census
            .max_depth
            .max(identity.lexical_owner_chain.len());
        if identity.lexical_owner_chain.len() > self.limits.max_depth {
            self.refuse(
                "limit.callable_values_anonymous_owners",
                format!("{path}.lexical_owner_chain"),
                format!("lexical owner depth exceeds {}", self.limits.max_depth),
            );
            valid = false;
        } else {
            let mut parent = None;
            for (index, owner) in identity.lexical_owner_chain.iter().enumerate() {
                let owner_path = format!("{path}.lexical_owner_chain[{index}]");
                self.locator_path(&format!("{owner_path}.file"), &owner.file);
                if owner.file != identity.anchor.file
                    || !matches!(
                        owner.kind,
                        SourceDeclarationKind::Function
                            | SourceDeclarationKind::Method
                            | SourceDeclarationKind::FunctionLiteral
                    )
                {
                    self.error(
                        "callable_values.anonymous_owner",
                        owner_path.clone(),
                        "lexical owners must be enclosing Go functions, methods, or function literals in the same file",
                    );
                    valid = false;
                }
                if !valid_go_source_range(owner.byte_range) {
                    self.error(
                        "callable_values.anonymous_range",
                        format!("{owner_path}.byte_range"),
                        "source ranges must be non-empty half-open byte ranges",
                    );
                    valid = false;
                }
                if let Some(parent_range) = parent
                    && !contains_strict_source_range(parent_range, owner.byte_range)
                {
                    self.error(
                        "callable_values.anonymous_owner",
                        format!("{owner_path}.byte_range"),
                        "lexical owner ranges must be strictly nested from outermost to innermost",
                    );
                    valid = false;
                }
                parent = Some(owner.byte_range);
            }
            if let Some(parent_range) = parent
                && !contains_strict_source_range(parent_range, identity.anchor.byte_range)
            {
                self.error(
                    "callable_values.anonymous_owner",
                    format!("{path}.anchor.byte_range"),
                    "the function literal must be strictly contained by its innermost lexical owner",
                );
                valid = false;
            }
        }

        let signature = &identity.signature;
        self.text(
            &format!("{path}.signature.function_type.file"),
            &signature.function_type.file,
        );
        let signature_range = signature.function_type.byte_range;
        if signature.function_type.file != identity.anchor.file
            || !valid_go_source_range(signature_range)
            || signature_range.start != identity.anchor.byte_range.start
            || signature_range.end > identity.anchor.byte_range.end
        {
            self.error(
                "callable_values.anonymous_signature",
                format!("{path}.signature.function_type"),
                "literal signature range must start at the function literal and remain inside its exact source anchor",
            );
            valid = false;
        }
        if !signature.declaration_chain.is_empty() {
            self.error(
                "callable_values.anonymous_signature",
                format!("{path}.signature.declaration_chain"),
                "function literal signature provenance cannot claim package-scope type declaration bindings",
            );
            valid = false;
        }

        let shape_record_count = signature
            .parameters
            .len()
            .saturating_add(signature.results.len());
        if shape_record_count > self.limits.max_records_per_shard {
            self.refuse(
                "limit.callable_values_anonymous_shape",
                format!("{path}.signature"),
                format!(
                    "signature shape has more than {} parameter and result groups",
                    self.limits.max_records_per_shard
                ),
            );
            valid = false;
            return valid;
        }
        for (kind, items) in [
            ("parameters", signature.parameters.as_slice()),
            ("results", signature.results.as_slice()),
        ] {
            for (index, item) in items.iter().enumerate() {
                let item_path = format!("{path}.signature.{kind}[{index}]");
                self.text(&format!("{item_path}.type_node.file"), &item.type_node.file);
                if item.arity == 0 {
                    self.error(
                        "callable_values.anonymous_signature",
                        format!("{item_path}.arity"),
                        "AST parameter and result groups must have positive arity",
                    );
                    valid = false;
                }
                if item.type_node.file != identity.anchor.file
                    || !valid_go_source_range(item.type_node.byte_range)
                    || !contains_source_range(signature_range, item.type_node.byte_range)
                {
                    self.error(
                        "callable_values.anonymous_signature",
                        format!("{item_path}.type_node"),
                        "parameter and result type nodes must be anchored inside the literal signature in the same file",
                    );
                    valid = false;
                }
                if item.variadic && (kind == "results" || index + 1 != items.len()) {
                    self.error(
                        "callable_values.anonymous_signature",
                        format!("{item_path}.variadic"),
                        "only the final parameter group may be variadic",
                    );
                    valid = false;
                }
            }
        }
        valid
    }

    fn callable_values(
        &mut self,
        path: &str,
        payload: &CallableValuesPayload,
        callable_members: &HashMap<&str, &MemberFact>,
        anonymous_callable_ids: &HashSet<String>,
    ) {
        use crate::analyzer::semantic_model::csmi::CsmiCallableValuesArgument;

        use crate::analyzer::semantic_model::csmi::CsmiCallableValuesPayload;

        if payload.facts.is_empty()
            && payload.coverage.is_empty()
            && payload.anonymous_callables.is_empty()
        {
            self.error(
                "callable_values.empty",
                path,
                "callable-values carrier must contain a fact or coverage row",
            );
        }

        for (index, fact) in payload.facts.iter().enumerate() {
            let fact_path = format!("{path}.facts[{index}]");
            let permitted_anonymous_target = match &fact.payload {
                CsmiCallableValuesPayload::ReturnedCallable { target, .. }
                    if anonymous_callable_ids.contains(target)
                        && payload
                            .anonymous_callables
                            .iter()
                            .any(|identity| identity.id.as_str() == target.as_str()) =>
                {
                    Some(target.as_str())
                }
                _ => None,
            };
            let mut remapped = fact.payload.clone();
            if let Err(error) = remapped.remap_symbols(|symbol| {
                (self.declaration_ids.contains(symbol)
                    && (!anonymous_callable_ids.contains(symbol)
                        || permitted_anonymous_target == Some(symbol)))
                .then(|| symbol.to_owned())
                .ok_or_else(|| symbol.to_owned())
            }) {
                self.error(
                    "callable_values.symbol_reference",
                    format!("{fact_path}.payload"),
                    format!("callable-values payload has an unknown symbol or unsupported projection: {error:?}"),
                );
            }

            match &fact.payload {
                CsmiCallableValuesPayload::ReturnedCallable {
                    callable,
                    result,
                    target,
                } => {
                    let Some(factory) = callable_members.get(callable.as_str()).copied() else {
                        self.error(
                            "callable_values.factory",
                            format!("{fact_path}.payload.callable"),
                            format!("returned-callable factory `{callable}` is not an indexed callable member"),
                        );
                        continue;
                    };
                    let Some(signature) = factory.signature.as_ref() else {
                        self.error(
                            "callable_values.factory",
                            format!("{fact_path}.payload.callable"),
                            format!(
                                "returned-callable factory `{callable}` has no callable signature"
                            ),
                        );
                        continue;
                    };
                    let normal_results = match &signature.returns {
                        None => 0,
                        Some(TypeRef::Tuple { elements }) => {
                            u32::try_from(elements.len()).expect("model result count fits a u32")
                        }
                        Some(_) => 1,
                    };
                    if *result >= normal_results {
                        self.error(
                            "callable_values.result",
                            format!("{fact_path}.payload.result"),
                            format!("returned-callable result {result} is outside the factory's {normal_results} normal result ports"),
                        );
                    }
                    let Some(target_member) = callable_members.get(target.as_str()).copied() else {
                        if anonymous_callable_ids.contains(target)
                            && payload
                                .anonymous_callables
                                .iter()
                                .any(|identity| identity.id.as_str() == target.as_str())
                        {
                            continue;
                        }
                        self.error(
                            "callable_values.target",
                            format!("{fact_path}.payload.target"),
                            format!("returned-callable target `{target}` is not an indexed callable member or unique validated Go function literal"),
                        );
                        continue;
                    };
                    if target_member.signature.is_none() {
                        self.error(
                            "callable_values.target",
                            format!("{fact_path}.payload.target"),
                            format!(
                                "returned-callable target `{target}` has no callable signature"
                            ),
                        );
                    }
                }
                CsmiCallableValuesPayload::CallbackInvocation {
                    callable,
                    callback,
                    shape,
                    arguments,
                    ..
                } => {
                    let Some(factory) = callable_members.get(callable.as_str()).copied() else {
                        self.error(
                            "callable_values.factory",
                            format!("{fact_path}.payload.callable"),
                            format!(
                                "callback factory `{callable}` is not an indexed callable member"
                            ),
                        );
                        continue;
                    };
                    let Some(signature) = factory.signature.as_ref() else {
                        self.error(
                            "callable_values.factory",
                            format!("{fact_path}.payload.callable"),
                            format!("callback factory `{callable}` has no callable signature"),
                        );
                        continue;
                    };
                    if arguments.len() != usize::from(shape.parameters) {
                        self.error(
                            "callable_values.argument_arity",
                            format!("{fact_path}.payload.arguments"),
                            format!("known callback arguments count {} does not equal shape.parameters {}", arguments.len(), shape.parameters),
                        );
                    }
                    self.callable_values_location_root(
                        &format!("{fact_path}.payload.callback"),
                        callback,
                        factory,
                        signature,
                    );
                    for (argument_index, argument) in arguments.iter().enumerate() {
                        if let CsmiCallableValuesArgument::Input { source } = argument {
                            self.callable_values_location_root(
                                &format!("{fact_path}.payload.arguments[{argument_index}].source"),
                                source,
                                factory,
                                signature,
                            );
                        }
                    }
                }
            }
        }

        for (index, coverage) in payload.coverage.iter().enumerate() {
            let path = format!("{path}.coverage[{index}].callable");
            let Some(member) = callable_members.get(coverage.callable.as_str()).copied() else {
                self.error(
                    "callable_values.coverage_callable",
                    path,
                    format!(
                        "coverage callable `{}` is not an indexed callable member",
                        coverage.callable
                    ),
                );
                continue;
            };
            if member.signature.is_none() {
                self.error(
                    "callable_values.coverage_callable",
                    path,
                    format!(
                        "coverage callable `{}` has no callable signature",
                        coverage.callable
                    ),
                );
            }
        }
    }

    fn callable_values_location_root(
        &mut self,
        path: &str,
        location: &crate::analyzer::semantic_model::csmi::CsmiInputLocation,
        factory: &MemberFact,
        signature: &Signature,
    ) {
        use crate::analyzer::semantic_model::csmi::CsmiInputBoundaryRoot;

        match &location.root {
            CsmiInputBoundaryRoot::Receiver(_) if factory.receiver.is_none() => self.error(
                "callable_values.receiver_root",
                format!("{path}.root"),
                "callable-values location uses a receiver root but the factory has no receiver",
            ),
            CsmiInputBoundaryRoot::Parameter(parameter)
                if parameter.position as usize >= signature.parameters.len() => self.error(
                    "callable_values.parameter_root",
                    format!("{path}.root.position"),
                    format!(
                        "parameter root {} is outside the factory arity {}",
                        parameter.position,
                        signature.parameters.len()
                    ),
                ),
            CsmiInputBoundaryRoot::Capture(_) => self.error(
                "callable_values.capture_root",
                format!("{path}.root"),
                "callable-values callback locations require a factory receiver or formal parameter root",
            ),
            _ => {}
        }
    }

    fn macro_effects(
        &mut self,
        path: &str,
        pack: &AuthoredSemanticModelPack,
        shard: &AuthoredShard,
        claims: &[MacroEffectClaim],
    ) -> Option<MacroClaimSelector> {
        let root = format!("{path}.macro_effects");
        if self.predates_schema(SCHEMA_FEATURE_MACRO_EFFECTS) {
            self.error(
                "macro_effects.schema_version",
                &root,
                "macro effects require the macro-effects schema feature",
            );
        }
        if pack.language != "rust" || pack.ecosystem != "cargo" {
            self.error(
                "macro_effects.ecosystem",
                &root,
                "macro effects require Rust and Cargo",
            );
        }
        if claims.is_empty() {
            self.error(
                "macro_effects.empty",
                &root,
                "macro effects must contain a claim",
            );
        }
        let payload_empty = match &shard.payload {
            AuthoredPayload::DeclarationFacts {
                assembly_identity,
                type_forwards,
                types,
                members,
                relations,
            } => {
                assembly_identity.is_none()
                    && type_forwards.is_empty()
                    && types.is_empty()
                    && members.is_empty()
                    && relations.is_empty()
            }
            AuthoredPayload::GeneratorRules { rules } => rules.is_empty(),
            AuthoredPayload::ProcedureSummaries { summaries } => summaries.is_empty(),
        };
        if !payload_empty
            || shard.runtime_values.is_some()
            || shard.runtime_contracts.is_some()
            || shard.collection_flows.is_some()
            || shard.deferred_yields.is_some()
            || shard.conditional_type_refinements.is_some()
            || shard.callable_values.is_some()
        {
            self.error(
                "macro_effects.shard_isolation",
                &root,
                "macro-effect claims live in their own shard",
            );
        }
        let selector = self.macro_claim_selector(path, shard)?;
        let mut paths = HashSet::new();
        for (i, claim) in claims.iter().enumerate() {
            let at = format!("{root}[{i}]");
            self.macro_path(&format!("{at}.exported_path"), &claim.exported_path);
            if claim
                .exported_path
                .first()
                .is_some_and(|part| part == "crate")
            {
                self.error(
                    "macro_effects.path",
                    &at,
                    "exported paths are relative to the defining package",
                );
            }
            if !paths.insert(&claim.exported_path) {
                self.error(
                    "macro_effects.duplicate_path",
                    &at,
                    "duplicate exported macro path",
                );
            }
            self.macro_library_name(&format!("{at}.library_name"), &claim.library_name);
            if let Some(fact) = &claim.root_type_namespace {
                self.text(
                    &format!("{at}.root_type_namespace.established_by"),
                    &fact.established_by,
                );
                if fact.established_by.is_empty() {
                    self.error(
                        "macro_effects.root_type_namespace",
                        &at,
                        "root_type_namespace requires a non-empty established_by",
                    );
                }
                if !fact.vacant {
                    self.error(
                        "macro_effects.root_type_namespace",
                        &at,
                        "root_type_namespace must be stated as vacant",
                    );
                }
                if claim.exported_path.len() != 1 {
                    self.error(
                        "macro_effects.root_type_namespace_path",
                        &at,
                        "root_type_namespace requires a single-segment exported path",
                    );
                }
            }
            let hash = match &claim.source {
                MacroSourceRequirement::CratesIo { sha256 } => sha256.as_ref(),
                MacroSourceRequirement::VerifiedSource { sha256 } => Some(sha256),
            };
            if hash.is_some_and(|h| !is_lower_sha256(h)) {
                self.error(
                    "macro_effects.source_hash",
                    &at,
                    "source SHA-256 must be 64 lowercase hexadecimal characters",
                );
            }
            if let MacroCfgRequirement::Required { cfgs } = &claim.cfg {
                if cfgs.is_empty() {
                    self.error(
                        "macro_effects.cfg",
                        &at,
                        "required cfg assumptions must not be empty",
                    );
                }
                let mut seen = HashSet::new();
                for cfg in cfgs {
                    self.text(&format!("{at}.cfg"), cfg);
                    if !seen.insert(cfg) {
                        self.error("macro_effects.cfg", &at, "duplicate cfg assumption");
                    }
                }
            }
            if hash.is_some() && selector.versions.len() != 1 {
                self.error(
                    "macro_effects.source_version",
                    &at,
                    "a source hash requires one exact package version",
                );
            }
            let audited = match &claim.evidence {
                Some(evidence) => {
                    self.text(&format!("{at}.evidence.id"), &evidence.id);
                    self.macro_audited_versions(
                        &format!("{at}.evidence.versions"),
                        &evidence.versions,
                    )
                }
                None => None,
            };
            let supported = claim
                .arms
                .iter()
                .any(|arm| matches!(arm, MacroEffectArm::Supported { .. }));
            if claim.evidence.is_none() && supported {
                self.error(
                    "macro_effects.evidence",
                    &at,
                    "supported arms require conformance evidence",
                );
            }
            if let Some(audited) = &audited {
                // `audited` is validated as strictly ascending.
                if selector
                    .versions
                    .iter()
                    .any(|version| audited.binary_search(version).is_err())
                {
                    self.error(
                        "macro_effects.evidence_versions",
                        &at,
                        "audited versions must contain every selector version",
                    );
                }
            }
            let mut syntaxes = HashSet::new();
            for (j, arm) in claim.arms.iter().enumerate() {
                let arm_path = format!("{at}.arms[{j}]");
                let syntax = match arm {
                    MacroEffectArm::Unsupported { syntax }
                    | MacroEffectArm::Supported { syntax, .. } => *syntax,
                };
                if !syntaxes.insert(syntax) {
                    self.error(
                        "macro_effects.duplicate_arm",
                        &arm_path,
                        "duplicate syntax arm",
                    );
                }
                if syntax == MacroSyntax::CatchAll
                    && (j + 1 != claim.arms.len()
                        || !matches!(arm, MacroEffectArm::Unsupported { .. }))
                {
                    self.error(
                        "macro_effects.catch_all",
                        &arm_path,
                        "catch-all must be the final unsupported arm",
                    );
                }
                if let MacroEffectArm::Supported {
                    operands,
                    calls,
                    effect,
                    payload,
                    ..
                } = arm
                {
                    let expected: &[&str] = match syntax {
                        MacroSyntax::Literal => &["literal"],
                        MacroSyntax::SingleExpression => &["expression"],
                        MacroSyntax::Format => &["format_template", "format_arguments"],
                        MacroSyntax::ConditionLiteral => &["condition", "literal"],
                        MacroSyntax::ConditionExpression => &["condition", "expression"],
                        MacroSyntax::ConditionFormat => {
                            &["condition", "format_template", "format_arguments"]
                        }
                        MacroSyntax::CatchAll => &[],
                    };
                    let conditional = matches!(
                        syntax,
                        MacroSyntax::ConditionLiteral
                            | MacroSyntax::ConditionExpression
                            | MacroSyntax::ConditionFormat
                    );
                    if operands
                        .iter()
                        .map(|o| o.name.as_str())
                        .ne(expected.iter().copied())
                        || operands.iter().enumerate().any(|(k, o)| {
                            o.evaluation
                                != if conditional && k > 0 {
                                    MacroOperandEvaluation::OnConditionFalse
                                } else {
                                    MacroOperandEvaluation::Always
                                }
                        })
                    {
                        self.error(
                            "macro_effects.operands",
                            &arm_path,
                            "operands and evaluation scopes must match the syntax bindings",
                        );
                    }
                    for (k, call) in calls.iter().enumerate() {
                        self.macro_path(&format!("{arm_path}.calls[{k}].callee"), &call.callee);
                        for arg in &call.arguments {
                            self.macro_argument(&arm_path, arg, operands, k);
                        }
                    }
                    if let Some(payload) = payload {
                        if !matches!(
                            syntax,
                            MacroSyntax::Literal
                                | MacroSyntax::Format
                                | MacroSyntax::ConditionLiteral
                                | MacroSyntax::ConditionFormat
                        ) {
                            self.error(
                                "macro_effects.payload_syntax",
                                &arm_path,
                                "payload claims require literal or format bindings",
                            );
                        }
                        if payload.fresh_from.is_empty() {
                            self.error(
                                "macro_effects.payload",
                                &arm_path,
                                "payload claims must name at least one bound slot",
                            );
                        }
                        let mut seen = HashSet::new();
                        for (k, name) in payload.fresh_from.iter().enumerate() {
                            self.text(&format!("{arm_path}.payload.fresh_from[{k}]"), name);
                            if !operands.iter().any(|operand| &operand.name == name) {
                                self.error(
                                    "macro_effects.payload",
                                    &arm_path,
                                    "payload sources must name bound operands",
                                );
                            }
                            if !seen.insert(name) {
                                self.error(
                                    "macro_effects.payload",
                                    &arm_path,
                                    "payload sources must not repeat a bound operand",
                                );
                            }
                        }
                    }
                    let result = match effect {
                        MacroEffect::ValueOnly { result } | MacroEffect::ErrorReturn { result }
                            if !conditional =>
                        {
                            result
                        }
                        MacroEffect::ConditionalErrorReturn { condition, result }
                            if conditional && condition == "condition" =>
                        {
                            result
                        }
                        _ => {
                            self.error("macro_effects.effect", &arm_path, "effect must agree with the conditional syntax and condition binding");
                            continue;
                        }
                    };
                    // Freshness describes a value built by a declared call. A
                    // result that forwards an operand or a literal keeps its
                    // aliases, so it cannot carry a payload claim.
                    if payload.is_some()
                        && !matches!(result, MacroEffectArgument::CallResult { .. })
                    {
                        self.error(
                            "macro_effects.payload_result",
                            &arm_path,
                            "payload claims require the effect result to be a declared call result",
                        );
                    }
                    self.macro_argument(&arm_path, result, operands, calls.len());
                }
            }
            if !matches!(
                claim.arms.last(),
                Some(MacroEffectArm::Unsupported {
                    syntax: MacroSyntax::CatchAll
                })
            ) {
                self.error(
                    "macro_effects.catch_all",
                    &at,
                    "arms must end with an unsupported catch-all",
                );
            }
        }
        Some(selector)
    }

    fn macro_claim_selector(
        &mut self,
        path: &str,
        shard: &AuthoredShard,
    ) -> Option<MacroClaimSelector> {
        let at = format!("{path}.activation");
        if shard.activation.is_empty() {
            return None;
        }
        let mut package_name: Option<String> = None;
        let mut shape: Option<ActivationSelector> = None;
        let mut requirements = Vec::with_capacity(shard.activation.len());
        for (index, selector) in shard.activation.iter().enumerate() {
            let selector_at = format!("{at}[{index}]");
            let Some(package) = selector.package.as_ref() else {
                self.error(
                    "macro_effects.selector",
                    &selector_at,
                    "every macro-effect selector must name a Cargo package",
                );
                return None;
            };
            if package.name.is_empty()
                || !package
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            {
                self.error(
                    "macro_effects.selector",
                    &selector_at,
                    "invalid Cargo package name",
                );
                return None;
            }
            let Some(version) = package.version.as_deref() else {
                self.error(
                    "macro_effects.selector",
                    &selector_at,
                    "every macro-effect selector must name a semantic version requirement",
                );
                return None;
            };
            if let Some(name) = &package_name {
                if name != &package.name {
                    self.error(
                        "macro_effects.selector",
                        &selector_at,
                        "macro-effect selectors in one shard must name one package",
                    );
                    return None;
                }
            } else {
                package_name = Some(package.name.clone());
            }
            let mut without_version = selector.clone();
            without_version
                .package
                .as_mut()
                .expect("package was checked above")
                .version = None;
            if shape
                .as_ref()
                .is_some_and(|shape| shape != &without_version)
            {
                self.error(
                    "macro_effects.selector",
                    &selector_at,
                    "exact-version selectors in one shard must differ only by version",
                );
                return None;
            }
            shape.get_or_insert(without_version);
            // `VersionReq` drops build metadata, which would let `=1.0.0+a`
            // stand for a different artifact than the one named; reject it.
            if version.contains('+') {
                self.error(
                    "macro_effects.selector",
                    &selector_at,
                    "macro-effect version selectors must not carry build metadata",
                );
                return None;
            }
            match VersionReq::parse(version) {
                Ok(requirement) => requirements.push(requirement),
                Err(_) => {
                    self.error(
                        "macro_effects.selector",
                        &selector_at,
                        "version selector must be a semantic-version requirement",
                    );
                    return None;
                }
            }
        }
        let package_name = package_name.expect("at least one selector was checked");
        if requirements.len() > MAX_MACRO_CLAIM_VERSIONS {
            self.error(
                "macro_effects.selector",
                &at,
                format!("an explicit version set lists at most {MAX_MACRO_CLAIM_VERSIONS} exact versions"),
            );
            return None;
        }
        let mut versions = Vec::with_capacity(requirements.len());
        for requirement in &requirements {
            let Some(exact) = macro_exact_version(requirement) else {
                self.error(
                    "macro_effects.selector",
                    &at,
                    "macro-effect selectors accept only exact versions such as =1.2.3; version ranges are not accepted, so list each audited release as its own selector",
                );
                return None;
            };
            versions.push(exact);
        }
        versions.sort();
        if versions.windows(2).any(|pair| pair[0] == pair[1]) {
            self.error(
                "macro_effects.selector",
                &at,
                "exact version selectors must not repeat",
            );
            return None;
        }
        Some(MacroClaimSelector {
            package_name,
            versions,
        })
    }

    fn macro_audited_versions(&mut self, path: &str, versions: &[String]) -> Option<Vec<Version>> {
        if versions.is_empty() {
            self.error(
                "macro_effects.evidence_versions",
                path,
                "audited versions must not be empty",
            );
            return None;
        }
        if versions.len() > MAX_MACRO_CLAIM_VERSIONS {
            self.error(
                "macro_effects.evidence_versions",
                path,
                format!("audited versions list at most {MAX_MACRO_CLAIM_VERSIONS} entries"),
            );
            return None;
        }
        let mut parsed = Vec::with_capacity(versions.len());
        for (index, value) in versions.iter().enumerate() {
            let at = format!("{path}[{index}]");
            self.text(&at, value);
            let Ok(version) = Version::parse(value) else {
                self.error(
                    "macro_effects.evidence_versions",
                    &at,
                    "audited versions must be exact semantic versions",
                );
                return None;
            };
            if !version.build.is_empty() {
                self.error(
                    "macro_effects.evidence_versions",
                    &at,
                    "audited versions must not carry build metadata",
                );
                return None;
            }
            parsed.push(version);
        }
        if parsed.windows(2).any(|pair| pair[0] >= pair[1]) {
            self.error(
                "macro_effects.evidence_versions",
                path,
                "audited versions must be strictly ascending",
            );
            return None;
        }
        Some(parsed)
    }

    fn macro_library_name(&mut self, path: &str, name: &str) {
        self.text(path, name);
        let mut chars = name.chars();
        if !chars
            .next()
            .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
            || !chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
            || matches!(name, "_" | "crate" | "self" | "super" | "Self")
        {
            self.error(
                "macro_effects.library_name",
                path,
                "library_name must be a valid Rust crate identifier",
            );
        }
    }

    fn macro_path(&mut self, at: &str, path: &[String]) {
        if path.is_empty() || path.len() > 64 {
            self.error(
                "macro_effects.path",
                at,
                "path requires one to 64 components",
            );
        }
        for (index, segment) in path.iter().enumerate() {
            self.text(at, segment);
            let mut chars = segment.chars();
            if !chars
                .next()
                .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
                || !chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
                || matches!(segment.as_str(), "_" | "self" | "super" | "Self")
                || (segment == "crate" && index != 0)
            {
                self.error(
                    "macro_effects.path",
                    at,
                    "path components must be canonical Rust identifiers",
                );
            }
        }
    }

    fn macro_argument(
        &mut self,
        at: &str,
        arg: &MacroEffectArgument,
        operands: &[MacroBoundOperand],
        preceding_calls: usize,
    ) {
        match arg {
            MacroEffectArgument::Operand { name } if name == "format_arguments" || !operands.iter().any(|o| &o.name == name) => {
                self.error(
                    "macro_effects.binding",
                    at,
                    "argument must name a bound operand",
                )
            }
            MacroEffectArgument::StdFormatArguments { template, arguments }
                if template != "format_template"
                    || arguments != "format_arguments"
                    || !operands.iter().any(|o| &o.name == template)
                    || !operands.iter().any(|o| &o.name == arguments) =>
            {
                self.error("macro_effects.binding", at, "standard format arguments require the bound format template and argument slots")
            }
            MacroEffectArgument::CallResult { index } if *index >= preceding_calls => self.error(
                "macro_effects.binding",
                at,
                "argument must name a previous call result",
            ),
            MacroEffectArgument::LiteralTemplate { value } if !value.is_empty() => {
                self.text(at, value)
            }
            _ => {}
        }
    }

    fn selector(
        &mut self,
        path: &str,
        selector: &ActivationSelector,
        compatible_toolchains: &[VersionConstraint],
    ) {
        if let Some(digest) = &selector.production_input_digest
            && !is_lower_sha256(digest)
        {
            self.error(
                "selector.invalid_digest",
                format!("{path}.production_input_digest"),
                "production input digest must be 64 lowercase hexadecimal characters",
            );
        }
        let selectors = [
            ("package", selector.package.as_ref()),
            ("module", selector.module.as_ref()),
            ("toolchain", selector.toolchain.as_ref()),
        ];
        // An empty coordinate selector is the explicit language-intrinsic
        // activation form. Runtime matching still requires matching language
        // and ecosystem evidence for the shard.
        if let Some(toolchain) = &selector.toolchain
            && !compatible_toolchains
                .iter()
                .any(|compatible| compatible.name == toolchain.name)
        {
            self.error(
                "selector.incompatible",
                format!("{path}.toolchain.name"),
                "toolchain selector is not declared by pack compatibility metadata",
            );
        }
        for (field, selected) in selectors {
            if let Some(selected) = selected {
                self.text(&format!("{path}.{field}.name"), &selected.name);
                if let Some(requirement) = &selected.version {
                    self.version_requirement(&format!("{path}.{field}.version"), requirement);
                }
            }
        }
        for (index, target) in selector.targets.iter().enumerate() {
            self.stable_component(&format!("{path}.targets[{index}]"), target);
        }
        for (index, configuration) in selector.configurations.iter().enumerate() {
            let configuration_path = format!("{path}.configurations[{index}]");
            if configuration.starts_with("typescript-lib:") {
                self.text(&configuration_path, configuration);
            } else {
                self.stable_component(&configuration_path, configuration);
            }
        }
        if let Some(digest) = &selector.artifact_sha256
            && !is_lower_sha256(digest)
        {
            self.error(
                "selector.invalid_digest",
                format!("{path}.artifact_sha256"),
                "artifact digest must be 64 lowercase hexadecimal characters",
            );
        }
    }

    fn cpp_portability(&mut self, evidence: &CppPortabilityEvidence) {
        if evidence.resolution_contexts.is_empty() || evidence.symbols.is_empty() {
            self.error(
                "cpp_portability.empty",
                "$.cpp_portability",
                "C++ portability evidence requires a resolution context and portable symbols",
            );
        }
        let mut contexts = HashMap::new();
        for (index, context) in evidence.resolution_contexts.iter().enumerate() {
            let path = format!("$.cpp_portability.resolution_contexts[{index}]");
            if !is_lower_sha256(&context.context_digest) {
                self.error(
                    "cpp_portability.invalid_context_digest",
                    format!("{path}.context_digest"),
                    "context digest must be lowercase SHA-256",
                );
            }
            let expected_context_digest = crate::analyzer::semantic_model::csmi::canonical_digest(
                &crate::analyzer::semantic_model::csmi::csmi_resolution_context(context),
            );
            if !expected_context_digest
                .as_ref()
                .is_ok_and(|expected| expected == &context.context_digest)
            {
                self.error(
                    "cpp_portability.context_digest_mismatch",
                    format!("{path}.context_digest"),
                    "context digest must equal the RFC 8785 resolution-context digest",
                );
            }
            if contexts
                .insert(context.context_digest.as_str(), context.language)
                .is_some()
            {
                self.error(
                    "cpp_portability.duplicate_context",
                    format!("{path}.context_digest"),
                    "resolution context digest is repeated",
                );
            }
            if !is_lower_sha256(&context.compile_arguments_digest) {
                self.error(
                    "cpp_portability.invalid_arguments_digest",
                    format!("{path}.compile_arguments_digest"),
                    "compiler argument digest must be lowercase SHA-256",
                );
            }
            self.text(
                &format!("{path}.translation_unit"),
                &context.translation_unit,
            );
            if context.direct_headers.is_empty() {
                self.error(
                    "cpp_portability.empty_headers",
                    format!("{path}.direct_headers"),
                    "a complete context must identify every directly reached header",
                );
            }
            for (header_index, header) in context.direct_headers.iter().enumerate() {
                let header_path = format!("{path}.direct_headers[{header_index}]");
                self.text(&format!("{header_path}.include_name"), &header.include_name);
                self.cpp_selector(&format!("{header_path}.artifact"), &header.artifact);
            }
        }
        let mut symbol_ids = HashSet::new();
        for (index, symbol) in evidence.symbols.iter().enumerate() {
            let path = format!("$.cpp_portability.symbols[{index}]");
            self.stable_reference(&format!("{path}.native_id"), &symbol.native_id);
            if self.validate_references && !self.declaration_ids.contains(&symbol.native_id) {
                self.error(
                    "cpp_portability.unknown_symbol",
                    format!("{path}.native_id"),
                    "portable symbol must name a native declaration",
                );
            }
            if !symbol_ids.insert(symbol.native_id.as_str()) {
                self.error(
                    "cpp_portability.duplicate_symbol",
                    format!("{path}.native_id"),
                    "portable symbol is repeated",
                );
            }
            if symbol.key.scheme != CPP_DECLARATION_SCHEME
                || symbol.key.scheme_version != CPP_DECLARATION_SCHEME_VERSION
            {
                self.error(
                    "cpp_portability.identity_scheme",
                    format!("{path}.key.scheme"),
                    "portable symbols require csmi.cpp.declaration 0.1.0",
                );
            }
            if symbol.key.artifact_selectors.is_empty() || symbol.key.descriptors.is_empty() {
                self.error(
                    "cpp_portability.incomplete_symbol",
                    format!("{path}.key"),
                    "portable symbols require exact artifacts and structured descriptors",
                );
            }
            for (selector_index, selector) in symbol.key.artifact_selectors.iter().enumerate() {
                self.cpp_selector(
                    &format!("{path}.key.artifact_selectors[{selector_index}]"),
                    selector,
                );
            }
            for (descriptor_index, descriptor) in symbol.key.descriptors.iter().enumerate() {
                let descriptor_path = format!("{path}.key.descriptors[{descriptor_index}]");
                self.text(&format!("{descriptor_path}.name"), &descriptor.name);
                self.text(
                    &format!("{descriptor_path}.disambiguator"),
                    &descriptor.disambiguator,
                );
                if descriptor.role == CppDescriptorRole::Callable
                    && (!descriptor
                        .disambiguator
                        .starts_with(CPP_SIGNATURE_DISAMBIGUATOR_PREFIX)
                        || !descriptor
                            .disambiguator
                            .strip_prefix(CPP_SIGNATURE_DISAMBIGUATOR_PREFIX)
                            .is_some_and(is_lower_sha256))
                {
                    self.error(
                        "cpp_portability.callable_disambiguator",
                        format!("{descriptor_path}.disambiguator"),
                        "callable descriptors require cppsig-0.1 plus lowercase SHA-256",
                    );
                }
            }
        }
        for (index, alias) in evidence.type_aliases.iter().enumerate() {
            let path = format!("$.cpp_portability.type_aliases[{index}]");
            if self.validate_references && !symbol_ids.contains(alias.alias.as_str()) {
                self.error(
                    "cpp_portability.unknown_alias",
                    format!("{path}.alias"),
                    "alias must have a portable declaration key",
                );
            }
            self.cpp_type(&format!("{path}.target"), &alias.target, &symbol_ids);
            self.cpp_context_ref(
                &format!("{path}.resolution_context"),
                &alias.resolution_context,
                &contexts,
            );
        }
        let symbol_keys: HashMap<String, &CppPortableSymbolKey> = evidence
            .symbols
            .iter()
            .map(|symbol| (symbol.native_id.clone(), &symbol.key))
            .collect();
        for (index, member) in evidence.special_members.iter().enumerate() {
            let path = format!("$.cpp_portability.special_members[{index}]");
            if self.validate_references
                && (!symbol_ids.contains(member.owner.as_str())
                    || !symbol_ids.contains(member.member.as_str()))
            {
                self.error(
                    "cpp_portability.unknown_special_member",
                    &path,
                    "special member owner and member require portable symbol keys",
                );
            }
            if self.validate_references
                && self.member_owners.get(&member.member) != Some(&member.owner)
            {
                self.error(
                    "cpp_portability.special_member_owner",
                    format!("{path}.member"),
                    "special member must be declared by its exact owner",
                );
            }
            let expected = match member.operation {
                CppSpecialMemberOperation::CopyConstructor => ImplicitOperation::CopyConstructor,
                CppSpecialMemberOperation::CopyAssignment => ImplicitOperation::CopyAssignment,
                CppSpecialMemberOperation::MoveConstructor => ImplicitOperation::MoveConstructor,
            };
            if self.validate_references
                && self
                    .member_operations
                    .get(&member.member)
                    .and_then(Option::as_ref)
                    != Some(&expected)
            {
                self.error(
                    "cpp_portability.special_member_operation",
                    format!("{path}.operation"),
                    "portable special-member operation must match the native declaration",
                );
            }
            if member.signature.owner != member.owner {
                self.error(
                    "cpp_portability.signature_owner",
                    format!("{path}.signature.owner"),
                    "canonical signature owner must match the fact owner",
                );
            }
            let expected_disambiguator = crate::analyzer::semantic_model::csmi::csmi_cpp_signature(
                &member.signature,
                &symbol_keys,
            )
            .and_then(|signature| {
                crate::analyzer::semantic_model::csmi::canonical_digest(&signature).map_err(
                    |error| {
                        crate::analyzer::semantic_model::csmi::CsmiExportError::Canonical(
                            error.to_string(),
                        )
                    },
                )
            })
            .map(|digest| format!("{CPP_SIGNATURE_DISAMBIGUATOR_PREFIX}{digest}"));
            if !expected_disambiguator
                .as_ref()
                .is_ok_and(|expected| expected == &member.member_disambiguator)
            {
                self.error(
                    "cpp_portability.member_disambiguator",
                    format!("{path}.member_disambiguator"),
                    "special member disambiguator must equal the RFC 8785 signature digest",
                );
            }
            if !cpp_signature_matches_operation(member.operation, &member.signature, &member.owner)
            {
                self.error(
                    "cpp_portability.signature_shape",
                    format!("{path}.signature"),
                    "canonical signature shape must match the special-member operation",
                );
            }
            if let Some(receiver) = &member.signature.receiver {
                self.cpp_type(&format!("{path}.signature.receiver"), receiver, &symbol_ids);
            }
            for (parameter_index, parameter) in member.signature.parameters.iter().enumerate() {
                self.cpp_type(
                    &format!("{path}.signature.parameters[{parameter_index}]"),
                    parameter,
                    &symbol_ids,
                );
            }
            if let Some(result) = &member.signature.result {
                self.cpp_type(&format!("{path}.signature.result"), result, &symbol_ids);
            }
            self.cpp_context_ref(
                &format!("{path}.resolution_context"),
                &member.resolution_context,
                &contexts,
            );
        }
    }

    fn cpp_selector(&mut self, path: &str, selector: &CppArtifactSelector) {
        self.text(&format!("{path}.purl"), &selector.purl);
        if !selector.purl.starts_with("pkg:") || !selector.purl.contains('@') {
            self.error(
                "cpp_portability.invalid_purl",
                format!("{path}.purl"),
                "portable C++ artifacts require an exact versioned PURL",
            );
        }
        if selector.digests.is_empty() {
            self.error(
                "cpp_portability.missing_digest",
                format!("{path}.digests"),
                "portable C++ artifacts require SHA-256 bytes",
            );
        }
        for (index, digest) in selector.digests.iter().enumerate() {
            if !is_lower_sha256(&digest.value) {
                self.error(
                    "cpp_portability.invalid_digest",
                    format!("{path}.digests[{index}].value"),
                    "artifact digest must be lowercase SHA-256",
                );
            }
            self.text(
                &format!("{path}.digests[{index}].coverage"),
                &digest.coverage,
            );
        }
    }

    fn cpp_context_ref(
        &mut self,
        path: &str,
        reference: &CppResolutionContextRef,
        contexts: &HashMap<&str, CppLanguage>,
    ) {
        if reference.vocabulary != CPP_RESOLUTION_VOCABULARY
            || reference.version != CPP_RESOLUTION_VERSION
            || reference.language != CppLanguage::Cpp
            || reference.header_closure != CppHeaderClosure::Complete
            || contexts.get(reference.context_digest.as_str()) != Some(&CppLanguage::Cpp)
        {
            self.error(
                "cpp_portability.invalid_context_reference",
                path,
                "C++ facts require an exact complete declared C/C++ resolution context",
            );
        }
    }

    fn cpp_type(&mut self, path: &str, value: &CppCanonicalType, symbols: &HashSet<&str>) {
        let mut stack = vec![(path.to_owned(), value)];
        while let Some((current_path, current)) = stack.pop() {
            match current {
                CppCanonicalType::Fundamental { .. } => {}
                CppCanonicalType::Declared { symbol } => {
                    if !symbols.contains(symbol.as_str()) {
                        self.error(
                            "cpp_portability.unknown_type_symbol",
                            current_path,
                            "canonical declared type is not portable",
                        );
                    }
                }
                CppCanonicalType::TemplateSpecialization { primary, arguments } => {
                    if !symbols.contains(primary.as_str()) {
                        self.error(
                            "cpp_portability.unknown_template_primary",
                            format!("{current_path}.primary"),
                            "canonical template primary is not portable",
                        );
                    }
                    for (index, argument) in arguments.iter().enumerate().rev() {
                        stack.push((format!("{current_path}.arguments[{index}]"), argument));
                    }
                }
                CppCanonicalType::Qualified { qualifiers, r#type } => {
                    if qualifiers.windows(2).any(|pair| pair[0] >= pair[1]) {
                        self.error(
                            "cpp_portability.qualifier_order",
                            format!("{current_path}.qualifiers"),
                            "qualifiers must be unique and ascending",
                        );
                    }
                    stack.push((format!("{current_path}.type"), r#type));
                }
                CppCanonicalType::Reference { referent, .. } => {
                    stack.push((format!("{current_path}.referent"), referent))
                }
            }
        }
    }

    fn assembly_reference(&mut self, path: &str, identity: &AssemblyReference) {
        self.text(&format!("{path}.name"), &identity.name);
        if identity.name.is_empty() {
            self.error(
                "assembly.name",
                format!("{path}.name"),
                "assembly name must not be empty",
            );
        }
        self.text(&format!("{path}.version"), &identity.version);
        if let Some(culture) = &identity.culture {
            self.text(&format!("{path}.culture"), culture);
        }
        if let Some(token) = &identity.public_key_token {
            self.text(&format!("{path}.public_key_token"), token);
        }
        if identity.version_components().is_none() {
            self.error(
                "assembly.version",
                format!("{path}.version"),
                "assembly version must have four unsigned 16-bit parts",
            );
        }
        if identity.public_key_token.as_ref().is_some_and(|token| {
            token.len() != 16
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
            self.error(
                "assembly.public_key_token",
                format!("{path}.public_key_token"),
                "public key token must contain sixteen lower-case hexadecimal digits",
            );
        }
    }

    fn payload(&mut self, path: &str, payload: &AuthoredPayload) {
        self.go_current_package = None;
        match payload {
            AuthoredPayload::DeclarationFacts {
                types,
                members,
                relations,
                assembly_identity,
                type_forwards,
            } => {
                if assembly_identity.is_some()
                    && self.predates_schema(ASSEMBLY_IDENTITY_MIN_SCHEMA_VERSION)
                {
                    self.error("schema.assembly_identity_version", format!("{path}.assembly_identity"),
                        format!("assembly identity requires schema version {ASSEMBLY_IDENTITY_MIN_SCHEMA_VERSION}"));
                }
                if !type_forwards.is_empty()
                    && self.predates_schema(TYPE_FORWARDS_MIN_SCHEMA_VERSION)
                {
                    self.error("schema.type_forwards_version", format!("{path}.type_forwards"),
                        format!("type forwards require schema version {TYPE_FORWARDS_MIN_SCHEMA_VERSION}"));
                }
                if let Some(identity) = assembly_identity {
                    self.assembly_reference(&format!("{path}.assembly_identity"), identity);
                }
                let mut forwards = HashMap::new();
                for (index, forward) in type_forwards.iter().enumerate() {
                    let forward_path = format!("{path}.type_forwards[{index}]");
                    self.qualified_name(&format!("{forward_path}.name"), &forward.name);
                    if !forward.namespace.is_empty() {
                        self.qualified_name(
                            &format!("{forward_path}.namespace"),
                            &forward.namespace,
                        );
                    }
                    self.assembly_reference(&format!("{forward_path}.target"), &forward.target);
                    if forwards.insert(&forward.name, forward).is_some() {
                        self.error(
                            "identity.duplicate_type_forward",
                            &forward_path,
                            "forwarded names must be unique",
                        );
                    }
                }
                for (index, forward) in type_forwards.iter().enumerate() {
                    if let Some(outer) = &forward.outer {
                        let valid = forwards.get(outer).is_some_and(|parent| {
                            parent.target == forward.target
                                && parent.namespace == forward.namespace
                                && forward.name.starts_with(&format!("{outer}."))
                        });
                        if !valid {
                            self.error(
                                "reference.type_forward_outer",
                                format!("{path}.type_forwards[{index}].outer"),
                                "outer must name a containing export with the same namespace and target",
                            );
                        }
                    }
                }
                // Layout slots refer to field facts in this declaration shard.
                // Index once for all types, including adversarial large packs.
                let local_fields: HashMap<_, _> = members
                    .iter()
                    .map(|member| (member.id.as_str(), member))
                    .collect();
                for (index, fact) in types.iter().enumerate() {
                    self.go_current_package = self.go_packages_by_type_id.get(&fact.id).cloned();
                    if fact.callable_surface_complete
                        && self.predates_schema(CALLABLE_SURFACE_MIN_SCHEMA_VERSION)
                    {
                        self.error(
                            "schema.callable_surface_version",
                            format!("{path}.types[{index}].callable_surface_complete"),
                            format!("callable surface coverage requires schema version {CALLABLE_SURFACE_MIN_SCHEMA_VERSION}"),
                        );
                    }
                    let fact_path = format!("{path}.types[{index}]");
                    if let Some(hidden) = &fact.jvm_hierarchy_only {
                        let hidden_path = format!("{fact_path}.jvm_hierarchy_only");
                        if self.predates_schema(HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION) {
                            self.error(
                                "declaration.jvm_hierarchy_only_schema_version",
                                &hidden_path,
                                "jvm_hierarchy_only requires schema version 48",
                            );
                        }
                        if !matches!(self.language.as_str(), "java" | "kotlin" | "scala") {
                            self.error(
                                "declaration.jvm_hierarchy_only_language",
                                &hidden_path,
                                "jvm_hierarchy_only requires a JVM language",
                            );
                        }
                        self.stable_reference(
                            &format!("{hidden_path}.declaration"),
                            &hidden.declaration,
                        );
                        if hidden.declaration != fact.id {
                            self.error(
                                "declaration.jvm_hierarchy_only_declaration",
                                format!("{hidden_path}.declaration"),
                                "hidden declaration identity must equal the type fact id",
                            );
                        }
                        if hidden.module.as_ref().is_some_and(|name| name.is_empty())
                            || hidden.enclosing.iter().any(String::is_empty)
                        {
                            self.error("declaration.jvm_hierarchy_only_identity", &hidden_path,
                                "module and enclosing declaration names must be nonempty when present");
                        }
                    }
                    self.class_finality(&fact_path, fact.type_kind, fact.is_sealed, fact.is_final);
                    self.stable_id(&format!("{fact_path}.id"), &fact.id);
                    self.qualified_name(&format!("{fact_path}.name"), &fact.name);
                    self.unique_names(
                        &format!("{fact_path}.type_parameters"),
                        &fact.type_parameters,
                    );
                    if let Some(target) = &fact.alias_target {
                        let target_path = format!("{fact_path}.alias_target");
                        if self.predates_schema(ALIAS_TARGET_MIN_SCHEMA_VERSION) {
                            self.error(
                                "declaration.alias_target_schema_version",
                                &target_path,
                                "alias_target requires schema version 32",
                            );
                        }
                        if fact.type_kind != TypeKind::TypeAlias {
                            self.error(
                                "declaration.alias_target_owner",
                                &target_path,
                                "alias_target requires a type_alias owner",
                            );
                        }
                        self.type_ref(&target_path, target, &fact.type_parameters);
                    }
                    if let Some(layout) = &fact.tuple_fields {
                        let layout_path = format!("{fact_path}.tuple_fields");
                        // A public slot borrows the identity of a field fact in
                        // this shard, never defining the ID itself.
                        if self.predates_schema(TUPLE_FIELD_LAYOUT_MIN_SCHEMA_VERSION) {
                            self.error(
                                "declaration.tuple_fields_schema_version",
                                &layout_path,
                                format!("tuple_fields requires schema version {TUPLE_FIELD_LAYOUT_MIN_SCHEMA_VERSION}"),
                            );
                        }
                        if self.language != "rust" || fact.type_kind != TypeKind::Struct {
                            self.error(
                                "declaration.tuple_fields_owner",
                                &layout_path,
                                "tuple_fields requires a Rust struct",
                            );
                        }
                        if layout.arity as usize != layout.fields.len() || layout.fields.len() > 256
                        {
                            self.error(
                                "declaration.tuple_fields_arity",
                                &layout_path,
                                "tuple_fields must enumerate at most 256 slots, exactly one per position",
                            );
                        }
                        let mut field_ids = HashSet::new();
                        for (position, slot) in layout.fields.iter().take(256).enumerate() {
                            let slot_path = format!("{layout_path}.fields[{position}]");
                            if slot.ordinal() as usize != position {
                                self.error(
                                    "declaration.tuple_field_ordinal",
                                    &slot_path,
                                    "tuple field ordinals must be contiguous and ordered",
                                );
                            }
                            if let TupleFieldSlot::Public { id, r#type, .. } = slot {
                                let id_path = format!("{slot_path}.id");
                                if let Some(member) = local_fields.get(id.as_str()) {
                                    self.stable_reference(&id_path, id);
                                    if member.owner != fact.id
                                        || member.member_kind != MemberKind::Field
                                        || member.visibility != Visibility::Public
                                        || member.name != position.to_string()
                                    {
                                        self.error(
                                            "declaration.tuple_field_member",
                                            &id_path,
                                            "public tuple field must reference a public field member of the same struct, named by its decimal position",
                                        );
                                    }
                                } else {
                                    self.error(
                                        "declaration.tuple_field_member_missing",
                                        &id_path,
                                        "public tuple field must reference a field member in the same shard",
                                    );
                                }
                                if !field_ids.insert(id) {
                                    self.error(
                                        "declaration.duplicate_tuple_field_id",
                                        format!("{slot_path}.id"),
                                        "tuple fields must have distinct declaration IDs",
                                    );
                                }
                                self.type_ref(
                                    &format!("{slot_path}.type"),
                                    r#type,
                                    &fact.type_parameters,
                                );
                            }
                        }
                    }

                    if let Some(inventory) = fact
                        .jvm_inventory
                        .as_ref()
                        .filter(|_| !fact.effective_enclosing_type_parameters().is_empty())
                    {
                        let scope = self
                            .type_parameters_by_id
                            .get(&fact.id)
                            .cloned()
                            .unwrap_or_default();
                        for (index, relation) in inventory.supertypes.iter().enumerate() {
                            self.type_ref(
                                &format!("{fact_path}.jvm_inventory.supertypes[{index}].target"),
                                &relation.target,
                                &scope,
                            );
                        }
                        for (index, member) in inventory.additional_members.iter().enumerate() {
                            if let Some(signature) = &member.signature {
                                let member_scope = if self.language == "java"
                                    && member.is_static
                                    && self.schema_version
                                        >= JVM_ENCLOSING_TYPE_PARAMETERS_MIN_SCHEMA_VERSION
                                {
                                    &[][..]
                                } else {
                                    &scope
                                };
                                self.signature(&format!("{fact_path}.jvm_inventory.additional_members[{index}].signature"), signature, member_scope);
                            }
                        }
                    }
                    // Schema 51 also checks static inventory members when the
                    // owner has no enclosing binder scope at all.
                    if self.language == "java"
                        && self.schema_version >= JVM_ENCLOSING_TYPE_PARAMETERS_MIN_SCHEMA_VERSION
                        && fact.effective_enclosing_type_parameters().is_empty()
                        && let Some(inventory) = &fact.jvm_inventory
                    {
                        for (index, member) in inventory.additional_members.iter().enumerate() {
                            if member.is_static
                                && let Some(signature) = &member.signature
                            {
                                self.signature(&format!("{fact_path}.jvm_inventory.additional_members[{index}].signature"), signature, &[]);
                            }
                        }
                    }
                    if let Some(entries) = &fact.declaration_type_parameter_bounds {
                        if self
                            .predates_schema(DECLARATION_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION)
                        {
                            self.error(
                                "declaration.bounds_schema_version",
                                &fact_path,
                                "declaration bounds require schema 50",
                            );
                        }
                        if self.language != "rust" {
                            self.error(
                                "declaration.bounds_language",
                                &fact_path,
                                "declaration bounds require language rust",
                            );
                        }
                        let mut parameter_kinds = HashMap::new();
                        for (index, name) in fact.type_parameters.iter().enumerate() {
                            parameter_kinds
                                .entry(name.as_str())
                                .or_insert_with(|| fact.type_parameter_kind(index));
                        }
                        let mut seen = HashSet::new();
                        for entry in entries {
                            if fact.type_kind == TypeKind::TypeAlias && entry.bounds.is_some() {
                                self.error(
                                    "declaration.bounds_alias_unenforced",
                                    &fact_path,
                                    "type alias declaration bounds are not enforced",
                                );
                            }
                            if !parameter_kinds.contains_key(entry.parameter.as_str())
                                || !seen.insert(&entry.parameter)
                            {
                                self.error(
                                    "declaration.bounds_parameter",
                                    &fact_path,
                                    "declaration bound parameter must be declared and unique",
                                );
                            }
                            if parameter_kinds.get(entry.parameter.as_str())
                                == Some(&GenericParameterKind::Const)
                            {
                                self.error(
                                    "declaration.bounds_parameter_kind",
                                    &fact_path,
                                    "declaration trait bounds cannot name a const parameter",
                                );
                            }
                            for bound in entry.bounds.iter().flatten() {
                                if !matches!(&bound.subject, TypeRef::TypeParameter { name } if name == &entry.parameter)
                                {
                                    self.error(
                                        "declaration.bounds_subject",
                                        &fact_path,
                                        "declaration bound subject must be its parameter",
                                    );
                                }
                                let mut inferred = false;
                                let mut non_type_parameter = false;
                                let roots = std::iter::once(&bound.bound.trait_type).chain(
                                    bound
                                        .bound
                                        .associated_types
                                        .iter()
                                        .map(|binding| &binding.r#type),
                                );
                                brokk_bifrost_semantic_api::analyzer::semantic::common::visit_type_refs(roots, |ty| {
                                    inferred |= matches!(ty, TypeRef::Named { name, .. } if name == "_");
                                    if let TypeRef::TypeParameter { name } = ty {
                                        non_type_parameter |= parameter_kinds.get(name.as_str()) == Some(&GenericParameterKind::Const);
                                    }
                                });
                                if non_type_parameter {
                                    self.error("declaration.bounds_parameter_kind", &fact_path,
                                        "declaration trait bounds cannot reference a const parameter as a type");
                                }
                                // A target this pack itself declares as a non-trait cannot
                                // be a reviewed trait predicate. A Declared ID is checked in
                                // local (compiled-shard) validation too, because a locally
                                // declared ID has a known kind; a Named target is checked only
                                // with reference validation, where name uniqueness is global.
                                // Unknown targets are left to reference validation.
                                let known_non_trait = match &bound.bound.trait_type {
                                    TypeRef::Declared { id, .. } => {
                                        self.declaration_ids.contains(id)
                                            && !self.trait_ids.contains(id)
                                    }
                                    TypeRef::Named { name, .. } => {
                                        self.validate_references
                                            && self
                                                .type_kinds_by_name
                                                .get(name)
                                                .copied()
                                                .flatten()
                                                .is_some_and(|kind| kind != TypeKind::Trait)
                                    }
                                    _ => false,
                                };
                                if known_non_trait {
                                    self.error(
                                        "declaration.bounds_not_trait",
                                        &fact_path,
                                        "declared declaration bound target must be a trait",
                                    );
                                }
                                if inferred
                                    || !matches!(
                                        &bound.bound.trait_type,
                                        TypeRef::Named { .. } | TypeRef::Declared { .. }
                                    )
                                    || bound.bound.trait_type.contains_unknown()
                                    || bound.bound.trait_type.contains_erased_rust_type_equality()
                                    || bound.bound.is_negative
                                    // A declaration predicate has no stability of its own;
                                    // keeping it absent also keeps feature lists out of
                                    // composed declaration bounds.
                                    || bound.bound.rust_stability.is_some()
                                    || !bound.bound.type_parameters.is_empty()
                                    || bound.bound.self_pattern.is_some()
                                    || !bound.bound.bounds.is_empty()
                                    || bound.bound.associated_types.iter().any(|binding| {
                                        binding.r#type.contains_unknown()
                                            || binding.r#type.contains_erased_rust_type_equality()
                                    })
                                {
                                    self.error("declaration.bounds_inexact", &fact_path, "known declaration bounds must be exact positive trait predicates");
                                }
                                self.implemented_trait(
                                    &fact_path,
                                    &bound.bound,
                                    &fact.type_parameters,
                                );
                            }
                        }
                    }
                    let mut constrained_parameters = HashSet::new();
                    for (constraint_index, constraint) in
                        fact.type_parameter_constraints.iter().enumerate()
                    {
                        let constraint_path =
                            format!("{fact_path}.type_parameter_constraints[{constraint_index}]");
                        self.language_identifier(
                            &format!("{constraint_path}.parameter"),
                            &constraint.parameter,
                        );
                        if !fact.type_parameters.contains(&constraint.parameter) {
                            self.error(
                                "reference.unknown_type_parameter",
                                format!("{constraint_path}.parameter"),
                                format!(
                                    "constraint references undeclared type parameter `{}`",
                                    constraint.parameter
                                ),
                            );
                        }
                        if !constrained_parameters.insert(constraint.parameter.clone()) {
                            self.error(
                                "identity.duplicate_type_parameter_constraint",
                                format!("{constraint_path}.parameter"),
                                "type parameter has more than one constraint record",
                            );
                        }
                        self.structured_type_expression(
                            &format!("{constraint_path}.constraint"),
                            &constraint.constraint,
                            &if self.schema_version
                                >= JVM_ENCLOSING_TYPE_PARAMETERS_MIN_SCHEMA_VERSION
                            {
                                self.type_parameters_by_id
                                    .get(&fact.id)
                                    .cloned()
                                    .unwrap_or_else(|| fact.type_parameters.clone())
                            } else {
                                fact.type_parameters.clone()
                            },
                        );
                    }
                    if let Some(underlying) = &fact.underlying_type {
                        self.structured_type_expression(
                            &format!("{fact_path}.underlying_type"),
                            underlying,
                            &fact.type_parameters,
                        );
                    }
                    if !fact.type_parameter_kinds.is_empty() {
                        if self.predates_schema(RUST_GENERIC_PARAMETER_KINDS_MIN_SCHEMA_VERSION) {
                            self.error("declaration.generic_kinds_schema_version", &fact_path,
                                format!("type_parameter_kinds requires schema version {RUST_GENERIC_PARAMETER_KINDS_MIN_SCHEMA_VERSION}"));
                        }
                        if self.language != "rust" {
                            self.error(
                                "declaration.generic_kinds_language",
                                &fact_path,
                                "type_parameter_kinds requires language rust",
                            );
                        }
                        if fact.type_parameter_kinds.len() != fact.type_parameters.len() {
                            self.error(
                                "declaration.generic_kinds_arity",
                                &fact_path,
                                "generic parameter kinds must be parallel to type_parameters",
                            );
                        }
                        for (index, default) in fact.type_parameter_defaults.iter().enumerate() {
                            let contradicts = matches!(
                                (fact.type_parameter_kind(index), default),
                                (
                                    GenericParameterKind::Type,
                                    Some(GenericParameterDefault::Const { .. })
                                ) | (
                                    GenericParameterKind::Const,
                                    Some(GenericParameterDefault::Type { .. })
                                )
                            );
                            if contradicts {
                                self.error(
                                    "declaration.generic_kind_default_mismatch",
                                    &fact_path,
                                    "generic parameter kind contradicts its default",
                                );
                            }
                        }
                    }
                    if let Some(value_semantics) = &fact.value_semantics {
                        if value_semantics.copy.is_none()
                            && value_semantics.move_semantics.is_none()
                            && value_semantics.drop_glue.is_none()
                            && value_semantics.drop_effects.is_none()
                            && value_semantics.interior_mutability.is_none()
                            && value_semantics.storage_exclusivity.is_none()
                        {
                            self.error(
                                "declaration.empty_value_semantics",
                                format!("{fact_path}.value_semantics"),
                                "value_semantics must state copy, move, drop, interior-mutability or storage-exclusivity behavior",
                            );
                        }
                        if value_semantics.drop_glue.is_some() {
                            let path = format!("{fact_path}.value_semantics.drop_glue");
                            if self.predates_schema(RUST_DROP_GLUE_MIN_SCHEMA_VERSION) {
                                self.error(
                                    "declaration.drop_glue_schema_version",
                                    &path,
                                    format!(
                                        "drop_glue requires schema version {RUST_DROP_GLUE_MIN_SCHEMA_VERSION}"
                                    ),
                                );
                            }
                            if self.language != "rust" {
                                self.error(
                                    "declaration.drop_glue_language",
                                    &path,
                                    "drop_glue requires language rust",
                                );
                            }
                            if !matches!(
                                fact.type_kind,
                                TypeKind::Struct | TypeKind::Enum | TypeKind::Union
                            ) {
                                self.error(
                                    "declaration.drop_glue_owner",
                                    &path,
                                    "drop_glue describes a struct, enum or union",
                                );
                            }
                        }
                        if let Some(claim) = &value_semantics.interior_mutability {
                            let path = format!("{fact_path}.value_semantics.interior_mutability");
                            if self.predates_schema(INTERIOR_MUTABILITY_MIN_SCHEMA_VERSION) {
                                self.error("declaration.interior_mutability_schema_version", &path,
                                    format!("interior_mutability requires schema version {INTERIOR_MUTABILITY_MIN_SCHEMA_VERSION}"));
                            }
                            if self.language != "rust" {
                                self.error(
                                    "declaration.interior_mutability_language",
                                    &path,
                                    "interior_mutability requires language rust",
                                );
                            }
                            if !matches!(
                                fact.type_kind,
                                TypeKind::Struct | TypeKind::Enum | TypeKind::Union
                            ) {
                                self.error(
                                    "declaration.interior_mutability_owner",
                                    &path,
                                    "interior_mutability describes a struct, enum or union",
                                );
                            }
                            if let TypeInteriorMutability::DependsOnTypeArguments { which } = claim
                            {
                                let invalid_positions = which.is_empty()
                                    || which
                                        .iter()
                                        .any(|&index| index as usize >= fact.type_parameters.len());
                                if invalid_positions {
                                    self.error("declaration.interior_mutability_arguments", &path,
                                        "dependent interior mutability requires a nonempty set of valid type-parameter positions");
                                } else if which.iter().any(|&index| {
                                    fact.type_parameter_kind(index as usize)
                                        != GenericParameterKind::Type
                                }) {
                                    self.error("declaration.interior_mutability_parameter_kind", &path,
                                        "dependent interior mutability requires affirmative Type evidence for every selected parameter; Const or Unknown cannot prove absence");
                                }
                            }
                        }
                        if let Some(claim) = &value_semantics.storage_exclusivity {
                            let path = format!("{fact_path}.value_semantics.storage_exclusivity");
                            if self.predates_schema(STORAGE_EXCLUSIVITY_MIN_SCHEMA_VERSION) {
                                self.error(
                                    "declaration.storage_exclusivity_schema_version",
                                    &path,
                                    format!(
                                        "storage_exclusivity requires schema version {STORAGE_EXCLUSIVITY_MIN_SCHEMA_VERSION}"
                                    ),
                                );
                            }
                            if self.language != "rust" {
                                self.error(
                                    "declaration.storage_exclusivity_language",
                                    &path,
                                    "storage_exclusivity requires language rust",
                                );
                            }
                            if !matches!(
                                fact.type_kind,
                                TypeKind::Struct | TypeKind::Enum | TypeKind::Union
                            ) {
                                self.error(
                                    "declaration.storage_exclusivity_owner",
                                    &path,
                                    "storage_exclusivity describes a struct, enum or union",
                                );
                            }
                            if let TypeStorageExclusivity::DependsOnTypeArguments { which } = claim
                            {
                                let invalid_positions = which.is_empty()
                                    || which
                                        .iter()
                                        .any(|&index| index as usize >= fact.type_parameters.len());
                                if invalid_positions {
                                    self.error(
                                        "declaration.storage_exclusivity_arguments",
                                        &path,
                                        "dependent storage exclusivity requires a nonempty set of valid type-parameter positions",
                                    );
                                } else if which.iter().any(|&index| {
                                    fact.type_parameter_kind(index as usize)
                                        != GenericParameterKind::Type
                                }) {
                                    self.error(
                                        "declaration.storage_exclusivity_parameter_kind",
                                        &path,
                                        "dependent storage exclusivity requires affirmative Type evidence for every selected parameter; Const or Unknown cannot prove exclusivity",
                                    );
                                }
                            }
                        }
                        self.drop_claim(&fact_path, fact, value_semantics);
                        if let Some(TypeCopySemantics::ViaMember { member }) = &value_semantics.copy
                        {
                            self.stable_reference(
                                &format!("{fact_path}.value_semantics.copy.member"),
                                member,
                            );
                            if self.validate_references && !self.member_ids.contains(member) {
                                self.error(
                                    "reference.missing_member",
                                    format!("{fact_path}.value_semantics.copy.member"),
                                    format!("unknown member declaration id `{member}`"),
                                );
                            } else if let Some(owner) = self.member_owners.get(member)
                                && owner != &fact.id
                            {
                                self.error(
                                        "reference.member_owner_mismatch",
                                        format!("{fact_path}.value_semantics.copy.member"),
                                        format!("copy member `{member}` is owned by `{owner}`, not type `{}`", fact.id),
                                    );
                            } else if self.validate_references
                                && !matches!(
                                    self.member_operations.get(member),
                                    Some(Some(ImplicitOperation::CopyConstructor))
                                )
                            {
                                self.error(
                                        "reference.copy_member_role_mismatch",
                                        format!("{fact_path}.value_semantics.copy.member"),
                                        format!(
                                            "copy member `{member}` must carry the copy_constructor implicit-operation role"
                                        ),
                                    );
                            }
                        }
                    }
                    if fact.ambient_use.is_some() {
                        self.ambient_use_version(&fact_path);
                    }
                    for (embedded_index, embedded) in fact.embedded_types.iter().enumerate() {
                        self.type_ref(
                            &format!("{fact_path}.embedded_types[{embedded_index}].target"),
                            &embedded.target,
                            &fact.type_parameters,
                        );
                    }
                    for (type_index, hierarchy) in fact.hierarchy.iter().enumerate() {
                        let hierarchy_target_path =
                            format!("{fact_path}.hierarchy[{type_index}].target");
                        if hierarchy.target.contains_unknown() {
                            self.error(
                                "hierarchy.unknown_target",
                                &hierarchy_target_path,
                                "hierarchy relations require a concrete target type",
                            );
                        }
                        self.type_ref(
                            &hierarchy_target_path,
                            &hierarchy.target,
                            &self
                                .type_parameters_by_id
                                .get(&fact.id)
                                .cloned()
                                .unwrap_or_else(|| fact.type_parameters.clone()),
                        );
                    }
                    if !fact.type_parameter_defaults.is_empty()
                        || !fact.implemented_traits.is_empty()
                        || !fact.generic_trait_impls.is_empty()
                    {
                        self.rust_contract_version(&fact_path);
                    }
                    if fact.implemented_traits_complete || fact.generic_trait_impls_complete {
                        if self.predates_schema(19) {
                            self.error(
                                "declaration.impl_inventory_schema_version",
                                &fact_path,
                                "implementation inventories require schema version 19",
                            );
                        }
                        self.rust_contract_version(&fact_path);
                        if fact.generic_trait_impls_complete && fact.type_kind != TypeKind::Trait {
                            self.error(
                                "declaration.generic_impl_owner",
                                &fact_path,
                                "generic rule inventory must be owned by a trait",
                            );
                        }
                    }
                    let mut parameters = fact.type_parameters.clone();
                    parameters.push("Self".to_owned());
                    if !fact.type_parameter_defaults.is_empty()
                        && fact.type_parameter_defaults.len() != fact.type_parameters.len()
                    {
                        self.error(
                            "declaration.generic_default_arity",
                            &fact_path,
                            "generic defaults must be parallel to type_parameters",
                        );
                    }
                    for (index, default) in fact.type_parameter_defaults.iter().enumerate() {
                        let default_path = format!("{fact_path}.type_parameter_defaults[{index}]");
                        match default {
                            Some(GenericParameterDefault::Type { r#type }) => {
                                self.type_ref(&default_path, r#type, &parameters)
                            }
                            Some(GenericParameterDefault::Const { value }) => {
                                self.text(&default_path, value)
                            }
                            None => {}
                        }
                    }
                    for (index, implementation) in fact.implemented_traits.iter().enumerate() {
                        self.implemented_trait(
                            &format!("{fact_path}.implemented_traits[{index}]"),
                            implementation,
                            &parameters,
                        );
                    }
                    for (index, implementation) in fact.generic_trait_impls.iter().enumerate() {
                        let impl_path = format!("{fact_path}.generic_trait_impls[{index}]");
                        if fact.type_kind != TypeKind::Trait {
                            self.error(
                                "declaration.generic_impl_owner",
                                &impl_path,
                                "generic trait impls must be owned by the implemented trait",
                            );
                        }
                        self.unique_names(
                            &format!("{impl_path}.type_parameters"),
                            &implementation.type_parameters,
                        );
                        let mut implicit_self = false;
                        let mut references = vec![&implementation.implementation.trait_type];
                        references.extend(
                            implementation
                                .implementation
                                .associated_types
                                .iter()
                                .map(|binding| &binding.r#type),
                        );
                        for bound in &implementation.bounds {
                            references.extend([&bound.subject, &bound.bound.trait_type]);
                            references.extend(
                                bound
                                    .bound
                                    .associated_types
                                    .iter()
                                    .map(|binding| &binding.r#type),
                            );
                        }
                        let mut patterns = vec![&implementation.self_pattern];
                        while let Some(pattern) = patterns.pop() {
                            match pattern {
                                RustSelfPattern::Parameter { name } => {
                                    implicit_self |= name == "Self"
                                }
                                RustSelfPattern::Reference { inner, .. } => patterns.push(inner),
                                RustSelfPattern::Constructor { owner, arguments } => {
                                    references.push(owner);
                                    patterns.extend(arguments);
                                }
                            }
                        }
                        brokk_bifrost_semantic_api::analyzer::semantic::common::visit_type_refs(
                            references,
                            |ty| {
                                implicit_self |=
                                    matches!(ty, TypeRef::TypeParameter { name } if name == "Self");
                            },
                        );
                        if implicit_self && self.predates_schema(19) {
                            self.error(
                                "declaration.impl_self_schema_version",
                                &impl_path,
                                "implicit Self in generic implementation rules requires schema 19",
                            );
                        }
                        // Rust's implicit Self names this rule's instantiated
                        // self pattern, independently of its explicit binders.
                        let mut impl_parameters = implementation.type_parameters.clone();
                        impl_parameters.push("Self".to_owned());
                        self.rust_self_pattern(
                            &impl_path,
                            &implementation.self_pattern,
                            &impl_parameters,
                        );
                        for bound in &implementation.bounds {
                            self.type_ref(&impl_path, &bound.subject, &impl_parameters);
                            self.implemented_trait(&impl_path, &bound.bound, &impl_parameters);
                        }
                        self.implemented_trait(
                            &impl_path,
                            &implementation.implementation,
                            &impl_parameters,
                        );
                    }
                    if let Some(bases) = &fact.runtime_bases {
                        let bases_path = format!("{fact_path}.runtime_bases");
                        if self.predates_schema(RUNTIME_BASES_MIN_SCHEMA_VERSION) {
                            self.error("declaration.runtime_bases_schema_version", &bases_path,
                                format!("runtime_bases requires schema version {RUNTIME_BASES_MIN_SCHEMA_VERSION}"));
                        }
                        if self.language != "python" || fact.type_kind != TypeKind::Class {
                            self.error(
                                "declaration.runtime_bases_owner",
                                &bases_path,
                                "runtime_bases is only valid on Python class facts",
                            );
                        }
                        for (base_index, base) in bases.iter().enumerate() {
                            let base_path = format!("{bases_path}[{base_index}]");
                            self.type_ref(&base_path, base, &[]);
                            let known_non_class = match base {
                                TypeRef::Named {
                                    name,
                                    arguments,
                                    nullable: false,
                                } if arguments.is_empty() => self
                                    .type_kinds_by_name
                                    .get(name)
                                    .copied()
                                    .flatten()
                                    .is_some_and(|kind| kind != TypeKind::Class),
                                TypeRef::Declared {
                                    id,
                                    arguments,
                                    nullable: false,
                                } if arguments.is_empty() => {
                                    self.type_kinds_by_id.get(id).map_or_else(
                                        || self.declaration_ids.contains(id),
                                        |kind| *kind != TypeKind::Class,
                                    )
                                }
                                _ => {
                                    self.error("declaration.runtime_base_shape", &base_path,
                                        "runtime bases require non-nullable, non-parameterized named or declared class references");
                                    continue;
                                }
                            };
                            // Only a unique local declaration is known here. Missing or
                            // ambiguous active named targets remain a query-time boundary.
                            if known_non_class {
                                self.error(
                                    "declaration.runtime_base_non_class",
                                    base_path,
                                    "runtime base refers to a non-class declaration",
                                );
                            }
                        }
                    }
                    for (alias_index, alias) in fact.aliases.iter().enumerate() {
                        self.qualified_name(&format!("{fact_path}.aliases[{alias_index}]"), alias);
                    }
                    for (surface_index, surface) in fact.extension_surfaces.iter().enumerate() {
                        self.qualified_name(
                            &format!("{fact_path}.extension_surfaces[{surface_index}]"),
                            surface,
                        );
                    }
                    self.rust_stability(&fact_path, fact.rust_stability.as_ref());
                    self.declaration_guard(&fact_path, fact.guard.as_ref());
                    self.locator(&format!("{fact_path}.locator"), &fact.locator);
                }
                for (index, fact) in members.iter().enumerate() {
                    self.go_current_package = self.go_packages_by_type_id.get(&fact.owner).cloned();
                    let fact_path = format!("{path}.members[{index}]");
                    if fact.implemented_trait.is_some() || fact.self_form.is_some() {
                        self.rust_contract_version(&fact_path);
                        let mut parameters = self
                            .type_parameters_by_id
                            .get(&fact.owner)
                            .cloned()
                            .unwrap_or_default();
                        parameters.push("Self".to_owned());
                        if let Some(trait_type) = &fact.implemented_trait {
                            self.type_ref(&fact_path, trait_type, &parameters);
                        }
                        if let Some(RustSelfForm::Other { pattern }) = &fact.self_form {
                            self.rust_self_pattern(&fact_path, pattern, &parameters);
                        }
                    }
                    if fact.non_overridable.is_some()
                        && (self.language != "java"
                            || fact.member_kind != MemberKind::Method
                            || fact.is_static
                            || fact.is_virtual
                            || fact.is_abstract)
                    {
                        self.error("declaration.non_overridable", format!("{fact_path}.non_overridable"), "Java final-method evidence requires a non-static, non-abstract Java method with non-virtual declaration metadata");
                    }
                    self.stable_id(&format!("{fact_path}.id"), &fact.id);
                    self.language_identifier(&format!("{fact_path}.name"), &fact.name);
                    self.locator(&format!("{fact_path}.locator"), &fact.locator);
                    if fact.proxied_type.is_some() && fact.value_type.is_none() {
                        self.error(
                            "declaration.proxied_type_without_value_type",
                            format!("{fact_path}.proxied_type"),
                            "a proxied module value type requires its declared value type",
                        );
                    }
                    for (field_name, declared_type) in [
                        ("value_type", fact.value_type.as_ref()),
                        ("proxied_type", fact.proxied_type.as_ref()),
                    ] {
                        let Some(declared_type) = declared_type else {
                            continue;
                        };
                        let type_path = format!("{fact_path}.{field_name}");
                        if self.predates_schema(TYPED_VALUES_AND_PARAMETER_ROLES_MIN_SCHEMA_VERSION)
                        {
                            self.error(
                                "declaration.module_value_type_schema_version",
                                &type_path,
                                format!(
                                    "declared module value types require schema version {TYPED_VALUES_AND_PARAMETER_ROLES_MIN_SCHEMA_VERSION}"
                                ),
                            );
                        }
                        if fact.member_kind != MemberKind::Field {
                            self.error(
                                "declaration.module_value_type_requires_field",
                                &type_path,
                                "declared module value types are valid only on field facts",
                            );
                        }
                        let is_class_type = match declared_type {
                            TypeRef::Named {
                                arguments,
                                nullable,
                                ..
                            }
                            | TypeRef::Declared {
                                arguments,
                                nullable,
                                ..
                            } => arguments.is_empty() && !nullable,
                            _ => false,
                        };
                        if !is_class_type {
                            self.error(
                                "declaration.module_value_type_shape",
                                &type_path,
                                "declared module value types must name one non-null class without type arguments",
                            );
                        }
                        let owner_parameters = self
                            .type_parameters_by_id
                            .get(&fact.owner)
                            .cloned()
                            .unwrap_or_default();
                        self.type_ref(&type_path, declared_type, &owner_parameters);
                    }
                    if fact.ambient_use.is_some() {
                        self.ambient_use_version(&fact_path);
                    }
                    if let Some(operation) = &fact.implicit_operation {
                        match operation {
                            ImplicitOperation::CopyConstructor
                            | ImplicitOperation::MoveConstructor
                            | ImplicitOperation::ValuePreservingConstructor
                                if !matches!(fact.member_kind, MemberKind::Constructor) =>
                            {
                                self.error(
                                    "declaration.implicit_operation_requires_constructor",
                                    format!("{fact_path}.implicit_operation"),
                                    "constructor value-operation roles require member_kind: constructor",
                                );
                            }
                            ImplicitOperation::CopyAssignment
                            | ImplicitOperation::MoveAssignment
                                if !matches!(fact.member_kind, MemberKind::Method) =>
                            {
                                self.error(
                                    "declaration.implicit_assignment_requires_method",
                                    format!("{fact_path}.implicit_operation"),
                                    "copy and move assignment roles require member_kind: method",
                                );
                            }
                            ImplicitOperation::ConversionOperator { target } => {
                                if !matches!(fact.member_kind, MemberKind::Method) {
                                    self.error(
                                        "declaration.implicit_conversion_requires_method",
                                        format!("{fact_path}.implicit_operation"),
                                        "conversion operator role requires member_kind: method",
                                    );
                                }
                                let owner_parameters = self
                                    .type_parameters_by_id
                                    .get(&fact.owner)
                                    .cloned()
                                    .unwrap_or_default();
                                self.type_ref(
                                    &format!("{fact_path}.implicit_operation.target"),
                                    target,
                                    &owner_parameters,
                                );
                            }
                            _ => {}
                        }
                    }
                    if let Some(operation) = fact.explicit_operation {
                        if !matches!(fact.member_kind, MemberKind::Method) {
                            self.error(
                                "declaration.explicit_operation_requires_method",
                                format!("{fact_path}.explicit_operation"),
                                "an explicitly written value-operation role requires member_kind: method",
                            );
                        }
                        // A consumer selects the role by the argument count the
                        // source writes, so the role and the declared shape have
                        // to agree here rather than at every call site.
                        let expected_parameters = match operation {
                            ExplicitValueOperation::ReceiverAssign
                            | ExplicitValueOperation::ReceiverExtend
                            | ExplicitValueOperation::ArgumentExpiringCast => 1,
                            ExplicitValueOperation::ReceiverProjection => 0,
                        };
                        match fact.signature.as_ref() {
                            None => self.error(
                                "declaration.explicit_operation_requires_signature",
                                format!("{fact_path}.explicit_operation"),
                                "an explicitly written value-operation role requires a signature so a consumer can match the written argument count",
                            ),
                            Some(signature) if signature.parameters.len() != expected_parameters => {
                                self.error(
                                    "declaration.explicit_operation_parameter_count",
                                    format!("{fact_path}.explicit_operation"),
                                    format!(
                                        "the `{}` role describes a member with {expected_parameters} parameter(s), not {}",
                                        operation.label(),
                                        signature.parameters.len()
                                    ),
                                );
                            }
                            Some(_) => {}
                        }
                    }
                    if fact.callable_family_complete {
                        if !matches!(
                            fact.member_kind,
                            MemberKind::Constructor | MemberKind::Method | MemberKind::Function
                        ) {
                            self.error(
                                "declaration.callable_family_complete_on_non_callable",
                                format!("{fact_path}.callable_family_complete"),
                                "callable_family_complete requires a constructor, method, or function",
                            );
                        }
                        if fact.signature.is_none() {
                            self.error(
                                "declaration.callable_family_complete_without_signature",
                                format!("{fact_path}.callable_family_complete"),
                                "callable_family_complete requires a structured signature",
                            );
                        }
                    }
                    if let Some(arguments) = &fact.inherent_impl_self_arguments {
                        let path = format!("{fact_path}.inherent_impl_self_arguments");
                        if self.language != "rust"
                            || fact.implemented_trait.is_some()
                            || self.type_kinds_by_id.get(&fact.owner).is_some_and(|kind| {
                                matches!(
                                    kind,
                                    TypeKind::Trait | TypeKind::Module | TypeKind::TypeAlias
                                )
                            })
                            || !matches!(
                                fact.member_kind,
                                MemberKind::Constructor | MemberKind::Method | MemberKind::Function
                            )
                        {
                            self.error(
                                "declaration.inherent_impl_self_arguments_owner",
                                &path,
                                "inherent_impl_self_arguments describes the impl block of a Rust inherent callable; a trait implementation member records implemented_trait instead",
                            );
                        }
                        if self
                            .type_parameters_by_id
                            .get(&fact.owner)
                            .is_some_and(|parameters| parameters.len() != arguments.len())
                        {
                            self.error(
                                "declaration.inherent_impl_self_arguments_arity",
                                &path,
                                "inherent_impl_self_arguments records one argument for each type parameter of the owner",
                            );
                        }
                        if self
                            .predates_schema(RUST_INHERENT_IMPL_SELF_ARGUMENTS_MIN_SCHEMA_VERSION)
                        {
                            self.error(
                                "declaration.inherent_impl_self_arguments_schema_version",
                                &path,
                                format!(
                                    "inherent_impl_self_arguments requires schema version {RUST_INHERENT_IMPL_SELF_ARGUMENTS_MIN_SCHEMA_VERSION}"
                                ),
                            );
                        }
                        // The impl block binds its own parameters; the owner's
                        // parameter names are not in scope in its self type.
                        let mut impl_parameters = Vec::new();
                        brokk_bifrost_semantic_api::analyzer::semantic::common::visit_type_refs(
                            arguments,
                            |ty| {
                                if let TypeRef::TypeParameter { name } = ty {
                                    impl_parameters.push(name.clone());
                                }
                            },
                        );
                        for (index, argument) in arguments.iter().enumerate() {
                            self.type_ref(&format!("{path}[{index}]"), argument, &impl_parameters);
                        }
                    }
                    if let Some(bounds) = &fact.inherent_impl_bounds {
                        let path = format!("{fact_path}.inherent_impl_bounds");
                        if self.language != "rust"
                            || fact.implemented_trait.is_some()
                            || self.type_kinds_by_id.get(&fact.owner).is_some_and(|kind| {
                                matches!(
                                    kind,
                                    TypeKind::Trait | TypeKind::Module | TypeKind::TypeAlias
                                )
                            })
                            || !matches!(
                                fact.member_kind,
                                MemberKind::Constructor | MemberKind::Method | MemberKind::Function
                            )
                        {
                            self.error(
                                "declaration.inherent_impl_bounds_owner",
                                &path,
                                "inherent_impl_bounds describes the impl block of a Rust inherent callable; a trait implementation member records implemented_trait instead",
                            );
                        }
                        if fact.inherent_impl_self_arguments.is_none()
                            && self
                                .type_parameters_by_id
                                .get(&fact.owner)
                                .is_some_and(|parameters| !parameters.is_empty())
                        {
                            self.error(
                                "declaration.inherent_impl_bounds_without_self_arguments",
                                &path,
                                "inherent_impl_bounds on a generic owner requires inherent_impl_self_arguments to bind the impl parameters",
                            );
                        }
                        if self.predates_schema(RUST_INHERENT_IMPL_BOUNDS_MIN_SCHEMA_VERSION) {
                            self.error(
                                "declaration.inherent_impl_bounds_schema_version",
                                &path,
                                format!(
                                    "inherent_impl_bounds requires schema version {RUST_INHERENT_IMPL_BOUNDS_MIN_SCHEMA_VERSION}"
                                ),
                            );
                        }
                        let mut impl_parameters = vec!["Self".to_owned()];
                        if let Some(arguments) = &fact.inherent_impl_self_arguments {
                            brokk_bifrost_semantic_api::analyzer::semantic::common::visit_type_refs(
                                arguments,
                                |ty| {
                                    if let TypeRef::TypeParameter { name } = ty {
                                        impl_parameters.push(name.clone());
                                    }
                                },
                            );
                        }
                        for (index, bound) in bounds.iter().enumerate() {
                            let bound_path = format!("{path}[{index}]");
                            if bound.bound.is_negative
                                || bound.bound.self_pattern.is_some()
                                || !bound.bound.bounds.is_empty()
                                || !bound.bound.type_parameters.is_empty()
                                || bound.bound.rust_stability.is_some()
                            {
                                self.error(
                                    "declaration.inherent_impl_bound_unsupported_form",
                                    format!("{bound_path}.bound"),
                                    "inherent_impl_bounds predicates support only positive trait_type and associated_types",
                                );
                            }
                            self.type_ref(&bound_path, &bound.subject, &impl_parameters);
                            self.implemented_trait(&bound_path, &bound.bound, &impl_parameters);
                        }
                    }
                    if fact.target_independent.is_some() {
                        let path = format!("{fact_path}.target_independent");
                        if !fact.callable_family_complete {
                            self.error(
                                "declaration.target_independent_without_family_complete",
                                &path,
                                "target_independent qualifies a callable_family_complete claim",
                            );
                        }
                        if self.generated_pack {
                            self.error(
                                "declaration.target_independent_on_generated_pack",
                                &path,
                                "target_independent is an authored review claim; generated and extraction packs cannot carry it",
                            );
                        }
                        if self.predates_schema(TARGET_INDEPENDENT_CLAIM_MIN_SCHEMA_VERSION) {
                            self.error(
                                "declaration.target_independent_schema_version",
                                &path,
                                format!(
                                    "target_independent requires schema version {TARGET_INDEPENDENT_CLAIM_MIN_SCHEMA_VERSION}"
                                ),
                            );
                        }
                    }
                    if !fact.exact_return_classes.is_empty() {
                        if self.predates_schema(EXACT_RETURN_CLASSES_MIN_SCHEMA_VERSION) {
                            self.error(
                                "declaration.exact_return_classes_schema_version",
                                format!("{fact_path}.exact_return_classes"),
                                format!(
                                    "exact runtime return-class sets require schema version {EXACT_RETURN_CLASSES_MIN_SCHEMA_VERSION}"
                                ),
                            );
                        }
                        let mut class_identities = HashSet::new();
                        let mut valid_classes = true;
                        for (class_index, class) in fact.exact_return_classes.iter().enumerate() {
                            self.type_ref(
                                &format!("{fact_path}.exact_return_classes[{class_index}]"),
                                class,
                                &[],
                            );
                            let identity = match class {
                                TypeRef::Named {
                                    name,
                                    nullable: false,
                                    ..
                                } if !name.is_empty() => format!("named:{name}"),
                                TypeRef::Declared {
                                    id,
                                    nullable: false,
                                    ..
                                } if self.type_ids.contains(id) => format!("declared:{id}"),
                                _ => {
                                    valid_classes = false;
                                    continue;
                                }
                            };
                            if !class_identities.insert(identity) {
                                self.error(
                                    "declaration.exact_return_classes_duplicate",
                                    format!("{fact_path}.exact_return_classes[{class_index}]"),
                                    "exact_return_classes cannot repeat a runtime class",
                                );
                                valid_classes = false;
                            }
                        }
                        if !matches!(
                            fact.member_kind,
                            MemberKind::Constructor
                                | MemberKind::Method
                                | MemberKind::Function
                                | MemberKind::Static
                                | MemberKind::Property
                        ) || fact.signature.is_none()
                            || !valid_classes
                        {
                            self.error(
                                "declaration.exact_return_classes",
                                format!("{fact_path}.exact_return_classes"),
                                "exact_return_classes requires a callable signature and a non-empty set of unique, non-null nominal classes",
                            );
                        }
                    }
                    if let Some(signature) = &fact.signature {
                        let mut owner_parameters = self
                            .type_parameters_by_id
                            .get(&fact.owner)
                            .cloned()
                            .unwrap_or_default();
                        if self.language == "java"
                            && fact.is_static
                            && self.schema_version
                                >= JVM_ENCLOSING_TYPE_PARAMETERS_MIN_SCHEMA_VERSION
                        {
                            owner_parameters.clear();
                        }
                        // A Rust trait member's signature may name the trait's
                        // implicit `Self` (the impl and trait-member contracts
                        // above already scope it), from the schema that
                        // introduced it.
                        if self.language == "rust" && self.trait_ids.contains(&fact.owner) {
                            owner_parameters.push("Self".to_owned());
                            let mut names_self = false;
                            brokk_bifrost_semantic_api::analyzer::semantic::common::visit_type_refs(
                                signature
                                    .parameters
                                    .iter()
                                    .map(|parameter| &parameter.r#type)
                                    .chain(&signature.returns),
                                |ty| {
                                    names_self |= matches!(ty, TypeRef::TypeParameter { name } if name == "Self")
                                },
                            );
                            // Authored packs may still declare `Self` as an
                            // explicit callable type parameter at any schema.
                            if names_self
                                && !signature
                                    .type_parameters
                                    .iter()
                                    .any(|parameter| parameter == "Self")
                                && self.predates_schema(TRAIT_SELF_SIGNATURE_MIN_SCHEMA_VERSION)
                            {
                                self.error(
                                    "signature.trait_self_schema_version",
                                    format!("{fact_path}.signature"),
                                    format!(
                                        "a trait member signature naming Self requires schema version {TRAIT_SELF_SIGNATURE_MIN_SCHEMA_VERSION}"
                                    ),
                                );
                            }
                        }
                        self.signature(
                            &format!("{fact_path}.signature"),
                            signature,
                            &owner_parameters,
                        );
                    }
                    for (alias_index, alias) in fact.aliases.iter().enumerate() {
                        self.qualified_name(&format!("{fact_path}.aliases[{alias_index}]"), alias);
                    }
                    self.rust_stability(&fact_path, fact.rust_stability.as_ref());
                    self.declaration_guard(&fact_path, fact.guard.as_ref());
                }
                for (index, relation) in relations.iter().enumerate() {
                    self.stable_id(&format!("{path}.relations[{index}].id"), &relation.id);
                }
                for (index, fact) in members.iter().enumerate() {
                    self.stable_reference(&format!("{path}.members[{index}].owner"), &fact.owner);
                    if self.validate_references && !self.declaration_ids.contains(&fact.owner) {
                        self.error(
                            "reference.missing_owner",
                            format!("{path}.members[{index}].owner"),
                            format!("unknown declaration id `{}`", fact.owner),
                        );
                    }
                }
                for (index, relation) in relations.iter().enumerate() {
                    for (field, target) in [("from", &relation.from), ("to", &relation.to)] {
                        self.stable_reference(
                            &format!("{path}.relations[{index}].{field}"),
                            target,
                        );
                        if self.validate_references && !self.declaration_ids.contains(target) {
                            self.error(
                                "reference.missing_declaration",
                                format!("{path}.relations[{index}].{field}"),
                                format!("unknown declaration id `{target}`"),
                            );
                        }
                    }
                }
            }
            AuthoredPayload::GeneratorRules { rules } => {
                for (index, rule) in rules.iter().enumerate() {
                    self.rule(&format!("{path}.rules[{index}]"), rule);
                }
            }
            AuthoredPayload::ProcedureSummaries { summaries } => {
                for (index, summary) in summaries.iter().enumerate() {
                    self.procedure_summary(&format!("{path}.summaries[{index}]"), summary);
                }
            }
        }
    }

    fn collection_flows(&mut self, path: &str, payload: &CollectionFlowsPayload) {
        let mut callables = HashSet::new();
        for (index, flow) in payload.flows.iter().enumerate() {
            let current = format!("{path}.flows[{index}]");
            if let Some(coverage) = flow.coverage {
                self.fenced_completeness(&format!("{current}.coverage"), coverage);
            }
            self.stable_reference(&format!("{current}.callable"), &flow.callable);
            if !callables.insert(flow.callable.as_str()) {
                self.error(
                    "collection_flow.duplicate_callable",
                    &current,
                    "collection-flow payload contains duplicate callable facts",
                );
            }
            if flow.payload.kind
                != crate::analyzer::semantic_model::csmi::CsmiCollectionFlowKind::CollectionFlow
            {
                self.error(
                    "collection_flow.kind",
                    format!("{current}.payload.kind"),
                    "collection-flow payload kind must be collection-flow",
                );
            }
            if flow.payload.callable != flow.callable {
                self.error(
                    "collection_flow.callable_scope",
                    format!("{current}.payload.callable"),
                    "payload callable must equal its native fact scope",
                );
            }
        }
    }

    fn deferred_yields(&mut self, path: &str, payload: &DeferredYieldsPayload) {
        for (index, fact) in payload.yields.iter().enumerate() {
            let current = format!("{path}.yields[{index}]");
            if let Some(coverage) = fact.coverage {
                self.fenced_completeness(&format!("{current}.coverage"), coverage);
            }
            if fact.payload.factory != fact.factory
                || fact.payload.resume != fact.resume
                || fact.payload.handle_type != fact.handle_type
            {
                self.error(
                    "deferred_yield.scope",
                    &current,
                    "payload identities must equal the native fact scope",
                );
            }
        }
    }

    fn runtime_values(
        &mut self,
        path: &str,
        payload: &RuntimeValuesPayload,
        activation: &[ActivationSelector],
    ) {
        let mut exposure_ids = HashSet::new();
        for (index, exposure) in payload.exposures.iter().enumerate() {
            let current = format!("{path}.exposures[{index}]");
            self.stable_reference(&format!("{current}.exposure_id"), &exposure.exposure_id);
            if !exposure_ids.insert(exposure.exposure_id.as_str()) {
                self.error(
                    "runtime.duplicate_exposure",
                    &current,
                    "duplicate exposure id",
                );
            }
            if exposure.languages.is_empty() || exposure.members.is_empty() {
                self.error(
                    "runtime.exposure_shape",
                    &current,
                    "runtime exposure requires languages and members",
                );
            }
            self.unique_names(&format!("{current}.languages"), &exposure.languages);
            self.stable_component(&format!("{current}.binding_name"), &exposure.binding_name);
            self.runtime_applicability(&format!("{current}.runtime"), &exposure.runtime);
            self.runtime_digest(
                &format!("{current}.runtime_profile_digest"),
                &exposure.runtime_profile_digest,
            );
            if !activation.iter().any(|selector| {
                selector
                    .configurations
                    .contains(&exposure.runtime_profile_digest)
            }) {
                self.error(
                    "runtime.activation_profile_unbound",
                    &current,
                    "runtime profile digest must be bound by an activation selector",
                );
            }
            self.runtime_root_identity(
                &format!("{current}.root_identity"),
                &exposure.root_identity,
                &exposure.runtime.runtime_family,
                &exposure.binding_name,
            );
            self.runtime_unique_references(&format!("{current}.members"), &exposure.members);
            self.runtime_evidence(&format!("{current}.evidence"), &exposure.evidence);
            self.runtime_extensions(&format!("{current}.extensions"), &exposure.extensions);
            self.runtime_coverage(&format!("{current}.coverage"), &exposure.coverage);
        }
        let exposures: HashMap<&str, &RuntimeGlobalExposure> = payload
            .exposures
            .iter()
            .map(|record| (record.exposure_id.as_str(), record.as_ref()))
            .collect();
        let mut behavior_ids = HashSet::new();
        for (index, behavior) in payload.behaviors.iter().enumerate() {
            let current = format!("{path}.behaviors[{index}]");
            self.stable_reference(&format!("{current}.behavior_id"), &behavior.behavior_id);
            if !behavior_ids.insert(behavior.behavior_id.as_str()) {
                self.error(
                    "runtime.duplicate_behavior",
                    &current,
                    "duplicate behavior id",
                );
            }
            let exposure = exposures.get(behavior.exposure_id.as_str()).copied();
            if self.validate_references && exposure.is_none() {
                self.error(
                    "runtime.unknown_exposure",
                    format!("{current}.exposure_id"),
                    "behavior references an unknown exposure",
                );
            }
            if let Some(exposure) = exposure
                && !exposure
                    .members
                    .iter()
                    .any(|member| member == &behavior.container_member)
            {
                self.error(
                    "runtime.unknown_container_member",
                    format!("{current}.container_member"),
                    "behavior container member is not published by its exposure",
                );
            }
            self.stable_reference(&format!("{current}.exposure_id"), &behavior.exposure_id);
            self.stable_reference(
                &format!("{current}.container_member"),
                &behavior.container_member,
            );
            self.runtime_evidence(&format!("{current}.evidence"), &behavior.evidence);
            self.runtime_extensions(&format!("{current}.extensions"), &behavior.extensions);
            if behavior.coverage.status == RuntimeCoverageStatus::Complete
                && (behavior.exception_behavior == RuntimeExceptionBehavior::Unknown
                    || behavior.mutation_model == RuntimeMutationModel::Unknown
                    || behavior.materialization == RuntimeMaterialization::Unknown)
            {
                self.error(
                    "runtime.complete_behavior_unknown",
                    &current,
                    "complete behavior requires interpreted exception, mutation, and materialization semantics",
                );
            }
            self.runtime_coverage(&format!("{current}.coverage"), &behavior.coverage);
        }
        let mut enabled_exposure_ids = payload
            .exposures
            .iter()
            .filter(|exposure| exposure.activation == RuntimeExposureActivation::Enabled)
            .map(|exposure| exposure.exposure_id.clone())
            .collect::<Vec<_>>();
        enabled_exposure_ids.sort_unstable();
        let expected_active_set_digest = runtime_active_set_digest(&enabled_exposure_ids);
        for (index, evidence) in payload.binding_evidence.iter().enumerate() {
            let current = format!("{path}.binding_evidence[{index}]");
            self.stable_reference(
                &format!("{current}.binding_evidence_id"),
                &evidence.binding_evidence_id,
            );
            if !payload
                .binding_evidence
                .iter()
                .take(index)
                .all(|previous| previous.binding_evidence_id != evidence.binding_evidence_id)
            {
                self.error(
                    "runtime.duplicate_binding_evidence",
                    &current,
                    "duplicate binding evidence id",
                );
            }
            let exposure = exposures.get(evidence.exposure_id.as_str()).copied();
            if self.validate_references && exposure.is_none() {
                self.error(
                    "runtime.unknown_exposure",
                    format!("{current}.exposure_id"),
                    "binding evidence references an unknown exposure",
                );
            }
            self.stable_reference(&format!("{current}.exposure_id"), &evidence.exposure_id);
            self.runtime_activation(
                &format!("{current}.activation"),
                &evidence.activation,
                exposure,
                &enabled_exposure_ids,
                &expected_active_set_digest,
            );
            self.text(&format!("{current}.language"), &evidence.language);
            self.text(&format!("{current}.dialect"), &evidence.dialect);
            self.runtime_source_range(
                &format!("{current}.root_occurrence"),
                &evidence.root_occurrence,
            );
            self.runtime_identity(
                &format!("{current}.scope_identity"),
                &evidence.scope_identity,
                RuntimeIdentityKind::Scope,
            );
            self.runtime_evidence(&format!("{current}.evidence"), &evidence.evidence);
            self.runtime_extensions(&format!("{current}.extensions"), &evidence.extensions);
            if evidence.coverage.status == RuntimeCoverageStatus::Complete
                && !(evidence.activation.outcome == RuntimeActivationOutcome::Matched
                    && evidence.lexical_binding == RuntimeLexicalBinding::Absent
                    && evidence.rebinding == RuntimeRebinding::Excluded)
                && !(evidence.activation.outcome == RuntimeActivationOutcome::NotMatched
                    && evidence.lexical_binding == RuntimeLexicalBinding::Present)
            {
                self.error(
                    "runtime.complete_binding_proof",
                    &current,
                    "complete binding evidence requires a matched global or conclusive lexical exclusion",
                );
            }
            self.runtime_coverage(&format!("{current}.coverage"), &evidence.coverage);
        }
        let behaviors: HashSet<&str> = payload
            .behaviors
            .iter()
            .map(|record| record.behavior_id.as_str())
            .collect();
        let binding: HashSet<&str> = payload
            .binding_evidence
            .iter()
            .map(|record| record.binding_evidence_id.as_str())
            .collect();
        for (index, observation) in payload.observations.iter().enumerate() {
            let current = format!("{path}.observations[{index}]");
            self.stable_reference(
                &format!("{current}.observation_id"),
                &observation.observation_id,
            );
            if !payload
                .observations
                .iter()
                .take(index)
                .all(|previous| previous.observation_id != observation.observation_id)
            {
                self.error(
                    "runtime.duplicate_observation",
                    &current,
                    "duplicate observation id",
                );
            }
            if self.validate_references && !behaviors.contains(observation.behavior_id.as_str()) {
                self.error(
                    "runtime.unknown_behavior",
                    format!("{current}.behavior_id"),
                    "observation references an unknown behavior",
                );
            }
            if self.validate_references
                && !binding.contains(observation.binding_evidence_id.as_str())
            {
                self.error(
                    "runtime.unknown_binding_evidence",
                    format!("{current}.binding_evidence_id"),
                    "observation references unknown binding evidence",
                );
            }
            self.stable_reference(&format!("{current}.behavior_id"), &observation.behavior_id);
            self.stable_reference(
                &format!("{current}.binding_evidence_id"),
                &observation.binding_evidence_id,
            );
            let binding_record = payload
                .binding_evidence
                .iter()
                .find(|binding| binding.binding_evidence_id == observation.binding_evidence_id);
            let behavior_record = payload
                .behaviors
                .iter()
                .find(|behavior| behavior.behavior_id == observation.behavior_id);
            if let (Some(binding), Some(behavior)) = (binding_record, behavior_record) {
                if binding.exposure_id != behavior.exposure_id {
                    self.error(
                        "runtime.observation_exposure",
                        &current,
                        "observation binding and behavior must resolve in one exposure",
                    );
                }
                if let Some(exposure) = exposures.get(binding.exposure_id.as_str())
                    && behavior.container_member.is_empty()
                {
                    self.error(
                        "runtime.empty_container_member",
                        &current,
                        format!(
                            "exposure {} has an empty behavior container member",
                            exposure.exposure_id
                        ),
                    );
                }
                if binding.activation.runtime_profile_digest
                    != exposures
                        .get(binding.exposure_id.as_str())
                        .map_or("", |exposure| exposure.runtime_profile_digest.as_str())
                {
                    self.error(
                        "runtime.activation_profile_mismatch",
                        &current,
                        "binding activation profile must match the exposure profile",
                    );
                }
                if observation.source_origin == RuntimeSourceOrigin::PristineRuntimeInput
                    && (behavior.mutation_model != RuntimeMutationModel::PristineInputUntilWrite
                        || binding.rebinding != RuntimeRebinding::Excluded
                        || binding.coverage.status != RuntimeCoverageStatus::Complete)
                {
                    self.error(
                        "runtime.pristine_origin_without_proof",
                        &current,
                        "pristine origin requires complete binding and mutation proof",
                    );
                }
                if observation.coverage.status == RuntimeCoverageStatus::Complete
                    && behavior.coverage.status != RuntimeCoverageStatus::Complete
                {
                    self.error(
                        "runtime.complete_observation_without_behavior",
                        &current,
                        "complete observation requires complete behavior coverage",
                    );
                }
            }
            self.runtime_identity(
                &format!("{current}.base_value"),
                &observation.base_value,
                RuntimeIdentityKind::Value,
            );
            self.runtime_identity(
                &format!("{current}.load_operation"),
                &observation.load_operation,
                RuntimeIdentityKind::Operation,
            );
            self.runtime_identity(
                &format!("{current}.result_value"),
                &observation.result_value,
                RuntimeIdentityKind::Value,
            );
            self.runtime_identity(
                &format!("{current}.observation_point"),
                &observation.observation_point,
                RuntimeIdentityKind::Point,
            );
            self.runtime_source_range(&format!("{current}.expression"), &observation.expression);
            if observation.expression.resource_digest
                != binding_record.map_or("", |binding| {
                    binding.root_occurrence.resource_digest.as_str()
                })
            {
                self.error(
                    "runtime.observation_source_mismatch",
                    &current,
                    "observation expression must use the binding source artifact",
                );
            }
            match (&observation.key, observation.source_form) {
                (
                    RuntimeStaticKey::Property { value },
                    RuntimeSourceForm::Dot | RuntimeSourceForm::BracketString,
                ) => {
                    self.text(&format!("{current}.key.value"), value);
                }
                (RuntimeStaticKey::Index { .. }, RuntimeSourceForm::BracketNumber) => {}
                _ => self.error(
                    "runtime.key_form_mismatch",
                    format!("{current}.key"),
                    "source form must agree with the static key kind",
                ),
            }
            if observation.normal_outcome == RuntimeNormalOutcome::Exact
                && observation.phase != RuntimeObservationPhase::AfterEffects
            {
                self.error(
                    "runtime.exact_before_effects",
                    format!("{current}.phase"),
                    "an exact normal load result must be observed after effects",
                );
            }
            if observation.coverage.status == RuntimeCoverageStatus::Complete
                && (observation.normal_outcome != RuntimeNormalOutcome::Exact
                    || !matches!(
                        observation.exception_outcome,
                        RuntimeExceptionOutcome::Excluded | RuntimeExceptionOutcome::Possible
                    )
                    || observation.source_origin == RuntimeSourceOrigin::Indeterminate)
            {
                self.error(
                    "runtime.complete_observation_outcomes",
                    &current,
                    "complete observation requires exact normal, interpreted exceptional, and determined origin outcomes",
                );
            }
            self.runtime_evidence(&format!("{current}.evidence"), &observation.evidence);
            self.runtime_extensions(&format!("{current}.extensions"), &observation.extensions);
            self.runtime_coverage(&format!("{current}.coverage"), &observation.coverage);
        }
    }

    fn runtime_contracts(
        &mut self,
        path: &str,
        payload: &RuntimeContractsPayload,
        activation: &[ActivationSelector],
    ) {
        if self.predates_schema(RUNTIME_CONTRACTS_MIN_SCHEMA_VERSION) {
            self.error(
                "runtime_contracts.schema_version",
                path,
                format!(
                    "runtime-contracts 0.2 requires schema version at least {RUNTIME_CONTRACTS_MIN_SCHEMA_VERSION}"
                ),
            );
        }
        if payload.envelope.is_none() {
            self.error(
                "runtime_contracts.envelope_missing",
                path,
                "runtime-contracts 0.2 requires the retained CSMI semantic-model envelope",
            );
        }
        if payload.payload.is_empty() {
            self.error(
                "runtime_contracts.empty",
                path,
                "runtime-contracts payload must contain at least one record",
            );
        }
        let expected = payload
            .payload
            .contracts
            .iter()
            .flat_map(|record| record.definition.applicability.selectors.iter())
            .count();
        if expected > 0 && activation.is_empty() {
            self.error(
                "runtime_contracts.activation_missing",
                path,
                "runtime-contracts facts require shard activation selectors",
            );
        }
    }

    fn runtime_applicability(&mut self, path: &str, runtime: &RuntimeApplicability) {
        for (field, value) in [
            ("runtime_family", runtime.runtime_family.as_str()),
            ("realm", runtime.realm.as_str()),
            (
                "initialization_boundary",
                runtime.initialization_boundary.as_str(),
            ),
        ] {
            self.text(&format!("{path}.{field}"), value);
        }
        if let Some(module_mode) = &runtime.module_mode {
            self.text(&format!("{path}.module_mode"), module_mode);
        }
        // An artifact claim is all-or-nothing: a record that names one must
        // name its digest too, so an activation selector can bind both.
        match (&runtime.runtime_artifact, &runtime.runtime_artifact_digest) {
            (Some(artifact), Some(digest)) => {
                self.text(&format!("{path}.runtime_artifact"), artifact);
                if !artifact.starts_with("pkg:")
                    || artifact
                        .split_once('@')
                        .is_none_or(|(_, version)| version.is_empty())
                {
                    self.error(
                        "runtime.invalid_artifact",
                        format!("{path}.runtime_artifact"),
                        "runtime artifact must be an exact versioned PURL",
                    );
                }
                self.runtime_digest(&format!("{path}.runtime_artifact_digest"), digest);
            }
            (None, None) => {}
            _ => self.error(
                "runtime.invalid_artifact",
                format!("{path}.runtime_artifact"),
                "a runtime artifact and its digest must be declared together",
            ),
        }
        if let Some(platform) = &runtime.platform {
            self.text(&format!("{path}.platform"), platform);
        }
        if let Some(architecture) = &runtime.architecture {
            self.text(&format!("{path}.architecture"), architecture);
        }
        for (index, assumption) in runtime.host_assumptions.iter().enumerate() {
            self.text(&format!("{path}.host_assumptions[{index}]"), assumption);
        }
        let mut assumptions = HashSet::new();
        for (index, assumption) in runtime.host_assumptions.iter().enumerate() {
            if !assumptions.insert(assumption) {
                self.error(
                    "runtime.duplicate_host_assumption",
                    format!("{path}.host_assumptions[{index}]"),
                    "host assumptions must be unique",
                );
            }
        }
    }

    fn runtime_root_identity(
        &mut self,
        path: &str,
        identity: &RuntimeRootIdentity,
        runtime_family: &str,
        binding_name: &str,
    ) {
        self.text(&format!("{path}.scheme"), &identity.scheme);
        self.text(&format!("{path}.scheme_version"), &identity.scheme_version);
        if identity.scheme != "csmi.runtime-global" || identity.scheme_version != "0.1.0" {
            self.error(
                "runtime.root_identity_scheme",
                path,
                "runtime root identity must use csmi.runtime-global 0.1.0",
            );
        }
        if identity.descriptors.len() != 2 {
            self.error(
                "runtime.root_identity_shape",
                format!("{path}.descriptors"),
                "runtime root identity requires runtime and global descriptors",
            );
            return;
        }
        let expected = [
            (RuntimeRootRole::Runtime, runtime_family),
            (RuntimeRootRole::Global, binding_name),
        ];
        for (index, (descriptor, (role, name))) in
            identity.descriptors.iter().zip(expected).enumerate()
        {
            self.text(
                &format!("{path}.descriptors[{index}].name"),
                &descriptor.name,
            );
            if descriptor.role != role || descriptor.name != name {
                self.error(
                    "runtime.root_identity_descriptor",
                    format!("{path}.descriptors[{index}]"),
                    "runtime root descriptor does not identify the published runtime and global",
                );
            }
        }
    }

    fn runtime_evidence(&mut self, path: &str, evidence: &RuntimeEvidence) {
        self.text(&format!("{path}.producer"), &evidence.producer);
        self.text(&format!("{path}.method"), &evidence.method);
        self.runtime_digest(&format!("{path}.inputs_digest"), &evidence.inputs_digest);
    }

    fn runtime_source_range(&mut self, path: &str, range: &RuntimeSourceRange) {
        self.text(&format!("{path}.resource"), &range.resource);
        self.runtime_digest(&format!("{path}.resource_digest"), &range.resource_digest);
        if range.end_byte <= range.start_byte {
            self.error(
                "runtime.empty_source_range",
                path,
                "runtime source ranges must be non-empty",
            );
        }
    }

    fn runtime_identity(
        &mut self,
        path: &str,
        identity: &RuntimeScopedIdentity,
        expected_kind: RuntimeIdentityKind,
    ) {
        self.runtime_digest(&format!("{path}.owner_digest"), &identity.owner_digest);
        self.runtime_digest(&format!("{path}.locator_digest"), &identity.locator_digest);
        if identity.kind != expected_kind {
            self.error(
                "runtime.identity_kind",
                format!("{path}.kind"),
                "runtime identity kind does not match its field",
            );
        }
    }

    fn runtime_activation(
        &mut self,
        path: &str,
        activation: &RuntimeActivationEvidence,
        exposure: Option<&RuntimeGlobalExposure>,
        enabled_exposure_ids: &[String],
        expected_active_set_digest: &str,
    ) {
        self.runtime_digest(
            &format!("{path}.runtime_profile_digest"),
            &activation.runtime_profile_digest,
        );
        self.runtime_digest(
            &format!("{path}.active_set_digest"),
            &activation.active_set_digest,
        );
        self.runtime_digest(&format!("{path}.model_digest"), &activation.model_digest);
        self.text(
            &format!("{path}.activation_source"),
            &activation.activation_source,
        );
        self.stable_reference(&format!("{path}.exposure_id"), &activation.exposure_id);
        let mut active_ids = HashSet::new();
        for (index, id) in activation.active_exposure_ids.iter().enumerate() {
            self.stable_reference(&format!("{path}.active_exposure_ids[{index}]"), id);
            if !active_ids.insert(id) {
                self.error(
                    "runtime.duplicate_active_exposure",
                    format!("{path}.active_exposure_ids[{index}]"),
                    "active exposure ids must be unique",
                );
            }
        }
        if activation.active_exposure_ids != enabled_exposure_ids
            || activation.active_set_digest != expected_active_set_digest
        {
            self.error(
                "runtime.active_set_mismatch",
                path,
                "activation evidence must name the enabled exposures and their canonical digest",
            );
        }
        if let Some(exposure) = exposure {
            if activation.exposure_id != exposure.exposure_id
                || activation.runtime_profile_digest != exposure.runtime_profile_digest
                || activation.model_digest != exposure.evidence.inputs_digest
            {
                self.error(
                    "runtime.activation_join",
                    path,
                    "activation evidence must join its exposure profile, model, and identity",
                );
            }
            if activation.outcome == RuntimeActivationOutcome::Matched
                && (exposure.activation != RuntimeExposureActivation::Enabled
                    || enabled_exposure_ids.len() != 1)
            {
                self.error(
                    "runtime.matched_activation",
                    path,
                    "matched activation requires one unique enabled exposure",
                );
            }
        }
    }

    fn runtime_extensions(&mut self, path: &str, extensions: &[RuntimeValueExtension]) {
        for (index, extension) in extensions.iter().enumerate() {
            let current = format!("{path}[{index}]");
            self.stable_component(&format!("{current}.vocabulary"), &extension.vocabulary);
            self.version(&format!("{current}.version"), &extension.version);
            match runtime_extension_payload_bytes(&extension.payload) {
                Ok(bytes) if bytes <= self.limits.max_text_bytes => {
                    self.census.max_text_bytes = self.census.max_text_bytes.max(bytes);
                }
                Ok(bytes) => {
                    self.census.max_text_bytes = self.census.max_text_bytes.max(bytes);
                    self.refuse(
                        "limit.runtime_extension_bytes",
                        format!("{current}.payload"),
                        format!(
                            "runtime extension payload exceeds {} bytes",
                            self.limits.max_text_bytes
                        ),
                    );
                }
                Err(error) => self.error(
                    "runtime.extension_payload",
                    format!("{current}.payload"),
                    format!("runtime extension payload is not serializable: {error}"),
                ),
            }
        }
    }

    fn runtime_unique_references(&mut self, path: &str, values: &[String]) {
        let mut seen = HashSet::new();
        for (index, value) in values.iter().enumerate() {
            self.stable_reference(&format!("{path}[{index}]"), value);
            if !seen.insert(value) {
                self.error(
                    "runtime.duplicate_reference",
                    format!("{path}[{index}]"),
                    "runtime references must be unique",
                );
            }
        }
    }

    fn runtime_digest(&mut self, path: &str, value: &str) {
        if !is_lower_sha256(value) {
            self.error(
                "runtime.invalid_digest",
                path,
                "runtime digest must be 64 lowercase hexadecimal characters",
            );
        }
    }

    fn runtime_coverage(&mut self, path: &str, coverage: &RuntimeCoverage) {
        if coverage.status == RuntimeCoverageStatus::Complete && !coverage.limitations.is_empty() {
            self.error(
                "runtime.complete_with_limitations",
                path,
                "complete runtime coverage cannot retain limitations",
            );
        }
        if coverage.status != RuntimeCoverageStatus::Complete && coverage.limitations.is_empty() {
            self.error(
                "runtime.incomplete_without_limitation",
                path,
                "incomplete runtime coverage requires a typed limitation",
            );
        }
    }

    fn procedure_summary(&mut self, path: &str, summary: &AuthoredProcedureSummary) {
        self.fenced_completeness(&format!("{path}.completeness"), summary.completeness);
        self.stable_id(&format!("{path}.id"), &summary.id);
        if self
            .pack_id_bytes
            .saturating_add(1)
            .saturating_add(summary.id.len())
            > MAX_PROCEDURE_SUMMARY_MODEL_ID_BYTES
        {
            self.error(
                "limit.summary_model_id_bytes",
                format!("{path}.id"),
                format!(
                    "derived procedure model id exceeds {MAX_PROCEDURE_SUMMARY_MODEL_ID_BYTES} bytes"
                ),
            );
        }
        self.locator_path(&format!("{path}.target.path"), &summary.target.path);
        self.text(&format!("{path}.target.symbol"), &summary.target.symbol);
        if self.language == "ruby"
            && self.schema_version >= RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION
        {
            use brokk_bifrost_semantic_api::analyzer::semantic::dispatch_identity::{
                split_qualified_member, split_ruby_member_domain,
            };
            if split_ruby_member_domain(&summary.target.symbol).is_some() {
                self.predates_schema(RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION);
                if !summary.target.has_receiver {
                    self.error(
                        "summary.ruby_member_requires_receiver",
                        format!("{path}.target.has_receiver"),
                        "Ruby singleton and instance method targets require a receiver",
                    );
                }
            } else if let Some((owner, member)) = split_qualified_member(&summary.target.symbol)
                && self
                    .ruby_member_domains
                    .get(&(owner.to_owned(), member.to_owned()))
                    == Some(&3)
            {
                self.error(
                    "summary.ruby_member_domain_ambiguous",
                    format!("{path}.target.symbol"),
                    "Ruby dot target names both singleton and instance methods",
                );
            }
        }
        if summary.target.parameter_count > MAX_PROCEDURE_SUMMARY_ORDINAL.saturating_add(1) {
            self.error(
                "summary.invalid_parameter_count",
                format!("{path}.target.parameter_count"),
                format!(
                    "parameter count exceeds {}",
                    MAX_PROCEDURE_SUMMARY_ORDINAL.saturating_add(1)
                ),
            );
        }
        if summary.target.variadic && summary.target.parameter_count == 0 {
            self.error(
                "summary.invalid_variadic_parameter_count",
                format!("{path}.target.parameter_count"),
                "a variadic target must declare its variadic final formal parameter",
            );
        }
        if summary.target.formals.iter().any(|formal| formal.callable) {
            if self.predates_schema(PROCEDURE_CALLABLE_FORMALS_MIN_SCHEMA_VERSION) {
                self.error(
                    "summary.callable_formals_schema_version",
                    format!("{path}.target.formals"),
                    format!(
                        "callable formals require schema version {PROCEDURE_CALLABLE_FORMALS_MIN_SCHEMA_VERSION}"
                    ),
                );
            }
            // A complete summary claims every effect is declared, which it cannot
            // do for a callback whose invocation no role names (#21592).
            if summary.completeness == Completeness::Complete
                && has_uncovered_callable_formal(
                    &summary.target.formals,
                    &summary.concurrency_effects,
                )
            {
                self.error(
                    "summary.uncovered_callable_formal",
                    format!("{path}.target.formals"),
                    "complete summary has a callable formal without a declared callable role",
                );
            }
        }
        if !summary.target.formals.is_empty() {
            if self.predates_schema(PROCEDURE_FORMALS_MIN_SCHEMA_VERSION) {
                self.error(
                    "summary.formals_schema_version",
                    format!("{path}.target.formals"),
                    format!(
                        "structured procedure formals require schema version {PROCEDURE_FORMALS_MIN_SCHEMA_VERSION}"
                    ),
                );
            }
            if summary.target.variadic
                && self.predates_schema(PROCEDURE_VARIADIC_FORMALS_MIN_SCHEMA_VERSION)
            {
                self.error(
                    "summary.formals_variadic_target",
                    format!("{path}.target.formals"),
                    format!(
                        "structured variadic procedure formals require schema version {PROCEDURE_VARIADIC_FORMALS_MIN_SCHEMA_VERSION}"
                    ),
                );
            }
            if summary.target.formals.len() != summary.target.parameter_count as usize {
                self.error(
                    "summary.formals_count_mismatch",
                    format!("{path}.target.formals"),
                    format!(
                        "expected {} structured formals, found {}",
                        summary.target.parameter_count,
                        summary.target.formals.len()
                    ),
                );
            }
            let mut names = HashSet::new();
            let variadic_formals = summary
                .target
                .formals
                .iter()
                .enumerate()
                .filter_map(|(index, formal)| formal.variadic_kind.map(|kind| (index, kind)))
                .collect::<Vec<_>>();
            if !variadic_formals.is_empty()
                && self.predates_schema(PROCEDURE_VARIADIC_FORMALS_MIN_SCHEMA_VERSION)
            {
                self.error(
                    "summary.variadic_formals_schema_version",
                    format!("{path}.target.formals"),
                    format!(
                        "variadic formal kinds require schema version {PROCEDURE_VARIADIC_FORMALS_MIN_SCHEMA_VERSION}"
                    ),
                );
            }
            if self.schema_version >= PROCEDURE_VARIADIC_FORMALS_MIN_SCHEMA_VERSION {
                let target_variadic_formal_is_exact =
                    summary.target.variadic == !variadic_formals.is_empty();
                if !target_variadic_formal_is_exact {
                    self.error(
                        "summary.formals_variadic_target_mismatch",
                        format!("{path}.target.formals"),
                        "a structured variadic target must declare at least one variadic formal, and a fixed target must declare none",
                    );
                }
                let positional_variadics = variadic_formals
                    .iter()
                    .filter_map(|(index, kind)| kind.accepts_positional().then_some(*index))
                    .collect::<Vec<_>>();
                let keyword_variadics = variadic_formals
                    .iter()
                    .filter_map(|(index, kind)| kind.accepts_named().then_some(*index))
                    .collect::<Vec<_>>();
                if positional_variadics.len() > 1 || keyword_variadics.len() > 1 {
                    self.error(
                        "summary.variadic_formal_domain_conflict",
                        format!("{path}.target.formals"),
                        "a structured signature may declare at most one rest formal per argument domain",
                    );
                }
                if let Some(index) = keyword_variadics.first()
                    && *index + 1 != summary.target.formals.len()
                {
                    self.error(
                        "summary.variadic_formal_not_final",
                        format!("{path}.target.formals[{index}]"),
                        "the keyword-rest formal must be final",
                    );
                }
                if let Some(index) = positional_variadics.first()
                    && summary.target.formals[*index + 1..]
                        .iter()
                        .any(|formal| formal.passing_mode.accepts_positional())
                {
                    self.error(
                        "summary.variadic_formal_order",
                        format!("{path}.target.formals[{index}]"),
                        "a positional-rest formal may be followed only by named-only fixed formals or keyword-rest",
                    );
                }
                for (index, kind) in &variadic_formals {
                    let formal = &summary.target.formals[*index];
                    let expected_mode = match kind {
                        AuthoredProcedureFormalVariadicKind::Positional => {
                            AuthoredProcedureFormalPassingMode::PositionalOnly
                        }
                        AuthoredProcedureFormalVariadicKind::Keyword => {
                            AuthoredProcedureFormalPassingMode::NamedOnly
                        }
                        AuthoredProcedureFormalVariadicKind::Both => {
                            AuthoredProcedureFormalPassingMode::PositionalOrNamed
                        }
                    };
                    if formal.passing_mode != expected_mode {
                        self.error(
                            "summary.variadic_formal_passing_mode",
                            format!("{path}.target.formals[{index}].passing_mode"),
                            "the formal passing mode must match its positional, keyword, or both-domain variadic kind",
                        );
                    }
                }
            }
            for (index, formal) in summary.target.formals.iter().enumerate() {
                let formal_path = format!("{path}.target.formals[{index}]");
                self.text(&format!("{formal_path}.name"), &formal.name);
                if !names.insert(formal.name.as_str()) {
                    self.error(
                        "summary.duplicate_formal_name",
                        format!("{formal_path}.name"),
                        format!("formal name {:?} is already declared", formal.name),
                    );
                }
            }
        }
        let target = (summary.target.path.clone(), summary.target.symbol.clone());
        if let Some(first_path) = self.procedure_targets.insert(target, path.to_owned()) {
            self.error(
                "summary.duplicate_target",
                format!("{path}.target"),
                format!("procedure target was already declared at {first_path}.target"),
            );
        }
        if matches!(summary.completeness, Completeness::Complete)
            && !matches!(self.pack_completeness, Completeness::Complete)
        {
            self.error(
                "summary.completeness_exceeds_pack",
                format!("{path}.completeness"),
                "a complete procedure summary requires a complete pack envelope",
            );
        }

        if summary.no_concurrency_effects
            && self.predates_schema(NO_CONCURRENCY_EFFECTS_MIN_SCHEMA_VERSION)
        {
            self.error(
                "summary.no_concurrency_effects_schema_version",
                format!("{path}.no_concurrency_effects"),
                format!(
                    "no_concurrency_effects requires schema version {NO_CONCURRENCY_EFFECTS_MIN_SCHEMA_VERSION}"
                ),
            );
        }

        // #2371: `covers_overrides` is an author's claim that every
        // implementation of this member outside the workspace conforms to the
        // summary. A partial summary does not describe even its own target, so
        // it cannot describe every implementation of it, and a receiverless
        // target has no overrides to claim in the first place -- there is
        // exactly one callable it could ever name.
        if summary.covers_overrides {
            if !matches!(summary.completeness, Completeness::Complete) {
                self.error(
                    "summary.covers_overrides_on_partial_summary",
                    format!("{path}.covers_overrides"),
                    "covers_overrides requires completeness: complete",
                );
            }
            if !super::model::target_needs_override_claim(summary.target.has_receiver, false) {
                self.error(
                    "summary.covers_overrides_on_receiverless_target",
                    format!("{path}.covers_overrides"),
                    "covers_overrides requires a receiver target: a receiverless callee has no overrides to cover",
                );
            }
        }

        let identity_return = summary.transfers.iter().any(|transfer| {
            transfer.exit_kind == AuthoredSummaryExitKind::Normal
                && matches!(
                    transfer.output,
                    AuthoredSummaryOutput::NormalReturn { path: None }
                )
                && matches!(
                    transfer.value_transfer.as_ref().map(|value| &value.kind),
                    Some(SummaryValueTransferKind::Conversion {
                        preservation: SummaryValuePreservation::Identity,
                    })
                )
        });
        if identity_return
            && summary.effects.iter().any(|effect| {
                matches!(
                    effect,
                    AuthoredSummaryEffect::Allocation {
                        output: AuthoredSummaryOutput::NormalReturn { .. },
                        ..
                    }
                )
            })
        {
            self.error(
                "summary.identity_return_allocation_conflict",
                format!("{path}.effects"),
                "an Identity normal-return transfer cannot also allocate NormalReturn",
            );
        }

        self.ordinary_heap_unchanged(path, summary);
        self.no_concurrency_effects(path, summary);

        let has_channel_close_effect = summary
            .concurrency_effects
            .iter()
            .chain(
                summary
                    .returned_callables
                    .iter()
                    .flat_map(|callable| callable.concurrency_effects.iter()),
            )
            .any(|effect| {
                matches!(
                    effect,
                    AuthoredConcurrencyEffect::ChannelClose { .. }
                        | AuthoredConcurrencyEffect::ChannelCloseAsync { .. }
                        | AuthoredConcurrencyEffect::ChannelClosePropagate { .. }
                )
            });
        if (has_channel_close_effect || !summary.returned_callables.is_empty())
            && self.predates_schema(CHANNEL_CLOSE_EFFECTS_MIN_SCHEMA_VERSION)
        {
            self.error(
                "summary.channel_close_schema_version",
                format!("{path}.concurrency_effects"),
                format!(
                    "channel-close effects and returned-callable models require schema version {CHANNEL_CLOSE_EFFECTS_MIN_SCHEMA_VERSION}"
                ),
            );
        }

        if let Some(normal_result_count) = summary.normal_result_count
            && normal_result_count > MAX_PROCEDURE_SUMMARY_ORDINAL.saturating_add(1)
        {
            self.error(
                "summary.invalid_normal_result_count",
                format!("{path}.normal_result_count"),
                format!(
                    "normal result count exceeds {}",
                    MAX_PROCEDURE_SUMMARY_ORDINAL.saturating_add(1)
                ),
            );
        }

        if summary.locations.len() > MAX_PROCEDURE_SUMMARY_LOCATIONS {
            self.error(
                "limit.summary_locations",
                format!("{path}.locations"),
                format!("summary has more than {MAX_PROCEDURE_SUMMARY_LOCATIONS} locations"),
            );
        }
        if summary.transfers.len() > MAX_PROCEDURE_SUMMARY_TRANSFERS {
            self.error(
                "limit.summary_transfers",
                format!("{path}.transfers"),
                format!("summary has more than {MAX_PROCEDURE_SUMMARY_TRANSFERS} transfers"),
            );
        }
        if summary.effects.len() > MAX_PROCEDURE_SUMMARY_EFFECTS {
            self.error(
                "limit.summary_effects",
                format!("{path}.effects"),
                format!("summary has more than {MAX_PROCEDURE_SUMMARY_EFFECTS} effects"),
            );
        }
        if summary.concurrency_effects.len() > MAX_PROCEDURE_SUMMARY_EFFECTS {
            self.error(
                "limit.summary_concurrency_effects",
                format!("{path}.concurrency_effects"),
                format!(
                    "summary has more than {MAX_PROCEDURE_SUMMARY_EFFECTS} concurrency effects"
                ),
            );
        }
        if summary.returned_callables.len() > MAX_PROCEDURE_SUMMARY_EFFECTS {
            self.error(
                "limit.summary_returned_callables",
                format!("{path}.returned_callables"),
                format!("summary has more than {MAX_PROCEDURE_SUMMARY_EFFECTS} returned callables"),
            );
        }
        let effect_references = summary.effects.iter().fold(0usize, |count, effect| {
            count.saturating_add(match effect {
                AuthoredSummaryEffect::Call { .. } => 1,
                AuthoredSummaryEffect::AmbiguousCall { candidates, .. } => candidates.len(),
                AuthoredSummaryEffect::Allocation { .. }
                | AuthoredSummaryEffect::Escape { .. }
                | AuthoredSummaryEffect::UnknownCall { .. }
                | AuthoredSummaryEffect::UnknownCallBoundary { .. }
                | AuthoredSummaryEffect::Sanitize { .. } => 0,
            })
        });
        if effect_references > MAX_PROCEDURE_SUMMARY_EFFECT_REFERENCES {
            self.error(
                "limit.summary_effect_references",
                format!("{path}.effects"),
                format!(
                    "summary has more than {MAX_PROCEDURE_SUMMARY_EFFECT_REFERENCES} effect references"
                ),
            );
        }
        // A complete empty summary is an explicit negative claim: the author
        // reviewed the procedure's complete transfer scope and found no
        // transfer. A partial empty summary proves nothing and remains invalid.
        //
        // A declared effect (#2437) is metadata about the procedure, not a
        // modeled port, so it deliberately does not satisfy this rule. Result
        // contracts, result-use obligations, conditional-result refinements,
        // and conditional indirect
        // writes do: they are substantive relations among modeled ports even
        // when the summary moves no values.
        if summary.transfers.is_empty()
            && !summary
                .transfer_partitions
                .iter()
                .any(|partition| partition.status == TransferPartitionStatus::Complete)
            && summary.effects.is_empty()
            && summary.concurrency_effects.is_empty()
            && summary.preconditions.is_none()
            && summary.result_contracts.is_empty()
            && summary.result_use_obligations.is_empty()
            && summary.conditional_result_refinements.is_empty()
            && summary.conditional_indirect_writes.is_empty()
            && summary.normal_return_refinements.is_empty()
            && summary.normal_return_type_refinements.is_empty()
            && summary.class_decorator_identity.is_none()
            && !summary.normal_continuation_absent
            && summary.completeness != Completeness::Complete
        {
            self.error(
                "summary.empty",
                path,
                "a partial procedure summary must declare at least one transfer, transfer partition, effect, concurrency effect, operation precondition review, result contract, result-use obligation, conditional-result refinement, conditional indirect write, normal-return refinement, or absent normal continuation",
            );
        }

        if summary.normal_continuation_absent {
            for (index, transfer) in summary.transfers.iter().enumerate() {
                if matches!(transfer.exit_kind, AuthoredSummaryExitKind::Normal) {
                    self.error(
                        "summary.normal_continuation_conflict",
                        format!("{path}.transfers[{index}].exit_kind"),
                        "normal_continuation_absent conflicts with a normal transfer",
                    );
                }
            }
            for (index, effect) in summary.effects.iter().enumerate() {
                if matches!(
                    effect,
                    AuthoredSummaryEffect::Allocation {
                        output: AuthoredSummaryOutput::NormalReturn { .. }
                            | AuthoredSummaryOutput::IndexedNormalReturn { .. },
                        ..
                    } | AuthoredSummaryEffect::Sanitize {
                        output: AuthoredSummaryOutput::NormalReturn { .. }
                            | AuthoredSummaryOutput::IndexedNormalReturn { .. },
                        ..
                    }
                ) {
                    self.error(
                        "summary.normal_continuation_conflict",
                        format!("{path}.effects[{index}].output"),
                        "normal_continuation_absent conflicts with a normal-return effect output",
                    );
                }
            }
            if !summary.result_contracts.is_empty() {
                self.error(
                    "summary.normal_continuation_conflict",
                    format!("{path}.result_contracts"),
                    "normal_continuation_absent conflicts with result contracts on a normal return",
                );
            }
            if !summary.result_use_obligations.is_empty() {
                self.error(
                    "summary.normal_continuation_conflict",
                    format!("{path}.result_use_obligations"),
                    "normal_continuation_absent conflicts with obligations on a normal result",
                );
            }
            if !summary.conditional_result_refinements.is_empty() {
                self.error(
                    "summary.normal_continuation_conflict",
                    format!("{path}.conditional_result_refinements"),
                    "normal_continuation_absent conflicts with conditional-result refinements",
                );
            }
            if !summary.conditional_indirect_writes.is_empty() {
                self.error(
                    "summary.normal_continuation_conflict",
                    format!("{path}.conditional_indirect_writes"),
                    "normal_continuation_absent conflicts with conditional indirect writes",
                );
            }
            if !summary.normal_return_refinements.is_empty() {
                self.error(
                    "summary.normal_continuation_conflict",
                    format!("{path}.normal_return_refinements"),
                    "normal_continuation_absent conflicts with normal-return refinements",
                );
            }
            if !summary.normal_return_type_refinements.is_empty() {
                self.error(
                    "summary.normal_continuation_conflict",
                    format!("{path}.normal_return_type_refinements"),
                    "normal_continuation_absent conflicts with normal-return type refinements",
                );
            }
            if summary.class_decorator_identity.is_some() {
                self.error(
                    "summary.normal_continuation_conflict",
                    format!("{path}.class_decorator_identity"),
                    "normal_continuation_absent conflicts with a class decorator identity claim",
                );
            }
        }

        self.declared_effects(path, &summary.declared_effects);
        self.lifecycle_coverage(path, summary);
        self.operation_preconditions(path, &summary.preconditions, &summary.target);
        if summary.normal_result_count.is_none()
            && (!summary.result_contracts.is_empty()
                || !summary.result_use_obligations.is_empty()
                || !summary.conditional_result_refinements.is_empty()
                || !summary.conditional_indirect_writes.is_empty()
                || !summary.returned_callables.is_empty())
        {
            self.error(
                "summary.result_count_required",
                format!("{path}.normal_result_count"),
                "normal_result_count is required when result contracts, result-use obligations, conditional-result refinements, conditional indirect writes, or returned-callable models are non-empty",
            );
        }
        self.result_contracts(path, summary.normal_result_count, &summary.result_contracts);
        self.result_use_obligations(path, summary);
        self.conditional_result_refinements(
            path,
            &summary.target,
            summary.normal_result_count,
            &summary.conditional_result_refinements,
        );
        self.conditional_indirect_writes(
            path,
            &summary.target,
            summary.normal_result_count,
            &summary.conditional_indirect_writes,
        );
        self.normal_return_refinements(path, &summary.target, &summary.normal_return_refinements);
        self.normal_return_type_refinements(
            path,
            &summary.target,
            &summary.normal_return_type_refinements,
        );
        self.class_decorator_identity(
            path,
            &summary.target,
            summary.completeness,
            summary.covers_overrides,
            summary.class_decorator_identity.as_ref(),
        );

        let mut locations = HashMap::new();
        for (index, location) in summary.locations.iter().enumerate() {
            let location_path = format!("{path}.locations[{index}]");
            self.stable_component(&format!("{location_path}.id"), &location.id);
            if let Some((_, first_path)) = locations.insert(
                location.id.as_str(),
                (location.location_kind, location_path.clone()),
            ) {
                self.error(
                    "summary.duplicate_location",
                    format!("{location_path}.id"),
                    format!(
                        "location `{}` was already declared at {first_path}.id",
                        location.id
                    ),
                );
            }
        }

        let mut partition_scopes = HashSet::new();
        for (index, partition) in summary.transfer_partitions.iter().enumerate() {
            let partition_path = format!("{path}.transfer_partitions[{index}]");
            if !partition_scopes.insert((partition.source.clone(), partition.normal_result)) {
                self.error(
                    "summary.duplicate_transfer_partition",
                    partition_path.clone(),
                    "duplicate source/result transfer partition",
                );
            }
            if summary
                .normal_result_count
                .is_none_or(|count| partition.normal_result >= count)
            {
                self.error(
                    "summary.transfer_partition_result",
                    format!("{partition_path}.normal_result"),
                    "partition must name a declared normal-result port",
                );
            }
            match &partition.source {
                TransferPartitionSource::AllInputs => {}
                TransferPartitionSource::InputReceiver if !summary.target.has_receiver => {
                    self.error(
                        "summary.transfer_partition_receiver",
                        format!("{partition_path}.source"),
                        "partition names an absent input receiver",
                    );
                }
                TransferPartitionSource::InputParameter { ordinal }
                    if *ordinal >= summary.target.parameter_count =>
                {
                    self.error(
                        "summary.transfer_partition_parameter",
                        format!("{partition_path}.source"),
                        "partition names an absent input parameter",
                    );
                }
                TransferPartitionSource::InputParameter { ordinal }
                    if Self::target_ordinal_is_variadic_rest(&summary.target, *ordinal) =>
                {
                    self.error(
                        "summary.unsupported_variadic_tail_reference",
                        format!("{partition_path}.source"),
                        "semantic claims cannot yet reference a variadic tail formal",
                    );
                }
                TransferPartitionSource::InputCapture { symbol }
                    if !locations
                        .get(symbol.as_str())
                        .is_some_and(|(kind, _)| *kind == AuthoredSummaryLocationKind::Capture) =>
                {
                    self.error(
                        "summary.transfer_partition_capture",
                        format!("{partition_path}.source"),
                        "partition names an undeclared input capture",
                    );
                }
                _ => {}
            }
            if partition.status == TransferPartitionStatus::Complete
                && !partition.limitations.is_empty()
            {
                self.error(
                    "summary.transfer_partition_complete_with_limitation",
                    format!("{partition_path}.limitations"),
                    "complete partition cannot carry limitations",
                );
            }
            if partition.status == TransferPartitionStatus::Partial
                && partition.limitations.is_empty()
            {
                self.error(
                    "summary.transfer_partition_partial_without_limitation",
                    format!("{partition_path}.limitations"),
                    "partial partition requires a typed limitation",
                );
            }
            for (limitation_index, limitation) in partition.limitations.iter().enumerate() {
                self.text(
                    &format!("{partition_path}.limitations[{limitation_index}].kind"),
                    &limitation.kind,
                );
            }
            for (provenance_index, provenance) in partition.provenance.iter().enumerate() {
                self.text(
                    &format!("{partition_path}.provenance[{provenance_index}]"),
                    provenance,
                );
            }
        }

        self.concurrency_effects(
            path,
            &summary.concurrency_effects,
            &summary.target,
            &locations,
            summary.normal_result_count,
        );
        self.returned_callables(path, summary, &locations);

        for (index, transfer) in summary.transfers.iter().enumerate() {
            let transfer_path = format!("{path}.transfers[{index}]");
            self.summary_transfer_input(
                &format!("{transfer_path}.input"),
                &transfer.input,
                &summary.target,
            );
            self.summary_transfer_output(
                &format!("{transfer_path}.output"),
                &transfer.output,
                &locations,
                &summary.target,
                summary.normal_result_count,
            );
            if matches!(
                (&transfer.exit_kind, &transfer.output),
                (
                    AuthoredSummaryExitKind::Normal,
                    AuthoredSummaryOutput::ExceptionalReturn { .. }
                ) | (
                    AuthoredSummaryExitKind::Exceptional,
                    AuthoredSummaryOutput::NormalReturn { .. }
                        | AuthoredSummaryOutput::IndexedNormalReturn { .. }
                )
            ) {
                self.error(
                    "summary.incompatible_exit_port",
                    &transfer_path,
                    "normal exits cannot use exceptional_return and exceptional exits cannot use normal_return",
                );
            }
            if let Some(value_transfer) = &transfer.value_transfer {
                self.summary_value_transfer(
                    &format!("{transfer_path}.value_transfer"),
                    value_transfer,
                );
            }
        }
        for (index, effect) in summary.effects.iter().enumerate() {
            self.summary_effect(
                &format!("{path}.effects[{index}]"),
                effect,
                &locations,
                &summary.target,
                &summary.transfers,
                summary.normal_result_count,
            );
        }
    }

    fn summary_projection_path(&mut self, path: &str, steps: &SummaryEndpointPath) {
        use brokk_bifrost_semantic_api::analyzer::semantic::PatternProjectionStep;
        if self.predates_schema(SUMMARY_ENDPOINT_PROJECTION_MIN_SCHEMA_VERSION) {
            self.error(
                "summary.endpoint_projection_schema_version",
                format!("{path}.path"),
                "summary endpoint projections require schema version 35",
            );
        }
        if steps.is_empty() || steps.len() > 16 {
            self.error("summary.invalid_endpoint_projection", format!("{path}.path"), "a projection path must contain between 1 and 16 steps; omit it for the whole value");
        }
        for (index, step) in steps.iter().enumerate() {
            let step_path = format!("{path}.path[{index}]");
            match step {
                PatternProjectionStep::Variant { declaration } => {
                    self.stable_reference(&format!("{step_path}.variant.declaration"), declaration)
                }
                PatternProjectionStep::Named(name) => {
                    self.language_identifier(&format!("{step_path}.named"), name)
                }
                PatternProjectionStep::Element => {
                    if self.predates_schema(SUMMARY_ELEMENT_PROJECTION_MIN_SCHEMA_VERSION) {
                        self.error(
                            "summary.element_projection_schema_version",
                            step_path,
                            "element endpoint projections require schema version 37",
                        );
                    }
                }
                PatternProjectionStep::Tuple(_) => {}
            }
        }
    }

    fn summary_input(
        &mut self,
        path: &str,
        input: &AuthoredSummaryInput,
        target: &AuthoredProcedureTarget,
    ) {
        if input.path().is_some() {
            self.error(
                "summary.endpoint_projection_outside_transfer",
                format!("{path}.path"),
                "component paths are supported only on transfer endpoints",
            );
        }
        self.summary_transfer_input(path, input, target);
    }

    fn target_ordinal_is_variadic_rest(target: &AuthoredProcedureTarget, ordinal: u32) -> bool {
        if !target.formals.is_empty() {
            target
                .formals
                .get(ordinal as usize)
                .is_some_and(|formal| formal.variadic_kind.is_some())
        } else {
            target.variadic && target.parameter_count.checked_sub(1) == Some(ordinal)
        }
    }

    fn summary_transfer_input(
        &mut self,
        path: &str,
        input: &AuthoredSummaryInput,
        target: &AuthoredProcedureTarget,
    ) {
        if let Some(component_path) = input.path() {
            self.summary_projection_path(path, component_path);
        }
        match input {
            AuthoredSummaryInput::Receiver { .. } if !target.has_receiver => self.error(
                "summary.receiver_unavailable",
                path,
                "procedure target does not declare a receiver",
            ),
            AuthoredSummaryInput::Parameter { ordinal, .. }
                if *ordinal > MAX_PROCEDURE_SUMMARY_ORDINAL
                    || *ordinal >= target.parameter_count =>
            {
                self.error(
                    "summary.invalid_ordinal",
                    format!("{path}.ordinal"),
                    format!(
                        "parameter ordinal must be below declared count {} and at most {MAX_PROCEDURE_SUMMARY_ORDINAL}",
                        target.parameter_count
                    ),
                );
            }
            AuthoredSummaryInput::Parameter { ordinal, .. }
                if Self::target_ordinal_is_variadic_rest(target, *ordinal) =>
            {
                self.error(
                    "summary.unsupported_variadic_tail_reference",
                    format!("{path}.ordinal"),
                    "semantic claims cannot yet reference a variadic tail formal",
                );
            }
            AuthoredSummaryInput::Receiver { .. } | AuthoredSummaryInput::Parameter { .. } => {}
        }
    }

    fn concurrency_effects(
        &mut self,
        path: &str,
        effects: &[AuthoredConcurrencyEffect],
        target: &AuthoredProcedureTarget,
        locations: &HashMap<&str, (AuthoredSummaryLocationKind, String)>,
        normal_result_count: Option<u32>,
    ) {
        let mut seen = HashMap::new();
        let mut task_joins = HashSet::new();
        let mut wait_group_waits = HashSet::new();
        for (index, effect) in effects.iter().enumerate() {
            let effect_path = format!("{path}.concurrency_effects[{index}]");
            if let Some(first_index) = seen.insert(effect, index) {
                self.error(
                    "summary.duplicate_concurrency_effect",
                    effect_path.clone(),
                    format!(
                        "concurrency effect duplicates {path}.concurrency_effects[{first_index}]"
                    ),
                );
            }
            match effect {
                AuthoredConcurrencyEffect::Unsupported { protocol } => {
                    if protocol.trim().is_empty() {
                        self.error(
                            "summary.invalid_unsupported_concurrency_protocol",
                            format!("{effect_path}.protocol"),
                            "an unsupported concurrency protocol name must be non-empty",
                        );
                    }
                }
                AuthoredConcurrencyEffect::TaskSpawn {
                    callable,
                    group,
                    timer,
                    ..
                } => {
                    self.summary_input(&format!("{effect_path}.callable"), callable, target);
                    if !matches!(callable, AuthoredSummaryInput::Parameter { .. }) {
                        self.error(
                            "summary.invalid_task_callable",
                            format!("{effect_path}.callable"),
                            "a spawned callable must be a parameter port",
                        );
                    }
                    if let Some(group) = group {
                        self.summary_input(&format!("{effect_path}.group"), group, target);
                        if group == callable {
                            self.error(
                                "summary.conflicting_concurrency_effect",
                                effect_path.clone(),
                                "task callable and task group must be distinct ports",
                            );
                        }
                    }
                    if let Some(timer) = timer {
                        self.summary_output(
                            &format!("{effect_path}.timer"),
                            timer,
                            locations,
                            target,
                            normal_result_count,
                        );
                        // Only the construction call's own result can carry
                        // the timer identity a later stop or reset binds
                        // against: a stored, captured, or escaped timer has no
                        // call result to bind at the spawn site.
                        if !matches!(
                            timer,
                            AuthoredSummaryOutput::NormalReturn { .. }
                                | AuthoredSummaryOutput::IndexedNormalReturn { .. }
                        ) {
                            self.error(
                                "summary.invalid_timer_output",
                                format!("{effect_path}.timer"),
                                "a spawn timer must name a normal-return port",
                            );
                        }
                    }
                }
                AuthoredConcurrencyEffect::TaskJoin { group } => {
                    self.summary_input(&format!("{effect_path}.group"), group, target);
                    task_joins.insert(group);
                }
                AuthoredConcurrencyEffect::OnceDo { once, callable } => {
                    self.summary_input(&format!("{effect_path}.once"), once, target);
                    self.summary_input(&format!("{effect_path}.callable"), callable, target);
                    if !matches!(callable, AuthoredSummaryInput::Parameter { .. }) {
                        self.error(
                            "summary.invalid_once_callable",
                            format!("{effect_path}.callable"),
                            "a Once callable must be a parameter port",
                        );
                    }
                    if once == callable {
                        self.error(
                            "summary.conflicting_concurrency_effect",
                            &effect_path,
                            "Once object and Once callable must be distinct ports",
                        );
                    }
                }
                AuthoredConcurrencyEffect::LockAcquire { lock, .. }
                | AuthoredConcurrencyEffect::LockRelease { lock, .. } => {
                    self.summary_input(&format!("{effect_path}.lock"), lock, target);
                }
                AuthoredConcurrencyEffect::WaitGroupAdd { group, delta } => {
                    self.summary_input(&format!("{effect_path}.group"), group, target);
                    self.summary_input(&format!("{effect_path}.delta"), delta, target);
                    if group == delta {
                        self.error(
                            "summary.conflicting_concurrency_effect",
                            effect_path,
                            "wait-group receiver and delta must be distinct ports",
                        );
                    }
                }
                AuthoredConcurrencyEffect::WaitGroupDone { group } => {
                    self.summary_input(&format!("{effect_path}.group"), group, target);
                }
                AuthoredConcurrencyEffect::WaitGroupWait { group } => {
                    self.summary_input(&format!("{effect_path}.group"), group, target);
                    wait_group_waits.insert(group);
                }
                AuthoredConcurrencyEffect::Atomic { location, .. } => {
                    self.summary_input(&format!("{effect_path}.location"), location, target);
                }
                AuthoredConcurrencyEffect::CondBind { condition, lock } => {
                    self.summary_input(&format!("{effect_path}.lock"), lock, target);
                    self.summary_output(
                        &format!("{effect_path}.condition"),
                        condition,
                        locations,
                        target,
                        normal_result_count,
                    );
                    // Only a returned object can carry the association to the
                    // caller's value: a stored, captured, or escaped condition
                    // has no call result to bind at the construction site.
                    if !matches!(
                        condition,
                        AuthoredSummaryOutput::NormalReturn { .. }
                            | AuthoredSummaryOutput::IndexedNormalReturn { .. }
                    ) {
                        self.error(
                            "summary.invalid_condition_output",
                            format!("{effect_path}.condition"),
                            "a condition association must name a normal-return port",
                        );
                    }
                }
                AuthoredConcurrencyEffect::CondWait { condition } => {
                    self.summary_input(&format!("{effect_path}.condition"), condition, target);
                }
                AuthoredConcurrencyEffect::CondNotify { condition, .. } => {
                    self.summary_input(&format!("{effect_path}.condition"), condition, target);
                }
                AuthoredConcurrencyEffect::SyncMap { map, key, .. } => {
                    self.summary_input(&format!("{effect_path}.map"), map, target);
                    if let Some(key) = key {
                        self.summary_input(&format!("{effect_path}.key"), key, target);
                    }
                }
                AuthoredConcurrencyEffect::TimerStop { timer } => {
                    self.summary_input(&format!("{effect_path}.timer"), timer, target);
                }
                AuthoredConcurrencyEffect::TimerReset { timer } => {
                    self.summary_input(&format!("{effect_path}.timer"), timer, target);
                }
                AuthoredConcurrencyEffect::ChannelClose { channel, fresh }
                | AuthoredConcurrencyEffect::ChannelCloseAsync { channel, fresh } => {
                    self.summary_port(
                        &format!("{effect_path}.channel"),
                        channel,
                        locations,
                        target,
                        normal_result_count,
                    );
                    if *fresh && !matches!(channel, AuthoredSummaryPort::Output { .. }) {
                        self.error(
                            "summary.fresh_channel_requires_output",
                            format!("{effect_path}.channel"),
                            "a fresh channel identity must name a normal result port",
                        );
                    }
                }
                AuthoredConcurrencyEffect::ChannelClosePropagate {
                    source,
                    target: output,
                    target_fresh,
                } => {
                    self.summary_port(
                        &format!("{effect_path}.source"),
                        source,
                        locations,
                        target,
                        normal_result_count,
                    );
                    self.summary_port(
                        &format!("{effect_path}.target"),
                        output,
                        locations,
                        target,
                        normal_result_count,
                    );
                    if source == output {
                        self.error(
                            "summary.conflicting_concurrency_effect",
                            &effect_path,
                            "channel-close propagation source and target must be distinct ports",
                        );
                    }
                    if *target_fresh && !matches!(output, AuthoredSummaryPort::Output { .. }) {
                        self.error(
                            "summary.fresh_channel_requires_output",
                            format!("{effect_path}.target"),
                            "a fresh propagated channel identity must name a normal result port",
                        );
                    }
                }
                AuthoredConcurrencyEffect::SubtestRun { callable, group } => {
                    self.summary_input(&format!("{effect_path}.callable"), callable, target);
                    self.summary_input(&format!("{effect_path}.group"), group, target);
                    if !matches!(callable, AuthoredSummaryInput::Parameter { .. }) {
                        self.error(
                            "summary.invalid_subtest_callable",
                            format!("{effect_path}.callable"),
                            "a subtest callback must be a parameter port",
                        );
                    }
                    if group == callable {
                        self.error(
                            "summary.conflicting_concurrency_effect",
                            effect_path,
                            "subtest callback and parent test node must be distinct ports",
                        );
                    }
                }
                AuthoredConcurrencyEffect::SubtestParallel { receiver } => {
                    self.summary_input(&format!("{effect_path}.receiver"), receiver, target);
                }
                AuthoredConcurrencyEffect::SubtestCleanup { callable, group } => {
                    self.summary_input(&format!("{effect_path}.callable"), callable, target);
                    self.summary_input(&format!("{effect_path}.group"), group, target);
                    if !matches!(callable, AuthoredSummaryInput::Parameter { .. }) {
                        self.error(
                            "summary.invalid_subtest_callable",
                            format!("{effect_path}.callable"),
                            "a cleanup callback must be a parameter port",
                        );
                    }
                    if group == callable {
                        self.error(
                            "summary.conflicting_concurrency_effect",
                            effect_path,
                            "cleanup callback and test node must be distinct ports",
                        );
                    }
                }
            }
        }
        for group in task_joins.intersection(&wait_group_waits) {
            self.error(
                "summary.conflicting_concurrency_effect",
                format!("{path}.concurrency_effects"),
                format!("task_join and wait_group_wait make duplicate join claims for {group:?}"),
            );
        }
    }

    fn summary_port(
        &mut self,
        path: &str,
        port: &AuthoredSummaryPort,
        locations: &HashMap<&str, (AuthoredSummaryLocationKind, String)>,
        target: &AuthoredProcedureTarget,
        normal_result_count: Option<u32>,
    ) {
        match port {
            AuthoredSummaryPort::Input { input } => {
                self.summary_input(&format!("{path}.input"), input, target)
            }
            AuthoredSummaryPort::Output { output } => {
                self.summary_output(
                    &format!("{path}.output"),
                    output,
                    locations,
                    target,
                    normal_result_count,
                );
                if !matches!(
                    output,
                    AuthoredSummaryOutput::NormalReturn { .. }
                        | AuthoredSummaryOutput::IndexedNormalReturn { .. }
                ) {
                    self.error(
                        "summary.invalid_channel_port",
                        path,
                        "a channel identity output must name a normal result port",
                    );
                }
            }
        }
    }

    fn returned_callables(
        &mut self,
        path: &str,
        summary: &AuthoredProcedureSummary,
        locations: &HashMap<&str, (AuthoredSummaryLocationKind, String)>,
    ) {
        let mut seen = HashSet::new();
        for (index, callable) in summary.returned_callables.iter().enumerate() {
            let callable_path = format!("{path}.returned_callables[{index}]");
            if !seen.insert(callable.result_ordinal) {
                self.error(
                    "summary.duplicate_returned_callable",
                    format!("{callable_path}.result_ordinal"),
                    format!(
                        "result ordinal {} is declared callable more than once",
                        callable.result_ordinal
                    ),
                );
            }
            match summary.normal_result_count {
                Some(count) if callable.result_ordinal < count => {}
                Some(count) => self.error(
                    "summary.invalid_returned_callable_ordinal",
                    format!("{callable_path}.result_ordinal"),
                    format!(
                        "result ordinal {} is outside normal_result_count {count}",
                        callable.result_ordinal
                    ),
                ),
                None => self.error(
                    "summary.returned_callable_result_count_required",
                    format!("{path}.normal_result_count"),
                    "normal_result_count is required for a returned-callable model",
                ),
            }
            if summary.completeness != Completeness::Complete {
                self.error(
                    "summary.returned_callable_on_partial_summary",
                    callable_path.clone(),
                    "a returned-callable model requires completeness: complete",
                );
            }
            if callable.concurrency_effects.is_empty() {
                self.error(
                    "summary.returned_callable_without_effect",
                    format!("{callable_path}.concurrency_effects"),
                    "a returned-callable model must declare at least one concurrency effect",
                );
            }
            if callable.at_most_once
                && callable
                    .concurrency_effects
                    .iter()
                    .any(|effect| !matches!(effect, AuthoredConcurrencyEffect::ChannelClose { .. }))
            {
                self.error(
                    "summary.unsupported_once_returned_callable_effect",
                    format!("{callable_path}.concurrency_effects"),
                    "at-most-once returned-callable effects currently support synchronous channel close",
                );
            }
            for (effect_index, effect) in callable.concurrency_effects.iter().enumerate() {
                if !matches!(
                    effect,
                    AuthoredConcurrencyEffect::ChannelClose { .. }
                        | AuthoredConcurrencyEffect::ChannelCloseAsync { .. }
                ) {
                    self.error(
                        "summary.unsupported_returned_callable_effect",
                        format!("{callable_path}.concurrency_effects[{effect_index}]"),
                        "returned-callable models currently support channel-close effects",
                    );
                }
                let channel = match effect {
                    AuthoredConcurrencyEffect::ChannelClose { channel, .. }
                    | AuthoredConcurrencyEffect::ChannelCloseAsync { channel, .. } => channel,
                    _ => continue,
                };
                let target_ordinal = match channel {
                    AuthoredSummaryPort::Output {
                        output: AuthoredSummaryOutput::NormalReturn { .. },
                    } => Some(0),
                    AuthoredSummaryPort::Output {
                        output:
                            AuthoredSummaryOutput::IndexedNormalReturn {
                                ordinal,
                                path: None,
                            },
                    } => Some(*ordinal),
                    _ => None,
                };
                if target_ordinal.is_none_or(|ordinal| ordinal == callable.result_ordinal) {
                    self.error(
                        "summary.invalid_returned_callable_effect_target",
                        format!("{callable_path}.concurrency_effects[{effect_index}].channel"),
                        "a returned callable must affect another normal result identity",
                    );
                }
            }
            self.concurrency_effects(
                &callable_path,
                &callable.concurrency_effects,
                &summary.target,
                locations,
                summary.normal_result_count,
            );
        }
    }

    fn ordinary_heap_unchanged(&mut self, path: &str, summary: &AuthoredProcedureSummary) {
        if !summary.ordinary_heap_unchanged {
            return;
        }
        if summary.completeness != Completeness::Complete {
            self.error(
                "summary.ordinary_heap_unchanged_on_partial_summary",
                format!("{path}.ordinary_heap_unchanged"),
                "ordinary_heap_unchanged requires completeness: complete",
            );
        }
        for (index, effect) in summary.effects.iter().enumerate() {
            let conflict = match effect {
                AuthoredSummaryEffect::Allocation {
                    output:
                        AuthoredSummaryOutput::Capture { .. }
                        | AuthoredSummaryOutput::Receiver { .. }
                        | AuthoredSummaryOutput::Heap { .. },
                    ..
                } => Some("an allocation into ordinary storage is not unchanged"),
                AuthoredSummaryEffect::Allocation { .. } => None,
                AuthoredSummaryEffect::Call { .. } => {
                    Some("a transitive call requires its own heap-preservation certification")
                }
                AuthoredSummaryEffect::Escape { .. } => {
                    Some("an escape contradicts ordinary_heap_unchanged")
                }
                AuthoredSummaryEffect::UnknownCall { .. }
                | AuthoredSummaryEffect::UnknownCallBoundary { .. }
                | AuthoredSummaryEffect::AmbiguousCall { .. } => {
                    Some("unknown or ambiguous behavior contradicts ordinary_heap_unchanged")
                }
                AuthoredSummaryEffect::Sanitize { .. } => None,
            };
            if let Some(conflict) = conflict {
                self.error(
                    "summary.ordinary_heap_unchanged_conflict",
                    format!("{path}.effects[{index}]"),
                    conflict,
                );
            }
        }
        if !summary.conditional_indirect_writes.is_empty() {
            self.error(
                "summary.ordinary_heap_unchanged_conflict",
                format!("{path}.conditional_indirect_writes"),
                "conditional indirect writes contradict ordinary_heap_unchanged",
            );
        }
        for (index, transfer) in summary.transfers.iter().enumerate() {
            if matches!(
                &transfer.output,
                AuthoredSummaryOutput::Capture { .. }
                    | AuthoredSummaryOutput::Receiver { .. }
                    | AuthoredSummaryOutput::Heap { .. }
            ) {
                self.error(
                    "summary.ordinary_heap_unchanged_conflict",
                    format!("{path}.transfers[{index}].output"),
                    "a transfer into ordinary storage contradicts ordinary_heap_unchanged",
                );
            }
        }
        for (index, effect) in summary.concurrency_effects.iter().enumerate() {
            let conflict = match effect {
                AuthoredConcurrencyEffect::Atomic {
                    operation:
                        AuthoredAtomicOperation::Store | AuthoredAtomicOperation::ReadModifyWrite,
                    ..
                } => Some("an atomic memory mutation contradicts ordinary_heap_unchanged"),
                AuthoredConcurrencyEffect::TaskSpawn { .. } => {
                    Some("a spawned callback contradicts ordinary_heap_unchanged")
                }
                AuthoredConcurrencyEffect::SubtestRun { .. } => {
                    Some("a spawned subtest callback contradicts ordinary_heap_unchanged")
                }
                AuthoredConcurrencyEffect::SubtestCleanup { .. } => {
                    Some("a spawned cleanup callback contradicts ordinary_heap_unchanged")
                }
                AuthoredConcurrencyEffect::OnceDo { .. } => {
                    Some("a conditional Once callback contradicts ordinary_heap_unchanged")
                }
                AuthoredConcurrencyEffect::Unsupported { .. } => {
                    Some("an unsupported concurrency protocol cannot certify heap preservation")
                }
                _ => None,
            };
            if let Some(conflict) = conflict {
                self.error(
                    "summary.ordinary_heap_unchanged_conflict",
                    format!("{path}.concurrency_effects[{index}]"),
                    conflict,
                );
            }
        }
    }

    fn no_concurrency_effects(&mut self, path: &str, summary: &AuthoredProcedureSummary) {
        if !summary.no_concurrency_effects {
            return;
        }
        if summary.completeness != Completeness::Complete {
            self.error(
                "summary.no_concurrency_effects_on_partial_summary",
                format!("{path}.no_concurrency_effects"),
                "no_concurrency_effects requires completeness: complete",
            );
        }
        if !summary.concurrency_effects.is_empty() || !summary.returned_callables.is_empty() {
            self.error(
                "summary.no_concurrency_effects_conflict",
                format!("{path}.concurrency_effects"),
                "no_concurrency_effects conflicts with declared concurrency effects or returned callables",
            );
        }
    }

    fn summary_output(
        &mut self,
        path: &str,
        output: &AuthoredSummaryOutput,
        locations: &HashMap<&str, (AuthoredSummaryLocationKind, String)>,
        target: &AuthoredProcedureTarget,
        normal_result_count: Option<u32>,
    ) {
        if output.path().is_some() {
            self.error(
                "summary.endpoint_projection_outside_transfer",
                format!("{path}.path"),
                "component paths are supported only on transfer endpoints",
            );
        }
        self.summary_transfer_output(path, output, locations, target, normal_result_count);
    }

    fn summary_transfer_output(
        &mut self,
        path: &str,
        output: &AuthoredSummaryOutput,
        locations: &HashMap<&str, (AuthoredSummaryLocationKind, String)>,
        target: &AuthoredProcedureTarget,
        normal_result_count: Option<u32>,
    ) {
        if let Some(component_path) = output.path() {
            self.summary_projection_path(path, component_path);
        }
        let (location, expected_kind) = match output {
            AuthoredSummaryOutput::Capture { location, .. } => {
                (Some(location), Some(AuthoredSummaryLocationKind::Capture))
            }
            AuthoredSummaryOutput::Heap { location, .. } => {
                (Some(location), Some(AuthoredSummaryLocationKind::Heap))
            }
            AuthoredSummaryOutput::Receiver { .. } if !target.has_receiver => {
                self.error(
                    "summary.receiver_unavailable",
                    path,
                    "procedure target does not declare a receiver",
                );
                (None, None)
            }
            AuthoredSummaryOutput::IndexedNormalReturn { ordinal, .. } => {
                if normal_result_count.is_none() {
                    self.error(
                        "summary.result_count_required",
                        path,
                        "normal_result_count is required for an indexed normal return",
                    );
                } else if let Some(count) = normal_result_count
                    && *ordinal >= count
                {
                    self.error(
                        "summary.result_ordinal_out_of_range",
                        format!("{path}.ordinal"),
                        format!("result ordinal {ordinal} is outside normal_result_count {count}"),
                    );
                }
                (None, None)
            }
            AuthoredSummaryOutput::NormalReturn { .. }
            | AuthoredSummaryOutput::Receiver { .. }
            | AuthoredSummaryOutput::ExceptionalReturn { .. } => (None, None),
        };
        let Some(location) = location else {
            return;
        };
        self.stable_reference(&format!("{path}.location"), location);
        let Some((actual_kind, declaration_path)) = locations.get(location.as_str()) else {
            self.error(
                "summary.unbound_location",
                format!("{path}.location"),
                format!("unknown summary location `{location}`"),
            );
            return;
        };
        let expected_kind = expected_kind.expect("location outputs have an expected kind");
        if *actual_kind != expected_kind {
            self.error(
                "summary.incompatible_location_kind",
                format!("{path}.location"),
                format!("location `{location}` has incompatible kind at {declaration_path}"),
            );
        }
    }

    fn summary_effect(
        &mut self,
        path: &str,
        effect: &AuthoredSummaryEffect,
        locations: &HashMap<&str, (AuthoredSummaryLocationKind, String)>,
        target: &AuthoredProcedureTarget,
        transfers: &[AuthoredSummaryTransfer],
        normal_result_count: Option<u32>,
    ) {
        // A sanitize effect names ports and labels, not an event, so it is
        // validated separately from the event-bearing effects below.
        if let AuthoredSummaryEffect::Sanitize {
            input,
            output,
            removes,
        } = effect
        {
            self.summary_input(&format!("{path}.input"), input, target);
            self.summary_output(
                &format!("{path}.output"),
                output,
                locations,
                target,
                normal_result_count,
            );
            self.sanitize_removes(&format!("{path}.removes"), removes);
            if !transfers
                .iter()
                .any(|transfer| transfer.input == *input && transfer.output == *output)
            {
                self.error(
                    "summary.sanitize_without_transfer",
                    path,
                    "a sanitize effect must match a declared transfer with the same input and output",
                );
            }
            return;
        }
        let event = match effect {
            AuthoredSummaryEffect::Sanitize { .. } => unreachable!("sanitize handled above"),
            AuthoredSummaryEffect::Allocation { event, output } => {
                self.summary_output(
                    &format!("{path}.output"),
                    output,
                    locations,
                    target,
                    normal_result_count,
                );
                event
            }
            AuthoredSummaryEffect::Call { event, callee } => {
                self.summary_callee(&format!("{path}.callee"), callee);
                event
            }
            AuthoredSummaryEffect::Escape { event, input }
            | AuthoredSummaryEffect::UnknownCall { event, input } => {
                self.summary_input(&format!("{path}.input"), input, target);
                event
            }
            AuthoredSummaryEffect::UnknownCallBoundary { event } => event,
            AuthoredSummaryEffect::AmbiguousCall {
                event,
                input,
                candidates,
            } => {
                self.summary_input(&format!("{path}.input"), input, target);
                if candidates.is_empty() {
                    self.error(
                        "summary.empty_ambiguous_candidates",
                        format!("{path}.candidates"),
                        "an ambiguous call must name at least one candidate",
                    );
                }
                if candidates.len() > MAX_PROCEDURE_SUMMARY_AMBIGUOUS_CALLEES {
                    self.error(
                        "limit.summary_ambiguous_callees",
                        format!("{path}.candidates"),
                        format!(
                            "ambiguous call has more than {MAX_PROCEDURE_SUMMARY_AMBIGUOUS_CALLEES} candidates"
                        ),
                    );
                }
                let mut seen = HashSet::new();
                for (index, candidate) in candidates.iter().enumerate() {
                    self.summary_callee(&format!("{path}.candidates[{index}]"), candidate);
                    if !seen.insert(candidate) {
                        self.error(
                            "summary.duplicate_ambiguous_candidate",
                            format!("{path}.candidates[{index}]"),
                            format!("duplicate ambiguous candidate `{candidate}`"),
                        );
                    }
                }
                event
            }
        };
        self.stable_component(&format!("{path}.event"), event);
    }

    fn summary_callee(&mut self, path: &str, callee: &str) {
        self.stable_reference(path, callee);
        if self.validate_references && !self.procedure_ids.contains(callee) {
            self.error(
                "summary.unbound_callee",
                path,
                format!("unknown procedure summary `{callee}`"),
            );
        }
    }

    fn summary_value_transfer(&mut self, path: &str, transfer: &SummaryValueTransfer) {
        if let SummaryValueTransferOperation::Implicit { member } = &transfer.operation {
            self.stable_reference(&format!("{path}.operation.member"), member);
            if self.validate_references && !self.member_ids.contains(member) {
                self.error(
                    "summary.unbound_value_transfer_member",
                    format!("{path}.operation.member"),
                    format!("unknown member declaration id `{member}`"),
                );
            }
        }
        if let SummaryValueTransferOperation::Unknown { limitation } = &transfer.operation
            && matches!(limitation.kind, SummaryValueTransferLimitationKind::Other)
            && limitation.message.as_deref().is_none_or(str::is_empty)
        {
            self.error(
                "summary.value_transfer_limitation_message_required",
                format!("{path}.operation.limitation.message"),
                "an `other` value-transfer limitation must include a non-empty message",
            );
        }
    }

    fn sanitize_removes(&mut self, path: &str, removes: &[String]) {
        if removes.is_empty() {
            self.error(
                "summary.empty_sanitize_labels",
                path,
                "a sanitize effect must remove at least one label",
            );
        }
        if removes.len() > MAX_PROCEDURE_SUMMARY_SANITIZE_LABELS {
            self.error(
                "limit.summary_sanitize_labels",
                path,
                format!(
                    "sanitize effect removes more than {MAX_PROCEDURE_SUMMARY_SANITIZE_LABELS} labels"
                ),
            );
        }
        let mut seen = HashSet::new();
        for (index, label) in removes.iter().enumerate() {
            self.stable_component(&format!("{path}[{index}]"), label);
            if !seen.insert(label) {
                self.error(
                    "summary.duplicate_sanitize_label",
                    format!("{path}[{index}]"),
                    format!("duplicate sanitize label `{label}`"),
                );
            }
        }
    }

    /// Validate the namespaced effect identifiers a summary declares (#2437).
    ///
    /// The identifier rule is the shared `stable_component` rule (dots allowed),
    /// plus a required `.` separator: an unnamespaced `write` would collide the
    /// moment two vendors ship packs for the same language.
    fn declared_effects(&mut self, path: &str, declared: &[AuthoredDeclaredEffect]) {
        if declared.len() > MAX_PROCEDURE_SUMMARY_DECLARED_EFFECTS {
            self.error(
                "limit.summary_declared_effects",
                format!("{path}.declared_effects"),
                format!(
                    "summary declares more than {MAX_PROCEDURE_SUMMARY_DECLARED_EFFECTS} effects"
                ),
            );
        }
        let mut seen = HashSet::new();
        for (index, effect) in declared.iter().enumerate() {
            let effect_path = format!("{path}.declared_effects[{index}]");
            self.stable_component(&format!("{effect_path}.id"), &effect.id);
            if !effect.id.contains('.') {
                self.error(
                    "summary.effect_namespace",
                    format!("{effect_path}.id"),
                    format!(
                        "declared effect `{}` must be namespaced, for example `vendor.effect`",
                        effect.id
                    ),
                );
            }
            if !seen.insert(effect.id.as_str()) {
                self.error(
                    "summary.duplicate_declared_effect",
                    format!("{effect_path}.id"),
                    format!("duplicate declared effect `{}`", effect.id),
                );
            }
        }
    }

    fn lifecycle_coverage(&mut self, path: &str, summary: &AuthoredProcedureSummary) {
        if summary.subject_effects.is_empty() && summary.lifecycle_coverage.is_empty() {
            return;
        }
        if self.predates_schema(LIFECYCLE_COVERAGE_MIN_SCHEMA_VERSION) {
            self.error(
                "summary.lifecycle_schema_version",
                path,
                "subject effects and lifecycle coverage require schema 26",
            );
        }
        if summary.completeness != Completeness::Complete {
            self.error(
                "summary.lifecycle_incomplete",
                path,
                "lifecycle claims require a Complete procedure summary",
            );
        }
        if !summary.target.has_receiver {
            self.error(
                "summary.lifecycle_receiver_required",
                path,
                "receiver lifecycle claims require a receiver target",
            );
        }
        let mut effects_by_id = HashMap::new();
        for (index, effect) in summary.subject_effects.iter().enumerate() {
            let effect_path = format!("{path}.subject_effects[{index}]");
            self.stable_component(&format!("{effect_path}.id"), &effect.id);
            self.stable_component(&format!("{effect_path}.effect"), &effect.effect);
            if !effect.effect.contains('.') {
                self.error(
                    "summary.lifecycle_effect_namespace",
                    format!("{effect_path}.effect"),
                    "lifecycle effect must have a namespace",
                );
            }
            if effects_by_id.insert(effect.id.as_str(), effect).is_some() {
                self.error(
                    "summary.lifecycle_duplicate_witness_id",
                    format!("{effect_path}.id"),
                    "duplicate subject-effect id",
                );
            }
        }
        let mut claims = HashSet::new();
        let mut claim_ids = HashSet::new();
        for (index, claim) in summary.lifecycle_coverage.iter().enumerate() {
            let claim_path = format!("{path}.lifecycle_coverage[{index}]");
            self.stable_component(&format!("{claim_path}.id"), &claim.id);
            if !claim_ids.insert(claim.id.as_str()) || effects_by_id.contains_key(claim.id.as_str())
            {
                self.error(
                    "summary.lifecycle_duplicate_id",
                    format!("{claim_path}.id"),
                    "duplicate lifecycle claim or witness id",
                );
            }
            self.stable_component(
                &format!("{claim_path}.event_set.name"),
                &claim.event_set.name,
            );
            if !claim.event_set.name.contains('.')
                || claim.event_set.version == 0
                || claim.event_set.effects.is_empty()
                || claim
                    .event_set
                    .effects
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
            {
                self.error("summary.lifecycle_malformed_event_set", format!("{claim_path}.event_set"),
                    "event set needs a namespaced name, positive version, and nonempty sorted unique effects");
            }
            for (effect_index, effect) in claim.event_set.effects.iter().enumerate() {
                self.stable_component(
                    &format!("{claim_path}.event_set.effects[{effect_index}]"),
                    effect,
                );
                if !effect.contains('.') {
                    self.error(
                        "summary.lifecycle_malformed_event_set",
                        format!("{claim_path}.event_set.effects[{effect_index}]"),
                        "event-set effect must have a namespace",
                    );
                }
            }
            if !claims.insert((
                claim.event_set.name.as_str(),
                claim.exit == AuthoredSummaryExitKind::Normal,
            )) {
                self.error(
                    "summary.lifecycle_duplicate_set_exit",
                    format!("{claim_path}.event_set"),
                    "at most one claim per event-set name and exit",
                );
            }
            if claim.exit == AuthoredSummaryExitKind::Normal && summary.normal_continuation_absent {
                self.error(
                    "summary.lifecycle_absent_normal_exit",
                    format!("{claim_path}.exit"),
                    "normal lifecycle claim conflicts with absent normal continuation",
                );
            }
            let mut witness_ids = HashSet::new();
            let mut witness_effects = HashSet::new();
            for (witness_index, id) in claim.witnesses.iter().enumerate() {
                let witness_path = format!("{claim_path}.witnesses[{witness_index}]");
                if !witness_ids.insert(id.as_str()) {
                    self.error(
                        "summary.lifecycle_duplicate_witness",
                        &witness_path,
                        "witness id appears twice in one claim",
                    );
                }
                let Some(effect) = effects_by_id.get(id.as_str()) else {
                    self.error(
                        "summary.lifecycle_unknown_witness",
                        &witness_path,
                        "claim cites an unknown subject-effect id",
                    );
                    continue;
                };
                if !claim.event_set.effects.contains(&effect.effect) {
                    self.error(
                        "summary.lifecycle_witness_outside_set",
                        &witness_path,
                        "witness effect is outside the event set",
                    );
                }
                if effect.subject != claim.subject || effect.exit != claim.exit {
                    self.error(
                        "summary.lifecycle_witness_port_exit",
                        &witness_path,
                        "witness subject or exit differs from claim",
                    );
                }
                if effect.timing != DeclaredEffectTiming::Immediate {
                    self.error(
                        "summary.lifecycle_witness_timing",
                        &witness_path,
                        "cited witness must be immediate",
                    );
                }
                if !witness_effects.insert(effect.effect.as_str()) {
                    self.error(
                        "summary.lifecycle_duplicate_effect",
                        &witness_path,
                        "two witnesses in one claim name the same effect",
                    );
                }
            }
            for (effect_index, effect) in summary.subject_effects.iter().enumerate() {
                if effect.subject == claim.subject
                    && effect.exit == claim.exit
                    && claim.event_set.effects.contains(&effect.effect)
                    && !witness_ids.contains(effect.id.as_str())
                {
                    self.error(
                        "summary.lifecycle_uncited_subject_effect",
                        format!("{path}.subject_effects[{effect_index}]"),
                        "claim omits an in-set subject effect for its subject and exit",
                    );
                }
            }
        }
        if !summary.lifecycle_coverage.is_empty() {
            for (index, effect) in summary.effects.iter().enumerate() {
                if matches!(
                    effect,
                    AuthoredSummaryEffect::Escape {
                        input: AuthoredSummaryInput::Receiver { .. },
                        ..
                    } | AuthoredSummaryEffect::Call { .. }
                        | AuthoredSummaryEffect::UnknownCall { .. }
                        | AuthoredSummaryEffect::UnknownCallBoundary { .. }
                        | AuthoredSummaryEffect::AmbiguousCall { .. }
                ) {
                    self.error(
                        "summary.lifecycle_receiver_row_conflict",
                        format!("{path}.effects[{index}]"),
                        "effect row may touch receiver outside lifecycle witnesses",
                    );
                }
            }
            for (index, transfer) in summary.transfers.iter().enumerate() {
                if matches!(transfer.input, AuthoredSummaryInput::Receiver { .. })
                    && !matches!(transfer.output, AuthoredSummaryOutput::Receiver { .. })
                    && !matches!(
                        transfer.value_transfer.as_ref().map(|v| &v.kind),
                        Some(SummaryValueTransferKind::Conversion {
                            preservation: SummaryValuePreservation::Identity
                        })
                    )
                {
                    self.error(
                        "summary.lifecycle_receiver_row_conflict",
                        format!("{path}.transfers[{index}]"),
                        "non-identity receiver transfer is outside lifecycle witnesses",
                    );
                }
            }
            let is_receiver = |input: &AuthoredSummaryInput| {
                matches!(input, AuthoredSummaryInput::Receiver { .. })
            };
            let port_is_receiver = |port: &AuthoredSummaryPort| match port {
                AuthoredSummaryPort::Input { input } => is_receiver(input),
                AuthoredSummaryPort::Output { output } => {
                    matches!(output, AuthoredSummaryOutput::Receiver { .. })
                }
            };
            for (index, effect) in summary.concurrency_effects.iter().enumerate() {
                let touches_receiver = match effect {
                    AuthoredConcurrencyEffect::Unsupported { .. } => true,
                    AuthoredConcurrencyEffect::TaskSpawn {
                        callable, group, ..
                    } => is_receiver(callable) || group.as_ref().is_some_and(is_receiver),
                    AuthoredConcurrencyEffect::OnceDo { once, callable } => {
                        is_receiver(once) || is_receiver(callable)
                    }
                    AuthoredConcurrencyEffect::WaitGroupAdd { group, delta } => {
                        is_receiver(group) || is_receiver(delta)
                    }
                    AuthoredConcurrencyEffect::SyncMap { map, key, .. } => {
                        is_receiver(map) || key.as_ref().is_some_and(is_receiver)
                    }
                    AuthoredConcurrencyEffect::CondBind { condition, lock } => {
                        matches!(condition, AuthoredSummaryOutput::Receiver { .. })
                            || is_receiver(lock)
                    }
                    AuthoredConcurrencyEffect::ChannelClose { channel, .. }
                    | AuthoredConcurrencyEffect::ChannelCloseAsync { channel, .. } => {
                        port_is_receiver(channel)
                    }
                    AuthoredConcurrencyEffect::ChannelClosePropagate { source, target, .. } => {
                        port_is_receiver(source) || port_is_receiver(target)
                    }
                    AuthoredConcurrencyEffect::SubtestRun { callable, group }
                    | AuthoredConcurrencyEffect::SubtestCleanup { callable, group } => {
                        is_receiver(callable) || is_receiver(group)
                    }
                    AuthoredConcurrencyEffect::TaskJoin { group }
                    | AuthoredConcurrencyEffect::WaitGroupDone { group }
                    | AuthoredConcurrencyEffect::WaitGroupWait { group } => is_receiver(group),
                    AuthoredConcurrencyEffect::LockAcquire { lock, .. }
                    | AuthoredConcurrencyEffect::LockRelease { lock, .. } => is_receiver(lock),
                    AuthoredConcurrencyEffect::Atomic { location, .. } => is_receiver(location),
                    AuthoredConcurrencyEffect::CondWait { condition }
                    | AuthoredConcurrencyEffect::CondNotify { condition, .. } => {
                        is_receiver(condition)
                    }
                    AuthoredConcurrencyEffect::TimerStop { timer }
                    | AuthoredConcurrencyEffect::TimerReset { timer } => is_receiver(timer),
                    AuthoredConcurrencyEffect::SubtestParallel { receiver } => {
                        is_receiver(receiver)
                    }
                };
                if touches_receiver {
                    self.error(
                        "summary.lifecycle_receiver_row_conflict",
                        format!("{path}.concurrency_effects[{index}]"),
                        "concurrency effect touches the receiver outside lifecycle witnesses",
                    );
                }
            }
        }
    }

    fn operation_preconditions(
        &mut self,
        path: &str,
        preconditions: &Option<Vec<AuthoredOperationPrecondition>>,
        target: &AuthoredProcedureTarget,
    ) {
        let Some(preconditions) = preconditions else {
            return;
        };
        let mut seen = HashMap::new();
        for (index, precondition) in preconditions.iter().enumerate() {
            let precondition_path = format!("{path}.preconditions[{index}]");
            self.summary_input(
                &format!("{precondition_path}.input"),
                &precondition.input,
                target,
            );
            if let Some((first_predicate, first_index)) = seen.get(&precondition.input) {
                let first_path = format!("{path}.preconditions[{first_index}]");
                if *first_predicate == precondition.predicate {
                    self.error(
                        "summary.duplicate_operation_precondition",
                        format!("{precondition_path}.input"),
                        format!("operation precondition duplicates {first_path}"),
                    );
                } else {
                    self.error(
                        "summary.conflicting_operation_precondition",
                        format!("{precondition_path}.predicate"),
                        format!(
                            "operation predicate conflicts with {first_path}.predicate for the same input"
                        ),
                    );
                }
            } else {
                seen.insert(&precondition.input, (precondition.predicate, index));
            }
        }
    }

    fn result_use_obligations(&mut self, path: &str, summary: &AuthoredProcedureSummary) {
        let obligations = &summary.result_use_obligations;
        if obligations.is_empty() {
            return;
        }
        if self.predates_schema(RESULT_USE_OBLIGATIONS_MIN_SCHEMA_VERSION) {
            self.error(
                "summary.result_use_obligations_schema",
                format!("{path}.result_use_obligations"),
                format!(
                    "result-use obligations require schema version {RESULT_USE_OBLIGATIONS_MIN_SCHEMA_VERSION}"
                ),
            );
        }
        if obligations.len() > MAX_PROCEDURE_SUMMARY_RESULT_USE_OBLIGATIONS {
            self.error(
                "limit.summary_result_use_obligations",
                format!("{path}.result_use_obligations"),
                format!(
                    "summary declares more than {MAX_PROCEDURE_SUMMARY_RESULT_USE_OBLIGATIONS} result-use obligations"
                ),
            );
        }
        let mut seen = HashSet::new();
        for (index, obligation) in obligations.iter().enumerate() {
            let obligation_path = format!("{path}.result_use_obligations[{index}]");
            let ordinal = obligation.result_ordinal;
            if ordinal > MAX_PROCEDURE_SUMMARY_ORDINAL {
                self.error(
                    "summary.invalid_result_ordinal",
                    format!("{obligation_path}.result_ordinal"),
                    format!("result ordinal exceeds {MAX_PROCEDURE_SUMMARY_ORDINAL}"),
                );
            }
            if summary
                .normal_result_count
                .is_some_and(|count| ordinal >= count)
            {
                self.error(
                    "summary.result_ordinal_out_of_range",
                    format!("{obligation_path}.result_ordinal"),
                    format!(
                        "result ordinal {ordinal} is outside normal_result_count {}",
                        summary.normal_result_count.expect("checked as some")
                    ),
                );
            }
            if !seen.insert(ordinal) {
                self.error(
                    "summary.duplicate_result_use_obligation",
                    format!("{obligation_path}.result_ordinal"),
                    format!("normal result {ordinal} already has a result-use obligation"),
                );
            }
            if obligation.kind == ResultUseObligationKind::PureTransformationValue
                && !summary.ordinary_heap_unchanged
            {
                self.error(
                    "summary.pure_result_has_unreviewed_heap_effects",
                    format!("{obligation_path}.kind"),
                    "a pure-transformation result requires ordinary_heap_unchanged",
                );
            }
            match (obligation.kind, obligation.failure_predicate) {
                (ResultUseObligationKind::PureTransformationValue, Some(_)) => self.error(
                    "summary.pure_result_has_failure_predicate",
                    format!("{obligation_path}.failure_predicate"),
                    "a pure-transformation result has no failure-status predicate",
                ),
                (ResultUseObligationKind::FallibleStatus, None) => self.error(
                    "summary.fallible_status_needs_failure_predicate",
                    format!("{obligation_path}.failure_predicate"),
                    "a fallible status needs a reviewed failure predicate",
                ),
                _ => {}
            }
        }
    }

    fn result_contracts(
        &mut self,
        path: &str,
        normal_result_count: Option<u32>,
        contracts: &[AuthoredResultContract],
    ) {
        if contracts.len() > MAX_PROCEDURE_SUMMARY_RESULT_CONTRACTS {
            self.error(
                "limit.summary_result_contracts",
                format!("{path}.result_contracts"),
                format!(
                    "summary declares more than {MAX_PROCEDURE_SUMMARY_RESULT_CONTRACTS} result contracts"
                ),
            );
        }
        let mut seen_results = HashSet::new();
        for (index, contract) in contracts.iter().enumerate() {
            let contract_path = format!("{path}.result_contracts[{index}]");
            for (field, ordinal) in [
                ("result_ordinal", Some(contract.result_ordinal)),
                (
                    "condition_result_ordinal",
                    contract.condition_result_ordinal,
                ),
            ]
            .into_iter()
            .filter_map(|(field, ordinal)| ordinal.map(|ordinal| (field, ordinal)))
            {
                if ordinal > MAX_PROCEDURE_SUMMARY_ORDINAL {
                    self.error(
                        "summary.invalid_result_ordinal",
                        format!("{contract_path}.{field}"),
                        format!("result ordinal exceeds {MAX_PROCEDURE_SUMMARY_ORDINAL}"),
                    );
                }
                if normal_result_count.is_some_and(|count| ordinal >= count) {
                    self.error(
                        "summary.result_ordinal_out_of_range",
                        format!("{contract_path}.{field}"),
                        format!(
                            "result ordinal {ordinal} is outside normal_result_count {}",
                            normal_result_count.expect("checked as some")
                        ),
                    );
                }
            }
            match (contract.condition_result_ordinal, contract.predicate) {
                (Some(_), None) | (None, Some(_)) => self.error(
                    "summary.incomplete_result_condition",
                    contract_path.clone(),
                    "condition_result_ordinal and predicate must be present or absent together",
                ),
                (None, None) if contract.result_success_predicate.is_none() => self.error(
                    "summary.direct_result_predicate_required",
                    format!("{contract_path}.result_success_predicate"),
                    "a direct result contract requires result_success_predicate",
                ),
                _ => {}
            }
            if contract.condition_result_ordinal == Some(contract.result_ordinal) {
                self.error(
                    "summary.self_conditioned_result",
                    contract_path.clone(),
                    "use a direct result contract instead of conditioning a result on itself",
                );
            }
            if !seen_results.insert(contract.result_ordinal) {
                self.error(
                    "summary.duplicate_result_contract",
                    format!("{contract_path}.result_ordinal"),
                    format!(
                        "result ordinal {} already has a validity contract",
                        contract.result_ordinal
                    ),
                );
            }
            if contract.member_contracts.len() > MAX_RESULT_CONTRACT_MEMBER_CONTRACTS {
                self.error(
                    "limit.result_member_contracts",
                    format!("{contract_path}.member_contracts"),
                    format!(
                        "result contract declares more than {MAX_RESULT_CONTRACT_MEMBER_CONTRACTS} member contracts"
                    ),
                );
            }
            let mut seen_members = HashSet::new();
            for (member_index, member) in contract.member_contracts.iter().enumerate() {
                let member_path = format!("{contract_path}.member_contracts[{member_index}]");
                self.fenced_completeness(
                    &format!("{member_path}.completeness"),
                    member.completeness,
                );
                self.language_identifier(&format!("{member_path}.member"), &member.member);
                if member.parameter_count > MAX_PROCEDURE_SUMMARY_ORDINAL {
                    self.error(
                        "summary.invalid_member_parameter_count",
                        format!("{member_path}.parameter_count"),
                        format!("member parameter count exceeds {MAX_PROCEDURE_SUMMARY_ORDINAL}"),
                    );
                }
                if !seen_members.insert((member.member.as_str(), member.parameter_count)) {
                    self.error(
                        "summary.duplicate_result_member_contract",
                        member_path.clone(),
                        format!(
                            "duplicate result member contract `{}` with arity {}",
                            member.member, member.parameter_count
                        ),
                    );
                }
                if let Some(preconditions) = &member.preconditions {
                    let mut seen_inputs = HashSet::new();
                    for (precondition_index, precondition) in preconditions.iter().enumerate() {
                        let precondition_path =
                            format!("{member_path}.preconditions[{precondition_index}]");
                        if let Some(component_path) = precondition.input.path() {
                            self.summary_projection_path(
                                &format!("{precondition_path}.input"),
                                component_path,
                            );
                            self.error(
                                "summary.endpoint_projection_outside_transfer",
                                format!("{precondition_path}.input.path"),
                                "component paths are supported only on transfer endpoints",
                            );
                        }
                        if let AuthoredSummaryInput::Parameter { ordinal, .. } = &precondition.input
                        {
                            if *ordinal > MAX_PROCEDURE_SUMMARY_ORDINAL {
                                self.error(
                                    "summary.invalid_parameter_ordinal",
                                    format!("{precondition_path}.input.ordinal"),
                                    format!(
                                        "parameter ordinal exceeds {MAX_PROCEDURE_SUMMARY_ORDINAL}"
                                    ),
                                );
                            }
                            if *ordinal >= member.parameter_count {
                                self.error(
                                    "summary.parameter_ordinal_out_of_range",
                                    format!("{precondition_path}.input.ordinal"),
                                    format!(
                                        "parameter ordinal {ordinal} is outside member parameter_count {}",
                                        member.parameter_count
                                    ),
                                );
                            }
                        }
                        if !seen_inputs.insert(&precondition.input) {
                            self.error(
                                "summary.duplicate_operation_precondition_input",
                                format!("{precondition_path}.input"),
                                "an operation input can have at most one precondition",
                            );
                        }
                    }
                }
                self.declared_effects(&member_path, &member.declared_effects);
            }
        }
    }

    fn parameter_ordinal(
        &mut self,
        ordinal: u32,
        target: &AuthoredProcedureTarget,
        path: &str,
        subject: &str,
    ) {
        if ordinal > MAX_PROCEDURE_SUMMARY_ORDINAL {
            self.error(
                "summary.invalid_parameter_ordinal",
                path,
                format!("parameter ordinal exceeds {MAX_PROCEDURE_SUMMARY_ORDINAL}"),
            );
        }
        if ordinal >= target.parameter_count {
            self.error(
                "summary.parameter_ordinal_out_of_range",
                path,
                format!(
                    "parameter ordinal {ordinal} is outside parameter_count {}",
                    target.parameter_count
                ),
            );
        } else if Self::target_ordinal_is_variadic_rest(target, ordinal) {
            self.error(
                "summary.unsupported_variadic_tail_reference",
                path,
                format!("{subject} cannot reference variadic tail ordinal {ordinal}"),
            );
        }
    }

    fn result_ordinal(&mut self, ordinal: u32, normal_result_count: Option<u32>, path: &str) {
        if ordinal > MAX_PROCEDURE_SUMMARY_ORDINAL {
            self.error(
                "summary.invalid_result_ordinal",
                format!("{path}.result_ordinal"),
                format!("result ordinal exceeds {MAX_PROCEDURE_SUMMARY_ORDINAL}"),
            );
        }
        if let Some(count) = normal_result_count
            && ordinal >= count
        {
            self.error(
                "summary.result_ordinal_out_of_range",
                format!("{path}.result_ordinal"),
                format!("result ordinal {ordinal} is outside normal_result_count {count}"),
            );
        }
    }

    fn conditional_result_refinements(
        &mut self,
        path: &str,
        target: &AuthoredProcedureTarget,
        normal_result_count: Option<u32>,
        refinements: &[AuthoredConditionalResultRefinement],
    ) {
        if refinements.len() > MAX_PROCEDURE_SUMMARY_CONDITIONAL_RESULT_REFINEMENTS {
            self.error(
                "limit.summary_conditional_result_refinements",
                format!("{path}.conditional_result_refinements"),
                format!(
                    "summary declares more than {MAX_PROCEDURE_SUMMARY_CONDITIONAL_RESULT_REFINEMENTS} conditional-result refinements"
                ),
            );
        }

        let mut seen = HashMap::new();
        let mut established = HashMap::new();
        for (index, refinement) in refinements.iter().enumerate() {
            let refinement_path = format!("{path}.conditional_result_refinements[{index}]");
            self.result_ordinal(
                refinement.result_ordinal,
                normal_result_count,
                &refinement_path,
            );
            self.parameter_ordinal(
                refinement.parameter_ordinal,
                target,
                &format!("{refinement_path}.parameter_ordinal"),
                "conditional-result refinement",
            );

            let claim_key = (
                refinement.result_ordinal,
                refinement.outcome,
                refinement.parameter_ordinal,
                refinement.predicate,
            );
            if let Some((first_effect, first_path)) = seen.insert(
                claim_key,
                (refinement.proof_effect, refinement_path.clone()),
            ) {
                if first_effect == refinement.proof_effect {
                    self.error(
                        "summary.duplicate_conditional_result_refinement",
                        refinement_path.clone(),
                        format!("conditional-result refinement duplicates {first_path}"),
                    );
                } else {
                    self.error(
                        "summary.conflicting_conditional_result_refinement",
                        format!("{refinement_path}.proof_effect"),
                        format!(
                            "conditional-result proof effect conflicts with {first_path}.proof_effect"
                        ),
                    );
                }
            }

            if matches!(
                refinement.proof_effect,
                AuthoredPredicateProofEffect::Establishes
            ) {
                let outcome_key = (
                    refinement.result_ordinal,
                    refinement.outcome,
                    refinement.parameter_ordinal,
                );
                if let Some((first_predicate, first_path)) =
                    established.insert(outcome_key, (refinement.predicate, refinement_path.clone()))
                    && first_predicate != refinement.predicate
                {
                    self.error(
                        "summary.conflicting_conditional_result_refinement",
                        format!("{refinement_path}.predicate"),
                        format!(
                            "established predicate conflicts with {first_path}.predicate for the same result outcome and parameter"
                        ),
                    );
                }
            }
        }
    }

    fn conditional_indirect_writes(
        &mut self,
        path: &str,
        target: &AuthoredProcedureTarget,
        normal_result_count: Option<u32>,
        writes: &[AuthoredConditionalIndirectWrite],
    ) {
        if writes.len() > MAX_PROCEDURE_SUMMARY_CONDITIONAL_INDIRECT_WRITES {
            self.error(
                "limit.summary_conditional_indirect_writes",
                format!("{path}.conditional_indirect_writes"),
                format!(
                    "summary declares more than {MAX_PROCEDURE_SUMMARY_CONDITIONAL_INDIRECT_WRITES} conditional indirect writes"
                ),
            );
        }

        let mut seen = HashMap::new();
        for (index, write) in writes.iter().enumerate() {
            let write_path = format!("{path}.conditional_indirect_writes[{index}]");
            self.result_ordinal(write.result_ordinal, normal_result_count, &write_path);
            self.parameter_ordinal(
                write.parameter_ordinal,
                target,
                &format!("{write_path}.parameter_ordinal"),
                "conditional indirect write",
            );

            let key = (
                write.result_ordinal,
                write.outcome,
                write.parameter_ordinal,
                write.target,
            );
            if let Some(first_path) = seen.insert(key, write_path.clone()) {
                self.error(
                    "summary.duplicate_conditional_indirect_write",
                    write_path,
                    format!("conditional indirect write duplicates {first_path}"),
                );
            }
        }
    }

    fn normal_return_refinements(
        &mut self,
        path: &str,
        target: &AuthoredProcedureTarget,
        refinements: &[AuthoredNormalReturnRefinement],
    ) {
        if refinements.len() > MAX_PROCEDURE_SUMMARY_NORMAL_RETURN_REFINEMENTS {
            self.error(
                "limit.summary_normal_return_refinements",
                format!("{path}.normal_return_refinements"),
                format!(
                    "summary declares more than {MAX_PROCEDURE_SUMMARY_NORMAL_RETURN_REFINEMENTS} normal-return refinements"
                ),
            );
        }
        let mut seen = HashSet::new();
        for (index, refinement) in refinements.iter().enumerate() {
            let refinement_path = format!("{path}.normal_return_refinements[{index}]");
            self.parameter_ordinal(
                refinement.parameter_ordinal,
                target,
                &format!("{refinement_path}.parameter_ordinal"),
                "normal-return refinement",
            );
            if !seen.insert(refinement.parameter_ordinal) {
                self.error(
                    "summary.duplicate_normal_return_refinement",
                    format!("{refinement_path}.parameter_ordinal"),
                    format!(
                        "parameter ordinal {} already has a normal-return refinement",
                        refinement.parameter_ordinal
                    ),
                );
            }
        }
    }

    fn normal_return_type_refinements(
        &mut self,
        path: &str,
        target: &AuthoredProcedureTarget,
        refinements: &[AuthoredNormalReturnTypeRefinement],
    ) {
        if refinements.len() > MAX_PROCEDURE_SUMMARY_NORMAL_RETURN_TYPE_REFINEMENTS {
            self.error(
                "limit.summary_normal_return_type_refinements",
                format!("{path}.normal_return_type_refinements"),
                format!(
                    "summary declares more than {MAX_PROCEDURE_SUMMARY_NORMAL_RETURN_TYPE_REFINEMENTS} normal-return type refinements"
                ),
            );
        }
        let mut seen = HashMap::new();
        for (index, refinement) in refinements.iter().enumerate() {
            let refinement_path = format!("{path}.normal_return_type_refinements[{index}]");
            if refinement.required_receiver_members.len()
                > MAX_NORMAL_RETURN_TYPE_REFINEMENT_RECEIVER_MEMBERS
            {
                self.error(
                    "limit.normal_return_type_refinement_receiver_members",
                    format!("{refinement_path}.required_receiver_members"),
                    format!(
                        "normal-return type refinement declares more than {MAX_NORMAL_RETURN_TYPE_REFINEMENT_RECEIVER_MEMBERS} required receiver members"
                    ),
                );
            }
            if !refinement.required_receiver_members.is_empty() && !target.has_receiver {
                self.error(
                    "summary.required_receiver_members_without_receiver",
                    format!("{refinement_path}.required_receiver_members"),
                    "required receiver members need a receiver-bearing procedure target",
                );
            }
            let mut seen_receiver_members = HashSet::new();
            for (member_index, member) in refinement.required_receiver_members.iter().enumerate() {
                let member_path =
                    format!("{refinement_path}.required_receiver_members[{member_index}]");
                self.language_identifier(&member_path, member);
                if !seen_receiver_members.insert(member.as_str()) {
                    self.error(
                        "summary.duplicate_required_receiver_member",
                        member_path,
                        format!("required receiver member `{member}` is duplicated"),
                    );
                }
            }
            for (field, ordinal) in [
                ("parameter_ordinal", refinement.parameter_ordinal),
                (
                    "class_parameter_ordinal",
                    refinement.class_parameter_ordinal,
                ),
            ] {
                if ordinal > MAX_PROCEDURE_SUMMARY_ORDINAL {
                    self.error(
                        "summary.invalid_parameter_ordinal",
                        format!("{refinement_path}.{field}"),
                        format!("parameter ordinal exceeds {MAX_PROCEDURE_SUMMARY_ORDINAL}"),
                    );
                } else if ordinal >= target.parameter_count {
                    self.error(
                        "summary.parameter_ordinal_out_of_range",
                        format!("{refinement_path}.{field}"),
                        format!(
                            "parameter ordinal {} is outside parameter_count {}",
                            ordinal, target.parameter_count
                        ),
                    );
                } else if Self::target_ordinal_is_variadic_rest(target, ordinal) {
                    self.error(
                        "summary.unsupported_variadic_tail_reference",
                        format!("{refinement_path}.{field}"),
                        format!(
                            "normal-return type refinement cannot reference variadic tail ordinal {}",
                            ordinal
                        ),
                    );
                }
            }
            if refinement.parameter_ordinal == refinement.class_parameter_ordinal {
                self.error(
                    "summary.same_normal_return_type_refinement_parameter",
                    refinement_path.clone(),
                    "normal-return type refinement subject and class parameters must differ",
                );
            }
            let key = refinement.parameter_ordinal;
            if let Some((class_parameter_ordinal, first_path)) = seen.insert(
                key,
                (refinement.class_parameter_ordinal, refinement_path.clone()),
            ) {
                if class_parameter_ordinal == refinement.class_parameter_ordinal {
                    self.error(
                        "summary.duplicate_normal_return_type_refinement",
                        refinement_path,
                        format!("normal-return type refinement duplicates {first_path}"),
                    );
                } else {
                    self.error(
                        "summary.conflicting_normal_return_type_refinement",
                        format!("{path}.normal_return_type_refinements[{index}].class_parameter_ordinal"),
                        format!(
                            "class parameter ordinal conflicts with {first_path}.class_parameter_ordinal"
                        ),
                    );
                }
            }
        }
    }

    fn class_decorator_identity(
        &mut self,
        path: &str,
        target: &AuthoredProcedureTarget,
        completeness: Completeness,
        covers_overrides: bool,
        identity: Option<&AuthoredClassDecoratorIdentity>,
    ) {
        let Some(identity) = identity else {
            return;
        };
        let identity_path = format!("{path}.class_decorator_identity");
        if completeness != Completeness::Complete {
            self.error(
                "summary.class_decorator_identity_requires_complete",
                format!("{identity_path}.direct"),
                "a class decorator identity claim requires a complete procedure summary",
            );
        }
        if target.has_receiver {
            self.error(
                "summary.class_decorator_identity_receiver_target",
                format!("{identity_path}.direct"),
                "a class decorator identity target must not require a receiver",
            );
        }
        if covers_overrides {
            self.error(
                "summary.class_decorator_identity_covers_overrides",
                format!("{identity_path}.direct"),
                "a class decorator identity claim cannot cover receiver overrides",
            );
        }
        if !identity.direct && identity.factory_keywords.is_none() {
            self.error(
                "summary.empty_class_decorator_identity",
                &identity_path,
                "a class decorator identity claim must be direct or describe factory keywords",
            );
        }
        if identity.direct {
            let accepts_implicit_class = if target.variadic {
                target
                    .parameter_count
                    .checked_sub(1)
                    .is_some_and(|minimum| minimum <= 1)
            } else {
                target.parameter_count == 1
            };
            if !accepts_implicit_class {
                self.error(
                    "summary.class_decorator_identity_arity",
                    format!("{identity_path}.direct"),
                    "a direct class decorator must accept exactly the implicit class argument",
                );
            }
        }
        let Some(keywords) = &identity.factory_keywords else {
            return;
        };
        if keywords.len() > MAX_CLASS_DECORATOR_FACTORY_KEYWORDS {
            self.error(
                "limit.class_decorator_factory_keywords",
                format!("{identity_path}.factory_keywords"),
                format!(
                    "class decorator identity declares more than {MAX_CLASS_DECORATOR_FACTORY_KEYWORDS} factory keywords"
                ),
            );
        }
        let mut seen_names = HashSet::new();
        for (index, keyword) in keywords.iter().enumerate() {
            let keyword_path = format!("{identity_path}.factory_keywords[{index}]");
            if keyword.name.is_empty() {
                self.error(
                    "summary.empty_class_decorator_factory_keyword",
                    format!("{keyword_path}.name"),
                    "class decorator factory keyword names must be non-empty",
                );
            }
            self.language_identifier(&format!("{keyword_path}.name"), &keyword.name);
            if !seen_names.insert(keyword.name.as_str()) {
                self.error(
                    "summary.duplicate_class_decorator_factory_keyword",
                    format!("{keyword_path}.name"),
                    format!(
                        "class decorator factory keyword `{}` is duplicated",
                        keyword.name
                    ),
                );
            }
            if keyword.allowed_values.is_empty() {
                self.error(
                    "summary.empty_class_decorator_factory_allowed_values",
                    format!("{keyword_path}.allowed_values"),
                    "class decorator factory keyword allowed_values must be non-empty",
                );
            }
            let mut seen_values = HashSet::new();
            for (value_index, value) in keyword.allowed_values.iter().enumerate() {
                if !seen_values.insert(*value) {
                    self.error(
                        "summary.duplicate_class_decorator_factory_allowed_value",
                        format!("{keyword_path}.allowed_values[{value_index}]"),
                        format!("class decorator factory allowed value `{value}` is duplicated"),
                    );
                }
            }
        }
    }

    fn signature(&mut self, path: &str, signature: &Signature, owner_type_parameters: &[String]) {
        self.unique_names(
            &format!("{path}.type_parameters"),
            &signature.type_parameters,
        );
        if signature.bounds.is_some()
            && self.predates_schema(METHOD_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION)
        {
            self.error(
                "signature.bounds_schema_version",
                path,
                format!(
                    "method bounds require schema {METHOD_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION}"
                ),
            );
        }
        let mut available_type_parameters = owner_type_parameters.to_vec();
        available_type_parameters.extend(signature.type_parameters.iter().cloned());
        for (index, bound) in signature.bounds.iter().flatten().enumerate() {
            let bound_path = format!("{path}.bounds[{index}]");
            self.type_ref(&bound_path, &bound.subject, &available_type_parameters);
            self.implemented_trait(&bound_path, &bound.bound, &available_type_parameters);
        }
        let mut parameter_names = HashSet::new();
        let mut positional_variadic = false;
        let mut named_variadic = false;
        let mut positional_variadic_index = None;
        for (index, parameter) in signature.parameters.iter().enumerate() {
            let parameter_path = format!("{path}.parameters[{index}]");
            if parameter.role.is_some()
                && self.predates_schema(TYPED_VALUES_AND_PARAMETER_ROLES_MIN_SCHEMA_VERSION)
            {
                self.error(
                    "parameter.role_schema_version",
                    format!("{parameter_path}.role"),
                    format!(
                        "callable parameter roles require schema version {TYPED_VALUES_AND_PARAMETER_ROLES_MIN_SCHEMA_VERSION}"
                    ),
                );
            }
            if positional_variadic_index.is_some()
                && !parameter.variadic
                && parameter.passing_mode.accepts_positional()
            {
                self.error(
                    "parameter.positional_after_variadic",
                    format!("{parameter_path}.passing_mode"),
                    "only named-only parameters may follow a positional variadic parameter",
                );
            }
            if let Some(variadic_kind) = parameter.variadic_kind() {
                if variadic_kind.accepts_positional() {
                    if positional_variadic {
                        self.error(
                            "parameter.duplicate_positional_variadic",
                            format!("{parameter_path}.variadic"),
                            "a signature may declare at most one positional variadic parameter",
                        );
                    }
                    positional_variadic = true;
                    positional_variadic_index = Some(index);
                }
                // A positional vararg may accept its own name without collecting
                // arbitrary keyword arguments. Only a named-only vararg is a
                // keyword collector, matching the formal-layout interpreter.
                if variadic_kind.accepts_keyword() {
                    if named_variadic {
                        self.error(
                            "parameter.duplicate_named_variadic",
                            format!("{parameter_path}.variadic"),
                            "a signature may declare at most one named variadic parameter",
                        );
                    }
                    named_variadic = true;
                    if index + 1 != signature.parameters.len() {
                        self.error(
                            "parameter.named_variadic_not_final",
                            format!("{parameter_path}.variadic"),
                            "a named variadic parameter must be final",
                        );
                    }
                }
            }
            if let Some(name) = &parameter.name {
                self.language_identifier(&format!("{parameter_path}.name"), name);
                if !parameter_names.insert(name) {
                    self.error(
                        "parameter.duplicate",
                        format!("{parameter_path}.name"),
                        format!("duplicate parameter `{name}`"),
                    );
                }
            }
            self.type_ref(
                &format!("{parameter_path}.type"),
                &parameter.r#type,
                &available_type_parameters,
            );
        }
        if let Some(returns) = &signature.returns {
            self.type_ref(
                &format!("{path}.returns"),
                returns,
                &available_type_parameters,
            );
        }
    }

    fn structured_type_expression(
        &mut self,
        path: &str,
        expression: &StructuredTypeExpression,
        type_parameters: &[String],
    ) {
        if expression.display.trim().is_empty() {
            self.error(
                "type_expression.empty_display",
                format!("{path}.display"),
                "structured type expression display must not be empty",
            );
        }
        for (index, type_ref) in expression.referenced_types.iter().enumerate() {
            self.type_ref(
                &format!("{path}.referenced_types[{index}]"),
                type_ref,
                type_parameters,
            );
        }
    }

    fn rust_contract_version(&mut self, path: &str) {
        if self.predates_schema(RUST_DECLARATION_CONTRACT_MIN_SCHEMA_VERSION) {
            self.error(
                "declaration.rust_contract_schema_version",
                path,
                "Rust declaration contracts require schema version 18",
            );
        }
        if self.language != "rust" {
            self.error(
                "declaration.rust_contract_language",
                path,
                "Rust declaration contracts require language rust",
            );
        }
    }

    fn rust_stability(&mut self, path: &str, stability: Option<&RustStability>) {
        if stability.is_some() && self.language != "rust" {
            self.error(
                "declaration.rust_stability_language",
                path,
                "rust_stability requires language rust",
            );
        }
        if stability.is_some() && self.predates_schema(RUST_STABILITY_MIN_SCHEMA_VERSION) {
            self.error(
                "declaration.rust_stability_schema_version",
                path,
                "rust_stability requires schema version 40",
            );
        }
        if let Some(RustStability::Unstable { features }) = stability {
            if features.is_empty() || !features.windows(2).all(|pair| pair[0] < pair[1]) {
                self.error(
                    "declaration.rust_stability_features",
                    path,
                    "stability features must be non-empty, sorted and unique",
                );
            }
            for (index, feature) in features.iter().enumerate() {
                self.text(&format!("{path}.rust_stability.features[{index}]"), feature);
            }
        }
    }

    fn implemented_trait(
        &mut self,
        path: &str,
        fact: &ImplementedTraitFact,
        parameters: &[String],
    ) {
        let mut pending = vec![(fact, parameters.to_vec(), 1usize)];
        while let Some((fact, outer_parameters, depth)) = pending.pop() {
            self.rust_stability(path, fact.rust_stability.as_ref());
            self.census.max_depth = self.census.max_depth.max(depth);
            if depth > self.limits.max_depth {
                self.refuse(
                    "limit.type_depth",
                    path,
                    "implementation bounds exceeded type depth",
                );
                continue;
            }
            if fact.is_negative
                || fact.self_pattern.is_some()
                || !fact.bounds.is_empty()
                || !fact.type_parameters.is_empty()
            {
                if self.predates_schema(19) {
                    self.error(
                        "declaration.impl_conditions_schema_version",
                        path,
                        "implementation conditions require schema version 19",
                    );
                }
                self.rust_contract_version(path);
            }
            let parameters = if fact.self_pattern.is_some() {
                self.unique_names(path, &fact.type_parameters);
                let mut parameters = fact.type_parameters.clone();
                parameters.push("Self".to_owned());
                parameters
            } else {
                outer_parameters
            };
            self.type_ref(&format!("{path}.trait_type"), &fact.trait_type, &parameters);
            if let Some(pattern) = &fact.self_pattern {
                self.rust_self_pattern(&format!("{path}.self_pattern"), pattern, &parameters);
            }
            let mut names = std::collections::HashSet::new();
            for (index, binding) in fact.associated_types.iter().enumerate() {
                let binding_path = format!("{path}.associated_types[{index}]");
                self.language_identifier(&binding_path, &binding.name);
                if !names.insert(&binding.name) {
                    self.error(
                        "declaration.duplicate_associated_type",
                        &binding_path,
                        "duplicate associated type binding",
                    );
                }
                self.type_ref(&binding_path, &binding.r#type, &parameters);
            }
            for bound in &fact.bounds {
                self.type_ref(path, &bound.subject, &parameters);
                pending.push((&bound.bound, parameters.clone(), depth + 1));
            }
        }
    }

    fn rust_self_pattern(&mut self, path: &str, pattern: &RustSelfPattern, parameters: &[String]) {
        let mut pending = vec![(pattern, 1)];
        while let Some((pattern, depth)) = pending.pop() {
            self.census.max_depth = self.census.max_depth.max(depth);
            if depth > self.limits.max_depth {
                self.refuse(
                    "limit.type_depth",
                    path,
                    "Rust self pattern exceeded type depth",
                );
                continue;
            }
            match pattern {
                RustSelfPattern::Parameter { name } => {
                    if !parameters.contains(name) {
                        self.error(
                            "type.unknown_parameter",
                            path,
                            format!("unknown self pattern parameter {name:?}"),
                        );
                    }
                }
                RustSelfPattern::Reference { inner, .. } => pending.push((inner, depth + 1)),
                RustSelfPattern::Constructor { owner, arguments } => {
                    self.type_ref(path, owner, parameters);
                    pending.extend(arguments.iter().map(|argument| (argument, depth + 1)));
                }
            }
        }
    }

    fn drop_claim(&mut self, fact_path: &str, fact: &TypeFact, value: &TypeValueSemantics) {
        let path = format!("{fact_path}.value_semantics");
        let has_new = value.drop_effects.is_some() || value.drop_review.is_some();
        if has_new && self.predates_schema(RUST_DROP_EFFECTS_MIN_SCHEMA_VERSION) {
            self.error(
                "declaration.drop_effects_schema_version",
                &path,
                "drop_effects and drop_review require schema 31",
            );
        }
        if has_new
            && (self.language != "rust"
                || !matches!(fact.type_kind, TypeKind::Struct | TypeKind::Enum))
        {
            self.error(
                "declaration.drop_effects_owner",
                &path,
                "reviewed destruction requires a Rust struct or enum",
            );
        }
        if value.drop_glue.is_some() && value.drop_effects.is_some() {
            self.error(
                "declaration.drop_effects_conflict",
                &path,
                "drop_glue and drop_effects are mutually exclusive",
            );
        }
        let claim = value.drop_glue.is_some() || value.drop_effects.is_some();
        if (has_new || self.schema_version >= RUST_DROP_EFFECTS_MIN_SCHEMA_VERSION)
            && claim
            && value.drop_review.is_none()
        {
            self.error(
                "declaration.drop_review_required",
                &path,
                "destruction claims require an exact drop_review",
            );
        }
        if value.drop_review.is_some() && !claim {
            self.error(
                "declaration.drop_review_without_claim",
                &path,
                "drop_review requires a destruction claim",
            );
        }
        if let Some(effects) = &value.drop_effects {
            for parameter in &fact.type_parameters {
                if !effects
                    .payloads
                    .iter()
                    .any(|ty| matches!(ty, TypeRef::TypeParameter { name } if name == parameter))
                {
                    self.error(
                        "declaration.drop_payload_missing",
                        &path,
                        format!("missing recursive payload for {parameter}"),
                    );
                }
            }
            for (field, types) in [
                ("payloads", &effects.payloads),
                ("field_types", &effects.field_types),
            ] {
                let mut seen = HashSet::new();
                for (index, ty) in types.iter().enumerate() {
                    let path = format!("{path}.drop_effects.{field}[{index}]");
                    if !seen.insert(ty) {
                        self.error(
                            "declaration.drop_type_duplicate",
                            &path,
                            "duplicate destruction obligation",
                        );
                    }
                    // Unknown and unsolved projections are allowed in ordinary signatures,
                    // but cannot serve as complete destruction evidence.
                    if ty.contains_unknown() {
                        self.error(
                            "declaration.drop_type_unknown",
                            &path,
                            "destruction obligation needs an exact type",
                        );
                    }
                    self.type_ref(&path, ty, &fact.type_parameters);
                }
            }
        }
        if let Some(review) = &value.drop_review {
            let path = format!("{path}.drop_review");
            self.text(&format!("{path}.review.source"), &review.review.source);
            self.text(&format!("{path}.review.revision"), &review.review.revision);
            if review.review.source_digests.is_empty() {
                self.error(
                    "declaration.drop_review_digests",
                    &path,
                    "review needs source digests",
                );
            }
            self.drop_sorted_strings(
                &format!("{path}.review.source_digests"),
                &review.review.source_digests,
            );
            for digest in &review.review.source_digests {
                if !is_lower_sha256(digest) {
                    self.error(
                        "declaration.drop_review_digest",
                        &path,
                        "expected a lowercase SHA-256 digest",
                    );
                }
            }
            let (target, cfgs) = match &review.scope {
                TypeDropReviewScope::Cargo {
                    package,
                    version,
                    source_sha256,
                    enabled_features,
                    target,
                    cfgs,
                } => {
                    self.text(&format!("{path}.scope.package"), package);
                    self.version(&format!("{path}.scope.version"), version);
                    self.text(&format!("{path}.scope.source_sha256"), source_sha256);
                    if !is_lower_sha256(source_sha256) {
                        self.error(
                            "declaration.drop_review_digest",
                            &path,
                            "expected crate source SHA-256",
                        );
                    }
                    self.drop_sorted_strings(
                        &format!("{path}.scope.enabled_features"),
                        enabled_features,
                    );
                    (target, cfgs)
                }
                TypeDropReviewScope::RustStd {
                    toolchain,
                    source_revision,
                    target,
                    cfgs,
                } => {
                    self.text(&format!("{path}.scope.toolchain"), toolchain);
                    self.text(&format!("{path}.scope.source_revision"), source_revision);
                    (target, cfgs)
                }
            };
            self.text(&format!("{path}.scope.target"), target);
            self.drop_sorted_strings(&format!("{path}.scope.cfgs"), cfgs);
        }
    }

    fn drop_sorted_strings(&mut self, path: &str, values: &[String]) {
        for (index, value) in values.iter().enumerate() {
            self.text(&format!("{path}[{index}]"), value);
        }
        if values.windows(2).any(|pair| pair[0] >= pair[1]) {
            self.error(
                "declaration.drop_review_order",
                path,
                "sets must be sorted and unique",
            );
        }
    }

    fn type_ref(&mut self, path: &str, root: &TypeRef, type_parameters: &[String]) {
        let mut stack = vec![(root, 1usize, path.to_owned())];
        while let Some((reference, depth, current_path)) = stack.pop() {
            self.census.max_depth = self.census.max_depth.max(depth);
            if depth > self.limits.max_depth {
                self.refuse(
                    "limit.type_depth",
                    current_path,
                    format!("type nesting exceeds depth {}", self.limits.max_depth),
                );
                continue;
            }
            match reference {
                TypeRef::Projection {
                    owner,
                    trait_type,
                    name,
                    arguments,
                } => {
                    self.rust_contract_version(&current_path);
                    self.language_identifier(&format!("{current_path}.name"), name);
                    stack.push((owner, depth + 1, format!("{current_path}.owner")));
                    if let Some(trait_type) = trait_type {
                        stack.push((trait_type, depth + 1, format!("{current_path}.trait_type")));
                    }
                    stack.extend(arguments.iter().enumerate().map(|(index, ty)| {
                        (ty, depth + 1, format!("{current_path}.arguments[{index}]"))
                    }));
                }
                TypeRef::Named {
                    name, arguments, ..
                } => {
                    self.qualified_name(&format!("{current_path}.name"), name);
                    if let Some(package) = &self.go_current_package
                        && self
                            .go_local_types
                            .contains(&(package.clone(), name.clone()))
                    {
                        self.error(
                            "go.local_type_bare_reference",
                            &current_path,
                            "reference the package-local type with Declared; a bare Named spelling of a Go universe type means the universe type",
                        );
                    }

                    for (index, argument) in arguments.iter().enumerate().rev() {
                        stack.push((
                            argument,
                            depth + 1,
                            format!("{current_path}.arguments[{index}]"),
                        ));
                    }
                }
                TypeRef::Declared { id, arguments, .. } => {
                    self.stable_reference(&format!("{current_path}.id"), id);
                    if self.validate_references && !self.declaration_ids.contains(id) {
                        self.error(
                            "reference.missing_declaration",
                            format!("{current_path}.id"),
                            format!("unknown declaration id `{id}`"),
                        );
                    }
                    for (index, argument) in arguments.iter().enumerate().rev() {
                        stack.push((
                            argument,
                            depth + 1,
                            format!("{current_path}.arguments[{index}]"),
                        ));
                    }
                }
                TypeRef::TypeParameter { name } => {
                    self.language_identifier(&format!("{current_path}.name"), name);
                    if !type_parameters.contains(name) {
                        self.error(
                            "type.unknown_parameter",
                            format!("{current_path}.name"),
                            format!("unknown type parameter `{name}`"),
                        );
                    }
                }
                TypeRef::Array { element }
                | TypeRef::ByRef { element, .. }
                | TypeRef::Pointer { element }
                | TypeRef::Slice { element }
                | TypeRef::Channel { element, .. } => {
                    stack.push((element, depth + 1, format!("{current_path}.element")))
                }
                TypeRef::FixedArray { element, length } => {
                    self.text(&format!("{current_path}.length"), length);
                    stack.push((element, depth + 1, format!("{current_path}.element")));
                }
                TypeRef::Map { key, value } => {
                    stack.push((value, depth + 1, format!("{current_path}.value")));
                    stack.push((key, depth + 1, format!("{current_path}.key")));
                }
                TypeRef::Wildcard { variance, bound } => {
                    if matches!(variance, WildcardVariance::Any) && bound.is_some() {
                        self.error(
                            "type.wildcard_any_bound",
                            &current_path,
                            "an unbounded wildcard cannot declare a bound",
                        );
                    }
                    if !matches!(variance, WildcardVariance::Any) && bound.is_none() {
                        self.error(
                            "type.wildcard_missing_bound",
                            &current_path,
                            "a variant wildcard requires a bound",
                        );
                    }
                    if let Some(bound) = bound {
                        stack.push((bound, depth + 1, format!("{current_path}.bound")));
                    }
                }
                TypeRef::Tuple { elements } => {
                    if elements.is_empty() && self.language == "rust" {
                        self.rust_contract_version(&current_path);
                    } else if elements.is_empty() {
                        self.error(
                            "type.empty_tuple",
                            &current_path,
                            "tuple types must contain at least one element",
                        );
                    }
                    for (index, element) in elements.iter().enumerate().rev() {
                        stack.push((
                            element,
                            depth + 1,
                            format!("{current_path}.elements[{index}]"),
                        ));
                    }
                }
                TypeRef::Function { parameters, result } => {
                    if let Some(result) = result {
                        stack.push((result, depth + 1, format!("{current_path}.result")));
                    }
                    let mut parameter_names = HashSet::new();
                    for (index, parameter) in parameters.iter().enumerate().rev() {
                        let parameter_path = format!("{current_path}.parameters[{index}]");
                        if let Some(name) = &parameter.name {
                            self.language_identifier(&format!("{parameter_path}.name"), name);
                            if !parameter_names.insert(name) {
                                self.error(
                                    "parameter.duplicate",
                                    format!("{parameter_path}.name"),
                                    format!("duplicate parameter `{name}`"),
                                );
                            }
                        }
                        stack.push((
                            &parameter.r#type,
                            depth + 1,
                            format!("{parameter_path}.type"),
                        ));
                    }
                }
                TypeRef::Unknown => {
                    if self.predates_schema(UNKNOWN_TYPE_MIN_SCHEMA_VERSION) {
                        self.error(
                            "schema.unknown_type_version",
                            &current_path,
                            format!(
                                "unknown type references require schema version {UNKNOWN_TYPE_MIN_SCHEMA_VERSION}"
                            ),
                        );
                    }
                }
            }
        }
    }

    fn rule(&mut self, path: &str, rule: &GeneratorRule) {
        self.stable_id(&format!("{path}.id"), &rule.id);
        match &rule.trigger {
            RuleTrigger::LanguageConstruct { construct } => {
                self.stable_component(&format!("{path}.trigger.construct"), construct);
            }
            RuleTrigger::Annotation { name }
            | RuleTrigger::MacroInvocation { name }
            | RuleTrigger::GeneratorInvocation { name } => {
                self.qualified_name(&format!("{path}.trigger.name"), name);
            }
            RuleTrigger::AnnotatedField {
                annotation,
                value,
                excluded_annotations,
                owner_annotation_path,
            } => {
                self.qualified_name(&format!("{path}.trigger.annotation"), annotation);
                if value.as_ref().is_some_and(String::is_empty) {
                    self.error(
                        "trigger.empty_annotation_value",
                        format!("{path}.trigger.value"),
                        "an annotation value must not be empty",
                    );
                }
                for (index, excluded) in excluded_annotations.iter().enumerate() {
                    self.qualified_name(
                        &format!("{path}.trigger.excluded_annotations[{index}]"),
                        excluded,
                    );
                }
                if owner_annotation_path.is_empty() {
                    self.error(
                        "trigger.empty_owner_annotation_path",
                        format!("{path}.trigger.owner_annotation_path"),
                        "owner annotation path must contain at least one identifier",
                    );
                }
                for (index, segment) in owner_annotation_path.iter().enumerate() {
                    self.language_identifier(
                        &format!("{path}.trigger.owner_annotation_path[{index}]"),
                        segment,
                    );
                }
            }
            RuleTrigger::ResolvedOwner { owner } => {
                self.qualified_name(&format!("{path}.trigger.owner"), owner);
            }
            RuleTrigger::ResolvedCall { owner, name } => {
                self.qualified_name(&format!("{path}.trigger.owner"), owner);
                self.language_identifier(&format!("{path}.trigger.name"), name);
            }
        }
        let mut captures = HashMap::new();
        for (index, capture) in rule.captures.iter().enumerate() {
            let capture_path = format!("{path}.captures[{index}].name");
            self.stable_component(&capture_path, &capture.name);
            self.capture_binding(&format!("{path}.captures[{index}]"), capture, &rule.trigger);
            if captures.insert(capture.name.as_str(), capture).is_some() {
                self.error(
                    "capture.duplicate",
                    capture_path,
                    format!("duplicate capture `{}`", capture.name),
                );
            }
        }
        if rule.emissions.is_empty() {
            self.error(
                "rule.no_emissions",
                format!("{path}.emissions"),
                "a generator rule must emit at least one fact",
            );
        }
        for (index, emission) in rule.emissions.iter().enumerate() {
            let emission_path = format!("{path}.emissions[{index}]");
            match emission {
                RuleEmission::Declaration {
                    id,
                    name,
                    anchor,
                    declaration,
                } => {
                    self.template(
                        &format!("{emission_path}.id"),
                        id,
                        &captures,
                        TemplatePosition::StableId,
                    );
                    self.template(
                        &format!("{emission_path}.name"),
                        name,
                        &captures,
                        TemplatePosition::LanguageName,
                    );
                    if let Some(anchor) = anchor {
                        if !matches!(anchor, TemplateExpression::Capture { .. }) {
                            self.error(
                                "anchor.unsupported_expression",
                                format!("{emission_path}.anchor"),
                                "an authored anchor must be one direct capture",
                            );
                        }
                        self.template(
                            &format!("{emission_path}.anchor"),
                            anchor,
                            &captures,
                            TemplatePosition::LanguageName,
                        );
                    }
                    match declaration {
                        EmittedDeclaration::Type {
                            type_kind,
                            is_sealed,
                            is_final,
                            type_parameters,
                            hierarchy,
                            extension_surfaces,
                            ..
                        } => {
                            self.class_finality(
                                &format!("{emission_path}.declaration"),
                                *type_kind,
                                *is_sealed,
                                *is_final,
                            );
                            for (parameter_index, parameter) in type_parameters.iter().enumerate() {
                                self.template(
                                    &format!(
                                        "{emission_path}.declaration.type_parameters[{parameter_index}]"
                                    ),
                                    parameter,
                                    &captures,
                                    TemplatePosition::LanguageName,
                                );
                            }
                            for (hierarchy_index, hierarchy) in hierarchy.iter().enumerate() {
                                self.template_type(
                                    &format!(
                                        "{emission_path}.declaration.hierarchy[{hierarchy_index}].target"
                                    ),
                                    &hierarchy.target,
                                    &captures,
                                );
                            }
                            for (surface_index, surface) in extension_surfaces.iter().enumerate() {
                                self.template(
                                    &format!(
                                        "{emission_path}.declaration.extension_surfaces[{surface_index}]"
                                    ),
                                    surface,
                                    &captures,
                                    TemplatePosition::LanguageName,
                                );
                            }
                        }
                        EmittedDeclaration::Member {
                            owner,
                            member_kind,
                            signature,
                            ..
                        } => {
                            if let Some(owner) = owner {
                                self.template(
                                    &format!("{emission_path}.declaration.owner"),
                                    owner,
                                    &captures,
                                    TemplatePosition::StableId,
                                );
                            } else if !matches!(
                                member_kind,
                                MemberKind::Function | MemberKind::Macro
                            ) {
                                self.error(
                                    "declaration.owner_required",
                                    format!("{emission_path}.declaration.owner"),
                                    "only top-level functions and macros can omit an owner",
                                );
                            }
                            if let Some(signature) = signature {
                                self.template_signature(
                                    &format!("{emission_path}.declaration.signature"),
                                    signature,
                                    &captures,
                                );
                            }
                        }
                    }
                }
                RuleEmission::Alias { id, from, to }
                | RuleEmission::Relation { id, from, to, .. } => {
                    self.template(
                        &format!("{emission_path}.id"),
                        id,
                        &captures,
                        TemplatePosition::StableId,
                    );
                    self.template(
                        &format!("{emission_path}.from"),
                        from,
                        &captures,
                        TemplatePosition::StableId,
                    );
                    self.template(
                        &format!("{emission_path}.to"),
                        to,
                        &captures,
                        TemplatePosition::StableId,
                    );
                }
            }
        }
    }

    fn capture_binding(&mut self, path: &str, capture: &CaptureDeclaration, trigger: &RuleTrigger) {
        let expected_kind = match capture.binding.projection {
            CaptureProjection::Name => CaptureValueKind::Identifier,
            CaptureProjection::StableId => CaptureValueKind::StableId,
            CaptureProjection::Type => CaptureValueKind::Type,
            CaptureProjection::Text => CaptureValueKind::String,
            CaptureProjection::Path => CaptureValueKind::Path,
        };
        if capture.value_kind != expected_kind {
            self.error(
                "capture.binding_type_mismatch",
                format!("{path}.value_kind"),
                format!(
                    "binding projection requires value kind `{}`",
                    capture_value_kind_name(expected_kind)
                ),
            );
        }
        let expected_cardinality = match capture.binding.source {
            CaptureSource::MatchedNode
            | CaptureSource::EnclosingDeclaration
            | CaptureSource::OwningType
            | CaptureSource::ResolvedOwner => CaptureCardinality::One,
            CaptureSource::OwnedFields | CaptureSource::OwnedMutableFields => {
                CaptureCardinality::Many
            }
            CaptureSource::OwnedUninitializedFinalFields => CaptureCardinality::Group,
            CaptureSource::Argument { .. } | CaptureSource::AnnotationArgument { .. } => {
                CaptureCardinality::Optional
            }
            CaptureSource::Arguments { .. } => CaptureCardinality::Many,
        };
        if capture.cardinality != expected_cardinality {
            self.error(
                "capture.binding_cardinality_mismatch",
                format!("{path}.cardinality"),
                format!(
                    "capture source requires cardinality `{}`",
                    capture_cardinality_name(expected_cardinality)
                ),
            );
        }
        let compatible = match capture.binding.source {
            CaptureSource::AnnotationArgument { .. } => {
                matches!(trigger, RuleTrigger::Annotation { .. })
            }
            CaptureSource::Argument { .. } | CaptureSource::Arguments { .. } => matches!(
                trigger,
                RuleTrigger::LanguageConstruct { .. }
                    | RuleTrigger::MacroInvocation { .. }
                    | RuleTrigger::GeneratorInvocation { .. }
                    | RuleTrigger::ResolvedCall { .. }
            ),
            CaptureSource::ResolvedOwner => matches!(
                trigger,
                RuleTrigger::ResolvedOwner { .. } | RuleTrigger::ResolvedCall { .. }
            ),
            CaptureSource::MatchedNode
            | CaptureSource::EnclosingDeclaration
            | CaptureSource::OwningType
            | CaptureSource::OwnedFields
            | CaptureSource::OwnedMutableFields
            | CaptureSource::OwnedUninitializedFinalFields => true,
        };
        if !compatible {
            self.error(
                "capture.binding_incompatible_trigger",
                format!("{path}.binding.source"),
                "capture source is not available from this trigger kind",
            );
        }
        if let CaptureSource::AnnotationArgument { name } = &capture.binding.source {
            self.language_identifier(&format!("{path}.binding.source.name"), name);
        }
    }

    fn template_signature(
        &mut self,
        path: &str,
        signature: &TemplateSignature,
        captures: &HashMap<&str, &CaptureDeclaration>,
    ) {
        for (index, parameter) in signature.type_parameters.iter().enumerate() {
            self.template(
                &format!("{path}.type_parameters[{index}]"),
                parameter,
                captures,
                TemplatePosition::LanguageName,
            );
        }
        for (index, parameter) in signature.parameters.iter().enumerate() {
            self.template(
                &format!("{path}.parameters[{index}].name"),
                &parameter.name,
                captures,
                TemplatePosition::LanguageName,
            );
            self.template_type(
                &format!("{path}.parameters[{index}].type"),
                &parameter.r#type,
                captures,
            );
        }
        for (index, parameter) in signature.repeated_parameters.iter().enumerate() {
            self.template(
                &format!("{path}.repeated_parameters[{index}].name"),
                &parameter.name,
                captures,
                TemplatePosition::LanguageName,
            );
            self.template_type(
                &format!("{path}.repeated_parameters[{index}].type"),
                &parameter.r#type,
                captures,
            );
        }
        if let Some(returns) = &signature.returns {
            self.template_type(&format!("{path}.returns"), returns, captures);
        }
    }

    fn template_type(
        &mut self,
        path: &str,
        root: &TemplateTypeRef,
        captures: &HashMap<&str, &CaptureDeclaration>,
    ) {
        let mut stack = vec![(root, 1usize, path.to_owned())];
        while let Some((reference, depth, current_path)) = stack.pop() {
            self.census.max_depth = self.census.max_depth.max(depth);
            if depth > self.limits.max_depth {
                self.refuse(
                    "limit.template_type_depth",
                    current_path,
                    format!(
                        "template type nesting exceeds depth {}",
                        self.limits.max_depth
                    ),
                );
                continue;
            }
            match reference {
                TemplateTypeRef::Named {
                    name, arguments, ..
                } => {
                    self.template(
                        &format!("{current_path}.name"),
                        name,
                        captures,
                        TemplatePosition::LanguageName,
                    );
                    for (index, argument) in arguments.iter().enumerate().rev() {
                        stack.push((
                            argument,
                            depth + 1,
                            format!("{current_path}.arguments[{index}]"),
                        ));
                    }
                }
                TemplateTypeRef::Capture { name } => match captures.get(name.as_str()) {
                    None => self.error(
                        "capture.unknown",
                        format!("{current_path}.name"),
                        format!("unknown capture `{name}`"),
                    ),
                    Some(capture) if capture.value_kind != CaptureValueKind::Type => self.error(
                        "capture.type_mismatch",
                        format!("{current_path}.name"),
                        format!("capture `{name}` is not a type capture"),
                    ),
                    Some(capture) if capture.cardinality == CaptureCardinality::Optional => self
                        .error(
                            "capture.cardinality",
                            format!("{current_path}.name"),
                            format!("capture `{name}` must have cardinality `one` here"),
                        ),
                    Some(_) => {}
                },
                TemplateTypeRef::Array { element } | TemplateTypeRef::ByRef { element } => {
                    stack.push((element, depth + 1, format!("{current_path}.element")))
                }
            }
        }
    }

    fn template(
        &mut self,
        path: &str,
        root: &TemplateExpression,
        captures: &HashMap<&str, &CaptureDeclaration>,
        position: TemplatePosition,
    ) {
        if matches!(position, TemplatePosition::StableId) {
            if let Some(depth) =
                stable_id_template_has_valid_boundaries(root, self.limits.max_depth)
            {
                self.census.max_depth = self.census.max_depth.max(depth);
            } else {
                self.error(
                    "template.invalid_identifier_boundary",
                    path,
                    "stable-id templates must begin and end with a lowercase ASCII alphanumeric",
                );
            }
        }
        let mut stack = vec![(root, 1usize, path.to_owned(), true, position)];
        while let Some((expression, depth, current_path, is_root, position)) = stack.pop() {
            self.census.max_depth = self.census.max_depth.max(depth);
            if depth > self.limits.max_depth {
                self.refuse(
                    "limit.template_depth",
                    current_path,
                    format!("template nesting exceeds depth {}", self.limits.max_depth),
                );
                continue;
            }
            match expression {
                TemplateExpression::Literal { value } => {
                    self.text(&format!("{current_path}.value"), value);
                    match position {
                        TemplatePosition::StableId
                            if is_root && validate_identifier(value, 256, true).is_err() =>
                        {
                            self.error(
                                "template.invalid_identifier_literal",
                                format!("{current_path}.value"),
                                "literal used as a stable id is not valid",
                            );
                        }
                        TemplatePosition::StableId if !is_root && !is_stable_id_fragment(value) => {
                            self.error(
                                "template.invalid_identifier_literal",
                                format!("{current_path}.value"),
                                "stable-id fragments may contain only lowercase ASCII alphanumerics, dot, dash, or underscore",
                            );
                        }
                        TemplatePosition::LanguageName if !is_language_name_fragment(value) => {
                            self.error(
                                "template.invalid_name_literal",
                                format!("{current_path}.value"),
                                "language-name fragments must be printable and contain no whitespace",
                            );
                        }
                        _ => {}
                    }
                }
                TemplateExpression::Capture { name } => match captures.get(name.as_str()) {
                    None => self.error(
                        "capture.unknown",
                        format!("{current_path}.name"),
                        format!("unknown capture `{name}`"),
                    ),
                    Some(capture) if capture.cardinality == CaptureCardinality::Optional => self
                        .error(
                            "capture.cardinality",
                            format!("{current_path}.name"),
                            format!("capture `{name}` must have cardinality `one` here"),
                        ),
                    Some(capture)
                        if matches!(position, TemplatePosition::StableId)
                            && capture.value_kind != CaptureValueKind::StableId =>
                    {
                        self.error(
                            "capture.type_mismatch",
                            format!("{current_path}.name"),
                            format!("capture `{name}` is not a stable-id capture"),
                        );
                    }
                    Some(capture)
                        if matches!(position, TemplatePosition::LanguageName)
                            && !matches!(
                                capture.value_kind,
                                CaptureValueKind::Identifier | CaptureValueKind::StableId
                            ) =>
                    {
                        self.error(
                            "capture.type_mismatch",
                            format!("{current_path}.name"),
                            format!("capture `{name}` is not an identifier capture"),
                        );
                    }
                    Some(_) => {}
                },
                TemplateExpression::Concat { values } => {
                    if values.is_empty() {
                        self.error(
                            "template.empty_concat",
                            &current_path,
                            "concat must contain at least one expression",
                        );
                    }
                    for (index, value) in values.iter().enumerate().rev() {
                        stack.push((
                            value,
                            depth + 1,
                            format!("{current_path}.values[{index}]"),
                            false,
                            position,
                        ));
                    }
                }
                TemplateExpression::Transform { transform, value } => {
                    if matches!(position, TemplatePosition::StableId)
                        && matches!(
                            transform,
                            AsciiTransform::Uppercase
                                | AsciiTransform::PascalCase
                                | AsciiTransform::CamelCase
                        )
                    {
                        self.error(
                            "template.unsupported_transform",
                            format!("{current_path}.transform"),
                            "this transform can emit characters forbidden in stable ids",
                        );
                    }
                    stack.push((
                        value,
                        depth + 1,
                        format!("{current_path}.value"),
                        is_root,
                        position,
                    ))
                }
                TemplateExpression::Conditional {
                    condition,
                    then_value,
                    else_value,
                } => {
                    let (left, right) = match condition {
                        crate::analyzer::semantic_model::TemplateCondition::Equals {
                            left,
                            right,
                        } => (left, right),
                        crate::analyzer::semantic_model::TemplateCondition::StartsWith {
                            value,
                            prefix,
                        } => (value, prefix),
                    };
                    stack.push((
                        else_value,
                        depth + 1,
                        format!("{current_path}.else"),
                        is_root,
                        position,
                    ));
                    stack.push((
                        then_value,
                        depth + 1,
                        format!("{current_path}.then"),
                        is_root,
                        position,
                    ));
                    stack.push((
                        right,
                        depth + 1,
                        format!("{current_path}.condition.right"),
                        false,
                        TemplatePosition::Condition,
                    ));
                    stack.push((
                        left,
                        depth + 1,
                        format!("{current_path}.condition.left"),
                        false,
                        TemplatePosition::Condition,
                    ));
                }
            }
        }
    }

    fn locator(&mut self, path: &str, locator: &Locator) {
        match locator {
            Locator::Source {
                path: value,
                symbol,
            } => {
                self.locator_path(&format!("{path}.path"), value);
                if let Some(symbol) = symbol {
                    self.text(&format!("{path}.symbol"), symbol);
                }
            }
            Locator::Artifact {
                path: value,
                symbol,
            } => {
                self.locator_path(&format!("{path}.path"), value);
                self.text(&format!("{path}.symbol"), symbol);
            }
            Locator::Interchange {
                path: value,
                symbol,
                identity,
                ..
            } => {
                self.locator_path(&format!("{path}.path"), value);
                self.text(&format!("{path}.symbol"), symbol);
                if let Err(message) =
                    crate::analyzer::semantic_model::csmi::python::validate_identity(identity)
                {
                    self.error("locator.interchange_identity", path, message);
                }
            }
        }
    }

    /// A guard names activation targets, so its target names obey the same
    /// text rules as the activation selectors they are compared against.
    fn declaration_guard(&mut self, path: &str, guard: Option<&DeclarationGuard>) {
        let Some(guard) = guard else {
            return;
        };
        for (field, targets) in [
            ("required_targets", &guard.required_targets),
            ("excluded_targets", &guard.excluded_targets),
        ] {
            for (index, target) in targets.iter().enumerate() {
                self.text(&format!("{path}.guard.{field}[{index}]"), target);
            }
        }
    }

    fn stable_id(&mut self, path: &str, value: &str) {
        if let Err(error) = validate_identifier(value, MAX_STABLE_ID_BYTES, true) {
            self.error("identifier.invalid", path, error.to_string());
        }
        if let Some(first_path) = self.stable_ids.insert(value.to_owned(), path.to_owned()) {
            self.error(
                "identifier.duplicate",
                path,
                format!("stable id `{value}` was already declared at {first_path}"),
            );
        }
    }

    fn stable_component(&mut self, path: &str, value: &str) {
        if let Err(error) = validate_identifier(value, MAX_STABLE_ID_BYTES, true) {
            self.error("identifier.invalid", path, error.to_string());
        }
    }

    fn stable_reference(&mut self, path: &str, value: &str) {
        if let Err(error) = validate_identifier(value, MAX_STABLE_ID_BYTES, true) {
            self.error("identifier.invalid_reference", path, error.to_string());
        }
    }

    fn language_identifier(&mut self, path: &str, value: &str) {
        self.text(path, value);
        let scala_escaped = value
            .strip_prefix('`')
            .and_then(|value| value.strip_suffix('`'))
            .is_some_and(|value| {
                !value.is_empty()
                    && !value
                        .chars()
                        .any(|character| character == '`' || character.is_control())
            });
        if !scala_escaped
            && value
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            self.error(
                "name.invalid_identifier",
                path,
                "language identifiers must contain no whitespace or control characters unless enclosed in Scala backticks",
            );
        }
    }

    fn qualified_name(&mut self, path: &str, value: &str) {
        self.text(path, value);
        if value.trim().is_empty() || value.chars().any(char::is_whitespace) {
            self.error(
                "name.invalid",
                path,
                "qualified names must be non-empty and contain no whitespace",
            );
        }
    }

    fn unique_names(&mut self, path: &str, values: &[String]) {
        let mut seen = HashSet::new();
        for (index, value) in values.iter().enumerate() {
            self.language_identifier(&format!("{path}[{index}]"), value);
            if !seen.insert(value) {
                self.error(
                    "name.duplicate",
                    format!("{path}[{index}]"),
                    format!("duplicate name `{value}`"),
                );
            }
        }
    }

    fn version(&mut self, path: &str, value: &str) {
        self.text(path, value);
        if Version::parse(value).is_err() {
            self.error("version.invalid", path, "expected a semantic version");
        }
    }

    fn version_requirement(&mut self, path: &str, value: &str) {
        self.text(path, value);
        if VersionReq::parse(value).is_err() {
            self.error(
                "version.invalid_requirement",
                path,
                "expected a semantic-version requirement",
            );
        }
    }

    fn text(&mut self, path: &str, value: &str) {
        self.census.max_text_bytes = self.census.max_text_bytes.max(value.len());
        if value.is_empty() {
            self.error("text.empty", path, "value must not be empty");
        }
        if value.len() > self.limits.max_text_bytes {
            self.refuse(
                "limit.text_bytes",
                path,
                format!("text exceeds {} bytes", self.limits.max_text_bytes),
            );
        }
        if value.contains('\0') {
            self.error("text.nul", path, "text must not contain NUL characters");
        }
    }

    fn rust_reexport_path(&mut self, path: &str, value: &str) {
        self.text(path, value);
        let segments = value.split('.').collect::<Vec<_>>();
        if segments.len() > 64 {
            self.error(
                "rust_external_reexports.path_segments",
                path,
                "path exceeds 64 segments",
            );
        }
        for (index, segment) in segments.iter().enumerate() {
            self.text(&format!("{path}[{index}]"), segment);
        }
    }

    fn rust_reexport_target(&mut self, path: &str, target: &RustExternalReexportTarget) {
        self.text(path, &target.path.join("."));
        self.text(
            &format!("{path}.external_crate_name"),
            &target.external_crate_name,
        );
        if target.path.is_empty()
            || target.path.len() > 64
            || target.path.first() != Some(&target.external_crate_name)
        {
            self.error(
                "rust_external_reexports.target_path",
                path,
                "invalid external target path",
            );
        }
        for (index, segment) in target.path.iter().enumerate() {
            self.text(&format!("{path}.path[{index}]"), segment);
            if !rust_reexport_target_segment_valid(segment) {
                self.error(
                    "rust_external_reexports.target_path",
                    format!("{path}.path[{index}]"),
                    "target path segment must not contain a dot",
                );
            }
        }
    }

    fn locator_path(&mut self, path: &str, value: &str) {
        self.text(path, value);
        if !is_canonical_relative_path(value) {
            self.error(
                "locator.invalid_path",
                path,
                "locator paths must be relative canonical slash-separated paths",
            );
        }
    }

    fn refuse(
        &mut self,
        code: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.refused = true;
        self.error(code, path, message);
    }

    fn error(
        &mut self,
        code: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.diagnostics
            .push(Diagnostic::error(code, path, message));
    }

    fn class_finality(
        &mut self,
        path: &str,
        kind: TypeKind,
        is_sealed: bool,
        is_final: Option<bool>,
    ) {
        if is_final.is_some() && self.predates_schema(CLASS_FINALITY_MIN_SCHEMA_VERSION) {
            self.error(
                "declaration.finality_schema_version",
                format!("{path}.is_final"),
                format!("is_final requires schema version {CLASS_FINALITY_MIN_SCHEMA_VERSION}"),
            );
        }
        if self.schema_version >= CLASS_FINALITY_MIN_SCHEMA_VERSION
            && brokk_bifrost_core::analyzer::model::semantic_pack_realm(&self.language) == "jvm"
            && is_final == Some(true)
            && (is_sealed || !matches!(kind, TypeKind::Class | TypeKind::Record | TypeKind::Enum))
        {
            self.error(
                "declaration.finality_shape",
                format!("{path}.is_final"),
                "a final JVM type must be a class, record or enum without sealed inheritance",
            );
        }
    }

    /// Records that the pack uses a field introduced in schema `minimum` and
    /// returns whether the pack declares an older version. Every per-field
    /// version gate goes through here, so the walk that enforces the gates
    /// also yields the lowest version a pack can be written at (#6251).
    fn predates_schema(&mut self, minimum: u32) -> bool {
        self.required_schema_version = self.required_schema_version.max(minimum);
        self.schema_version < minimum
    }

    /// A reader that accepts more than one schema version must still hold each
    /// pack to the shape its own version number promises. A version-two reader
    /// rejects unknown fields, so a version-two pack carrying `ambient_use`
    /// would load here and fail there, which is the failure the new version
    /// number exists to prevent.
    fn ambient_use_version(&mut self, fact_path: &str) {
        if self.predates_schema(AMBIENT_USE_MIN_SCHEMA_VERSION) {
            self.error(
                "schema.ambient_use_requires_version",
                format!("{fact_path}.ambient_use"),
                format!(
                    "ambient_use requires schema version {AMBIENT_USE_MIN_SCHEMA_VERSION}, found {}",
                    self.schema_version
                ),
            );
        }
    }
}

fn runtime_active_set_digest(exposure_ids: &[String]) -> String {
    let encoded = serde_json::to_vec(exposure_ids)
        .expect("runtime exposure identifiers are always JSON serializable");
    let mut digest = Sha256::new();
    digest.update(encoded);
    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&digest.finalize().into())
}

/// Whether one activation selector binds exactly the artifact applicability a
/// runtime record claims.
///
/// A record that claims no artifact is bound by a selector that carries no
/// artifact evidence: the reviewed contract is a property of the language, so
/// a selector naming a distribution would bind a claim the record never made.
fn runtime_artifact_matches_selector(
    runtime: &RuntimeApplicability,
    selector: &ActivationSelector,
) -> bool {
    let (Some(artifact), Some(artifact_digest)) = (
        runtime.runtime_artifact.as_deref(),
        runtime.runtime_artifact_digest.as_deref(),
    ) else {
        return selector.artifact_sha256.is_none() && selector.package.is_none();
    };
    if selector.artifact_sha256.as_deref() != Some(artifact_digest) {
        return false;
    }
    runtime_artifact_coordinate_matches(artifact, selector)
}

fn runtime_artifact_coordinate_matches(artifact: &str, selector: &ActivationSelector) -> bool {
    let Some(package) = selector.package.as_ref() else {
        return false;
    };
    if package.version.is_none() && package.name == artifact {
        return true;
    }
    let Some(raw) = artifact.strip_prefix("pkg:maven/") else {
        return false;
    };
    let Some((coordinate, version)) = raw.split_once('@') else {
        return false;
    };
    let Some((group, artifact)) = coordinate.rsplit_once('/') else {
        return false;
    };
    package.name == format!("{group}:{artifact}") && package.version.as_deref() == Some(version)
}

fn cpp_signature_matches_operation(
    operation: CppSpecialMemberOperation,
    signature: &CppCallableSignature,
    owner: &str,
) -> bool {
    match operation {
        CppSpecialMemberOperation::CopyConstructor => {
            signature.callable_kind == CppCallableKind::Constructor
                && signature.receiver.is_none()
                && signature.result.is_none()
                && signature.parameters.len() == 1
                && cpp_reference_to_owner(
                    &signature.parameters[0],
                    CppReferenceKind::Lvalue,
                    true,
                    owner,
                )
        }
        CppSpecialMemberOperation::CopyAssignment => {
            signature.callable_kind == CppCallableKind::Method
                && signature.receiver.as_ref().is_some_and(|value| {
                    cpp_reference_to_owner(value, CppReferenceKind::Lvalue, false, owner)
                })
                && signature.parameters.len() == 1
                && cpp_reference_to_owner(
                    &signature.parameters[0],
                    CppReferenceKind::Lvalue,
                    true,
                    owner,
                )
                && signature.result.as_ref().is_some_and(|value| {
                    cpp_reference_to_owner(value, CppReferenceKind::Lvalue, false, owner)
                })
        }
        CppSpecialMemberOperation::MoveConstructor => {
            signature.callable_kind == CppCallableKind::Constructor
                && signature.receiver.is_none()
                && signature.result.is_none()
                && signature.parameters.len() == 1
                && cpp_reference_to_owner(
                    &signature.parameters[0],
                    CppReferenceKind::Rvalue,
                    false,
                    owner,
                )
        }
    }
}

fn cpp_reference_to_owner(
    value: &CppCanonicalType,
    expected_kind: CppReferenceKind,
    expect_const: bool,
    owner: &str,
) -> bool {
    let CppCanonicalType::Reference {
        reference_kind,
        referent,
    } = value
    else {
        return false;
    };
    if *reference_kind != expected_kind {
        return false;
    }
    let referent = if expect_const {
        let CppCanonicalType::Qualified { qualifiers, r#type } = referent.as_ref() else {
            return false;
        };
        if qualifiers.as_slice() != [CppTypeQualifier::Const] {
            return false;
        }
        r#type.as_ref()
    } else {
        referent.as_ref()
    };
    matches!(referent, CppCanonicalType::Declared { symbol } if symbol == owner)
}

#[derive(Debug, Clone, Copy)]
enum TemplatePosition {
    StableId,
    LanguageName,
    Condition,
}

fn is_stable_id_fragment(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
        })
}

fn is_language_name_fragment(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|character| !character.is_control() && !character.is_whitespace())
}

fn stable_id_template_has_valid_boundaries(
    expression: &TemplateExpression,
    max_depth: usize,
) -> Option<usize> {
    let first = stable_id_template_boundary(expression, true, max_depth)?;
    let last = stable_id_template_boundary(expression, false, max_depth)?;
    Some(first.max(last))
}

fn stable_id_template_boundary(
    mut expression: &TemplateExpression,
    first: bool,
    max_depth: usize,
) -> Option<usize> {
    for depth in 1..=max_depth {
        match expression {
            TemplateExpression::Literal { value } => {
                let boundary = if first {
                    value.as_bytes().first()
                } else {
                    value.as_bytes().last()
                };
                return boundary
                    .filter(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                    .map(|_| depth);
            }
            TemplateExpression::Capture { .. } => return Some(depth),
            TemplateExpression::Concat { values } => {
                let next = if first { values.first() } else { values.last() };
                expression = next?;
            }
            TemplateExpression::Transform { value, .. } => expression = value,
            TemplateExpression::Conditional {
                then_value,
                else_value,
                ..
            } => {
                let then_depth = stable_id_template_boundary(then_value, first, max_depth)?;
                let else_depth = stable_id_template_boundary(else_value, first, max_depth)?;
                return Some(depth.max(then_depth).max(else_depth));
            }
        }
    }
    None
}

fn capture_value_kind_name(kind: CaptureValueKind) -> &'static str {
    match kind {
        CaptureValueKind::Identifier => "identifier",
        CaptureValueKind::StableId => "stable_id",
        CaptureValueKind::Type => "type",
        CaptureValueKind::String => "string",
        CaptureValueKind::Path => "path",
    }
}

fn capture_cardinality_name(cardinality: CaptureCardinality) -> &'static str {
    match cardinality {
        CaptureCardinality::One => "one",
        CaptureCardinality::Optional => "optional",
        CaptureCardinality::Many => "many",
        CaptureCardinality::Group => "group",
    }
}

/// The path shape every pack locator and carried-source entry must have: a
/// relative, canonical, slash-separated path with no prefix, root, empty,
/// `.` or `..` component, or backslash. The check reads the string itself:
/// `Path::components` would normalize `src/./a.rs` and `src//a.rs`, which a
/// locator index keyed by the exact spelling could then never match.
#[doc(hidden)]
pub fn is_canonical_relative_path(value: &str) -> bool {
    !has_portable_windows_path_prefix(value)
        && !value.contains('\\')
        && value
            .split('/')
            .all(|component| !component.is_empty() && component != "." && component != "..")
}

// Use the same neutral semantic checks for native producer payloads and imported
// wire payloads. IDs stay native-local here; no display-name identity is created.
fn validate_native_profile_contracts(pack: &AuthoredSemanticModelPack) -> Vec<Diagnostic> {
    let model = native_contract_model(pack);
    let mut diagnostics =
        crate::analyzer::semantic_model::csmi::validate_native_deferred_yield_model(&model)
            .into_iter()
            .chain(
                crate::analyzer::semantic_model::csmi::validate_native_conditional_type_model(
                    &model,
                ),
            )
            .map(|diagnostic| {
                Diagnostic::error(diagnostic.code, diagnostic.path, diagnostic.message)
            })
            .collect::<Vec<_>>();
    for shard in &pack.shards {
        let Some(runtime_contracts) = &shard.runtime_contracts else {
            continue;
        };
        if let Err(errors) = runtime_contracts.validate() {
            diagnostics.extend(errors.into_iter().map(|diagnostic| {
                Diagnostic::error(
                    diagnostic.code,
                    format!(
                        "$.shards[{}/runtime_contracts]{}",
                        shard.id, diagnostic.path
                    ),
                    diagnostic.message,
                )
            }));
        }
    }
    diagnostics
}

fn native_contract_model(
    pack: &AuthoredSemanticModelPack,
) -> crate::analyzer::semantic_model::csmi::CsmiSemanticModel {
    use crate::analyzer::semantic_model::csmi::*;
    use serde_json::json;

    let mut declarations = Vec::new();
    let mut completeness = Vec::new();
    let mut occupied_declaration_symbols = pack
        .shards
        .iter()
        .filter_map(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, members, .. } => Some(
                types
                    .iter()
                    .map(|ty| ty.id.clone())
                    .chain(members.iter().map(|member| member.id.clone())),
            ),
            _ => None,
        })
        .flatten()
        .collect::<HashSet<_>>();
    let mut next_binder_id = 0usize;
    let mut generic_parameters = HashMap::new();
    let mut generic_binders = HashMap::new();
    for ty in pack
        .shards
        .iter()
        .filter_map(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, .. } => Some(types),
            _ => None,
        })
        .flatten()
    {
        let binders = native_generic_binder_symbols(
            ty.type_parameters.len(),
            &mut occupied_declaration_symbols,
            &mut next_binder_id,
        );
        generic_parameters.insert(ty.id.clone(), ty.type_parameters.clone());
        generic_binders.insert(ty.id.clone(), binders);
    }
    for shard in &pack.shards {
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &shard.payload else {
            continue;
        };
        for ty in types {
            let category = if ty.type_kind == TypeKind::Module {
                "namespace"
            } else {
                "type"
            };
            let mut declaration = json!({"symbol":ty.id,"category":category});
            if let Some(binders) = generic_binders.get(&ty.id) {
                declaration["genericParameters"] = native_generic_parameters(binders);
                for symbol in binders {
                    declarations.push(json!({
                        "symbol":symbol,
                        "category":"type-parameter",
                    }));
                }
            }
            declarations.push(declaration);
        }
        for member in members {
            let mut declaration =
                json!({"symbol":member.id,"category":"callable","owner":member.owner});
            if let Some(signature) = &member.signature {
                let parameters: Vec<_> = signature.parameters.iter().enumerate().map(|(position, parameter)| {
                    json!({"position":position,"binding":"positional-only","required":!parameter.optional})
                }).collect();
                let results: Vec<_> = signature
                    .returns
                    .iter()
                    .map(|_| json!({"position":0}))
                    .collect();
                let mut shape = json!({"kind":"method","parameters":parameters,"results":results});
                if member.receiver.is_some() {
                    shape["receiver"] = native_receiver_reference(
                        &member.owner,
                        generic_binders
                            .get(&member.owner)
                            .map(Vec::as_slice)
                            .unwrap_or_default(),
                    );
                }
                declaration["callable"] = shape;
            }
            declarations.push(declaration);
            let (status, limitations) = match &member.locator {
                Locator::Interchange {
                    callable_shape_evidence: Some(evidence),
                    ..
                } => (
                    evidence.statement.status,
                    evidence.statement.limitations.clone(),
                ),
                _ => (
                    if member.callable_family_complete {
                        crate::analyzer::semantic_model::csmi::CsmiCoverageStatus::Complete
                    } else {
                        crate::analyzer::semantic_model::csmi::CsmiCoverageStatus::Partial
                    },
                    Vec::new(),
                ),
            };
            completeness.push(json!({"family":"declaration-aspects","scope":{"symbol":member.id,"aspect":"callable-shape"},"status":status,"limitations":limitations}));
        }
    }
    let mut facts = Vec::new();
    let mut affects = Vec::new();
    let mut scopes = HashMap::new();
    for shard in &pack.shards {
        let Some(payload) = &shard.deferred_yields else {
            continue;
        };
        for fact in &payload.yields {
            let mut payload = fact.payload.clone();
            if let Some(CsmiDeferredYieldSubstitution::ReceiverArguments { declaration }) =
                &payload.receiver_substitution
                && let Some(binders) = generic_binders.get(declaration)
                && let Some(parameters) = generic_parameters.get(declaration)
            {
                remap_native_deferred_parameters(&mut payload, parameters, binders);
            }
            let scope =
                json!({"factory":fact.factory,"resume":fact.resume,"handleType":fact.handle_type});
            facts.push(json!({"vocabulary":CSMI_DEFERRED_YIELD_PROFILE_ID,"version":CSMI_DEFERRED_YIELD_PROFILE_VERSION,"family":"deferred-yields","scope":scope,"payload":payload}));
            let key = (
                fact.factory.clone(),
                fact.resume.clone(),
                fact.handle_type.clone(),
            );
            let complete = fact.coverage == Some(Completeness::Complete);
            scopes
                .entry(key)
                .and_modify(|entry: &mut bool| *entry &= complete)
                .or_insert(complete);
        }
    }
    for ((factory, resume, handle_type), complete) in scopes {
        let scope = json!({"factory":factory,"resume":resume,"handleType":handle_type});
        affects.push(json!({"kind":"fact-family","family":"deferred-yields","scope":scope}));
        completeness.push(json!({"vocabulary":CSMI_DEFERRED_YIELD_PROFILE_ID,"version":CSMI_DEFERRED_YIELD_PROFILE_VERSION,"family":"deferred-yields","scope":scope,"status":if complete {"complete"} else {"partial"}}));
    }
    let mut conditional_affects = Vec::new();
    let mut conditional_scopes = HashMap::new();
    for shard in &pack.shards {
        let Some(payload) = &shard.conditional_type_refinements else {
            continue;
        };
        for fact in &payload.refinements {
            let scope = json!({"callable": fact.payload.callable, "subject": fact.payload.subject});
            let key = serde_json::to_string(&scope).expect("conditional scope serializes");
            let complete = fact.coverage == Some(CsmiCoverageStatus::Complete);
            conditional_scopes
                .entry(key)
                .and_modify(|entry: &mut (serde_json::Value, bool)| entry.1 &= complete)
                .or_insert((scope.clone(), complete));
            facts.push(json!({"vocabulary": CSMI_CONDITIONAL_TYPE_REFINEMENT_PROFILE_ID,
                "version": CSMI_CONDITIONAL_TYPE_REFINEMENT_PROFILE_VERSION,
                "family": CSMI_CONDITIONAL_TYPE_REFINEMENT_FAMILY, "scope": scope, "payload": fact.payload}));
        }
    }
    for (scope, complete) in conditional_scopes.into_values() {
        conditional_affects.push(json!({"kind":"fact-family", "family":CSMI_CONDITIONAL_TYPE_REFINEMENT_FAMILY,"scope":scope}));
        completeness.push(
            json!({"vocabulary":CSMI_CONDITIONAL_TYPE_REFINEMENT_PROFILE_ID,
            "version":CSMI_CONDITIONAL_TYPE_REFINEMENT_PROFILE_VERSION,
            "family":CSMI_CONDITIONAL_TYPE_REFINEMENT_FAMILY,"scope":scope,
            "status":if complete {"complete"} else {"partial"}}),
        );
    }
    let model: CsmiSemanticModel = serde_json::from_value(json!({
        "artifactSelectors":[],"declarations":declarations,"extensionFacts":facts,
        "vocabularyUses":[{"identifier":CSMI_DEFERRED_YIELD_PROFILE_ID,"version":CSMI_DEFERRED_YIELD_PROFILE_VERSION,"schema":CSMI_DEFERRED_YIELD_PROFILE_SCHEMA,"requirement":"required","affects":affects},
            {"identifier":CSMI_CONDITIONAL_TYPE_REFINEMENT_PROFILE_ID,"version":CSMI_CONDITIONAL_TYPE_REFINEMENT_PROFILE_VERSION,"schema":CSMI_CONDITIONAL_TYPE_REFINEMENT_PROFILE_SCHEMA,"requirement":"required","affects":conditional_affects}],
        "completenessStatements":completeness
    })).expect("native declaration shape construction is valid");
    model
}

fn native_generic_binder_symbols(
    count: usize,
    occupied: &mut HashSet<String>,
    next_id: &mut usize,
) -> Vec<String> {
    (0..count)
        .map(|_| {
            loop {
                let symbol = format!("type-parameter.{next_id}");
                *next_id += 1;
                if occupied.insert(symbol.clone()) {
                    break symbol;
                }
            }
        })
        .collect()
}

fn remap_native_deferred_parameters(
    payload: &mut crate::analyzer::semantic_model::csmi::CsmiDeferredYieldPayload,
    parameters: &[String],
    binders: &[String],
) {
    use crate::analyzer::semantic_model::csmi::CsmiDeferredYieldShape;

    use crate::analyzer::semantic_model::csmi::CsmiTypeExpression;

    let owner_binders = parameters
        .iter()
        .zip(binders)
        .map(|(parameter, binder)| (format!("type-parameter.{parameter}"), binder.clone()))
        .collect::<HashMap<_, _>>();
    let mut shapes = payload
        .roots
        .iter_mut()
        .map(|root| &mut root.shape)
        .collect::<Vec<_>>();
    while let Some(shape) = shapes.pop() {
        match shape {
            CsmiDeferredYieldShape::Value { r#type } => {
                let mut types = vec![r#type];
                while let Some(r#type) = types.pop() {
                    match r#type {
                        CsmiTypeExpression::Parameter(parameter) => {
                            if let Some(binder) = owner_binders.get(&parameter.symbol) {
                                parameter.symbol.clone_from(binder);
                            }
                        }
                        CsmiTypeExpression::Reference(reference) => {
                            types.extend(reference.arguments.iter_mut());
                        }
                        CsmiTypeExpression::Unknown(_) | CsmiTypeExpression::Intrinsic(_) => {}
                    }
                }
            }
            CsmiDeferredYieldShape::Product { components } => shapes.extend(components),
            CsmiDeferredYieldShape::Keyed { key, value, .. } => {
                shapes.push(key);
                shapes.push(value);
            }
            CsmiDeferredYieldShape::Unknown { .. } => {}
        }
    }
}

fn native_generic_parameters(binders: &[String]) -> serde_json::Value {
    serde_json::Value::Array(
        binders
            .iter()
            .enumerate()
            .map(|(position, symbol)| {
                serde_json::json!({
                    "position":position,
                    "symbol":symbol,
                    "kind":"type",
                })
            })
            .collect(),
    )
}

fn native_receiver_reference(owner: &str, binders: &[String]) -> serde_json::Value {
    serde_json::json!({
        "kind":"instance",
        "type":{
            "kind":"reference",
            "symbol":owner,
            "arguments":binders.iter().map(|symbol| serde_json::json!({
                "kind":"parameter",
                "symbol":symbol,
            })).collect::<Vec<_>>(),
        },
    })
}

fn runtime_extension_payload_bytes(payload: &serde_json::Value) -> serde_json::Result<usize> {
    serde_json::to_vec(payload).map(|bytes| bytes.len())
}

fn native_profile_depth_within(
    pack: &AuthoredSemanticModelPack,
    max_depth: usize,
) -> Option<usize> {
    let mut shapes = Vec::new();
    let mut types = Vec::new();
    for shard in &pack.shards {
        if let Some(payload) = &shard.deferred_yields {
            for fact in &payload.yields {
                shapes.extend(fact.payload.roots.iter().map(|root| (&root.shape, 0usize)));
            }
        }
    }
    for shard in &pack.shards {
        if let Some(payload) = &shard.conditional_type_refinements {
            for fact in &payload.refinements {
                if let crate::analyzer::semantic_model::csmi::CsmiConditionalTypeOutcome::Supported { target, .. } = &fact.payload.outcome {
                    types.push((target, 0usize));
                }
            }
        }
    }
    native_profile_depth_from_roots(shapes, types, max_depth)
}

fn native_profile_depth_from_roots<'a>(
    mut shapes: Vec<(
        &'a crate::analyzer::semantic_model::csmi::CsmiDeferredYieldShape,
        usize,
    )>,
    mut types: Vec<(
        &'a crate::analyzer::semantic_model::csmi::CsmiTypeExpression,
        usize,
    )>,
    max_depth: usize,
) -> Option<usize> {
    use crate::analyzer::semantic_model::csmi::{CsmiDeferredYieldShape, CsmiTypeExpression};
    let mut deepest = 0;
    while let Some((shape, depth)) = shapes.pop() {
        deepest = deepest.max(depth);
        if depth > max_depth {
            return None;
        }
        match shape {
            CsmiDeferredYieldShape::Value { r#type } => types.push((r#type, depth + 1)),
            CsmiDeferredYieldShape::Product { components } => {
                shapes.extend(components.iter().map(|component| (component, depth + 1)))
            }
            CsmiDeferredYieldShape::Keyed { key, value, .. } => {
                shapes.push((key, depth + 1));
                shapes.push((value, depth + 1));
            }
            CsmiDeferredYieldShape::Unknown { .. } => {}
        }
    }
    while let Some((ty, depth)) = types.pop() {
        deepest = deepest.max(depth);
        if depth > max_depth {
            return None;
        }
        if let CsmiTypeExpression::Reference(reference) = ty {
            types.extend(
                reference
                    .arguments
                    .iter()
                    .map(|argument| (argument, depth + 1)),
            );
        }
    }
    Some(deepest)
}

#[cfg(test)]
mod validation_census_tests {
    use super::*;

    #[test]
    fn runtime_payload_threshold_includes_json_structure() {
        let payload = serde_json::json!({"one": "abc", "two": "def"});
        let serialized_len = serde_json::to_string(&payload).unwrap().len();
        assert!(serialized_len > "abc".len());
        assert_eq!(
            runtime_extension_payload_bytes(&payload).unwrap(),
            serialized_len
        );
    }

    #[test]
    fn native_profile_depth_counts_shape_to_type_offset() {
        use crate::analyzer::semantic_model::csmi::{
            CsmiDeferredYieldShape, CsmiTypeExpression, CsmiUnknownType, CsmiUnknownTypeKind,
        };
        let shape = CsmiDeferredYieldShape::Product {
            components: vec![CsmiDeferredYieldShape::Value {
                r#type: CsmiTypeExpression::Unknown(CsmiUnknownType {
                    kind: CsmiUnknownTypeKind::Unknown,
                }),
            }],
        };
        assert_eq!(
            native_profile_depth_from_roots(vec![(&shape, 0)], vec![], 1),
            None
        );
        assert_eq!(
            native_profile_depth_from_roots(vec![(&shape, 0)], vec![], 2),
            Some(2)
        );
    }

    #[test]
    fn stable_id_boundary_counts_both_ends_and_conditional_branches() {
        let literal = |value: &str| TemplateExpression::Literal {
            value: value.into(),
        };
        let expression = TemplateExpression::Concat {
            values: vec![
                TemplateExpression::Concat {
                    values: vec![literal("a")],
                },
                TemplateExpression::Conditional {
                    condition: TemplateCondition::Equals {
                        left: Box::new(literal("a")),
                        right: Box::new(literal("a")),
                    },
                    then_value: Box::new(literal("z")),
                    else_value: Box::new(TemplateExpression::Concat {
                        values: vec![TemplateExpression::Concat {
                            values: vec![literal("y")],
                        }],
                    }),
                },
            ],
        };
        assert_eq!(
            stable_id_template_has_valid_boundaries(&expression, 2),
            None
        );
        assert_eq!(
            stable_id_template_has_valid_boundaries(&expression, 3),
            Some(3)
        );
    }
}

#[cfg(test)]
mod native_deferred_bridge_tests {

    use crate::analyzer::semantic_model::validate::*;

    use crate::analyzer::semantic_model::csmi::CSMI_DEFERRED_YIELD_PROFILE_ID;

    use crate::analyzer::semantic_model::csmi::CSMI_DEFERRED_YIELD_PROFILE_SCHEMA;

    use crate::analyzer::semantic_model::csmi::CSMI_DEFERRED_YIELD_PROFILE_VERSION;

    use crate::analyzer::semantic_model::csmi::CsmiSemanticModel;

    use crate::analyzer::semantic_model::csmi::validate_native_deferred_yield_model;
    use serde_json::Value;

    const PROFILE_PAYLOAD: &str = include_str!("csmi/profiles/deferred-yield-shared-entry.json");

    fn remap_profile_payload() -> Value {
        let mut payload: Value = serde_json::from_str(PROFILE_PAYLOAD).expect("valid profile");
        let replacements = [
            ("iter", "map.iter"),
            ("next", "handle.next"),
            ("Iter", "iter-handle"),
        ];
        rewrite_symbols(&mut payload, &replacements);
        rewrite_parameter_shapes(&mut payload);
        payload
    }

    fn rewrite_symbols(value: &mut Value, replacements: &[(&str, &str)]) {
        match value {
            Value::String(text) => {
                if let Some((_, replacement)) = replacements.iter().find(|(old, _)| old == text) {
                    *text = (*replacement).to_owned();
                }
            }
            Value::Array(values) => values
                .iter_mut()
                .for_each(|value| rewrite_symbols(value, replacements)),
            Value::Object(object) => object
                .values_mut()
                .for_each(|value| rewrite_symbols(value, replacements)),
            _ => {}
        }
    }

    fn rewrite_parameter_shapes(value: &mut Value) {
        match value {
            Value::Array(values) => values.iter_mut().for_each(rewrite_parameter_shapes),
            Value::Object(object) => {
                let parameter =
                    if object.get("kind") == Some(&Value::String("reference".to_owned())) {
                        match object.get("symbol").and_then(Value::as_str) {
                            Some("Key") => Some("K"),
                            Some("Value") => Some("V"),
                            _ => None,
                        }
                    } else {
                        None
                    };
                if let Some(parameter) = parameter {
                    object.insert("kind".to_owned(), Value::String("parameter".to_owned()));
                    object.insert(
                        "symbol".to_owned(),
                        Value::String(format!("type-parameter.{parameter}")),
                    );
                }
                object.values_mut().for_each(rewrite_parameter_shapes);
            }
            _ => {}
        }
    }

    fn native_type(symbol: &str, name: &str, parameters: Value) -> Value {
        serde_json::json!({
            "id":symbol,
            "name":name,
            "type_kind":"struct",
            "visibility":"public",
            "is_abstract":false,
            "is_sealed":false,
            "has_explicit_type_terms":false,
            "type_parameters":parameters,
            "locator":{"kind":"artifact","path":"test", "symbol":symbol},
        })
    }

    #[test]
    fn go_local_named_references_require_declaration_ids_per_package() {
        let limits = ValidationLimits {
            max_shards: 100,
            max_records_per_shard: 1000,
            max_records_per_pack: 1000,
            max_text_bytes: 10000,
            max_depth: 64,
        };
        let mut pack = native_pack(serde_json::json!([]));
        pack.language = "go".to_owned();
        pack.ecosystem = "go".to_owned();
        pack.shards[0].deferred_yields = None;
        let ty = |id: &str, name: &str, kind: &str| {
            serde_json::json!({
                "id": id, "name": name, "type_kind": kind, "visibility": "public",
                "locator": {"kind": "artifact", "path": "fixture", "symbol": name}
            })
        };
        pack.shards[0].payload = serde_json::from_value(serde_json::json!({
            "kind": "declaration_facts",
            "types": [ty("p", "gopkg.in/p.v3", "module"),
                      ty("q", "example.com/q", "module"),
                      ty("any", "gopkg.in/p.v3.any", "type_alias"),
                      ty("error", "gopkg.in/p.v3.error", "interface"),
                      ty("custom", "gopkg.in/p.v3.Custom", "struct")],
            "members": [{"id": "function", "owner": "q", "name": "Function",
                "member_kind": "function", "visibility": "public",
                "signature": {"parameters": [], "returns": {"kind": "named", "name": "any"}},
                "locator": {"kind": "artifact", "path": "fixture", "symbol": "Function"}}]
        }))
        .unwrap();
        assert_eq!(validate_pack(&pack, limits), Vec::<Diagnostic>::new());
        let AuthoredPayload::DeclarationFacts { members, .. } = &mut pack.shards[0].payload else {
            unreachable!()
        };
        members[0].owner = "p".to_owned();
        members[0].signature.as_mut().unwrap().returns = Some(TypeRef::Named {
            name: "error".to_owned(),
            arguments: vec![],
            nullable: false,
        });
        let diagnostics = validate_pack(&pack, limits);
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].code, "go.local_type_bare_reference");
        assert_eq!(
            diagnostics[0].path,
            "$.shards[0].payload.members[0].signature.returns"
        );
        let AuthoredPayload::DeclarationFacts { members, .. } = &mut pack.shards[0].payload else {
            unreachable!()
        };
        members[0].signature.as_mut().unwrap().returns = Some(TypeRef::Declared {
            id: "error".to_owned(),
            arguments: vec![],
            nullable: false,
        });
        assert_eq!(validate_pack(&pack, limits), Vec::<Diagnostic>::new());
        // The contract is independent of the universe's current name list.
        let AuthoredPayload::DeclarationFacts { members, .. } = &mut pack.shards[0].payload else {
            unreachable!()
        };
        members[0].signature.as_mut().unwrap().returns = Some(TypeRef::Named {
            name: "Custom".to_owned(),
            arguments: vec![],
            nullable: false,
        });
        assert_eq!(
            validate_pack(&pack, limits)[0].code,
            "go.local_type_bare_reference"
        );
    }

    #[test]
    fn selector_digest_fields_follow_pack_provenance() {
        fn selector_pack() -> AuthoredSemanticModelPack {
            serde_json::from_value(serde_json::json!({
                "schema_version": SEMANTIC_MODEL_SCHEMA_VERSION,
                "pack_id":"test.selector-provenance", "version":"1.0.0",
                "producer":{"name":"test", "version":"1.0.0"},
                "language":"java", "ecosystem":"maven", "compatibility":{},
                "provenance":{"source":"test-only selector validation"},
                "license":"MIT", "completeness":"complete",
                "safety":{"generated_code_only":false,"review_required":false},
                "shards":[{"id":"declarations", "activation":[{}],
                    "payload":{"kind":"declaration_facts", "types":[{"id":"type.fixture","name":"example.Fixture","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"example/Fixture.class","symbol":"example.Fixture"}}], "members":[]}}]
            }))
            .unwrap()
        }
        let limits = ValidationLimits {
            max_shards: 100,
            max_records_per_shard: 1000,
            max_records_per_pack: 1000,
            max_text_bytes: 10_000,
            max_depth: 100,
        };
        for generated in [false, true] {
            for raw in [false, true] {
                for production in [false, true] {
                    let mut pack = selector_pack();
                    if generated {
                        pack.extraction = Some(ArtifactExtraction::source_set(
                            ArtifactExtractionKind::JavaClassJar,
                            &"a".repeat(64),
                        ));
                    }
                    let selector = &mut pack.shards[0].activation[0];
                    selector.artifact_sha256 = raw.then(|| "a".repeat(64));
                    selector.production_input_digest = production.then(|| "b".repeat(64));
                    let mut errors = validate_pack_locally(&pack, limits);
                    errors.extend(if generated {
                        check_generated_selectors(&pack)
                    } else {
                        check_authored_selectors(&pack)
                    });
                    let rejected = errors
                        .iter()
                        .any(|error| error.code == "selector.provenance");
                    let valid = if generated {
                        !raw && production
                    } else {
                        !production
                    };
                    if valid {
                        assert!(errors.is_empty(), "{errors:?}");
                    }
                    assert_eq!(
                        rejected, !valid,
                        "generated={generated}, raw={raw}, production={production}: {errors:?}"
                    );
                }
            }
        }
        let mut pack = selector_pack();
        pack.extraction = Some(ArtifactExtraction::source_set(
            ArtifactExtractionKind::JavaClassJar,
            &"a".repeat(64),
        ));
        pack.shards[0].activation[0].production_input_digest = Some("B".repeat(64));
        assert!(
            validate_pack_locally(&pack, limits)
                .iter()
                .any(|error| error.code == "selector.invalid_digest")
        );

        let mut pack = selector_pack();
        pack.language = "go".into();
        pack.ecosystem = "gomod".into();
        pack.extraction = Some(ArtifactExtraction::source_set(
            ArtifactExtractionKind::GoSourceSet,
            &"a".repeat(64),
        ));
        pack.shards[0].activation[0].production_input_digest = Some("b".repeat(64));
        pack.shards[0].callable_values = Some(serde_json::from_value(serde_json::json!({
            "facts":[], "coverage":[], "anonymous_callables":[{
                "id":"anon", "artifact_sha256":"a".repeat(64), "package_import_path":"example.org/pkg",
                "anchor":{"file":"main.go", "byte_range":{"start":10,"end":30}, "kind":"function_literal"},
                "lexical_owner_chain":[],
                "signature":{"function_type":{"file":"main.go", "byte_range":{"start":10,"end":20}},
                    "parameters":[], "results":[], "declaration_chain":[]}
            }]
        })).unwrap());
        let errors = check_generated_selectors(&pack);
        assert!(
            !errors
                .iter()
                .any(|error| error.code == "callable_values.anonymous_artifact"),
            "{errors:?}"
        );
        pack.shards[0]
            .callable_values
            .as_mut()
            .unwrap()
            .anonymous_callables[0]
            .artifact_sha256 = "c".repeat(64);
        let errors = check_generated_selectors(&pack);
        assert!(
            errors
                .iter()
                .any(|error| error.code == "callable_values.anonymous_artifact"),
            "{errors:?}"
        );
    }

    fn native_pack(map_binders: Value) -> AuthoredSemanticModelPack {
        let mut payload = remap_profile_payload();
        payload["receiverSubstitution"] = serde_json::json!({
            "kind":"receiver-arguments",
            "declaration":"map",
        });
        serde_json::from_value(serde_json::json!({
            "schema_version":2,
            "pack_id":"native.deferred.test",
            "version":"1.0.0",
            "producer":{"name":"test","version":"1.0.0"},
            "language":"rust",
            "ecosystem":"cargo",
            "compatibility":{"bifrost":">=0.0.0"},
            "provenance":{"source":"test","revision":"native-deferred"},
            "license":"MIT",
            "completeness":"partial",
            "safety":{"generated_code_only":false,"review_required":false},
            "shards":[{
                "id":"deferred",
                "activation":[{"targets":[],"configurations":[]}],
                "payload":{"kind":"declaration_facts","types":[
                    native_type("map","std.collections.HashMap",map_binders),
                    native_type("iter-handle","std.collections.hash_map.Iter",serde_json::json!([])),
                    native_type("type-parameter.0","Collision proof",serde_json::json!([])),
                ],"members":[
                    {
                        "id":"map.iter",
                        "owner":"map",
                        "name":"iter",
                        "member_kind":"method",
                        "visibility":"public",
                        "callable_family_complete":true,
                        "signature":{"parameters":[],"returns":{"kind":"declared","id":"iter-handle","arguments":[
                            {"kind":"type_parameter","name":"K"},
                            {"kind":"type_parameter","name":"V"},
                        ],"nullable":false}},
                        "receiver":{"pointer":false},
                        "locator":{"kind":"artifact","path":"test","symbol":"iter"},
                    },
                    {
                        "id":"handle.next",
                        "owner":"iter-handle",
                        "name":"next",
                        "member_kind":"method",
                        "visibility":"public",
                        "callable_family_complete":true,
                        "signature":{"parameters":[],"returns":{"kind":"tuple","elements":[
                            {"kind":"by_ref","element":{"kind":"type_parameter","name":"K"}},
                            {"kind":"by_ref","element":{"kind":"type_parameter","name":"V"}},
                        ]}},
                        "receiver":{"pointer":false},
                        "locator":{"kind":"artifact","path":"test","symbol":"next"},
                    },
                ],"relations":[]},
                "deferred_yields":{"yields":[{
                    "factory":"map.iter",
                    "resume":"handle.next",
                    "handleType":"iter-handle",
                    "payload":payload,
                    "coverage":"complete",
                    "provenance":["test"],
                }]},
            }],
        }))
        .expect("valid native test pack")
    }

    #[test]
    fn declaration_bounds_reject_const_parameter_type_references() {
        let mut pack = native_pack(serde_json::json!(["T", "N"]));
        pack.schema_version = DECLARATION_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION;
        pack.shards[0].deferred_yields = None;
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload else {
            panic!("expected declaration facts");
        };
        let fact = &mut types[0];
        fact.type_parameter_kinds = vec![GenericParameterKind::Type, GenericParameterKind::Const];
        let named = |name: &str, arguments| TypeRef::Named {
            name: name.into(),
            arguments,
            nullable: false,
        };
        let nested = named(
            "fixture.Container",
            vec![TypeRef::TypeParameter { name: "N".into() }],
        );
        let bound = |trait_type, associated_types| GenericTraitBound {
            subject: TypeRef::TypeParameter { name: "T".into() },
            bound: ImplementedTraitFact {
                rust_stability: None,
                is_negative: false,
                type_parameters: Vec::new(),
                self_pattern: None,
                bounds: Vec::new(),
                trait_type,
                associated_types,
            },
            maybe: false,
        };
        let cases = [
            bound(named("fixture.Trait", vec![nested.clone()]), Vec::new()),
            bound(
                TypeRef::named("fixture.Trait"),
                vec![AssociatedTypeBinding {
                    name: "Item".into(),
                    r#type: nested,
                }],
            ),
        ];
        let limits = ValidationLimits {
            max_shards: 100,
            max_records_per_shard: 1000,
            max_records_per_pack: 1000,
            max_text_bytes: 10000,
            max_depth: 64,
        };
        for bound in cases {
            let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload
            else {
                unreachable!()
            };
            types[0].declaration_type_parameter_bounds =
                Some(vec![DeclarationTypeParameterBounds {
                    parameter: "T".into(),
                    bounds: Some(vec![bound]),
                }]);
            let diagnostics = validate_pack(&pack, limits);
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.code == "declaration.bounds_parameter_kind"),
                "{diagnostics:?}"
            );
            let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload
            else {
                unreachable!()
            };
            types[0].type_parameter_kinds[1] = GenericParameterKind::Type;
            let diagnostics = validate_pack(&pack, limits);
            assert!(
                !diagnostics
                    .iter()
                    .any(|d| d.code == "declaration.bounds_parameter_kind"),
                "{diagnostics:?}"
            );
            let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload
            else {
                unreachable!()
            };
            types[0].type_parameter_kinds[1] = GenericParameterKind::Const;
        }
    }

    #[test]
    fn type_alias_declaration_bounds_are_unknown() {
        let mut pack = native_pack(serde_json::json!(["T"]));
        pack.schema_version = DECLARATION_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION;
        pack.compatibility.bifrost = None;
        pack.shards[0].deferred_yields = None;
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut pack.shards[0].payload
        else {
            panic!("expected declaration facts");
        };
        members.clear();
        types.truncate(1);
        types[0].type_kind = TypeKind::TypeAlias;
        types[0].declaration_type_parameter_bounds = Some(vec![DeclarationTypeParameterBounds {
            parameter: "T".into(),
            bounds: None,
        }]);
        let limits = ValidationLimits {
            max_shards: 100,
            max_records_per_shard: 1000,
            max_records_per_pack: 1000,
            max_text_bytes: 10000,
            max_depth: 64,
        };
        assert!(validate_pack(&pack, limits).is_empty());
        let written_bound = GenericTraitBound {
            subject: TypeRef::TypeParameter { name: "T".into() },
            bound: ImplementedTraitFact {
                rust_stability: None,
                is_negative: false,
                type_parameters: Vec::new(),
                self_pattern: None,
                bounds: Vec::new(),
                trait_type: TypeRef::named("core.clone.Clone"),
                associated_types: Vec::new(),
            },
            maybe: false,
        };
        for bounds in [Vec::new(), vec![written_bound]] {
            let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload
            else {
                unreachable!()
            };
            types[0].declaration_type_parameter_bounds.as_mut().unwrap()[0].bounds = Some(bounds);
            for diagnostics in [
                validate_pack(&pack, limits),
                validate_pack_locally(&pack, limits),
            ] {
                assert!(
                    diagnostics
                        .iter()
                        .any(|d| d.code == "declaration.bounds_alias_unenforced"),
                    "{diagnostics:?}"
                );
            }
        }
    }

    #[test]
    fn declaration_bounds_require_declared_target_to_be_trait() {
        let mut pack = native_pack(serde_json::json!(["T"]));
        pack.schema_version = DECLARATION_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION;
        pack.compatibility.bifrost = None;
        pack.shards[0].deferred_yields = None;
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut pack.shards[0].payload
        else {
            panic!("expected declaration facts");
        };
        members.clear();
        types.truncate(2);
        types[0].declaration_type_parameter_bounds = Some(vec![DeclarationTypeParameterBounds {
            parameter: "T".into(),
            bounds: Some(vec![GenericTraitBound {
                subject: TypeRef::TypeParameter { name: "T".into() },
                bound: ImplementedTraitFact {
                    rust_stability: None,
                    is_negative: false,
                    type_parameters: Vec::new(),
                    self_pattern: None,
                    bounds: Vec::new(),
                    trait_type: TypeRef::Declared {
                        id: "iter-handle".into(),
                        arguments: Vec::new(),
                        nullable: false,
                    },
                    associated_types: Vec::new(),
                },
                maybe: false,
            }]),
        }]);
        let limits = ValidationLimits {
            max_shards: 100,
            max_records_per_shard: 1000,
            max_records_per_pack: 1000,
            max_text_bytes: 10000,
            max_depth: 64,
        };
        let diagnostics = validate_pack(&pack, limits);
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == "declaration.bounds_not_trait"),
            "{diagnostics:?}"
        );
        // A declaration predicate carries no stability (and so no feature list).
        {
            let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload
            else {
                unreachable!()
            };
            let bound = &mut types[0].declaration_type_parameter_bounds.as_mut().unwrap()[0]
                .bounds
                .as_mut()
                .unwrap()[0]
                .bound;
            bound.rust_stability = Some(RustStability::Unstable {
                features: vec!["trait_alias".into()],
            });
            assert!(
                validate_pack(&pack, limits)
                    .iter()
                    .any(|d| d.code == "declaration.bounds_inexact")
            );
            let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload
            else {
                unreachable!()
            };
            types[0].declaration_type_parameter_bounds.as_mut().unwrap()[0]
                .bounds
                .as_mut()
                .unwrap()[0]
                .bound
                .rust_stability = None;
        }
        // Compiled-shard (local) validation knows the locally declared kind too.
        assert!(
            validate_pack_locally(&pack, limits)
                .iter()
                .any(|d| d.code == "declaration.bounds_not_trait")
        );
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload else {
            unreachable!()
        };
        types[1].type_kind = TypeKind::Trait;
        let diagnostics = validate_pack(&pack, limits);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");

        // The same target named by its unique local name is checked too.
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload else {
            unreachable!()
        };
        let target_name = types[1].name.clone();
        types[1].type_kind = TypeKind::Struct;
        types[0].declaration_type_parameter_bounds.as_mut().unwrap()[0]
            .bounds
            .as_mut()
            .unwrap()[0]
            .bound
            .trait_type = TypeRef::Named {
            name: target_name,
            arguments: Vec::new(),
            nullable: false,
        };
        assert!(
            validate_pack(&pack, limits)
                .iter()
                .any(|d| d.code == "declaration.bounds_not_trait")
        );
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload else {
            unreachable!()
        };
        types[1].type_kind = TypeKind::Trait;
        let diagnostics = validate_pack(&pack, limits);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: truncation marker needs schema 29 even without routes"
    )]
    fn truncated_external_reexports_require_schema_29_without_routes() {
        let mut pack = native_pack(serde_json::json!([]));
        pack.rust_external_reexports_truncated = true;
        let limits = ValidationLimits {
            max_shards: 100,
            max_records_per_shard: 1000,
            max_records_per_pack: 1000,
            max_text_bytes: 10000,
            max_depth: 64,
        };
        assert!(
            validate_pack(&pack, limits)
                .iter()
                .any(|diagnostic| { diagnostic.code == "rust_external_reexports.schema_version" })
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: oversized Rust reexport paths and competitors obey authored text limits"
    )]
    fn rust_reexport_carrier_obeys_text_limits() {
        let mut pack = native_pack(serde_json::json!([]));
        pack.schema_version = RUST_EXTERNAL_REEXPORTS_MIN_SCHEMA_VERSION;
        let target = RustExternalReexportTarget {
            namespace: None,
            external_crate_id: 1,
            external_crate_name: "core".into(),
            item_id: 1,
            path: vec!["core".into(), "query".into()],
        };
        pack.rust_external_reexports
            .push(RustExternalReexport::GlobUse {
                facade_module_path: "facade".into(),
                use_item_id: 1,
                target_module: target,
                explicit_competitors: vec!["x".repeat(101)],
                glob_competitors: Vec::new(),
                unresolved_glob_competitor: false,
            });
        let limits = ValidationLimits {
            max_text_bytes: 100,
            max_shards: 100,
            max_records_per_shard: 1000,
            max_records_per_pack: 1000,
            max_depth: 64,
        };
        let (diagnostics, census) = validate_pack_locally_with_census(&pack, limits);
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.text_bytes")
        );
        assert_eq!(census.max_text_bytes, 101);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#10258: external target segments cannot contain dots")]
    fn rust_reexport_target_rejects_dotted_segment() {
        let mut pack = native_pack(serde_json::json!([]));
        pack.schema_version = RUST_EXTERNAL_REEXPORTS_MIN_SCHEMA_VERSION;
        pack.rust_external_reexports
            .push(RustExternalReexport::ExplicitUse {
                facade_path: "facade.query".into(),
                use_item_id: 1,
                target: RustExternalReexportTarget {
                    namespace: None,
                    external_crate_id: 1,
                    external_crate_name: "core".into(),
                    item_id: 1,
                    path: vec!["core".into(), "some.query".into()],
                },
            });
        let limits = ValidationLimits {
            max_text_bytes: 1000,
            max_shards: 100,
            max_records_per_shard: 1000,
            max_records_per_pack: 1000,
            max_depth: 64,
        };
        assert!(
            validate_pack(&pack, limits)
                .iter()
                .any(|diagnostic| diagnostic.code == "rust_external_reexports.target_path")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: manifest decoding rejects an oversized reexport competitor as ordinary oversized text"
    )]
    fn decoded_rust_reexport_carrier_obeys_text_limits() {
        let mut manifest: crate::analyzer::semantic_model::artifact::CompiledPackManifest =
            serde_json::from_value(serde_json::json!({
                "schema_version": RUST_EXTERNAL_REEXPORTS_MIN_SCHEMA_VERSION,
                "pack_id":"test.rust.reexport",
                "version":"1.0.0",
                "producer":{"name":"test","version":"1.0.0"},
                "language":"rust", "ecosystem":"cargo",
                "compatibility":{"toolchains":[]},
                "provenance":{"source":"test"},
                "license":"MIT", "completeness":"complete",
                "safety":{"generated_code_only":false,"review_required":false},
                "semantic_sha256":"00".repeat(32),
                "content_sha256":"00".repeat(32),
                "shards":[]
            }))
            .unwrap();
        manifest
            .rust_external_reexports
            .push(RustExternalReexport::GlobUse {
                facade_module_path: "facade".into(),
                use_item_id: 1,
                target_module: RustExternalReexportTarget {
                    namespace: None,
                    external_crate_id: 1,
                    external_crate_name: "core".into(),
                    item_id: 1,
                    path: vec!["core".into(), "query".into()],
                },
                explicit_competitors: vec!["query".into()],
                glob_competitors: Vec::new(),
                unresolved_glob_competitor: false,
            });
        if let RustExternalReexport::GlobUse {
            explicit_competitors,
            ..
        } = &mut manifest.rust_external_reexports[0]
        {
            explicit_competitors[0] = "x".repeat(16 * 1024 + 1);
        }
        let bytes = crate::analyzer::semantic_model::artifact::canonical_json(&manifest).unwrap();
        let error = crate::analyzer::semantic_model::artifact::decode_manifest_with_census(
            &bytes,
            &crate::analyzer::semantic_model::artifact::DecodeLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            crate::analyzer::semantic_model::artifact::ArtifactError::LimitExceeded(_)
        ));
        manifest.rust_external_reexports.clear();
        manifest.version = "x".repeat(16 * 1024 + 1);
        let ordinary = crate::analyzer::semantic_model::artifact::decode_manifest_with_census(
            &crate::analyzer::semantic_model::artifact::canonical_json(&manifest).unwrap(),
            &crate::analyzer::semantic_model::artifact::DecodeLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(
            ordinary,
            crate::analyzer::semantic_model::artifact::ArtifactError::LimitExceeded(_)
        ));
    }

    #[test]
    fn nested_fenced_completeness_requires_schema_27() {
        let mut pack = native_pack(serde_json::json!([]));
        let fact = &mut pack.shards[0].deferred_yields.as_mut().unwrap().yields[0];
        fact.coverage = Some(Completeness::Fenced);
        let limits = ValidationLimits {
            max_shards: 100,
            max_records_per_shard: 1000,
            max_records_per_pack: 1000,
            max_text_bytes: 10000,
            max_depth: 64,
        };
        assert!(validate_pack(&pack, limits).iter().any(|diagnostic| {
            diagnostic.code == "pack.fenced_completeness_schema_version"
                && diagnostic.path.ends_with(".coverage")
        }));
    }

    #[test]
    fn native_bridge_preserves_ordered_owner_binders_for_receiver_substitution() {
        let mut occupied = HashSet::from(["type-parameter.0".to_owned()]);
        let mut next_id = 0;
        let binders = native_generic_binder_symbols(2, &mut occupied, &mut next_id);
        assert_eq!(
            binders,
            vec!["type-parameter.1".to_owned(), "type-parameter.2".to_owned()]
        );
        let receiver = native_receiver_reference("map", &binders);
        assert_eq!(
            receiver["type"]["arguments"],
            serde_json::json!([
                {"kind":"parameter","symbol":"type-parameter.1"},
                {"kind":"parameter","symbol":"type-parameter.2"},
            ])
        );
        assert!(
            validate_native_profile_contracts(&native_pack(serde_json::json!(["K", "V"])))
                .is_empty(),
            "ordered binders should satisfy receiver substitution"
        );
    }

    fn substitution_model(receiver_arguments: Value) -> CsmiSemanticModel {
        let mut payload = remap_profile_payload();
        payload["receiverSubstitution"] = serde_json::json!({
            "kind":"receiver-arguments",
            "declaration":"map",
        });
        let binder = |position: u32, symbol: &str| serde_json::json!({"position":position,"symbol":symbol,"kind":"type"});
        let callable = |symbol: &str, receiver: Value| {
            serde_json::json!({
                "symbol":symbol,
                "category":"callable",
                "callable":{
                    "kind":"method",
                    "receiver":{"kind":"instance","type":receiver},
                    "parameters":[],
                    "results":[{"position":0}],
                },
            })
        };
        serde_json::from_value(serde_json::json!({
            "artifactSelectors":[],
            "declarations":[
                {"symbol":"map","category":"type","genericParameters":[
                    binder(0,"type-parameter.map.K"), binder(1,"type-parameter.map.V"),
                ]},
                {"symbol":"type-parameter.map.K","category":"type-parameter"},
                {"symbol":"type-parameter.map.V","category":"type-parameter"},
                {"symbol":"iter-handle","category":"type"},
                callable("map.iter", serde_json::json!({"kind":"reference","symbol":"map","arguments":receiver_arguments})),
                callable("handle.next", serde_json::json!({"kind":"reference","symbol":"iter-handle"})),
            ],
            "extensionFacts":[{
                "vocabulary":CSMI_DEFERRED_YIELD_PROFILE_ID,
                "version":CSMI_DEFERRED_YIELD_PROFILE_VERSION,
                "family":"deferred-yields",
                "scope":{"factory":"map.iter","resume":"handle.next","handleType":"iter-handle"},
                "payload":payload,
            }],
            "vocabularyUses":[{
                "identifier":CSMI_DEFERRED_YIELD_PROFILE_ID,
                "version":CSMI_DEFERRED_YIELD_PROFILE_VERSION,
                "schema":CSMI_DEFERRED_YIELD_PROFILE_SCHEMA,
                "requirement":"required",
                "affects":[{"kind":"fact-family","family":"deferred-yields","scope":{
                    "factory":"map.iter","resume":"handle.next","handleType":"iter-handle",
                }}],
            }],
            "completenessStatements":[
                {"family":"declaration-aspects","scope":{"symbol":"map.iter","aspect":"callable-shape"},"status":"complete"},
                {"family":"declaration-aspects","scope":{"symbol":"handle.next","aspect":"callable-shape"},"status":"complete"},
            ],
        }))
        .expect("valid CSMI test model")
    }

    #[test]
    fn native_deferred_validation_rejects_bad_receiver_binder_sequences() {
        let argument = |symbol: &str| serde_json::json!({"kind":"parameter","symbol":symbol});
        let cases = [
            (
                "missing",
                serde_json::json!([argument("type-parameter.map.K")]),
            ),
            (
                "reordered",
                serde_json::json!([
                    argument("type-parameter.map.V"),
                    argument("type-parameter.map.K")
                ]),
            ),
            (
                "mismatched",
                serde_json::json!([
                    argument("type-parameter.map.K"),
                    argument("type-parameter.other.V")
                ]),
            ),
        ];
        for (name, arguments) in cases {
            let diagnostics = validate_native_deferred_yield_model(&substitution_model(arguments));
            assert!(
                diagnostics.iter().any(|diagnostic| {
                    diagnostic.code == "semantic.deferred_yield_receiver_arguments"
                }),
                "{name} binders must fail closed; diagnostics={diagnostics:?}"
            );
        }
    }
}

#[cfg(test)]
mod rest_formal_regression_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use serde_json::{Value, json};

    fn pack() -> Value {
        json!({
            "schema_version": 52,
            "pack_id": "test.rest-formals",
            "version": "1.0.0",
            "producer": {"name": "test", "version": "1.0.0"},
            "language": "python",
            "ecosystem": "python",
            "compatibility": {"toolchains": []},
            "provenance": {"source": "test-only"},
            "license": "MIT",
            "completeness": "complete",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{"id": "summaries", "activation": [{"targets": [], "configurations": []}],
                "payload": {"kind": "procedure_summaries", "summaries": []}}]
        })
    }

    fn errors(value: Value) -> Vec<Diagnostic> {
        let pack: AuthoredSemanticModelPack = serde_json::from_value(value).unwrap();
        validate_pack_locally(
            &pack,
            ValidationLimits {
                max_shards: 100,
                max_records_per_shard: 1000,
                max_records_per_pack: 1000,
                max_text_bytes: 100_000,
                max_depth: 128,
            },
        )
    }

    fn print_target() -> Value {
        json!({"path":"builtins.pyi","symbol":"builtins.print(*objects, sep, end, file, flush)","has_receiver":false,"parameter_count":5,"variadic":true,"formals":[
            {"name":"objects","optional":true,"passing_mode":"positional_only","variadic_kind":"positional"},
            {"name":"sep","optional":true,"passing_mode":"named_only"},
            {"name":"end","optional":true,"passing_mode":"named_only"},
            {"name":"file","optional":true,"passing_mode":"named_only"},
            {"name":"flush","optional":true,"passing_mode":"named_only"}
        ]})
    }

    fn print_summary() -> Value {
        json!({"id":"summary.test.print", "target":print_target(), "completeness":"complete", "transfers":[], "effects":[]})
    }

    fn claim(target: Value, field: &str, ordinal: u32, class: bool) -> Vec<Diagnostic> {
        let mut value = pack();
        value["shards"][0]["payload"]["summaries"]
            .as_array_mut()
            .unwrap()
            .push(print_summary());
        let summary = &mut value["shards"][0]["payload"]["summaries"][0];
        summary["target"] = target;
        let parameter = json!({"kind":"parameter", "ordinal":ordinal});
        match field {
            "effect" => {
                summary["effects"] =
                    json!([{"kind":"escape", "event":"test.escape", "input":parameter}])
            }
            "transfer" => {
                summary["transfers"] = json!([{"input":parameter,"exit_kind":"normal","output":{"kind":"normal_return"}}])
            }
            "projection" => {
                summary["transfers"] = json!([{"input":{"kind":"parameter", "ordinal":ordinal, "path":[{"tuple":0}]}, "exit_kind":"normal", "output":{"kind":"normal_return"}}])
            }
            "concurrency" => {
                summary["concurrency_effects"] = json!([{"kind":"task_spawn","callable":parameter}])
            }
            "partition" => {
                summary["normal_result_count"] = json!(1);
                summary["transfer_partitions"] = json!([{"source":{"kind":"input_parameter", "ordinal":ordinal},"normal_result":0,"status":"complete"}]);
            }
            "refinement" => {
                summary["normal_return_refinements"] =
                    json!([{"parameter_ordinal":ordinal,"predicate":"non_null"}])
            }
            "type" => {
                summary["normal_return_type_refinements"] = if class {
                    json!([{"parameter_ordinal":0,"class_parameter_ordinal":ordinal}])
                } else {
                    json!([{"parameter_ordinal":ordinal,"class_parameter_ordinal":if ordinal == 1 { 2 } else { 1 }}])
                }
            }
            _ => unreachable!(),
        }
        errors(value)
    }

    #[test]
    #[hardwon(
        "#22119: structured non-final and keyword rest formals must not carry parameter claims"
    )]
    fn rest_formal_claims_follow_structured_formals() {
        let print = print_target();
        let logging = json!({"path":"logging.pyi","symbol":"logging.info", "has_receiver":false,"parameter_count":3,"variadic":true,"formals":[{"name":"msg"},{"name":"args","passing_mode":"positional_only","variadic_kind":"positional"},{"name":"kwargs","passing_mode":"named_only","variadic_kind":"keyword"}]});
        let legacy = json!({"path":"legacy.pyi","symbol":"legacy", "has_receiver":false,"parameter_count":3,"variadic":true});
        for field in [
            "effect",
            "transfer",
            "projection",
            "concurrency",
            "partition",
            "refinement",
            "type",
        ] {
            for (target, ordinal) in [(&print, 0), (&logging, 1), (&logging, 2), (&legacy, 2)] {
                let diagnostics = claim(target.clone(), field, ordinal, false);
                assert!(
                    diagnostics
                        .iter()
                        .any(|d| d.code == "summary.unsupported_variadic_tail_reference"),
                    "{field} {ordinal}: {diagnostics:?}"
                );
            }
            for (target, ordinal) in [
                (&print, 1),
                (&print, 2),
                (&print, 3),
                (&print, 4),
                (&legacy, 0),
            ] {
                let diagnostics = claim(target.clone(), field, ordinal, false);
                assert!(diagnostics.is_empty(), "{field} {ordinal}: {diagnostics:?}");
            }
        }
        for field in [
            "effect",
            "transfer",
            "projection",
            "concurrency",
            "partition",
            "refinement",
        ] {
            let diagnostics = claim(logging.clone(), field, 0, false);
            assert!(diagnostics.is_empty(), "{field}: {diagnostics:?}");
        }
        let class = claim(logging.clone(), "type", 2, true);
        assert!(
            class
                .iter()
                .any(|d| d.code == "summary.unsupported_variadic_tail_reference")
        );
        let out = claim(print, "effect", 8, false);
        assert!(out.iter().any(|d| d.code == "summary.invalid_ordinal"));
        assert!(
            !out.iter()
                .any(|d| d.code == "summary.unsupported_variadic_tail_reference")
        );
    }
    #[test]
    #[hardwon("#22119: decoding shards must reject claims on non-final rest formals")]
    fn decode_shard_refuses_nonfinal_rest_claim() {
        use crate::analyzer::semantic_model::artifact::{self, ArtifactError, DecodeLimits};
        use crate::analyzer::semantic_model::compiler::{
            CompilerOptions, CompressionPolicy, compile_pack,
        };
        let mut value = pack();
        let mut summary = print_summary();
        summary["effects"] = json!([{"kind":"escape","event":"test.escape","input":{"kind":"parameter","ordinal":4}}]);
        value["shards"][0]["payload"]["summaries"] = json!([summary]);
        let authored: AuthoredSemanticModelPack = serde_json::from_value(value).unwrap();
        let options = CompilerOptions {
            compression: CompressionPolicy::AlwaysRaw,
            ..CompilerOptions::default()
        };
        let compiled = compile_pack(&authored, &options).unwrap();
        let mut descriptor = compiled.shards[0].descriptor.clone();
        let raw = String::from_utf8(compiled.shards[0].bytes.clone()).unwrap();
        assert_eq!(raw.matches("\"ordinal\":4").count(), 1);
        let bytes = raw.replace("\"ordinal\":4", "\"ordinal\":0").into_bytes();
        descriptor.stored_sha256 = artifact::content_digest(&bytes);
        descriptor.content_sha256 = descriptor.stored_sha256.clone();
        match artifact::decode_shard(&descriptor, &bytes, &DecodeLimits::default()) {
            Err(ArtifactError::SemanticValidation(diagnostics)) => assert!(
                diagnostics
                    .iter()
                    .any(|d| d.code == "summary.unsupported_variadic_tail_reference"),
                "{diagnostics:?}"
            ),
            other => panic!("expected semantic validation failure: {other:?}"),
        }
    }
}

#[cfg(test)]
mod summary_declaration_formals_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use serde_json::{Value, json};

    fn owner() -> TypeFact {
        serde_json::from_value(json!({"id":"type.test", "name":"pkg.C", "type_kind":"class", "visibility":"public", "locator":{"kind":"artifact", "path":"pkg.pyi", "symbol":"pkg.C"}})).unwrap()
    }

    fn member(parameters: Value) -> MemberFact {
        serde_json::from_value(json!({"id":"member.test", "owner":"type.test", "name":"f", "member_kind":"method", "visibility":"public", "signature":{"parameters":parameters}, "locator":{"kind":"artifact", "path":"pkg.pyi", "symbol":"pkg.C.f"}})).unwrap()
    }

    fn target(formals: Value) -> AuthoredProcedureTarget {
        serde_json::from_value(json!({"path":"pkg.pyi", "symbol":"pkg.C.f", "has_receiver":true, "parameter_count":2, "formals":formals})).unwrap()
    }

    fn errors(
        language: &str,
        member: &MemberFact,
        target: &AuthoredProcedureTarget,
    ) -> Vec<Diagnostic> {
        let owner = owner();
        validate_summary_formals_against_declarations(
            language,
            52,
            &[&owner],
            &[member],
            [(
                "$.test".to_owned(),
                SummaryFormalTarget {
                    id: "summary.test",
                    path: &target.path,
                    symbol: &target.symbol,
                    has_receiver: target.has_receiver,
                    variadic: target.variadic,
                    parameter_count: target.parameter_count,
                    formals: &target.formals,
                },
            )],
        )
    }

    #[test]
    #[hardwon(
        "#22294: aliases must not form a Cartesian product and zero-argument receivers require validation"
    )]
    fn aliases_and_zero_argument_receivers() {
        let mut owner = owner();
        owner.aliases = (0..2000).map(|i| format!("pkg.alias{i}")).collect();
        let mut method = member(json!([]));
        method.aliases = (0..2000).map(|i| format!("method{i}")).collect();
        let mut zero = target(json!([]));
        zero.parameter_count = 0;
        let validate = |method: &MemberFact, zero: &AuthoredProcedureTarget| {
            validate_summary_formals_against_declarations(
                "python",
                52,
                &[&owner],
                &[method],
                [(
                    "$.test".into(),
                    SummaryFormalTarget {
                        id: "summary.test",
                        path: &zero.path,
                        symbol: &zero.symbol,
                        has_receiver: zero.has_receiver,
                        variadic: zero.variadic,
                        parameter_count: zero.parameter_count,
                        formals: &zero.formals,
                    },
                )],
            )
        };
        assert!(validate(&method, &zero).is_empty());
        zero.has_receiver = false;
        assert!(
            validate(&method, &zero)
                .iter()
                .any(|d| d.path.ends_with(".has_receiver"))
        );
        method.member_kind = MemberKind::Function;
        assert!(validate(&method, &zero).is_empty());
        zero.has_receiver = true;
        assert!(
            validate(&method, &zero)
                .iter()
                .any(|d| d.path.ends_with(".has_receiver"))
        );
    }

    #[test]
    #[hardwon(
        "#22294: wide declarations with shared aliases do not allocate a demand per owner and alias"
    )]
    fn wide_shared_aliases_validate() {
        let mut owners = Vec::new();
        let mut members = Vec::new();
        let parameters = (0..128)
            .map(|i| json!({"name":format!("p{i}"), "type":{"kind":"unknown"}}))
            .collect::<Vec<_>>();
        let formals = (0..128)
            .map(|i| json!({"name":format!("p{i}")}))
            .collect::<Vec<_>>();
        for i in 0..128 {
            let mut o = owner();
            o.id = format!("type.{i}");
            o.aliases.push("pkg.Shared".into());
            let mut m = member(json!(parameters));
            m.id = format!("member.{i}");
            m.owner = o.id.clone();
            m.aliases = (0..128).map(|n| format!("alias{n}")).collect();
            owners.push(o);
            members.push(m);
        }
        let mut target = target(json!(formals));
        target.parameter_count = 128;
        let symbols = (0..128)
            .map(|n| format!("pkg.Shared.alias{n}"))
            .collect::<Vec<_>>();
        let summaries = symbols.iter().map(|symbol| {
            (
                "$.test".to_owned(),
                SummaryFormalTarget {
                    id: "summary.test",
                    path: &target.path,
                    symbol,
                    has_receiver: true,
                    variadic: false,
                    parameter_count: 128,
                    formals: &target.formals,
                },
            )
        });
        let refs = owners.iter().collect::<Vec<_>>();
        let member_refs = members.iter().collect::<Vec<_>>();
        assert!(
            validate_summary_formals_against_declarations(
                "python",
                52,
                &refs,
                &member_refs,
                summaries
            )
            .is_empty()
        );
    }

    #[test]
    #[hardwon("#22294: equivalent owner and member aliases reuse declaration folds")]
    fn equivalent_alias_families_fold_once() {
        for (arity, aliases, owner_aliases) in [(128, 1000, true), (64, 256, false)] {
            let mut owner = owner();
            let params = (0..arity)
                .map(|i| json!({"name":format!("p{i}"), "type":{"kind":"unknown"}}))
                .collect::<Vec<_>>();
            let formals = (0..arity)
                .map(|i| json!({"name":format!("p{i}")}))
                .collect::<Vec<_>>();
            let mut members = Vec::new();
            let names = (0..aliases)
                .map(|i| format!("alias{i}"))
                .collect::<Vec<_>>();
            if owner_aliases {
                owner.aliases = names.iter().map(|name| format!("pkg.{name}")).collect();
            }
            for i in 0..1000 {
                let mut m = member(json!(params));
                m.id = format!("member.{i}");
                if !owner_aliases {
                    m.aliases = names.clone();
                }
                members.push(m);
            }
            let mut target = target(json!(formals));
            target.parameter_count = arity as u32;
            let symbols = names
                .iter()
                .map(|name| {
                    if owner_aliases {
                        format!("pkg.{name}.f")
                    } else {
                        format!("pkg.C.{name}")
                    }
                })
                .collect::<Vec<_>>();
            let summaries = symbols.iter().map(|symbol| {
                (
                    "$.test".to_owned(),
                    SummaryFormalTarget {
                        id: "summary.test",
                        path: &target.path,
                        symbol,
                        has_receiver: true,
                        variadic: false,
                        parameter_count: arity as u32,
                        formals: &target.formals,
                    },
                )
            });
            let refs = members.iter().collect::<Vec<_>>();
            FORMAL_VISITS.with(|count| count.set((0, 0)));
            assert!(
                validate_summary_formals_against_declarations(
                    "python",
                    52,
                    &[&owner],
                    &refs,
                    summaries
                )
                .is_empty()
            );
            assert_eq!(
                FORMAL_VISITS.with(|count| count.get()),
                (1000, 1000 * arity)
            );
        }
    }

    #[test]
    #[hardwon(
        "#22294: overlapping owner aliases share folds without losing disagreement witnesses"
    )]
    fn overlapping_alias_groups_share_declarations() {
        let mut huge = owner();
        huge.id = "type.huge".into();
        huge.name = "pkg.Huge".into();
        huge.aliases = vec!["pkg.A".into(), "pkg.B".into()];
        let mut a = owner();
        a.id = "type.a".into();
        a.name = "pkg.A".into();
        let mut b = owner();
        b.id = "type.b".into();
        b.name = "pkg.B".into();
        let mut m_huge = member(
            json!([{"name":"a","type":{"kind":"unknown"}}, {"name":"b","type":{"kind":"unknown"},"optional":true}]),
        );
        m_huge.owner = huge.id.clone();
        m_huge.id = "member.huge".into();
        let mut m_a = m_huge.clone();
        m_a.owner = a.id.clone();
        m_a.id = "member.a".into();
        let mut m_b = m_huge.clone();
        m_b.owner = b.id.clone();
        m_b.id = "member.b".into();
        m_b.signature.as_mut().unwrap().parameters[0].name = Some("wrong".into());
        let target = target(json!([{"name":"a"},{"name":"b","optional":true}]));
        let summaries = ["pkg.A.f", "pkg.B.f"].into_iter().map(|symbol| {
            (
                symbol.to_owned(),
                SummaryFormalTarget {
                    id: "summary.test",
                    path: &target.path,
                    symbol,
                    has_receiver: true,
                    variadic: false,
                    parameter_count: 2,
                    formals: &target.formals,
                },
            )
        });
        FORMAL_VISITS.with(|count| count.set((0, 0)));
        let diagnostics = validate_summary_formals_against_declarations(
            "python",
            52,
            &[&huge, &a, &b],
            &[&m_huge, &m_a, &m_b],
            summaries,
        );
        assert_eq!(FORMAL_VISITS.with(|count| count.get()), (3, 6));
        assert!(diagnostics.iter().all(|d| d.path.starts_with("pkg.B.f")));
        assert!(diagnostics.iter().any(|d| d.message.contains("member.b")));
    }

    #[test]
    #[hardwon("#22294: multi-owner alias witnesses and Ruby domains match a naive ordered scan")]
    fn multi_owner_ruby_alias_witnesses_match_ordered_reference() {
        for domain in [".", "#", "::"] {
            for static_bits in 0..4 {
                for bad_bits in 0..4 {
                    for arity in [1_usize, 2] {
                        let mut owners = [owner(), owner()];
                        for (i, owner) in owners.iter_mut().enumerate() {
                            owner.id = format!("type.{i}");
                            owner.name = format!("pkg.C{i}");
                            owner.aliases = vec!["pkg.Shared".into()];
                        }
                        let mut declarations = Vec::new();
                        for (i, owner) in owners.iter().enumerate() {
                            let params = (0..arity).map(|p| json!({"name":if p == 0 && bad_bits & (1 << i) != 0 { "bad" } else { "good" }, "type":{"kind":"unknown"}})).collect::<Vec<_>>();
                            let mut declaration = member(json!(params));
                            declaration.owner = owner.id.clone();
                            declaration.id = format!("member.{i}");
                            declaration.name = "f".into();
                            declaration.aliases = vec!["alias".into()];
                            declaration.is_static = static_bits & (1 << i) != 0;
                            declarations.push(declaration);
                        }
                        let mut target = target(json!(
                            (0..arity)
                                .map(|_| json!({"name":"good"}))
                                .collect::<Vec<_>>()
                        ));
                        target.parameter_count = arity as u32;
                        let symbol = format!("pkg.Shared{domain}alias");
                        let summary = SummaryFormalTarget {
                            id: "summary.test",
                            path: &target.path,
                            symbol: &symbol,
                            has_receiver: true,
                            variadic: false,
                            parameter_count: arity as u32,
                            formals: &target.formals,
                        };
                        let actual = validate_summary_formals_against_declarations(
                            "ruby",
                            52,
                            &[&owners[0], &owners[1]],
                            &[&declarations[0], &declarations[1]],
                            [("$.test".into(), summary)],
                        );
                        let expected = declarations.iter().find(|m| {
                            (domain == "." || (domain == "::") == m.is_static)
                                && m.signature.as_ref().unwrap().parameters[0].name.as_deref()
                                    == Some("bad")
                        });
                        let expected = expected.map(|m| Diagnostic::error("summary.formals_declaration_mismatch", "$.test.target.formals[0].name", format!("summary summary.test conflicts with member {}: formal 0: name disagrees", m.id))).into_iter().collect::<Vec<_>>();
                        assert_eq!(
                            actual, expected,
                            "domain={domain} static={static_bits} bad={bad_bits} arity={arity}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[hardwon("#22294: many summaries sharing many declarations have bounded diagnostics")]
    fn shared_family_demand_is_bounded() {
        let owner = owner();
        let mut members = Vec::new();
        for i in 0..2000 {
            let mut m = member(
                json!([{"name":"a","type":{"kind":"unknown"}}, {"name":"b","type":{"kind":"unknown"},"optional":true}]),
            );
            m.id = format!("member.{i}");
            members.push(m);
        }
        let paths = (0..2000)
            .map(|i| format!("pkg/file{i}.pyi"))
            .collect::<Vec<_>>();
        let target = target(json!([{"name":"a"},{"name":"b","optional":true}]));
        let check = |members: &[MemberFact]| {
            let refs = members.iter().collect::<Vec<_>>();
            let summaries = paths.iter().enumerate().map(|(i, path)| {
                (
                    format!("$.summary[{i}]"),
                    SummaryFormalTarget {
                        id: "summary.test",
                        path,
                        symbol: &target.symbol,
                        has_receiver: true,
                        variadic: false,
                        parameter_count: 2,
                        formals: &target.formals,
                    },
                )
            });
            validate_summary_formals_against_declarations("python", 52, &[&owner], &refs, summaries)
        };
        assert!(check(&members).is_empty());
        for m in &mut members {
            m.signature.as_mut().unwrap().parameters[0].name = Some("wrong".into());
        }
        let errors = check(&members);
        assert!(!errors.is_empty());
        assert!(errors.len() <= MAX_FORMAL_MISMATCH_DIAGNOSTICS);
    }

    #[test]
    #[hardwon(
        "#22294: reduced family witnesses agree with brute force for mixed declaration layouts"
    )]
    fn family_witnesses_match_brute_force() {
        use std::collections::BTreeSet;
        let mut owner = owner();
        owner.aliases.push("pkg.Alias".into());
        for language in ["python", "ruby"] {
            for domain in ["#", "::", "."] {
                for is_static in [true, false] {
                    for function in [true, false] {
                        for named in [true, false] {
                            for optional in [true, false] {
                                for rest in [true, false] {
                                    for passing in [
                                        ParameterPassingMode::PositionalOnly,
                                        ParameterPassingMode::PositionalOrNamed,
                                        ParameterPassingMode::NamedOnly,
                                    ] {
                                        for formal_mode in [
                                            AuthoredProcedureFormalPassingMode::PositionalOnly,
                                            AuthoredProcedureFormalPassingMode::PositionalOrNamed,
                                            AuthoredProcedureFormalPassingMode::NamedOnly,
                                        ] {
                                            for formal_rest in [true, false] {
                                                for receiver in [true, false] {
                                                    if language == "python" && domain != "." {
                                                        continue;
                                                    }
                                                    let mut m = member(
                                                        json!([{"name":"a","type":{"kind":"unknown"}}]),
                                                    );
                                                    m.aliases.push("alias".into());
                                                    m.is_static = is_static;
                                                    if function {
                                                        m.member_kind = MemberKind::Function;
                                                    }
                                                    let p = &mut m
                                                        .signature
                                                        .as_mut()
                                                        .unwrap()
                                                        .parameters[0];
                                                    p.name = named.then(|| "a".into());
                                                    p.optional = optional;
                                                    p.variadic = rest;
                                                    p.passing_mode = passing;
                                                    let mut other = member(
                                                        json!([{"name":"x","type":{"kind":"unknown"}},{"name":"y","type":{"kind":"unknown"}}]),
                                                    );
                                                    other.aliases.push("alias".into());
                                                    let mut t = target(json!([{"name":"a"}]));
                                                    t.parameter_count = 1;
                                                    t.has_receiver = receiver;
                                                    t.variadic = formal_rest;
                                                    t.formals[0].passing_mode = formal_mode;
                                                    t.formals[0].variadic_kind = formal_rest.then_some(AuthoredProcedureFormalVariadicKind::Positional);
                                                    t.symbol = format!("pkg.Alias{domain}alias");
                                                    let active = language != "ruby"
                                                        || domain == "."
                                                        || (domain == "::") == is_static;
                                                    let mut expected = BTreeSet::new();
                                                    if active {
                                                        if (function && receiver)
                                                            || (!function
                                                                && (!is_static
                                                                    || language == "ruby")
                                                                && !receiver)
                                                        {
                                                            expected.insert("has_receiver");
                                                        }
                                                        if rest != formal_rest {
                                                            expected.insert("variadic");
                                                        }
                                                        let declared_kind = if !rest {
                                                            None
                                                        } else if passing
                                                            == ParameterPassingMode::NamedOnly
                                                        {
                                                            Some(AuthoredProcedureFormalVariadicKind::Keyword)
                                                        } else {
                                                            Some(AuthoredProcedureFormalVariadicKind::Positional)
                                                        };
                                                        if declared_kind
                                                            != t.formals[0].variadic_kind
                                                        {
                                                            expected.insert("variadic_kind");
                                                        }
                                                        if !rest {
                                                            let expected_mode = match formal_mode { AuthoredProcedureFormalPassingMode::PositionalOnly => ParameterPassingMode::PositionalOnly, AuthoredProcedureFormalPassingMode::PositionalOrNamed => ParameterPassingMode::PositionalOrNamed, AuthoredProcedureFormalPassingMode::NamedOnly => ParameterPassingMode::NamedOnly };
                                                            if passing != expected_mode {
                                                                expected.insert("passing_mode");
                                                            }
                                                            if !named && expected_mode != ParameterPassingMode::PositionalOnly { expected.insert("name"); }
                                                            if optional {
                                                                expected.insert("optional");
                                                            }
                                                        }
                                                    }
                                                    let diagnostics = validate_summary_formals_against_declarations(language,52,&[&owner],&[&m,&other],[("$.x".into(), SummaryFormalTarget { id:"summary.test",path:&t.path,symbol:&t.symbol,has_receiver:t.has_receiver,variadic:t.variadic,parameter_count:1,formals:&t.formals })]);
                                                    let actual = diagnostics
                                                        .iter()
                                                        .map(|d| d.path.rsplit('.').next().unwrap())
                                                        .collect::<BTreeSet<_>>();
                                                    assert_eq!(
                                                        actual, expected,
                                                        "language={language} domain={domain} static={is_static} function={function} named={named} optional={optional} rest={rest} passing={passing:?} formal_mode={formal_mode:?} formal_rest={formal_rest} receiver={receiver}"
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#22294: structured summary formals must agree with matching declaration binding layouts"
    )]
    fn rejects_conflicting_formal_layouts_and_receiver_shapes() {
        let decl = json!([{"name":"a","type":{"kind":"unknown"}}, {"name":"b","type":{"kind":"unknown"},"optional":true}]);
        let formals = json!([{"name":"a"},{"name":"b","optional":true}]);
        let mut member = member(decl);
        let mut target = target(formals);
        assert!(errors("python", &member, &target).is_empty());
        target.formals.swap(0, 1);
        assert!(
            errors("python", &member, &target)
                .iter()
                .any(|d| d.path.ends_with(".name"))
        );
        target.formals.swap(0, 1);
        target.formals[0].passing_mode = AuthoredProcedureFormalPassingMode::PositionalOnly;
        assert!(
            errors("python", &member, &target)
                .iter()
                .any(|d| d.path.ends_with(".passing_mode"))
        );
        target.formals[0].passing_mode = AuthoredProcedureFormalPassingMode::PositionalOrNamed;
        target.formals[1].optional = false;
        assert!(
            errors("python", &member, &target)
                .iter()
                .any(|d| d.path.ends_with(".optional"))
        );
        target.formals[1].optional = true;
        member.signature.as_mut().unwrap().parameters[0].name = None;
        assert!(
            errors("python", &member, &target)
                .iter()
                .any(|d| d.path.ends_with(".name"))
        );
        member.signature.as_mut().unwrap().parameters[0].passing_mode =
            ParameterPassingMode::PositionalOnly;
        target.formals[0].passing_mode = AuthoredProcedureFormalPassingMode::PositionalOnly;
        assert!(errors("python", &member, &target).is_empty());
        target.has_receiver = false;
        assert!(
            errors("python", &member, &target)
                .iter()
                .any(|d| d.path.ends_with(".has_receiver"))
        );
        member.member_kind = MemberKind::Function;
        target.has_receiver = true;
        assert!(
            errors("python", &member, &target)
                .iter()
                .any(|d| d.path.ends_with(".has_receiver"))
        );
    }

    #[test]
    #[hardwon("#22294: rest domains and every same-arity overload must agree with summary formals")]
    fn rest_and_overloads_are_checked() {
        let mut first = member(
            json!([{"name":"a","type":{"kind":"unknown"}}, {"name":"args","type":{"kind":"unknown"},"variadic":true}]),
        );
        let mut target = target(
            json!([{"name":"a"},{"name":"renamed","passing_mode":"positional_only","variadic_kind":"positional"}]),
        );
        target.variadic = true;
        assert!(errors("python", &first, &target).is_empty());
        target.formals[1].variadic_kind = Some(AuthoredProcedureFormalVariadicKind::Both);
        assert!(
            errors("python", &first, &target)
                .iter()
                .any(|d| d.path.ends_with(".variadic_kind"))
        );
        target.formals[1].variadic_kind = Some(AuthoredProcedureFormalVariadicKind::Keyword);
        assert!(
            errors("python", &first, &target)
                .iter()
                .any(|d| d.path.ends_with(".variadic_kind"))
        );
        target.formals[1].variadic_kind = Some(AuthoredProcedureFormalVariadicKind::Positional);
        let mut other = first.clone();
        other.id = "member.other".into();
        other.signature.as_mut().unwrap().parameters[0].name = Some("wrong".into());
        let owner = owner();
        let target_view = || SummaryFormalTarget {
            id: "summary.test",
            path: &target.path,
            symbol: &target.symbol,
            has_receiver: target.has_receiver,
            variadic: target.variadic,
            parameter_count: target.parameter_count,
            formals: &target.formals,
        };
        let result = validate_summary_formals_against_declarations(
            "python",
            52,
            &[&owner],
            &[&first, &other],
            [("$.test".to_owned(), target_view())],
        );
        assert!(
            result
                .iter()
                .any(|d| d.path.ends_with(".name") && d.message.contains("member.other"))
        );
        other.signature = first.signature.clone();
        assert!(
            validate_summary_formals_against_declarations(
                "python",
                52,
                &[&owner],
                &[&other, &first],
                [("$.test".to_owned(), target_view())]
            )
            .is_empty()
        );
        first.signature.as_mut().unwrap().parameters.insert(
            0,
            serde_json::from_value(json!({"name":"self","type":{"kind":"unknown"}})).unwrap(),
        );
        assert!(errors("python", &first, &target).is_empty());
    }
    #[test]
    #[hardwon(
        "#22294: domain, aliases, legacy rest, and receiver-inclusive declarations are not confused"
    )]
    fn domain_aliases_and_receiver_inclusive_layouts() {
        let mut owner = owner();
        owner.aliases.push("Alias".into());
        let mut instance = member(
            json!([{"name":"a","type":{"kind":"unknown"}}, {"name":"b","type":{"kind":"unknown"},"optional":true}]),
        );
        instance.aliases.push("renamed".into());
        let mut class = instance.clone();
        class.id = "member.static".into();
        class.is_static = true;
        class.signature.as_mut().unwrap().parameters[0].name = Some("different".into());
        let target = target(json!([{"name":"a"},{"name":"b","optional":true}]));
        let view = |symbol| SummaryFormalTarget {
            id: "summary.test",
            path: "pkg.rb",
            symbol,
            has_receiver: true,
            variadic: false,
            parameter_count: 2,
            formals: &target.formals,
        };
        for members in [vec![&instance, &class], vec![&class, &instance]] {
            assert!(
                validate_summary_formals_against_declarations(
                    "ruby",
                    52,
                    &[&owner],
                    &members,
                    [("$.x".into(), view("Alias#renamed"))]
                )
                .is_empty()
            );
            assert!(
                validate_summary_formals_against_declarations(
                    "ruby",
                    52,
                    &[&owner],
                    &members,
                    [("$.x".into(), view("Alias::renamed"))]
                )
                .iter()
                .any(|d| d.message.contains("member.static"))
            );
        }
        assert!(
            validate_summary_formals_against_declarations(
                "ruby",
                52,
                &[&owner],
                &[],
                [("$.x".into(), view("Alias#renamed"))]
            )
            .is_empty()
        );
        assert!(
            validate_summary_formals_against_declarations(
                "ruby",
                10,
                &[&owner],
                &[&class],
                [("$.x".into(), view("Alias::renamed"))]
            )
            .is_empty()
        );
        let mut with_receiver = instance.clone();
        with_receiver.signature.as_mut().unwrap().parameters.insert(
            0,
            serde_json::from_value(json!({"name":"self", "type":{"kind":"unknown"}})).unwrap(),
        );
        assert!(
            validate_summary_formals_against_declarations(
                "ruby",
                52,
                &[&owner],
                &[&with_receiver],
                [("$.x".into(), view("Alias#renamed"))]
            )
            .is_empty()
        );
        with_receiver.signature.as_mut().unwrap().parameters[0].optional = true;
        assert!(
            validate_summary_formals_against_declarations(
                "ruby",
                52,
                &[&owner],
                &[&with_receiver],
                [("$.x".into(), view("Alias#renamed"))]
            )
            .is_empty()
        );
    }
    #[test]
    #[hardwon(
        "#22294: authored and compiled mixed packs reject contradictory cross-shard formal names"
    )]
    fn whole_pack_cross_shard_formal_validation() {
        use crate::analyzer::semantic_model::compiler::{CompilerOptions, compile_pack};
        let value = json!({
            "schema_version": 52, "pack_id":"test.formal-declarations", "version":"1.0.0",
            "producer":{"name":"test", "version":"1.0.0"}, "language":"python", "ecosystem":"python",
            "compatibility":{"toolchains":[]}, "provenance":{"source":"test"}, "license":"MIT",
            "completeness":"complete", "safety":{"generated_code_only":false,"review_required":false},
            "shards":[
                {"id":"declarations", "activation":[{"targets":[],"configurations":[]}],
                    "payload":{"kind":"declaration_facts", "types":[owner()],
                        "members":[member(json!([{"name":"a","type":{"kind":"unknown"}}, {"name":"b","type":{"kind":"unknown"},"optional":true}]))],"relations":[]}},
                {"id":"summaries", "activation":[{"targets":[],"configurations":[]}],
                    "payload":{"kind":"procedure_summaries", "summaries":[{"id":"summary.test", "target":target(json!([{"name":"a"},{"name":"b","optional":true}])), "completeness":"complete", "transfers":[], "effects":[]}]}}
            ]
        });
        let mut disjoint = value.clone();
        disjoint["shards"][0]["activation"] = json!([{"targets":["linux"],"configurations":["debug"],"artifact_sha256":"a".repeat(64)}]);
        disjoint["shards"][1]["activation"] = json!([{"targets":["windows"],"configurations":["release"],"artifact_sha256":"b".repeat(64)}]);
        disjoint["shards"][0]["payload"]["members"][0]["signature"]["parameters"][0]["name"] =
            "different".into();
        let pack: AuthoredSemanticModelPack = serde_json::from_value(disjoint).unwrap();
        assert!(
            compile_pack(&pack, &CompilerOptions::default())
                .unwrap_err()
                .iter()
                .any(|d| d.code == "summary.formals_declaration_mismatch")
        );
        let mut zero = value.clone();
        zero["shards"][0]["payload"]["members"][0]["signature"]["parameters"] = json!([]);
        zero["shards"][1]["payload"]["summaries"][0]["target"]["parameter_count"] = json!(0);
        zero["shards"][1]["payload"]["summaries"][0]["target"]["formals"] = json!([]);
        let pack: AuthoredSemanticModelPack = serde_json::from_value(zero.clone()).unwrap();
        compile_pack(&pack, &CompilerOptions::default()).expect("valid zero-argument method");
        zero["shards"][1]["payload"]["summaries"][0]["target"]["has_receiver"] = false.into();
        let pack: AuthoredSemanticModelPack = serde_json::from_value(zero).unwrap();
        assert!(
            compile_pack(&pack, &CompilerOptions::default())
                .unwrap_err()
                .iter()
                .any(|d| d.code == "summary.formals_declaration_mismatch")
        );
        for reverse in [false, true] {
            let mut v = value.clone();
            if reverse {
                v["shards"].as_array_mut().unwrap().reverse();
            }
            for shard in v["shards"].as_array_mut().unwrap() {
                shard["activation"] = if shard["id"] == "declarations" {
                    json!([{"targets":["linux"],"configurations":["debug"],"artifact_sha256":"a".repeat(64)}])
                } else {
                    json!([{"targets":["windows"],"configurations":["release"],"artifact_sha256":"b".repeat(64)}])
                };
            }
            let pack: AuthoredSemanticModelPack = serde_json::from_value(v.clone()).unwrap();
            let mut compiled =
                compile_pack(&pack, &CompilerOptions::default()).expect("valid cross-shard pack");
            {
                use crate::analyzer::semantic_model::artifact::{
                    ArtifactEncoding, CompiledPayload, DecodeLimits, canonical_json,
                    content_digest, decode_shard, manifest_content_digest,
                    manifest_semantic_digest, semantic_digest,
                };
                let shard = compiled
                    .shards
                    .iter_mut()
                    .find(|s| s.descriptor.shard_id == "declarations")
                    .unwrap();
                let mut decoded =
                    decode_shard(&shard.descriptor, &shard.bytes, &DecodeLimits::default())
                        .unwrap();
                let CompiledPayload::DeclarationFacts { members, .. } = &mut decoded.payload else {
                    unreachable!()
                };
                std::sync::Arc::make_mut(&mut members[0])
                    .signature
                    .as_mut()
                    .unwrap()
                    .parameters[0]
                    .name = Some("incorrect".into());
                let bytes = canonical_json(&decoded).unwrap();
                shard.descriptor.encoding = ArtifactEncoding::Raw;
                shard.descriptor.raw_size = bytes.len() as u64;
                shard.descriptor.stored_size = bytes.len() as u64;
                shard.descriptor.content_sha256 = content_digest(&bytes);
                shard.descriptor.stored_sha256 = content_digest(&bytes);
                shard.descriptor.semantic_sha256 = semantic_digest(&decoded).unwrap();
                shard.bytes = bytes;
                *compiled
                    .manifest
                    .shards
                    .iter_mut()
                    .find(|d| d.shard_id == shard.descriptor.shard_id)
                    .unwrap() = shard.descriptor.clone();
                compiled.manifest.semantic_sha256 =
                    manifest_semantic_digest(&compiled.manifest).unwrap();
                compiled.manifest.content_sha256 =
                    manifest_content_digest(&compiled.manifest).unwrap();
                compiled.manifest_bytes = canonical_json(&compiled.manifest).unwrap();
                let error = crate::analyzer::semantic_model::catalog::validate_pack(
                    &compiled,
                    &DecodeLimits::default(),
                )
                .err()
                .expect("contradictory compiled pack rejected");
                assert!(
                    format!("{error:?}").contains("summary.formals_declaration_mismatch"),
                    "{error:?}"
                );
            }
            let summaries = v["shards"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|s| s["id"] == "summaries")
                .unwrap();
            summaries["payload"]["summaries"][0]["target"]["formals"][0]["name"] =
                "incorrect".into();
            let broken: AuthoredSemanticModelPack = serde_json::from_value(v).unwrap();
            let errors = compile_pack(&broken, &CompilerOptions::default()).unwrap_err();
            assert!(
                errors
                    .iter()
                    .any(|d| d.code == "summary.formals_declaration_mismatch"),
                "{errors:#?}"
            );
        }
    }
}
