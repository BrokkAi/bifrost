//! Query feature requirements and capability diagnostics.
//!
//! `CodeQuery` remains the semantic matcher input. This module is the narrower
//! planning surface for asking whether a language adapter can evaluate the
//! kinds and roles a query references, and for turning unsupported features
//! into stable diagnostics.

use super::edges::EdgeAxis;
use super::kinds::{NormalizedKind, Role};
use super::materialization::MaterializationAxis;
use super::occurrences::OccurrenceRole;
use super::resolution::EnvironmentAxis;
use super::routes::{IdentityAxis, RouteHopKind};
use crate::analyzer::Language;
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
use brokk_bifrost_rql::{CodeQuerySeed, OccurrenceFilter, Pattern};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum KindRequirement {
    Any,
    Named(NormalizedKind),
}

impl KindRequirement {
    fn label(self) -> &'static str {
        match self {
            Self::Any => "any emitted kind",
            Self::Named(kind) => kind.label(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum QueryFeature {
    Kind(NormalizedKind),
    Role(Role),
    DeclarationModifiers(KindRequirement),
    DeclarationTypeKind(KindRequirement),
    /// Exact language-neutral value of a normalized boolean literal.
    BooleanLiteralValue,
    /// AST-backed modifier state of callable facts.
    AsyncCallableValue,
    UnsafeContext,
    /// Decoded value of a normalized string literal.
    StringLiteralValue,
    /// Exact canonical decimal value and bit masks for integer literals.
    IntegerLiteralValue,
    /// Decoded literal equality for Python dictionary keys.
    DuplicateDictionaryKey,
    /// Direct tuple/list assignment side shapes and unstarred element counts.
    AssignmentShape,
    /// Produced by [`QueryFeatures::for_occurrence_filter`]: the occurrence
    /// roles a query's `:class`/`:role` filter depends on being classified.
    OccurrenceRole(OccurrenceRole),
    /// The lexical-environment axes an environment or candidate query depends
    /// on an adapter answering (issue #1474).
    ///
    /// The query surface that produces these arrives with the `scopes`,
    /// `bindings`, `binding-of` and `candidates-of` steps; the variant
    /// exists now so the environment support tables the adapters already
    /// declare have exactly one route to a diagnostic, and so the derivation
    /// layer built next has the message to report against. This mirrors how
    /// `OccurrenceRole` was parked between its registry and its query surface.
    #[allow(dead_code)]
    EnvironmentAxis(EnvironmentAxis),
    /// The declaration-materialization axes a generation, export, state, or
    /// linkage query depends on an adapter answering (issue #1476).
    ///
    /// The query surface that produces these arrives with the
    /// `generation-sites`, `exports`, `generates` and `implementation-of`
    /// steps; the variant exists now so the materialization support tables
    /// the adapters already declare have exactly one route to a diagnostic,
    /// and so the derivation layer built next has the message to report
    /// against. This mirrors how `OccurrenceRole` and `EnvironmentAxis` were
    /// parked between their registries and their query surfaces.
    #[allow(dead_code)]
    MaterializationAxis(MaterializationAxis),
    /// The reference-edge axes an edge query or parity assertion depends on an
    /// adapter answering (issue #1479).
    ///
    /// The query surface that produces these arrives with the edge seeds and
    /// steps; the variant exists now so the edge support tables the adapters
    /// already declare have exactly one route to a diagnostic, and so the
    /// derivation layer built next has the message to report against. This is
    /// the same parking `EnvironmentAxis` had between its registry and its
    /// query surface.
    #[allow(dead_code)]
    EdgeAxis(EdgeAxis),
    /// The identity/route axes a qualified-path, canonical-identity or route
    /// query depends on an adapter answering (issue #1475).
    /// The query surface that produces these arrives with the `paths`,
    /// `segments-of`, `canonical-of` and `routes-of` steps; the variant exists
    /// now so the identity support tables the adapters already declare have
    /// exactly one route to a diagnostic. Parked exactly as `EnvironmentAxis`
    /// was between its registry and its query surface.
    #[allow(dead_code)]
    IdentityAxis(IdentityAxis),
    /// The indirection relations a route query depends on an adapter
    /// supplying edges for (issue #1475). Parked alongside `IdentityAxis`.
    #[allow(dead_code)]
    RouteRelation(RouteHopKind),
}

/// Static counterpart to the execution provider's query feature check.
pub(crate) fn spec_supports_feature(spec: &dyn StructuralSpec, feature: QueryFeature) -> bool {
    let supports_kinds = |requirement, authoritative: &[NormalizedKind]| {
        spec.emitted_kinds()
            .into_iter()
            .filter(|kind| match requirement {
                KindRequirement::Any => true,
                KindRequirement::Named(named) => kind.satisfies(named),
            })
            .all(|kind| authoritative.contains(&kind))
    };
    match feature {
        QueryFeature::Kind(kind) => spec.supports_kind(kind),
        QueryFeature::DeclarationModifiers(requirement) => {
            supports_kinds(requirement, spec.authoritative_modifier_kinds())
        }
        QueryFeature::DeclarationTypeKind(requirement) => {
            supports_kinds(requirement, spec.authoritative_type_kind_kinds())
        }
        QueryFeature::Role(role) => {
            spec.supports_role(role)
                && (!role.has_coverage() || !spec.certified_role_kinds(role).is_empty())
        }
        QueryFeature::BooleanLiteralValue => spec.supports_boolean_literal_value(),
        QueryFeature::AsyncCallableValue => spec.supports_async_callable_value(),
        QueryFeature::UnsafeContext => spec.supports_unsafe_context(),
        QueryFeature::StringLiteralValue => spec.supports_string_literal_value(),
        QueryFeature::AssignmentShape => spec.supports_assignment_shape(),
        QueryFeature::IntegerLiteralValue => spec.supports_integer_literal_value(),
        QueryFeature::DuplicateDictionaryKey => spec.supports_duplicate_dictionary_keys(),
        QueryFeature::OccurrenceRole(role) => spec.occurrence_role_support().is_supported(role),
        QueryFeature::EnvironmentAxis(axis) => {
            spec.lexical_environment_support().is_supported(axis)
        }
        QueryFeature::MaterializationAxis(axis) => {
            spec.materialization_support().is_supported(axis)
        }
        QueryFeature::EdgeAxis(axis) => spec.reference_edge_support().is_supported(axis),
        QueryFeature::IdentityAxis(axis) => spec.identity_route_support().supports_axis(axis),
        QueryFeature::RouteRelation(relation) => {
            spec.identity_route_support().supports_relation(relation)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct QueryFeatures {
    features: Vec<QueryFeature>,
}

impl QueryFeatures {
    pub(crate) fn for_query(query: &CodeQuerySeed) -> Self {
        let mut features = Vec::new();
        query.walk_patterns(|pattern, role, effective_kinds| {
            features.extend(pattern.kinds.iter().copied().map(QueryFeature::Kind));
            features.extend(pattern.not_kinds.iter().copied().map(QueryFeature::Kind));
            features.extend(role.map(QueryFeature::Role));
            collect_declaration_attribute_features(pattern, effective_kinds, &mut features);
            if pattern.boolean_value.is_some() {
                features.push(QueryFeature::BooleanLiteralValue);
            }
            if pattern.is_async.is_some() {
                features.push(QueryFeature::AsyncCallableValue);
            }
            if pattern.string_value.is_some() {
                features.push(QueryFeature::StringLiteralValue);
            }
            if pattern.unsafe_context.is_some() {
                features.push(QueryFeature::UnsafeContext);
            }
            if pattern.duplicate_key.is_some() {
                features.push(QueryFeature::DuplicateDictionaryKey);
            }
            if pattern.integer_value.is_some()
                || pattern.integer_has_any_bits.is_some()
                || pattern.integer_has_all_bits.is_some()
                || pattern.integer_has_no_bits.is_some()
            {
                features.push(QueryFeature::IntegerLiteralValue);
            }
            if pattern.assignment_target_kind.is_some()
                || pattern.assignment_value_kind.is_some()
                || pattern.assignment_target_unstarred_count.is_some()
                || pattern.assignment_value_unstarred_count.is_some()
                || pattern.assignment_target_starred.is_some()
                || pattern.assignment_value_starred.is_some()
                || pattern.assignment_unstarred_count_mismatch.is_some()
            {
                features.push(QueryFeature::AssignmentShape);
            }
        });
        Self::new(features)
    }

    /// The occurrence roles an occurrence query depends on.
    ///
    /// An unconstrained filter depends on every role, so an adapter that
    /// classifies none of them makes the whole answer untrustworthy rather
    /// than merely incomplete for one role.
    pub(crate) fn for_occurrence_filter(filter: &OccurrenceFilter) -> Self {
        Self::new(
            filter
                .required_roles()
                .into_iter()
                .map(QueryFeature::OccurrenceRole),
        )
    }

    fn new(features: impl IntoIterator<Item = QueryFeature>) -> Self {
        let mut features = features.into_iter().collect::<Vec<_>>();
        features.sort_unstable();
        features.dedup();
        Self { features }
    }

    pub(crate) fn unsupported_by(
        &self,
        mut supports: impl FnMut(QueryFeature) -> bool,
    ) -> UnsupportedQueryFeatures {
        let mut unsupported = UnsupportedQueryFeatures::default();
        for &feature in &self.features {
            if supports(feature) {
                continue;
            }
            match feature {
                QueryFeature::Kind(kind) => unsupported.kinds.push(kind),
                QueryFeature::Role(role) => unsupported.roles.push(role),
                QueryFeature::DeclarationModifiers(kind) => unsupported.modifiers.push(kind),
                QueryFeature::DeclarationTypeKind(kind) => unsupported.type_kinds.push(kind),
                QueryFeature::BooleanLiteralValue => unsupported.boolean_literal_value = true,
                QueryFeature::AsyncCallableValue => unsupported.async_callable_value = true,
                QueryFeature::UnsafeContext => unsupported.unsafe_context = true,
                QueryFeature::StringLiteralValue => unsupported.string_literal_value = true,
                QueryFeature::IntegerLiteralValue => unsupported.integer_literal_value = true,
                QueryFeature::DuplicateDictionaryKey => unsupported.duplicate_dictionary_key = true,
                QueryFeature::AssignmentShape => unsupported.assignment_shape = true,
                QueryFeature::OccurrenceRole(role) => unsupported.occurrence_roles.push(role),
                QueryFeature::EnvironmentAxis(axis) => unsupported.environment_axes.push(axis),
                QueryFeature::MaterializationAxis(axis) => {
                    unsupported.materialization_axes.push(axis)
                }
                QueryFeature::EdgeAxis(axis) => unsupported.edge_axes.push(axis),
                QueryFeature::IdentityAxis(axis) => unsupported.identity_axes.push(axis),
                QueryFeature::RouteRelation(relation) => unsupported.route_relations.push(relation),
            }
        }
        unsupported
    }
}

fn collect_declaration_attribute_features(
    pattern: &Pattern,
    effective_kinds: &[NormalizedKind],
    features: &mut Vec<QueryFeature>,
) {
    if pattern.modifier.is_none() && pattern.type_kind.is_none() {
        return;
    }
    let requirements = if effective_kinds.is_empty() {
        vec![KindRequirement::Any]
    } else {
        effective_kinds
            .iter()
            .copied()
            .map(KindRequirement::Named)
            .collect()
    };
    for requirement in requirements {
        if pattern.modifier.is_some() {
            features.push(QueryFeature::DeclarationModifiers(requirement));
        }
        if pattern.type_kind.is_some() {
            features.push(QueryFeature::DeclarationTypeKind(requirement));
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnsupportedQueryFeatures {
    kinds: Vec<NormalizedKind>,
    roles: Vec<Role>,
    modifiers: Vec<KindRequirement>,
    type_kinds: Vec<KindRequirement>,
    boolean_literal_value: bool,
    async_callable_value: bool,
    unsafe_context: bool,
    string_literal_value: bool,
    integer_literal_value: bool,
    duplicate_dictionary_key: bool,
    assignment_shape: bool,
    occurrence_roles: Vec<OccurrenceRole>,
    environment_axes: Vec<EnvironmentAxis>,
    materialization_axes: Vec<MaterializationAxis>,
    edge_axes: Vec<EdgeAxis>,
    identity_axes: Vec<IdentityAxis>,
    route_relations: Vec<RouteHopKind>,
}

impl UnsupportedQueryFeatures {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub(crate) fn into_diagnostics(self, language: Language) -> Vec<QueryCapabilityDiagnostic> {
        let mut diagnostics = Vec::new();
        if !self.kinds.is_empty() {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::Kinds(self.kinds),
            });
        }
        if !self.roles.is_empty() {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::Roles(self.roles),
            });
        }
        for (requirements, axis) in [
            (self.modifiers, "declaration modifiers"),
            (self.type_kinds, "declaration type kind"),
        ] {
            if !requirements.is_empty() {
                diagnostics.push(QueryCapabilityDiagnostic {
                    language,
                    unsupported: UnsupportedFeatureGroup::DeclarationAttributes(axis, requirements),
                });
            }
        }
        if self.boolean_literal_value {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::BooleanLiteralValue,
            });
        }
        if self.unsafe_context {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::UnsafeContext,
            });
        }
        if self.async_callable_value {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::AsyncCallableValue,
            });
        }
        if self.string_literal_value {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::StringLiteralValue,
            });
        }
        if self.assignment_shape {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::AssignmentShape,
            });
        }
        if self.integer_literal_value {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::IntegerLiteralValue,
            });
        }
        if self.duplicate_dictionary_key {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::DuplicateDictionaryKey,
            });
        }
        if !self.occurrence_roles.is_empty() {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::OccurrenceRoles(self.occurrence_roles),
            });
        }
        if !self.environment_axes.is_empty() {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::EnvironmentAxes(self.environment_axes),
            });
        }
        if !self.materialization_axes.is_empty() {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::MaterializationAxes(
                    self.materialization_axes,
                ),
            });
        }
        if !self.edge_axes.is_empty() {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::EdgeAxes(self.edge_axes),
            });
        }
        if !self.identity_axes.is_empty() {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::IdentityAxes(self.identity_axes),
            });
        }
        if !self.route_relations.is_empty() {
            diagnostics.push(QueryCapabilityDiagnostic {
                language,
                unsupported: UnsupportedFeatureGroup::RouteRelations(self.route_relations),
            });
        }
        diagnostics
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QueryCapabilityDiagnostic {
    language: Language,
    unsupported: UnsupportedFeatureGroup,
}

impl QueryCapabilityDiagnostic {
    pub(crate) fn language(&self) -> Language {
        self.language
    }

    pub(crate) fn message(&self) -> String {
        match &self.unsupported {
            UnsupportedFeatureGroup::DeclarationAttributes(axis, requirements) => format!(
                "structural adapter for {} does not support {} for kind requirement(s): {}",
                self.language.config_label(),
                axis,
                labels(requirements.iter().copied().map(KindRequirement::label))
            ),
            UnsupportedFeatureGroup::Kinds(kinds) => format!(
                "structural adapter for {} does not support kind(s): {}",
                self.language.config_label(),
                labels(kinds.iter().copied().map(NormalizedKind::label))
            ),
            UnsupportedFeatureGroup::Roles(roles) => format!(
                "structural adapter for {} does not support role(s): {}",
                self.language.config_label(),
                labels(roles.iter().copied().map(Role::label))
            ),
            UnsupportedFeatureGroup::BooleanLiteralValue => format!(
                "structural adapter for {} does not support exact boolean-literal values",
                self.language.config_label()
            ),
            UnsupportedFeatureGroup::UnsafeContext => format!(
                "structural adapter for {} does not support unsafe-context on calls",
                self.language.config_label()
            ),
            UnsupportedFeatureGroup::AsyncCallableValue => format!(
                "structural adapter for {} does not support AST-backed callable asyncness",
                self.language.config_label()
            ),
            UnsupportedFeatureGroup::StringLiteralValue => format!(
                "structural adapter for {} does not support decoded string-literal values",
                self.language.config_label()
            ),
            UnsupportedFeatureGroup::AssignmentShape => format!(
                "structural adapter for {} does not support direct assignment-shape facts",
                self.language.config_label()
            ),
            UnsupportedFeatureGroup::IntegerLiteralValue => format!(
                "structural adapter for {} does not support exact integer-literal values",
                self.language.config_label()
            ),
            UnsupportedFeatureGroup::DuplicateDictionaryKey => format!(
                "structural adapter for {} does not support duplicate Python dictionary-key analysis",
                self.language.config_label()
            ),
            UnsupportedFeatureGroup::OccurrenceRoles(roles) => format!(
                "structural adapter for {} does not support occurrence role(s): {}",
                self.language.config_label(),
                labels(roles.iter().copied().map(OccurrenceRole::label))
            ),
            UnsupportedFeatureGroup::EnvironmentAxes(axes) => format!(
                "structural adapter for {} does not support lexical environment axis(es): {}",
                self.language.config_label(),
                labels(axes.iter().copied().map(EnvironmentAxis::label))
            ),
            UnsupportedFeatureGroup::MaterializationAxes(axes) => format!(
                "structural adapter for {} does not support declaration materialization axis(es): {}",
                self.language.config_label(),
                labels(axes.iter().copied().map(MaterializationAxis::label))
            ),
            UnsupportedFeatureGroup::EdgeAxes(axes) => format!(
                "structural adapter for {} does not support reference-edge axis(es): {}",
                self.language.config_label(),
                labels(axes.iter().copied().map(EdgeAxis::label))
            ),
            UnsupportedFeatureGroup::IdentityAxes(axes) => format!(
                "structural adapter for {} does not support identity axis(es): {}",
                self.language.config_label(),
                labels(axes.iter().copied().map(IdentityAxis::label))
            ),
            UnsupportedFeatureGroup::RouteRelations(relations) => format!(
                "structural adapter for {} does not supply route relation(s): {}",
                self.language.config_label(),
                labels(relations.iter().copied().map(RouteHopKind::label))
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UnsupportedFeatureGroup {
    DeclarationAttributes(&'static str, Vec<KindRequirement>),
    Kinds(Vec<NormalizedKind>),
    Roles(Vec<Role>),
    BooleanLiteralValue,
    AsyncCallableValue,
    UnsafeContext,
    StringLiteralValue,
    IntegerLiteralValue,
    DuplicateDictionaryKey,
    AssignmentShape,
    OccurrenceRoles(Vec<OccurrenceRole>),
    EnvironmentAxes(Vec<EnvironmentAxis>),
    MaterializationAxes(Vec<MaterializationAxis>),
    EdgeAxes(Vec<EdgeAxis>),
    IdentityAxes(Vec<IdentityAxis>),
    RouteRelations(Vec<RouteHopKind>),
}

fn labels(labels: impl Iterator<Item = &'static str>) -> String {
    labels.collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structural::CodeQuery;
    use serde_json::json;

    #[test]
    fn query_features_are_grouped_and_sorted() {
        let query = CodeQuery::from_json(&json!({
            "match": {
                "kind": "call",
                "callee": { "name": "eval" },
                "kwargs": { "shell": { "kind": "boolean_literal" } }
            },
            "not_inside": { "kind": "class" }
        }))
        .expect("query should parse");

        let unsupported =
            QueryFeatures::for_query(query.seed().unwrap()).unsupported_by(|feature| {
                !matches!(
                    feature,
                    QueryFeature::Kind(NormalizedKind::BooleanLiteral)
                        | QueryFeature::Role(Role::Kwarg)
                )
            });
        let diagnostics = unsupported.into_diagnostics(Language::Python);

        assert_eq!(diagnostics.len(), 2);
        assert_eq!(
            diagnostics[0].message(),
            "structural adapter for python does not support kind(s): boolean_literal"
        );
        assert_eq!(
            diagnostics[1].message(),
            "structural adapter for python does not support role(s): kwargs"
        );
    }

    #[test]
    fn unsupported_boolean_literal_values_have_an_explicit_diagnostic() {
        let query = CodeQuery::from_json(&json!({
            "match": {
                "kind": "boolean_literal",
                "boolean_value": true
            }
        }))
        .expect("query should parse");

        let diagnostics = QueryFeatures::for_query(query.seed().unwrap())
            .unsupported_by(|feature| !matches!(feature, QueryFeature::BooleanLiteralValue))
            .into_diagnostics(Language::Php);

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].message(),
            "structural adapter for php does not support exact boolean-literal values"
        );
    }

    #[test]
    fn unsupported_assignment_shapes_have_an_explicit_diagnostic() {
        let query = CodeQuery::from_json(&json!({
            "match": {
                "kind": "assignment",
                "assignment_target_kind": "tuple"
            }
        }))
        .expect("query should parse");

        let diagnostics = QueryFeatures::for_query(query.seed().unwrap())
            .unsupported_by(|feature| !matches!(feature, QueryFeature::AssignmentShape))
            .into_diagnostics(Language::Php);

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].message(),
            "structural adapter for php does not support direct assignment-shape facts"
        );
    }

    #[test]
    fn unsupported_integer_literal_values_have_an_explicit_diagnostic() {
        let query = CodeQuery::from_json(&json!({
            "match": {
                "kind": "numeric_literal",
                "integer_has_any_bits": 2
            }
        }))
        .expect("query should parse");

        let diagnostics = QueryFeatures::for_query(query.seed().unwrap())
            .unsupported_by(|feature| !matches!(feature, QueryFeature::IntegerLiteralValue))
            .into_diagnostics(Language::Php);

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].message(),
            "structural adapter for php does not support exact integer-literal values"
        );
    }

    /// An occurrence role an adapter has not declared must reach the same
    /// `Incomplete` diagnostic spine kinds and roles already use (#1473), so a
    /// query depending on it is never silently answered from zero rows.
    #[test]
    fn unsupported_occurrence_roles_become_their_own_diagnostic_group() {
        let features = QueryFeatures::new([
            QueryFeature::OccurrenceRole(OccurrenceRole::Binder),
            QueryFeature::OccurrenceRole(OccurrenceRole::DeclarationName),
            QueryFeature::Kind(NormalizedKind::Class),
        ]);
        let diagnostics = features
            .unsupported_by(|feature| matches!(feature, QueryFeature::Kind(_)))
            .into_diagnostics(Language::Scala);

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].message(),
            "structural adapter for scala does not support occurrence role(s): declaration_name, binder"
        );
    }

    /// An adapter that declares no lexical environment must reach the same
    /// `Incomplete` diagnostic spine (#1474), and each unsupported family stays
    /// its own group so a caller can tell "cannot classify this token" from
    /// "cannot state this file's scopes".
    #[test]
    fn unsupported_environment_axes_become_their_own_diagnostic_group() {
        let features = QueryFeatures::new([
            QueryFeature::EnvironmentAxis(EnvironmentAxis::Scopes),
            QueryFeature::EnvironmentAxis(EnvironmentAxis::CandidateRejection),
            QueryFeature::OccurrenceRole(OccurrenceRole::Binder),
        ]);
        assert_unsupported_groups(
            features,
            Language::Scala,
            &[
                "structural adapter for scala does not support occurrence role(s): binder",
                "structural adapter for scala does not support lexical environment axis(es): scopes, candidate_rejection",
            ],
        );
    }

    /// An adapter that declares no edge axes must reach the same `Incomplete`
    /// diagnostic spine (#1479), and the family stays its own group so a
    /// caller can tell "cannot state this file's environment" from "cannot
    /// project reference edges".
    #[test]
    fn unsupported_edge_axes_become_their_own_diagnostic_group() {
        let features = QueryFeatures::new([
            QueryFeature::EdgeAxis(EdgeAxis::ForwardProjection),
            QueryFeature::EdgeAxis(EdgeAxis::OwnerClassification),
            QueryFeature::EnvironmentAxis(EnvironmentAxis::Scopes),
        ]);
        assert_unsupported_groups(
            features,
            Language::Kotlin,
            &[
                "structural adapter for kotlin does not support lexical environment axis(es): scopes",
                "structural adapter for kotlin does not support reference-edge axis(es): forward_projection, owner_classification",
            ],
        );
    }

    /// An adapter that answers no identity axis and supplies no route relation
    /// must reach the same `Incomplete` diagnostic spine (#1475), with the two
    /// tables staying separate groups so a caller can tell "cannot decode this
    /// language's paths" from "does not supply this indirection relation".
    #[test]
    fn unsupported_identity_axes_and_route_relations_become_their_own_groups() {
        let features = QueryFeatures::new([
            QueryFeature::IdentityAxis(IdentityAxis::PathSegments),
            QueryFeature::IdentityAxis(IdentityAxis::SegmentResolution),
            QueryFeature::RouteRelation(RouteHopKind::ReExport),
        ]);
        let diagnostics = features
            .unsupported_by(|_| false)
            .into_diagnostics(Language::Ruby);

        assert_eq!(diagnostics.len(), 2);
        assert_eq!(
            diagnostics[0].message(),
            "structural adapter for ruby does not support identity axis(es): path_segments, segment_resolution"
        );
        assert_eq!(
            diagnostics[1].message(),
            "structural adapter for ruby does not supply route relation(s): re_export"
        );
    }

    /// An adapter that records no materialization provenance must reach the
    /// same `Incomplete` diagnostic spine (#1476), and the family stays its
    /// own group so a caller can tell "cannot state this file's scopes" from
    /// "cannot state where this file's declarations come from".
    #[test]
    fn unsupported_materialization_axes_become_their_own_diagnostic_group() {
        let features = QueryFeatures::new([
            QueryFeature::MaterializationAxis(MaterializationAxis::GenerationSites),
            QueryFeature::MaterializationAxis(MaterializationAxis::ImplementationLinkage),
            QueryFeature::EnvironmentAxis(EnvironmentAxis::Scopes),
        ]);
        assert_unsupported_groups(
            features,
            Language::Go,
            &[
                "structural adapter for go does not support lexical environment axis(es): scopes",
                "structural adapter for go does not support declaration materialization axis(es): generation_sites, implementation_linkage",
            ],
        );
    }

    fn assert_unsupported_groups(
        features: QueryFeatures,
        language: Language,
        expected_messages: &[&str],
    ) {
        let diagnostics = features
            .unsupported_by(|_| false)
            .into_diagnostics(language);
        let messages = diagnostics
            .iter()
            .map(|diagnostic| diagnostic.message())
            .collect::<Vec<_>>();
        assert_eq!(messages, expected_messages);
    }
}
