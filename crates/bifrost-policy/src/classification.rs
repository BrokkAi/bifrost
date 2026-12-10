//! Schema-version-1 classification reduction and report values.

use std::fmt;

use super::composition::{PrecedenceError, PrecedenceGraph};
use super::definition::{
    AnyOrAll, ClassificationPredicate, FindingCombinationId, PolicyAnalysisType, PolicyCategoryId,
    PolicyClassificationSpec, TaintImpact, TaintLabel, TaintTag, TaxonomyClassificationSpec,
    TypestateExpectationId,
};
#[cfg(test)]
use super::finding_identity::EvidenceRef;
use super::resolved::{ResolvedEndpointIdentity, ResolvedFindingCombination};

pub use brokk_bifrost_policy_api::{
    ClassificationError, ClassificationProvenance, EvidenceReferenceError, FindingClassification,
    OrganizationalRiskAssessment, OrganizationalRiskAssessmentHash, OrganizationalRiskError,
    TaxonomyClassification, TextValidationError,
};
pub(crate) use brokk_bifrost_policy_api::{
    MAX_REPORT_IDENTIFIER_BYTES, MAX_REPORT_PROSE_BYTES, normalize_evidence_refs,
    validate_required_text, validate_single_line_text,
};

/// Exact, pair-local facts visible to the generic classification reducer.
///
/// Categories remain reporting inputs: the analysis adapter never uses them
/// to decide reachability or typestate transitions. Taint callers must pass
/// only the source-endpoint partition being rendered, never the aggregate
/// sink meeting, so one source pair cannot borrow facts from another.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ClassificationProjection<'a> {
    analysis_type: PolicyAnalysisType,
    source_categories: &'a [PolicyCategoryId],
    sink_categories: &'a [PolicyCategoryId],
    source_labels: &'a [TaintLabel],
    sink_tags: &'a [TaintTag],
    sink_impacts: &'a [TaintImpact],
    selected_combination: Option<&'a FindingCombinationId>,
    typestate_expectation: Option<&'a TypestateExpectationId>,
}

impl<'a> ClassificationProjection<'a> {
    pub(crate) const fn match_finding() -> Self {
        Self::for_analysis_type(PolicyAnalysisType::Match)
    }

    pub(crate) const fn assertion_finding() -> Self {
        Self::for_analysis_type(PolicyAnalysisType::Assertion)
    }

    const fn for_analysis_type(analysis_type: PolicyAnalysisType) -> Self {
        Self {
            analysis_type,
            source_categories: &[],
            sink_categories: &[],
            source_labels: &[],
            sink_tags: &[],
            sink_impacts: &[],
            selected_combination: None,
            typestate_expectation: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn taint_pair(
        source_categories: &'a [PolicyCategoryId],
        sink_categories: &'a [PolicyCategoryId],
        source_labels: &'a [TaintLabel],
        sink_tags: &'a [TaintTag],
        sink_impacts: &'a [TaintImpact],
        selected_combination: Option<&'a FindingCombinationId>,
    ) -> Self {
        Self {
            analysis_type: PolicyAnalysisType::Taint,
            source_categories,
            sink_categories,
            source_labels,
            sink_tags,
            sink_impacts,
            selected_combination,
            typestate_expectation: None,
        }
    }

    pub(crate) const fn typestate(
        source_categories: &'a [PolicyCategoryId],
        typestate_expectation: Option<&'a TypestateExpectationId>,
    ) -> Self {
        Self {
            analysis_type: PolicyAnalysisType::Typestate,
            source_categories,
            sink_categories: &[],
            source_labels: &[],
            sink_tags: &[],
            sink_impacts: &[],
            selected_combination: None,
            typestate_expectation,
        }
    }
}

/// Run-local presentation authority built once from the exact loaded taint
/// specification and reused for every actual endpoint pair.
pub(crate) struct TaintPresentationReducer<'a> {
    combinations: &'a [ResolvedFindingCombination],
    graph: PrecedenceGraph<FindingCombinationId>,
}

impl<'a> TaintPresentationReducer<'a> {
    pub(crate) fn try_new(
        combinations: &'a [ResolvedFindingCombination],
    ) -> Result<Self, ClassificationReductionError> {
        let graph = PrecedenceGraph::try_new(
            combinations.iter().map(|value| value.id.clone()),
            combinations.iter().flat_map(|value| {
                value
                    .supersedes
                    .iter()
                    .cloned()
                    .map(|dominated| (value.id.clone(), dominated))
            }),
        )?;
        Ok(Self {
            combinations,
            graph,
        })
    }

    /// Select the one explicit rule for an actual source/sink pair. An empty
    /// candidate set means the policy default; incomparable live rules are an
    /// invariant failure because source order is never a tie-breaker.
    pub(crate) fn select(
        &self,
        source_endpoint: &ResolvedEndpointIdentity,
        sink_endpoint: &ResolvedEndpointIdentity,
    ) -> Result<Option<&'a ResolvedFindingCombination>, ClassificationReductionError> {
        let winner = self.graph.unique_winner(
            self.combinations
                .iter()
                .filter(|value| {
                    value.source_endpoints.contains(source_endpoint)
                        && value.sink_endpoints.contains(sink_endpoint)
                })
                .map(|value| value.id.clone()),
        )?;
        winner
            .map(|winner| {
                self.combinations
                    .iter()
                    .find(|value| value.id == winner)
                    .ok_or(ClassificationReductionError::MissingCombinationWinner)
            })
            .transpose()
    }
}

/// Reduce policy fallback, one winning combination, and every matching
/// ordered refinement into the canonical report classification.
pub(crate) fn reduce_finding_classification(
    spec: Option<&PolicyClassificationSpec>,
    projection: ClassificationProjection<'_>,
    combination: Option<&ResolvedFindingCombination>,
) -> Result<FindingClassification, ClassificationReductionError> {
    if combination.map(|value| &value.id) != projection.selected_combination {
        return Err(ClassificationReductionError::CombinationProjectionMismatch);
    }
    let Some(spec) = spec else {
        if combination.is_some_and(|value| !value.add_classifications.is_empty()) {
            return Err(ClassificationReductionError::CombinationClassificationsRequireFallback);
        }
        return Ok(FindingClassification::Unclassified);
    };

    let broad = classification_from_spec(&spec.fallback, ClassificationProvenance::PolicyFallback)?;
    let combination_count = combination.map_or(0, |value| value.add_classifications.len());
    let mut refinements = Vec::with_capacity(
        combination_count.saturating_add(
            spec.refinements
                .iter()
                .map(|value| value.add.len())
                .sum::<usize>(),
        ),
    );
    if let Some(combination) = combination {
        for added in &combination.add_classifications {
            refinements.push(classification_from_spec(
                added,
                ClassificationProvenance::FindingCombination {
                    combination_id: combination.id.clone(),
                },
            )?);
        }
    }
    for (index, refinement) in spec.refinements.iter().enumerate() {
        if !classification_predicate_matches(&refinement.when, projection) {
            continue;
        }
        let refinement_index = u32::try_from(index)
            .map_err(|_| ClassificationReductionError::RefinementIndexOverflow)?;
        let provenance = ClassificationProvenance::policy_refinement(refinement_index)?;
        for added in &refinement.add {
            refinements.push(classification_from_spec(added, provenance.clone())?);
        }
    }
    FindingClassification::classified(broad, refinements).map_err(Into::into)
}

fn classification_from_spec(
    spec: &TaxonomyClassificationSpec,
    provenance: ClassificationProvenance,
) -> Result<TaxonomyClassification, ClassificationReductionError> {
    TaxonomyClassification::try_new(
        spec.taxonomy.clone(),
        spec.identifier.clone(),
        spec.name.clone(),
        provenance,
    )
    .map_err(Into::into)
}

fn classification_predicate_matches(
    predicate: &ClassificationPredicate,
    projection: ClassificationProjection<'_>,
) -> bool {
    match predicate {
        ClassificationPredicate::All { predicates } => predicates
            .iter()
            .all(|predicate| classification_predicate_matches(predicate, projection)),
        ClassificationPredicate::Any { predicates } => predicates
            .iter()
            .any(|predicate| classification_predicate_matches(predicate, projection)),
        ClassificationPredicate::AnalysisType { analysis_type } => {
            *analysis_type == projection.analysis_type
        }
        ClassificationPredicate::SourceCategories { quantifier, values } => {
            quantified_membership(*quantifier, values, projection.source_categories)
        }
        ClassificationPredicate::SinkCategories { quantifier, values } => {
            quantified_membership(*quantifier, values, projection.sink_categories)
        }
        ClassificationPredicate::SourceLabels { quantifier, values } => {
            quantified_membership(*quantifier, values, projection.source_labels)
        }
        ClassificationPredicate::SinkTags { quantifier, values } => {
            quantified_membership(*quantifier, values, projection.sink_tags)
        }
        ClassificationPredicate::SinkImpacts { quantifier, values } => {
            quantified_membership(*quantifier, values, projection.sink_impacts)
        }
        ClassificationPredicate::FindingCombination { id } => {
            projection.selected_combination == Some(id)
        }
        ClassificationPredicate::TypestateExpectation { id } => {
            projection.typestate_expectation == Some(id)
        }
    }
}

pub(crate) fn quantified_membership<T: Eq>(
    quantifier: AnyOrAll,
    expected: &[T],
    actual: &[T],
) -> bool {
    match quantifier {
        AnyOrAll::Any => expected.iter().any(|value| actual.contains(value)),
        AnyOrAll::All => expected.iter().all(|value| actual.contains(value)),
    }
}

#[derive(Debug)]
pub(crate) enum ClassificationReductionError {
    InvalidClassification(ClassificationError),
    CombinationPrecedence(PrecedenceError<FindingCombinationId>),
    CombinationProjectionMismatch,
    CombinationClassificationsRequireFallback,
    MissingCombinationWinner,
    RefinementIndexOverflow,
}

impl fmt::Display for ClassificationReductionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidClassification(error) => error.fmt(formatter),
            Self::CombinationPrecedence(error) => error.fmt(formatter),
            Self::CombinationProjectionMismatch => formatter.write_str(
                "selected finding combination does not match the classification projection",
            ),
            Self::CombinationClassificationsRequireFallback => formatter.write_str(
                "finding-combination classifications require a top-level fallback classification",
            ),
            Self::MissingCombinationWinner => formatter
                .write_str("selected finding-combination winner is absent from the loaded model"),
            Self::RefinementIndexOverflow => {
                formatter.write_str("classification refinement index does not fit u32")
            }
        }
    }
}

impl std::error::Error for ClassificationReductionError {}

impl From<ClassificationError> for ClassificationReductionError {
    fn from(value: ClassificationError) -> Self {
        Self::InvalidClassification(value)
    }
}

impl From<PrecedenceError<FindingCombinationId>> for ClassificationReductionError {
    fn from(value: PrecedenceError<FindingCombinationId>) -> Self {
        Self::CombinationPrecedence(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn evidence(value: &str) -> EvidenceRef {
        EvidenceRef::try_new("policy", value).unwrap()
    }

    fn broad() -> TaxonomyClassification {
        TaxonomyClassification::try_new(
            "Bifrost",
            "INPUT-VALIDATION",
            Some("Entrée non fiable".to_string()),
            ClassificationProvenance::PolicyFallback,
        )
        .unwrap()
    }

    #[test]
    fn tagged_unit_and_data_variants_use_schema_v1_wire_shapes() {
        assert_eq!(
            serde_json::to_value(FindingClassification::Unclassified).unwrap(),
            json!({ "type": "unclassified" })
        );
        assert_eq!(
            serde_json::to_value(ClassificationProvenance::PolicyFallback).unwrap(),
            json!({ "type": "policy_fallback" })
        );
        assert_eq!(
            serde_json::to_value(
                ClassificationProvenance::analysis_evidence(
                    "bifrost.taint",
                    vec![evidence("z"), evidence("a")],
                )
                .unwrap()
            )
            .unwrap(),
            json!({
                "type": "analysis_evidence",
                "adapter": "bifrost.taint",
                "evidence_refs": ["policy:a", "policy:z"],
            })
        );
    }
    #[test]
    fn classified_results_sort_deduplicate_and_preserve_broad_identity() {
        let cwe_79 = TaxonomyClassification::try_new(
            "CWE",
            "CWE-79",
            None,
            ClassificationProvenance::policy_refinement(2).unwrap(),
        )
        .unwrap();
        let cwe_20 = TaxonomyClassification::try_new(
            "CWE",
            "CWE-20",
            None,
            ClassificationProvenance::policy_refinement(1).unwrap(),
        )
        .unwrap();
        let repeated_broad = TaxonomyClassification::try_new(
            broad().taxonomy(),
            broad().identifier(),
            Some("narrow spelling cannot replace broad".to_string()),
            ClassificationProvenance::policy_refinement(0).unwrap(),
        )
        .unwrap();

        let result = FindingClassification::classified(
            broad(),
            vec![cwe_79.clone(), repeated_broad, cwe_20.clone(), cwe_79],
        )
        .unwrap();
        assert_eq!(
            result
                .refinements()
                .iter()
                .map(TaxonomyClassification::identifier)
                .collect::<Vec<_>>(),
            ["CWE-20", "CWE-79"]
        );
        assert_eq!(result.broad().unwrap().identifier(), "INPUT-VALIDATION");
    }

    #[test]
    fn generic_reducer_is_pair_local_and_prefers_combination_provenance() {
        let fallback = TaxonomyClassificationSpec {
            taxonomy: "Bifrost".to_string(),
            identifier: "FLOW".to_string(),
            name: None,
        };
        let cwe = TaxonomyClassificationSpec {
            taxonomy: "CWE".to_string(),
            identifier: "CWE-20".to_string(),
            name: Some("Improper Input Validation".to_string()),
        };
        let combination_id = FindingCombinationId::new("specific").unwrap();
        let spec = PolicyClassificationSpec {
            fallback,
            refinements: vec![super::super::definition::ClassificationRefinementSpec {
                when: ClassificationPredicate::SourceCategories {
                    quantifier: AnyOrAll::Any,
                    values: vec![PolicyCategoryId::new("input.other").unwrap()],
                },
                add: vec![cwe.clone()],
            }],
            cvss: None,
        };
        let combination = ResolvedFindingCombination::new(
            combination_id.clone(),
            Vec::new(),
            Vec::new(),
            "specific message".to_string(),
            None,
            vec![cwe],
            Vec::new(),
        );
        let source_categories = vec![PolicyCategoryId::new("input.actual").unwrap()];
        let projection = ClassificationProjection::taint_pair(
            &source_categories,
            &[],
            &[],
            &[],
            &[],
            Some(&combination_id),
        );
        let reduced =
            reduce_finding_classification(Some(&spec), projection, Some(&combination)).unwrap();
        assert_eq!(reduced.broad().unwrap().identifier(), "FLOW");
        assert_eq!(reduced.refinements().len(), 1);
        assert!(matches!(
            reduced.refinements()[0].provenance(),
            ClassificationProvenance::FindingCombination { combination_id: id }
                if id == &combination_id
        ));
        assert!(matches!(
            reduce_finding_classification(None, projection, Some(&combination)),
            Err(ClassificationReductionError::CombinationClassificationsRequireFallback)
        ));
    }

    #[test]
    fn organizational_risk_hashes_normalized_content_not_input_order() {
        let first = OrganizationalRiskAssessment::try_new(
            "owasp-risk".to_string(),
            "high".to_string(),
            "Customer records are exposed".to_string(),
            vec![evidence("z"), evidence("a"), evidence("z")],
            Some("risk-team".to_string()),
        )
        .unwrap();
        let second = OrganizationalRiskAssessment::try_new(
            "owasp-risk".to_string(),
            "high".to_string(),
            "Customer records are exposed".to_string(),
            vec![evidence("a"), evidence("z")],
            Some("risk-team".to_string()),
        )
        .unwrap();

        assert_eq!(first, second);
        assert_eq!(first.evidence_refs(), [evidence("a"), evidence("z")]);
        assert_eq!(first.content_hash().to_string().len(), 64);
        let json = serde_json::to_value(first).unwrap();
        assert_eq!(json["content_hash"].as_str().unwrap().len(), 64);
    }
}
