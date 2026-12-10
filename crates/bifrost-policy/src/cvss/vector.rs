//! Backend access to shared CVSS scoring validation.

pub(super) use brokk_bifrost_policy_api::score_metrics;
#[cfg(test)]
use brokk_bifrost_policy_api::{
    CvssComponentResult, CvssMetric, CvssMetricEvidence, CvssMetricValue, CvssMetricValueToken,
    CvssNomenclature, CvssSeverity, CvssValidationError, MetricGroup, metric_group,
    validate_component_values, validate_scored_vectors,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cvss::{CvssEvidenceBasis, CvssEvidenceContentHash, required_scope};
    use crate::definition::{
        CvssBaseMetric as B, CvssEnvironmentalOrSupplementalMetric as ES, CvssThreatMetric as T,
    };
    use crate::finding_identity::EvidenceRef;

    fn base(metric: B) -> CvssMetric {
        CvssMetric::Base { metric }
    }

    fn threat() -> CvssMetric {
        CvssMetric::Threat { metric: T::E }
    }

    fn environmental(metric: ES) -> CvssMetric {
        CvssMetric::EnvironmentalOrSupplemental { metric }
    }

    fn pinned_token(value: &str) -> CvssMetricValueToken {
        match value {
            "N" => CvssMetricValueToken::N,
            "L" => CvssMetricValueToken::L,
            "P" => CvssMetricValueToken::P,
            "H" => CvssMetricValueToken::H,
            "U" => CvssMetricValueToken::U,
            _ => panic!("unknown pinned CVSS token {value}"),
        }
    }

    fn pinned_base_metric(label: &str) -> B {
        match label {
            "AV" => B::Av,
            "AC" => B::Ac,
            "AT" => B::At,
            "PR" => B::Pr,
            "UI" => B::Ui,
            "VC" => B::Vc,
            "VI" => B::Vi,
            "VA" => B::Va,
            "SC" => B::Sc,
            "SI" => B::Si,
            "SA" => B::Sa,
            _ => panic!("unknown pinned CVSS base metric {label}"),
        }
    }

    fn pinned_environmental_metric(label: &str) -> ES {
        match label {
            "CR" => ES::Cr,
            "IR" => ES::Ir,
            "AR" => ES::Ar,
            "MAV" => ES::Mav,
            "MAC" => ES::Mac,
            "MAT" => ES::Mat,
            "MVC" => ES::Mvc,
            "MVI" => ES::Mvi,
            "MVA" => ES::Mva,
            _ => panic!("unknown pinned CVSS environmental metric {label}"),
        }
    }

    fn pinned_values(
        case: &crate::test_support::cvss_vectors::PinnedCvssVector,
    ) -> Vec<(CvssMetric, CvssMetricValueToken)> {
        let mut values = case
            .base
            .iter()
            .map(|(metric, value)| (base(pinned_base_metric(metric)), pinned_token(value)))
            .collect::<Vec<_>>();
        values.extend(case.threat.iter().map(|(metric, value)| {
            assert_eq!(*metric, "E");
            (threat(), pinned_token(value))
        }));
        values.extend(case.environment.iter().map(|(metric, value)| {
            (
                environmental(pinned_environmental_metric(metric)),
                pinned_token(value),
            )
        }));
        values
    }

    fn evidence(values: &[(CvssMetric, CvssMetricValueToken)]) -> Vec<CvssMetricEvidence> {
        values
            .iter()
            .enumerate()
            .map(|(index, &(metric, token))| {
                let basis = match metric_group(metric) {
                    MetricGroup::Base => CvssEvidenceBasis::PolicyAssertion,
                    MetricGroup::Threat => CvssEvidenceBasis::ThreatFeed,
                    MetricGroup::Environmental | MetricGroup::Supplemental => {
                        CvssEvidenceBasis::EnvironmentProfile
                    }
                };
                CvssMetricEvidence::try_new(
                    metric,
                    CvssMetricValue::try_new(metric, token).unwrap(),
                    basis,
                    vec![EvidenceRef::try_new("cvss", format!("metric-{index}")).unwrap()],
                    "Pinned CVSS vector evidence".to_string(),
                    Vec::new(),
                    "bifrost-test".to_string(),
                    None,
                    required_scope(metric),
                    CvssEvidenceContentHash::from_bytes([u8::try_from(index + 1).unwrap(); 32]),
                )
                .unwrap()
            })
            .collect()
    }

    fn assert_projection(
        values: &[(CvssMetric, CvssMetricValueToken)],
        expected_vector: &str,
        expected_nomenclature: CvssNomenclature,
        expected_score: f64,
        expected_severity: CvssSeverity,
    ) {
        let metrics = evidence(values);
        let scored = score_metrics(&metrics).unwrap();
        assert_eq!(scored.full_vector, expected_vector);
        assert_eq!(scored.nomenclature, expected_nomenclature);
        let named = scored
            .components
            .iter()
            .find(|component| component.nomenclature() == expected_nomenclature)
            .unwrap();
        assert_eq!(named.vector(), expected_vector);
        assert_eq!(named.score(), expected_score);
        assert_eq!(named.severity(), expected_severity);
        assert_eq!(
            validate_scored_vectors(expected_vector, &scored.components, &metrics).unwrap(),
            expected_nomenclature
        );
    }

    #[test]
    fn scores_pinned_first_vectors_through_typed_evidence() {
        for case in crate::test_support::cvss_vectors::PINNED_FIRST_CVSS_VECTORS
            .iter()
            .filter(|case| case.id != "test.cvss-zero")
        {
            let nomenclature = match case.nomenclature {
                "B" => CvssNomenclature::B,
                "BT" => CvssNomenclature::BT,
                "BE" => CvssNomenclature::BE,
                "BTE" => CvssNomenclature::BTE,
                other => panic!("unknown pinned CVSS nomenclature {other}"),
            };
            let severity = match case.severity {
                "Medium" => CvssSeverity::Medium,
                "High" => CvssSeverity::High,
                other => panic!("unknown pinned CVSS severity {other}"),
            };
            assert_projection(
                &pinned_values(case),
                case.vector,
                nomenclature,
                case.score,
                severity,
            );
        }
    }

    #[test]
    fn scores_complete_all_none_impacts_as_zero() {
        let case = crate::test_support::cvss_vectors::PINNED_FIRST_CVSS_VECTORS
            .iter()
            .find(|case| case.id == "test.cvss-zero")
            .expect("pinned zero-score vector");
        assert_projection(
            &pinned_values(case),
            case.vector,
            CvssNomenclature::B,
            case.score,
            CvssSeverity::None,
        );
    }

    #[test]
    fn omits_x_and_keeps_supplemental_metrics_out_of_components() {
        let values = [
            (base(B::Av), CvssMetricValueToken::N),
            (base(B::Ac), CvssMetricValueToken::L),
            (base(B::At), CvssMetricValueToken::N),
            (base(B::Pr), CvssMetricValueToken::N),
            (base(B::Ui), CvssMetricValueToken::N),
            (base(B::Vc), CvssMetricValueToken::N),
            (base(B::Vi), CvssMetricValueToken::N),
            (base(B::Va), CvssMetricValueToken::N),
            (base(B::Sc), CvssMetricValueToken::N),
            (base(B::Si), CvssMetricValueToken::N),
            (base(B::Sa), CvssMetricValueToken::N),
            (threat(), CvssMetricValueToken::X),
            (environmental(ES::Cr), CvssMetricValueToken::X),
            (environmental(ES::Mav), CvssMetricValueToken::X),
            (environmental(ES::S), CvssMetricValueToken::X),
            (environmental(ES::Au), CvssMetricValueToken::Y),
            (environmental(ES::U), CvssMetricValueToken::Red),
        ];
        let scored = score_metrics(&evidence(&values)).unwrap();
        assert_eq!(
            scored.full_vector,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/AU:Y/U:Red"
        );
        assert_eq!(scored.nomenclature, CvssNomenclature::B);
        assert_eq!(scored.components.len(), 1);
        assert_eq!(
            scored.components[0].vector(),
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
        );
    }

    #[test]
    fn emits_every_applicable_component_without_supplemental_metrics() {
        let values = [
            (base(B::Av), CvssMetricValueToken::N),
            (base(B::Ac), CvssMetricValueToken::H),
            (base(B::At), CvssMetricValueToken::P),
            (base(B::Pr), CvssMetricValueToken::N),
            (base(B::Ui), CvssMetricValueToken::N),
            (base(B::Vc), CvssMetricValueToken::H),
            (base(B::Vi), CvssMetricValueToken::H),
            (base(B::Va), CvssMetricValueToken::H),
            (base(B::Sc), CvssMetricValueToken::N),
            (base(B::Si), CvssMetricValueToken::N),
            (base(B::Sa), CvssMetricValueToken::N),
            (threat(), CvssMetricValueToken::P),
            (environmental(ES::Mac), CvssMetricValueToken::L),
            (environmental(ES::Mat), CvssMetricValueToken::N),
            (environmental(ES::Mvc), CvssMetricValueToken::N),
            (environmental(ES::Mvi), CvssMetricValueToken::N),
            (environmental(ES::Mva), CvssMetricValueToken::L),
            (environmental(ES::S), CvssMetricValueToken::P),
        ];
        let scored = score_metrics(&evidence(&values)).unwrap();
        assert_eq!(scored.components.len(), 4);
        assert_eq!(
            scored
                .components
                .iter()
                .map(CvssComponentResult::nomenclature)
                .collect::<Vec<_>>(),
            [
                CvssNomenclature::B,
                CvssNomenclature::BT,
                CvssNomenclature::BE,
                CvssNomenclature::BTE,
            ]
        );
        assert!(scored.full_vector.ends_with("/S:P"));
        assert!(
            scored
                .components
                .iter()
                .all(|component| !component.vector().contains("/S:P"))
        );
    }

    #[test]
    fn canonical_order_is_independent_of_evidence_order() {
        let canonical = [
            (base(B::Av), CvssMetricValueToken::N),
            (base(B::Ac), CvssMetricValueToken::L),
            (base(B::At), CvssMetricValueToken::P),
            (base(B::Pr), CvssMetricValueToken::N),
            (base(B::Ui), CvssMetricValueToken::P),
            (base(B::Vc), CvssMetricValueToken::H),
            (base(B::Vi), CvssMetricValueToken::H),
            (base(B::Va), CvssMetricValueToken::H),
            (base(B::Sc), CvssMetricValueToken::N),
            (base(B::Si), CvssMetricValueToken::N),
            (base(B::Sa), CvssMetricValueToken::N),
            (threat(), CvssMetricValueToken::U),
        ];
        let mut reversed = canonical;
        reversed.reverse();

        assert_eq!(
            score_metrics(&evidence(&canonical)).unwrap(),
            score_metrics(&evidence(&reversed)).unwrap()
        );
        assert_eq!(
            validate_component_values(
                CvssNomenclature::BT,
                "CVSS:4.0/AC:L/AV:N/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U",
                5.2,
                CvssSeverity::Medium,
            ),
            Err(CvssValidationError::InvalidVector)
        );
    }

    #[test]
    fn rejects_incomplete_or_conflicting_metric_sets_and_tampered_results() {
        let mut values = vec![(base(B::Av), CvssMetricValueToken::N)];
        assert_eq!(
            score_metrics(&evidence(&values)),
            Err(CvssValidationError::InvalidVector)
        );

        values.extend([
            (base(B::Ac), CvssMetricValueToken::L),
            (base(B::At), CvssMetricValueToken::N),
            (base(B::Pr), CvssMetricValueToken::N),
            (base(B::Ui), CvssMetricValueToken::N),
            (base(B::Vc), CvssMetricValueToken::N),
            (base(B::Vi), CvssMetricValueToken::N),
            (base(B::Va), CvssMetricValueToken::N),
            (base(B::Sc), CvssMetricValueToken::N),
            (base(B::Si), CvssMetricValueToken::N),
            (base(B::Sa), CvssMetricValueToken::N),
            (base(B::Av), CvssMetricValueToken::L),
        ]);
        assert_eq!(
            score_metrics(&evidence(&values)),
            Err(CvssValidationError::InvalidVector)
        );

        values.pop();
        let metrics = evidence(&values);
        let scored = score_metrics(&metrics).unwrap();
        let mut tampered = scored.components.clone();
        tampered.pop();
        assert_eq!(
            validate_scored_vectors(&scored.full_vector, &tampered, &metrics),
            Err(CvssValidationError::InvalidVector)
        );
        assert_eq!(
            validate_component_values(
                CvssNomenclature::B,
                scored.components[0].vector(),
                9.9,
                CvssSeverity::Critical,
            ),
            Err(CvssValidationError::InvalidScore)
        );
    }
}
