//! CVSS evaluation and report values.

#[cfg(test)]
mod assessment_contract_tests;
#[cfg(test)]
mod evidence_contract_tests;
mod identity;
mod policy_evidence;
mod reduction;
mod vector;

pub(crate) use reduction::{CvssFindingProjection, reduce_cvss_for_finding};

pub use brokk_bifrost_policy_api::{
    CvssAssessment, CvssAssessmentProvenance, CvssAssessmentSet, CvssAssessmentVariant,
    CvssAssessmentVariantId, CvssComponentResult, CvssEvidenceBasis, CvssEvidenceContentHash,
    CvssEvidenceSetHash, CvssMetricEvidence, CvssNomenclature, CvssSeverity, CvssUnscoredReason,
    CvssValidationError, PolicyOverlayScope, SourceScenarioSetHash, VulnerabilityIdentity,
};
#[cfg(test)]
use brokk_bifrost_policy_api::{
    MAX_CVSS_OVERLAYS, MAX_SOURCE_SCENARIOS, MAX_WITNESS_REFS, normalize_metric_evidence,
    required_scope,
};
use brokk_bifrost_policy_api::{deterministic_display_selection, metric_rank};
#[cfg(test)]
const SELECTED_VARIANT_RATIONALE: &str =
    "selected highest scored coherent variant; ties use canonical vector then variant id";

use super::definition::{
    CvssBaseMetric, CvssMetric, CvssMetricValue, CvssSystemScope, CvssVersion, PolicyId,
};
#[cfg(test)]
use super::definition::{
    CvssEnvironmentalOrSupplementalMetric, CvssEvidenceScope, CvssMetricValueToken,
    CvssThreatMetric,
};
#[cfg(test)]
use super::finding::PolicyIncompleteReason;
#[cfg(test)]
use super::finding_identity::{EvidenceRef, PolicyFindingId, SourceScenarioId, WitnessId};
#[cfg(test)]
use super::retained::{RetainedSize, retained_extra};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::cvss_assessment_provenance as provenance;
    use serde_json::json;

    fn evidence_ref(value: &str) -> EvidenceRef {
        EvidenceRef::try_new("cvss", value).unwrap()
    }

    fn base_value(metric: CvssBaseMetric) -> CvssMetricValue {
        crate::test_support::cvss_base_metric_value(metric)
    }

    fn metric_evidence(metric: CvssBaseMetric, byte: u8) -> CvssMetricEvidence {
        crate::test_support::cvss_test_metric_evidence(metric, byte, "cvss")
    }

    #[test]
    fn evidence_enforces_metric_value_basis_scope_and_provenance() {
        let av = CvssMetric::Base {
            metric: CvssBaseMetric::Av,
        };
        assert!(
            CvssMetricEvidence::try_new(
                av,
                base_value(CvssBaseMetric::Ac),
                CvssEvidenceBasis::PolicyAssertion,
                vec![evidence_ref("proof")],
                "reason".to_string(),
                Vec::new(),
                "tool".to_string(),
                None,
                CvssBaseMetric::Av.required_scope(),
                CvssEvidenceContentHash::from_bytes([1; 32]),
            )
            .is_err()
        );
        assert!(
            CvssMetricEvidence::try_new(
                av,
                base_value(CvssBaseMetric::Av),
                CvssEvidenceBasis::ThreatFeed,
                vec![evidence_ref("proof")],
                "reason".to_string(),
                Vec::new(),
                "tool".to_string(),
                None,
                CvssBaseMetric::Av.required_scope(),
                CvssEvidenceContentHash::from_bytes([1; 32]),
            )
            .is_err()
        );

        let first = metric_evidence(CvssBaseMetric::Av, 7);
        let second = CvssMetricEvidence::try_new(
            first.metric(),
            first.value(),
            first.basis(),
            first.evidence_refs().to_vec(),
            "A different fact cannot reuse the digest".to_string(),
            first.assumptions().to_vec(),
            first.assessor_or_tool().to_string(),
            first.assessed_at().map(str::to_string),
            first.system_scope(),
            first.content_hash(),
        )
        .unwrap();
        assert!(matches!(
            normalize_metric_evidence(&mut vec![first, second], false),
            Err(CvssValidationError::ConflictingEvidenceContentHash)
        ));
    }

    #[test]
    fn provenance_bounds_unique_overlay_scopes_after_normalization() {
        let provenance = CvssAssessmentProvenance::try_new(
            "bifrost.cvss-v4".to_string(),
            Vec::new(),
            vec![PolicyOverlayScope::AllFindings; MAX_CVSS_OVERLAYS + 1],
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            provenance.overlay_scopes(),
            &[PolicyOverlayScope::AllFindings]
        );
    }

    #[test]
    fn scored_and_unscored_assessments_normalize_deterministically() {
        let base_metrics = [
            CvssBaseMetric::Av,
            CvssBaseMetric::Ac,
            CvssBaseMetric::At,
            CvssBaseMetric::Pr,
            CvssBaseMetric::Ui,
            CvssBaseMetric::Vc,
            CvssBaseMetric::Vi,
            CvssBaseMetric::Va,
            CvssBaseMetric::Sc,
            CvssBaseMetric::Si,
            CvssBaseMetric::Sa,
        ];
        let metrics = base_metrics
            .into_iter()
            .rev()
            .enumerate()
            .map(|(index, metric)| metric_evidence(metric, u8::try_from(index + 1).unwrap()))
            .collect();
        let component = CvssComponentResult::try_new(
            CvssNomenclature::B,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H".to_string(),
            10.0,
            CvssSeverity::Critical,
        )
        .unwrap();
        let assessment = CvssAssessment::scored(
            CvssVersion::V4_0,
            CvssNomenclature::B,
            component.vector().to_string(),
            vec![component],
            metrics,
            provenance(),
        )
        .unwrap();
        let variant = CvssAssessmentVariant::try_new(
            VulnerabilityIdentity::from_bytes([3; 32]),
            Vec::new(),
            false,
            0,
            SourceScenarioSetHash::from_bytes([4; 32]),
            Vec::new(),
            false,
            assessment,
        )
        .unwrap();
        let selected = variant.id();
        let set = CvssAssessmentSet::try_new(vec![variant], Some(selected)).unwrap();
        assert_eq!(set.variants().len(), 1);
        assert_eq!(set.selection_rationale(), Some(SELECTED_VARIANT_RATIONALE));
        assert_eq!(set.selected_severity(), Some(CvssSeverity::Critical));

        let unscored = CvssAssessment::unscored(
            CvssVersion::V4_0,
            Vec::new(),
            vec![CvssBaseMetric::Sa, CvssBaseMetric::Av, CvssBaseMetric::Sa],
            vec![CvssUnscoredReason::MissingBaseEvidence],
            provenance(),
        )
        .unwrap();
        let json = serde_json::to_value(&unscored).unwrap();
        assert_eq!(json["type"], "unscored");
        assert_eq!(json["missing_base_metrics"], json!(["AV", "SA"]));
        let unscored_variant = CvssAssessmentVariant::try_new(
            VulnerabilityIdentity::from_bytes([6; 32]),
            Vec::new(),
            false,
            0,
            SourceScenarioSetHash::from_bytes([7; 32]),
            Vec::new(),
            false,
            unscored,
        )
        .unwrap();
        let unscored_set = CvssAssessmentSet::try_new(vec![unscored_variant], None).unwrap();
        assert_eq!(unscored_set.selected_severity(), None);
    }

    #[test]
    fn first_atoms_and_tagged_units_use_exact_schema_v1_wire() {
        assert_eq!(serde_json::to_value(CvssVersion::V4_0).unwrap(), "4.0");
        assert_eq!(
            serde_json::to_value(CvssMetric::Base {
                metric: CvssBaseMetric::Av
            })
            .unwrap(),
            "AV"
        );
        assert_eq!(
            serde_json::to_value(base_value(CvssBaseMetric::Av)).unwrap(),
            "N"
        );
        assert_eq!(
            serde_json::to_value(CvssEvidenceScope::Global).unwrap(),
            json!({ "type": "global" })
        );
        assert_eq!(
            serde_json::to_value(CvssEvidenceScope::System {
                system: CvssSystemScope::VulnerableSystem,
            })
            .unwrap(),
            json!({ "type": "system", "system": "vulnerable_system" })
        );
        assert_eq!(
            serde_json::to_value(CvssUnscoredReason::MissingBaseEvidence).unwrap(),
            json!({ "type": "missing_base_evidence" })
        );
        assert_eq!(
            serde_json::to_value(PolicyOverlayScope::AllFindings).unwrap(),
            json!({ "type": "all_findings" })
        );
        assert_eq!(serde_json::to_value(CvssNomenclature::BTE).unwrap(), "bte");
    }

    #[test]
    fn every_metric_and_value_atom_has_its_exact_first_label() {
        let metrics = [
            CvssMetric::Base {
                metric: CvssBaseMetric::Av,
            },
            CvssMetric::Base {
                metric: CvssBaseMetric::Ac,
            },
            CvssMetric::Base {
                metric: CvssBaseMetric::At,
            },
            CvssMetric::Base {
                metric: CvssBaseMetric::Pr,
            },
            CvssMetric::Base {
                metric: CvssBaseMetric::Ui,
            },
            CvssMetric::Base {
                metric: CvssBaseMetric::Vc,
            },
            CvssMetric::Base {
                metric: CvssBaseMetric::Vi,
            },
            CvssMetric::Base {
                metric: CvssBaseMetric::Va,
            },
            CvssMetric::Base {
                metric: CvssBaseMetric::Sc,
            },
            CvssMetric::Base {
                metric: CvssBaseMetric::Si,
            },
            CvssMetric::Base {
                metric: CvssBaseMetric::Sa,
            },
            CvssMetric::Threat {
                metric: CvssThreatMetric::E,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Cr,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Ir,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Ar,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Mav,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Mac,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Mat,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Mpr,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Mui,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Mvc,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Mvi,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Mva,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Msc,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Msi,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Msa,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::S,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Au,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::R,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::V,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::Re,
            },
            CvssMetric::EnvironmentalOrSupplemental {
                metric: CvssEnvironmentalOrSupplementalMetric::U,
            },
        ];
        assert_eq!(
            metrics
                .into_iter()
                .map(|metric| serde_json::to_value(metric).unwrap())
                .collect::<Vec<_>>(),
            [
                "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA", "E", "CR", "IR",
                "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
                "S", "AU", "R", "V", "RE", "U",
            ]
            .into_iter()
            .map(serde_json::Value::from)
            .collect::<Vec<_>>()
        );

        let tokens = [
            CvssMetricValueToken::X,
            CvssMetricValueToken::N,
            CvssMetricValueToken::A,
            CvssMetricValueToken::L,
            CvssMetricValueToken::P,
            CvssMetricValueToken::H,
            CvssMetricValueToken::M,
            CvssMetricValueToken::U,
            CvssMetricValueToken::S,
            CvssMetricValueToken::Y,
            CvssMetricValueToken::I,
            CvssMetricValueToken::D,
            CvssMetricValueToken::C,
            CvssMetricValueToken::Clear,
            CvssMetricValueToken::Green,
            CvssMetricValueToken::Amber,
            CvssMetricValueToken::Red,
        ];
        assert_eq!(
            tokens
                .into_iter()
                .map(|token| serde_json::to_value(token).unwrap())
                .collect::<Vec<_>>(),
            [
                "X", "N", "A", "L", "P", "H", "M", "U", "S", "Y", "I", "D", "C", "Clear", "Green",
                "Amber", "Red",
            ]
            .into_iter()
            .map(serde_json::Value::from)
            .collect::<Vec<_>>()
        );
    }
}
