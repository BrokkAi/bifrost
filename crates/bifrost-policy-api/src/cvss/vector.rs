//! Canonical CVSS v4 vector construction and RustSec-backed scoring.
//!
//! The policy reducer owns evidence selection and coherence. This module owns
//! the narrower boundary from one coherent metric set to canonical FIRST
//! vectors, component projections, scores, nomenclatures, and severities.

use std::fmt::Write as _;
use std::str::FromStr as _;

use cvss::Severity as RustSecSeverity;
use cvss::v4::{Nomenclature as RustSecNomenclature, Vector as RustSecVector};

use super::{
    CvssComponentResult, CvssMetricEvidence, CvssNomenclature, CvssSeverity, CvssValidationError,
    metric_rank,
};
use crate::{
    CvssEnvironmentalOrSupplementalMetric, CvssMetric, CvssMetricValue, CvssMetricValueToken,
};

const METRIC_COUNT: usize = 32;

/// RustSec-derived vectors for one coherent metric set.
#[derive(Debug, Clone, PartialEq)]
#[doc(hidden)]
pub struct ScoredVectors {
    pub full_vector: String,
    pub nomenclature: CvssNomenclature,
    pub components: Vec<CvssComponentResult>,
}

/// Construct, canonicalize, and score the full vector and every applicable
/// B/BT/BE/BTE component projection.
///
/// Multiple evidence records may corroborate the same metric value. They
/// collapse to one vector atom. Different values for one metric are not a
/// coherent input and fail closed; the reducer must branch or retain an
/// unscored conflict before calling this function.
pub fn score_metrics(metrics: &[CvssMetricEvidence]) -> Result<ScoredVectors, CvssValidationError> {
    let selected = select_metric_values(metrics)?;
    let full = score_projection(&selected, Projection::Full)?;

    let has_threat = selected.iter().flatten().any(|(metric, value)| {
        matches!(metric_group(*metric), MetricGroup::Threat) && !is_not_defined(*value)
    });
    let has_environmental = selected.iter().flatten().any(|(metric, value)| {
        matches!(metric_group(*metric), MetricGroup::Environmental) && !is_not_defined(*value)
    });

    let mut components = Vec::with_capacity(match (has_threat, has_environmental) {
        (true, true) => 4,
        (true, false) | (false, true) => 2,
        (false, false) => 1,
    });
    components.push(component(&selected, Projection::Base)?);
    if has_threat {
        components.push(component(&selected, Projection::BaseThreat)?);
    }
    if has_environmental {
        components.push(component(&selected, Projection::BaseEnvironmental)?);
    }
    if has_threat && has_environmental {
        components.push(component(&selected, Projection::BaseThreatEnvironmental)?);
    }

    Ok(ScoredVectors {
        full_vector: full.vector,
        nomenclature: full.nomenclature,
        components,
    })
}

/// Recompute a scored assessment and require its full vector and complete
/// component set to match exactly. The returned value is the full vector's
/// RustSec-derived nomenclature, allowing the report layer to validate its
/// stored nomenclature without trusting it as input.
pub fn validate_scored_vectors(
    full_vector: &str,
    components: &[CvssComponentResult],
    metrics: &[CvssMetricEvidence],
) -> Result<CvssNomenclature, CvssValidationError> {
    let expected = score_metrics(metrics)?;
    if full_vector != expected.full_vector || components != expected.components {
        return Err(CvssValidationError::InvalidVector);
    }
    Ok(expected.nomenclature)
}

/// Require one component's canonical vector, nomenclature, score, and
/// severity to agree with RustSec's CVSS v4 implementation.
pub fn validate_component_values(
    nomenclature: CvssNomenclature,
    vector: &str,
    score: f64,
    severity: CvssSeverity,
) -> Result<(), CvssValidationError> {
    super::validate_score(score, severity)?;
    let computed = parse_and_score(vector)?;
    if computed.vector != vector || computed.nomenclature != nomenclature {
        return Err(CvssValidationError::InvalidVector);
    }
    if computed.score != score || computed.severity != severity {
        return Err(CvssValidationError::InvalidScore);
    }
    Ok(())
}

type SelectedMetrics = [Option<(CvssMetric, CvssMetricValue)>; METRIC_COUNT];

fn select_metric_values(
    evidence: &[CvssMetricEvidence],
) -> Result<SelectedMetrics, CvssValidationError> {
    let mut selected = [None; METRIC_COUNT];
    for item in evidence {
        let metric = item.metric();
        let value = item.value();
        let slot = &mut selected[usize::from(metric_rank(metric))];
        match slot {
            Some((selected_metric, selected_value))
                if *selected_metric != metric || *selected_value != value =>
            {
                return Err(CvssValidationError::InvalidVector);
            }
            Some(_) => {}
            None => *slot = Some((metric, value)),
        }
    }
    Ok(selected)
}

fn component(
    selected: &SelectedMetrics,
    projection: Projection,
) -> Result<CvssComponentResult, CvssValidationError> {
    let scored = score_projection(selected, projection)?;
    CvssComponentResult::try_new(
        scored.nomenclature,
        scored.vector,
        scored.score,
        scored.severity,
    )
}

fn score_projection(
    selected: &SelectedMetrics,
    projection: Projection,
) -> Result<CanonicalScoredVector, CvssValidationError> {
    let mut vector = String::from("CVSS:4.0");
    for &(metric, value) in selected.iter().flatten() {
        let group = metric_group(metric);
        if !projection.includes(group) || (group != MetricGroup::Base && is_not_defined(value)) {
            continue;
        }
        write!(vector, "/{}:{}", metric.first_label(), value.first_label())
            .expect("writing to a String is infallible");
    }
    parse_and_score(&vector)
}

fn parse_and_score(vector: &str) -> Result<CanonicalScoredVector, CvssValidationError> {
    let parsed = RustSecVector::from_str(vector).map_err(|_| CvssValidationError::InvalidVector)?;
    let score = parsed.score();
    let severity = map_severity(score.clone().severity());
    Ok(CanonicalScoredVector {
        vector: parsed.to_string(),
        nomenclature: map_nomenclature(parsed.nomenclature()),
        score: score.value(),
        severity,
    })
}

#[derive(Debug, Clone, PartialEq)]
struct CanonicalScoredVector {
    vector: String,
    nomenclature: CvssNomenclature,
    score: f64,
    severity: CvssSeverity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Projection {
    Full,
    Base,
    BaseThreat,
    BaseEnvironmental,
    BaseThreatEnvironmental,
}

impl Projection {
    const fn includes(self, group: MetricGroup) -> bool {
        match self {
            Self::Full => true,
            Self::Base => matches!(group, MetricGroup::Base),
            Self::BaseThreat => matches!(group, MetricGroup::Base | MetricGroup::Threat),
            Self::BaseEnvironmental => {
                matches!(group, MetricGroup::Base | MetricGroup::Environmental)
            }
            Self::BaseThreatEnvironmental => {
                matches!(
                    group,
                    MetricGroup::Base | MetricGroup::Threat | MetricGroup::Environmental
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum MetricGroup {
    Base,
    Threat,
    Environmental,
    Supplemental,
}

#[doc(hidden)]
pub const fn metric_group(metric: CvssMetric) -> MetricGroup {
    match metric {
        CvssMetric::Base { .. } => MetricGroup::Base,
        CvssMetric::Threat { .. } => MetricGroup::Threat,
        CvssMetric::EnvironmentalOrSupplemental { metric } => match metric {
            CvssEnvironmentalOrSupplementalMetric::Cr
            | CvssEnvironmentalOrSupplementalMetric::Ir
            | CvssEnvironmentalOrSupplementalMetric::Ar
            | CvssEnvironmentalOrSupplementalMetric::Mav
            | CvssEnvironmentalOrSupplementalMetric::Mac
            | CvssEnvironmentalOrSupplementalMetric::Mat
            | CvssEnvironmentalOrSupplementalMetric::Mpr
            | CvssEnvironmentalOrSupplementalMetric::Mui
            | CvssEnvironmentalOrSupplementalMetric::Mvc
            | CvssEnvironmentalOrSupplementalMetric::Mvi
            | CvssEnvironmentalOrSupplementalMetric::Mva
            | CvssEnvironmentalOrSupplementalMetric::Msc
            | CvssEnvironmentalOrSupplementalMetric::Msi
            | CvssEnvironmentalOrSupplementalMetric::Msa => MetricGroup::Environmental,
            CvssEnvironmentalOrSupplementalMetric::S
            | CvssEnvironmentalOrSupplementalMetric::Au
            | CvssEnvironmentalOrSupplementalMetric::R
            | CvssEnvironmentalOrSupplementalMetric::V
            | CvssEnvironmentalOrSupplementalMetric::Re
            | CvssEnvironmentalOrSupplementalMetric::U => MetricGroup::Supplemental,
        },
    }
}

const fn is_not_defined(value: CvssMetricValue) -> bool {
    matches!(value.token(), CvssMetricValueToken::X)
}

const fn map_nomenclature(value: RustSecNomenclature) -> CvssNomenclature {
    match value {
        RustSecNomenclature::CvssB => CvssNomenclature::B,
        RustSecNomenclature::CvssBT => CvssNomenclature::BT,
        RustSecNomenclature::CvssBE => CvssNomenclature::BE,
        RustSecNomenclature::CvssBTE => CvssNomenclature::BTE,
    }
}

const fn map_severity(value: RustSecSeverity) -> CvssSeverity {
    match value {
        RustSecSeverity::None => CvssSeverity::None,
        RustSecSeverity::Low => CvssSeverity::Low,
        RustSecSeverity::Medium => CvssSeverity::Medium,
        RustSecSeverity::High => CvssSeverity::High,
        RustSecSeverity::Critical => CvssSeverity::Critical,
    }
}
