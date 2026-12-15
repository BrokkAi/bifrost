//! Validated policy work metrics.

use crate::{
    ReportValueError, RetainedSize, retained_size_with_extras, tighten_string,
    validate_report_identifier,
};
use serde::Serialize;

/// Suffixes of rendered SourceBytes metrics that count physical work.
pub const SEMANTIC_CUMULATIVE_SOURCE_BYTES: &str = "semantic_cumulative_source_bytes";
pub const SEMANTIC_ROOT_WORK_PEAK_SOURCE_BYTES: &str = "semantic_root_work_peak_source_bytes";
pub const SEMANTIC_SOURCE_BYTES: &str = "semantic_source_bytes";
pub const EVALUATION_SEMANTIC_SOURCE_BYTES: &str = "evaluation_semantic_source_bytes";

/// Whether a namespaced metric records schedule-dependent physical source work.
pub fn is_physical_source_work_metric(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(family, suffix)| {
        !family.is_empty()
            && matches!(
                suffix,
                SEMANTIC_CUMULATIVE_SOURCE_BYTES
                    | SEMANTIC_ROOT_WORK_PEAK_SOURCE_BYTES
                    | SEMANTIC_SOURCE_BYTES
                    | EVALUATION_SEMANTIC_SOURCE_BYTES
            )
    })
}

#[cfg(test)]
mod physical_source_work_tests {
    use super::*;

    #[test]
    fn physical_source_work_metric_families() {
        for family in ["query", "taint", "typestate"] {
            for suffix in [
                SEMANTIC_CUMULATIVE_SOURCE_BYTES,
                SEMANTIC_ROOT_WORK_PEAK_SOURCE_BYTES,
                SEMANTIC_SOURCE_BYTES,
                EVALUATION_SEMANTIC_SOURCE_BYTES,
            ] {
                assert!(is_physical_source_work_metric(&format!(
                    "{family}.{suffix}"
                )));
            }
            for suffix in [
                "semantic_resident_peak_source_bytes",
                "peak_tracked_bytes",
                "semantic_root_work_peak_tracked_bytes",
            ] {
                assert!(!is_physical_source_work_metric(&format!(
                    "{family}.{suffix}"
                )));
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyWorkMetric {
    name: String,
    unit: PolicyWorkUnit,
    value: u64,
}

impl PolicyWorkMetric {
    pub fn try_new(
        name: impl Into<String>,
        unit: PolicyWorkUnit,
        value: u64,
    ) -> Result<Self, ReportValueError> {
        let mut name = name.into();
        validate_namespaced_metric(&name)?;
        tighten_string(&mut name);
        Ok(Self { name, unit, value })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn unit(&self) -> PolicyWorkUnit {
        self.unit
    }

    pub const fn value(&self) -> u64 {
        self.value
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyWorkUnit {
    Count,
    Bytes,
    Rows,
    Milliseconds,
}

fn validate_namespaced_metric(value: &str) -> Result<(), ReportValueError> {
    validate_report_identifier(value)?;
    if !value.contains('.') {
        return Err(ReportValueError::WorkMetricMustBeNamespaced);
    }
    Ok(())
}

impl RetainedSize for PolicyWorkMetric {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(self, [self.name.capacity()])
    }
}

impl RetainedSize for PolicyWorkUnit {}
