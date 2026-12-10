//! Validated policy work metrics.

use crate::{
    ReportValueError, RetainedSize, retained_size_with_extras, tighten_string,
    validate_report_identifier,
};
use serde::Serialize;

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
