//! Bounded policy work reporting.

use crate::{PolicyWorkMetric, ReportValueError, RetainedSize, retained_extra, tighten_vec};
use serde::Serialize;
use std::mem::size_of;

#[doc(hidden)]
pub const MAX_WORK_METRICS: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PolicyWorkReport {
    scanned_files: u64,
    scanned_source_bytes: u64,
    fact_nodes: u64,
    pipeline_rows: u64,
    examined_references: u64,
    retained_findings: u64,
    omitted_findings_lower_bound: u64,
    retention_omitted_findings_lower_bound: u64,
    retention_omitted_findings_by_dimension: std::collections::BTreeMap<String, u64>,
    semantic_omitted_findings_lower_bound: u64,
    retained_report_bytes: u64,
    metrics: Vec<PolicyWorkMetric>,
    // Transfer to PolicyRun before diagnostic retention can discard a family.
    #[serde(skip)]
    budget_refusals: Vec<String>,
}

impl PolicyWorkReport {
    #[allow(clippy::too_many_arguments)]
    pub fn try_new(
        scanned_files: u64,
        scanned_source_bytes: u64,
        fact_nodes: u64,
        pipeline_rows: u64,
        examined_references: u64,
        retained_findings: u64,
        omitted_findings_lower_bound: u64,
        retained_report_bytes: u64,
        mut metrics: Vec<PolicyWorkMetric>,
    ) -> Result<Self, ReportValueError> {
        if metrics.len() > MAX_WORK_METRICS {
            return Err(ReportValueError::TooManyItems {
                field: "work_metrics",
                max_items: MAX_WORK_METRICS,
            });
        }
        metrics.sort_by(|left, right| left.name().cmp(right.name()));
        if metrics
            .windows(2)
            .any(|pair| pair[0].name() == pair[1].name())
        {
            return Err(ReportValueError::DuplicateWorkMetric);
        }
        tighten_vec(&mut metrics);
        Ok(Self {
            scanned_files,
            scanned_source_bytes,
            fact_nodes,
            pipeline_rows,
            examined_references,
            retained_findings,
            omitted_findings_lower_bound,
            retention_omitted_findings_lower_bound: 0,
            retention_omitted_findings_by_dimension: Default::default(),
            semantic_omitted_findings_lower_bound: omitted_findings_lower_bound,
            retained_report_bytes,
            metrics,
            budget_refusals: Vec::new(),
        })
    }

    #[doc(hidden)]
    pub fn record_budget_refusal(&mut self, dimension: &str) {
        if !self.budget_refusals.iter().any(|known| known == dimension) {
            self.budget_refusals.push(dimension.to_string());
            self.budget_refusals.sort();
        }
    }

    #[doc(hidden)]
    pub fn with_budget_refusals(mut self, dimensions: &[String]) -> Self {
        for dimension in dimensions {
            self.record_budget_refusal(dimension);
        }
        self
    }

    pub const fn scanned_files(&self) -> u64 {
        self.scanned_files
    }

    pub const fn scanned_source_bytes(&self) -> u64 {
        self.scanned_source_bytes
    }

    pub const fn fact_nodes(&self) -> u64 {
        self.fact_nodes
    }

    pub const fn pipeline_rows(&self) -> u64 {
        self.pipeline_rows
    }

    pub const fn examined_references(&self) -> u64 {
        self.examined_references
    }

    pub const fn retained_findings(&self) -> u64 {
        self.retained_findings
    }

    pub const fn retention_omitted_findings_lower_bound(&self) -> u64 {
        self.retention_omitted_findings_lower_bound
    }
    pub const fn semantic_omitted_findings_lower_bound(&self) -> u64 {
        self.semantic_omitted_findings_lower_bound
    }
    pub fn retention_omitted_findings_by_dimension(
        &self,
    ) -> &std::collections::BTreeMap<String, u64> {
        &self.retention_omitted_findings_by_dimension
    }

    #[doc(hidden)]
    pub fn add_retention_omitted_findings(&mut self, count: u64) {
        self.add_retention_omitted_findings_for_dimension("policy/evaluator_retention", count);
    }

    #[doc(hidden)]
    pub fn add_retention_omitted_findings_for_dimension(&mut self, dimension: &str, count: u64) {
        if count == 0 {
            return;
        }
        let entry = self
            .retention_omitted_findings_by_dimension
            .entry(dimension.to_owned())
            .or_default();
        *entry = entry.saturating_add(count);
        self.retention_omitted_findings_lower_bound = self
            .retention_omitted_findings_lower_bound
            .saturating_add(count);
        self.omitted_findings_lower_bound = self
            .semantic_omitted_findings_lower_bound
            .saturating_add(self.retention_omitted_findings_lower_bound);
    }
    #[doc(hidden)]
    pub fn add_omitted_findings(&mut self, count: u64) {
        self.semantic_omitted_findings_lower_bound = self
            .semantic_omitted_findings_lower_bound
            .saturating_add(count);
        self.omitted_findings_lower_bound = self
            .semantic_omitted_findings_lower_bound
            .saturating_add(self.retention_omitted_findings_lower_bound);
    }

    pub const fn omitted_findings_lower_bound(&self) -> u64 {
        self.omitted_findings_lower_bound
    }

    pub const fn retained_report_bytes(&self) -> u64 {
        self.retained_report_bytes
    }

    pub fn metrics(&self) -> &[PolicyWorkMetric] {
        &self.metrics
    }

    /// Add one metric to a constructed report, keeping the name order and the
    /// uniqueness that `try_new` established.
    #[doc(hidden)]
    pub fn try_push_metric(&mut self, metric: PolicyWorkMetric) -> Result<(), ReportValueError> {
        if self.metrics.len() >= MAX_WORK_METRICS {
            return Err(ReportValueError::TooManyItems {
                field: "work_metrics",
                max_items: MAX_WORK_METRICS,
            });
        }
        match self
            .metrics
            .binary_search_by(|existing| existing.name().cmp(metric.name()))
        {
            Ok(_) => Err(ReportValueError::DuplicateWorkMetric),
            Err(index) => {
                self.metrics.insert(index, metric);
                tighten_vec(&mut self.metrics);
                Ok(())
            }
        }
    }

    #[doc(hidden)]
    pub fn set_retention(
        &mut self,
        retained_findings: u64,
        omitted_findings_lower_bound: u64,
        retained_report_bytes: u64,
    ) {
        self.retained_findings = retained_findings;
        assert!(
            omitted_findings_lower_bound >= self.retention_omitted_findings_lower_bound,
            "retention total cannot discard producer omissions"
        );
        self.semantic_omitted_findings_lower_bound =
            omitted_findings_lower_bound - self.retention_omitted_findings_lower_bound;
        self.omitted_findings_lower_bound = omitted_findings_lower_bound;
        self.retained_report_bytes = retained_report_bytes;
    }

    #[doc(hidden)]
    pub fn set_retained_report_bytes(&mut self, retained_report_bytes: u64) {
        self.retained_report_bytes = retained_report_bytes;
    }
    #[doc(hidden)]
    pub fn take_budget_refusals(&mut self) -> Vec<String> {
        std::mem::take(&mut self.budget_refusals)
    }
    #[doc(hidden)]
    pub fn set_retained_findings(&mut self, count: u64) {
        self.retained_findings = count;
    }

    /// Whole-run omissions cannot establish a lower bound for a projection.
    pub(crate) fn clear_projected_finding_omissions(&mut self) {
        self.omitted_findings_lower_bound = 0;
        self.semantic_omitted_findings_lower_bound = 0;
        self.retention_omitted_findings_lower_bound = 0;
        self.retention_omitted_findings_by_dimension.clear();
    }
}

impl RetainedSize for PolicyWorkReport {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(
                self.retention_omitted_findings_by_dimension
                    .keys()
                    .map(|key| size_of::<String>() + size_of::<u64>() + key.capacity())
                    .sum::<usize>(),
            )
            .saturating_add(retained_extra(&self.metrics))
            .saturating_add(retained_extra(&self.budget_refusals))
    }
}
