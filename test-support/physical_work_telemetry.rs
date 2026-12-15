//! Cross-run comparison normalization for physical policy work telemetry (#16321).
//!
//! Rendered work metrics: zero values of SourceBytes physical-work metrics
//! identified by `is_physical_source_work_metric`, keeping their records.
//! Source-work attribution depends on which unit hydrates shared semantic IR.
//!
//! Persisted `SemanticBudgetReplay`: remove the whole `cumulative`, `performed`,
//! and `root_work_peak` counters because every dimension depends on warmth
//! (#10893). Never touch `resident_peak`, `retained`, or
//! `budgeted_work.peak_tracked_bytes`.

use serde_json::Value;

/// Remove schedule- and cache-dependent physical work from a product or report.
pub fn normalize_physical_work_telemetry(document: &mut Value) {
    let mut pending = vec![document];
    while let Some(value) = pending.pop() {
        match value {
            Value::Array(values) => pending.extend(values.iter_mut()),
            Value::Object(object) => {
                if let Some(metrics) = object
                    .get_mut("work")
                    .and_then(Value::as_object_mut)
                    .and_then(|work| work.get_mut("metrics"))
                    .and_then(Value::as_array_mut)
                {
                    for metric in metrics {
                        if let Some(metric) = metric.as_object_mut() {
                            let physical = metric
                                .get("name")
                                .and_then(Value::as_str)
                                .is_some_and(super::is_physical_source_work_metric);
                            if physical
                                && metric.contains_key("unit")
                                && metric.contains_key("value")
                            {
                                metric.insert("value".into(), Value::from(0));
                            }
                        }
                    }
                }
                if object.contains_key("root_work_peaks") {
                    object.remove("source_bytes");
                    for field in ["cumulative", "root_work_peaks"] {
                        if let Some(work) = object.get_mut(field).and_then(Value::as_object_mut) {
                            work.remove("source_bytes");
                        }
                    }
                }
                if object.contains_key("root_work_peak") {
                    for field in ["cumulative", "performed", "root_work_peak"] {
                        object.remove(field);
                    }
                }
                pending.extend(object.values_mut());
            }
            _ => {}
        }
    }
}
