use super::{
    DiagnosticGroupKey, DiagnosticGroupRun, DiagnosticRegistry, Inventory, InventoryStatus, Page,
    Snapshot, SnapshotRun, SummaryGroups, UnavailableReason,
};
use brokk_bifrost_core::retention_budget::RetainedBytes;
use brokk_bifrost_rql_api::structural::{
    CodeQueryAccessPathProfile, CodeQueryCompletion, CodeQueryDiagnostic, CodeQueryExplain,
    CodeQueryOperatorObservation, CodeQueryProfile, CodeQueryProfileCacheLayer,
    CodeQueryProfileRequestTimings, CodeQueryProfileScheduling, CodeQueryProfileTimings,
    CodeQueryProfileWork, CodeQueryResponse, CodeQueryResult, CodeQueryResultItem,
    DepthBoundStatus, DiagnosticRef, DiagnosticSummaryGroup, diagnostic_presentation_key,
    summarize_query_diagnostics,
};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Serialize, JsonSchema)]
pub(crate) struct ResultPage<'a> {
    results: &'a [CodeQueryResultItem],
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    depth_bound_status: Option<DepthBoundStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_subset: Option<&'a crate::SubsetCoverage>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<CodeQueryDiagnostic>")]
    diagnostics: Vec<Value>,
    diagnostic_summary: &'a [DiagnosticSummaryGroup],
    diagnostic_summary_groups: SummaryGroups,
    diagnostic_groups: Vec<DiagnosticGroupRun>,
    diagnostic_inventory: Inventory,
    diagnostic_page: Page,
    answer_completion: CodeQueryCompletion,
}
const MCP_PROFILE_FORMAT: &str = "bifrost_code_query_profile/v3";

fn mcp_profile_format_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "string", "const": MCP_PROFILE_FORMAT})
}

#[derive(Serialize, JsonSchema)]
pub(crate) struct ProfilePage<'a> {
    #[schemars(schema_with = "mcp_profile_format_schema")]
    format: &'static str,
    result: ResultPage<'a>,
    explain: &'a CodeQueryExplain,
    timings_ns: &'a CodeQueryProfileTimings,
    request_timings_ns: &'a CodeQueryProfileRequestTimings,
    work: &'a CodeQueryProfileWork,
    cache_layers: &'a [CodeQueryProfileCacheLayer],
    access_path: &'a CodeQueryAccessPathProfile,
    scheduling: &'a CodeQueryProfileScheduling,
    operators: &'a [CodeQueryOperatorObservation],
}
#[derive(Serialize, JsonSchema)]
#[serde(untagged)]
pub(crate) enum QueryOutput<'a> {
    Results(ResultPage<'a>),
    Explain(&'a CodeQueryExplain),
    Profile(ProfilePage<'a>),
}

type OrderedKey = (
    String,
    Option<(String, u32, Option<String>)>,
    [u8; 32],
    usize,
);

fn diagnostic_digest(diagnostic: DiagnosticRef<'_>) -> [u8; 32] {
    struct HashWriter(Sha256);
    impl std::io::Write for HashWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer as &mut dyn std::io::Write, &diagnostic)
        .expect("diagnostic is JSON serializable");
    let mut digest = [0; 32];
    digest.copy_from_slice(&writer.0.finalize());
    digest
}

/// Limit each retained JSON allocation while it is written, rather than
/// materializing an arbitrarily large record before checking the cap.
fn serialize_capped(value: &impl Serialize, limit: usize) -> Result<String, UnavailableReason> {
    struct CappedWriter {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl std::io::Write for CappedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let size = self.bytes.len().saturating_add(bytes.len());
            if brokk_bifrost_core::allocation_size::allocation_size(size) > self.limit {
                return Err(std::io::Error::other(
                    "diagnostic inventory exceeds retention cap",
                ));
            }
            if size > self.bytes.capacity() {
                let allocation_size = brokk_bifrost_core::allocation_size::allocation_size;
                let desired = size.max(self.bytes.capacity().saturating_mul(2));
                // Find the largest capacity whose allocator charge fits. Only
                // search when geometric growth would cross the charge limit.
                let target = if allocation_size(desired) <= self.limit {
                    desired
                } else {
                    let mut low = size;
                    let mut high = desired.min(self.limit);
                    while low < high {
                        let mid = low + (high - low).div_ceil(2);
                        if allocation_size(mid) <= self.limit {
                            low = mid;
                        } else {
                            high = mid - 1;
                        }
                    }
                    low
                };
                self.bytes.reserve_exact(target - self.bytes.len());
                if allocation_size(self.bytes.capacity()) > self.limit {
                    return Err(std::io::Error::other(
                        "diagnostic inventory exceeds retention cap",
                    ));
                }
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = CappedWriter {
        bytes: Vec::new(),
        limit,
    };
    if let Err(error) = serde_json::to_writer(&mut writer as &mut dyn std::io::Write, value) {
        assert!(
            error.is_io(),
            "diagnostic JSON serialization failed: {error}"
        );
        return Err(UnavailableReason::InventoryExceedsRegistryBudget);
    }
    Ok(String::from_utf8(writer.bytes).expect("JSON is UTF-8"))
}

fn page_groups(order: &[OrderedKey], diagnostics: &[DiagnosticRef<'_>]) -> Vec<DiagnosticGroupRun> {
    let mut runs: Vec<DiagnosticGroupRun> = Vec::new();
    let mut previous: Option<&str> = None;
    for (position, (group, _, _, index)) in order.iter().enumerate() {
        if previous == Some(group) {
            runs.last_mut().expect("previous group has a run").len += 1;
        } else {
            runs.push(DiagnosticGroupRun {
                key: diagnostic_presentation_key(diagnostics[*index]).0.into(),
                start: position,
                len: 1,
            });
            previous = Some(group);
        }
    }
    runs
}

/// A single-page inventory stays in producer order, so adjacent groups can
/// repeat later. Compare their typed fields without constructing sort keys.
fn single_page_groups(diagnostics: &[DiagnosticRef<'_>]) -> Vec<DiagnosticGroupRun> {
    let mut runs: Vec<DiagnosticGroupRun> = Vec::new();
    for (position, diagnostic) in diagnostics.iter().enumerate() {
        let key: DiagnosticGroupKey = diagnostic_presentation_key(*diagnostic).0.into();
        if let Some(run) = runs.last_mut()
            && same_group(&run.key, &key)
        {
            run.len += 1;
        } else {
            runs.push(DiagnosticGroupRun {
                key,
                start: position,
                len: 1,
            });
        }
    }
    runs
}

fn same_group(a: &DiagnosticGroupKey, b: &DiagnosticGroupKey) -> bool {
    a.code == b.code
        && a.cause.kind == b.cause.kind
        && a.cause.subreason == b.cause.subreason
        && a.cause.cause_codes == b.cause.cause_codes
        && a.incompleteness == b.incompleteness
        && a.impact == b.impact
        && a.branch == b.branch
        && a.step_index == b.step_index
        && a.step_op == b.step_op
        && a.scope == b.scope
}

#[derive(Debug)]
enum SnapshotError {
    Unavailable(UnavailableReason),
    Cancelled,
}
impl From<UnavailableReason> for SnapshotError {
    fn from(reason: UnavailableReason) -> Self {
        Self::Unavailable(reason)
    }
}

#[derive(Debug)]
pub(crate) struct PresentationCancelled;

struct PresentationCancellation<'a> {
    client_cancelled: &'a dyn Fn() -> bool,
}

impl PresentationCancellation<'_> {
    fn is_cancelled(&self) -> bool {
        // Deadline and workspace revocation use the execution token; only a
        // client cancellation may discard a result already returned by RQL.
        (self.client_cancelled)()
    }

    fn at_checkpoint(&self, index: usize) -> bool {
        index.is_multiple_of(256) && self.is_cancelled()
    }
}

#[allow(clippy::too_many_arguments)]
fn build_snapshot<'a>(
    registry: &DiagnosticRegistry,
    order: &[OrderedKey],
    diagnostics: &[DiagnosticRef<'a>],
    completion: &CodeQueryCompletion,
    scope: (u64, u64),
    answer_bytes: usize,
    cancellation: &PresentationCancellation<'_>,
    mut serialize: impl FnMut(DiagnosticRef<'a>, usize) -> Result<String, UnavailableReason>,
) -> Result<Snapshot, SnapshotError> {
    let mut snapshot = Snapshot {
        records: Vec::new(),
        runs: Vec::new(),
        completion: String::new(),
        workspace_id: scope.0,
        generation: scope.1,
    };
    // Track owned allocations incrementally, matching Vec::retained_bytes,
    // without rescanning the accumulated records and runs on each insertion.
    fn allocation<T>(items: &Vec<T>) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(
            items.capacity().saturating_mul(std::mem::size_of::<T>()),
        )
    }
    let mut bytes = snapshot.retained_bytes();
    let remaining = |bytes| {
        registry
            .snapshot_remaining_bytes(bytes, answer_bytes)
            .ok_or(UnavailableReason::InventoryExceedsRegistryBudget)
    };
    snapshot.completion = serialize_capped(completion, remaining(bytes)?)?;
    bytes =
        bytes.saturating_add(snapshot.completion.retained_bytes() - std::mem::size_of::<String>());
    remaining(bytes)?;
    let mut previous: Option<&str> = None;
    for (position, (group, _, _, index)) in order.iter().enumerate() {
        if cancellation.at_checkpoint(position) {
            return Err(SnapshotError::Cancelled);
        }
        if previous != Some(group) {
            let old = allocation(&snapshot.runs);
            snapshot.runs.reserve(1);
            bytes = bytes
                .saturating_sub(old)
                .saturating_add(allocation(&snapshot.runs));
            remaining(bytes)?;
            snapshot.runs.push(SnapshotRun {
                key: String::new(),
                start: snapshot.records.len(),
                len: 0,
            });
            let key: DiagnosticGroupKey = diagnostic_presentation_key(diagnostics[*index]).0.into();
            let serialized = serialize_capped(&key, remaining(bytes)?)?;
            bytes =
                bytes.saturating_add(serialized.retained_bytes() - std::mem::size_of::<String>());
            remaining(bytes)?;
            snapshot.runs.last_mut().expect("run was added").key = serialized;
            previous = Some(group);
        }
        let old = allocation(&snapshot.records);
        snapshot.records.reserve(1);
        bytes = bytes
            .saturating_sub(old)
            .saturating_add(allocation(&snapshot.records));
        let record = serialize(diagnostics[*index], remaining(bytes)?)?;
        bytes = bytes.saturating_add(record.retained_bytes() - std::mem::size_of::<String>());
        remaining(bytes)?;
        snapshot.records.push(record);
        snapshot
            .runs
            .last_mut()
            .expect("record belongs to a run")
            .len += 1;
    }
    debug_assert_eq!(bytes, snapshot.retained_bytes());
    Ok(snapshot)
}

pub(crate) fn present(
    response: &CodeQueryResponse,
    registry: &DiagnosticRegistry,
    workspace_id: u64,
    generation: u64,
    workspace_name: Option<&str>,
    full_detail: bool,
    client_cancelled: &dyn Fn() -> bool,
) -> Result<(Value, String), PresentationCancelled> {
    let cancellation = PresentationCancellation { client_cancelled };
    if cancellation.is_cancelled() {
        return Err(PresentationCancelled);
    }
    let Some(result) = response.result() else {
        if let CodeQueryResponse::Explain(explain) = response {
            return Ok((
                serde_json::to_value(QueryOutput::Explain(explain)).unwrap(),
                response.render_text(),
            ));
        }
        unreachable!();
    };
    let completion = result.completion();
    let mut summary = summarize_query_diagnostics(&result.diagnostics);
    if cancellation.is_cancelled() {
        return Err(PresentationCancelled);
    }
    let total_groups = summary.len();
    // Stable sorting preserves the existing deterministic key order on ties.
    summary.sort_by_key(|group| std::cmp::Reverse(group.count));
    summary.truncate(registry.summary_limit);
    let omitted_groups = total_groups - summary.len();
    let total = result.diagnostics.len();
    let records: Vec<_> = result.diagnostics.iter().collect();
    let mut order: Vec<OrderedKey> = if total > registry.page_size {
        records
            .iter()
            .enumerate()
            .map(|(index, diagnostic)| {
                if cancellation.at_checkpoint(index) {
                    return Err(PresentationCancelled);
                }
                let (group, site) = diagnostic_presentation_key(*diagnostic);
                let group_key = serde_json::to_string(&(
                    group.code,
                    group.incompleteness,
                    group.impact,
                    &group.branch,
                    group.step_index,
                    &group.step_op,
                    &group.scope,
                    &group.cause,
                ))
                .unwrap();
                Ok((group_key, site, diagnostic_digest(*diagnostic), index))
            })
            .collect::<Result<Vec<_>, _>>()?
    } else {
        Vec::new()
    };
    if !order.is_empty() {
        order.sort_unstable();
    }
    if cancellation.is_cancelled() {
        return Err(PresentationCancelled);
    }
    let first = total.min(registry.page_size);
    let (diagnostics, diagnostic_groups) = if order.is_empty() {
        (
            records
                .iter()
                .map(|record| serde_json::to_value(record).unwrap())
                .collect(),
            single_page_groups(&records),
        )
    } else {
        (
            order[..first]
                .iter()
                .map(|record| serde_json::to_value(records[record.3]).unwrap())
                .collect(),
            page_groups(&order[..first], &records),
        )
    };
    let remaining = total - first;
    let mut next_cursor = None;
    let mut unavailable_reason = None;
    let mut retained_answer = None;
    if remaining != 0 {
        let answer = registry.new_answer();
        let snapshot = build_snapshot(
            registry,
            &order,
            &records,
            &completion,
            (workspace_id, generation),
            answer.retained_bytes(),
            &cancellation,
            |diagnostic, limit| serialize_capped(&diagnostic, limit),
        );
        match snapshot {
            Ok(snapshot) => {
                if cancellation.is_cancelled() {
                    return Err(PresentationCancelled);
                }
                match registry.insert(snapshot, first, answer.clone()) {
                    Ok(cursor) => {
                        next_cursor = Some(cursor);
                        retained_answer = Some(answer);
                    }
                    Err(reason) => unavailable_reason = Some(reason),
                }
            }
            Err(SnapshotError::Unavailable(reason)) => unavailable_reason = Some(reason),
            Err(SnapshotError::Cancelled) => return Err(PresentationCancelled),
        }
    }
    let page = Page {
        next_cursor,
        remaining,
        unavailable_reason,
    };
    let mut text = if remaining == 0 {
        let mut text = result.render_text_with_compacted_diagnostics(result.diagnostics.iter());
        if let CodeQueryResponse::Profile(profile) = response {
            text.push_str(&profile.render_footer());
        }
        text
    } else {
        let mut text = String::new();
        if let Some(cursor) = &page.next_cursor {
            if let Some(workspace) = workspace_name {
                let arguments = serde_json::json!({"cursor": cursor, "workspace": workspace});
                text.push_str(&format!("{remaining} diagnostics remain; call query_code_diagnostics with {arguments}.\n"));
            } else {
                text.push_str(&format!("{remaining} diagnostics remain; call query_code_diagnostics with cursor {cursor}.\n"));
            }
        } else {
            text.push_str(&format!(
                "{remaining} diagnostics cannot be retrieved: {}.\n",
                page.unavailable_reason
                    .expect("unavailable page has a reason")
                    .label()
            ));
        }
        text.push_str(&result.render_text_without_diagnostics());
        text.push_str("\nDiagnostic summary (normalized records):\n");
        for group in &summary {
            let branch = if group.branch.is_empty() {
                String::new()
            } else {
                format!(
                    " | branch {}",
                    group
                        .branch
                        .iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join(".")
                )
            };
            let step = match (group.step_index, group.step_op.as_deref()) {
                (Some(index), Some(op)) => format!(" | step {index} {op}"),
                (Some(index), None) => format!(" | step {index}"),
                (None, Some(op)) => format!(" | step {op}"),
                (None, None) => String::new(),
            };
            text.push_str(&format!(
                "  {} | {}{} | {} | {}{}{} | scope {} | count {}\n",
                group.code.as_str(),
                group.cause.kind,
                group
                    .cause
                    .subreason
                    .as_ref()
                    .map(|s| format!("/{s}"))
                    .unwrap_or_default(),
                serde_json::to_string(&group.incompleteness).unwrap(),
                group.impact.as_str(),
                branch,
                step,
                group.scope.as_deref().unwrap_or("unscoped"),
                group.count
            ));
        }
        if omitted_groups > 0 {
            text.push_str(&format!(
                "  {omitted_groups} diagnostic groups omitted from the summary.\n"
            ));
        }
        // Cluster over the diagnostics this page renders, in display order:
        // later pages return their records as structured JSON, so no line
        // here may depend on a diagnostic the page does not show.
        text.push_str(&CodeQueryResult::render_compacted_diagnostics(
            order[..first].iter().map(|record| records[record.3]),
        ));
        text
    };
    if remaining != 0
        && let CodeQueryResponse::Profile(profile) = response
    {
        text.push_str(&profile.render_footer());
    }
    let result = ResultPage {
        results: &result.results,
        truncated: result.truncated,
        depth_bound_status: result.depth_bound_status,
        session_subset: result.session_subset.as_ref(),
        diagnostics,
        diagnostic_summary: &summary,
        diagnostic_summary_groups: SummaryGroups {
            total: total_groups,
            omitted: omitted_groups,
        },
        diagnostic_groups,
        diagnostic_inventory: Inventory {
            status: if remaining == 0 {
                InventoryStatus::Complete
            } else {
                InventoryStatus::More
            },
            total_records: total,
        },
        diagnostic_page: page,
        answer_completion: completion,
    };
    let output = match response {
        CodeQueryResponse::Results(_) => QueryOutput::Results(result),
        CodeQueryResponse::Profile(profile) => QueryOutput::Profile(profile_page(profile, result)),
        CodeQueryResponse::Explain(_) => unreachable!(),
    };
    let mut output = serde_json::to_value(output).unwrap();
    if !full_detail {
        let result = if matches!(response, CodeQueryResponse::Profile(_)) {
            &mut output["result"]
        } else {
            &mut output
        };
        // Join pairs nest whole result items as `left` and `right`; each
        // operand carries its own provenance and keeps its truncation flag.
        let mut items: Vec<&mut Value> = result["results"]
            .as_array_mut()
            .expect("result rows")
            .iter_mut()
            .collect();
        while let Some(item) = items.pop() {
            let item = item.as_object_mut().expect("result item object");
            item.remove("provenance");
            if item.get("result_type").and_then(Value::as_str) == Some("pair") {
                for (key, operand) in item.iter_mut() {
                    if key == "left" || key == "right" {
                        items.push(operand);
                    }
                }
            }
        }
    }
    if cancellation.is_cancelled() {
        if let Some(answer) = retained_answer {
            registry.region.invalidate(&answer);
        }
        return Err(PresentationCancelled);
    }
    Ok((output, text))
}
fn profile_page<'a>(profile: &'a CodeQueryProfile, result: ResultPage<'a>) -> ProfilePage<'a> {
    ProfilePage {
        format: MCP_PROFILE_FORMAT,
        result,
        explain: &profile.explain,
        timings_ns: &profile.timings_ns,
        request_timings_ns: &profile.request_timings_ns,
        work: &profile.work,
        cache_layers: &profile.cache_layers,
        access_path: &profile.access_path,
        scheduling: &profile.scheduling,
        operators: &profile.operators,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use brokk_bifrost_rql_api::structural::results::{
        CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryResult, Incompleteness,
        incomplete_diagnostic,
    };
    use brokk_bifrost_test_macros::hardwon;
    use tokio_util::sync::CancellationToken as McpCancellationToken;

    fn present(
        response: &CodeQueryResponse,
        registry: &DiagnosticRegistry,
        workspace_id: u64,
        generation: u64,
        workspace_name: Option<&str>,
    ) -> (Value, String) {
        super::present(
            response,
            registry,
            workspace_id,
            generation,
            workspace_name,
            true,
            &|| false,
        )
        .unwrap()
    }

    #[test]
    #[hardwon("#13950: a fitting serialized record must not be refused due to geometric growth")]
    fn capped_writer_accepts_exact_allocation_budget() {
        let value = vec!["a"; 9];
        let expected = serde_json::to_string(&value).unwrap();
        let limit = brokk_bifrost_core::allocation_size::allocation_size(expected.len());
        let actual = serialize_capped(&value, limit).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            brokk_bifrost_core::allocation_size::allocation_size(actual.capacity()),
            limit
        );
        assert!(serialize_capped(&value, limit - 1).is_err());
    }

    #[test]
    #[hardwon("#13950: a cancelled query must not register a diagnostic inventory")]
    fn pre_cancelled_presentation_keeps_no_registry_entry() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 1;
        let mut result = CodeQueryResult::default();
        for label in ["a", "b"] {
            result.diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                "workspace",
                brokk_bifrost_core::bounded_prose!("{label}"),
                vec![],
            ));
        }
        let response = CodeQueryResponse::Results(result);
        let cancellation = McpCancellationToken::new();
        cancellation.cancel();
        assert!(
            super::present(&response, &registry, 1, 7, None, true, &|| cancellation
                .is_cancelled())
            .is_err()
        );
        assert_eq!(registry.region.accounted_bytes(), 0);
        // Cancellation at admission and just after insertion must not leave a
        // frozen snapshot behind, either.
        for checks in [6, 7] {
            let count = std::cell::Cell::new(0);
            let cancelled = || {
                count.set(count.get() + 1);
                count.get() >= checks
            };
            assert!(super::present(&response, &registry, 1, 7, None, true, &cancelled).is_err());
            assert!(count.get() >= checks);
            assert_eq!(registry.region.accounted_bytes(), 0);
        }
    }

    #[test]
    #[hardwon("#13950: an engine deadline partial must retain rows and paged diagnostics")]
    fn expired_deadline_keeps_partial_result_and_continuation() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(
            workspace.path().join("sample.py"),
            "def example():\n    return 1\n",
        )
        .unwrap();
        let service =
            crate::SearchToolsService::new_manual_ephemeral(workspace.path().to_path_buf())
                .unwrap();
        let mut response = service
            .query_code_result(serde_json::json!({
                "match": {"kind": "callable", "name": "example"}, "execution_mode": "results"
            }))
            .unwrap();
        let result = response.result_mut().unwrap();
        assert!(!result.results.is_empty());
        result.truncated = true;
        for message in ["deadline", "additional detail"] {
            result.diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Operational(
                    brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Budget,
                ),
                "workspace",
                brokk_bifrost_core::bounded_prose!("{message}"),
                vec![],
            ));
        }
        let expected = serde_json::to_value(response.result().unwrap()).unwrap();
        let expected_completion =
            serde_json::to_value(response.result().unwrap().completion()).unwrap();
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 1;
        let expired = CancellationToken::default()
            .with_deadline(std::time::Instant::now() - std::time::Duration::from_secs(1));
        let client = McpCancellationToken::new();
        assert!(expired.is_cancelled());
        assert!(expired.is_timed_out());
        let (page, _) = super::present(&response, &registry, 1, 7, None, true, &|| {
            client.is_cancelled()
        })
        .unwrap();
        assert_eq!(page["results"], expected["results"]);
        assert_eq!(page["truncated"], expected["truncated"]);
        assert_eq!(page["answer_completion"], expected_completion);
        assert_eq!(
            page["diagnostic_inventory"],
            serde_json::json!({"status":"more", "total_records":2})
        );
        let cursor = page["diagnostic_page"]["next_cursor"].as_str().unwrap();
        assert_eq!(
            registry
                .get(cursor, 1, 7)
                .unwrap()
                .diagnostic_inventory
                .status,
            InventoryStatus::Complete
        );
        // Explicit client cancellation remains authoritative even after timeout.
        client.cancel();
        assert!(
            super::present(&response, &registry, 1, 7, None, true, &|| client
                .is_cancelled())
            .is_err()
        );
    }

    #[test]
    #[hardwon("#13950: summary and every cursor page preserve the complete normalized inventory")]
    fn presentation_pages_are_lossless_and_small_answers_keep_text() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 2;
        let mut result = CodeQueryResult::default();
        for label in ["e", "a", "d", "b", "c"] {
            result.diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                "workspace",
                brokk_bifrost_core::bounded_prose!("{label}"),
                vec![],
            ));
        }
        let old: Vec<_> = result
            .diagnostics
            .iter()
            .map(|d| serde_json::to_value(d).unwrap())
            .collect();
        let response = CodeQueryResponse::Results(result);
        let (first, text) = present(&response, &registry, 1, 7, None);
        assert_eq!(
            first["diagnostic_inventory"],
            serde_json::json!({"status":"more", "total_records":5})
        );
        assert_eq!(first["diagnostic_summary"][0]["count"], 5);
        assert_eq!(first["answer_completion"]["type"], "incomplete");
        let first_line = text.lines().next().unwrap();
        assert!(first_line.starts_with("3 diagnostics remain; call query_code_diagnostics"));
        assert!(first_line.contains(first["diagnostic_page"]["next_cursor"].as_str().unwrap()));
        assert!(!text.contains("branch []"));
        let (_, named_text) = present(&response, &registry, 1, 7, Some("api"));
        assert!(
            named_text
                .lines()
                .next()
                .unwrap()
                .contains("\"workspace\":\"api\""),
            "{named_text}"
        );
        let mut stable_wire = first.clone();
        stable_wire["diagnostic_page"]["next_cursor"] = serde_json::json!("<opaque>");
        let expected: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/query-diagnostic-page.json"
        ))
        .unwrap();
        assert_eq!(stable_wire, expected);
        registry.cap = 0;
        let (refused, refused_text) = present(&response, &registry, 1, 7, None);
        assert_eq!(refused["diagnostics"].as_array().unwrap().len(), 2);
        assert_eq!(refused["diagnostic_summary"][0]["count"], 5);
        assert_eq!(refused["diagnostic_inventory"]["status"], "more");
        assert!(refused["diagnostic_page"]["next_cursor"].is_null());
        assert_eq!(
            refused["diagnostic_page"]["unavailable_reason"],
            "inventory_exceeds_registry_budget"
        );
        assert!(
            refused_text.starts_with(
                "3 diagnostics cannot be retrieved: inventory_exceeds_registry_budget"
            )
        );
        assert!(!refused_text.contains("Some("));
        let schema = crate::output_schemas::mcp_query_output_schema_for("query_code").unwrap();
        assert!(
            jsonschema::draft202012::new(&schema)
                .unwrap()
                .is_valid(&first)
        );
        let mut recovered = first["diagnostics"].as_array().unwrap().clone();
        let mut cursor = first["diagnostic_page"]["next_cursor"]
            .as_str()
            .unwrap()
            .to_owned();
        loop {
            let page = registry.get(&cursor, 1, 7).unwrap();
            let serialized = serde_json::to_value(&page).unwrap();
            assert!(serialized.get("diagnostic_summary").is_none());
            let schema =
                crate::output_schemas::mcp_query_output_schema_for("query_code_diagnostics")
                    .unwrap();
            assert!(
                jsonschema::draft202012::new(&schema)
                    .unwrap()
                    .is_valid(&serialized)
            );
            recovered.extend(page.diagnostics);
            match page.diagnostic_page.next_cursor {
                Some(next) => cursor = next,
                None => break,
            }
        }
        let mut expected: Vec<_> = old.iter().map(Value::to_string).collect();
        let mut actual: Vec<_> = recovered.iter().map(Value::to_string).collect();
        expected.sort();
        actual.sort();
        assert_eq!(actual, expected);
        // Reversing producer order must not change the paged public inventory.
        let mut reversed = CodeQueryResult::default();
        for label in ["c", "b", "d", "a", "e"] {
            reversed.diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                "workspace",
                brokk_bifrost_core::bounded_prose!("{label}"),
                vec![],
            ));
        }
        registry.cap = budget.capacity_bytes() / 32;
        let (other, _) = present(&CodeQueryResponse::Results(reversed), &registry, 1, 7, None);
        let mut reordered = other["diagnostics"].as_array().unwrap().clone();
        let mut cursor = other["diagnostic_page"]["next_cursor"]
            .as_str()
            .map(str::to_owned);
        while let Some(token) = cursor {
            let page = registry.get(&token, 1, 7).unwrap();
            reordered.extend(page.diagnostics);
            cursor = page.diagnostic_page.next_cursor;
        }
        assert_eq!(recovered, reordered);

        let mut small = CodeQueryResult::default();
        small.diagnostics.push(incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            Incompleteness::Content,
            "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("one"),
            vec![],
        ));
        let response = CodeQueryResponse::Results(small);
        let old_text = response.render_text();
        let old_result = serde_json::to_value(response.result().unwrap()).unwrap();
        let (page, text) = present(&response, &registry, 1, 7, None);
        assert_eq!(text, old_text);
        assert_eq!(page["diagnostics"], old_result["diagnostics"]);
        assert_eq!(page["diagnostic_inventory"]["status"], "complete");
    }

    #[test]
    #[hardwon("#13950: single-page group runs follow the original diagnostic order")]
    fn single_page_groups_preserve_adjacent_and_repeated_groups() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 4;
        let mut result = CodeQueryResult::default();
        for (branch, message) in [(1, "a"), (1, "b"), (2, "c"), (1, "d")] {
            let mut diagnostic = incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                "workspace",
                brokk_bifrost_core::bounded_prose!("{message}"),
                vec![],
            );
            diagnostic.branch = vec![branch];
            result.diagnostics.push(diagnostic);
        }
        let (page, _) = present(&CodeQueryResponse::Results(result), &registry, 1, 7, None);
        let messages: Vec<_> = page["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|diagnostic| diagnostic["message"].as_str().unwrap())
            .collect();
        assert_eq!(messages, ["a", "b", "c", "d"]);
        let groups = page["diagnostic_groups"].as_array().unwrap();
        let runs: Vec<_> = groups
            .iter()
            .map(|group| {
                (
                    group["branch"][0].as_u64().unwrap(),
                    group["start"].as_u64().unwrap(),
                    group["len"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(runs, [(1, 0, 2), (2, 2, 1), (1, 3, 1)]);
    }

    #[test]
    #[hardwon(
        "#13950: oversized diagnostic inventories stop retaining records as soon as the cap is crossed"
    )]
    fn oversized_snapshot_stops_serializing_and_keeps_first_page() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 1;
        let mut result = CodeQueryResult::default();
        for label in ["a", "b", "c", "d", "e"] {
            result.diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                "workspace",
                brokk_bifrost_core::bounded_prose!("{label}"),
                vec![],
            ));
        }
        let refs: Vec<_> = result.diagnostics.iter().collect();
        let order: Vec<OrderedKey> = refs
            .iter()
            .enumerate()
            .map(|(i, d)| ("same".to_owned(), None, diagnostic_digest(*d), i))
            .collect();
        let completion = result.completion();
        let answer = registry.new_answer();
        let one = build_snapshot(
            &registry,
            &order[..1],
            &refs,
            &completion,
            (1, 7),
            answer.retained_bytes(),
            &PresentationCancellation {
                client_cancelled: &|| false,
            },
            |d, limit| serialize_capped(&d, limit),
        )
        .unwrap();
        registry.cap = (one.retained_bytes()
            + answer.retained_bytes()
            + brokk_bifrost_core::retention_budget::ENTRY_OVERHEAD_BYTES)
            as u64;
        let mut serialized = 0;
        let refused = build_snapshot(
            &registry,
            &order,
            &refs,
            &completion,
            (1, 7),
            answer.retained_bytes(),
            &PresentationCancellation {
                client_cancelled: &|| false,
            },
            |d, limit| {
                serialized += 1;
                serialize_capped(&d, limit)
            },
        );
        assert!(matches!(
            refused,
            Err(SnapshotError::Unavailable(
                UnavailableReason::InventoryExceedsRegistryBudget
            ))
        ));
        assert!(
            serialized <= 2,
            "serialized {serialized} records before refusing a one-record budget"
        );
        let response = CodeQueryResponse::Results(result);
        let (first, _) = present(&response, &registry, 1, 7, None);
        assert_eq!(first["diagnostics"].as_array().unwrap().len(), 1);
        assert_eq!(first["diagnostic_summary"][0]["count"], 5);
        assert_eq!(
            first["diagnostic_inventory"],
            serde_json::json!({"status":"more", "total_records":5})
        );
        assert_eq!(
            first["diagnostic_page"]["unavailable_reason"],
            "inventory_exceeds_registry_budget"
        );
        assert!(first["diagnostic_page"]["next_cursor"].is_null());
    }

    #[test]
    #[hardwon("#13950: capped summaries preserve exact group runs across diagnostic pages")]
    fn summary_cap_keeps_most_frequent_groups_and_page_runs_recover_all_counts() {
        use std::collections::BTreeMap;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 3;
        registry.summary_limit = 2;
        let mut result = CodeQueryResult::default();
        for (branch, message) in [(3, "x"), (2, "a"), (1, "a"), (2, "b"), (1, "b")] {
            let mut diagnostic = incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                "workspace",
                brokk_bifrost_core::bounded_prose!("{message}"),
                vec![],
            );
            diagnostic.branch = vec![branch];
            result.diagnostics.push(diagnostic);
        }
        let response = CodeQueryResponse::Results(result);
        let (first, text) = present(&response, &registry, 1, 7, None);
        assert_eq!(
            first["diagnostic_summary_groups"],
            serde_json::json!({"total":3, "omitted":1})
        );
        assert_eq!(
            first["diagnostic_summary"][0]["branch"],
            serde_json::json!([1])
        );
        assert_eq!(
            first["diagnostic_summary"][1]["branch"],
            serde_json::json!([2])
        );
        assert_eq!(first["diagnostic_summary"][0]["count"], 2);
        assert!(text.contains("1 diagnostic groups omitted"));
        let mut counts = BTreeMap::new();
        let mut inspect = |runs: &Value, records: &Value| {
            let mut next = 0;
            for run in runs.as_array().unwrap() {
                assert_eq!(run["start"], next);
                let len = run["len"].as_u64().unwrap() as usize;
                next += len;
                *counts
                    .entry(run["branch"][0].as_u64().unwrap())
                    .or_insert(0usize) += len;
            }
            assert_eq!(next, records.as_array().unwrap().len());
        };
        inspect(&first["diagnostic_groups"], &first["diagnostics"]);
        let mut cursor = first["diagnostic_page"]["next_cursor"]
            .as_str()
            .map(str::to_owned);
        while let Some(token) = cursor {
            let page = serde_json::to_value(registry.get(&token, 1, 7).unwrap()).unwrap();
            assert!(page.get("diagnostic_summary").is_none());
            inspect(&page["diagnostic_groups"], &page["diagnostics"]);
            cursor = page["diagnostic_page"]["next_cursor"]
                .as_str()
                .map(str::to_owned);
        }
        assert_eq!(counts, BTreeMap::from([(1, 2), (2, 2), (3, 1)]));
        registry.page_size = 5;
        registry.summary_limit = 5;
        let (small, _) = present(&response, &registry, 1, 7, None);
        assert_eq!(small["diagnostic_groups"].as_array().unwrap().len(), 5);
        assert_eq!(small["diagnostic_inventory"]["status"], "complete");
    }

    #[test]
    #[hardwon("#13950: paged presentation must preserve all original result and profile fields")]
    fn paged_results_and_profiles_keep_all_serialized_fields() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(
            workspace.path().join("sample.py"),
            "def example():\n    return 1\n",
        )
        .unwrap();
        let service =
            crate::SearchToolsService::new_manual_ephemeral(workspace.path().to_path_buf())
                .unwrap();
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 1;
        for mode in ["results", "profile"] {
            let mut response = service
                .query_code_result(serde_json::json!({
                    "match": {"kind": "callable", "name": "example"}, "execution_mode": mode
                }))
                .unwrap();
            let result = response.result_mut().unwrap();
            assert!(!result.results.is_empty());
            result.depth_bound_status = Some(DepthBoundStatus::Reached);
            result.session_subset = Some(crate::SubsetCoverage { files: 1 });
            for label in ["first", "second"] {
                let mut diagnostic = incomplete_diagnostic(
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    Incompleteness::Content,
                    "workspace",
                    brokk_bifrost_core::bounded_prose!("{label}"),
                    vec![],
                );
                diagnostic.branch = vec![1, 2];
                diagnostic.step_index = Some(1);
                diagnostic.step_op = Some("call_sites_to".to_owned());
                result.diagnostics.push(diagnostic);
            }
            let original = serde_json::to_value(&response).unwrap();
            let (paged, text) = present(&response, &registry, 1, 7, None);
            for key in original.as_object().unwrap().keys() {
                assert!(paged.get(key).is_some(), "{mode} lost {key}");
            }
            assert!(text.starts_with("1 diagnostics remain; call query_code_diagnostics"));
            let (original_result, paged_result) = if mode == "profile" {
                assert_eq!(original["format"], CodeQueryProfile::FORMAT);
                assert_eq!(paged["format"], MCP_PROFILE_FORMAT);
                let schema =
                    crate::output_schemas::mcp_query_output_schema_for("query_code").unwrap();
                let validator = jsonschema::draft202012::new(&schema).unwrap();
                assert!(validator.is_valid(&paged));
                let mut old_format = paged.clone();
                old_format["format"] = serde_json::json!(CodeQueryProfile::FORMAT);
                assert!(!validator.is_valid(&old_format));
                assert!(text.ends_with(&match &response {
                    CodeQueryResponse::Profile(profile) => profile.render_footer(),
                    _ => unreachable!(),
                }));
                (&original["result"], &paged["result"])
            } else {
                (&original, &paged)
            };
            for key in original_result.as_object().unwrap().keys() {
                assert!(paged_result.get(key).is_some(), "{mode} result lost {key}");
            }
            for key in [
                "results",
                "diagnostics",
                "depth_bound_status",
                "session_subset",
            ] {
                assert!(
                    original_result.get(key).is_some(),
                    "fixture must populate {key}"
                );
            }
            assert!(text.contains("branch 1.2 | step 1 call_sites_to"), "{text}");
            assert!(!text.contains("Some("), "{text}");
        }
    }

    const CLUSTER_LABEL: &str = "incomplete [semantic_analysis_partial]";

    /// A diagnostic whose message is one large shared evidence block plus its
    /// own site-naming middle, the shape a repeated incomplete call binding
    /// produces.
    fn clustered_message(site: usize) -> String {
        format!(
            "{}incomplete_binding: selected Rust binding is incomplete for site {site:02}; {}",
            "evidence ".repeat(110),
            "exhausted ".repeat(120),
        )
    }

    fn clustered_diagnostic(site: usize) -> CodeQueryDiagnostic {
        let message = clustered_message(site);
        incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            Incompleteness::Content,
            "workspace",
            brokk_bifrost_core::bounded_prose!("{message}"),
            vec![],
        )
    }

    fn clustered_result(sites: impl IntoIterator<Item = usize>) -> CodeQueryResult {
        let mut result = CodeQueryResult::default();
        for site in sites {
            result.diagnostics.push(clustered_diagnostic(site));
        }
        result
    }

    fn paged_registry(page_size: usize) -> DiagnosticRegistry {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = page_size;
        registry
    }

    /// A rendered cluster parsed the way a reader has to parse it: from the
    /// header, then each block by the byte count it declares, including the
    /// separator newline. Looking for the next label would misread a block
    /// that holds a line shaped like another member.
    struct ParsedCluster {
        prefix: String,
        suffix: String,
        middles: Vec<String>,
    }

    fn parse_cluster(text: &str) -> ParsedCluster {
        let header_at = text.find("share a ").expect("a cluster header");
        let start = text[..header_at].rfind('\n').map_or(0, |at| at + 1);
        let mut rest = &text[start..];
        rest = &rest[rest.find('\n').expect("a header line") + 1..];
        let mut cluster = ParsedCluster {
            prefix: String::new(),
            suffix: String::new(),
            middles: Vec::new(),
        };
        while let Some((kind, body)) = take_block(&mut rest) {
            match kind.as_str() {
                "shared prefix" => cluster.prefix = body,
                "shared suffix" => cluster.suffix = body,
                _ => cluster.middles.push(body),
            }
        }
        cluster
    }

    /// Consume one framed block: "<kind> (<n> bytes): " then exactly n bytes
    /// and the separator newline. A line that declares no byte count is not
    /// part of a cluster.
    fn take_block(rest: &mut &str) -> Option<(String, String)> {
        let line_end = rest.find('\n')?;
        let head = &rest[..line_end];
        let count_at = head.find(" bytes): ")?;
        let open = head[..count_at].rfind(" (")?;
        let kind = head[..open].to_owned();
        let count: usize = head[open + 2..count_at].parse().expect("a byte count");
        let body_start = count_at + " bytes): ".len();
        let body_end = body_start + count;
        assert_eq!(
            rest.as_bytes()[body_end],
            b'\n',
            "a block ends with its separator newline"
        );
        let body = rest[body_start..body_end].to_owned();
        *rest = &rest[body_end + 1..];
        Some((kind, body))
    }

    /// The message a member of a factored cluster states: shared prefix, the
    /// member's own block text, then shared suffix.
    fn rebuild(cluster: &ParsedCluster, member: usize) -> String {
        format!(
            "{}{}{}",
            cluster.prefix, cluster.middles[member], cluster.suffix
        )
    }

    #[test]
    fn compacted_page_keeps_structured_content_byte_identical() {
        let registry = paged_registry(15);
        let response = CodeQueryResponse::Results(clustered_result(0..15));
        let typed =
            serde_json::to_value(response.result().unwrap().diagnostics.semantic()).unwrap();
        let (page, text) = present(&response, &registry, 1, 7, None);
        // The compaction ran on this page.
        assert!(text.contains("share a "), "{text}");
        // The structured page is the page a build without compaction wrote.
        let expected: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/query-diagnostic-page-compaction.json"
        ))
        .unwrap();
        assert_eq!(page, expected);
        assert_eq!(page["diagnostics"], typed);
        assert_eq!(page["diagnostic_inventory"]["status"], "complete");
    }

    #[test]
    fn compacted_page_text_reconstructs_every_diagnostic_message() {
        let registry = paged_registry(15);
        let response = CodeQueryResponse::Results(clustered_result(0..15));
        let (page, text) = present(&response, &registry, 1, 7, None);
        let records = page["diagnostics"].as_array().unwrap();
        assert_eq!(records.len(), 15);
        let cluster = parse_cluster(&text);
        assert!(!cluster.prefix.is_empty() && !cluster.suffix.is_empty());
        // One framed block per structured record, each naming its own site.
        assert_eq!(cluster.middles.len(), records.len());
        assert_eq!(
            text.matches(&format!("\n{CLUSTER_LABEL} (")).count(),
            records.len()
        );
        for (member, record) in records.iter().enumerate() {
            assert_eq!(
                rebuild(&cluster, member),
                record["message"].as_str().unwrap()
            );
        }
        // Every record's own site-naming middle survives in its own block.
        for (site, middle) in cluster.middles.iter().enumerate() {
            assert!(middle.contains(&format!("{site:02}")), "{middle}");
        }
        assert!(text.len() < response.render_text().len());
    }

    #[test]
    fn compacted_page_text_is_deterministic_across_producer_orders() {
        let registry = paged_registry(15);
        let forward = CodeQueryResponse::Results(clustered_result(0..16));
        let reversed = CodeQueryResponse::Results(clustered_result((0..16).rev()));
        let permuted = CodeQueryResponse::Results(clustered_result([
            7, 2, 15, 0, 11, 4, 9, 1, 13, 6, 3, 14, 8, 5, 12, 10,
        ]));
        // The cursor line names a fresh registry answer, so it is not part of
        // the rendered diagnostic page under test.
        let page_text = |response: &CodeQueryResponse| {
            let (_, text) = present(response, &registry, 1, 7, None);
            text.split_once('\n').expect("a cursor line").1.to_owned()
        };
        let expected = page_text(&forward);
        assert!(expected.contains("share a "), "{expected}");
        assert_eq!(page_text(&forward), expected);
        assert_eq!(page_text(&reversed), expected);
        assert_eq!(page_text(&permuted), expected);
    }

    #[test]
    fn a_page_never_factors_a_diagnostic_whose_partner_is_on_a_later_page() {
        let registry = paged_registry(15);
        let mut result = CodeQueryResult::default();
        // Fourteen diagnostics of a group that sorts first and shares nothing,
        // so page 1 is filled with them plus one member of the pair below.
        for site in 0..14 {
            let message = format!("unrelated diagnostic {site}");
            result.diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::BroadQuery,
                Incompleteness::Content,
                "workspace",
                brokk_bifrost_core::bounded_prose!("{message}"),
                vec![],
            ));
        }
        // The only two diagnostics that share evidence with each other.
        result.diagnostics.push(clustered_diagnostic(0));
        result.diagnostics.push(clustered_diagnostic(1));
        let response = CodeQueryResponse::Results(result);
        let (page, text) = present(&response, &registry, 1, 7, None);
        assert_eq!(page["diagnostic_page"]["remaining"], 1);
        assert!(page["diagnostic_page"]["next_cursor"].is_string());
        let shown: Vec<&str> = page["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["message"].as_str().unwrap())
            .collect();
        let lone = shown
            .iter()
            .copied()
            .filter(|message| message.contains("incomplete_binding"))
            .collect::<Vec<_>>();
        assert_eq!(lone.len(), 1, "page 1 carries one member of the pair");
        // The lone member renders in full: nothing on the page is factored,
        // and the page never describes diagnostics it does not show.
        assert!(!text.contains("share a "), "{text}");
        assert!(!text.contains("later pages"), "{text}");
        assert!(!text.contains(&format!("{CLUSTER_LABEL} (")), "{text}");
        assert!(
            text.contains(&format!("{CLUSTER_LABEL}: {}\n", lone[0])),
            "{text}"
        );
    }

    #[test]
    fn fifteen_sites_state_the_shared_evidence_once() {
        let registry = paged_registry(15);
        let five = CodeQueryResponse::Results(clustered_result(0..5));
        let fifteen = CodeQueryResponse::Results(clustered_result(0..15));
        let (_, text5) = present(&five, &registry, 1, 7, None);
        let (_, text15) = present(&fifteen, &registry, 1, 7, None);
        let plain15 = fifteen.render_text();
        let cluster15 = parse_cluster(&text15);
        let cluster5 = parse_cluster(&text5);
        assert_eq!(cluster15.middles.len(), 15);
        assert_eq!(cluster5.middles.len(), 5);
        assert!(
            cluster15
                .middles
                .iter()
                .all(|middle| middle.len() == cluster15.middles[0].len())
        );
        let own = cluster15.middles[0].len();
        let block_bytes =
            CLUSTER_LABEL.len() + " (".len() + own.to_string().len() + " bytes): ".len() + own + 1;
        assert_eq!(text15.matches(&format!("\n{CLUSTER_LABEL} (")).count(), 15);
        assert_eq!(text5.matches(&format!("\n{CLUSTER_LABEL} (")).count(), 5);
        // Ten more sites add ten more framed blocks; the header and the shared
        // blocks move by at most the digits of the byte counts.
        let growth = text15.len() - text5.len();
        assert!(
            (10 * block_bytes - 16..=10 * block_bytes + 16).contains(&growth),
            "{growth} bytes for ten more sites, one block is {block_bytes}"
        );
        assert!(text15.len() < plain15.len() / 4, "{plain15} {text15}");
        eprintln!(
            "15-site text bytes: plain {} compacted {}; 5-site compacted {}; one site block {block_bytes}",
            plain15.len(),
            text15.len(),
            text5.len()
        );
    }

    #[test]
    fn end_to_end_query_code_page_compacts_and_keeps_typed_records() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(
            workspace.path().join("sample.py"),
            "def example():\n    return 1\n",
        )
        .unwrap();
        let service =
            crate::SearchToolsService::new_manual_ephemeral(workspace.path().to_path_buf())
                .unwrap();
        let mut response = service
            .query_code_result(serde_json::json!({
                "match": {"kind": "callable", "name": "example"}, "execution_mode": "results"
            }))
            .unwrap();
        let result = response.result_mut().unwrap();
        assert!(!result.results.is_empty());
        for site in 0..15 {
            result.diagnostics.push(clustered_diagnostic(site));
        }
        let typed = serde_json::to_value(result.diagnostics.semantic()).unwrap();
        let registry = paged_registry(32);
        let (page, text) = present(&response, &registry, 1, 7, None);
        assert_eq!(page["diagnostic_inventory"]["status"], "complete");
        assert_eq!(page["diagnostics"], typed);
        let cluster = parse_cluster(&text);
        assert_eq!(cluster.middles.len(), 15);
        for (member, record) in typed.as_array().unwrap().iter().enumerate() {
            assert_eq!(
                rebuild(&cluster, member),
                record["message"].as_str().unwrap()
            );
        }
        assert!(text.len() < response.render_text().len());
    }

    #[test]
    fn policy_tool_output_carries_no_rendered_diagnostic_text() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(
            workspace.path().join("app.ts"),
            "export function target() {}\n",
        )
        .unwrap();
        std::fs::create_dir_all(workspace.path().join("policies")).unwrap();
        std::fs::write(
            workspace.path().join("policies/reuse.rqlp"),
            r#"(policy
  :schema-version 1
  :id "test.diagnostic-text-compaction"
  :name "Diagnostic text compaction"
  :message "Avoid target"
  :severity warning
  :analysis
    (analysis
      :type match
      :selector
        (rql :schema-version 1
          (language typescript (function :name "target")))))"#,
        )
        .unwrap();
        let service =
            crate::SearchToolsService::new_manual_ephemeral(workspace.path().to_path_buf())
                .unwrap();
        let output = service
            .call_tool_output(
                "run_policy",
                serde_json::json!({
                    "policy_files": ["policies/reuse.rqlp"],
                    "evaluation_date": "2026-12-11",
                    "fail_on": "never"
                }),
                brokk_bifrost_tools::searchtools_render::RenderOptions::default(),
            )
            .unwrap();
        let crate::ToolOutput::Structured {
            structured,
            rendered_text,
        } = output
        else {
            panic!("run_policy returns a structured output");
        };
        // A policy run publishes no rendered diagnostic prose, so the
        // compaction cannot reach its structured or text bytes.
        assert_eq!(rendered_text, None);
        assert!(!structured.to_string().contains("share a "));
        assert!(
            structured["report"]["schema_version"].is_u64(),
            "{structured}"
        );
        assert_eq!(structured["status"], "clean", "{structured}");
    }
}
