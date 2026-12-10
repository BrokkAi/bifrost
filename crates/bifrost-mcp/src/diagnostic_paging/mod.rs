//! Connection-scoped, immutable diagnostic inventories backed by the shared
//! retention budget. An evicted snapshot is explicitly stale, never rerun.
pub(crate) mod response;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use brokk_bifrost_core::retention_budget::{
    BudgetRegion, BudgetedValue, ENTRY_OVERHEAD_BYTES, RetainedBytes, RetentionBudget,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use brokk_bifrost_rql_api::structural::results::{
    CodeQueryCompletion, CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact,
    DiagnosticCause, DiagnosticSummaryGroup, Incompleteness,
};

pub(crate) const PAGE_SIZE: usize = 15;
const SUMMARY_LIMIT: usize = 100;

#[derive(Debug, Clone, Copy, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InventoryStatus {
    More,
    Complete,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub(crate) struct Inventory {
    pub status: InventoryStatus,
    pub total_records: usize,
}

#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UnavailableReason {
    InventoryExceedsRegistryBudget,
    RetentionBudgetRefused,
}

impl UnavailableReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::InventoryExceedsRegistryBudget => "inventory_exceeds_registry_budget",
            Self::RetentionBudgetRefused => "retention_budget_refused",
        }
    }
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub(crate) struct Page {
    pub next_cursor: Option<String>,
    pub remaining: usize,
    pub unavailable_reason: Option<UnavailableReason>,
}

/// A typed diagnostic group key, without a global count.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub(crate) struct DiagnosticGroupKey {
    code: CodeQueryDiagnosticCode,
    cause: DiagnosticCause,
    incompleteness: Incompleteness,
    impact: CodeQueryDiagnosticImpact,
    branch: Vec<usize>,
    step_index: Option<usize>,
    step_op: Option<String>,
    scope: Option<String>,
}

impl From<DiagnosticSummaryGroup> for DiagnosticGroupKey {
    fn from(group: DiagnosticSummaryGroup) -> Self {
        Self {
            code: group.code,
            cause: group.cause,
            incompleteness: group.incompleteness,
            impact: group.impact,
            branch: group.branch,
            step_index: group.step_index,
            step_op: group.step_op,
            scope: group.scope,
        }
    }
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub(crate) struct DiagnosticGroupRun {
    #[serde(flatten)]
    key: DiagnosticGroupKey,
    start: usize,
    len: usize,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub(crate) struct SummaryGroups {
    total: usize,
    omitted: usize,
}

#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct DiagnosticPageOutput {
    #[schemars(with = "Vec<CodeQueryDiagnostic>")]
    pub diagnostics: Vec<Value>,
    pub diagnostic_groups: Vec<DiagnosticGroupRun>,
    pub diagnostic_inventory: Inventory,
    pub diagnostic_page: Page,
    #[schemars(with = "CodeQueryCompletion")]
    pub answer_completion: Value,
}

pub(crate) struct Snapshot {
    pub records: Vec<String>,
    pub runs: Vec<SnapshotRun>,
    pub completion: String,
    pub workspace_id: u64,
    pub generation: u64,
}

pub(crate) struct SnapshotRun {
    key: String,
    start: usize,
    len: usize,
}

impl RetainedBytes for SnapshotRun {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(
            self.key
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<String>()),
        )
    }
}

impl RetainedBytes for Snapshot {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(
                self.records
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<Vec<String>>()),
            )
            .saturating_add(
                self.runs
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<Vec<SnapshotRun>>()),
            )
            .saturating_add(
                self.completion
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<String>()),
            )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CursorError {
    Malformed,
    Forged,
    CrossSession,
    Stale,
    Revoked,
    Cancelled,
}
impl CursorError {
    pub fn label(self) -> &'static str {
        match self {
            Self::Malformed => "malformed_cursor",
            Self::Forged => "forged_cursor",
            Self::CrossSession => "cross_session_cursor",
            Self::Stale => "stale_cursor",
            Self::Revoked => "revoked_cursor",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One independently budgeted region per workspace service on this connection.
#[derive(Default)]
pub(crate) struct DiagnosticRegistries {
    workspaces: Mutex<HashMap<u64, Arc<DiagnosticRegistry>>>,
}

impl DiagnosticRegistries {
    pub fn workspace(&self, id: u64, budget: &RetentionBudget) -> Arc<DiagnosticRegistry> {
        let mut workspaces = self
            .workspaces
            .lock()
            .expect("diagnostic registry lock poisoned");
        Arc::clone(
            workspaces
                .entry(id)
                .or_insert_with(|| Arc::new(DiagnosticRegistry::new(budget))),
        )
    }

    pub fn cursor(
        &self,
        id: u64,
        budget: &RetentionBudget,
        cursor: &str,
    ) -> Arc<DiagnosticRegistry> {
        let workspaces = self
            .workspaces
            .lock()
            .expect("diagnostic registry lock poisoned");
        // Route to the original workspace so its signed cursor can be checked
        // before reporting a revoked workspace binding.
        if let Some(registry) = workspaces
            .values()
            .find(|registry| registry.owns_cursor_session(cursor))
        {
            return Arc::clone(registry);
        }
        drop(workspaces);
        self.workspace(id, budget)
    }
}

pub(crate) struct DiagnosticRegistry {
    process: Uuid,
    session: Uuid,
    secret: Uuid,
    region: BudgetRegion<String, Snapshot>,
    cap: u64,
    page_size: usize,
    summary_limit: usize,
}

fn live_sessions() -> &'static Mutex<HashSet<Uuid>> {
    static LIVE: OnceLock<Mutex<HashSet<Uuid>>> = OnceLock::new();
    LIVE.get_or_init(|| Mutex::new(HashSet::new()))
}

impl Drop for DiagnosticRegistry {
    fn drop(&mut self) {
        live_sessions()
            .lock()
            .expect("diagnostic sessions lock poisoned")
            .remove(&self.session);
    }
}

impl DiagnosticRegistry {
    pub fn new(budget: &RetentionBudget) -> Self {
        static PROCESS: OnceLock<Uuid> = OnceLock::new();
        // Follow the existing small memo-region convention (for example C++
        // canonical_source_facts): one thirty-second of the owner's configured
        // retention budget, with all entries still charged to that owner.
        let cap = budget.capacity_bytes() / 32;
        let session = Uuid::new_v4();
        live_sessions()
            .lock()
            .expect("diagnostic sessions lock poisoned")
            .insert(session);
        Self {
            process: *PROCESS.get_or_init(Uuid::new_v4),
            session,
            secret: Uuid::new_v4(),
            region: budget.region_with_byte_cap("mcp.query_diagnostic_inventories", cap),
            cap,
            page_size: PAGE_SIZE,
            summary_limit: SUMMARY_LIMIT,
        }
    }
    fn owns_cursor_session(&self, cursor: &str) -> bool {
        cursor.split('.').nth(1) == Some(self.session.simple().to_string().as_str())
    }

    fn sign(&self, prefix: &str) -> String {
        use std::fmt::Write;
        let mut hash = Sha256::new();
        hash.update(self.secret.as_bytes());
        hash.update(prefix.as_bytes());
        let mut digest = String::with_capacity(64);
        for byte in hash.finalize() {
            write!(&mut digest, "{byte:02x}").expect("writing to a string cannot fail");
        }
        digest
    }
    fn cursor(&self, answer: &str, offset: usize, workspace_id: u64, generation: u64) -> String {
        let prefix = format!(
            "{}.{}.{}.{}.{}.{}",
            self.process.simple(),
            self.session.simple(),
            answer,
            offset,
            workspace_id,
            generation
        );
        format!("{prefix}.{}", self.sign(&prefix))
    }
    fn new_answer(&self) -> String {
        Uuid::new_v4().simple().to_string()
    }

    pub fn insert(
        &self,
        snapshot: Snapshot,
        offset: usize,
        answer: String,
    ) -> Result<String, UnavailableReason> {
        if self.snapshot_exceeds_cap(&snapshot, answer.retained_bytes()) {
            return Err(UnavailableReason::InventoryExceedsRegistryBudget);
        }
        let workspace_id = snapshot.workspace_id;
        let generation = snapshot.generation;
        match self.region.insert(answer.clone(), snapshot) {
            BudgetedValue::Retained(_) => {
                Ok(self.cursor(&answer, offset, workspace_id, generation))
            }
            BudgetedValue::RequestOwned { .. } => Err(UnavailableReason::RetentionBudgetRefused),
        }
    }

    /// Charge candidate snapshots with the same retained-byte rule as insertion.
    fn snapshot_exceeds_cap(&self, snapshot: &Snapshot, answer_bytes: usize) -> bool {
        self.snapshot_remaining(snapshot, answer_bytes).is_none()
    }

    fn snapshot_remaining(&self, snapshot: &Snapshot, answer_bytes: usize) -> Option<usize> {
        self.snapshot_remaining_bytes(snapshot.retained_bytes(), answer_bytes)
    }

    fn snapshot_remaining_bytes(
        &self,
        snapshot_bytes: usize,
        answer_bytes: usize,
    ) -> Option<usize> {
        let bytes = snapshot_bytes
            .saturating_add(answer_bytes)
            .saturating_add(ENTRY_OVERHEAD_BYTES);
        usize::try_from(self.cap)
            .unwrap_or(usize::MAX)
            .checked_sub(bytes)
    }
    #[cfg(test)]
    pub fn get(
        &self,
        token: &str,
        workspace_id: u64,
        generation: u64,
    ) -> Result<DiagnosticPageOutput, CursorError> {
        self.get_cancellable(token, workspace_id, generation, &|| false)
    }

    pub fn get_cancellable(
        &self,
        token: &str,
        workspace_id: u64,
        generation: u64,
        cancelled: &impl Fn() -> bool,
    ) -> Result<DiagnosticPageOutput, CursorError> {
        if cancelled() {
            return Err(CursorError::Cancelled);
        }
        if token.len() > 256 {
            return Err(CursorError::Malformed);
        }
        let parts = token.split('.').collect::<Vec<_>>();
        if parts.len() != 7
            || parts[0].len() != 32
            || parts[1].len() != 32
            || parts[2].len() != 32
            || parts[6].len() != 64
            || !parts[0..3]
                .iter()
                .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
            || !parts[6].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(CursorError::Malformed);
        }
        let offset = parts[3]
            .parse::<usize>()
            .map_err(|_| CursorError::Malformed)?;
        let token_workspace = parts[4]
            .parse::<u64>()
            .map_err(|_| CursorError::Malformed)?;
        let token_generation = parts[5]
            .parse::<u64>()
            .map_err(|_| CursorError::Malformed)?;
        if parts[0] != self.process.simple().to_string() {
            return Err(CursorError::Stale);
        }
        if parts[1] != self.session.simple().to_string() {
            let session = Uuid::parse_str(parts[1]).map_err(|_| CursorError::Malformed)?;
            return Err(
                if live_sessions()
                    .lock()
                    .expect("diagnostic sessions lock poisoned")
                    .contains(&session)
                {
                    CursorError::CrossSession
                } else {
                    CursorError::Stale
                },
            );
        }
        let prefix = format!(
            "{}.{}.{}.{}.{}.{}",
            parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]
        );
        if self.sign(&prefix) != parts[6] {
            return Err(CursorError::Forged);
        }
        if token_workspace != workspace_id || token_generation != generation {
            return Err(CursorError::Revoked);
        }
        let snapshot = self
            .region
            .get(&parts[2].to_owned())
            .ok_or(CursorError::Stale)?;
        if snapshot.workspace_id != workspace_id || snapshot.generation != generation {
            return Err(CursorError::Revoked);
        }
        if offset == 0 || offset >= snapshot.records.len() || offset % self.page_size != 0 {
            return Err(CursorError::Forged);
        }
        let end = offset
            .saturating_add(self.page_size)
            .min(snapshot.records.len());
        let remaining = snapshot.records.len() - end;
        let first_run = snapshot
            .runs
            .partition_point(|run| run.start + run.len <= offset);
        Ok(DiagnosticPageOutput {
            diagnostics: snapshot.records[offset..end]
                .iter()
                .map(|s| {
                    if cancelled() {
                        return Err(CursorError::Cancelled);
                    }
                    Ok(serde_json::from_str(s).expect("stored diagnostic is valid JSON"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            diagnostic_groups: snapshot.runs[first_run..]
                .iter()
                .take_while(|run| run.start < end)
                .map(|run| {
                    if cancelled() {
                        return Err(CursorError::Cancelled);
                    }
                    let start = run.start.max(offset);
                    let end = (run.start + run.len).min(end);
                    Ok((start < end).then(|| DiagnosticGroupRun {
                        key: serde_json::from_str(&run.key)
                            .expect("stored diagnostic group is valid JSON"),
                        start: start - offset,
                        len: end - start,
                    }))
                })
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten()
                .collect(),
            diagnostic_inventory: Inventory {
                status: if remaining == 0 {
                    InventoryStatus::Complete
                } else {
                    InventoryStatus::More
                },
                total_records: snapshot.records.len(),
            },
            diagnostic_page: Page {
                next_cursor: (remaining != 0)
                    .then(|| self.cursor(parts[2], end, token_workspace, token_generation)),
                remaining,
                unavailable_reason: None,
            },
            answer_completion: serde_json::from_str(&snapshot.completion)
                .expect("stored completion is valid JSON"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn snapshot(count: usize, workspace_id: u64, generation: u64) -> Snapshot {
        Snapshot {
            records: (0..count).map(|i| format!("{{\"record\":{i}}}")).collect(),
            runs: Vec::new(),
            completion: "{\"type\":\"incomplete\",\"codes\":[]}".into(),
            workspace_id,
            generation,
        }
    }

    #[test]
    #[hardwon("#13950: named workspace inventories use their own retention budget and binding")]
    fn workspace_registries_charge_the_executing_service() {
        let first_budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let second_budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let registries = DiagnosticRegistries::default();
        let first = registries.workspace(1, &first_budget);
        let second = registries.workspace(2, &second_budget);
        let cursor = second
            .insert(
                snapshot(PAGE_SIZE + 1, 2, 7),
                PAGE_SIZE,
                second.new_answer(),
            )
            .unwrap();
        assert_eq!(first_budget.accounted_bytes(), 0);
        assert!(second_budget.accounted_bytes() > 0);
        let routed = registries.cursor(1, &first_budget, &cursor);
        assert_eq!(routed.get(&cursor, 1, 7).unwrap_err(), CursorError::Revoked);
        assert!(
            registries
                .cursor(2, &second_budget, &cursor)
                .get(&cursor, 2, 7)
                .is_ok()
        );
        drop(first);
    }

    #[test]
    #[hardwon(
        "#13950: cursor pages must enumerate one frozen diagnostic inventory and reject wrong scopes"
    )]
    fn traversal_and_cursor_errors() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 2;
        let cursor = registry
            .insert(snapshot(5, 1, 7), 2, registry.new_answer())
            .unwrap();
        let checks = std::cell::Cell::new(0);
        let cancelled = registry.get_cancellable(&cursor, 1, 7, &|| {
            checks.set(checks.get() + 1);
            checks.get() >= 3
        });
        assert!(matches!(cancelled, Err(CursorError::Cancelled)));
        let second = registry.get(&cursor, 1, 7).unwrap();
        assert_eq!(
            second.diagnostics,
            vec![
                serde_json::json!({"record":2}),
                serde_json::json!({"record":3})
            ]
        );
        assert_eq!(second.diagnostic_inventory.status, InventoryStatus::More);
        let last = registry
            .get(second.diagnostic_page.next_cursor.as_deref().unwrap(), 1, 7)
            .unwrap();
        assert_eq!(last.diagnostics, vec![serde_json::json!({"record":4})]);
        assert_eq!(last.diagnostic_inventory.status, InventoryStatus::Complete);
        assert_eq!(last.diagnostic_page.remaining, 0);
        assert_eq!(last.answer_completion["type"], "incomplete");
        assert_eq!(
            registry.get(&cursor, 1, 8).unwrap_err(),
            CursorError::Revoked
        );
        assert_eq!(
            registry.get("bad", 1, 7).unwrap_err(),
            CursorError::Malformed
        );
        let mut forged = cursor.clone();
        forged.pop();
        forged.push(if cursor.ends_with('0') { '1' } else { '0' });
        assert_eq!(
            registry.get(&forged, 1, 7).unwrap_err(),
            CursorError::Forged
        );
        let other = DiagnosticRegistry::new(&budget);
        assert_eq!(
            other.get(&cursor, 1, 7).unwrap_err(),
            CursorError::CrossSession
        );
        drop(registry);
        assert_eq!(other.get(&cursor, 1, 7).unwrap_err(), CursorError::Stale);
    }

    #[test]
    #[hardwon("#13950: repeated large answers evict old cursors instead of wedging the session")]
    fn eviction_and_oversized_refusal() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 2;
        let sample = snapshot(5, 1, 7);
        let charge =
            sample.retained_bytes() + "0".repeat(32).retained_bytes() + ENTRY_OVERHEAD_BYTES;
        registry.cap = charge as u64 + 100;
        registry.region = budget.region_with_byte_cap("mcp.paging-test", registry.cap);
        let first = registry.insert(sample, 2, registry.new_answer()).unwrap();
        let second = registry
            .insert(snapshot(5, 1, 7), 2, registry.new_answer())
            .unwrap();
        assert_eq!(registry.get(&first, 1, 7).unwrap_err(), CursorError::Stale);
        assert!(registry.get(&second, 1, 7).is_ok());
        assert!(matches!(
            registry.insert(snapshot(2000, 1, 7), 2, registry.new_answer()),
            Err(UnavailableReason::InventoryExceedsRegistryBudget)
        ));
    }

    #[test]
    #[hardwon("#13950: rejected cursor lookups must not refresh snapshot recency")]
    fn revoked_lookup_does_not_refresh_eviction_order() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 2;
        let sample = snapshot(5, 1, 7);
        let charge =
            sample.retained_bytes() + "0".repeat(32).retained_bytes() + ENTRY_OVERHEAD_BYTES;
        registry.cap = (2 * charge + 100) as u64;
        registry.region = budget.region_with_byte_cap("mcp.revoked-lru-test", registry.cap);
        let first = registry.insert(sample, 2, registry.new_answer()).unwrap();
        let second = registry
            .insert(snapshot(5, 1, 7), 2, registry.new_answer())
            .unwrap();
        assert_eq!(
            registry.get(&first, 1, 8).unwrap_err(),
            CursorError::Revoked
        );
        assert_eq!(
            registry.get(&first, 2, 7).unwrap_err(),
            CursorError::Revoked
        );
        let third = registry
            .insert(snapshot(5, 1, 7), 2, registry.new_answer())
            .unwrap();
        assert_eq!(registry.get(&first, 1, 7).unwrap_err(), CursorError::Stale);
        assert!(registry.get(&second, 1, 7).is_ok());
        assert!(registry.get(&third, 1, 7).is_ok());
    }

    #[test]
    fn process_pressure_refuses_without_poisoning_future_admissions() {
        let budget = RetentionBudget::for_test_capacity(128 * 1024);
        let mut registry = DiagnosticRegistry::new(&budget);
        registry.page_size = 2;
        let held = brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
            &budget,
            128 * 1024,
        );
        assert!(matches!(
            registry.insert(snapshot(5, 1, 7), 2, registry.new_answer()),
            Err(UnavailableReason::RetentionBudgetRefused)
        ));
        drop(held);
        assert!(
            registry
                .insert(snapshot(5, 1, 7), 2, registry.new_answer())
                .is_ok()
        );
    }

    #[test]
    fn unavailable_reason_labels_match_the_wire() {
        for reason in [
            UnavailableReason::InventoryExceedsRegistryBudget,
            UnavailableReason::RetentionBudgetRefused,
        ] {
            assert_eq!(serde_json::to_value(reason).unwrap(), reason.label());
        }
    }
}
