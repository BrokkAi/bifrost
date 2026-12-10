//! Pure in-memory memo identities shared by the store and its consumers.
//!
//! Both stamps are computed without SQLite statements and are compared only in
//! memory, so their fields are plain values rather than store-internal handles.

/// Clean single-caller macro/workspace TEMP state stamp returned by
/// `SelectedResolutionOperation::request_memo_caller_macro_stage_state`.
/// `main_data_version` is connection-local (`PRAGMA main.data_version`), so it
/// is paired with `(store_identity, reader_serial)` to scope comparisons to one
/// physical SQLite reader connection. `overlay_oids_digest` and
/// `operation_analysis_generation` cover captured configuration inputs (such
/// as `Cargo.toml`) even when no parsed mount changed, and
/// `non_derive_content_epoch` fences mid-read changes.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestMemoCallerStageKey {
    pub caller_macro_staged: bool,
    pub store_identity: usize,
    pub reader_serial: u64,
    pub main_data_version: i64,
    pub routing_digest: [u8; 32],
    pub overlay_oids_digest: [u8; 32],
    pub operation_analysis_generation: u64,
    pub non_derive_content_epoch: u64,
}

/// Pure in-memory identity stamp (zero SQLite statements, O(1) construction)
/// for same-operation memo lookups on one open `SelectedResolutionOperation`.
/// `stage_request_identity` scopes the epoch fields to one operation.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperationLocalMemoStamp {
    pub inventory_fingerprint: [u8; 32],
    pub scope_identity: [u8; 32],
    pub staged_read_epoch: (u64, u64),
    pub operation_analysis_generation: u64,
    pub stage_request_identity: u64,
    pub temp_ddl_epoch: u64,
    pub temp_rollback_epoch: u64,
    pub stage_retraction_epoch: u64,
    pub stage_pause_epoch: u64,
}
