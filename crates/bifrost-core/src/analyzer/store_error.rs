//! Immutable store failure vocabulary shared by analyzer lookup contracts.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreErrorKind {
    Generic,
    Busy,
    IncompatibleEpoch,
    /// This build observed no workspace listing and cannot select a current head.
    WorkspaceListingUnavailable,
    /// A requested source language was deliberately omitted from this build.
    WorkspaceLanguageNotSelected,
    NotWritable,
    /// A pinned workspace view cannot publish workspace heads.
    ReadOnlyWorkspace,
    StaleGeneration,
    StaleResolution,
    /// A prepared activation must be retried after its write deadline.
    ActivationWriteDeadline,
    SqliteInterrupted,
    Cancelled,
    ResourceBound,
    /// Selected source content has no established workspace declaration anchor.
    UnresolvedAnchor,
    Corrupt,
    /// A Rust derivation disagreed with a fresh derivation and its content key is already published.
    RustDerivationVerifyMismatch,
    /// The stored read vocabulary is newer than this reader understands.
    UnsupportedReadKey,
    /// The store is construction material and cannot publish yet.
    UnmintedPublication,
    /// A revision the request names was retired by cache collection (#13570).
    RevisionRetired,
    /// SQLite reported SQLITE_TOOBIG: a bound or computed value exceeded the
    /// connection's SQLITE_LIMIT_LENGTH, or a statement's text exceeded
    /// SQLITE_LIMIT_SQL_LENGTH. Write context, when attached, names which.
    ValueTooLarge,
    /// A concurrent in-process candidate build owns the analyzer store writer,
    /// so demand-driven derived publication must wait for it.
    CandidateBuildActive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError {
    message: String,
    #[doc(hidden)]
    pub kind: StoreErrorKind,
    #[doc(hidden)]
    pub missing_required_source_facts: bool,
}

impl crate::retention_budget::RetainedBytes for StoreError {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + crate::allocation_size::allocation_size(self.message.capacity())
    }
}

/// A store failure belongs to the connection and request that observed it: a
/// busy or interrupted connection, a cancelled caller, an exhausted bound, or
/// a store another caller opened. It is never a completed answer another
/// caller may inherit, so it is execution-dependent.
impl crate::analyzer::reuse_verdict::CarriesReuseVerdict for StoreError {
    fn reuse_verdict(&self) -> crate::analyzer::reuse_verdict::ReuseVerdict {
        crate::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
            crate::analyzer::reuse_verdict::ExecutionCause::Other,
        )
    }
}

impl StoreError {
    /// Owned message allocation, excluding the inline error value.
    #[doc(hidden)]
    pub fn retained_message_capacity(&self) -> usize {
        self.message.capacity()
    }

    #[doc(hidden)]
    pub fn unresolved_anchor(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::UnresolvedAnchor,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn is_unresolved_anchor(&self) -> bool {
        self.kind == StoreErrorKind::UnresolvedAnchor
    }

    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::Generic,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn read_only_workspace() -> Self {
        let mut error = Self::new("a read-only workspace view cannot publish workspace heads");
        error.kind = StoreErrorKind::ReadOnlyWorkspace;
        error
    }

    /// A reader named a revision that collection retired or removed. The
    /// holder's analyzer is stale: it must rebuild at the current head.
    #[doc(hidden)]
    pub fn revision_retired(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::RevisionRetired,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn is_revision_retired(&self) -> bool {
        self.kind == StoreErrorKind::RevisionRetired
    }

    #[doc(hidden)]
    pub fn workspace_listing_unavailable(cause: &str) -> Self {
        Self {
            message: format!(
                "workspace listing unavailable: {cause}; fix the listing cause and update or rebuild the workspace"
            ),
            kind: StoreErrorKind::WorkspaceListingUnavailable,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn workspace_languages_not_selected(
        languages: &std::collections::BTreeSet<crate::analyzer::Language>,
    ) -> Self {
        Self {
            message: format!(
                "workspace languages not selected: {languages:?}; rebuild the workspace with these languages selected"
            ),
            kind: StoreErrorKind::WorkspaceLanguageNotSelected,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn missing_required_source_facts(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::Generic,
            missing_required_source_facts: true,
        }
    }

    #[doc(hidden)]
    pub fn is_missing_required_source_facts(&self) -> bool {
        self.missing_required_source_facts
    }

    #[doc(hidden)]
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::Cancelled,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn stale_generation(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::StaleGeneration,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn activation_write_deadline() -> Self {
        Self {
            message: "semantic-pack activation preparation expired before store transaction".into(),
            kind: StoreErrorKind::ActivationWriteDeadline,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn stale_resolution(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::StaleResolution,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn resource_bound(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::ResourceBound,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn corrupt(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::Corrupt,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn candidate_build_active() -> Self {
        Self {
            message:
                "a candidate build owns the analyzer store writer, so derived rows cannot be published"
                    .into(),
            kind: StoreErrorKind::CandidateBuildActive,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn rust_derivation_verify_mismatch(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::RustDerivationVerifyMismatch,
            missing_required_source_facts: false,
        }
    }

    #[doc(hidden)]
    pub fn unsupported_read_key(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: StoreErrorKind::UnsupportedReadKey,
            missing_required_source_facts: false,
        }
    }

    pub fn is_unsupported_read_key(&self) -> bool {
        self.kind == StoreErrorKind::UnsupportedReadKey
    }

    pub fn incompatible_epoch() -> Self {
        Self {
            message: "incompatible analyzer epochs; close live workspaces and reopen the store exclusively".into(),
            kind: StoreErrorKind::IncompatibleEpoch,
            missing_required_source_facts: false,
        }
    }

    pub fn is_incompatible_epoch(&self) -> bool {
        self.kind == StoreErrorKind::IncompatibleEpoch
    }

    pub fn is_busy(&self) -> bool {
        self.kind == StoreErrorKind::Busy
    }

    #[doc(hidden)]
    pub fn is_candidate_build_active(&self) -> bool {
        self.kind == StoreErrorKind::CandidateBuildActive
    }

    pub fn kind(&self) -> StoreErrorKind {
        self.kind
    }

    pub fn is_stale_generation(&self) -> bool {
        self.kind == StoreErrorKind::StaleGeneration
    }

    pub fn is_resource_bound(&self) -> bool {
        self.kind == StoreErrorKind::ResourceBound
    }

    pub fn is_corrupt(&self) -> bool {
        self.kind == StoreErrorKind::Corrupt
    }

    pub fn rust_placement_proof_stop(
        &self,
    ) -> Option<crate::analyzer::query_read_incomplete::ProviderProofStop> {
        use crate::analyzer::query_read_incomplete::ProviderProofStop;
        if self.kind != StoreErrorKind::StaleResolution {
            return None;
        }
        [
            ProviderProofStop::RustPlacementGap,
            ProviderProofStop::RustPlacementUnpublished,
            ProviderProofStop::RustAncestorAnchorPlacementUnavailable,
        ]
        .into_iter()
        .find(|stop| self.message == stop.as_str())
    }

    #[doc(hidden)]
    pub fn is_stale_resolution(&self) -> bool {
        self.kind == StoreErrorKind::StaleResolution
    }

    #[doc(hidden)]
    pub fn is_cancelled(&self) -> bool {
        self.kind == StoreErrorKind::Cancelled
    }

    #[doc(hidden)]
    pub fn is_sqlite_interrupted(&self) -> bool {
        self.kind == StoreErrorKind::SqliteInterrupted
    }

    #[doc(hidden)]
    pub fn context(self, context: impl fmt::Display) -> Self {
        Self {
            message: format!("{context}: {}", self.message),
            kind: self.kind,
            missing_required_source_facts: self.missing_required_source_facts,
        }
    }

    pub fn with_write_context(
        self,
        table: &str,
        statement: &str,
        bound_bytes: Option<usize>,
    ) -> Self {
        let size = match bound_bytes {
            Some(bytes) => bytes.to_string(),
            None => "unknown".to_owned(),
        };
        Self {
            message: format!(
                "{} [table: {table}, statement: {statement}, bound bytes: {size}]",
                self.message
            ),
            kind: self.kind,
            missing_required_source_facts: self.missing_required_source_facts,
        }
    }
}

impl StoreError {
    /// The error text, borrowed so a bounded renderer can escape it in place.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        Self::new(format!("analyzer store I/O error: {err}"))
    }
}

impl From<crate::cache_db::publication_lineage::PublicationLineageError> for StoreError {
    fn from(error: crate::cache_db::publication_lineage::PublicationLineageError) -> Self {
        use crate::cache_db::publication_lineage::PublicationLineageError;
        match error {
            PublicationLineageError::Unminted => Self {
                message: "store publication lineage is not minted".to_owned(),
                kind: StoreErrorKind::UnmintedPublication,
                missing_required_source_facts: false,
            },
            PublicationLineageError::Sqlite(error) => error.into(),
            error => Self::corrupt(error.to_string()),
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        if let rusqlite::Error::FromSqlConversionFailure(_, _, ref inner) = err
            && let Some(store_error) = inner.downcast_ref::<StoreError>()
        {
            return store_error.clone();
        }
        let code = err.sqlite_error_code();
        let message = if let Some(sqlite) = err.sqlite_error() {
            format!(
                "analyzer store SQLite error: {err} (code: {:?}, extended code: {})",
                sqlite.code, sqlite.extended_code
            )
        } else {
            format!("analyzer store SQLite error: {err}")
        };
        Self {
            message,
            kind: if code == Some(rusqlite::ErrorCode::OperationInterrupted) {
                StoreErrorKind::SqliteInterrupted
            } else if code == Some(rusqlite::ErrorCode::DatabaseBusy) {
                StoreErrorKind::Busy
            } else if matches!(
                code,
                Some(rusqlite::ErrorCode::ReadOnly | rusqlite::ErrorCode::DiskFull)
            ) {
                StoreErrorKind::NotWritable
            } else if code == Some(rusqlite::ErrorCode::TooBig) {
                StoreErrorKind::ValueTooLarge
            } else if matches!(
                err,
                rusqlite::Error::InvalidColumnType(..)
                    | rusqlite::Error::IntegralValueOutOfRange(..)
            ) || matches!(
                code,
                Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
            ) {
                StoreErrorKind::Corrupt
            } else {
                StoreErrorKind::Generic
            },
            missing_required_source_facts: false,
        }
    }
}

impl From<git2::Error> for StoreError {
    fn from(err: git2::Error) -> Self {
        Self::new(format!("analyzer store git error: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_test_macros::hardwon;

    use super::{StoreError, StoreErrorKind};

    #[test]
    #[hardwon("#16064: Rust placement stops must not turn into store failures")]
    fn rust_placement_stops_require_stale_resolution_and_exact_reason() {
        use crate::analyzer::query_read_incomplete::ProviderProofStop;
        for stop in [
            ProviderProofStop::RustPlacementGap,
            ProviderProofStop::RustPlacementUnpublished,
            ProviderProofStop::RustAncestorAnchorPlacementUnavailable,
        ] {
            assert_eq!(
                StoreError::stale_resolution(stop.as_str()).rust_placement_proof_stop(),
                Some(stop)
            );
            assert_eq!(
                StoreError::new(stop.as_str()).rust_placement_proof_stop(),
                None
            );
        }
        assert_eq!(
            StoreError::stale_resolution("unrelated_stale_resolution").rust_placement_proof_stop(),
            None
        );
    }

    #[hardwon("#14536: a too-big SQLite value lost its table, statement and size")]
    #[test]
    fn too_big_value_keeps_write_context() {
        let conn = rusqlite::Connection::open_in_memory().expect("in-memory connection");
        conn.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1000)
            .expect("lower length limit");
        conn.execute_batch("CREATE TABLE t(v TEXT)")
            .expect("create table");
        let big = "x".repeat(2000);
        let err = conn
            .execute("INSERT INTO t(v) VALUES (?1)", [&big])
            .expect_err("over-limit insert must fail");
        let error = StoreError::from(err).with_write_context("t", "insert_t", Some(2000));
        assert_eq!(error.kind(), StoreErrorKind::ValueTooLarge);
        let message = error.to_string();
        assert!(
            message.contains("table: t,")
                && message.contains("statement: insert_t,")
                && message.contains("bound bytes: 2000"),
            "message must keep table, statement and byte count: {message}"
        );
    }
}
