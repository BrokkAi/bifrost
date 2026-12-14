//! A capped batch of provider-produced rows.
//!
//! Every bounded query in the analyzer answers with the rows it managed to
//! materialize plus enough bookkeeping for the caller to tell "there is nothing
//! there" apart from "I stopped looking": `inspected` counts source rows
//! examined, and `complete` is false whenever the provider hit its cap or
//! observed cancellation.
//!
//! It lives in core because it is the return vocabulary of the language-side
//! bounded lookups, not just of the store: a language crate that answers a
//! budgeted question has to name this type without naming
//! `brokk-bifrost-analysis`.

use std::path::{Path, PathBuf};

/// Deterministic source-admission refusal class, carried on
/// [`KnownNonIndexedReason::SourceAdmissionRefused`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceAdmissionRefusalCode {
    Binary,
    ProofRejected,
    StructuralLine,
    Budget,
}

/// Why a workspace path is deliberately not indexed, distinct from transient or
/// unknown incompleteness.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum KnownNonIndexedReason {
    SourceAdmissionRefused {
        blob_oid: git2::Oid,
        code: SourceAdmissionRefusalCode,
    },
    UnindexedFileType,
    /// Constructed only via [`KnownNonIndexedFile::classify_listing_omission`].
    ListingOmission(super::project::WorkspaceFileOmissionReason),
}

/// A workspace path whose absence from the indexed set is deterministic and
/// known. This type answers only the membership question; it carries no
/// conversion into analysis- or coverage-complete values.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct KnownNonIndexedFile {
    path: PathBuf,
    reason: KnownNonIndexedReason,
}

impl KnownNonIndexedFile {
    pub fn source_admission_refused(
        path: PathBuf,
        blob_oid: git2::Oid,
        code: SourceAdmissionRefusalCode,
    ) -> Self {
        Self {
            path,
            reason: KnownNonIndexedReason::SourceAdmissionRefused { blob_oid, code },
        }
    }

    pub fn unindexed_file_type(path: PathBuf) -> Self {
        Self {
            path,
            reason: KnownNonIndexedReason::UnindexedFileType,
        }
    }

    /// Classify a listing omission against the caller's source-hiding
    /// predicate. Refuses with [`QueryIncompleteReason::WorkspaceFileOmission`]
    /// whenever `hides_source` returns `true`, so a hiding omission can never
    /// be represented as a known non-indexed listing omission.
    pub fn classify_listing_omission(
        omission: super::project::WorkspaceFileOmission,
        hides_source: impl FnOnce(&super::project::WorkspaceFileOmission) -> bool,
    ) -> Result<Self, QueryIncompleteReason> {
        if hides_source(&omission) {
            Err(QueryIncompleteReason::WorkspaceFileOmission(omission))
        } else {
            Ok(Self {
                path: omission.path,
                reason: KnownNonIndexedReason::ListingOmission(omission.reason),
            })
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn reason(&self) -> &KnownNonIndexedReason {
        &self.reason
    }
}

/// Evidence that a provider could not enumerate its full input domain.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum QueryIncompleteReason {
    WorkspaceFileOmission(super::project::WorkspaceFileOmission),
    SourceAdmissionRefusal { path: std::path::PathBuf },
}

impl QueryIncompleteReason {
    pub fn unknown_inventory() -> Self {
        Self::WorkspaceFileOmission(super::project::WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: std::path::PathBuf::new(),
            reason: super::project::WorkspaceFileOmissionReason::Unknown,
            bounded: None,
        })
    }
}

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryBatch<T> {
    pub rows: Vec<T>,
    pub inspected: usize,
    pub complete: bool,
    /// Known non-indexed paths at the membership layer (for example
    /// deterministic source-admission refusals or non-hiding listing
    /// omissions). Distinct from `incomplete_reasons`; does not imply analysis
    /// or coverage completeness.
    pub known_non_indexed: Vec<KnownNonIndexedFile>,
    /// Known causes, when available; capped batches may have no detailed cause.
    pub incomplete_reasons: Vec<QueryIncompleteReason>,
}

impl<T> QueryBatch<T> {
    pub fn complete(rows: Vec<T>, inspected: usize) -> Self {
        Self {
            rows,
            inspected,
            complete: true,
            known_non_indexed: Vec::new(),
            incomplete_reasons: Vec::new(),
        }
    }

    pub fn complete_with_known_non_indexed(
        rows: Vec<T>,
        inspected: usize,
        known_non_indexed: Vec<KnownNonIndexedFile>,
    ) -> Self {
        Self {
            rows,
            inspected,
            complete: true,
            known_non_indexed,
            incomplete_reasons: Vec::new(),
        }
    }

    pub fn incomplete(rows: Vec<T>, inspected: usize) -> Self {
        Self {
            rows,
            inspected,
            complete: false,
            known_non_indexed: Vec::new(),
            incomplete_reasons: Vec::new(),
        }
    }

    /// Unlike a capped query, an incomplete indexed inventory names its cause.
    pub fn incomplete_inventory(
        rows: Vec<T>,
        inspected: usize,
        incomplete_reasons: Vec<QueryIncompleteReason>,
    ) -> Self {
        Self::incomplete_with_reasons(rows, inspected, Vec::new(), incomplete_reasons)
    }

    /// Unlike a capped query, an incomplete indexed inventory names its cause,
    /// while still preserving any known non-indexed membership entries.
    pub fn incomplete_with_reasons(
        rows: Vec<T>,
        inspected: usize,
        known_non_indexed: Vec<KnownNonIndexedFile>,
        incomplete_reasons: Vec<QueryIncompleteReason>,
    ) -> Self {
        assert!(
            !incomplete_reasons.is_empty(),
            "an incomplete indexed inventory must name its cause"
        );
        Self {
            rows,
            inspected,
            complete: false,
            known_non_indexed,
            incomplete_reasons,
        }
    }

    pub fn merge(mut self, other: Self) -> Self {
        self.rows.extend(other.rows);
        self.inspected = self.inspected.saturating_add(other.inspected);
        self.complete &= other.complete;
        self.known_non_indexed.extend(other.known_non_indexed);
        self.incomplete_reasons.extend(other.incomplete_reasons);
        self
    }
}

/// A provider-owned row batch whose work was capped before materialization.
///
/// `inspected` counts source rows examined, which can differ from `rows.len()`
/// after liveness filtering or one persisted blob expanding to multiple live
/// workspace paths. `complete` is false whenever the provider stopped at its
/// supplied cap or observed cancellation, so bounded callers never mistake a
/// partial batch for an authoritative miss.
pub type LimitedQueryRows<T> = QueryBatch<T>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::project::{WorkspaceFileOmission, WorkspaceFileOmissionReason};

    #[test]
    fn classify_listing_omission_rejects_hiding_omissions_and_accepts_non_hiding() {
        let hiding = WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from("pkg/Hidden.java"),
            reason: WorkspaceFileOmissionReason::Symlink,
            bounded: None,
        };
        let rejected = KnownNonIndexedFile::classify_listing_omission(hiding.clone(), |_| true);
        assert_eq!(
            rejected,
            Err(QueryIncompleteReason::WorkspaceFileOmission(hiding))
        );

        let non_hiding = WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from("docs/notes.txt"),
            reason: WorkspaceFileOmissionReason::Symlink,
            bounded: None,
        };
        let accepted = KnownNonIndexedFile::classify_listing_omission(non_hiding, |_| false)
            .expect("non-hiding omission is known non-indexed");
        assert_eq!(accepted.path(), Path::new("docs/notes.txt"));
        assert_eq!(
            accepted.reason(),
            &KnownNonIndexedReason::ListingOmission(WorkspaceFileOmissionReason::Symlink)
        );
    }

    #[test]
    fn query_batch_merge_preserves_complete_with_known_non_indexed_and_propagates_incomplete() {
        let refused = KnownNonIndexedFile::source_admission_refused(
            PathBuf::from("fixtures/refused.py"),
            git2::Oid::zero(),
            SourceAdmissionRefusalCode::StructuralLine,
        );
        let left = QueryBatch::complete_with_known_non_indexed(
            vec!["src/lib.rs"],
            1,
            vec![refused.clone()],
        );
        let right = QueryBatch::complete(vec!["src/other.rs"], 1);
        let merged = left.merge(right);
        assert!(merged.complete);
        assert_eq!(merged.rows, vec!["src/lib.rs", "src/other.rs"]);
        assert_eq!(merged.known_non_indexed, vec![refused.clone()]);
        assert!(merged.incomplete_reasons.is_empty());

        let omission = WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from("foo.js"),
            reason: WorkspaceFileOmissionReason::Symlink,
            bounded: None,
        };
        let incomplete = QueryBatch::incomplete_with_reasons(
            vec!["src/bad.py"],
            1,
            Vec::new(),
            vec![QueryIncompleteReason::WorkspaceFileOmission(
                omission.clone(),
            )],
        );
        let poisoned = merged.merge(incomplete);
        assert!(!poisoned.complete);
        assert_eq!(poisoned.known_non_indexed, vec![refused]);
        assert_eq!(
            poisoned.incomplete_reasons,
            vec![QueryIncompleteReason::WorkspaceFileOmission(omission)]
        );
    }
}
