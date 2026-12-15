//! Storage-neutral blob and declaration projections.
use crate::{error::StoreError, file_state::FileState};
use brokk_bifrost_core::analyzer::model::{CodeUnitType, ImportInfo, PackageAnchor};
use brokk_bifrost_core::gitblob::{BlobKey, ParseVariant};
use git2::Oid;
use std::sync::Arc;
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ImportFacts {
    #[doc(hidden)]
    pub package_name: String,
    #[doc(hidden)]
    pub imports: Vec<ImportInfo>,
    #[doc(hidden)]
    pub contains_tests: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidateFlags {
    pub is_type_alias: bool,
    pub is_top_level: bool,
    pub in_declarations: bool,
    pub in_definition_lookup: bool,
    pub synthetic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct PathSymbolRow {
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub blob_oid: Oid,
    #[doc(hidden)]
    pub kind: CodeUnitType,
    #[doc(hidden)]
    pub package_name: String,
    #[doc(hidden)]
    pub short_name: String,
    #[doc(hidden)]
    pub exact_fqn: String,
    #[doc(hidden)]
    pub normalized_fqn: String,
    #[doc(hidden)]
    /// Whether this row only counts when its file has an import statement.
    /// A static property of the language's adapter
    /// (`path_synthetic_module_requires_imports`), stored per row so
    /// `live_path_symbol_names` can gate on a column instead of naming
    /// languages in SQL.
    pub requires_imports: bool,
}

/// The minimum persisted projection a `search_symbols` pattern batch needs to
/// decide whether a declaration matches: its short name plus the qualifier its
/// package prefix hydrates from. `lang_index` indexes the caller's storage
/// language-key slice so a row never allocates a language string.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct SearchCandidateNameRow {
    pub lang_index: usize,
    pub blob_oid: Oid,
    pub variant: ParseVariant,
    pub unit_key: i64,
    pub short_name: String,
    pub content_qualifier: String,
    pub rust_tail: Option<String>,
    pub rust_anchor: Option<PackageAnchor>,
}

/// A declaration identity that survived pattern matching and therefore earns
/// the full candidate projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct SearchCandidateKey {
    pub lang_index: usize,
    pub blob_oid: Oid,
    pub variant: ParseVariant,
    pub unit_key: i64,
}

/// One live blob a symbol-search candidate scan may read, together with the
/// request-scoped facts the literal prefilter needs about it.
///
/// The prefilter compares required literals against persisted name columns, but
/// a pattern is matched against a *hydrated* fully-qualified name whose package
/// prefix can come from the live path instead. These two fields carry that live
/// half of the name into SQL: `package_literals` says which of the request's
/// literals the blob's own path prefixes supply, and `prefilter_exempt` says the
/// blob's prefixes cannot be enumerated at all, so its declarations must survive
/// the prefilter unconditionally.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct ActiveSearchBlob {
    #[doc(hidden)]
    pub key: BlobKey,
    /// The required literals this blob's path-derived package prefixes contain,
    /// lowercased and joined with `\n`. A required literal is `[a-z0-9_]` only,
    /// so no literal can straddle the join.
    #[doc(hidden)]
    pub package_literals: String,
    #[doc(hidden)]
    pub prefilter_exempt: bool,
}

impl ActiveSearchBlob {
    /// A blob no literal prefilter will be applied against, for callers that
    /// pass no required literals.
    #[doc(hidden)]
    pub fn unfiltered(key: BlobKey) -> Self {
        Self {
            key,
            package_literals: String::new(),
            prefilter_exempt: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct PersistBatchStats {
    #[doc(hidden)]
    pub transactions: usize,
    #[doc(hidden)]
    pub failed_transaction_attempts: usize,
    #[doc(hidden)]
    pub committed_blobs: usize,
    #[doc(hidden)]
    pub failed_blobs: usize,
    #[doc(hidden)]
    pub committed_fragments: usize,
    #[doc(hidden)]
    pub failed_fragments: usize,
    #[doc(hidden)]
    pub logical_rows: usize,
    #[doc(hidden)]
    pub payload_bytes: usize,
    #[doc(hidden)]
    pub peak_batch_blobs: usize,
    #[doc(hidden)]
    pub peak_batch_fragments: usize,
    #[doc(hidden)]
    pub peak_batch_rows: usize,
    #[doc(hidden)]
    pub peak_batch_payload_bytes: usize,
    #[doc(hidden)]
    pub peak_in_flight_items: usize,
    #[doc(hidden)]
    pub peak_in_flight_payload_bytes: usize,
    #[doc(hidden)]
    pub configured_max_in_flight_items: usize,
}

impl PersistBatchStats {
    #[doc(hidden)]
    pub fn merge(&mut self, other: Self) {
        self.transactions = self.transactions.saturating_add(other.transactions);
        self.failed_transaction_attempts = self
            .failed_transaction_attempts
            .saturating_add(other.failed_transaction_attempts);
        self.committed_blobs = self.committed_blobs.saturating_add(other.committed_blobs);
        self.failed_blobs = self.failed_blobs.saturating_add(other.failed_blobs);
        self.committed_fragments = self
            .committed_fragments
            .saturating_add(other.committed_fragments);
        self.failed_fragments = self.failed_fragments.saturating_add(other.failed_fragments);
        self.logical_rows = self.logical_rows.saturating_add(other.logical_rows);
        self.payload_bytes = self.payload_bytes.saturating_add(other.payload_bytes);
        self.peak_batch_blobs = self.peak_batch_blobs.max(other.peak_batch_blobs);
        self.peak_batch_fragments = self.peak_batch_fragments.max(other.peak_batch_fragments);
        self.peak_batch_rows = self.peak_batch_rows.max(other.peak_batch_rows);
        self.peak_batch_payload_bytes = self
            .peak_batch_payload_bytes
            .max(other.peak_batch_payload_bytes);
        self.peak_in_flight_items = self.peak_in_flight_items.max(other.peak_in_flight_items);
        self.peak_in_flight_payload_bytes = self
            .peak_in_flight_payload_bytes
            .max(other.peak_in_flight_payload_bytes);
        self.configured_max_in_flight_items = self
            .configured_max_in_flight_items
            .max(other.configured_max_in_flight_items);
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub struct PersistPreparedOutcome<T> {
    #[doc(hidden)]
    pub prepared: T,
    #[doc(hidden)]
    pub error: Option<StoreError>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct PersistedMutationCost {
    #[doc(hidden)]
    pub logical_rows: usize,
    #[doc(hidden)]
    pub payload_bytes: usize,
}

/// The language-specific side-fact tables one language's parse can fill.
///
/// Every language persists units, children, ranges, signatures, signature
/// metadata, imports and type identifiers. The families here belong to some
/// languages only: a Rust parse never writes a supertype, a Ruby dispatch mode,
/// a Scala trait or export, a materialization record or a C++ template. The
/// adapter says which of them its parse can produce; publishing a parsed blob
/// asserts the parse stayed inside that set, and hydrating one reads only
/// those tables, so a Rust file's first touch no longer runs a statement per
/// other language's table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SideFactFamilies {
    pub supertypes: bool,
    pub ruby_method_dispatch_modes: bool,
    pub scala_traits: bool,
    pub scala_exports: bool,
    pub materialization_records: bool,
    pub cpp_class_templates: bool,
}

impl SideFactFamilies {
    pub const EVERY: Self = Self {
        supertypes: true,
        ruby_method_dispatch_modes: true,
        scala_traits: true,
        scala_exports: true,
        materialization_records: true,
        cpp_class_templates: true,
    };
    pub const NONE: Self = Self {
        supertypes: false,
        ruby_method_dispatch_modes: false,
        scala_traits: false,
        scala_exports: false,
        materialization_records: false,
        cpp_class_templates: false,
    };

    /// Whether a parse produced facts only in these families.
    #[doc(hidden)]
    pub fn admits(self, state: &FileState) -> bool {
        (self.supertypes
            || state.raw_supertypes.is_empty() && state.supertype_lookup_paths.is_empty())
            && (self.ruby_method_dispatch_modes || state.ruby_method_dispatch_modes.is_empty())
            && (self.scala_traits || state.scala_traits.is_empty())
            && (self.scala_exports || state.scala_exports.is_empty())
            && (self.materialization_records || state.materialization_records.is_empty())
            && (self.cpp_class_templates || state.cpp_template_metadata.is_empty())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileVersionDecision {
    pub decision_digest: [u8; 32],
    pub assignment_digest: [u8; 32],
}
/// Targets for grouping independent source publications into one transaction.
/// One indivisible OID group (including its language projections and replaced
/// rows) may exceed them and is published alone. These are not per-file
/// admission limits or a bound on preparation memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct PersistBatchTargets {
    #[doc(hidden)]
    pub max_blobs: usize,
    #[doc(hidden)]
    pub max_rows: usize,
    #[doc(hidden)]
    pub max_payload_bytes: usize,
}

impl PersistBatchTargets {
    // Issue #21033 writer-stage profile (building on #2326): with 32 KiB pages,
    // a 512 MiB writer page cache, and 2,000-page WAL auto-checkpointing,
    // 1,024-blob / 1.6 M-row / 128 MiB grouping targets substantially cut
    // cold-build write volume across initial build and backfill by coalescing
    // repeated secondary-index page rewrites. Keep these grouping targets
    // without rejecting a prepared source whose complete publication exceeds
    // them.
    #[doc(hidden)]
    pub const PRODUCTION: Self = Self {
        max_blobs: 1_024,
        max_rows: 1_600_000,
        max_payload_bytes: 128 * 1024 * 1024,
    };

    #[doc(hidden)]
    pub fn normalized(self) -> Self {
        Self {
            max_blobs: self.max_blobs.max(1),
            max_rows: self.max_rows.max(1),
            max_payload_bytes: self.max_payload_bytes.max(1),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct HierarchyStorageKey {
    #[doc(hidden)]
    pub blob: BlobKey,
    #[doc(hidden)]
    pub unit_key: i64,
}

#[doc(hidden)]
pub struct PersistedHierarchyFacts {
    #[doc(hidden)]
    pub imports: Arc<[ImportInfo]>,
    #[doc(hidden)]
    pub raw_supertypes: Arc<[String]>,
}
