//! The capability surface a language analyzer exposes to structural search,
//! plus the content-keyed facts cache behind it.
//!
//! Follows the `import_analysis_provider()` idiom: `IAnalyzer` has a default
//! `structural_fact_providers()` returning nothing; each language analyzer
//! whose adapter supplies a [`super::spec::StructuralSpec`] exposes its inner
//! `TreeSitterAnalyzer` as a provider, and `MultiAnalyzer` concatenates its
//! delegates'. Each provider covers exactly one language.

use super::edges::EdgeAxis;
use super::extract::{LimitedFileFacts, extract_file_facts, extract_file_facts_limited};
use super::facts::FileFacts;
use super::kinds::{NormalizedKind, Role};
use super::materialization::MaterializationAxis;
use super::occurrences::OccurrenceRole;
use super::resolution::EnvironmentAxis;
use super::routes::{IdentityAxis, RouteHopKind};
use super::spec::StructuralSpec;
use crate::analyzer::content_identity::WorkspaceContentIdentity;
use crate::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::tree_sitter_analyzer::{
    LanguageAdapter, PreparedSourceFailure, PreparedSyntaxLimitedOutcome, PreparedSyntaxTree,
    StructuralSnapshotKey, SyntaxPreparationStop, TreeSitterAnalyzer, TreeSitterAnalyzerCore,
};
use crate::analyzer::{CodeUnit, Language, Project, ProjectFile, Range};
use crate::analyzer::{IAnalyzer, QueryScope};
use crate::cancellation::CancellationToken;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable;
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_core::path_utils::rel_path_string;
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, BudgetRegion, RetentionBudget, SharedAllocation,
};
use brokk_bifrost_store_api::error::StoreError;
use brokk_bifrost_store_api::snapshot::GenerationId;
use rayon::prelude::*;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::hash::Hasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, ThreadId};
use std::time::Duration;

/// Opaque snapshot-local acceleration capability for built-in structural
/// providers. This type is public only so external implementations of
/// [`StructuralFactProvider`] can name the defaulted method's return type;
/// concrete cache representation and lifecycle remain crate-private.
#[doc(hidden)]
pub struct StructuralFactSnapshotCache {
    inner: super::index::SnapshotStructuralIndexCache,
}

impl StructuralFactSnapshotCache {
    pub(crate) fn new(
        memo_budget_bytes: u64,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        Self {
            inner: super::index::SnapshotStructuralIndexCache::new_with_budget(
                memo_budget_bytes,
                budget,
            ),
        }
    }

    pub fn inner(&self) -> &super::index::SnapshotStructuralIndexCache {
        &self.inner
    }
}

/// One provider's recovered-file inventory, read from the store's canonical
/// structural publications rather than from the whole-snapshot posting index
/// (#15246). The answer is request-local: it is never cached across requests.
#[derive(Debug)]
pub enum StructuralRecoveredInventoryOutcome {
    /// The complete recovered set, bound to the provider's content identity.
    /// `digest` is the same content the snapshot posting index's recovered
    /// inventory reports: each recovered path with that file's full selection
    /// digest, in provider file order. `charge` accounts the retained paths
    /// to the request budget.
    Complete(StructuralRecoveredInventory),
    /// Live mounts without a current, complete structural publication at the
    /// current producer version. Always a fail-closed answer: these files may
    /// carry recovery the store cannot see.
    MissingPublications(Vec<ProjectFile>),
    /// An overlay exists, so persisted blobs cannot speak for live content.
    Overlays,
    /// The provider's content identity moved during the read.
    Stale,
    Cancelled,
    BudgetExceeded,
    /// Capability or store failure, with a static reason.
    Unavailable(&'static str),
}

/// Aggregate hydration allowance for one recovered inventory acquisition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StructuralRecoveredInventoryLimits {
    pub max_source_bytes: usize,
    pub max_fact_nodes: usize,
}

impl Default for StructuralRecoveredInventoryLimits {
    fn default() -> Self {
        Self {
            max_source_bytes: 128 * 1024 * 1024,
            max_fact_nodes: 2_000_000,
        }
    }
}

/// Owns the inventory and its retention charge for the same lifetime.
#[derive(Debug)]
pub struct StructuralRecoveredInventory {
    pub identity: WorkspaceContentIdentity,
    pub digest: StableDigest,
    pub paths: Vec<ProjectFile>,
    #[allow(dead_code)]
    charge: AllocationCharge,
}

impl StructuralRecoveredInventoryOutcome {
    /// The recovered paths of a complete answer, nothing otherwise.
    pub fn paths(&self) -> Option<&[ProjectFile]> {
        match self {
            Self::Complete(inventory) => Some(&inventory.paths),
            _ => None,
        }
    }
}

/// What one provider's posting index would cover, measured before any fact is
/// acquired.
///
/// The posting index is roughly proportional to the source it indexes, so this
/// census is what lets the cache predict a build's retained size and its share
/// of the shared memo budget before spending the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructuralIndexCensus {
    /// Files this provider would index.
    pub files: u64,
    /// Their total source bytes.
    pub source_bytes: u64,
    /// Source bytes of every analyzable file in the workspace, across every
    /// analyzer language. A provider's share of this total is its share of the
    /// memo budget the providers apportion between them, so the apportioned
    /// parts sum to one budget however many providers there are.
    pub workspace_source_bytes: u64,
}

/// One file's pinned length when known, otherwise its physical length as the
/// project's own hook reports it, or zero when neither can be measured.
/// Tree-backed projects have no physical census and are handled separately.
fn source_bytes(project: &dyn Project, file: &ProjectFile, pinned_size: Option<u64>) -> u64 {
    pinned_size.unwrap_or_else(|| {
        project
            .open_disk_file(file)
            .and_then(|opened| opened.metadata())
            .map(|metadata| metadata.len())
            .unwrap_or(0)
    })
}

/// A point read distinguishes an unpublished source from an acquisition
/// failure; neither can certify an empty census.
pub enum StructuralUnreadItemPoint {
    Regions(Vec<crate::analyzer::Range>),
    Unpublished,
    Unavailable,
}

pub trait StructuralFactProvider: Send + Sync {
    fn structural_language(&self) -> Language;

    fn structural_recorded_argument_modes(
        &self,
    ) -> &'static [brokk_bifrost_core::analyzer::structural::facts::ArgumentMode] {
        &[]
    }

    /// Every analyzed file of this provider's language, unsorted; callers
    /// order for determinism.
    fn structural_files(&self) -> Vec<ProjectFile>;

    /// Whether this provider claimed a file whose extension is unregistered.
    /// Selected seeds use this in addition to extension-based routing.
    fn structural_claims_file(&self, _file: &ProjectFile) -> bool {
        false
    }

    /// Measure `files` without hydrating any source or acquiring any fact.
    ///
    /// `None` means this provider cannot answer, which leaves the build
    /// governed by its own construction limits exactly as before. Third-party
    /// providers keep that default; a provider that answers lets the index
    /// cache reject a build it could never retain before paying for it.
    fn structural_index_census(&self, _files: &[ProjectFile]) -> Option<StructuralIndexCensus> {
        None
    }

    /// Source for an analyzed file. Store-backed analyzers may hydrate this on
    /// demand instead of retaining every file's source in aggregate state.
    fn structural_source(&self, file: &ProjectFile) -> Option<String>;

    /// Capture one source snapshot without hydrating more than
    /// `max_source_bytes`. The default is deliberately unavailable so an
    /// external provider cannot accidentally satisfy a bounded request by
    /// calling the unbounded [`Self::structural_source`] method.
    fn structural_source_limited(
        &self,
        _file: &ProjectFile,
        _max_source_bytes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> StructuralSourceLimitedOutcome {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            StructuralSourceLimitedOutcome::Cancelled
        } else {
            StructuralSourceLimitedOutcome::Unavailable
        }
    }

    /// Prepare syntax from the already-admitted source snapshot with
    /// cooperative parse cancellation. The default is unavailable so bounded
    /// receiver analysis cannot silently fall back to an uncancellable parse
    /// through a third-party provider.
    fn structural_syntax_limited(
        &self,
        _file: &ProjectFile,
        _max_source_bytes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> StructuralSyntaxLimitedOutcome {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            StructuralSyntaxLimitedOutcome::Cancelled
        } else {
            StructuralSyntaxLimitedOutcome::Unavailable
        }
    }

    /// Normalized facts for one file, served from the facts cache and
    /// extracted from the in-memory source on miss. `None` when the file is
    /// not held by this analyzer, is empty, or the adapter has no structural
    /// spec.
    fn structural_facts(&self, file: &ProjectFile) -> Option<Arc<FileFacts>>;

    /// Canonical item regions whose emission and structural coverage have not
    /// both been proven. None means acquisition failed, never an empty census.
    fn structural_unread_item_regions(
        &self,
        _file: &ProjectFile,
    ) -> Option<Vec<crate::analyzer::Range>> {
        Some(Vec::new())
    }

    /// Point-read the census for an admitted source without materializing its
    /// structural facts. A missing publication is unavailable, not empty.
    fn structural_unread_item_regions_point(
        &self,
        file: &ProjectFile,
        _source: &str,
    ) -> StructuralUnreadItemPoint {
        self.structural_unread_item_regions(file).map_or(
            StructuralUnreadItemPoint::Unavailable,
            StructuralUnreadItemPoint::Regions,
        )
    }

    /// Normalized facts plus the exact analyzer-generation cache outcome when
    /// the provider can report it. Third-party providers may retain the
    /// default `Unknown` outcome while still supplying facts normally.
    fn structural_facts_with_outcome(
        &self,
        file: &ProjectFile,
    ) -> (Option<Arc<FileFacts>>, StructuralFactsCacheOutcome) {
        (
            self.structural_facts(file),
            StructuralFactsCacheOutcome::Unknown,
        )
    }

    /// The least-path file of this provider's language that could hold a
    /// declaration `query` selects although the rows lost it to error recovery
    /// (#21856). `anchor` restricts the answer to one file. A provider that
    /// cannot answer says so, and the caller reports nothing it cannot name.
    fn malformed_name_witness(
        &self,
        _query: &crate::analyzer::name_coverage::MalformedNameQuery<'_>,
        _anchor: Option<&ProjectFile>,
        _cancellation: &CancellationToken,
    ) -> crate::analyzer::name_coverage::MalformedNameOutcome {
        crate::analyzer::name_coverage::MalformedNameOutcome::Unavailable
    }

    /// Enclose several ranges in one file using a provider-owned index when
    /// available. `None` means that the provider does not implement the batch
    /// capability, so callers must preserve the single-range fallback.
    ///
    /// The returned vector has one entry for every input range, in the same
    /// order. A `None` entry is a valid negative answer, not an unavailable
    /// capability.
    fn structural_enclosing_code_units(
        &self,
        _file: &ProjectFile,
        _ranges: &[Range],
    ) -> Option<Vec<Option<CodeUnit>>> {
        None
    }

    /// Materialize one complete facts snapshot without crossing
    /// `max_fact_nodes` total normalized nodes and semantic role edges, and
    /// stop cooperatively when `cancellation` fires.
    ///
    /// The exact source is supplied by the request so the source-byte
    /// admission and the normalized facts remain generation-coherent. The
    /// default is deliberately unavailable: third-party providers must opt
    /// into a genuinely bounded implementation rather than wrapping an
    /// unbounded [`Self::structural_facts`] call.
    fn structural_facts_limited(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _max_fact_nodes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> StructuralFactsLimitedOutcome {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            StructuralFactsLimitedOutcome::Cancelled
        } else {
            StructuralFactsLimitedOutcome::Unavailable
        }
    }

    /// How many extraction (parse + normalize) runs this provider has
    /// performed — i.e. facts-cache misses. Lets planner tests assert that
    /// pruning skipped a file and that repeated queries hit the cache.
    fn structural_extraction_count(&self) -> u64;

    /// How many facts-cache misses were satisfied by persisted relational rows
    /// rather than a tree-sitter parse and normalization pass.
    fn structural_hydration_count(&self) -> u64;

    fn structural_supports_kind(&self, kind: NormalizedKind) -> bool;

    /// Conservative default for providers without an adapter census.
    fn structural_emitted_kinds(&self) -> Vec<NormalizedKind> {
        brokk_bifrost_core::analyzer::structural::kinds::ALL_KINDS.to_vec()
    }

    fn structural_kind_role_capabilities(&self) -> Option<&'static KindRoleCapabilityTable> {
        None
    }

    fn structural_supports_declaration_modifiers(&self, _kind: NormalizedKind) -> bool {
        false
    }

    fn structural_supports_declaration_type_kind(&self, _kind: NormalizedKind) -> bool {
        false
    }

    fn structural_supports_role(&self, role: Role) -> bool;

    fn structural_supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
        &[]
    }

    fn structural_supported_kind_operator_values(
        &self,
    ) -> &'static [(NormalizedKind, &'static str)] {
        &[]
    }

    /// Roles whose absence this provider's facts prove; see
    /// `StructuralSpec::certified_roles`.
    fn structural_certified_roles(&self) -> &'static [Role] {
        &[]
    }

    /// The spec that classifies this provider's literal spellings; see
    /// `StructuralSpec::string_literal_has_no_str_value`. External providers
    /// have none, so their value-less literals stay incomplete.
    fn structural_literal_classifier(&self) -> Option<&'static dyn StructuralSpec> {
        None
    }

    /// Whether exact normalized boolean-literal values are available. The
    /// default is unsupported for external providers so exact-value queries
    /// become incomplete instead of silently empty.
    fn structural_supports_boolean_literal_value(&self) -> bool {
        false
    }

    /// Whether AST-backed callable asyncness is available. External providers
    /// default to unsupported so missing facts are diagnosed.
    fn structural_supports_unsafe_context(&self) -> bool {
        false
    }

    fn structural_supports_async_callable_value(&self) -> bool {
        false
    }

    /// Whether decoded values of normalized string literals are available.
    /// The default is unsupported for external providers so exact-value
    /// queries become incomplete instead of silently empty.
    fn structural_supports_string_literal_value(&self) -> bool {
        false
    }

    /// Whether exact direct tuple/list assignment-shape facts are available.
    fn structural_supports_assignment_shape(&self) -> bool {
        false
    }

    /// Whether exact canonical values for integer literals are available.
    fn structural_supports_integer_literal_value(&self) -> bool {
        false
    }

    /// Whether the adapter can compare Python dictionary keys by decoded
    /// literal value and report unsupported forms as incomplete.
    fn structural_supports_duplicate_dictionary_keys(&self) -> bool {
        false
    }

    /// Whether the adapter classifies `role` during fact extraction. Total by
    /// construction: an adapter that declares nothing supports nothing.
    fn structural_supports_occurrence_role(&self, role: OccurrenceRole) -> bool;

    /// Whether the adapter answers `axis` of a file's lexical environment.
    /// Total by construction, exactly like the occurrence-role table above.
    fn structural_supports_environment_axis(&self, axis: EnvironmentAxis) -> bool;

    /// Whether the adapter answers `axis` of a file's declaration
    /// materialization. Total by construction, exactly like the two tables
    /// above.
    fn structural_supports_materialization_axis(&self, axis: MaterializationAxis) -> bool;
    /// Whether the adapter answers `axis` of the reference-edge domain.
    /// Total by construction, exactly like the two tables above.
    fn structural_supports_edge_axis(&self, axis: EdgeAxis) -> bool;
    /// Whether the adapter answers `axis` of the identity/route surface.
    fn structural_supports_identity_axis(&self, axis: IdentityAxis) -> bool;

    /// Whether the adapter supplies route edges for the `relation` kind of
    /// indirection. Total by construction.
    fn structural_supports_route_relation(&self, relation: RouteHopKind) -> bool;

    /// The content identity of this provider's analyzed file set (#2449).
    ///
    /// The posting index is keyed by it, so a provider that cannot answer gets
    /// no index reuse at all rather than reuse it cannot prove. That is the
    /// default for a third-party provider, which previously reported a
    /// constant zero generation and could therefore serve postings built from
    /// content it had since replaced.
    fn structural_content_identity(&self) -> Option<WorkspaceContentIdentity> {
        None
    }

    /// Selection authority excluding file content. Inventories bind their
    /// selected file facts separately so an unrelated edit does not move it.
    fn structural_selection_authority(
        &self,
    ) -> Option<crate::analyzer::semantic::ids::StableDigest> {
        None
    }

    /// Whether selected sources are indexed or carry explained refusals.
    fn structural_inventory_complete(&self) -> bool {
        false
    }

    /// Observe strict selected-file seed-domain coverage for `selected_files`
    /// at this provider's authority, returning any typed incompleteness gaps
    /// for refused or unindexed-overlay files in the selection.
    fn structural_selected_seed_domain_proof(
        &self,
        _selected_files: &[ProjectFile],
    ) -> StructuralSeedDomainProof {
        StructuralSeedDomainProof::default()
    }

    /// The selected file input used by a narrowed posting-index read, even
    /// when a negative posting answer avoids hydrating that file's facts.
    /// A provider unable to name it makes that consumer refuse reuse.
    fn structural_file_read_key(&self, _file: &ProjectFile) -> Option<crate::analyzer::ReadKey> {
        None
    }

    /// Snapshot-owned immutable posting cache. Third-party providers may keep
    /// the default and use scan-only execution.
    fn snapshot_structural_index_cache(&self) -> Option<&StructuralFactSnapshotCache> {
        None
    }

    /// The complete set of this provider's files whose parse needed error
    /// recovery, read from the store's canonical structural publications
    /// (#15246), with the same domain and digest content as the snapshot
    /// posting index's recovered inventory: every analyzed file of this
    /// provider, a file whose blob is mounted at two paths reported at both.
    ///
    /// The answer is bound to [`Self::structural_content_identity`] and fails
    /// closed on the store path when any overlay exists (persisted blobs only)
    /// or when a live mount lacks a current, complete structural publication.
    /// The default is unavailable: third-party providers refuse, exactly as
    /// an absent posting index refuses.
    fn structural_recovered_inventory(
        &self,
        _ready_index: Option<&super::index::SnapshotStructuralIndex>,
        _limits: StructuralRecoveredInventoryLimits,
        _cancellation: &CancellationToken,
    ) -> StructuralRecoveredInventoryOutcome {
        StructuralRecoveredInventoryOutcome::Unavailable(
            "structural provider publishes no recovered inventory",
        )
    }
}

/// Acquire the provider's recovered inventory and record the read for the
/// active ledger (#15246). On a complete answer, including an empty one, this
/// records the `StructuralRecoveredInventory` lookup and one read key per
/// recovered file, so a cached unit notices recovery appearing in a file it
/// never scanned; on any failure it records an unattributed read, so nothing
/// reuses an answer that could not be attested. Replay calls
/// [`StructuralFactProvider::structural_recovered_inventory`] directly and
/// records nothing.
pub fn recorded_structural_recovered_inventory(
    analyzer: &dyn IAnalyzer,
    provider: &dyn StructuralFactProvider,
    ready_index: Option<&super::index::SnapshotStructuralIndex>,
    limits: StructuralRecoveredInventoryLimits,
    cancellation: &CancellationToken,
) -> StructuralRecoveredInventoryOutcome {
    let outcome = provider.structural_recovered_inventory(ready_index, limits, cancellation);
    record_structural_recovered_inventory(analyzer, provider, &outcome);
    outcome
}

/// Record an acquired answer, including a request-local shared answer.
pub fn record_structural_recovered_inventory(
    analyzer: &dyn IAnalyzer,
    provider: &dyn StructuralFactProvider,
    outcome: &StructuralRecoveredInventoryOutcome,
) {
    if !crate::analyzer::read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
        return;
    }
    let StructuralRecoveredInventoryOutcome::Complete(inventory) = outcome else {
        analyzer.record_unattributed_read();
        return;
    };
    let keys = {
        let _attribution = crate::analyzer::ReadAttribution::for_receipt_verification().install();
        crate::analyzer::without_project_reads(|| {
            let authority = provider
                .structural_selection_authority()
                .filter(|_| provider.structural_inventory_complete())?;
            let mut keys = vec![ReadKey::lookup(
                LookupKind::StructuralRecoveredInventory,
                LookupQuestion::StructuralRecovered {
                    language: provider.structural_language(),
                    authority,
                },
                inventory.digest,
            )];
            for file in &inventory.paths {
                keys.push(provider.structural_file_read_key(file)?);
            }
            Some(keys)
        })
    };
    let Some(keys) = keys else {
        analyzer.record_unattributed_read();
        return;
    };
    for key in keys {
        analyzer.record_read(key);
    }
}

/// Strict selected-file seed-domain observation for one provider invocation,
/// shared by posting-index and scan execution.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StructuralSeedDomainProof {
    /// Typed incompleteness gaps covering refused files in the requested
    /// selected seed domain.
    pub gaps: Vec<crate::analyzer::QueryReadIncomplete>,
    /// Selected files whose absence is already accounted for by a gap in
    /// `gaps` (such as a recorded source-admission refusal) and that have no
    /// indexed structural facts to scan.
    pub excluded_selected_files: Vec<ProjectFile>,
    /// Whether the selected domain contains an unindexed overlay whose live
    /// buffer must be scanned rather than answered from a warmed posting index.
    pub requires_scan: bool,
}

/// Where one structural-facts lookup was satisfied. This distinguishes the
/// analyzer-generation cache from request-local CodeQuery caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuralFactsCacheOutcome {
    MemoryHit,
    PersistedHydration,
    Extracted,
    Unavailable,
    Unknown,
}

/// Result of bounded syntax preparation for receiver analysis.
#[doc(hidden)]
#[derive(Debug)]
pub enum StructuralSyntaxLimitedOutcome {
    Available(StructuralPreparedSyntax),
    Exceeded { minimum_source_bytes: usize },
    Stopped(SyntaxPreparationStop),
    Cancelled,
    Unavailable,
}

impl StructuralSyntaxLimitedOutcome {
    pub fn stop_cause(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause> {
        match self {
            Self::Stopped(stop) => Some(stop.cause()),
            _ => None,
        }
    }

    pub fn stop_reason(&self) -> Option<&'static str> {
        match self {
            Self::Stopped(cause) => Some(cause.reason()),
            _ => None,
        }
    }
}

/// By shape, like the prepared-syntax outcome it projects: an exceeded
/// source limit, preparation stop, and cancellation depend on execution state.
impl crate::analyzer::reuse_verdict::CarriesReuseVerdict for StructuralSyntaxLimitedOutcome {
    fn reuse_verdict(&self) -> crate::analyzer::reuse_verdict::ReuseVerdict {
        use crate::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        match self {
            Self::Exceeded { .. } | Self::Stopped(_) | Self::Cancelled => {
                ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
            }
            Self::Available(_) | Self::Unavailable => ReuseVerdict::Content,
        }
    }
}

/// Opaque prepared syntax returned by a structural provider. Its concrete
/// tree and declaration state remain internal to the analyzer.
#[doc(hidden)]
#[derive(Debug)]
pub struct StructuralPreparedSyntax {
    inner: Arc<PreparedSyntaxTree>,
}

impl StructuralPreparedSyntax {
    /// Exact prepared tree retained by this bounded syntax acquisition.
    pub fn prepared(&self) -> &PreparedSyntaxTree {
        &self.inner
    }

    /// Share this exact source snapshot with a semantic derivation without
    /// parsing or cloning its tree again.
    pub fn clone_prepared(&self) -> Arc<PreparedSyntaxTree> {
        Arc::clone(&self.inner)
    }

    #[doc(hidden)]
    pub fn into_inner(self) -> Arc<PreparedSyntaxTree> {
        self.inner
    }
}

#[derive(Debug)]
pub enum StructuralFactsLimitedOutcome {
    Available {
        facts: Arc<FileFacts>,
        cache_outcome: StructuralFactsCacheOutcome,
    },
    Exceeded {
        minimum_fact_nodes: usize,
    },
    Cancelled,
    Unavailable,
}

#[derive(Debug)]
pub enum StructuralSourceLimitedOutcome {
    Available(brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot),
    Exceeded { minimum_source_bytes: usize },
    Cancelled,
    Unavailable,
}

/// By shape: an exceeded source limit and a cancellation stopped for this
/// run's execution state.
impl crate::analyzer::reuse_verdict::CarriesReuseVerdict for StructuralSourceLimitedOutcome {
    fn reuse_verdict(&self) -> crate::analyzer::reuse_verdict::ReuseVerdict {
        use crate::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        match self {
            Self::Exceeded { .. } | Self::Cancelled => {
                ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
            }
            Self::Available(_) | Self::Unavailable => ReuseVerdict::Content,
        }
    }
}

/// Byte-budgeted facts cache keyed by the content its entries describe.
///
/// The key is the [`StructuralSnapshotKey`] the store persists the same facts
/// under: the blob oid of the source, the storage language key that fixes the
/// grammar, and that language's epoch generation. Keying by content rather
/// than by path is what lets a caller consult this cache *before* it fetches
/// the file's source (#3065). The workspace already knows a file's reusable
/// content identity, so a hit is one map lookup, where a path key made every
/// call -- hit or miss -- pay the source read the entry was then validated
/// against by hashing and comparing those same bytes twice more.
///
/// An entry is therefore exact by construction and nothing validates it. An
/// entry nothing asks for again -- an edited file's previous content, a
/// rotated epoch -- is retired by the byte budget rather than by a generation
/// rotation, which is the rule `SnapshotStructuralIndexCache` adopted in
/// #2449: a key that is still exact keeps answering across an `update()`.
///
/// The entries and the budget are shared by every language delegate of one
/// workspace (see `AnalyzerStoreContext::structural_facts`); the counters are
/// each delegate's own, so a provider still reports the work it did.
/// Follows the moka weigher idiom of the per-language memo caches
/// (`src/analyzer/java/cache.rs`).
pub struct StructuralFactsCache {
    cache: BudgetRegion<StructuralSnapshotKey, SharedAllocation<FileFacts>>,
    budget: RetentionBudget,
    live: Arc<Mutex<LiveFacts>>,
    extractions: AtomicU64,
    hydrations: AtomicU64,
}

// In-flight queries can keep facts alive after the byte-capped cache evicts
// them. Share those allocations instead of hydrating another copy per query.
// Last-drop registrations release weak entries with their live holders: the
// heap-residency rule forbids dead entries outliving the queries holding them.
#[derive(Debug, Default)]
struct LiveFacts {
    entries: HashMap<StructuralSnapshotKey, Weak<FileFacts>>,
    building: HashMap<StructuralSnapshotKey, Arc<BuildSlot>>,
}

#[derive(Debug)]
struct BuildSlot {
    leader: ThreadId,
    done: Mutex<bool>,
    completed: Condvar,
}

// Dropping registered facts takes the live lock. Never drop a registered
// Arc<FileFacts> or insert into moka (which can evict facts) under that lock.
#[derive(Debug)]
pub(crate) struct LiveRegistration {
    registry: Weak<Mutex<LiveFacts>>,
    key: StructuralSnapshotKey,
}

impl Drop for LiveRegistration {
    fn drop(&mut self) {
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        // A panic here during unwinding would abort the process; removing a
        // dead entry is safe whatever left the lock poisoned.
        let mut live = registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if live
            .entries
            .get(&self.key)
            .is_some_and(|facts| facts.strong_count() == 0)
        {
            live.entries.remove(&self.key);
        }
        if live.entries.capacity() > 64 && live.entries.len() * 4 < live.entries.capacity() {
            live.entries.shrink_to_fit();
        }
    }
}

thread_local! {
    // Build slots this thread currently leads. A leader must never wait for
    // another key's build: two leaders waiting on each other's keys would
    // deadlock. Building one file's facts never requests another file's
    // facts, so this holds by construction; the wait path asserts it.
    static HELD_BUILD_SLOTS: Cell<usize> = const { Cell::new(0) };
}

/// The cheap identity of one in-memory source string, which the analyzer's
/// blob-oid memo (`TreeSitterAnalyzer::content_oid_of`) recognizes repeat bytes by.
pub(crate) fn hash_source(source: &str) -> u64 {
    let mut hasher = rustc_hash::FxHasher::default();
    hasher.write(source.as_bytes());
    hasher.finish()
}

impl StructuralFactsCache {
    pub(crate) fn new(budget: &RetentionBudget) -> Self {
        Self {
            cache: budget.region("analysis.structural_facts", None),
            budget: budget.clone(),
            live: Arc::new(Mutex::new(LiveFacts::default())),
            extractions: AtomicU64::new(0),
            hydrations: AtomicU64::new(0),
        }
    }

    /// Another view of the same entries under the same budget, counting its
    /// own work. This is how the language delegates of one workspace share one
    /// pool: a moka cache clone shares the store it was cloned from.
    pub(crate) fn sharing_entries(&self) -> Self {
        Self {
            cache: self.cache.clone(),
            budget: self.budget.clone(),
            live: Arc::clone(&self.live),
            extractions: AtomicU64::new(0),
            hydrations: AtomicU64::new(0),
        }
    }

    /// Hydrate this content's facts from the store, or extract them, and
    /// memoize the result.
    ///
    /// The caller has already asked [`Self::get`] for this key and been told
    /// no. Asking again here would cost more than the lookup: a cache read is
    /// also a vote in moka's admission policy, and voting twice for content
    /// this pass has not seen before makes it look twice as popular as the
    /// entry it would displace, which turns a warm working set into a cache
    /// that evicts what it is about to be asked for (measured on django and
    /// shardingsphere for #3065: a second forward pass fell from 688-1115
    /// memory hits to none).
    fn materialize(
        &self,
        key: StructuralSnapshotKey,
        load: impl FnOnce() -> Option<FileFacts>,
        extract: impl FnOnce() -> Option<FileFacts>,
    ) -> (Option<Arc<FileFacts>>, StructuralFactsCacheOutcome) {
        match self.reuse_or_build(
            Some(key.clone()),
            || false,
            || {
                if let Some(facts) = load() {
                    self.record_hydration();
                    Ok((
                        Arc::new(facts),
                        StructuralFactsCacheOutcome::PersistedHydration,
                    ))
                } else {
                    self.record_extraction();
                    let facts = extract().ok_or(StructuralFactsCacheOutcome::Unavailable)?;
                    Ok((Arc::new(facts), StructuralFactsCacheOutcome::Extracted))
                }
            },
        ) {
            Ok((facts, outcome)) => (Some(facts), outcome),
            Err(outcome) => (None, outcome),
        }
    }

    // The caller already missed in moka. Do not cast a second admission vote.
    // Waiters retry with their own build after failure or cancellation: a
    // leader's error belongs to its request, not to requests waiting for facts.
    fn reuse_or_build<E>(
        &self,
        key: Option<StructuralSnapshotKey>,
        cancelled: impl Fn() -> bool,
        build: impl FnOnce() -> Result<(Arc<FileFacts>, StructuralFactsCacheOutcome), E>,
    ) -> Result<(Arc<FileFacts>, StructuralFactsCacheOutcome), E> {
        let Some(key) = key else {
            return build();
        };
        struct Building<'a> {
            live: &'a Mutex<LiveFacts>,
            key: StructuralSnapshotKey,
            slot: Arc<BuildSlot>,
        }

        impl Drop for Building<'_> {
            fn drop(&mut self) {
                HELD_BUILD_SLOTS.with(|held| held.set(held.get() - 1));
                self.live
                    .lock()
                    .expect("live facts lock poisoned")
                    .building
                    .remove(&self.key);
                *self.slot.done.lock().expect("build slot lock poisoned") = true;
                self.slot.completed.notify_all();
            }
        }

        let _building = 'choose: loop {
            let mut live = self.live.lock().expect("live facts lock poisoned");
            if let Some(facts) = live.entries.get(&key).and_then(Weak::upgrade) {
                drop(live);
                self.cache
                    .insert(key, SharedAllocation::new(Arc::clone(&facts)));
                return Ok((facts, StructuralFactsCacheOutcome::MemoryHit));
            }
            if let Some(slot) = live.building.get(&key) {
                // A same-thread recursive request cannot wait for itself.
                // Build without a slot and adopt its result normally below.
                if slot.leader == thread::current().id() {
                    break None;
                }
                let slot = Arc::clone(slot);
                drop(live);
                debug_assert_eq!(
                    HELD_BUILD_SLOTS.with(Cell::get),
                    0,
                    "#7116: a structural facts build leader must not wait for another key's build"
                );
                let mut done = slot.done.lock().expect("build slot lock poisoned");
                while !*done {
                    // A cancelled request must run its own closure promptly,
                    // without waiting for another request's build to finish.
                    if cancelled() {
                        break 'choose None;
                    }
                    done = slot
                        .completed
                        .wait_timeout(done, Duration::from_millis(25))
                        .expect("build slot lock poisoned")
                        .0;
                }
            } else {
                let slot = Arc::new(BuildSlot {
                    leader: thread::current().id(),
                    done: Mutex::new(false),
                    completed: Condvar::new(),
                });
                live.building.insert(key.clone(), Arc::clone(&slot));
                HELD_BUILD_SLOTS.with(|held| held.set(held.get() + 1));
                break Some(Building {
                    live: &self.live,
                    key: key.clone(),
                    slot,
                });
            }
        };
        let (mut facts, outcome) = build()?;
        let bytes = usize::try_from(facts.estimated_bytes())
            .unwrap_or(usize::MAX)
            .saturating_add(std::mem::size_of::<FileFacts>())
            .saturating_add(
                brokk_bifrost_core::allocation_size::allocation_size(key.blob.lang.capacity())
                    .saturating_mul(2),
            );
        Arc::get_mut(&mut facts)
            .expect("fresh facts have one owner")
            .charge = AllocationCharge::acquire(&self.budget, bytes);
        let existing = {
            let mut live = self.live.lock().expect("live facts lock poisoned");
            // Re-entrant and cancelled no-slot builds can publish first.
            if let Some(existing) = live.entries.get(&key).and_then(Weak::upgrade) {
                Some(existing)
            } else {
                facts
                    .live_registration
                    .set(LiveRegistration {
                        registry: Arc::downgrade(&self.live),
                        key: key.clone(),
                    })
                    .expect("fresh facts must not already be registered");
                live.entries.insert(key.clone(), Arc::downgrade(&facts));
                None
            }
        };
        // In particular, drop a losing allocation only after unlocking.
        let facts = existing.unwrap_or(facts);
        self.cache
            .insert(key, SharedAllocation::new(Arc::clone(&facts)));
        Ok((facts, outcome))
    }

    #[doc(hidden)]
    pub fn get(&self, key: &StructuralSnapshotKey) -> Option<Arc<FileFacts>> {
        self.cache.get(key).map(|value| Arc::clone(value.arc()))
    }

    /// Bounded maintenance passes the heap test may take while waiting for an
    /// invalidated entry's value to be released. The bound only exists so an
    /// unrelated holder cannot spin the helper forever.
    #[cfg(any(test, feature = "test-support"))]
    const HEAP_TEST_RELEASE_PASSES: usize = 1024;

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn take_for_heap_test(&self, key: &StructuralSnapshotKey) -> Option<Arc<FileFacts>> {
        let facts = self.cache.get(key)?.arc().clone();
        // Called only after the original heap measurement. Hand the entry's
        // ownership to the test so its destructor can attribute actual bytes
        // without counting cache maintenance as request-owned releases.
        self.cache.invalidate(key);
        // Invalidation removes the entry, but moka reads an invalidated
        // bucket's value out and defers destroying it on crossbeam-epoch's
        // garbage list. A maintenance pass advances the global epoch by at
        // most one, and a participant pinned in an older epoch can stall that
        // advance, so one pass is not guaranteed to run the value's
        // destructor. Keep taking maintenance passes until the cache no
        // longer owns the allocation. The bound only stops an outside holder
        // from spinning this helper; the caller's assertion still rejects it.
        for _ in 0..Self::HEAP_TEST_RELEASE_PASSES {
            self.cache.run_pending_tasks();
            if Arc::strong_count(&facts) == 1 {
                return Some(facts);
            }
            // A thread that pinned an older epoch must reach its unpin point
            // before the next pass can advance the epoch and reclaim the
            // deferred value.
            std::thread::yield_now();
        }
        Some(facts)
    }

    fn record_extraction(&self) {
        self.extractions.fetch_add(1, Ordering::Relaxed);
    }

    fn record_hydration(&self) {
        self.hydrations.fetch_add(1, Ordering::Relaxed);
    }

    pub fn extraction_count(&self) -> u64 {
        self.extractions.load(Ordering::Relaxed)
    }

    pub fn hydration_count(&self) -> u64 {
        self.hydrations.load(Ordering::Relaxed)
    }
}

impl TreeSitterAnalyzerCore {
    /// The store-backed recovered inventory (#15246). Never served through
    /// [`StructuralFactProvider::structural_facts`]: a live mount whose
    /// publication is missing must fail closed, never be repaired by a reader.
    fn recovered_inventory_from_store(
        &self,
        ready_index: Option<&super::index::SnapshotStructuralIndex>,
        mut limits: StructuralRecoveredInventoryLimits,
        cancellation: &CancellationToken,
    ) -> StructuralRecoveredInventoryOutcome {
        if cancellation.is_cancelled() {
            return StructuralRecoveredInventoryOutcome::Cancelled;
        }
        let Some(identity) = self.structural_content_identity() else {
            return StructuralRecoveredInventoryOutcome::Unavailable(
                "structural provider states no content identity for its analyzed files",
            );
        };
        if let Some(index) = ready_index.filter(|index| index.content_identity() == identity) {
            let (digest, paths) = index.recovered_inventory();
            return self.complete_recovered_inventory(identity, digest, paths);
        }
        if !self.adapter().produces_canonical_source_facts() {
            return StructuralRecoveredInventoryOutcome::Unavailable(
                "structural provider does not publish canonical source facts",
            );
        }
        // Enumerate owned live mounts without analyzed_live_listing's dirty
        // retries. A missing publication is an I4 refusal, never reader repair.
        let live_paths = self.live_snapshot();
        let mut mounts: Vec<_> = live_paths
            .all_paths()
            .filter(|mount| self.adapter_owns_file(mount, &live_paths))
            .filter_map(|mount| {
                crate::analyzer::common::rebase_project_file_to_root(mount, self.project().root())
                    .map(|file| (file, mount))
            })
            .collect();
        mounts.sort();
        mounts.dedup_by(|left, right| left.0 == right.0);
        let mut file_keys: Vec<(ProjectFile, BlobKey, GenerationId)> =
            Vec::with_capacity(mounts.len());
        let mut unique_keys = Vec::with_capacity(mounts.len());
        let mut seen = std::collections::HashSet::new();
        let mut missing = Vec::new();
        for (file, mount) in mounts {
            let Some(oid) = live_paths.validated_oid_for_path(mount) else {
                missing.push(file);
                continue;
            };
            let lang = self.adapter().storage_language_key_for_file(&file);
            let Some(generation) = self.store_context.generations.get(lang).copied() else {
                return StructuralRecoveredInventoryOutcome::Unavailable(
                    "structural provider states no generation for its storage language",
                );
            };
            let Some(variant) = crate::analyzer::IAnalyzer::selected_parse_variant(self, &file)
            else {
                missing.push(file);
                continue;
            };
            let blob = BlobKey {
                oid,
                lang: lang.to_owned(),
                variant,
            };
            if seen.insert(blob.clone()) {
                unique_keys.push(blob.clone());
            }
            file_keys.push((file, blob, generation));
        }
        if !missing.is_empty() {
            return StructuralRecoveredInventoryOutcome::MissingPublications(missing);
        }
        let inventory = match self
            .store_context
            .store
            .structural_recovered_blob_inventory(
                &unique_keys,
                &self.store_context.generations,
                cancellation,
            ) {
            Ok(inventory) => inventory,
            Err(error) => {
                if cancellation.is_cancelled() {
                    return StructuralRecoveredInventoryOutcome::Cancelled;
                }
                self.record_store_error(
                    error.context("reading the structural recovered inventory"),
                );
                return StructuralRecoveredInventoryOutcome::Unavailable(
                    "structural recovered inventory store read failed",
                );
            }
        };
        let missing: Vec<ProjectFile> = file_keys
            .iter()
            .filter(|(_, blob, _)| !inventory.published.contains(blob))
            .map(|(file, ..)| file.clone())
            .collect();
        if !missing.is_empty() {
            return StructuralRecoveredInventoryOutcome::MissingPublications(missing);
        }
        // Hydrate only the region-bearing blobs: their persisted facts carry
        // the store's recovered regions with the callable-containment answer,
        // which is exactly the content the posting index hashes per file.
        let mut hasher = CanonicalHasher::new(b"bifrost-structural-recovered-inventory:v1");
        let mut paths = Vec::new();
        let mut digests = std::collections::HashMap::new();
        for (file, blob, generation) in &file_keys {
            if cancellation.is_cancelled() {
                return StructuralRecoveredInventoryOutcome::Cancelled;
            }
            if !inventory.recovered.contains(blob) {
                continue;
            }
            let digest = if let Some(digest) = digests.get(blob) {
                *digest
            } else {
                let source = match self.source_snapshot_limited(file, limits.max_source_bytes) {
                    Ok(Some((oid, snapshot))) if oid == blob.oid => {
                        snapshot.into_source().to_string()
                    }
                    Err(PreparedSourceFailure::Exceeded(_)) => {
                        return StructuralRecoveredInventoryOutcome::BudgetExceeded;
                    }
                    _ => {
                        return StructuralRecoveredInventoryOutcome::Unavailable(
                            "structural recovered inventory source unavailable",
                        );
                    }
                };
                limits.max_source_bytes = limits.max_source_bytes.saturating_sub(source.len());
                let read = match self.store_context.store.load_structural_facts_rows_limited(
                    blob,
                    *generation,
                    limits.max_fact_nodes,
                    Some(cancellation),
                ) {
                    Ok(read) => read,
                    Err(error) => {
                        if cancellation.is_cancelled() {
                            return StructuralRecoveredInventoryOutcome::Cancelled;
                        }
                        self.record_store_error(
                            error.context("hydrating recovered structural facts"),
                        );
                        return StructuralRecoveredInventoryOutcome::Unavailable(
                            "structural recovered inventory hydration failed",
                        );
                    }
                };
                let rows = match read {
                brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Ready(rows) => rows,
                brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Cancelled => {
                    return StructuralRecoveredInventoryOutcome::Cancelled;
                }
                brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Exceeded { .. } => {
                    return StructuralRecoveredInventoryOutcome::BudgetExceeded;
                }
                brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Unavailable => {
                    return StructuralRecoveredInventoryOutcome::Unavailable(
                        "structural recovered inventory facts unavailable",
                    );
                }
            };
                let facts = match FileFacts::from_persisted_rows(source, rows) {
                    Ok(facts) => facts,
                    Err(error) => {
                        self.record_store_error(StoreError::new(format!(
                            "invalid canonical structural facts: {error}"
                        )));
                        return StructuralRecoveredInventoryOutcome::Unavailable(
                            "invalid canonical structural facts",
                        );
                    }
                };
                limits.max_fact_nodes = limits
                    .max_fact_nodes
                    .saturating_sub(facts.work_item_count());
                let digest = facts.selection_digest();
                digests.insert(blob.clone(), digest);
                digest
            };
            hasher.field("path", rel_path_string(file).as_bytes());
            hasher.field("facts", digest.as_bytes());
            paths.push(file.clone());
        }
        if self.structural_content_identity() != Some(identity) {
            return StructuralRecoveredInventoryOutcome::Stale;
        }
        if cancellation.is_cancelled() {
            return StructuralRecoveredInventoryOutcome::Cancelled;
        }
        self.complete_recovered_inventory(
            identity,
            StableDigest::from_array(hasher.finish()),
            paths,
        )
    }

    fn complete_recovered_inventory(
        &self,
        identity: WorkspaceContentIdentity,
        digest: StableDigest,
        paths: Vec<ProjectFile>,
    ) -> StructuralRecoveredInventoryOutcome {
        let retained = std::mem::size_of::<StructuralRecoveredInventoryOutcome>()
            + paths
                .iter()
                .map(|file| {
                    std::mem::size_of::<ProjectFile>()
                        + file.root().as_os_str().len()
                        + file.rel_path().as_os_str().len()
                })
                .sum::<usize>();
        StructuralRecoveredInventoryOutcome::Complete(StructuralRecoveredInventory {
            identity,
            digest,
            paths,
            charge: AllocationCharge::acquire(
                self.store_context.store.retention_budget(),
                retained,
            ),
        })
    }

    fn canonical_structural_facts_with_outcome(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> (Option<Arc<FileFacts>>, StructuralFactsCacheOutcome) {
        let Some(variant) = crate::analyzer::IAnalyzer::selected_parse_variant(self, file) else {
            return (None, StructuralFactsCacheOutcome::Unavailable);
        };

        let snapshot_key = self.structural_snapshot_key(file, source);
        if let Some(key) = snapshot_key.as_ref()
            && let Some(facts) = self.structural_cache().get(key)
        {
            return (Some(facts), StructuralFactsCacheOutcome::MemoryHit);
        }

        let build = || {
            let read = if let Some(key) = snapshot_key.as_ref() {
                match self.load_structural_facts_rows_limited(key, usize::MAX, None) {
                    Ok(read) => Some(read),
                    Err(error) => {
                        self.record_store_error(
                            error.context("loading canonical structural facts"),
                        );
                        return Err((None, StructuralFactsCacheOutcome::Unavailable));
                    }
                }
            } else {
                None
            };

            match read {
                Some(brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Ready(rows)) => {
                    let facts = match FileFacts::from_persisted_rows(source.to_owned(), rows) {
                        Ok(facts) => {
                            Arc::new(facts.with_parse_identity(self.adapter().language(), variant))
                        }
                        Err(error) => {
                            self.record_store_error(StoreError::new(format!(
                                "invalid canonical structural facts: {error}"
                            )));
                            return Err((None, StructuralFactsCacheOutcome::Unavailable));
                        }
                    };
                    self.structural_cache().record_hydration();
                    return Ok((facts, StructuralFactsCacheOutcome::PersistedHydration));
                }
                Some(brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Exceeded { .. }) => {
                    unreachable!("unbounded canonical structural facts load exceeded")
                }
                Some(brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Cancelled) => {
                    return Err((None, StructuralFactsCacheOutcome::Unavailable));
                }
                Some(brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Unavailable) | None => {}
            }

            if let Some(state) = self.cached_canonical_source_state(file, source) {
                let source_facts = state.source_facts.as_ref().expect("canonical source state");
                let facts = Arc::new(
                    FileFacts::from_source_and_rows(
                        source.to_owned(),
                        source_facts.occurrences.clone(),
                        source_facts.structural.clone(),
                    )
                    .with_parse_identity(self.adapter().language(), variant),
                );
                return Ok((facts, StructuralFactsCacheOutcome::MemoryHit));
            }

            // New query source can enter ordinary primary analysis, but missing
            // facts for an indexed source must not be repaired by a reader.
            if crate::analyzer::CodeUnitIndex::indexed_source_matches(self, file, source) {
                self.record_store_error(StoreError::new(format!(
                    "required canonical structural source publication unavailable for {file:?}"
                )));
                return Err((None, StructuralFactsCacheOutcome::Unavailable));
            }

            let Some(source_facts) = self.prepare_canonical_source_facts(file, source.to_owned())
            else {
                return Err((None, StructuralFactsCacheOutcome::Unavailable));
            };
            self.structural_cache().record_extraction();
            // Preparation publishes the parse. Read the published rows back so the
            // recovered regions carry the store's containment answer (#3777). When
            // publication failed the store has no rows, and the parse's own rows,
            // whose regions have no answer, are the facts.
            let published = snapshot_key.as_ref().and_then(|key| {
                match self.load_structural_facts_rows_limited(
                    key,
                    usize::MAX,
                    None,
                ) {
                    Ok(brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Ready(rows)) => Some(rows),
                    Ok(brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Unavailable) => None,
                    Ok(
                        brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Exceeded { .. }
                        | brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Cancelled,
                    ) => unreachable!("an unbounded, uncancellable read cannot stop early"),
                    Err(error) => {
                        self.record_store_error(
                            error.context("reading back prepared canonical structural facts"),
                        );
                        crate::analyzer::i_analyzer::join_execution_dependence(self);
                        None
                    }
                }
            });
            let retainable = published.is_some();
            let facts = match published {
                Some(rows) => match FileFacts::from_persisted_rows(source.to_owned(), rows) {
                    Ok(facts) => facts,
                    Err(error) => {
                        self.record_store_error(StoreError::new(format!(
                            "invalid prepared canonical structural facts: {error}"
                        )));
                        return Err((None, StructuralFactsCacheOutcome::Unavailable));
                    }
                },
                None => FileFacts::from_source_and_rows(
                    source.to_owned(),
                    source_facts.occurrences,
                    source_facts.structural,
                ),
            };
            let facts = Arc::new(facts.with_parse_identity(self.adapter().language(), variant));
            if retainable {
                Ok((facts, StructuralFactsCacheOutcome::Extracted))
            } else {
                // The fallback lacks store containment answers (#7311). An
                // owned refusal must bypass both moka and live-facts sharing.
                Err((Some(facts), StructuralFactsCacheOutcome::Extracted))
            }
        };
        match self
            .structural_cache()
            .reuse_or_build(snapshot_key.clone(), || false, build)
        {
            Ok((facts, outcome)) => (Some(facts), outcome),
            Err(attempt) => attempt,
        }
    }

    fn cached_canonical_facts_limited(
        &self,
        file: &ProjectFile,
        source: &str,
        max_fact_nodes: usize,
    ) -> Option<StructuralFactsLimitedOutcome> {
        let variant = crate::analyzer::IAnalyzer::selected_parse_variant(self, file)?;

        let state = self.cached_canonical_source_state(file, source)?;
        let source_facts = state
            .source_facts
            .as_ref()
            .expect("cached canonical source state must carry source facts");
        let work_items = source_facts.structural.work_item_count();
        if work_items > max_fact_nodes {
            return Some(StructuralFactsLimitedOutcome::Exceeded {
                minimum_fact_nodes: work_items,
            });
        }
        let facts = Arc::new(
            FileFacts::from_source_and_rows(
                source.to_owned(),
                source_facts.occurrences.clone(),
                source_facts.structural.clone(),
            )
            .with_parse_identity(self.adapter().language(), variant),
        );
        Some(StructuralFactsLimitedOutcome::Available {
            facts,
            cache_outcome: StructuralFactsCacheOutcome::MemoryHit,
        })
    }

    /// Whether a structural question about `file` is this provider's to
    /// answer. Every caller asks all providers and takes the first answer, so
    /// a provider that read a foreign file would parse it with the wrong
    /// grammar and publish facts for a file it never indexed: a Python
    /// provider handed bcc's 4.8 MB `vmlinux.h` spent minutes extracting
    /// facts from a flat error tree on every definition lookup. The owner is
    /// decided the way indexing decides it (`adapter_owns_file`), including
    /// include-claimed files (#1837).
    fn owns_structural_file(&self, file: &ProjectFile) -> bool {
        self.adapter_owns_file(file, &self.live_path_snapshot())
    }

    fn observe_selected_structural_seed_domain(
        &self,
        files: &[ProjectFile],
    ) -> StructuralSeedDomainProof {
        let mut proof = StructuralSeedDomainProof::default();
        if files.is_empty() {
            return proof;
        }
        let all_indexed = self.workspace_package_inventory_complete();
        let mut refusals_loaded: Option<
            Result<Vec<crate::analyzer::tree_sitter_analyzer::SourceAdmissionRefusalRow>, ()>,
        > = None;
        let analyzed = crate::analyzer::CodeUnitIndex::retain_analyzed(self, files)
            .into_iter()
            .collect::<HashSet<_>>();
        for file in files {
            if analyzed.contains(file) || all_indexed {
                continue;
            }
            let refusals = refusals_loaded.get_or_insert_with(|| {
                match self.selected_source_admission_refusals() {
                    Ok(rows) => Ok(rows),
                    Err(error) => {
                        self.record_store_error(error.clone());
                        let gap = crate::analyzer::QueryReadIncomplete::StoreFailure(error);
                        self.record_query_incomplete(gap.clone());
                        proof.gaps.push(gap);
                        Err(())
                    }
                }
            });
            if let Ok(rows) = refusals
                && let Some(row) = rows.iter().find(|row| &row.file == file)
            {
                let gap = query_incomplete_for_refusal_row(row);
                self.record_query_incomplete(gap.clone());
                proof.gaps.push(gap);
                proof.excluded_selected_files.push(file.clone());
            }
        }
        proof
    }
}

fn query_incomplete_for_refusal_row(
    row: &crate::analyzer::tree_sitter_analyzer::SourceAdmissionRefusalRow,
) -> crate::analyzer::QueryReadIncomplete {
    let code = serde_json::from_str::<serde_json::Value>(&row.reason)
        .ok()
        .and_then(|value| {
            value
                .get("code")
                .and_then(|code| code.as_str())
                .map(str::to_owned)
        });
    match code.as_deref() {
        Some("binary" | "structural_line") => {
            crate::analyzer::QueryReadIncomplete::StructureUnavailable(row.file.clone())
        }
        Some("budget") => crate::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
            format!(
                "fixed source admission limit for {:?}: {}",
                row.file, row.reason
            )
            .into(),
        ),
        _ => crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
            format!("{:?}: {}", row.file, row.reason).into(),
        ),
    }
}

impl StructuralFactProvider for TreeSitterAnalyzerCore {
    fn structural_language(&self) -> Language {
        self.adapter().language()
    }

    fn structural_recorded_argument_modes(
        &self,
    ) -> &'static [brokk_bifrost_core::analyzer::structural::facts::ArgumentMode] {
        self.adapter()
            .structural_spec()
            .map_or(&[], |spec| spec.recorded_argument_modes())
    }

    fn structural_files(&self) -> Vec<ProjectFile> {
        self.all_files()
    }

    fn structural_claims_file(&self, file: &ProjectFile) -> bool {
        self.adapter().claims_included_files()
            && file.has_unclaimed_extension()
            && self.owns_structural_file(file)
    }

    /// Measure files from their pinned source size when available, otherwise
    /// from their own on-disk lengths, and measure the shared workspace the
    /// same way.
    ///
    /// This is a prediction, not the analyzed text: hydrating every source to
    /// measure it exactly would cost as much as the build the prediction
    /// exists to avoid. A file whose length cannot be read (an overlay-only
    /// buffer, a race with a delete) contributes nothing, which can only
    /// shrink the estimate and therefore can only admit a build, never reject
    /// one that would have fitted.
    ///
    /// The workspace total reads the request's pinned Manual listing when it
    /// has one, and otherwise walks the project's shared listing; either way it
    /// consults all registered pinned language sources, so sibling languages
    /// contribute to the denominator without reading source bodies. Without a
    /// listing there is no denominator to apportion the shared memo budget
    /// with, so the whole census is unavailable and the cache falls back to its
    /// fixed share.
    ///
    /// A tree-backed project (one with a host external context) reads objects,
    /// not files, and its census remains unavailable so the fixed share
    /// applies.
    fn structural_index_census(&self, files: &[ProjectFile]) -> Option<StructuralIndexCensus> {
        crate::analyzer::without_project_reads(|| {
            let project = self.project();
            if project.host_external_context().is_some() {
                return None;
            }
            let listing = match crate::analyzer::i_analyzer::current_outer_request()
                .and_then(|request| request.manual_listing())
            {
                Some(listing) => Arc::clone(listing.files()),
                None => project.all_files_shared().ok()?,
            };
            let analyzer_languages = project.analyzer_languages();
            let analyzable: Vec<&ProjectFile> = listing
                .iter()
                .filter(|file| analyzer_languages.contains(&file.language()))
                .collect();
            let pinned_source_size = self.pinned_source_size_reader();
            let size_for = |file: &ProjectFile| {
                let size = pinned_source_size(file);
                if self.pins_source_against_live_disk() {
                    size
                } else {
                    Some(source_bytes(project, file, size))
                }
            };
            let carried = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
            let workspace_source_bytes = analyzable
                .par_iter()
                .map(|file| carried.run(|| size_for(file)))
                .sum::<Option<u64>>()?;
            let source_bytes = files
                .par_iter()
                .map(|file| carried.run(|| size_for(file)))
                .sum::<Option<u64>>()?;
            Some(StructuralIndexCensus {
                files: files.len() as u64,
                source_bytes,
                workspace_source_bytes,
            })
        })
    }

    fn structural_source(&self, file: &ProjectFile) -> Option<String> {
        if !self.owns_structural_file(file) {
            return None;
        }
        if self.adapter().produces_canonical_source_facts() {
            self.source_snapshot_for_structural_facts(file)
        } else {
            self.file_source(file)
        }
    }

    fn structural_source_limited(
        &self,
        file: &ProjectFile,
        max_source_bytes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> StructuralSourceLimitedOutcome {
        if !self.owns_structural_file(file) {
            return StructuralSourceLimitedOutcome::Unavailable;
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return StructuralSourceLimitedOutcome::Cancelled;
        }
        if !self.owns_file(file) {
            return StructuralSourceLimitedOutcome::Unavailable;
        }
        let snapshot = match self.source_snapshot_limited(file, max_source_bytes) {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return StructuralSourceLimitedOutcome::Unavailable,
            Err(PreparedSourceFailure::Refused(_)) => {
                return StructuralSourceLimitedOutcome::Unavailable;
            }
            Err(PreparedSourceFailure::Exceeded(exceeded)) => {
                return StructuralSourceLimitedOutcome::Exceeded {
                    minimum_source_bytes: exceeded.minimum_source_bytes(),
                };
            }
        };
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            StructuralSourceLimitedOutcome::Cancelled
        } else {
            if self.adapter().produces_canonical_source_facts() {
                // This snapshot already passed the bounded source admission
                // check. Keep its raw blob identity for read-ledger
                // invalidation, including when fact materialization hits a
                // persisted or in-memory canonical result.
                self.record_reads(|sink| self.record_selected_file_key(sink, file, snapshot.0));
            }
            StructuralSourceLimitedOutcome::Available(snapshot.1)
        }
    }

    fn structural_syntax_limited(
        &self,
        file: &ProjectFile,
        max_source_bytes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> StructuralSyntaxLimitedOutcome {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return StructuralSyntaxLimitedOutcome::Cancelled;
        }
        if !self.owns_structural_file(file) {
            return StructuralSyntaxLimitedOutcome::Unavailable;
        }
        let scope = crate::analyzer::AnalyzerQueryScope::new(self);
        match self.prepared_syntax_limited_cancellable(
            scope.token(),
            file,
            max_source_bytes,
            cancellation,
        ) {
            PreparedSyntaxLimitedOutcome::Available(_, inner) => {
                StructuralSyntaxLimitedOutcome::Available(StructuralPreparedSyntax { inner })
            }
            PreparedSyntaxLimitedOutcome::Exceeded(exceeded) => {
                StructuralSyntaxLimitedOutcome::Exceeded {
                    minimum_source_bytes: exceeded.minimum_source_bytes(),
                }
            }
            PreparedSyntaxLimitedOutcome::Stopped(cause) => {
                StructuralSyntaxLimitedOutcome::Stopped(cause)
            }
            PreparedSyntaxLimitedOutcome::Cancelled => StructuralSyntaxLimitedOutcome::Cancelled,
            PreparedSyntaxLimitedOutcome::Unavailable
            | PreparedSyntaxLimitedOutcome::Refused(_) => {
                StructuralSyntaxLimitedOutcome::Unavailable
            }
        }
    }

    fn structural_unread_item_regions(
        &self,
        file: &ProjectFile,
    ) -> Option<Vec<crate::analyzer::Range>> {
        if !self.adapter().has_structural_item_regions() {
            return Some(Vec::new());
        }
        let facts = self.structural_facts(file)?;
        match self.structural_unread_item_regions_point(file, facts.source()) {
            StructuralUnreadItemPoint::Regions(regions) => Some(regions),
            StructuralUnreadItemPoint::Unpublished | StructuralUnreadItemPoint::Unavailable => None,
        }
    }

    fn structural_unread_item_regions_point(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> StructuralUnreadItemPoint {
        if !self.adapter().has_structural_item_regions() {
            return StructuralUnreadItemPoint::Regions(Vec::new());
        }
        // Use only a retained canonical parse or already-published item rows.
        // In particular, an anchor-negative scan must not hydrate FileFacts.
        if let Some(state) = self.cached_canonical_source_state(file, source) {
            return match state.source_facts.as_ref() {
                Some(facts) => StructuralUnreadItemPoint::Regions(
                    self.adapter().structural_unread_item_regions(facts),
                ),
                None => StructuralUnreadItemPoint::Unavailable,
            };
        }
        let Some(oid) = self.content_oid_of(file, source) else {
            return StructuralUnreadItemPoint::Unavailable;
        };
        let Some(generation) = self
            .store_context
            .generations
            .get(self.adapter().storage_language_key_for_file(file))
            .copied()
        else {
            return StructuralUnreadItemPoint::Unavailable;
        };
        let cancellation = self.active_query_cancellation();
        let keep_going = || {
            !cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
        };
        match self.adapter().stored_structural_unread_item_regions(
            self.store_context.store.as_ref(),
            oid,
            generation,
            source,
            &keep_going,
        ) {
            Ok(Some(regions)) => StructuralUnreadItemPoint::Regions(regions),
            Ok(None) if keep_going() => StructuralUnreadItemPoint::Unpublished,
            Ok(None) => StructuralUnreadItemPoint::Unavailable,
            Err(error) => {
                self.record_store_error(error.context("loading canonical item-macro regions"));
                StructuralUnreadItemPoint::Unavailable
            }
        }
    }

    fn structural_facts(&self, file: &ProjectFile) -> Option<Arc<FileFacts>> {
        self.structural_facts_with_outcome(file).0
    }

    fn structural_facts_with_outcome(
        &self,
        file: &ProjectFile,
    ) -> (Option<Arc<FileFacts>>, StructuralFactsCacheOutcome) {
        let Some(variant) = crate::analyzer::IAnalyzer::selected_parse_variant(self, file) else {
            return (None, StructuralFactsCacheOutcome::Unavailable);
        };

        let Some(spec) = self.adapter().structural_spec() else {
            return (None, StructuralFactsCacheOutcome::Unavailable);
        };
        if !self.owns_structural_file(file) {
            return (None, StructuralFactsCacheOutcome::Unavailable);
        }
        // Ask the memo for this file's content before reading that content.
        // The workspace's reusable identity for a file is exactly the key its
        // facts are memoized under, and answering it costs a map lookup (one
        // stat where the analyzer does not trust its filesystem generation),
        // against the 0.6-1.5 ms the source read below costs on a real
        // repository (#3065). `reusable_live_oid` answers `None` for every
        // file whose recorded identity is not provably its current content --
        // an overlay above all -- so a hit here is a hit on the same bytes
        // `file_source` would have returned, and a `None` leaves the key to
        // the bytes themselves below.
        let probed = self
            .reusable_live_oid(file)
            .and_then(|oid| Some((oid, self.structural_facts_key(file, oid)?)));
        if let Some((oid, key)) = probed.clone()
            && let Some(facts) = self.structural_cache().get(&key)
        {
            self.record_reads(|sink| self.record_selected_file_key(sink, file, oid));
            return (Some(facts), StructuralFactsCacheOutcome::MemoryHit);
        }
        if self.adapter().produces_canonical_source_facts() {
            let Some(source) = self.structural_source(file) else {
                return (None, StructuralFactsCacheOutcome::Unavailable);
            };
            let Some(content_oid) = self.content_oid_of(file, &source) else {
                // The source was available, but its admitted blob identity
                // disappeared between the source and identity observations.
                // There is no attributable file read or sound cache key in
                // that case, so preserve the unavailable result.
                return (None, StructuralFactsCacheOutcome::Unavailable);
            };
            self.record_reads(|sink| self.record_selected_file_key(sink, file, content_oid));
            return self.canonical_structural_facts_with_outcome(file, &source);
        }
        let Some(source) = self.file_source(file) else {
            return (None, StructuralFactsCacheOutcome::Unavailable);
        };
        let Some(content_oid) = self.content_oid_of(file, &source) else {
            // `file_source` answered, so this file had content a moment ago:
            // bytes on disk, an overlay, or an indexed blob the live path map
            // still names. Each of those carries an identity, so the only way
            // to arrive here is a file that vanished between the two reads,
            // and there is then nothing to name the read or key the facts by.
            return (None, StructuralFactsCacheOutcome::Unavailable);
        };
        // The structural facts of one file are a per-file read of exactly these
        // bytes, recorded whether the cache, the store, or a fresh extraction
        // answers: all three are the same input.
        self.record_reads(|sink| self.record_selected_file_key(sink, file, content_oid));
        let key = match probed.clone() {
            // The probe and source read are separate observations. An overlay
            // or file replacement between them may change the content; only
            // an unchanged identity has already missed in the memo.
            Some((oid, key)) if oid == content_oid => key,
            _ => {
                let Some(key) = self.structural_facts_key(file, content_oid) else {
                    // This analyzer publishes no epoch for the file's storage
                    // language, so it has no key to memoize or persist under.
                    // Answer from the grammar it does have and keep nothing.
                    let grammar = self.adapter().parser_language_for_file(file);
                    self.structural_cache().record_extraction();
                    return match extract_file_facts(spec, &grammar, &source) {
                        Some(facts) => (
                            Some(Arc::new(
                                facts.with_parse_identity(self.adapter().language(), variant),
                            )),
                            StructuralFactsCacheOutcome::Extracted,
                        ),
                        None => (None, StructuralFactsCacheOutcome::Unavailable),
                    };
                };
                if let Some(facts) = self.structural_cache().get(&key) {
                    return (Some(facts), StructuralFactsCacheOutcome::MemoryHit);
                }
                key
            }
        };
        self.structural_cache().materialize(
            key,
            || None,
            || {
                let grammar = self.adapter().parser_language_for_file(file);
                let facts = extract_file_facts(spec, &grammar, &source)?;
                Some(facts.with_parse_identity(self.adapter().language(), variant))
            },
        )
    }

    fn malformed_name_witness(
        &self,
        query: &crate::analyzer::name_coverage::MalformedNameQuery<'_>,
        anchor: Option<&ProjectFile>,
        cancellation: &CancellationToken,
    ) -> crate::analyzer::name_coverage::MalformedNameOutcome {
        self.malformed_name_witness_of(query, anchor, cancellation)
    }

    fn structural_enclosing_code_units(
        &self,
        file: &ProjectFile,
        ranges: &[Range],
    ) -> Option<Vec<Option<CodeUnit>>> {
        self.enclosing_code_units_for_ranges(file, ranges)
    }

    fn structural_facts_limited(
        &self,
        file: &ProjectFile,
        source: &str,
        max_fact_nodes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> StructuralFactsLimitedOutcome {
        let Some(variant) = crate::analyzer::IAnalyzer::selected_parse_variant(self, file) else {
            return StructuralFactsLimitedOutcome::Unavailable;
        };

        let Some(spec) = self.adapter().structural_spec() else {
            return StructuralFactsLimitedOutcome::Unavailable;
        };
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return StructuralFactsLimitedOutcome::Cancelled;
        }
        if !self.owns_file(file) {
            return StructuralFactsLimitedOutcome::Unavailable;
        }
        // The caller already holds the admitted snapshot, so this path keys
        // the memo from the content in hand rather than from the workspace's
        // live identity.
        let key = self
            .content_oid_of(file, source)
            .and_then(|oid| self.structural_facts_key(file, oid));
        if let Some(key) = key.as_ref()
            && let Some(facts) = self.structural_cache().get(key)
        {
            let work_items = facts.work_item_count();
            return if work_items > max_fact_nodes {
                StructuralFactsLimitedOutcome::Exceeded {
                    minimum_fact_nodes: work_items,
                }
            } else {
                StructuralFactsLimitedOutcome::Available {
                    facts,
                    cache_outcome: StructuralFactsCacheOutcome::MemoryHit,
                }
            };
        }

        let build = || {
            if self.adapter().produces_canonical_source_facts() {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return StructuralFactsLimitedOutcome::Cancelled;
                }
                let Some(key) = self.structural_snapshot_key(file, source) else {
                    return self
                        .cached_canonical_facts_limited(file, source, max_fact_nodes)
                        .unwrap_or(StructuralFactsLimitedOutcome::Unavailable);
                };
                let read = match self.load_structural_facts_rows_limited(
                    &key,
                    max_fact_nodes,
                    cancellation,
                ) {
                    Ok(read) => read,
                    Err(error) => {
                        self.record_store_error(
                            error.context("loading bounded canonical structural facts"),
                        );
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return StructuralFactsLimitedOutcome::Cancelled;
                        }
                        return self
                            .cached_canonical_facts_limited(file, source, max_fact_nodes)
                            .unwrap_or(StructuralFactsLimitedOutcome::Unavailable);
                    }
                };
                let rows = match read {
                    brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Ready(rows) => rows,
                    brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Exceeded {
                        minimum_work_items,
                    } => {
                        return StructuralFactsLimitedOutcome::Exceeded {
                            minimum_fact_nodes: minimum_work_items,
                        };
                    }
                    brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Cancelled => {
                        return StructuralFactsLimitedOutcome::Cancelled;
                    }
                    brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead::Unavailable => {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return StructuralFactsLimitedOutcome::Cancelled;
                        }
                        return self
                            .cached_canonical_facts_limited(file, source, max_fact_nodes)
                            .unwrap_or(StructuralFactsLimitedOutcome::Unavailable);
                    }
                };
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return StructuralFactsLimitedOutcome::Cancelled;
                }
                let facts = match FileFacts::from_persisted_rows(source.to_owned(), rows) {
                    Ok(facts) => {
                        Arc::new(facts.with_parse_identity(self.adapter().language(), variant))
                    }
                    Err(error) => {
                        self.record_store_error(StoreError::new(format!(
                            "invalid canonical structural facts: {error}"
                        )));
                        return StructuralFactsLimitedOutcome::Unavailable;
                    }
                };
                self.structural_cache().record_hydration();
                return StructuralFactsLimitedOutcome::Available {
                    facts,
                    cache_outcome: StructuralFactsCacheOutcome::PersistedHydration,
                };
            }

            self.structural_cache().record_extraction();
            let grammar = self.adapter().parser_language_for_file(file);
            let facts = match extract_file_facts_limited(
                spec,
                &grammar,
                source,
                max_fact_nodes,
                cancellation,
            ) {
                LimitedFileFacts::Complete(facts) => facts,
                LimitedFileFacts::CompleteWithNodeIndex { .. } => {
                    unreachable!("ordinary extraction does not request an index")
                }
                LimitedFileFacts::Exceeded { minimum_fact_nodes } => {
                    return StructuralFactsLimitedOutcome::Exceeded { minimum_fact_nodes };
                }
                LimitedFileFacts::IndexOverflow => {
                    return StructuralFactsLimitedOutcome::Exceeded {
                        minimum_fact_nodes: (u32::MAX as usize).saturating_add(1),
                    };
                }
                LimitedFileFacts::Cancelled => {
                    return StructuralFactsLimitedOutcome::Cancelled;
                }
                LimitedFileFacts::Unavailable => {
                    return StructuralFactsLimitedOutcome::Unavailable;
                }
                LimitedFileFacts::MissingPreprocessor => {
                    unreachable!("this extraction has no memory admission")
                }
                LimitedFileFacts::Memory(_) => {
                    unreachable!("this extraction has no memory admission")
                }
            };
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return StructuralFactsLimitedOutcome::Cancelled;
            }

            let facts = Arc::new(facts.with_parse_identity(self.adapter().language(), variant));
            // The bounded query path must remain promptly cancellable. Durable row conversion
            // clones every normalized node and role edge before insertion, so leave that optional
            // optimization to the ordinary materialization path rather than performing an
            // unmetered post-extraction traversal here.
            StructuralFactsLimitedOutcome::Available {
                facts,
                cache_outcome: StructuralFactsCacheOutcome::Extracted,
            }
        };
        match self.structural_cache().reuse_or_build(
            key,
            || cancellation.is_some_and(CancellationToken::is_cancelled),
            || match build() {
                StructuralFactsLimitedOutcome::Available {
                    facts,
                    cache_outcome,
                } => Ok((facts, cache_outcome)),
                other => Err(other),
            },
        ) {
            Ok((facts, cache_outcome)) => {
                let work_items = facts.work_item_count();
                if work_items > max_fact_nodes {
                    StructuralFactsLimitedOutcome::Exceeded {
                        minimum_fact_nodes: work_items,
                    }
                } else {
                    StructuralFactsLimitedOutcome::Available {
                        facts,
                        cache_outcome,
                    }
                }
            }
            Err(other) => other,
        }
    }

    fn structural_extraction_count(&self) -> u64 {
        self.structural_cache().extraction_count()
    }

    fn structural_hydration_count(&self) -> u64 {
        self.structural_cache().hydration_count()
    }

    fn structural_supports_kind(&self, kind: NormalizedKind) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.supports_kind(kind))
    }

    fn structural_emitted_kinds(&self) -> Vec<NormalizedKind> {
        self.adapter().structural_spec().map_or_else(
            || brokk_bifrost_core::analyzer::structural::kinds::ALL_KINDS.to_vec(),
            |spec| spec.emitted_kinds(),
        )
    }

    fn structural_kind_role_capabilities(&self) -> Option<&'static KindRoleCapabilityTable> {
        self.adapter()
            .structural_spec()
            .map_or(Some(&KindRoleCapabilityTable::EMPTY), |spec| {
                spec.kind_role_capabilities()
            })
    }

    fn structural_supports_declaration_modifiers(&self, kind: NormalizedKind) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.authoritative_modifier_kinds().contains(&kind))
    }

    fn structural_supports_declaration_type_kind(&self, kind: NormalizedKind) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.authoritative_type_kind_kinds().contains(&kind))
    }

    fn structural_supports_role(&self, role: Role) -> bool {
        self.adapter().structural_spec().is_some_and(|spec| {
            spec.supports_role_from_capabilities(role)
                .unwrap_or_else(|| {
                    spec.supports_role(role)
                        && (!role.support_requires_certified_kinds()
                            || !spec.certified_role_kinds(role).is_empty())
                })
        })
    }

    fn structural_supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
        self.adapter()
            .structural_spec()
            .map_or(&[], |spec| spec.supported_kind_roles())
    }

    fn structural_supported_kind_operator_values(
        &self,
    ) -> &'static [(NormalizedKind, &'static str)] {
        self.adapter()
            .structural_spec()
            .map_or(&[], |spec| spec.supported_kind_operator_values())
    }

    fn structural_certified_roles(&self) -> &'static [Role] {
        self.adapter()
            .structural_spec()
            .map_or(&[], |spec| spec.certified_roles())
    }

    fn structural_literal_classifier(&self) -> Option<&'static dyn StructuralSpec> {
        self.adapter().structural_spec()
    }

    fn structural_supports_boolean_literal_value(&self) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.supports_boolean_literal_value())
    }

    fn structural_supports_unsafe_context(&self) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.supports_unsafe_context())
    }

    fn structural_supports_async_callable_value(&self) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.supports_async_callable_value())
    }

    fn structural_supports_string_literal_value(&self) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.supports_string_literal_value())
    }

    fn structural_supports_assignment_shape(&self) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.supports_assignment_shape())
    }

    fn structural_supports_integer_literal_value(&self) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.supports_integer_literal_value())
    }

    fn structural_supports_duplicate_dictionary_keys(&self) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.supports_duplicate_dictionary_keys())
    }

    fn structural_supports_occurrence_role(&self, role: OccurrenceRole) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.occurrence_role_support().is_supported(role))
    }

    fn structural_supports_environment_axis(&self, axis: EnvironmentAxis) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.lexical_environment_support().is_supported(axis))
    }

    fn structural_supports_materialization_axis(&self, axis: MaterializationAxis) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.materialization_support().is_supported(axis))
    }

    fn structural_supports_edge_axis(&self, axis: EdgeAxis) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.reference_edge_support().is_supported(axis))
    }

    fn structural_supports_identity_axis(&self, axis: IdentityAxis) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.identity_route_support().supports_axis(axis))
    }

    fn structural_supports_route_relation(&self, relation: RouteHopKind) -> bool {
        self.adapter()
            .structural_spec()
            .is_some_and(|spec| spec.identity_route_support().supports_relation(relation))
    }

    fn structural_content_identity(&self) -> Option<WorkspaceContentIdentity> {
        Some(WorkspaceContentIdentity::from_digest(
            self.language_content_identity(),
        ))
    }

    fn structural_selection_authority(
        &self,
    ) -> Option<crate::analyzer::semantic::ids::StableDigest> {
        Some(TreeSitterAnalyzerCore::structural_selection_authority(self))
    }

    fn structural_inventory_complete(&self) -> bool {
        self.indexed_source_inventory_complete()
    }

    fn structural_selected_seed_domain_proof(
        &self,
        selected_files: &[ProjectFile],
    ) -> StructuralSeedDomainProof {
        self.observe_selected_structural_seed_domain(selected_files)
    }

    fn structural_file_read_key(&self, file: &ProjectFile) -> Option<crate::analyzer::ReadKey> {
        if self.structural_live_oid_path_denied(file) {
            self.record_query_incomplete(
                crate::analyzer::QueryReadIncomplete::StructureUnavailable(file.clone()),
            );
            return None;
        }
        Some(match self.resolve_live_oid_for_file(file) {
            Some(oid) => self.file_read_key(file, oid, self.selected_parse_variant(file)?),
            None => crate::analyzer::ReadKey::path_absent(
                self.adapter().language(),
                crate::path_utils::rel_path_string(file),
            ),
        })
    }

    fn snapshot_structural_index_cache(&self) -> Option<&StructuralFactSnapshotCache> {
        Some(self.structural_index_cache())
    }

    fn structural_recovered_inventory(
        &self,
        ready_index: Option<&super::index::SnapshotStructuralIndex>,
        limits: StructuralRecoveredInventoryLimits,
        cancellation: &CancellationToken,
    ) -> StructuralRecoveredInventoryOutcome {
        // Acquisition dependencies are represented by the inventory lookup
        // and recovered-file keys, recorded by the shared wrapper. Internal
        // listing and hydration reads must not broaden that dependency set.
        let _attribution = crate::analyzer::ReadAttribution::for_receipt_verification().install();
        crate::analyzer::without_project_reads(|| {
            self.recovered_inventory_from_store(ready_index, limits, cancellation)
        })
    }
}

impl<A: LanguageAdapter> StructuralFactProvider for TreeSitterAnalyzer<A> {
    fn structural_language(&self) -> Language {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_language(&**self)
    }
    fn structural_recorded_argument_modes(
        &self,
    ) -> &'static [brokk_bifrost_core::analyzer::structural::facts::ArgumentMode] {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_recorded_argument_modes(
            &**self,
        )
    }
    fn structural_files(&self) -> Vec<ProjectFile> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_files(&**self)
    }
    fn structural_claims_file(&self, file: &ProjectFile) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_claims_file(&**self, file)
    }
    fn structural_index_census(&self, files: &[ProjectFile]) -> Option<StructuralIndexCensus> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_index_census(&**self, files)
    }
    fn structural_source(&self, file: &ProjectFile) -> Option<String> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_source(&**self, file)
    }
    fn structural_source_limited(
        &self,
        file: &ProjectFile,
        max_source_bytes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> StructuralSourceLimitedOutcome {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_source_limited(
            &**self,
            file,
            max_source_bytes,
            cancellation,
        )
    }
    fn structural_syntax_limited(
        &self,
        file: &ProjectFile,
        max_source_bytes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> StructuralSyntaxLimitedOutcome {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_syntax_limited(
            &**self,
            file,
            max_source_bytes,
            cancellation,
        )
    }
    fn structural_unread_item_regions(
        &self,
        file: &ProjectFile,
    ) -> Option<Vec<crate::analyzer::Range>> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_unread_item_regions(
            &**self, file,
        )
    }
    fn structural_unread_item_regions_point(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> StructuralUnreadItemPoint {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_unread_item_regions_point(
            &**self, file, source,
        )
    }
    fn structural_facts(&self, file: &ProjectFile) -> Option<Arc<FileFacts>> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_facts(&**self, file)
    }
    fn structural_facts_with_outcome(
        &self,
        file: &ProjectFile,
    ) -> (Option<Arc<FileFacts>>, StructuralFactsCacheOutcome) {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_facts_with_outcome(
            &**self, file,
        )
    }
    fn structural_enclosing_code_units(
        &self,
        file: &ProjectFile,
        ranges: &[Range],
    ) -> Option<Vec<Option<CodeUnit>>> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_enclosing_code_units(
            &**self, file, ranges,
        )
    }
    fn malformed_name_witness(
        &self,
        query: &crate::analyzer::name_coverage::MalformedNameQuery<'_>,
        anchor: Option<&ProjectFile>,
        cancellation: &CancellationToken,
    ) -> crate::analyzer::name_coverage::MalformedNameOutcome {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::malformed_name_witness(
            &**self,
            query,
            anchor,
            cancellation,
        )
    }
    fn structural_facts_limited(
        &self,
        file: &ProjectFile,
        source: &str,
        max_fact_nodes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> StructuralFactsLimitedOutcome {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_facts_limited(
            &**self,
            file,
            source,
            max_fact_nodes,
            cancellation,
        )
    }
    fn structural_extraction_count(&self) -> u64 {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_extraction_count(&**self)
    }
    fn structural_hydration_count(&self) -> u64 {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_hydration_count(&**self)
    }
    fn structural_supports_kind(&self, kind: NormalizedKind) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_kind(&**self, kind)
    }
    fn structural_emitted_kinds(&self) -> Vec<NormalizedKind> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_emitted_kinds(&**self)
    }
    fn structural_kind_role_capabilities(&self) -> Option<&'static KindRoleCapabilityTable> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_kind_role_capabilities(
            &**self,
        )
    }
    fn structural_supports_declaration_modifiers(&self, kind: NormalizedKind) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_declaration_modifiers(&**self, kind)
    }
    fn structural_supports_declaration_type_kind(&self, kind: NormalizedKind) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_declaration_type_kind(&**self, kind)
    }
    fn structural_supports_role(&self, role: Role) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_role(&**self, role)
    }
    fn structural_supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supported_kind_roles(&**self)
    }
    fn structural_supported_kind_operator_values(
        &self,
    ) -> &'static [(NormalizedKind, &'static str)] {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supported_kind_operator_values(&**self)
    }
    fn structural_certified_roles(&self) -> &'static [Role] {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_certified_roles(&**self)
    }
    fn structural_literal_classifier(&self) -> Option<&'static dyn StructuralSpec> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_literal_classifier(&**self)
    }
    fn structural_supports_boolean_literal_value(&self) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_boolean_literal_value(&**self)
    }
    fn structural_supports_unsafe_context(&self) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_unsafe_context(
            &**self,
        )
    }
    fn structural_supports_async_callable_value(&self) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_async_callable_value(
            &**self,
        )
    }
    fn structural_supports_string_literal_value(&self) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_string_literal_value(
            &**self,
        )
    }
    fn structural_supports_assignment_shape(&self) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_assignment_shape(
            &**self,
        )
    }
    fn structural_supports_integer_literal_value(&self) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_integer_literal_value(&**self)
    }
    fn structural_supports_duplicate_dictionary_keys(&self) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_duplicate_dictionary_keys(&**self)
    }
    fn structural_supports_occurrence_role(&self, role: OccurrenceRole) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_occurrence_role(
            &**self, role,
        )
    }
    fn structural_supports_environment_axis(&self, axis: EnvironmentAxis) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_environment_axis(
            &**self, axis,
        )
    }
    fn structural_supports_materialization_axis(&self, axis: MaterializationAxis) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_materialization_axis(
            &**self, axis,
        )
    }
    fn structural_supports_edge_axis(&self, axis: EdgeAxis) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_edge_axis(
            &**self, axis,
        )
    }
    fn structural_supports_identity_axis(&self, axis: IdentityAxis) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_identity_axis(
            &**self, axis,
        )
    }
    fn structural_supports_route_relation(&self, relation: RouteHopKind) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_supports_route_relation(
            &**self, relation,
        )
    }
    fn structural_content_identity(&self) -> Option<WorkspaceContentIdentity> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_content_identity(&**self)
    }
    fn structural_selection_authority(
        &self,
    ) -> Option<crate::analyzer::semantic::ids::StableDigest> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_selection_authority(&**self)
    }
    fn structural_inventory_complete(&self) -> bool {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_inventory_complete(&**self)
    }
    fn structural_selected_seed_domain_proof(
        &self,
        selected_files: &[ProjectFile],
    ) -> StructuralSeedDomainProof {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_selected_seed_domain_proof(
            &**self,
            selected_files,
        )
    }
    fn structural_file_read_key(&self, file: &ProjectFile) -> Option<crate::analyzer::ReadKey> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_file_read_key(&**self, file)
    }
    fn snapshot_structural_index_cache(&self) -> Option<&StructuralFactSnapshotCache> {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::snapshot_structural_index_cache(&**self)
    }
    fn structural_recovered_inventory(
        &self,
        ready_index: Option<&super::index::SnapshotStructuralIndex>,
        limits: StructuralRecoveredInventoryLimits,
        cancellation: &CancellationToken,
    ) -> StructuralRecoveredInventoryOutcome {
        <TreeSitterAnalyzerCore as StructuralFactProvider>::structural_recovered_inventory(
            &**self,
            ready_index,
            limits,
            cancellation,
        )
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    use crate::compact_graph::CompactRows;

    fn empty_facts(source: &str) -> FileFacts {
        FileFacts::new(
            source.to_owned(),
            vec![0],
            Vec::new(),
            CompactRows::from_parts(vec![0], Vec::new()),
            CompactRows::from_parts(vec![0], Vec::new()),
            Vec::new(),
        )
    }

    #[test]
    fn structural_census_uses_known_pinned_size_when_disk_open_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> =
            Arc::new(crate::analyzer::FilesystemProject::new(&root).unwrap());
        let budget = RetentionBudget::for_tests();
        let listing = Ok(
            brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                Arc::new(std::collections::BTreeSet::new()),
                Arc::new(Vec::new()),
            ),
        );
        let pinned = crate::analyzer::project_read_facade::with_live_empty_pinned_sources(
            Arc::clone(&project),
            listing,
            &budget,
        );
        let file = ProjectFile::new(root, "src/pinned.rs");

        assert!(pinned.open_disk_file(&file).is_err());
        assert_eq!(source_bytes(pinned.as_ref(), &file, Some(137)), 137);
        assert_eq!(source_bytes(pinned.as_ref(), &file, None), 0);
    }

    #[test]
    fn source_identity_distinguishes_first_byte_edits() {
        // Equal-length valid strings differ only in their first encoded byte.
        // Blob identity is the independent content identity oracle used by the memo.
        for sources in [["x=1", "y=1", "x=1"], ["\u{e9}=1", "\u{129}=1", "\u{e9}=1"]] {
            let mut previous = None;
            for source in sources {
                let oid =
                    git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
                let hash = hash_source(source);
                if let Some((old_oid, old_hash)) = previous {
                    assert_ne!(oid, old_oid);
                    assert_ne!(
                        hash, old_hash,
                        "different content must invalidate this memo entry"
                    );
                }
                previous = Some((oid, hash));
            }
        }
    }

    #[test]
    fn structural_facts_cache_reuses_live_allocations_after_eviction() {
        let cache = StructuralFactsCache::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        let shared = cache.sharing_entries();
        let source = "live facts";
        let key = &StructuralSnapshotKey::for_test(source, "typescript");
        let hydrate = |cache: &StructuralFactsCache| {
            assert!(cache.get(key).is_none());
            cache.materialize(
                key.clone(),
                || Some(empty_facts(source)),
                || panic!("unexpected extraction"),
            )
        };
        let first = hydrate(&cache).0.unwrap();
        cache.cache.invalidate(key);
        cache.cache.run_pending_tasks();
        let (second, outcome) = hydrate(&shared);
        let second = second.unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(outcome, StructuralFactsCacheOutcome::MemoryHit);
        assert_eq!(cache.hydration_count(), 1);
        assert_eq!(shared.hydration_count(), 0);

        let old = Arc::downgrade(&first);
        drop(first);
        drop(second);
        cache.cache.invalidate(key);
        cache.cache.run_pending_tasks();
        assert!(old.upgrade().is_none());
        let fresh = hydrate(&cache).0.unwrap();
        assert_eq!(cache.hydration_count(), 2);
        drop(fresh);
        cache.cache.invalidate(key);
        cache.cache.run_pending_tasks();

        assert!(cache.live.lock().unwrap().entries.is_empty());
    }

    #[test]
    #[hardwon("#7445: dead live-facts registry entries outlived the query that held them")]
    fn structural_facts_cache_releases_registrations_and_capacity() {
        let cache = StructuralFactsCache::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        let holders: Vec<_> = (0..128)
            .map(|index| {
                let source = format!("live facts {index}");
                let key = &StructuralSnapshotKey::for_test(&source, "typescript");
                let facts = cache
                    .materialize(key.clone(), || Some(empty_facts(&source)), || None)
                    .0
                    .unwrap();
                cache.cache.invalidate(key);
                cache.cache.run_pending_tasks();
                facts
            })
            .collect();
        assert_eq!(cache.live.lock().unwrap().entries.len(), holders.len());
        assert!(cache.live.lock().unwrap().entries.capacity() > 64);
        drop(holders);
        assert!(cache.live.lock().unwrap().entries.is_empty());
        assert!(cache.live.lock().unwrap().entries.capacity() <= 64);

        // Simulate an old allocation's delayed registration drop after its
        // dead weak entry has been replaced by a newer live allocation.
        let key = &StructuralSnapshotKey::for_test("replacement", "typescript");
        let late_drop = LiveRegistration {
            registry: Arc::downgrade(&cache.live),
            key: key.clone(),
        };
        cache
            .live
            .lock()
            .unwrap()
            .entries
            .insert(key.clone(), Weak::new());
        let fresh = cache
            .materialize(key.clone(), || Some(empty_facts("replacement")), || None)
            .0
            .unwrap();
        drop(late_drop);
        assert!(
            cache
                .live
                .lock()
                .unwrap()
                .entries
                .get(key)
                .unwrap()
                .ptr_eq(&Arc::downgrade(&fresh))
        );
        cache.cache.invalidate(key);
        cache.cache.run_pending_tasks();
        drop(fresh);
        assert!(cache.live.lock().unwrap().entries.is_empty());
    }

    #[test]
    #[hardwon("#7445: a cancelled waiter waited for an unrelated leader's build")]
    fn structural_facts_cache_cancelled_waiter_leaves_blocked_leader() {
        use std::sync::mpsc;

        let cache = StructuralFactsCache::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        let key = &StructuralSnapshotKey::for_test("cancelled waiter", "typescript");
        let cancellation = CancellationToken::new();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (returned_tx, returned_rx) = mpsc::channel();
        thread::scope(|scope| {
            let cache = &cache;
            let leader = scope.spawn(move || {
                cache
                    .reuse_or_build(
                        Some(key.clone()),
                        || false,
                        || {
                            started_tx.send(()).unwrap();
                            release_rx.recv_timeout(Duration::from_secs(30)).unwrap();
                            Ok::<_, ()>((
                                Arc::new(empty_facts("cancelled waiter")),
                                StructuralFactsCacheOutcome::Extracted,
                            ))
                        },
                    )
                    .unwrap()
            });
            started_rx.recv_timeout(Duration::from_secs(30)).unwrap();
            let cancellation = &cancellation;
            let waiter = scope.spawn(move || {
                let result = cache.reuse_or_build(
                    Some(key.clone()),
                    || {
                        waiting_tx.send(()).unwrap();
                        cancellation.is_cancelled()
                    },
                    || {
                        assert!(cancellation.is_cancelled());
                        Err::<(Arc<FileFacts>, StructuralFactsCacheOutcome), _>(
                            StructuralFactsLimitedOutcome::Cancelled,
                        )
                    },
                );
                returned_tx.send(result).unwrap();
            });
            waiting_rx.recv_timeout(Duration::from_secs(30)).unwrap();
            cancellation.cancel();
            assert!(matches!(
                returned_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                Err(StructuralFactsLimitedOutcome::Cancelled)
            ));
            assert!(!leader.is_finished());
            assert!(cache.live.lock().unwrap().building.contains_key(key));
            release_tx.send(()).unwrap();
            waiter.join().unwrap();
            let _facts = leader.join().unwrap();
            assert!(cache.live.lock().unwrap().building.is_empty());
        });
    }

    #[test]
    fn structural_facts_cache_waits_for_success_but_retries_failure() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        for fail_leader in [false, true] {
            let cache = StructuralFactsCache::new(&RetentionBudget::for_test_capacity(1024 * 1024));
            let key = &StructuralSnapshotKey::for_test("shared build", "typescript");
            let builds = AtomicU64::new(0);
            let (started_tx, started_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            thread::scope(|scope| {
                assert!(cache.get(key).is_none());
                let cache = &cache;
                let builds = &builds;
                let leader = scope.spawn(move || {
                    cache.reuse_or_build(
                        Some(key.clone()),
                        || false,
                        || {
                            builds.fetch_add(1, Ordering::Relaxed);
                            started_tx.send(()).unwrap();
                            release_rx.recv_timeout(Duration::from_secs(30)).unwrap();
                            if fail_leader {
                                Err("leader failed")
                            } else {
                                Ok((
                                    Arc::new(empty_facts("shared build")),
                                    StructuralFactsCacheOutcome::PersistedHydration,
                                ))
                            }
                        },
                    )
                });
                started_rx.recv().unwrap();
                let slot = Arc::clone(cache.live.lock().unwrap().building.get(key).unwrap());
                let waiter = scope.spawn(move || {
                    assert!(cache.get(key).is_none());
                    cache.reuse_or_build(
                        Some(key.clone()),
                        || false,
                        || {
                            builds.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, &str>((
                                Arc::new(empty_facts("shared build")),
                                StructuralFactsCacheOutcome::PersistedHydration,
                            ))
                        },
                    )
                });
                // Registry, leader guard and this test own three references.
                // A fourth proves the second request reached the wait path
                // before releasing the leader, without timing-based sleeps.
                let deadline = Instant::now() + Duration::from_secs(30);
                while Arc::strong_count(&slot) < 4 {
                    assert!(
                        Instant::now() < deadline,
                        "waiter did not reach the build slot"
                    );
                    thread::yield_now();
                }
                release_tx.send(()).unwrap();
                let leader = leader.join().unwrap();
                let (waiter, outcome) = waiter.join().unwrap().unwrap();
                if fail_leader {
                    assert_eq!(leader.unwrap_err(), "leader failed");
                    assert_eq!(outcome, StructuralFactsCacheOutcome::PersistedHydration);
                    assert_eq!(builds.load(Ordering::Relaxed), 2);
                } else {
                    assert!(Arc::ptr_eq(&leader.unwrap().0, &waiter));
                    assert_eq!(outcome, StructuralFactsCacheOutcome::MemoryHit);
                    assert_eq!(builds.load(Ordering::Relaxed), 1);
                }
                assert!(cache.live.lock().unwrap().building.is_empty());
            });
        }
    }

    #[test]
    fn structural_facts_cache_reentrant_build_adopts_inner_allocation() {
        let cache = StructuralFactsCache::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        let key = &StructuralSnapshotKey::for_test("reentrant", "typescript");
        let mut inner = None;
        let (outer, _) = cache
            .reuse_or_build(
                Some(key.clone()),
                || false,
                || {
                    inner = cache
                        .materialize(key.clone(), || Some(empty_facts("reentrant")), || None)
                        .0;
                    assert!(cache.live.lock().unwrap().building.contains_key(key));
                    Ok::<_, ()>((
                        Arc::new(empty_facts("reentrant")),
                        StructuralFactsCacheOutcome::Extracted,
                    ))
                },
            )
            .unwrap();
        assert!(Arc::ptr_eq(&outer, &inner.unwrap()));
        assert!(cache.live.lock().unwrap().building.is_empty());
    }

    #[test]
    fn structural_facts_cache_reports_exact_materialization_outcomes() {
        let source = "export function demo() {}\n";
        let key = &StructuralSnapshotKey::for_test(source, "typescript");
        let hydrated = StructuralFactsCache::new(&RetentionBudget::for_test_capacity(1024 * 1024));

        assert!(hydrated.get(key).is_none());
        let (facts, outcome) = hydrated.materialize(
            key.clone(),
            || Some(empty_facts(source)),
            || panic!("persisted hydration must avoid extraction"),
        );
        assert!(facts.is_some());
        assert_eq!(outcome, StructuralFactsCacheOutcome::PersistedHydration);
        assert_eq!(hydrated.hydration_count(), 1);
        assert_eq!(hydrated.extraction_count(), 0);

        assert!(hydrated.get(key).is_some());
        assert_eq!(hydrated.hydration_count(), 1);
        assert_eq!(hydrated.extraction_count(), 0);

        // The same bytes under a different grammar are different facts, so
        // they are a different key rather than a hit on this one.
        assert!(
            hydrated
                .get(&StructuralSnapshotKey::for_test(source, "tsx"))
                .is_none()
        );

        let extracted = StructuralFactsCache::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        let (facts, outcome) =
            extracted.materialize(key.clone(), || None, || Some(empty_facts(source)));
        assert!(facts.is_some());
        assert_eq!(outcome, StructuralFactsCacheOutcome::Extracted);
        assert_eq!(extracted.hydration_count(), 0);
        assert_eq!(extracted.extraction_count(), 1);

        // A second view of the same entries answers from them, and counts its
        // own work rather than the first view's.
        let shared = extracted.sharing_entries();
        assert!(shared.get(key).is_some());
        assert_eq!(shared.extraction_count(), 0);

        let unavailable =
            StructuralFactsCache::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        let (facts, outcome) = unavailable.materialize(
            StructuralSnapshotKey::for_test("other\n", "typescript"),
            || None,
            || None,
        );
        assert!(facts.is_none());
        assert_eq!(outcome, StructuralFactsCacheOutcome::Unavailable);
        assert_eq!(unavailable.hydration_count(), 0);
        assert_eq!(unavailable.extraction_count(), 1);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[path = "provider/js_ts_tests_support.rs"]
pub mod js_ts_tests_support;
