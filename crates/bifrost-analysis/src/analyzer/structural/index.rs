//! Immutable snapshot-local postings for structural seed selection.
//!
//! The matcher remains the semantic authority. Every posting is a positive,
//! sound candidate relation over normalized facts; query negatives, regexes,
//! containment, and nested predicates are always verified by the matcher.

use super::facts::FileFacts;
use super::index_query::{
    SourceAnchorGroup, StructuralAccessPathEstimate, StructuralAccessPathKind,
    StructuralAccessRequirements, StructuralPostingEstimate, StructuralPostingTerm,
    supports_exact_role_name_posting,
};
use super::kinds::{NormalizedKind, Role};
use super::provider::{StructuralFactProvider, StructuralFactsCacheOutcome, StructuralIndexCensus};
use crate::ProjectFile;
use crate::analyzer::complete_value_cache::CompleteValueWait;
use crate::analyzer::content_identity::WorkspaceContentIdentity;
use crate::analyzer::invalidation::{
    ArtifactVerdict, ArtifactVerdictLog, DerivedArtifactId, DerivedArtifactKind,
    InvalidationReason, RetentionReason,
};
use crate::analyzer::semantic::ids::StableDigest;
use crate::cancellation::CancellationToken;
use crate::hash::{HashMap, map_with_capacity};
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValueCache};
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, RetainedBytes, RetentionBudget, SelfCharged, SharedAllocation,
};
use rayon::prelude::*;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

// Version 2: `collection_literal` facts plus `iterable`/`elements` role
// postings change derived index content (#2647).
// Version 3: TypeScript `parameter` facts plus their decorator role postings
// change derived index content (#2644).
// Version 4: JSX element/attribute and object-property facts plus their
// tag/attribute/child/key/value role postings change derived index content (#2645).
// Version 5: `module` facts for module and namespace declarations change
// derived index content (#2518).
// Version 6: comment-token and queryable syntax-error facts change the kind
// postings (#4337).
// Version 7: decoded Python regex terms, risk facts, and comparisons add kind
// postings (#4324, #4334).
// Version 8: Python formal-parameter facts add kind postings (#4323).
// Version 10 merges tuple-literal postings (#4330) with Python literal postings
// from the PY14-PY21 lane. Version 11 separately added origin/master vocabulary
// and polynomial Python regex-risk postings (#4324); version 12 combines them.
// Version 13 separates normalized node cardinality from node-and-role work (#5297).
// Version 15 posts resolution-decided selections as possible calls (#22850).
pub const STRUCTURAL_INDEX_REPRESENTATION_VERSION: u32 = 15;
const MAX_INDEX_FILES: usize = 1_000_000;
const MAX_INDEX_FACT_NODES: u64 = 100_000_000;
const MAX_INDEX_SOURCE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const FACT_CANCELLATION_BATCH: usize = 4096;
const SOURCE_CANCELLATION_BATCH: usize = 64 * 1024;
const SOURCE_FILTER_WORDS_PER_FILE: usize = 64;
const MIN_KIND_NAME_POSTING_ROWS: usize = 128;
const BUILD_WORKING_BYTES_MULTIPLIER: u64 = 3;
/// Retained index bytes charged per indexed source byte, and per indexed file.
///
/// The posting arrays, their name keys, and the per-file trigram filter are
/// what a finished index retains, and all three grow with the source. Measured
/// on this repository (release build, warm cache) by building every provider's
/// index with the budget lifted; retained bytes per source byte, and the
/// residual per file once two bytes per source byte are charged:
///
/// | language   | files | source bytes | retained bytes | per source byte |
/// |------------|-------|--------------|----------------|-----------------|
/// | Rust       |  1998 |   64_535_673 |    103_636_999 |            1.61 |
/// | JavaScript |   104 |      999_921 |      2_115_675 |            2.12 |
/// | Python     |    81 |      803_333 |      1_431_105 |            1.78 |
/// | TypeScript |    62 |      423_586 |        859_208 |            2.03 |
/// | Go         |    12 |       69_223 |        162_805 |            2.35 |
/// | C#         |    10 |        7_241 |         26_310 |            3.63 |
/// | Ruby       |    20 |        2_457 |         21_814 |            8.88 |
///
/// The small providers are dominated by their per-file cost, not by their
/// source: one `StructuralIndexFile`, one hash-table slot per posting map, and
/// 512 bytes of trigram filter. Two bytes per source byte plus four kilobytes
/// per file bounds every language measured from above, most closely Go at
/// 1.15x and Rust at 1.32x, so the estimate rejects only what really cannot be
/// retained.
const RETAINED_INDEX_BYTES_PER_SOURCE_BYTE: u64 = 2;
const RETAINED_INDEX_BYTES_PER_FILE: u64 = 4096;
/// The share of the memo budget one provider keeps even when its source is a
/// rounding error of the workspace's.
///
/// The per-file term above dominates a provider with a handful of tiny files:
/// Ruby's twenty files here cost 21_814 retained bytes for 2_457 source bytes,
/// which is 0.004% of this workspace's source and would apportion to under ten
/// kilobytes. A floor keeps a small provider indexed instead of scanning
/// forever, and ten of them cost 10/64 of the memo budget, so the apportioned
/// parts plus the floors stay near one budget rather than one budget per
/// provider.
const MINIMUM_INDEX_BUDGET_DIVISOR: u64 = 64;
/// The share a provider gets when it cannot census itself at all.
///
/// This is the fixed share every provider used before the workspace could size
/// them, kept for third-party providers and for a project whose listing cannot
/// be read.
const UNCENSUSED_INDEX_BUDGET_DIVISOR: u64 = 4;
/// Files whose facts are acquired in parallel per assembly step during index
/// construction; bounds the transient working set the parallel prefetch can
/// hold beyond the provider's own facts cache.
const INDEX_BUILD_ACQUISITION_CHUNK: usize = 256;

/// The identity of one immutable posting set.
///
/// Before #2449 the second field was the project's process-local
/// `analysis_generation()`, so every accepted change in the process retired
/// every language's postings. It is now the content identity of exactly the
/// files this provider indexes: an edit to another language leaves it alone, a
/// no-op update leaves it alone, and a grammar or configuration change rotates
/// it because both are folded into the identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct StructuralIndexKey {
    representation_version: u32,
    content_identity: WorkspaceContentIdentity,
}

impl RetainedBytes for StructuralIndexKey {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
    }
}

impl StructuralIndexKey {
    const ARTIFACT_DOMAIN: &[u8] = b"bifrost-structural-index-key:v1";

    fn new(content_identity: WorkspaceContentIdentity) -> Self {
        Self {
            representation_version: STRUCTURAL_INDEX_REPRESENTATION_VERSION,
            content_identity,
        }
    }

    fn artifact(self) -> DerivedArtifactId {
        let mut hasher = CanonicalHasher::new(Self::ARTIFACT_DOMAIN);
        hasher.field(
            "representation_version",
            &self.representation_version.to_be_bytes(),
        );
        hasher.field("content", self.content_identity.digest().as_bytes());
        DerivedArtifactId::new(
            DerivedArtifactKind::StructuralIndex,
            StableDigest::from_array(hasher.finish()),
        )
    }
}

#[derive(Debug, Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FactAddress {
    pub file: u32,
    pub fact: u32,
}

#[derive(Debug, Clone)]
pub struct StructuralIndexFile {
    pub file: ProjectFile,
    /// Digest of the selected structural facts from the build snapshot.
    pub selection_digest: StableDigest,
    pub source_bytes: u64,
    /// Normalized node count; node IDs occupy `0..node_count`.
    pub node_count: u32,
    /// Bounded extraction work: `FileFacts::work_item_count()` (nodes + roles).
    pub fact_nodes: u32,
    /// The file's recovered regions (#3777). A node recovery removed has no
    /// posting, so an empty candidate set is not a complete answer for a file
    /// whose regions could hide the selection. Empty for almost every file.
    pub recovered_regions: Box<[super::facts::RecoveredRegion]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RolePostingKey {
    role: Role,
    value: Box<str>,
    keyword: bool,
}

type KindNamePostings = HashMap<Box<str>, Vec<(NormalizedKind, Box<[FactAddress]>)>>;
type MutableKindNamePostings = HashMap<Box<str>, Vec<(NormalizedKind, Vec<FactAddress>)>>;

// The common, unread-free case has exactly the old recovered-files footprint.
// Extra allocations exist only when a file actually has unread item regions.
#[derive(Debug)]
struct UnreadItemFile {
    file_id: u32,
    regions: Box<[crate::analyzer::Range]>,
}

#[derive(Debug)]
struct CoverageWithUnread {
    recovered: Box<[u32]>,
    unread: Box<[UnreadItemFile]>,
}

#[derive(Debug)]
enum CoverageIndex {
    RecoveredOnly(Box<[u32]>),
    WithUnread(Box<CoverageWithUnread>),
}

impl CoverageIndex {
    fn recovered(&self) -> &[u32] {
        match self {
            Self::RecoveredOnly(ids) => ids,
            Self::WithUnread(coverage) => &coverage.recovered,
        }
    }

    fn unread(&self) -> &[UnreadItemFile] {
        match self {
            Self::RecoveredOnly(_) => &[],
            Self::WithUnread(coverage) => &coverage.unread,
        }
    }
}

#[derive(Debug)]
pub struct SnapshotStructuralIndex {
    charge: AllocationCharge,
    content_identity: WorkspaceContentIdentity,
    files: Box<[StructuralIndexFile]>,
    file_ids: HashMap<ProjectFile, u32>,
    kind_postings: HashMap<NormalizedKind, Box<[FactAddress]>>,
    name_postings: HashMap<Box<str>, Box<[FactAddress]>>,
    /// Only combinations that are strictly narrower than their name posting.
    /// A name used by exactly one actual kind is already represented optimally
    /// by `name_postings` and is not duplicated here.
    kind_name_postings: KindNamePostings,
    role_postings: HashMap<RolePostingKey, Box<[FactAddress]>>,
    source_trigram_filters: Box<[u64]>,
    /// Ids of the files that carry recovered regions (#3777). A node that
    /// syntax recovery removed has no posting, so no candidate set can name
    /// these files; a query that visits only candidate files adds them.
    coverage: CoverageIndex,
    fact_nodes: u64,
    /// Raw: compared with `max_retained_bytes`, unchanged until the R follow-up.
    retained_bytes: u64,
    /// Allocated: the region charge.
    allocated_bytes: u64,
}

impl SelfCharged for SnapshotStructuralIndex {
    fn allocation_charge(&self) -> &AllocationCharge {
        &self.charge
    }
}

impl SnapshotStructuralIndex {
    /// Every path with an exact-name posting, before kind, role or other
    /// posting intersections. The answer includes the file's selected facts.
    pub fn exact_name_inventory(&self, name: &str) -> (StableDigest, Vec<ProjectFile>) {
        let mut hasher = CanonicalHasher::new(b"bifrost-structural-exact-name-inventory:v1");
        let mut paths = Vec::new();
        let mut previous = None;
        if let Some(posting) = self.name_postings.get(name) {
            for address in posting.iter() {
                if previous == Some(address.file) {
                    continue;
                }
                previous = Some(address.file);
                let file = &self.files[address.file as usize];
                hasher.field(
                    "path",
                    brokk_bifrost_core::path_utils::rel_path_string(&file.file).as_bytes(),
                );
                hasher.field("facts", file.selection_digest.as_bytes());
                paths.push(file.file.clone());
            }
        }
        (StableDigest::from_array(hasher.finish()), paths)
    }

    /// Every path with this role-name posting and its selected facts.
    pub fn role_name_inventory(
        &self,
        role: Role,
        value: &str,
        keyword: bool,
    ) -> (StableDigest, Vec<ProjectFile>) {
        let mut hasher = CanonicalHasher::new(b"bifrost-structural-role-name-inventory:v1");
        let mut paths = Vec::new();
        let mut previous = None;
        if let Some(posting) = self.role_postings.get(&RolePostingKey {
            role,
            value: value.into(),
            keyword,
        }) {
            for address in posting.iter() {
                if previous == Some(address.file) {
                    continue;
                }
                previous = Some(address.file);
                let file = &self.files[address.file as usize];
                hasher.field(
                    "path",
                    brokk_bifrost_core::path_utils::rel_path_string(&file.file).as_bytes(),
                );
                hasher.field("facts", file.selection_digest.as_bytes());
                paths.push(file.file.clone());
            }
        }
        (StableDigest::from_array(hasher.finish()), paths)
    }

    /// Every recovered path, including one with no candidate fact.
    pub fn recovered_inventory(&self) -> (StableDigest, Vec<ProjectFile>) {
        let mut hasher = CanonicalHasher::new(b"bifrost-structural-recovered-inventory:v1");
        let mut paths = Vec::with_capacity(self.coverage.recovered().len());
        for id in self.coverage.recovered().iter() {
            let file = &self.files[*id as usize];
            hasher.field(
                "path",
                brokk_bifrost_core::path_utils::rel_path_string(&file.file).as_bytes(),
            );
            hasher.field("facts", file.selection_digest.as_bytes());
            paths.push(file.file.clone());
        }
        (StableDigest::from_array(hasher.finish()), paths)
    }

    pub fn unread_item_inventory(&self) -> (StableDigest, Vec<ProjectFile>) {
        let mut hasher = CanonicalHasher::new(b"bifrost-structural-unread-item-inventory:v1");
        let mut paths = Vec::with_capacity(self.coverage.unread().len());
        for entry in self.coverage.unread() {
            let file = &self.files[entry.file_id as usize];
            hasher.field(
                "path",
                brokk_bifrost_core::path_utils::rel_path_string(&file.file).as_bytes(),
            );
            hasher.field("facts", file.selection_digest.as_bytes());
            for range in &entry.regions {
                hasher.field("start", &(range.start_byte as u64).to_be_bytes());
                hasher.field("end", &(range.end_byte as u64).to_be_bytes());
            }
            paths.push(file.file.clone());
        }
        (StableDigest::from_array(hasher.finish()), paths)
    }

    pub fn files_with_unread_item_regions(&self) -> impl Iterator<Item = &ProjectFile> {
        self.coverage
            .unread()
            .iter()
            .map(|entry| &self.files[entry.file_id as usize].file)
    }

    pub fn unread_item_regions(&self, file: &ProjectFile) -> &[crate::analyzer::Range] {
        let Some(id) = self.file_ids.get(file) else {
            return &[];
        };
        let entries = self.coverage.unread();
        entries
            .binary_search_by_key(id, |entry| entry.file_id)
            .map_or(&[], |position| &entries[position].regions)
    }

    pub const fn content_identity(&self) -> WorkspaceContentIdentity {
        self.content_identity
    }

    pub fn file(&self, file: &ProjectFile) -> Option<&StructuralIndexFile> {
        let id = self.file_ids.get(file).copied()?;
        self.files.get(id as usize)
    }

    pub fn retained_bytes(&self) -> u64 {
        self.retained_bytes
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// The indexed files that carry recovered regions, in file-id order.
    pub fn files_with_recovered_regions(&self) -> impl Iterator<Item = &ProjectFile> {
        self.coverage
            .recovered()
            .iter()
            .map(|id| &self.files[*id as usize].file)
    }

    /// Returns false only when at least one required anchor group has every
    /// alternative definitely absent from the indexed source. Hash collisions
    /// can return true for an absent anchor, in which case the caller
    /// verifies with `str::contains`.
    pub fn source_may_contain(
        &self,
        file: &ProjectFile,
        required_anchors: &[SourceAnchorGroup],
    ) -> Option<bool> {
        let file_id = self.file_ids.get(file).copied()? as usize;
        let start = file_id.checked_mul(SOURCE_FILTER_WORDS_PER_FILE)?;
        let end = start.checked_add(SOURCE_FILTER_WORDS_PER_FILE)?;
        let filter = self.source_trigram_filters.get(start..end)?;
        Some(required_anchors.iter().all(|group| {
            group
                .alternatives()
                .iter()
                .any(|anchor| trigram_filter_may_contain(filter, anchor.as_bytes()))
        }))
    }

    pub fn select(
        &self,
        requirements: &StructuralAccessRequirements,
        scoped_files: Option<&[ProjectFile]>,
        source_verification_required: bool,
        cache_ready_before_lookup: bool,
        cancellation: &CancellationToken,
    ) -> Result<Option<StructuralCandidateSet>, &'static str> {
        if requirements.terms().is_empty() {
            return Ok(None);
        }
        let (scoped_ids, scoped_file_count, scoped_fact_nodes, full_provider_scope) =
            if let Some(scoped_files) = scoped_files {
                let mut scoped_ids = Vec::with_capacity(scoped_files.len());
                let mut scoped_fact_nodes = 0u64;
                for (index, file) in scoped_files.iter().enumerate() {
                    if index % FACT_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
                        return Err("structural index selection cancelled");
                    }
                    let Some(id) = self.file_ids.get(file).copied() else {
                        return Err("snapshot index does not contain a scoped provider file");
                    };
                    scoped_ids.push(id);
                    scoped_fact_nodes = scoped_fact_nodes
                        .saturating_add(u64::from(self.files[id as usize].fact_nodes));
                }
                scoped_ids.sort_unstable();
                scoped_ids.dedup();
                let full_provider_scope = scoped_ids.len() == self.files.len()
                    && scoped_ids
                        .iter()
                        .copied()
                        .enumerate()
                        .all(|(index, file)| usize::try_from(file).ok() == Some(index));
                (
                    scoped_ids,
                    scoped_files.len(),
                    scoped_fact_nodes,
                    full_provider_scope,
                )
            } else {
                (Vec::new(), self.files.len(), self.fact_nodes, true)
            };

        let mut terms =
            self.selection_terms(requirements, &scoped_ids, full_provider_scope, cancellation)?;
        terms.sort_by(|left, right| {
            left.estimated_rows
                .cmp(&right.estimated_rows)
                .then_with(|| left.label.cmp(right.label))
        });
        let selected_label = terms
            .iter()
            .map(|term| term.label)
            .collect::<Vec<_>>()
            .join("+");
        let mut selected = terms
            .first()
            .map(|term| term.materialize(&scoped_ids, cancellation))
            .transpose()?
            .unwrap_or_default();
        for term in terms.iter().skip(1) {
            let mut examined = 0usize;
            let mut cancelled = false;
            selected.retain(|address| {
                if examined.is_multiple_of(FACT_CANCELLATION_BATCH) && cancellation.is_cancelled() {
                    cancelled = true;
                }
                examined = examined.saturating_add(1);
                !cancelled && term.contains(*address)
            });
            if cancelled || cancellation.is_cancelled() {
                return Err("structural index selection cancelled");
            }
            if selected.is_empty() {
                break;
            }
        }

        let mut by_file: HashMap<ProjectFile, Vec<u32>> = HashMap::default();
        for address in &selected {
            by_file
                .entry(self.files[address.file as usize].file.clone())
                .or_default()
                .push(address.fact);
        }
        let estimate = StructuralAccessPathEstimate {
            kind: StructuralAccessPathKind::Posting,
            provider_files: self.files.len() as u64,
            scoped_files: scoped_file_count as u64,
            scoped_fact_nodes,
            candidate_files: by_file.len() as u64,
            candidate_facts: selected.len() as u64,
            selected_terms: terms
                .iter()
                .map(|term| StructuralPostingEstimate {
                    label: term.label,
                    candidate_facts: term.estimated_rows,
                })
                .collect(),
            source_verification_required,
            cache_ready_before_lookup,
        };
        Ok(Some(StructuralCandidateSet {
            selected: selected_label,
            estimate,
            by_file,
        }))
    }

    fn selection_terms<'a>(
        &'a self,
        requirements: &'a StructuralAccessRequirements,
        scoped_files: &[u32],
        full_provider_scope: bool,
        cancellation: &CancellationToken,
    ) -> Result<Vec<SelectionTerm<'a>>, &'static str> {
        let kinds = requirements.terms().iter().find_map(|term| match term {
            StructuralPostingTerm::Kinds(kinds) => Some(kinds.as_slice()),
            _ => None,
        });
        let exact_names = requirements.terms().iter().find_map(|term| match term {
            StructuralPostingTerm::ExactName(names) => Some(names.as_slice()),
            _ => None,
        });
        let combined = if let Some((kinds, names)) = kinds.zip(exact_names) {
            self.kind_name_term(
                kinds,
                names,
                scoped_files,
                full_provider_scope,
                cancellation,
            )?
        } else {
            None
        };
        let uses_combined = combined.is_some();

        let mut terms = Vec::with_capacity(requirements.terms().len());
        if let Some(combined) = combined {
            terms.push(combined);
        }
        for term in requirements.terms() {
            if uses_combined
                && matches!(
                    term,
                    StructuralPostingTerm::Kinds(_) | StructuralPostingTerm::ExactName(_)
                )
            {
                continue;
            }
            terms.push(self.term(term, scoped_files, full_provider_scope, cancellation)?);
        }
        Ok(terms)
    }

    fn kind_name_term<'a>(
        &'a self,
        requested_kinds: &[NormalizedKind],
        names: &[String],
        scoped_files: &[u32],
        full_provider_scope: bool,
        cancellation: &CancellationToken,
    ) -> Result<Option<SelectionTerm<'a>>, &'static str> {
        // Names whose sole actual kind matches are represented only by
        // `name_postings`, so the combined term is sound only when every
        // requested name has a kind/name combination; otherwise fall back to
        // the separate kind and name terms.
        let mut postings = Vec::new();
        for name in names {
            let Some(combinations) = self.kind_name_postings.get(name.as_str()) else {
                return Ok(None);
            };
            postings.extend(
                combinations
                    .iter()
                    .filter(|(kind, _)| {
                        requested_kinds
                            .iter()
                            .any(|requested| kind.satisfies(*requested))
                    })
                    .map(|(_, posting)| posting.as_ref()),
            );
        }
        SelectionTerm::new(
            "kind_name",
            postings,
            scoped_files,
            full_provider_scope,
            cancellation,
        )
        .map(Some)
    }

    fn term<'a>(
        &'a self,
        term: &StructuralPostingTerm,
        scoped_files: &[u32],
        full_provider_scope: bool,
        cancellation: &CancellationToken,
    ) -> Result<SelectionTerm<'a>, &'static str> {
        let postings = match term {
            StructuralPostingTerm::Kinds(kinds) => self
                .kind_postings
                .iter()
                .filter(|(actual, _)| kinds.iter().any(|requested| actual.satisfies(*requested)))
                .map(|(_, posting)| posting.as_ref())
                .collect(),
            StructuralPostingTerm::ExactName(names) => names
                .iter()
                .filter_map(|name| self.name_postings.get(name.as_str()))
                .map(|posting| posting.as_ref())
                .collect(),
            StructuralPostingTerm::RoleName { role, names } => names
                .iter()
                .filter_map(|name| {
                    self.role_postings.get(&RolePostingKey {
                        role: *role,
                        value: name.as_str().into(),
                        keyword: false,
                    })
                })
                .map(|posting| posting.as_ref())
                .collect(),
            StructuralPostingTerm::KwargKeyword(keyword) => self
                .role_postings
                .get(&RolePostingKey {
                    role: Role::Kwarg,
                    value: keyword.as_str().into(),
                    keyword: true,
                })
                .map(|posting| vec![posting.as_ref()])
                .unwrap_or_default(),
        };
        SelectionTerm::new(
            term.label(),
            postings,
            scoped_files,
            full_provider_scope,
            cancellation,
        )
    }
}

struct SelectionTerm<'a> {
    label: &'static str,
    postings: Vec<ScopedPosting<'a>>,
    estimated_rows: u64,
}

enum ScopedPosting<'a> {
    Full(&'a [FactAddress]),
    Filtered(Vec<FactAddress>),
}

impl ScopedPosting<'_> {
    fn as_slice(&self) -> &[FactAddress] {
        match self {
            Self::Full(posting) => posting,
            Self::Filtered(posting) => posting,
        }
    }
}

impl<'a> SelectionTerm<'a> {
    fn new(
        label: &'static str,
        postings: Vec<&'a [FactAddress]>,
        scoped_files: &[u32],
        full_provider_scope: bool,
        cancellation: &CancellationToken,
    ) -> Result<Self, &'static str> {
        let mut scoped_postings = Vec::with_capacity(postings.len());
        for posting in postings {
            let posting = if full_provider_scope {
                ScopedPosting::Full(posting)
            } else {
                let Some(rows) = scoped_posting_rows(posting, scoped_files, cancellation) else {
                    return Err("structural index selection cancelled");
                };
                ScopedPosting::Filtered(rows)
            };
            scoped_postings.push(posting);
        }
        let postings = scoped_postings;
        let estimated_rows = postings.iter().fold(0u64, |total, posting| {
            total.saturating_add(posting.as_slice().len() as u64)
        });
        Ok(Self {
            label,
            postings,
            estimated_rows,
        })
    }

    fn contains(&self, address: FactAddress) -> bool {
        self.postings
            .iter()
            .any(|posting| posting.as_slice().binary_search(&address).is_ok())
    }

    fn materialize(
        &self,
        _scoped_files: &[u32],
        cancellation: &CancellationToken,
    ) -> Result<Vec<FactAddress>, &'static str> {
        let capacity = usize::try_from(self.estimated_rows)
            .map_err(|_| "structural candidate cardinality exceeds platform limit")?;
        let mut rows = Vec::with_capacity(capacity);
        let mut positions = vec![0usize; self.postings.len()];
        loop {
            let next = self
                .postings
                .iter()
                .zip(&positions)
                .filter_map(|(posting, &position)| posting.as_slice().get(position).copied())
                .min();
            let Some(next) = next else {
                break;
            };
            if rows.last().copied() != Some(next) {
                rows.push(next);
                if rows.len() % FACT_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
                    return Err("structural index selection cancelled");
                }
            }
            for (posting, position) in self.postings.iter().zip(&mut positions) {
                while posting.as_slice().get(*position).copied() == Some(next) {
                    *position += 1;
                }
            }
        }
        if cancellation.is_cancelled() {
            Err("structural index selection cancelled")
        } else {
            Ok(rows)
        }
    }
}

#[inline]
fn trigram_filter_positions(trigram: &[u8]) -> [usize; 2] {
    debug_assert_eq!(trigram.len(), 3);
    let packed =
        usize::from(trigram[0]) | (usize::from(trigram[1]) << 8) | (usize::from(trigram[2]) << 16);
    let bit_count = SOURCE_FILTER_WORDS_PER_FILE * u64::BITS as usize;
    debug_assert!(bit_count.is_power_of_two());
    [packed & (bit_count - 1), (packed >> 12) & (bit_count - 1)]
}

fn insert_source_trigrams(
    filter: &mut [u64],
    source: &[u8],
    cancellation: &CancellationToken,
) -> bool {
    debug_assert_eq!(filter.len(), SOURCE_FILTER_WORDS_PER_FILE);
    for (index, trigram) in source.windows(3).enumerate() {
        if index % SOURCE_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
            return false;
        }
        for bit in trigram_filter_positions(trigram) {
            filter[bit / u64::BITS as usize] |= 1u64 << (bit % u64::BITS as usize);
        }
    }
    !cancellation.is_cancelled()
}

fn trigram_filter_may_contain(filter: &[u64], anchor: &[u8]) -> bool {
    if anchor.len() < 3 {
        return true;
    }
    anchor.windows(3).all(|trigram| {
        trigram_filter_positions(trigram).into_iter().all(|bit| {
            filter
                .get(bit / u64::BITS as usize)
                .is_some_and(|word| word & (1u64 << (bit % u64::BITS as usize)) != 0)
        })
    })
}

fn scoped_posting_rows(
    posting: &[FactAddress],
    scoped_files: &[u32],
    cancellation: &CancellationToken,
) -> Option<Vec<FactAddress>> {
    let mut rows = Vec::new();
    let mut scope_index = 0usize;
    for (index, &address) in posting.iter().enumerate() {
        if index.is_multiple_of(FACT_CANCELLATION_BATCH) && cancellation.is_cancelled() {
            return None;
        }
        while scoped_files
            .get(scope_index)
            .is_some_and(|file| *file < address.file)
        {
            scope_index += 1;
        }
        let Some(&scoped_file) = scoped_files.get(scope_index) else {
            break;
        };
        if scoped_file == address.file {
            rows.push(address);
        }
    }
    (!cancellation.is_cancelled()).then_some(rows)
}

#[derive(Debug)]
pub struct StructuralCandidateSet {
    pub selected: String,
    pub estimate: StructuralAccessPathEstimate,
    by_file: HashMap<ProjectFile, Vec<u32>>,
}

impl StructuralCandidateSet {
    pub fn facts_for(&self, file: &ProjectFile) -> &[u32] {
        self.by_file.get(file).map_or(&[], Vec::as_slice)
    }

    pub fn files(&self) -> impl Iterator<Item = &ProjectFile> {
        self.by_file.keys()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StructuralIndexBuildMetrics {
    pub files: u64,
    pub source_bytes: u64,
    pub fact_nodes: u64,
    pub facts_bytes: u64,
    pub memory_hits: u64,
    pub persisted_hydrations: u64,
    pub extractions: u64,
    pub unavailable: u64,
    pub unknown_outcomes: u64,
    pub elapsed_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuralIndexLifecycle {
    Hit,
    Built,
}

pub enum StructuralIndexAcquisition {
    Ready {
        index: Arc<SnapshotStructuralIndex>,
        lifecycle: StructuralIndexLifecycle,
        wait: CompleteValueWait,
        build: StructuralIndexBuildMetrics,
    },
    Unavailable {
        reason: Arc<str>,
        wait: CompleteValueWait,
        build: StructuralIndexBuildMetrics,
    },
    Cancelled {
        wait: CompleteValueWait,
        build: StructuralIndexBuildMetrics,
    },
}

/// Snapshot-owned complete postings, keyed by the content they were built from.
///
/// The cache outlives an analyzer update (#2449): `from_state` hands the next
/// generation this same cache instead of an empty one, because a key nothing
/// asks for again is retired by the byte budget rather than by a rotation that
/// also discards the keys that are still exact.
#[derive(Clone)]
pub struct SnapshotStructuralIndexCache {
    complete: BudgetedValueCache<StructuralIndexKey, SharedAllocation<SnapshotStructuralIndex>>,
    budget: RetentionBudget,
    /// The construction limit apportioned between structural providers.
    /// A provider's census determines its share before a build starts.
    construction_budget_bytes: u64,
    auto_reuse_content: Arc<Mutex<Option<WorkspaceContentIdentity>>>,
    rejected: Arc<Mutex<Option<StructuralIndexRejection>>>,
    verdicts: Arc<ArtifactVerdictLog>,
}

/// What one provider's posting index would cost, and what it is allowed to
/// cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProviderIndexBudget {
    estimated_retained_bytes: u64,
    max_retained_bytes: u64,
    share_bytes: u64,
}

/// Size one provider's posting index against the workspace it indexes.
///
/// A fixed per-provider share made the budget wrong in both directions on this
/// repository (#2879): 64 MiB was thirteen times what nine of the ten
/// providers retained together, and two thirds of what the Rust provider
/// needed, so the one index worth having was the one rejected.
///
/// The apportioned term gives a provider the share of the memo budget its own
/// source is of the workspace's, so the apportioned parts sum to exactly one
/// memo budget however many providers there are. The floor keeps a provider
/// whose index costs per file rather than per byte from being apportioned out
/// of existence, and adds at most one sixty-fourth of the budget per provider
/// on top. The source estimate caps the ordinary index cost. During a build,
/// the actual sparse unread-region inventory extends that estimate by its own
/// retained bytes, still capped by the provider's share.
fn provider_index_budget(
    memo_budget_bytes: u64,
    census: StructuralIndexCensus,
) -> ProviderIndexBudget {
    let estimated_retained_bytes = census
        .source_bytes
        .saturating_mul(RETAINED_INDEX_BYTES_PER_SOURCE_BYTE)
        .saturating_add(census.files.saturating_mul(RETAINED_INDEX_BYTES_PER_FILE));
    // A provider's own source is part of the workspace's, so the share is at
    // most one even when a stale listing says otherwise; a workspace with no
    // source at all apportions nothing and leaves the floor to decide.
    let workspace_source_bytes = census
        .workspace_source_bytes
        .max(census.source_bytes)
        .max(1);
    let apportioned =
        memo_budget_bytes.saturating_mul(census.source_bytes) / workspace_source_bytes;
    ProviderIndexBudget {
        estimated_retained_bytes,
        max_retained_bytes: estimated_retained_bytes
            .min(apportioned.max(memo_budget_bytes / MINIMUM_INDEX_BUDGET_DIVISOR)),
        share_bytes: apportioned.max(memo_budget_bytes / MINIMUM_INDEX_BUDGET_DIVISOR),
    }
}

/// Request-scoped structural-index lifecycle shared by serial and parallel
/// seed branches. Deferred Auto observations are published only after the
/// whole request finishes, and the workspace content the selection was made
/// against remains guarded through replay and rendering.
#[derive(Clone, Default)]
pub struct QueryStructuralIndexSession {
    deferred_auto:
        Arc<Mutex<HashMap<(usize, WorkspaceContentIdentity), SnapshotStructuralIndexCache>>>,
    selected_content: Arc<Mutex<Option<WorkspaceContentIdentity>>>,
    inconsistent_selection: Arc<AtomicBool>,
}

impl QueryStructuralIndexSession {
    pub fn defer_auto_build(
        &self,
        cache: &SnapshotStructuralIndexCache,
        content_identity: WorkspaceContentIdentity,
    ) {
        self.deferred_auto
            .lock()
            .expect("structural index Auto deferral lock poisoned")
            .entry((cache.owner_identity(), content_identity))
            .or_insert_with(|| cache.clone());
    }

    pub fn publish_auto_observations(&self) {
        let deferred = std::mem::take(
            &mut *self
                .deferred_auto
                .lock()
                .expect("structural index Auto deferral lock poisoned"),
        );
        for ((_, content_identity), cache) in deferred {
            cache.record_auto_reuse_opportunity(content_identity);
        }
    }

    pub fn record_selection(&self, content_identity: WorkspaceContentIdentity) {
        let mut selected = self
            .selected_content
            .lock()
            .expect("structural index content guard lock poisoned");
        match *selected {
            Some(existing) if existing != content_identity => {
                self.inconsistent_selection.store(true, Ordering::Release);
            }
            Some(_) => {}
            None => *selected = Some(content_identity),
        }
    }

    pub fn selections_are_current(
        &self,
        is_current: impl FnOnce(WorkspaceContentIdentity) -> bool,
    ) -> bool {
        if self.inconsistent_selection.load(Ordering::Acquire) {
            return false;
        }
        self.selected_content
            .lock()
            .expect("structural index content guard lock poisoned")
            .is_none_or(is_current)
    }
}

#[derive(Debug, Clone)]
struct StructuralIndexRejection {
    key: StructuralIndexKey,
    reason: Arc<str>,
}

impl SnapshotStructuralIndexCache {
    /// Keep the provider's construction limit while charging retained values
    /// to the process owner's budget.
    pub fn new_with_budget(construction_budget_bytes: u64, budget: &RetentionBudget) -> Self {
        Self {
            complete: BudgetedValueCache::new(budget.region("analysis.structural_index", None)),
            budget: budget.clone(),
            construction_budget_bytes,
            auto_reuse_content: Arc::new(Mutex::new(None)),
            rejected: Arc::new(Mutex::new(None)),
            verdicts: Arc::new(ArtifactVerdictLog::default()),
        }
    }

    #[cfg(test)]
    pub fn new(construction_budget_bytes: u64) -> Self {
        Self::new_with_budget(construction_budget_bytes, &RetentionBudget::for_tests())
    }

    pub fn verdicts(&self) -> &ArtifactVerdictLog {
        &self.verdicts
    }

    fn rejection_for(&self, key: StructuralIndexKey) -> Option<Arc<str>> {
        self.rejected
            .lock()
            .expect("structural index rejection lock poisoned")
            .as_ref()
            .filter(|rejection| rejection.key == key)
            .map(|rejection| Arc::clone(&rejection.reason))
    }

    /// Retain the most recent rejection.
    ///
    /// Source generations were ordered, so the old rule kept the newest by
    /// comparison. Content identities are not ordered and must not be: the
    /// question a rejection answers is "did the build for *this exact* content
    /// fail", and `rejection_for` already compares the whole key, so the last
    /// writer is the right one to keep.
    fn record_rejection(&self, key: StructuralIndexKey, reason: Arc<str>) {
        *self
            .rejected
            .lock()
            .expect("structural index rejection lock poisoned") =
            Some(StructuralIndexRejection { key, reason });
    }

    pub fn acquire(
        &self,
        provider: &dyn StructuralFactProvider,
        cancellation: &CancellationToken,
    ) -> StructuralIndexAcquisition {
        let Some(content_identity) = provider.structural_content_identity() else {
            self.verdicts.record(ArtifactVerdict::Invalidated(
                InvalidationReason::ContentIdentityEvidenceMissing {
                    artifact: StructuralIndexKey::new(WorkspaceContentIdentity::unattested())
                        .artifact(),
                },
            ));
            return StructuralIndexAcquisition::Unavailable {
                reason: Arc::from(
                    "structural provider states no content identity for its analyzed files",
                ),
                wait: CompleteValueWait::default(),
                build: StructuralIndexBuildMetrics::default(),
            };
        };
        let key = StructuralIndexKey::new(content_identity);
        if let Some(reason) = self.rejection_for(key) {
            return StructuralIndexAcquisition::Unavailable {
                reason,
                wait: CompleteValueWait::default(),
                build: StructuralIndexBuildMetrics::default(),
            };
        }
        let (acquisition, wait) = self.complete.acquire(&key, cancellation);
        match acquisition {
            BudgetedValueAcquisition::Cached { value } => {
                self.verdicts.record(ArtifactVerdict::Retained(
                    RetentionReason::InputsUnchanged {
                        artifact: key.artifact(),
                    },
                ));
                StructuralIndexAcquisition::Ready {
                    index: Arc::clone(value.arc()),
                    lifecycle: StructuralIndexLifecycle::Hit,
                    wait,
                    build: StructuralIndexBuildMetrics::default(),
                }
            }
            BudgetedValueAcquisition::Cancelled => StructuralIndexAcquisition::Cancelled {
                wait,
                build: StructuralIndexBuildMetrics::default(),
            },
            BudgetedValueAcquisition::Rejected => StructuralIndexAcquisition::Unavailable {
                reason: self.rejection_for(key).unwrap_or_else(|| {
                    Arc::from("structural index construction rejected by same-key leader")
                }),
                wait,
                build: StructuralIndexBuildMetrics::default(),
            },
            BudgetedValueAcquisition::Leader { permit } => {
                if let Some(reason) = self.rejection_for(key) {
                    permit.publish_rejected();
                    return StructuralIndexAcquisition::Unavailable {
                        reason,
                        wait,
                        build: StructuralIndexBuildMetrics::default(),
                    };
                }
                self.verdicts.record(ArtifactVerdict::Invalidated(
                    InvalidationReason::NoRetainedArtifact {
                        artifact: key.artifact(),
                    },
                ));
                let mut files = provider.structural_files();
                files.sort();
                files.dedup();
                // Size this provider's budget against the workspace it shares,
                // and do not spend a whole-snapshot build on postings that
                // budget could never retain. The census prices the same files
                // the build would walk, so a provider whose index cannot fit
                // is rejected here for zero build work rather than after the
                // build measures the finished index (#2879).
                let (max_retained_bytes, share_bytes) = match provider
                    .structural_index_census(&files)
                {
                    Some(census) => {
                        let budget = provider_index_budget(self.construction_budget_bytes, census);
                        crate::profiling::note_with(|| {
                            format!(
                                "structural-index preflight language={:?} census={census:?} \
                                 budget={budget:?}",
                                provider.structural_language()
                            )
                        });
                        if budget.estimated_retained_bytes > budget.max_retained_bytes {
                            let reason: Arc<str> = Arc::from(format!(
                                "structural index estimated retained-byte limit exceeded: \
                                 {} estimated for {} files and {} source bytes exceeds the {} \
                                 byte budget this provider holds of {} shared bytes",
                                budget.estimated_retained_bytes,
                                census.files,
                                census.source_bytes,
                                budget.max_retained_bytes,
                                self.construction_budget_bytes
                            ));
                            self.record_rejection(key, Arc::clone(&reason));
                            permit.publish_rejected();
                            return StructuralIndexAcquisition::Unavailable {
                                reason,
                                wait,
                                build: StructuralIndexBuildMetrics::default(),
                            };
                        }
                        (budget.max_retained_bytes, budget.share_bytes)
                    }
                    None => {
                        let limit =
                            self.construction_budget_bytes / UNCENSUSED_INDEX_BUDGET_DIVISOR;
                        (limit, limit)
                    }
                };
                match build_index(
                    provider,
                    files,
                    cancellation,
                    max_retained_bytes,
                    share_bytes,
                    key.content_identity,
                ) {
                    Ok((_index, build)) if cancellation.is_cancelled() => {
                        StructuralIndexAcquisition::Cancelled { wait, build }
                    }
                    Ok((_index, build))
                        if provider.structural_content_identity() != Some(key.content_identity) =>
                    {
                        let reason: Arc<str> = Arc::from(
                            "structural analyzed content changed during index construction",
                        );
                        self.record_rejection(key, Arc::clone(&reason));
                        permit.publish_rejected();
                        StructuralIndexAcquisition::Unavailable {
                            reason,
                            wait,
                            build,
                        }
                    }
                    Ok((mut index, build)) => {
                        index.charge = AllocationCharge::acquire(
                            &self.budget,
                            index.allocated_bytes.min(usize::MAX as u64) as usize,
                        );
                        let index = Arc::new(index);
                        let shared = SharedAllocation::new(Arc::clone(&index));
                        if index.allocation_charge().is_charged() {
                            permit.publish_complete(shared);
                        } else {
                            permit.publish_request_owned(shared);
                        }
                        StructuralIndexAcquisition::Ready {
                            index,
                            lifecycle: StructuralIndexLifecycle::Built,
                            wait,
                            build,
                        }
                    }
                    Err(BuildFailure::Cancelled { metrics }) => {
                        StructuralIndexAcquisition::Cancelled {
                            wait,
                            build: metrics,
                        }
                    }
                    Err(BuildFailure::Unavailable { reason, metrics }) => {
                        self.record_rejection(key, Arc::clone(&reason));
                        permit.publish_rejected();
                        StructuralIndexAcquisition::Unavailable {
                            reason,
                            wait,
                            build: metrics,
                        }
                    }
                }
            }
        }
    }

    pub fn get_ready(
        &self,
        content_identity: WorkspaceContentIdentity,
        cancellation: &CancellationToken,
    ) -> Option<Arc<SnapshotStructuralIndex>> {
        let ready = self
            .complete
            .get_ready(&StructuralIndexKey::new(content_identity), cancellation);
        self.verdicts.record(match ready {
            Some(_) => ArtifactVerdict::Retained(RetentionReason::InputsUnchanged {
                artifact: StructuralIndexKey::new(content_identity).artifact(),
            }),
            None => ArtifactVerdict::Invalidated(InvalidationReason::NoRetainedArtifact {
                artifact: StructuralIndexKey::new(content_identity).artifact(),
            }),
        });
        ready.map(|value| Arc::clone(value.arc()))
    }

    /// Auto avoids paying a whole-snapshot construction cost for a query that
    /// may run only once. The first viable request records reuse interest and
    /// scans; a subsequent request may build. Forced indexed tests bypass this
    /// policy and exercise construction directly.
    pub fn auto_reuse_observed(&self, content_identity: WorkspaceContentIdentity) -> bool {
        *self
            .auto_reuse_content
            .lock()
            .expect("structural index Auto reuse lock poisoned")
            == Some(content_identity)
    }

    /// Whether a build for exactly this content is already running.
    ///
    /// A request that asks this has a cheaper answer available -- the scan the
    /// index would have accelerated -- so it takes the scan instead of parking
    /// behind a whole-snapshot build it did not start (#2879).
    pub fn build_in_flight(&self, content_identity: WorkspaceContentIdentity) -> bool {
        self.complete
            .build_in_flight(&StructuralIndexKey::new(content_identity))
    }

    /// Whether a structural query has asked this provider's index to be reused
    /// and nothing has answered yet: no retained index, and no deterministic
    /// rejection.
    ///
    /// This is what the background warm builds and what leaves an analyzer
    /// generation not yet warm. It is deliberately not "has an index": a
    /// provider nothing has queried has nothing outstanding, and a provider
    /// whose index was rejected for its budget has been answered.
    pub fn auto_build_outstanding(&self, content_identity: WorkspaceContentIdentity) -> bool {
        let key = StructuralIndexKey::new(content_identity);
        self.auto_reuse_observed(content_identity)
            && self.rejection_for(key).is_none()
            && self
                .complete
                .get_ready(&key, &CancellationToken::default())
                .is_none()
    }

    fn record_auto_reuse_opportunity(&self, content_identity: WorkspaceContentIdentity) {
        *self
            .auto_reuse_content
            .lock()
            .expect("structural index Auto reuse lock poisoned") = Some(content_identity);
    }

    fn owner_identity(&self) -> usize {
        Arc::as_ptr(&self.auto_reuse_content) as usize
    }

    #[cfg(test)]
    fn len_for_test(&self) -> u64 {
        self.complete.region().stats().entries as u64
    }
}

#[derive(Debug)]
enum BuildFailure {
    Cancelled {
        metrics: StructuralIndexBuildMetrics,
    },
    Unavailable {
        reason: Arc<str>,
        metrics: StructuralIndexBuildMetrics,
    },
}

fn unavailable_failure(
    started: Instant,
    reason: impl Into<Arc<str>>,
    mut metrics: StructuralIndexBuildMetrics,
) -> BuildFailure {
    metrics.elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    BuildFailure::Unavailable {
        reason: reason.into(),
        metrics,
    }
}

fn cancelled_failure(started: Instant, mut metrics: StructuralIndexBuildMetrics) -> BuildFailure {
    metrics.elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    BuildFailure::Cancelled { metrics }
}

fn push_posting<K: Eq + std::hash::Hash>(
    rows: &mut HashMap<K, Vec<FactAddress>>,
    key: K,
    key_heap_bytes: usize,
    address: FactAddress,
    estimated_working_bytes: &mut u64,
) {
    match rows.entry(key) {
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            if entry.get().last().copied() != Some(address) {
                entry.get_mut().push(address);
                *estimated_working_bytes = estimated_working_bytes
                    .saturating_add((size_of::<FactAddress>() as u64).saturating_mul(2));
            }
        }
        std::collections::hash_map::Entry::Vacant(entry) => {
            *estimated_working_bytes = estimated_working_bytes
                .saturating_add((size_of::<FactAddress>() as u64).saturating_mul(2))
                .saturating_add((size_of::<(K, Vec<FactAddress>)>() as u64).saturating_mul(2))
                .saturating_add(key_heap_bytes as u64);
            entry.insert(vec![address]);
        }
    }
}

fn push_string_posting(
    rows: &mut HashMap<Box<str>, Vec<FactAddress>>,
    value: &str,
    address: FactAddress,
    estimated_working_bytes: &mut u64,
    max_retained_bytes: u64,
) -> bool {
    if let Some(posting) = rows.get_mut(value) {
        if posting.last().copied() != Some(address) {
            let projected = estimated_working_bytes
                .saturating_add((size_of::<FactAddress>() as u64).saturating_mul(2));
            if working_budget_exceeded(projected, max_retained_bytes) {
                return false;
            }
            posting.push(address);
            *estimated_working_bytes = projected;
        }
        return true;
    }

    let projected = estimated_working_bytes
        .saturating_add((size_of::<FactAddress>() as u64).saturating_mul(2))
        .saturating_add((size_of::<(Box<str>, Vec<FactAddress>)>() as u64).saturating_mul(2))
        .saturating_add(value.len() as u64);
    if working_budget_exceeded(projected, max_retained_bytes) {
        return false;
    }
    rows.insert(value.into(), vec![address]);
    *estimated_working_bytes = projected;
    true
}

fn role_key_allocation_fits(
    estimated_working_bytes: u64,
    value_len: usize,
    max_retained_bytes: u64,
) -> bool {
    let projected = estimated_working_bytes
        .saturating_add(value_len as u64)
        .saturating_add((size_of::<FactAddress>() as u64).saturating_mul(2))
        .saturating_add((size_of::<(RolePostingKey, Vec<FactAddress>)>() as u64).saturating_mul(2));
    !working_budget_exceeded(projected, max_retained_bytes)
}

fn working_budget_exceeded(estimated_working_bytes: u64, max_retained_bytes: u64) -> bool {
    estimated_working_bytes > max_retained_bytes.saturating_mul(BUILD_WORKING_BYTES_MULTIPLIER)
}

/// Build one provider's postings over `files`, which the caller has already
/// ordered and deduplicated for the preflight census.
fn build_index(
    provider: &dyn StructuralFactProvider,
    files: Vec<ProjectFile>,
    cancellation: &CancellationToken,
    base_retained_bytes: u64,
    share_bytes: u64,
    content_identity: WorkspaceContentIdentity,
) -> Result<(SnapshotStructuralIndex, StructuralIndexBuildMetrics), BuildFailure> {
    // Resolution only runs during verification. Post the same possible call
    // kind in both the ordinary and combined kind/name indexes.
    let selection_calls = crate::analyzer::languages::has_resolution_decided_applications(
        provider.structural_language(),
    );
    let is_selection = |kind| selection_calls && kind == NormalizedKind::FieldAccess;
    let posting_kinds = |primary, secondary: Option<NormalizedKind>| {
        let alias = is_selection(primary) && secondary != Some(NormalizedKind::Call);
        std::iter::once(primary)
            .chain(secondary)
            .chain(alias.then_some(NormalizedKind::Call))
    };
    let mut max_retained_bytes = base_retained_bytes;
    let mut unread_retained_bytes = 0u64;
    let started = Instant::now();
    debug_assert!(files.windows(2).all(|pair| pair[0] < pair[1]));
    let mut metrics = StructuralIndexBuildMetrics::default();
    if files.len() > MAX_INDEX_FILES || u32::try_from(files.len()).is_err() {
        return Err(unavailable_failure(
            started,
            "structural index file limit exceeded",
            metrics,
        ));
    }

    let filter_word_count = match files.len().checked_mul(SOURCE_FILTER_WORDS_PER_FILE) {
        Some(count) => count,
        None => {
            return Err(unavailable_failure(
                started,
                "structural index source-filter limit exceeded",
                metrics,
            ));
        }
    };
    let filter_bytes = match filter_word_count.checked_mul(size_of::<u64>()) {
        Some(bytes) => bytes as u64,
        None => {
            return Err(unavailable_failure(
                started,
                "structural index source-filter limit exceeded",
                metrics,
            ));
        }
    };
    if filter_bytes > max_retained_bytes {
        return Err(unavailable_failure(
            started,
            "structural index retained-byte limit exceeded",
            metrics,
        ));
    }
    let mut estimated_working_bytes =
        filter_bytes.saturating_add((files.len() as u64).saturating_mul(
            (size_of::<ProjectFile>()
                + size_of::<StructuralIndexFile>() * 2
                + size_of::<(ProjectFile, u32)>() * 2) as u64,
        ));
    if working_budget_exceeded(estimated_working_bytes, max_retained_bytes) {
        return Err(unavailable_failure(
            started,
            "structural index construction-byte limit exceeded",
            metrics,
        ));
    }
    // Do not reserve provider-sized index tables until the fixed-footprint
    // preflight has proved that this snapshot is viable for the cache budget.
    let mut unread_files: Vec<UnreadItemFile> = Vec::new();
    let mut indexed_files = Vec::with_capacity(files.len());
    let mut file_ids = map_with_capacity(files.len());
    let mut kind_rows: HashMap<NormalizedKind, Vec<FactAddress>> = HashMap::default();
    let mut name_rows: HashMap<Box<str>, Vec<FactAddress>> = HashMap::default();
    let mut role_rows: HashMap<RolePostingKey, Vec<FactAddress>> = HashMap::default();
    let mut fact_kinds = Vec::with_capacity(files.len());
    let mut source_trigram_filters = vec![0u64; filter_word_count];

    // Fact acquisition (parse + normalize on a cold cache) dominates build
    // time and is independent per file, so acquire each chunk in parallel and
    // assemble it sequentially in file order before acquiring the next; the
    // chunk bound keeps the transient working set proportional to the chunk.
    let mut file_id = 0u32;
    for chunk in files.chunks(INDEX_BUILD_ACQUISITION_CHUNK) {
        if cancellation.is_cancelled() {
            metrics.elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            return Err(BuildFailure::Cancelled { metrics });
        }
        let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        let acquired: Vec<(Option<Arc<FileFacts>>, StructuralFactsCacheOutcome)> = chunk
            .par_iter()
            .map(|file| context.run(|| provider.structural_facts_with_outcome(file)))
            .collect();
        for (file, (facts, outcome)) in chunk.iter().zip(acquired) {
            metrics.files = metrics.files.saturating_add(1);
            match outcome {
                StructuralFactsCacheOutcome::MemoryHit => {
                    metrics.memory_hits = metrics.memory_hits.saturating_add(1)
                }
                StructuralFactsCacheOutcome::PersistedHydration => {
                    metrics.persisted_hydrations = metrics.persisted_hydrations.saturating_add(1)
                }
                StructuralFactsCacheOutcome::Extracted => {
                    metrics.extractions = metrics.extractions.saturating_add(1)
                }
                StructuralFactsCacheOutcome::Unavailable => {
                    metrics.unavailable = metrics.unavailable.saturating_add(1)
                }
                StructuralFactsCacheOutcome::Unknown => {
                    metrics.unknown_outcomes = metrics.unknown_outcomes.saturating_add(1)
                }
            }
            let Some(facts) = facts else {
                // Name the file: an all-or-nothing rejection that hides which
                // file poisoned the slice is undiagnosable from the profile
                // (#1459).
                return Err(unavailable_failure(
                    started,
                    format!(
                        "structural index facts unavailable: {}",
                        file.rel_path().display()
                    ),
                    metrics,
                ));
            };
            // FileFacts owns the exact source snapshot used to derive every span.
            // Reusing it here avoids a second provider/store source lookup during
            // construction and cannot observe a different analyzer generation.
            let source = facts.source();
            metrics.source_bytes = metrics.source_bytes.saturating_add(source.len() as u64);
            if metrics.source_bytes > MAX_INDEX_SOURCE_BYTES {
                return Err(unavailable_failure(
                    started,
                    "structural index source-byte limit exceeded",
                    metrics,
                ));
            }
            let fact_nodes = match u32::try_from(facts.work_item_count()) {
                Ok(count) => count,
                Err(_) => {
                    return Err(unavailable_failure(
                        started,
                        "structural index per-file node-and-role fact limit exceeded",
                        metrics,
                    ));
                }
            };
            metrics.fact_nodes = metrics.fact_nodes.saturating_add(fact_nodes as u64);
            metrics.facts_bytes = metrics.facts_bytes.saturating_add(facts.estimated_bytes());
            if metrics.fact_nodes > MAX_INDEX_FACT_NODES {
                return Err(unavailable_failure(
                    started,
                    "structural index node-and-role fact limit exceeded",
                    metrics,
                ));
            }
            let unread_item_regions =
                provider
                    .structural_unread_item_regions(file)
                    .ok_or_else(|| {
                        unavailable_failure(
                            started,
                            "structural item-region census unavailable",
                            metrics,
                        )
                    })?;
            if !unread_item_regions.is_empty() {
                let first = unread_files.is_empty();
                unread_retained_bytes = unread_retained_bytes
                    .saturating_add(size_of::<UnreadItemFile>() as u64)
                    .saturating_add((unread_item_regions.len() as u64).saturating_mul(size_of::<
                        crate::analyzer::Range,
                    >(
                    )
                        as u64));
                if first {
                    unread_retained_bytes =
                        unread_retained_bytes
                            .saturating_add(size_of::<CoverageWithUnread>() as u64);
                }
                // The ordinary source estimate predates this inventory. Add its
                // actual retained cost, without exceeding the provider's share.
                max_retained_bytes = base_retained_bytes
                    .saturating_add(unread_retained_bytes)
                    .min(share_bytes);
                estimated_working_bytes = estimated_working_bytes
                    .saturating_add(
                        (unread_item_regions.capacity() as u64).saturating_mul(size_of::<
                            crate::analyzer::Range,
                        >(
                        )
                            as u64),
                    )
                    .saturating_add(
                        (if first { 4 } else { 2 }) * size_of::<UnreadItemFile>() as u64,
                    )
                    .saturating_add(if first {
                        size_of::<CoverageWithUnread>() as u64
                    } else {
                        0
                    });
            }
            if working_budget_exceeded(estimated_working_bytes, max_retained_bytes) {
                return Err(unavailable_failure(
                    started,
                    "structural index construction-byte limit exceeded",
                    metrics,
                ));
            }
            if !unread_item_regions.is_empty() {
                unread_files.push(UnreadItemFile {
                    file_id,
                    regions: unread_item_regions.into_boxed_slice(),
                });
            }
            file_ids.insert(file.clone(), file_id);
            indexed_files.push(StructuralIndexFile {
                file: file.clone(),
                selection_digest: facts.selection_digest(),
                source_bytes: source.len() as u64,
                node_count: u32::try_from(facts.nodes().len())
                    .expect("node count fits the validated node-and-role work count"),
                fact_nodes,
                recovered_regions: facts.recovered_regions().into(),
            });
            let filter_start = file_id as usize * SOURCE_FILTER_WORDS_PER_FILE;
            if !insert_source_trigrams(
                &mut source_trigram_filters
                    [filter_start..filter_start + SOURCE_FILTER_WORDS_PER_FILE],
                source.as_bytes(),
                cancellation,
            ) {
                return Err(cancelled_failure(started, metrics));
            }

            estimated_working_bytes = estimated_working_bytes.saturating_add(
                (facts.nodes().len() as u64)
                    .saturating_mul(size_of::<(NormalizedKind, Option<NormalizedKind>)>() as u64)
                    .saturating_mul(2),
            );
            if working_budget_exceeded(estimated_working_bytes, max_retained_bytes) {
                return Err(unavailable_failure(
                    started,
                    "structural index construction-byte limit exceeded",
                    metrics,
                ));
            }
            let mut file_fact_kinds = Vec::with_capacity(facts.nodes().len());
            for (fact_id, node) in facts.nodes().iter().enumerate() {
                if fact_id % FACT_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
                    return Err(cancelled_failure(started, metrics));
                }
                let address = FactAddress {
                    file: file_id,
                    fact: fact_id as u32,
                };
                file_fact_kinds.push((node.kind, node.secondary_kind));
                for kind in posting_kinds(node.kind, node.secondary_kind) {
                    push_posting(
                        &mut kind_rows,
                        kind,
                        0,
                        address,
                        &mut estimated_working_bytes,
                    );
                }
                if working_budget_exceeded(estimated_working_bytes, max_retained_bytes) {
                    return Err(unavailable_failure(
                        started,
                        "structural index construction-byte limit exceeded",
                        metrics,
                    ));
                }
                if node.has_multiple_names() {
                    let mut seen: Vec<&str> = Vec::new();
                    for name in facts.node_name_texts(fact_id as u32) {
                        if seen.iter().any(|&prior| prior == name.as_ref()) {
                            continue;
                        }
                        if !push_string_posting(
                            &mut name_rows,
                            &name,
                            address,
                            &mut estimated_working_bytes,
                            max_retained_bytes,
                        ) {
                            return Err(unavailable_failure(
                                started,
                                "structural index construction-byte limit exceeded",
                                metrics,
                            ));
                        }
                        if let std::borrow::Cow::Borrowed(text) = name {
                            seen.push(text);
                        }
                    }
                } else if let Some(name) = facts.node_name_text(fact_id as u32)
                    && !push_string_posting(
                        &mut name_rows,
                        &name,
                        address,
                        &mut estimated_working_bytes,
                        max_retained_bytes,
                    )
                {
                    return Err(unavailable_failure(
                        started,
                        "structural index construction-byte limit exceeded",
                        metrics,
                    ));
                }
                // A spelled call's callee answers to the derived callee name,
                // exactly as the call's own name posting does.
                let spelled_callee = facts.spelled_callee_name(fact_id as u32);
                for target in facts.roles(fact_id as u32) {
                    let alias = if is_selection(node.kind) {
                        target.role.selection_call_role()
                    } else {
                        None
                    };
                    for role in std::iter::once(target.role)
                        .chain(alias)
                        .filter(|&role| supports_exact_role_name_posting(role))
                    {
                        let effective_name = target
                            .name
                            .or_else(|| target.node.and_then(|node| facts.node(node).name));
                        let value = match spelled_callee.as_deref() {
                            Some(spelled) if role == Role::Callee => Some(spelled),
                            _ => effective_name.map(|name| name.text(facts.source())),
                        };
                        if let Some(value) = value {
                            let value_len = value.len();
                            if !role_key_allocation_fits(
                                estimated_working_bytes,
                                value_len,
                                max_retained_bytes,
                            ) {
                                return Err(unavailable_failure(
                                    started,
                                    "structural index construction-byte limit exceeded",
                                    metrics,
                                ));
                            }
                            push_posting(
                                &mut role_rows,
                                RolePostingKey {
                                    role,
                                    value: value.into(),
                                    keyword: false,
                                },
                                value_len,
                                address,
                                &mut estimated_working_bytes,
                            );
                            if working_budget_exceeded(estimated_working_bytes, max_retained_bytes)
                            {
                                return Err(unavailable_failure(
                                    started,
                                    "structural index construction-byte limit exceeded",
                                    metrics,
                                ));
                            }
                        }
                    }
                    if target.role == Role::Kwarg
                        && let Some(keyword) = target.keyword
                    {
                        let value = keyword.text(facts.source());
                        let value_len = value.len();
                        if !role_key_allocation_fits(
                            estimated_working_bytes,
                            value_len,
                            max_retained_bytes,
                        ) {
                            return Err(unavailable_failure(
                                started,
                                "structural index construction-byte limit exceeded",
                                metrics,
                            ));
                        }
                        push_posting(
                            &mut role_rows,
                            RolePostingKey {
                                role: target.role,
                                value: value.into(),
                                keyword: true,
                            },
                            value_len,
                            address,
                            &mut estimated_working_bytes,
                        );
                        if working_budget_exceeded(estimated_working_bytes, max_retained_bytes) {
                            return Err(unavailable_failure(
                                started,
                                "structural index construction-byte limit exceeded",
                                metrics,
                            ));
                        }
                    }
                }
                if fact_id % FACT_CANCELLATION_BATCH == 0
                    && working_budget_exceeded(estimated_working_bytes, max_retained_bytes)
                {
                    return Err(unavailable_failure(
                        started,
                        "structural index construction-byte limit exceeded",
                        metrics,
                    ));
                }
            }
            fact_kinds.push(file_fact_kinds.into_boxed_slice());
            file_id += 1;
        }
    }

    let Some(kind_postings) = boxed_rows(kind_rows, cancellation) else {
        return Err(cancelled_failure(started, metrics));
    };
    let Some(name_postings) = boxed_rows(name_rows, cancellation) else {
        return Err(cancelled_failure(started, metrics));
    };
    let mut kind_name_rows = MutableKindNamePostings::default();
    for (name_index, (name, all_name_rows)) in name_postings.iter().enumerate() {
        if name_index % FACT_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
            return Err(cancelled_failure(started, metrics));
        }
        if all_name_rows.len() < MIN_KIND_NAME_POSTING_ROWS {
            continue;
        }
        let mut counts_by_kind: HashMap<NormalizedKind, usize> = HashMap::default();
        for (address_index, &address) in all_name_rows.iter().enumerate() {
            if address_index % FACT_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
                return Err(cancelled_failure(started, metrics));
            }
            let (primary, secondary) = fact_kinds[address.file as usize][address.fact as usize];
            for kind in posting_kinds(primary, secondary) {
                *counts_by_kind.entry(kind).or_default() += 1;
            }
        }
        let widest = counts_by_kind.values().copied().max().unwrap_or(0);
        if widest.saturating_mul(4) > all_name_rows.len().saturating_mul(3) {
            continue;
        }
        let mut rows_by_kind: HashMap<NormalizedKind, Vec<FactAddress>> = HashMap::default();
        for (address_index, &address) in all_name_rows.iter().enumerate() {
            if address_index % FACT_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
                return Err(cancelled_failure(started, metrics));
            }
            let (primary, secondary) = fact_kinds[address.file as usize][address.fact as usize];
            for kind in posting_kinds(primary, secondary) {
                push_posting(
                    &mut rows_by_kind,
                    kind,
                    0,
                    address,
                    &mut estimated_working_bytes,
                );
            }
            if address_index % FACT_CANCELLATION_BATCH == 0
                && working_budget_exceeded(estimated_working_bytes, max_retained_bytes)
            {
                return Err(unavailable_failure(
                    started,
                    "structural index construction-byte limit exceeded",
                    metrics,
                ));
            }
        }
        let mut combinations = rows_by_kind.into_iter().collect::<Vec<_>>();
        combinations.sort_by_key(|(kind, _)| *kind);
        estimated_working_bytes = estimated_working_bytes
            .saturating_add(
                (size_of::<(Box<str>, Vec<(NormalizedKind, Vec<FactAddress>)>)>() as u64)
                    .saturating_mul(2),
            )
            .saturating_add(name.len() as u64)
            .saturating_add((combinations.capacity() as u64).saturating_mul(size_of::<(
                NormalizedKind,
                Vec<FactAddress>,
            )>()
                as u64));
        kind_name_rows.insert(name.clone(), combinations);
        if working_budget_exceeded(estimated_working_bytes, max_retained_bytes) {
            return Err(unavailable_failure(
                started,
                "structural index construction-byte limit exceeded",
                metrics,
            ));
        }
    }
    drop(fact_kinds);
    if working_budget_exceeded(estimated_working_bytes, max_retained_bytes) {
        return Err(unavailable_failure(
            started,
            "structural index construction-byte limit exceeded",
            metrics,
        ));
    }
    let Some(kind_name_postings) = boxed_kind_name_rows(kind_name_rows, cancellation) else {
        return Err(cancelled_failure(started, metrics));
    };
    let Some(role_postings) = boxed_rows(role_rows, cancellation) else {
        return Err(cancelled_failure(started, metrics));
    };
    let recovered_files = indexed_files
        .iter()
        .enumerate()
        .filter(|(_, file)| !file.recovered_regions.is_empty())
        .map(|(id, _)| u32::try_from(id).expect("structural index file ids fit in u32"))
        .collect();
    let coverage = if unread_files.is_empty() {
        CoverageIndex::RecoveredOnly(recovered_files)
    } else {
        CoverageIndex::WithUnread(Box::new(CoverageWithUnread {
            recovered: recovered_files,
            unread: unread_files.into_boxed_slice(),
        }))
    };
    let mut index = SnapshotStructuralIndex {
        charge: AllocationCharge::default(),
        content_identity,
        files: indexed_files.into_boxed_slice(),
        file_ids,
        kind_postings,
        name_postings,
        kind_name_postings,
        role_postings,
        source_trigram_filters: source_trigram_filters.into_boxed_slice(),
        coverage,
        fact_nodes: metrics.fact_nodes,
        retained_bytes: 0,
        allocated_bytes: 0,
    };
    let Some(bytes) = retained_bytes(&index, cancellation) else {
        return Err(cancelled_failure(started, metrics));
    };
    index.retained_bytes = bytes.raw;
    index.allocated_bytes = bytes.allocated;
    metrics.elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    // The measured counterpart of the preflight estimate: what the finished
    // index actually retains for the source it indexed. This pair is how the
    // estimate's bytes-per-source-byte constants stay calibrated.
    crate::profiling::note_with(|| {
        format!(
            "structural-index built language={:?} metrics={metrics:?} retained_bytes={} \
             max_retained_bytes={max_retained_bytes}",
            provider.structural_language(),
            index.retained_bytes
        )
    });
    if index.retained_bytes > max_retained_bytes {
        return Err(unavailable_failure(
            started,
            "structural index retained-byte limit exceeded",
            metrics,
        ));
    }
    if cancellation.is_cancelled() {
        return Err(cancelled_failure(started, metrics));
    }
    Ok((index, metrics))
}

fn boxed_rows<K: Eq + std::hash::Hash>(
    rows: HashMap<K, Vec<FactAddress>>,
    cancellation: &CancellationToken,
) -> Option<HashMap<K, Box<[FactAddress]>>> {
    let mut boxed = map_with_capacity(rows.len());
    for (index, (key, values)) in rows.into_iter().enumerate() {
        if index % FACT_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
            return None;
        }
        debug_assert!(values.windows(2).all(|pair| pair[0] < pair[1]));
        boxed.insert(key, values.into_boxed_slice());
    }
    (!cancellation.is_cancelled()).then_some(boxed)
}

fn boxed_kind_name_rows(
    rows: MutableKindNamePostings,
    cancellation: &CancellationToken,
) -> Option<KindNamePostings> {
    let mut boxed = map_with_capacity(rows.len());
    let mut observed = 0usize;
    let mut next_poll = 0usize;
    for (name, combinations) in rows {
        let mut boxed_combinations = Vec::with_capacity(combinations.len());
        for (kind, values) in combinations {
            if observed >= next_poll {
                if cancellation.is_cancelled() {
                    return None;
                }
                next_poll = observed
                    .saturating_sub(observed % FACT_CANCELLATION_BATCH)
                    .saturating_add(FACT_CANCELLATION_BATCH);
            }
            observed = observed.saturating_add(values.len().max(1));
            debug_assert!(values.windows(2).all(|pair| pair[0] < pair[1]));
            boxed_combinations.push((kind, values.into_boxed_slice()));
        }
        boxed.insert(name, boxed_combinations);
    }
    (!cancellation.is_cancelled()).then_some(boxed)
}

/// The retained bytes of a finished index, in both forms.
struct IndexBytes {
    /// Raw: compared with `max_retained_bytes`, unchanged until the R follow-up.
    raw: u64,
    /// Allocated: the region charge.
    allocated: u64,
}

impl IndexBytes {
    fn add(&mut self, raw: u64, allocated: u64) {
        self.raw = self.raw.saturating_add(raw);
        self.allocated = self.allocated.saturating_add(allocated);
    }

    /// One owned buffer of `bytes`: its requested size and its allocation.
    fn add_buffer(&mut self, bytes: usize) {
        self.add(
            bytes as u64,
            brokk_bifrost_core::allocation_size::allocation_size(bytes) as u64,
        );
    }

    /// One hash table; the raw layout estimate rounded to one allocation.
    fn add_table<K, V>(&mut self, capacity: usize) {
        let raw = hash_table_allocation_bytes::<K, V>(capacity);
        let allocated = brokk_bifrost_core::allocation_size::allocation_size(
            usize::try_from(raw).unwrap_or(usize::MAX),
        ) as u64;
        self.add(raw, allocated);
    }
}

/// One walk of the finished index that sums both forms.
fn retained_bytes(
    index: &SnapshotStructuralIndex,
    cancellation: &CancellationToken,
) -> Option<IndexBytes> {
    let shallow = (size_of::<SnapshotStructuralIndex>()
        + size_of::<Arc<SnapshotStructuralIndex>>() * 2) as u64;
    let mut bytes = IndexBytes {
        raw: shallow,
        allocated: shallow,
    };
    bytes.add_buffer(
        index
            .files
            .len()
            .saturating_mul(size_of::<StructuralIndexFile>()),
    );
    for file in index.files.iter() {
        bytes.add_buffer(
            file.recovered_regions
                .len()
                .saturating_mul(size_of::<super::facts::RecoveredRegion>()),
        );
    }
    if let CoverageIndex::WithUnread(coverage) = &index.coverage {
        bytes.add_buffer(size_of::<CoverageWithUnread>());
        bytes.add_buffer(
            coverage
                .unread
                .len()
                .saturating_mul(size_of::<UnreadItemFile>()),
        );
        for entry in &coverage.unread {
            bytes.add_buffer(
                entry
                    .regions
                    .len()
                    .saturating_mul(size_of::<crate::analyzer::Range>()),
            );
        }
    }
    bytes.add_buffer(
        index
            .coverage
            .recovered()
            .len()
            .saturating_mul(size_of::<u32>()),
    );
    bytes.add_table::<ProjectFile, u32>(index.file_ids.capacity());
    bytes.add_table::<NormalizedKind, Box<[FactAddress]>>(index.kind_postings.capacity());
    bytes.add_table::<Box<str>, Box<[FactAddress]>>(index.name_postings.capacity());
    bytes.add_table::<Box<str>, Vec<(NormalizedKind, Box<[FactAddress]>)>>(
        index.kind_name_postings.capacity(),
    );
    bytes.add_table::<RolePostingKey, Box<[FactAddress]>>(index.role_postings.capacity());
    bytes.add_buffer(
        index
            .source_trigram_filters
            .len()
            .saturating_mul(size_of::<u64>()),
    );
    for (entry_index, (name, posting)) in index.name_postings.iter().enumerate() {
        if entry_index % FACT_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
            return None;
        }
        bytes.add_buffer(name.len());
        bytes.add_buffer(posting.len() * size_of::<FactAddress>());
    }
    for (entry_index, (key, posting)) in index.role_postings.iter().enumerate() {
        if entry_index % FACT_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
            return None;
        }
        bytes.add_buffer(key.value.len());
        bytes.add_buffer(posting.len() * size_of::<FactAddress>());
    }
    for (entry_index, (name, combinations)) in index.kind_name_postings.iter().enumerate() {
        if entry_index % FACT_CANCELLATION_BATCH == 0 && cancellation.is_cancelled() {
            return None;
        }
        bytes.add_buffer(name.len());
        bytes.add_buffer(
            combinations
                .capacity()
                .saturating_mul(size_of::<(NormalizedKind, Box<[FactAddress]>)>()),
        );
        for (_, posting) in combinations {
            bytes.add_buffer(posting.len() * size_of::<FactAddress>());
        }
    }
    for posting in index.kind_postings.values() {
        bytes.add_buffer(posting.len() * size_of::<FactAddress>());
    }
    (!cancellation.is_cancelled()).then_some(bytes)
}

fn hash_table_allocation_bytes<K, V>(capacity: usize) -> u64 {
    // hashbrown-0.16.1/src/raw/mod.rs in the Cargo registry:
    // bucket_mask_to_capacity reserves one bucket below eight buckets and
    // 1/8 of larger tables. TableLayout::calculate_layout_for aligns the
    // control array and appends one control byte per bucket plus Group::WIDTH.
    // Sixteen bounds the SSE2 group as well as the smaller portable groups.
    if capacity == 0 {
        return 0;
    }
    let capacity = capacity as u64;
    let buckets = if capacity < 8 {
        (capacity + 1).checked_next_power_of_two()
    } else {
        capacity
            .checked_mul(8)
            .and_then(|value| (value / 7).checked_next_power_of_two())
    };
    let Some(buckets) = buckets else {
        return u64::MAX;
    };
    let alignment = (std::mem::align_of::<(K, V)>() as u64).max(16);
    let Some(data_bytes) = buckets
        .checked_mul(size_of::<(K, V)>() as u64)
        .and_then(|bytes| bytes.checked_add(alignment - 1))
    else {
        return u64::MAX;
    };
    let control_offset = data_bytes & !(alignment - 1);
    control_offset.saturating_add(buckets).saturating_add(16)
}

#[cfg(test)]
mod tests {
    struct FakeProvider {
        files: Vec<ProjectFile>,
        facts: HashMap<ProjectFile, Arc<FileFacts>>,
        unread_count: usize,
        /// What this provider reports before a build. `None` models a
        /// third-party provider that cannot answer, which leaves the build
        /// governed by its own construction limits.
        census: Option<StructuralIndexCensus>,
        /// Holds every facts lookup until the test releases it, so a test can
        /// observe an index build while it is still in flight.
        gate: Option<Arc<BuildGate>>,
    }
    /// A latch the test opens to let a stalled build finish.
    #[derive(Default)]
    struct BuildGate {
        released: Mutex<bool>,
        changed: std::sync::Condvar,
    }
    impl BuildGate {
        fn wait(&self) {
            let mut released = self.released.lock().expect("build gate poisoned");
            while !*released {
                released = self.changed.wait(released).expect("build gate poisoned");
            }
        }

        fn release(&self) {
            *self.released.lock().expect("build gate poisoned") = true;
            self.changed.notify_all();
        }
    }
    impl StructuralFactProvider for FakeProvider {
        fn structural_language(&self) -> Language {
            Language::Python
        }

        fn structural_content_identity(&self) -> Option<WorkspaceContentIdentity> {
            // A fake provider's analyzed content is fixed for its lifetime, so
            // one identity per distinct file set is exactly right here.
            Some(content(self.files.len() as u64))
        }

        fn structural_files(&self) -> Vec<ProjectFile> {
            self.files.clone()
        }

        fn structural_index_census(&self, _files: &[ProjectFile]) -> Option<StructuralIndexCensus> {
            self.census
        }

        fn structural_source(&self, file: &ProjectFile) -> Option<String> {
            self.facts.get(file).map(|facts| facts.source().to_string())
        }

        fn structural_facts(&self, file: &ProjectFile) -> Option<Arc<FileFacts>> {
            if let Some(gate) = &self.gate {
                gate.wait();
            }
            self.facts.get(file).cloned()
        }

        fn structural_unread_item_regions(&self, _file: &ProjectFile) -> Option<Vec<Range>> {
            Some(vec![
                Range {
                    start_byte: 0,
                    end_byte: 1,
                    start_line: 1,
                    end_line: 1,
                };
                self.unread_count
            ])
        }

        fn structural_extraction_count(&self) -> u64 {
            0
        }

        fn structural_hydration_count(&self) -> u64 {
            0
        }

        fn structural_supports_kind(&self, _kind: NormalizedKind) -> bool {
            true
        }

        fn structural_supports_role(&self, _role: Role) -> bool {
            true
        }

        fn structural_supports_occurrence_role(&self, _role: OccurrenceRole) -> bool {
            true
        }

        fn structural_supports_environment_axis(
            &self,
            _axis: crate::analyzer::structural::resolution::EnvironmentAxis,
        ) -> bool {
            true
        }

        fn structural_supports_materialization_axis(
            &self,
            _axis: crate::analyzer::structural::materialization::MaterializationAxis,
        ) -> bool {
            true
        }

        fn structural_supports_edge_axis(
            &self,
            _axis: crate::analyzer::structural::edges::EdgeAxis,
        ) -> bool {
            true
        }

        fn structural_supports_identity_axis(
            &self,
            _axis: crate::analyzer::structural::routes::IdentityAxis,
        ) -> bool {
            true
        }

        fn structural_supports_route_relation(
            &self,
            _relation: crate::analyzer::structural::routes::RouteHopKind,
        ) -> bool {
            true
        }
    }
    fn provider() -> FakeProvider {
        let temp = tempfile::tempdir().expect("temp dir").keep();
        let root = temp.canonicalize().expect("canonical root");
        let file = ProjectFile::new(root, "app.py");
        let source = "class App:\n    pass\n".to_string();
        let facts = FileFacts::new(
            source,
            vec![0, 11],
            vec![NormalizedNode {
                kind: NormalizedKind::Class,
                secondary_kind: None,
                boolean_value: None,
                parenthesized: None,
                assignment_shape: None,
                integer_literal_value: None,
                duplicate_key: None,
                is_async: None,
                unsafe_context: None,
                declaration_attributes: None,
                string_value: None,
                construct: None,
                range: Range {
                    start_byte: 0,
                    end_byte: 19,
                    start_line: 1,
                    end_line: 2,
                },
                parent: None,
                name: Some(super::super::facts::Span {
                    start_byte: 6,
                    end_byte: 9,
                }),
                extra_names: Vec::new(),
                subtree_end: 1,
                call_site: None,
            }],
            CompactRows::from_parts(vec![0, 0], Vec::new()),
            CompactRows::from_parts(vec![0, 0], Vec::new()),
            Vec::new(),
        );
        FakeProvider {
            files: vec![file.clone()],
            facts: HashMap::from_iter([(file, Arc::new(facts))]),
            unread_count: 0,
            census: None,
            gate: None,
        }
    }

    use super::*;
    use crate::Language;
    use crate::analyzer::Range;
    use crate::analyzer::structural::facts::{FileFacts, NormalizedNode, PersistedOccurrenceRole};
    use crate::analyzer::structural::occurrences::OccurrenceRole;
    use crate::analyzer::structural::test_support::content_identity as content;
    use crate::compact_graph::CompactRows;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#9179: occurrence-role rows were absent from the selected-facts certificate")]
    fn selection_digest_binds_occurrence_roles_without_other_fact_changes() {
        let provider = provider();
        let facts = provider.facts.values().next().expect("facts");
        let mut rows = facts.persisted_rows().expect("persist facts");
        rows.occurrence_roles.push(PersistedOccurrenceRole {
            node_id: 0,
            ordinal: 0,
            role: OccurrenceRole::DeclarationName as u8,
        });
        let changed = FileFacts::from_persisted_rows(facts.source().to_owned(), rows)
            .expect("hydrate changed occurrence roles");
        assert_eq!(changed.source(), facts.source());
        assert_eq!(
            format!("{:?}", changed.nodes()),
            format!("{:?}", facts.nodes())
        );
        assert_eq!(
            format!("{:?}", changed.roles(0)),
            format!("{:?}", facts.roles(0))
        );
        assert_eq!(changed.recovered_regions(), facts.recovered_regions());
        assert_ne!(changed.selection_digest(), facts.selection_digest());
    }

    /// Order the provider's files the way [`SnapshotStructuralIndexCache`]
    /// does before it censuses and builds them.
    fn build_index_for_test(
        provider: &dyn StructuralFactProvider,
        max_retained_bytes: u64,
        content_identity: WorkspaceContentIdentity,
    ) -> Result<(SnapshotStructuralIndex, StructuralIndexBuildMetrics), BuildFailure> {
        let mut files = provider.structural_files();
        files.sort();
        files.dedup();
        build_index(
            provider,
            files,
            &CancellationToken::default(),
            max_retained_bytes,
            max_retained_bytes,
            content_identity,
        )
    }

    fn ambiguous_name_provider() -> FakeProvider {
        let temp = tempfile::tempdir().expect("temp dir").keep();
        let root = temp.canonicalize().expect("canonical root");
        let file = ProjectFile::new(root, "shared.py");
        let source = "Shared ".repeat(MIN_KIND_NAME_POSTING_ROWS);
        let nodes = (0..MIN_KIND_NAME_POSTING_ROWS)
            .map(|index| {
                let start_byte = index * "Shared ".len();
                NormalizedNode {
                    kind: if index < MIN_KIND_NAME_POSTING_ROWS / 2 {
                        NormalizedKind::Class
                    } else {
                        NormalizedKind::Function
                    },
                    secondary_kind: None,
                    boolean_value: None,
                    parenthesized: None,
                    assignment_shape: None,
                    integer_literal_value: None,
                    duplicate_key: None,
                    is_async: None,
                    unsafe_context: None,
                    declaration_attributes: None,
                    string_value: None,
                    construct: None,
                    range: Range {
                        start_byte,
                        end_byte: start_byte + "Shared".len(),
                        start_line: 1,
                        end_line: 1,
                    },
                    parent: None,
                    name: Some(super::super::facts::Span {
                        start_byte,
                        end_byte: start_byte + "Shared".len(),
                    }),
                    extra_names: Vec::new(),
                    subtree_end: index as u32 + 1,
                    call_site: None,
                }
            })
            .collect::<Vec<_>>();
        let facts = FileFacts::new(
            source,
            vec![0],
            nodes,
            CompactRows::from_parts(vec![0; MIN_KIND_NAME_POSTING_ROWS + 1], Vec::new()),
            CompactRows::from_parts(vec![0; MIN_KIND_NAME_POSTING_ROWS + 1], Vec::new()),
            Vec::new(),
        );
        FakeProvider {
            files: vec![file.clone()],
            facts: HashMap::from_iter([(file, Arc::new(facts))]),
            unread_count: 0,
            census: None,
            gate: None,
        }
    }

    #[test]
    #[hardwon("#9179: a same-blob structural selection change kept exact-name paths unchanged")]
    fn exact_name_inventory_binds_selected_kind_and_role() {
        let mut provider = provider();
        let file = provider.files[0].clone();
        let original = provider.facts[&file].clone();
        let (base, _) = build_index_for_test(&provider, 1024 * 1024, content(1)).unwrap();
        let (base_digest, base_paths) = base.exact_name_inventory("App");
        assert_eq!(base_paths, vec![file.clone()]);

        let mut changed_nodes = original.nodes().to_vec();
        changed_nodes[0].kind = NormalizedKind::Function;
        provider.facts.insert(
            file.clone(),
            Arc::new(FileFacts::new(
                original.source().to_owned(),
                vec![0, 11],
                changed_nodes,
                CompactRows::from_parts(vec![0, 0], vec![]),
                CompactRows::from_parts(vec![0, 0], vec![]),
                vec![],
            )),
        );
        let (changed, _) = build_index_for_test(&provider, 1024 * 1024, content(2)).unwrap();
        let (changed_digest, changed_paths) = changed.exact_name_inventory("App");
        assert_eq!(changed_paths, base_paths);
        assert_ne!(changed_digest, base_digest);

        let changed_facts = provider.facts[&file].clone();
        provider.facts.insert(
            file.clone(),
            Arc::new(FileFacts::new(
                changed_facts.source().to_owned(),
                vec![0, 11],
                changed_facts.nodes().to_vec(),
                CompactRows::from_parts(
                    vec![0, 1],
                    vec![super::super::facts::RoleTarget {
                        canonical_operator: None,
                        role: Role::Body,
                        mode: brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Plain,
                        keyword: None,
                        node: None,
                        span: super::super::facts::Span {
                            start_byte: 11,
                            end_byte: 19,
                        },
                        name: None,
                    }],
                ),
                CompactRows::from_parts(vec![0, 0], vec![]),
                vec![],
            )),
        );
        let (role_changed, _) = build_index_for_test(&provider, 1024 * 1024, content(3)).unwrap();
        assert_ne!(role_changed.exact_name_inventory("App").0, changed_digest);
        assert_eq!(role_changed.exact_name_inventory("App").1, base_paths);
    }

    #[test]
    #[hardwon("#9179: recovered files with no posting were absent from the seed read set")]
    fn inventory_tracks_new_removed_renamed_and_zero_result_recovery() {
        let mut provider = provider();
        let (base, _) = build_index_for_test(&provider, 1024 * 1024, content(1)).unwrap();
        let base_name = base.exact_name_inventory("App").0;
        let base_recovery = base.recovered_inventory().0;

        let root = provider.files[0].root().to_path_buf();
        let added = ProjectFile::new(root.clone(), "added.py");
        provider.files.push(added.clone());
        provider
            .facts
            .insert(added.clone(), provider.facts[&provider.files[0]].clone());
        let (with_added, _) = build_index_for_test(&provider, 1024 * 1024, content(2)).unwrap();
        assert_ne!(with_added.exact_name_inventory("App").0, base_name);
        provider.files.retain(|file| file != &added);
        provider.facts.remove(&added);
        let (removed, _) = build_index_for_test(&provider, 1024 * 1024, content(3)).unwrap();
        assert_eq!(removed.exact_name_inventory("App").0, base_name);

        let renamed = ProjectFile::new(root.clone(), "renamed.py");
        let original = provider.files.remove(0);
        let facts = provider.facts.remove(&original).unwrap();
        provider.files.push(renamed.clone());
        provider.facts.insert(renamed, facts);
        let (after_rename, _) = build_index_for_test(&provider, 1024 * 1024, content(4)).unwrap();
        assert_ne!(after_rename.exact_name_inventory("App").0, base_name);

        let recovered = ProjectFile::new(root, "recovered.py");
        provider.files.push(recovered.clone());
        provider.facts.insert(
            recovered.clone(),
            Arc::new(FileFacts::new(
                "?".to_owned(),
                vec![0],
                vec![],
                CompactRows::from_parts(vec![0], vec![]),
                CompactRows::from_parts(vec![0], vec![]),
                vec![super::super::facts::RecoveredRegion {
                    range: Range {
                        start_byte: 0,
                        end_byte: 1,
                        start_line: 1,
                        end_line: 1,
                    },
                    inside_callable: None,
                }],
            )),
        );
        let (with_recovery, _) = build_index_for_test(&provider, 1024 * 1024, content(5)).unwrap();
        assert_eq!(with_recovery.exact_name_inventory("App").1.len(), 1);
        assert_eq!(with_recovery.recovered_inventory().1, vec![recovered]);
        assert_ne!(with_recovery.recovered_inventory().0, base_recovery);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dce884c96143: quicksilver round 12 on brokk-bifrost-analysis: retained bytes omitted reserved buckets and control trailer"
    )]
    fn table_admission_counts_reserved_buckets_and_control_trailer() {
        // hashbrown 0.16.1 raw/mod.rs: capacity 7 means 8 raw buckets;
        // TableLayout::calculate_layout_for appends buckets + Group::WIDTH.
        // A pair of u64s has no control-alignment padding at these sizes.
        assert!(super::hash_table_allocation_bytes::<u64, u64>(7) >= 8 * 16 + 8 + 16);
        assert!(super::hash_table_allocation_bytes::<u64, u64>(112) >= 128 * 16 + 128 + 16);
        assert_eq!(super::hash_table_allocation_bytes::<u64, u64>(0), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dce884c96143: quicksilver round 12 on brokk-bifrost-analysis: posting lengths skipped cancellation polling boundaries"
    )]
    fn posting_boxing_polls_after_crossing_a_work_boundary() {
        let combinations = [1, FACT_CANCELLATION_BATCH, FACT_CANCELLATION_BATCH, 1]
            .into_iter()
            .map(|len| {
                (
                    NormalizedKind::Class,
                    (0..len)
                        .map(|node| FactAddress {
                            file: 0,
                            fact: node as u32,
                        })
                        .collect(),
                )
            })
            .collect();
        let rows = HashMap::from_iter([(Box::from("Shared"), combinations)]);
        // The old modulo check polled only at zero and on return. Three
        // polls require seeing a crossed boundary inside the posting loop.
        assert!(
            boxed_kind_name_rows(rows, &CancellationToken::cancel_after_checks_for_test(3))
                .is_none()
        );
    }

    #[test]
    fn combined_postings_match_the_scan_for_alternative_kinds() {
        let provider = ambiguous_name_provider();
        let (index, _) = build_index_for_test(&provider, 1024 * 1024, content(1)).unwrap();
        for kinds in [
            vec![NormalizedKind::Class, NormalizedKind::Function],
            vec![NormalizedKind::Function, NormalizedKind::Class],
            vec![NormalizedKind::Function],
        ] {
            let requirements = StructuralAccessRequirements::new_for_test(vec![
                StructuralPostingTerm::Kinds(kinds.clone()),
                StructuralPostingTerm::ExactName(vec!["Shared".to_string()]),
            ]);
            for scope in [None, Some(provider.files.as_slice()), Some(&[][..])] {
                let selected = index
                    .select(
                        &requirements,
                        scope,
                        false,
                        false,
                        &CancellationToken::default(),
                    )
                    .unwrap()
                    .unwrap();
                for file in &provider.files {
                    let expected = provider.facts[file]
                        .nodes()
                        .iter()
                        .enumerate()
                        .filter(|(_, fact)| {
                            scope.is_none_or(|files| files.contains(file))
                                && kinds.iter().any(|kind| fact.satisfies_kind(*kind))
                        })
                        .map(|(i, _)| i as u32)
                        .collect::<Vec<_>>();
                    assert_eq!(selected.facts_for(file), expected);
                }
            }
        }
    }

    #[test]
    #[hardwon("#15153: secondary-kind nodes index under both kinds without duplicating candidates")]
    fn secondary_kind_nodes_select_under_either_kind_and_deduplicate_union() {
        let temp = tempfile::tempdir().expect("temp dir").keep();
        let root = temp.canonicalize().expect("canonical root");
        let file = ProjectFile::new(root, "lib.rs");
        let source = "LIMIT ".repeat(MIN_KIND_NAME_POSTING_ROWS);
        let nodes = (0..MIN_KIND_NAME_POSTING_ROWS)
            .map(|index| {
                let start_byte = index * "LIMIT ".len();
                let is_dual = index % 2 == 0;
                NormalizedNode {
                    kind: if is_dual {
                        NormalizedKind::Assignment
                    } else {
                        NormalizedKind::Identifier
                    },
                    secondary_kind: is_dual.then_some(NormalizedKind::Declaration),
                    boolean_value: None,
                    parenthesized: None,
                    assignment_shape: None,
                    integer_literal_value: None,
                    duplicate_key: None,
                    is_async: None,
                    unsafe_context: None,
                    declaration_attributes: None,
                    string_value: None,
                    construct: None,
                    range: Range {
                        start_byte,
                        end_byte: start_byte + "LIMIT".len(),
                        start_line: 1,
                        end_line: 1,
                    },
                    parent: None,
                    name: Some(super::super::facts::Span {
                        start_byte,
                        end_byte: start_byte + "LIMIT".len(),
                    }),
                    extra_names: Vec::new(),
                    subtree_end: index as u32 + 1,
                    call_site: None,
                }
            })
            .collect::<Vec<_>>();
        let facts = FileFacts::new(
            source,
            vec![0],
            nodes,
            CompactRows::from_parts(vec![0; MIN_KIND_NAME_POSTING_ROWS + 1], Vec::new()),
            CompactRows::from_parts(vec![0; MIN_KIND_NAME_POSTING_ROWS + 1], Vec::new()),
            Vec::new(),
        );
        let provider = FakeProvider {
            files: vec![file.clone()],
            facts: HashMap::from_iter([(file.clone(), Arc::new(facts))]),
            unread_count: 0,
            census: None,
            gate: None,
        };
        let (index, _) = build_index_for_test(&provider, 1024 * 1024, content(1)).unwrap();
        let expected_dual: Vec<u32> = (0..MIN_KIND_NAME_POSTING_ROWS as u32)
            .filter(|i| i % 2 == 0)
            .collect();

        for kinds in [
            vec![NormalizedKind::Declaration],
            vec![NormalizedKind::Assignment],
            vec![NormalizedKind::Declaration, NormalizedKind::Assignment],
        ] {
            let by_kind = index
                .select(
                    &StructuralAccessRequirements::new_for_test(vec![
                        StructuralPostingTerm::Kinds(kinds.clone()),
                    ]),
                    Some(&provider.files),
                    false,
                    false,
                    &CancellationToken::default(),
                )
                .unwrap()
                .unwrap();
            assert_eq!(by_kind.facts_for(&file), expected_dual, "kinds={kinds:?}");

            let by_kind_name = index
                .select(
                    &StructuralAccessRequirements::new_for_test(vec![
                        StructuralPostingTerm::Kinds(kinds.clone()),
                        StructuralPostingTerm::ExactName(vec!["LIMIT".to_string()]),
                    ]),
                    Some(&provider.files),
                    false,
                    false,
                    &CancellationToken::default(),
                )
                .unwrap()
                .unwrap();
            assert_eq!(
                by_kind_name.facts_for(&file),
                expected_dual,
                "kind+name kinds={kinds:?}"
            );
        }

        let by_name = index
            .select(
                &StructuralAccessRequirements::new_for_test(vec![
                    StructuralPostingTerm::ExactName(vec!["LIMIT".to_string()]),
                ]),
                Some(&provider.files),
                false,
                false,
                &CancellationToken::default(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            by_name.facts_for(&file),
            (0..MIN_KIND_NAME_POSTING_ROWS as u32).collect::<Vec<_>>()
        );
    }

    #[test]
    fn non_redundant_kind_name_posting_is_selected() {
        let provider = ambiguous_name_provider();
        let (index, _) =
            build_index_for_test(&provider, 1024 * 1024, content(1)).expect("index builds");
        let requirements = StructuralAccessRequirements::new_for_test(vec![
            StructuralPostingTerm::Kinds(vec![NormalizedKind::Class]),
            StructuralPostingTerm::ExactName(vec!["Shared".to_string()]),
        ]);
        let selected = index
            .select(
                &requirements,
                Some(&provider.files),
                false,
                false,
                &CancellationToken::default(),
            )
            .expect("complete scope")
            .expect("indexed requirements");

        assert_eq!(selected.selected, "kind_name");
        assert_eq!(
            selected.estimate.candidate_facts,
            (MIN_KIND_NAME_POSTING_ROWS / 2) as u64
        );
        assert_eq!(
            selected.facts_for(&provider.files[0]),
            (0..MIN_KIND_NAME_POSTING_ROWS as u32 / 2).collect::<Vec<_>>()
        );
    }

    #[test]
    fn alternative_anchor_groups_never_prune_literal_matches() {
        let mut provider = provider();
        let file = provider.files[0].clone();
        let source = "class App: # caf\u{e9}\n    pass\n";
        let old = &provider.facts[&file];
        let facts = FileFacts::new(
            source.into(),
            vec![0, 19],
            old.nodes().to_vec(),
            CompactRows::from_parts(vec![0, 0], vec![]),
            CompactRows::from_parts(vec![0, 0], vec![]),
            vec![],
        );
        provider.facts.insert(file.clone(), Arc::new(facts));
        let (index, _) = build_index_for_test(&provider, 1024 * 1024, content(1)).unwrap();
        for first in [["caf\u{e9}", "unseen-xyz"], ["unseen-xyz", "caf\u{e9}"]] {
            for second in [["class", "absent-abc"], ["absent-abc", "class"]] {
                for groups in [[first, second], [second, first]] {
                    assert!(
                        groups
                            .iter()
                            .all(|group| group.iter().any(|literal| source.contains(literal)))
                    );
                    let groups =
                        groups.map(|g| SourceAnchorGroup::new(g.map(str::to_owned).to_vec()));
                    assert_eq!(index.source_may_contain(&file, &groups), Some(true));
                }
            }
        }
    }

    #[test]
    fn cumulative_role_key_allocations_obey_the_construction_cap() {
        use super::super::facts::{RoleTarget, Span};
        let mut provider = provider();
        let file = provider.files[0].clone();
        let mut source = String::new();
        let mut targets = vec![];
        for id in 0..8 {
            let start_byte = source.len();
            source.push_str(&format!("{id}{}", "x".repeat(32767)));
            let span = Span {
                start_byte,
                end_byte: source.len(),
            };
            let target = RoleTarget {
                canonical_operator: None,
                role: Role::Callee,
                mode: brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Plain,
                keyword: None,
                node: None,
                span,
                name: Some(span),
            };
            targets.push(target.clone());
            targets.push(target);
        }
        // Independently count the distinct retained string payload, excluding
        // repeated role references, tables, postings and temporary capacity.
        let distinct_key_bytes = source.len() as u64;
        let mut node = provider.facts[&file].nodes()[0].clone();
        node.range = Range {
            start_byte: 0,
            end_byte: source.len(),
            start_line: 1,
            end_line: 1,
        };
        node.name = None;
        let roles_end = targets.len();
        let facts = FileFacts::new(
            source,
            vec![0],
            vec![node],
            CompactRows::from_parts(vec![0, roles_end as u32], targets),
            CompactRows::from_parts(vec![0, 0], vec![]),
            vec![],
        );
        provider.facts.insert(file, Arc::new(facts));
        for budget in [60 * 1024, 64 * 1024, 68 * 1024] {
            assert!(distinct_key_bytes > budget * BUILD_WORKING_BYTES_MULTIPLIER);
            let failure = build_index_for_test(&provider, budget, content(1)).unwrap_err();
            assert!(matches!(failure, BuildFailure::Unavailable { reason, .. }
                if &*reason == "structural index construction-byte limit exceeded"));
        }
    }

    #[test]
    fn source_filter_has_no_false_negatives_and_short_anchors_verify() {
        let provider = provider();
        let (index, _) =
            build_index_for_test(&provider, 1024 * 1024, content(1)).expect("index builds");
        let file = &provider.files[0];

        assert_eq!(
            index.source_may_contain(file, &[SourceAnchorGroup::new(vec!["App".to_string()])]),
            Some(true)
        );
        assert_eq!(
            index.source_may_contain(
                file,
                &[SourceAnchorGroup::new(vec!["zzzz-absent".to_string()])]
            ),
            Some(false)
        );
        assert_eq!(
            index.source_may_contain(file, &[SourceAnchorGroup::new(vec!["z".to_string()])]),
            Some(true)
        );
    }

    #[test]
    fn request_session_defers_auto_admission_and_guards_every_selected_content() {
        let cache = SnapshotStructuralIndexCache::new(1024 * 1024);
        let session = QueryStructuralIndexSession::default();

        assert!(!cache.auto_reuse_observed(content(7)));
        session.defer_auto_build(&cache, content(7));
        session.defer_auto_build(&cache, content(7));
        assert!(
            !cache.auto_reuse_observed(content(7)),
            "sibling branches must not publish a later-request observation"
        );
        session.publish_auto_observations();
        assert!(cache.auto_reuse_observed(content(7)));

        session.record_selection(content(11));
        assert!(session.selections_are_current(|selected| selected == content(11)));
        assert!(!session.selections_are_current(|selected| selected == content(12)));
        session.record_selection(content(12));
        assert!(
            !session.selections_are_current(|_| true),
            "one request cannot combine posting selections from different workspace content"
        );
    }

    /// Milestone J (#2449): a provider that states no content identity gets no
    /// index at all -- not an index keyed by a constant, which is what the old
    /// zero-generation default silently gave it.
    #[test]
    fn a_provider_without_a_content_identity_is_never_served_from_the_index() {
        struct UnattestedProvider(FakeProvider);

        impl StructuralFactProvider for UnattestedProvider {
            fn structural_language(&self) -> Language {
                self.0.structural_language()
            }

            fn structural_content_identity(&self) -> Option<WorkspaceContentIdentity> {
                None
            }

            fn structural_files(&self) -> Vec<ProjectFile> {
                self.0.structural_files()
            }

            fn structural_source(&self, file: &ProjectFile) -> Option<String> {
                self.0.structural_source(file)
            }

            fn structural_facts(&self, file: &ProjectFile) -> Option<Arc<FileFacts>> {
                self.0.structural_facts(file)
            }

            fn structural_extraction_count(&self) -> u64 {
                0
            }

            fn structural_hydration_count(&self) -> u64 {
                0
            }

            fn structural_supports_kind(&self, kind: NormalizedKind) -> bool {
                self.0.structural_supports_kind(kind)
            }

            fn structural_supports_role(&self, role: Role) -> bool {
                self.0.structural_supports_role(role)
            }

            fn structural_supports_occurrence_role(
                &self,
                role: super::super::occurrences::OccurrenceRole,
            ) -> bool {
                self.0.structural_supports_occurrence_role(role)
            }

            fn structural_supports_environment_axis(
                &self,
                axis: super::super::resolution::EnvironmentAxis,
            ) -> bool {
                self.0.structural_supports_environment_axis(axis)
            }

            fn structural_supports_materialization_axis(
                &self,
                axis: super::super::materialization::MaterializationAxis,
            ) -> bool {
                self.0.structural_supports_materialization_axis(axis)
            }

            fn structural_supports_edge_axis(&self, axis: super::super::edges::EdgeAxis) -> bool {
                self.0.structural_supports_edge_axis(axis)
            }

            fn structural_supports_identity_axis(
                &self,
                axis: super::super::routes::IdentityAxis,
            ) -> bool {
                self.0.structural_supports_identity_axis(axis)
            }

            fn structural_supports_route_relation(
                &self,
                relation: super::super::routes::RouteHopKind,
            ) -> bool {
                self.0.structural_supports_route_relation(relation)
            }
        }

        let cache = SnapshotStructuralIndexCache::new(1024 * 1024);
        let provider = UnattestedProvider(provider());

        assert!(matches!(
            cache.acquire(&provider, &CancellationToken::default()),
            StructuralIndexAcquisition::Unavailable { reason, .. }
                if reason.contains("no content identity")
        ));
        assert_eq!(cache.len_for_test(), 0);
        let (retained, invalidated) = cache.verdicts().totals();
        assert_eq!((0, 1), (retained, invalidated));
        assert_eq!(
            vec!["content_identity_evidence_missing"],
            cache
                .verdicts()
                .recent()
                .iter()
                .map(|verdict| verdict.stable_label())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn cancellation_after_partial_construction_never_publishes() {
        let provider = provider();
        let cache = SnapshotStructuralIndexCache::new(1024 * 1024);
        let cancellation = CancellationToken::cancel_after_checks_for_test(6);

        assert!(matches!(
            cache.acquire(&provider, &cancellation),
            StructuralIndexAcquisition::Cancelled { .. }
        ));
        assert_eq!(cache.len_for_test(), 0);
    }

    #[test]
    fn census_over_budget_rejects_before_any_build_work() {
        let mut provider = provider();
        // The whole workspace is this provider's, so it is apportioned the
        // whole memo budget below and still needs far more than that.
        provider.census = Some(StructuralIndexCensus {
            files: 4_096,
            source_bytes: 64 * 1024 * 1024,
            workspace_source_bytes: 64 * 1024 * 1024,
        });
        let cache = SnapshotStructuralIndexCache::new(1024 * 1024);

        let StructuralIndexAcquisition::Unavailable { reason, build, .. } =
            cache.acquire(&provider, &CancellationToken::default())
        else {
            panic!("an index that cannot be retained must not be built")
        };

        assert!(
            reason.contains("estimated retained-byte limit exceeded"),
            "unexpected rejection reason: {reason}"
        );
        // The whole point: the rejection costs no fact acquisition, no
        // posting assembly, and no measured build time.
        assert_eq!(build, StructuralIndexBuildMetrics::default());
        assert_eq!(build.elapsed_ns, 0);
        assert_eq!(build.files, 0);
        assert_eq!(cache.len_for_test(), 0);
    }

    #[test]
    fn a_build_in_flight_is_visible_to_a_caller_that_can_scan_instead() {
        let gate = Arc::new(BuildGate::default());
        let mut provider = provider();
        provider.gate = Some(Arc::clone(&gate));
        let content_identity = provider
            .structural_content_identity()
            .expect("fake provider states its content");
        let cache = SnapshotStructuralIndexCache::new(16 * 1024 * 1024);
        let cancellation = CancellationToken::default();

        assert!(!cache.build_in_flight(content_identity));

        std::thread::scope(|scope| {
            let builder = scope.spawn(|| cache.acquire(&provider, &CancellationToken::default()));

            // The flight is claimed before any fact is acquired, so a request
            // that arrives now sees a build it must not follow, and no index.
            let deadline = Instant::now() + std::time::Duration::from_secs(30);
            while !cache.build_in_flight(content_identity) {
                assert!(
                    Instant::now() < deadline,
                    "the build never claimed a flight"
                );
                std::thread::yield_now();
            }
            assert!(
                cache.get_ready(content_identity, &cancellation).is_none(),
                "an in-flight build must not present a half-built index"
            );

            gate.release();
            assert!(matches!(
                builder.join().expect("the build thread must not panic"),
                StructuralIndexAcquisition::Ready {
                    lifecycle: StructuralIndexLifecycle::Built,
                    ..
                }
            ));
        });

        assert!(!cache.build_in_flight(content_identity));
        assert!(
            cache.get_ready(content_identity, &cancellation).is_some(),
            "the request after the build must find the index"
        );
    }

    #[test]
    #[hardwon("#2879: fixed provider shares starved the usable Rust posting index")]
    fn a_minority_language_keeps_a_floor_of_the_shared_budget() {
        let memo_budget_bytes = 256 * 1024 * 1024;
        // A handful of tiny files whose index costs per file, not per byte:
        // the Ruby shape measured in #2879.
        let minority = StructuralIndexCensus {
            files: 20,
            source_bytes: 2_457,
            workspace_source_bytes: 66_925_413,
        };
        let budget = provider_index_budget(memo_budget_bytes, minority);

        assert!(
            budget.max_retained_bytes >= budget.estimated_retained_bytes,
            "a minority language must not be apportioned out of existence: {budget:?}"
        );
        assert_eq!(
            budget.max_retained_bytes, budget.estimated_retained_bytes,
            "a provider is never handed more budget than its own index can use"
        );
    }

    #[test]
    #[hardwon("#2879: fixed provider shares rejected the workspace-sized dominant index")]
    fn a_dominant_language_is_apportioned_more_than_a_fixed_share() {
        let memo_budget_bytes = 256 * 1024 * 1024;
        // The Rust slice of this repository, whose index needed 103_636_999
        // retained bytes and was rejected by the old fixed memo/4 share.
        let dominant = StructuralIndexCensus {
            files: 1_998,
            source_bytes: 64_535_673,
            workspace_source_bytes: 66_925_413,
        };
        let budget = provider_index_budget(memo_budget_bytes, dominant);

        assert!(
            budget.max_retained_bytes > memo_budget_bytes / 4,
            "a language holding 96% of the workspace source must outgrow the \
             old fixed share: {budget:?}"
        );
        assert!(
            budget.max_retained_bytes >= 103_636_999,
            "the measured Rust index must now fit its budget: {budget:?}"
        );
        assert!(
            budget.max_retained_bytes <= memo_budget_bytes,
            "no provider may claim more than the shared budget: {budget:?}"
        );
    }

    #[test]
    fn deterministic_rejection_is_reused_without_rebuilding_the_generation() {
        let provider = provider();
        let cache = SnapshotStructuralIndexCache::new(1);

        let StructuralIndexAcquisition::Unavailable {
            reason: first_reason,
            build: first_build,
            ..
        } = cache.acquire(&provider, &CancellationToken::default())
        else {
            panic!("first acquisition must reject the fixed footprint")
        };
        let StructuralIndexAcquisition::Unavailable {
            reason: second_reason,
            build: second_build,
            ..
        } = cache.acquire(&provider, &CancellationToken::default())
        else {
            panic!("second acquisition must reuse the rejection")
        };

        assert_eq!(first_reason, second_reason);
        assert!(first_build.elapsed_ns > 0);
        assert_eq!(second_build, StructuralIndexBuildMetrics::default());
        assert_eq!(cache.len_for_test(), 0);
    }

    // These are the layouts at master e0b353889e5. Keeping the empty
    // inventory in the existing recovered-files slot makes the raw index cost
    // identical for a macro-free provider, including its per-file footprint.
    #[allow(dead_code)]
    struct MasterIndexFile {
        file: ProjectFile,
        selection_digest: StableDigest,
        source_bytes: u64,
        node_count: u32,
        fact_nodes: u32,
        recovered_regions: Box<[super::super::facts::RecoveredRegion]>,
    }

    #[allow(dead_code)]
    struct MasterSnapshotIndex {
        charge: AllocationCharge,
        content_identity: WorkspaceContentIdentity,
        files: Box<[MasterIndexFile]>,
        file_ids: HashMap<ProjectFile, u32>,
        kind_postings: HashMap<NormalizedKind, Box<[FactAddress]>>,
        name_postings: HashMap<Box<str>, Box<[FactAddress]>>,
        kind_name_postings: KindNamePostings,
        role_postings: HashMap<RolePostingKey, Box<[FactAddress]>>,
        source_trigram_filters: Box<[u64]>,
        recovered_files: Box<[u32]>,
        fact_nodes: u64,
        retained_bytes: u64,
        allocated_bytes: u64,
    }

    #[test]
    #[hardwon("#14077: empty item inventories must not change the master index footprint")]
    fn macro_free_index_size_matches_master() {
        let provider = provider();
        let (index, _) = build_index_for_test(&provider, 32 * 1024, content(1)).unwrap();
        assert!(matches!(index.coverage, CoverageIndex::RecoveredOnly(_)));
        assert_eq!(
            size_of::<StructuralIndexFile>(),
            size_of::<MasterIndexFile>()
        );
        assert_eq!(
            size_of::<SnapshotStructuralIndex>(),
            size_of::<MasterSnapshotIndex>()
        );
        // Recompute the complete raw total using the e0b353889e5 accounting,
        // independently of retained_bytes(), including every owned buffer.
        let mut master_bytes = (size_of::<MasterSnapshotIndex>()
            + 2 * size_of::<Arc<MasterSnapshotIndex>>()
            + index.files.len() * size_of::<MasterIndexFile>()
            + std::mem::size_of_val(index.coverage.recovered())
            + index.source_trigram_filters.len() * size_of::<u64>())
            as u64;
        master_bytes += hash_table_allocation_bytes::<ProjectFile, u32>(index.file_ids.capacity());
        master_bytes += hash_table_allocation_bytes::<NormalizedKind, Box<[FactAddress]>>(
            index.kind_postings.capacity(),
        );
        master_bytes += hash_table_allocation_bytes::<Box<str>, Box<[FactAddress]>>(
            index.name_postings.capacity(),
        );
        master_bytes += hash_table_allocation_bytes::<
            Box<str>,
            Vec<(NormalizedKind, Box<[FactAddress]>)>,
        >(index.kind_name_postings.capacity());
        master_bytes += hash_table_allocation_bytes::<RolePostingKey, Box<[FactAddress]>>(
            index.role_postings.capacity(),
        );
        master_bytes += index
            .files
            .iter()
            .map(|file| {
                file.recovered_regions.len() * size_of::<super::super::facts::RecoveredRegion>()
            })
            .sum::<usize>() as u64;
        master_bytes += index
            .name_postings
            .iter()
            .map(|(name, posting)| name.len() + posting.len() * size_of::<FactAddress>())
            .sum::<usize>() as u64;
        master_bytes += index
            .role_postings
            .iter()
            .map(|(key, posting)| key.value.len() + posting.len() * size_of::<FactAddress>())
            .sum::<usize>() as u64;
        master_bytes += index
            .kind_name_postings
            .iter()
            .map(|(name, combinations)| {
                name.len()
                    + combinations.capacity() * size_of::<(NormalizedKind, Box<[FactAddress]>)>()
                    + combinations
                        .iter()
                        .map(|(_, posting)| posting.len() * size_of::<FactAddress>())
                        .sum::<usize>()
            })
            .sum::<usize>() as u64;
        master_bytes += index
            .kind_postings
            .values()
            .map(|posting| posting.len() * size_of::<FactAddress>())
            .sum::<usize>() as u64;
        assert_eq!(index.retained_bytes, master_bytes);
    }

    #[test]
    #[hardwon("#14077: sparse item inventory gets its exact retained allowance")]
    fn unread_inventory_retention_allowance_boundary() {
        let mut provider = provider();
        let (without, _) = build_index_for_test(&provider, 32 * 1024, content(1)).unwrap();
        provider.unread_count = 2;
        let (with, _) = build_index_for_test(&provider, 32 * 1024, content(1)).unwrap();
        let extra = (size_of::<CoverageWithUnread>()
            + size_of::<UnreadItemFile>()
            + 2 * size_of::<Range>()) as u64;
        assert_eq!(with.retained_bytes, without.retained_bytes + extra);
        assert_eq!(with.unread_item_regions(&provider.files[0]).len(), 2);
        let files = provider.structural_files();
        let cancellation = CancellationToken::default();
        assert!(
            build_index(
                &provider,
                files.clone(),
                &cancellation,
                without.retained_bytes,
                with.retained_bytes,
                content(1)
            )
            .is_ok()
        );
        assert!(matches!(build_index(&provider, files, &cancellation,
            without.retained_bytes, with.retained_bytes - 1, content(1)),
            Err(BuildFailure::Unavailable { reason, .. })
                if &*reason == "structural index retained-byte limit exceeded"));
    }

    #[test]
    #[hardwon("#14077: unread region arrays bypassed the index construction budget")]
    fn unread_regions_are_charged_during_index_construction() {
        let mut provider = provider();
        assert!(build_index_for_test(&provider, 32 * 1024, content(1)).is_ok());
        provider.unread_count = 100_000;
        let failure = build_index_for_test(&provider, 32 * 1024, content(1))
            .expect_err("the region array must exhaust the construction budget");
        assert!(matches!(failure, BuildFailure::Unavailable { reason, .. }
            if &*reason == "structural index construction-byte limit exceeded"));
    }

    #[test]
    fn long_identifier_is_rejected_before_index_key_allocation_exceeds_budget() {
        let temp = tempfile::tempdir().expect("temp dir").keep();
        let root = temp.canonicalize().expect("canonical root");
        let file = ProjectFile::new(root, "large.py");
        let identifier = "a".repeat(256 * 1024);
        let facts = FileFacts::new(
            identifier.clone(),
            vec![0],
            vec![NormalizedNode {
                kind: NormalizedKind::Class,
                secondary_kind: None,
                boolean_value: None,
                parenthesized: None,
                assignment_shape: None,
                integer_literal_value: None,
                duplicate_key: None,
                is_async: None,
                unsafe_context: None,
                declaration_attributes: None,
                string_value: None,
                construct: None,
                range: Range {
                    start_byte: 0,
                    end_byte: identifier.len(),
                    start_line: 1,
                    end_line: 1,
                },
                parent: None,
                name: Some(super::super::facts::Span {
                    start_byte: 0,
                    end_byte: identifier.len(),
                }),
                extra_names: Vec::new(),
                subtree_end: 1,
                call_site: None,
            }],
            CompactRows::from_parts(vec![0, 0], Vec::new()),
            CompactRows::from_parts(vec![0, 0], Vec::new()),
            Vec::new(),
        );
        let provider = FakeProvider {
            files: vec![file.clone()],
            facts: HashMap::from_iter([(file, Arc::new(facts))]),
            unread_count: 0,
            census: None,
            gate: None,
        };

        let failure = build_index_for_test(&provider, 32 * 1024, content(1))
            .expect_err("identifier key must be rejected by construction budget");
        assert!(matches!(
            failure,
            BuildFailure::Unavailable { reason, .. }
                if &*reason == "structural index construction-byte limit exceeded"
        ));
    }

    #[test]
    #[hardwon("#1459: provider index rejection must name the unavailable facts file")]
    fn unavailable_provider_facts_never_publish() {
        let mut provider = provider();
        provider.facts.clear();
        let cache = SnapshotStructuralIndexCache::new(1024 * 1024);

        let StructuralIndexAcquisition::Unavailable { reason, .. } =
            cache.acquire(&provider, &CancellationToken::default())
        else {
            panic!("factless provider must be unavailable")
        };
        // The rejection names the poisoning file so an all-or-nothing abort is
        // diagnosable from the profile (#1459).
        assert!(
            reason.starts_with("structural index facts unavailable: "),
            "{reason}"
        );
        assert!(reason.ends_with(".py"), "{reason}");
        assert_eq!(cache.len_for_test(), 0);
    }

    #[test]
    fn complete_index_is_reused_by_the_snapshot_owner() {
        let provider = provider();
        let cache = SnapshotStructuralIndexCache::new(1024 * 1024);
        let cancellation = CancellationToken::default();

        let StructuralIndexAcquisition::Ready {
            index: first,
            lifecycle: StructuralIndexLifecycle::Built,
            ..
        } = cache.acquire(&provider, &cancellation)
        else {
            panic!("first acquisition must build")
        };
        let StructuralIndexAcquisition::Ready {
            index: second,
            lifecycle: StructuralIndexLifecycle::Hit,
            ..
        } = cache.acquire(&provider, &cancellation)
        else {
            panic!("second acquisition must hit")
        };

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.len_for_test(), 1);
    }

    #[test]
    fn cancelled_build_never_publishes() {
        let provider = provider();
        let cache = SnapshotStructuralIndexCache::new(1024 * 1024);
        let cancellation = CancellationToken::default();
        cancellation.cancel();

        assert!(matches!(
            cache.acquire(&provider, &cancellation),
            StructuralIndexAcquisition::Cancelled { .. }
        ));
        assert_eq!(cache.len_for_test(), 0);
    }

    #[test]
    fn fixed_footprint_over_budget_never_publishes() {
        let provider = provider();
        let cache = SnapshotStructuralIndexCache::new(1);

        assert!(matches!(
            cache.acquire(&provider, &CancellationToken::default()),
            StructuralIndexAcquisition::Unavailable { reason, .. }
                if &*reason == "structural index retained-byte limit exceeded"
        ));
        assert_eq!(cache.len_for_test(), 0);
    }

    #[test]
    #[hardwon("#2879: an index that fit the retained budget was rejected before construction")]
    fn census_within_budget_still_builds() {
        let mut provider = provider();
        provider.census = Some(StructuralIndexCensus {
            files: 1,
            source_bytes: 64 * 1024,
            workspace_source_bytes: 64 * 1024,
        });
        let cache = SnapshotStructuralIndexCache::new(16 * 1024 * 1024);

        assert!(matches!(
            cache.acquire(&provider, &CancellationToken::default()),
            StructuralIndexAcquisition::Ready {
                lifecycle: StructuralIndexLifecycle::Built,
                ..
            }
        ));
        assert_eq!(cache.len_for_test(), 1);
    }

    #[test]
    fn cancelled_candidate_selection_stops_without_rows() {
        let provider = ambiguous_name_provider();
        let (index, _) =
            build_index_for_test(&provider, 1024 * 1024, content(1)).expect("index builds");
        let requirements = StructuralAccessRequirements::new_for_test(vec![
            StructuralPostingTerm::Kinds(vec![NormalizedKind::Class]),
            StructuralPostingTerm::ExactName(vec!["Shared".to_string()]),
        ]);
        let cancellation = CancellationToken::default();
        cancellation.cancel();

        assert_eq!(
            index
                .select(
                    &requirements,
                    Some(&provider.files),
                    false,
                    true,
                    &cancellation,
                )
                .expect_err("selection must observe cancellation"),
            "structural index selection cancelled"
        );
    }
}
