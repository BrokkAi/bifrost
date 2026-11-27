//! The analyzer read ledger: what one request actually read, in a closed,
//! mount-free vocabulary (Milestone 1 of the impact-sliced `--diff-base` plan).
//!
//! A policy evaluation is reusable only when every input it read is provably
//! unchanged. "Every input it read" has to be a recorded fact, not an argument
//! about which files a policy *should* depend on, because findings move across
//! files through analyzer derivation funnels (dispatch, reference candidates,
//! the usage-ranking graph, the import topology, the descendant index) and not
//! through import edges alone. A [`ReadLedger`] attached to one
//! [`crate::analyzer::AnalyzerQueryContext`] collects one [`ReadKey`] per
//! funnel crossing while the request runs, and counts the crossings it could
//! not attribute. A ledger with a nonzero unattributed count describes an
//! execution whose inputs are not completely known, so nothing derived under it
//! may be reused.
//!
//! Three rules govern the vocabulary:
//!
//! * **Mount-free.** Every identity is comparable across two checkouts of the
//!   same content. Paths are workspace-relative; whole artifacts use
//!   [`crate::analyzer::semantic::ids::SemanticArtifactKey::public_fingerprint`]
//!   and procedure-local questions use stable declaration lineage. No key
//!   carries a [`crate::analyzer::ProjectFile`] (which knows its root), a
//!   `WorkspaceMountId`, or a process-local generation counter. The base half
//!   of a `--diff-base` run is analyzed at a temporary root, so a mount-bearing
//!   key could never equal its head counterpart.
//! * **Exactly keyed, or coarse and honest.** A funnel whose answer is keyed by
//!   an exact name records [`ReadKey::Index`] with that name. A funnel that
//!   searches the whole name index by prefix, suffix, or pattern cannot be
//!   verified by exact-key membership, so it records [`ReadKey::Scope`] -- the
//!   whole-language dependency -- instead of an `Index` key that would look
//!   precise and verify unsoundly.
//! * **A superset is sound; a subset is not.** Recording more than a unit truly
//!   read can only cost reuse. Recording less would let a changed input pass
//!   verification. Every judgement call here goes the over-recording way.
//!
//! An answer of "nothing" is an answer, and it is keyed the same way. A name
//! that resolved to no declaration read exactly the index keys a resolved name
//! would have read, so it records them; a specifier that resolved to no file
//! read the absence of each path it probed, so it records one
//! [`ReadKey::PathAbsent`] per path. Without those, a unit that found nothing
//! would carry no dependency on the file that later answers it, which is the
//! one direction the third rule forbids.
//!
//! The digest is over the sorted canonical encodings of the keys, so two
//! executions over byte-equal content at different roots produce the same
//! [`ReadSetDigest`]. That equality is the property the whole plan rests on: it
//! is what lets a unit published from the exported base match a unit the head
//! would have computed.
pub use brokk_bifrost_store_api::read_ledger::{ReadSetDigest, SelectionRead, read_set_digest};

use crate::hash::{HashMap, HashSet};
use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
use std::borrow::Cow;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// Selection evidence survives nested captures and is independent of unit
/// publication, including evaluations that produce no units.
#[derive(Default)]
pub struct EvaluationSelectionReads {
    keys: Mutex<HashSet<ReadKey>>,
}

impl EvaluationSelectionReads {
    pub fn keys(&self) -> Vec<ReadKey> {
        let mut keys: Vec<_> = self
            .keys
            .lock()
            .expect("selection reads poisoned")
            .iter()
            .cloned()
            .collect();
        keys.sort_unstable();
        keys
    }
}

/// Hand the reads a nested evaluation collected to the evaluation around it.
pub fn forward_evaluation_selection_reads(keys: &[ReadKey]) {
    for key in keys {
        record_evaluation_selection_read(key);
    }
}

/// Whether collected selection reads may be recorded with an admitted row:
/// every one is a named key a persisted read set may hold. An unnamed or
/// unboundable selection read never reaches this set; it joins the evaluation
/// verdict instead.
pub fn recordable_selection_evidence(
    keys: &[ReadKey],
) -> brokk_bifrost_core::analyzer::reuse_verdict::SelectionEvidence {
    use brokk_bifrost_core::analyzer::reuse_verdict::SelectionEvidence;
    if keys
        .iter()
        .all(|key| key.is_selection_authority() && key.is_persistable())
    {
        SelectionEvidence::Complete
    } else {
        SelectionEvidence::Incomplete
    }
}

pub(crate) fn record_evaluation_selection_read(key: &ReadKey) {
    if key.is_selection_authority()
        && let Some(evaluation) =
            brokk_bifrost_core::analyzer::carried_context::current_evaluation()
    {
        evaluation
            .selection_reads::<EvaluationSelectionReads>()
            .keys
            .lock()
            .expect("selection reads poisoned")
            .insert(key.clone());
    }
}

use crate::analyzer::canonical_hash::CanonicalHasher;
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::{CodeUnit, Language, ProjectFile, SignatureMetadata};
use crate::path_utils::rel_path_string;

pub use crate::analyzer::semantic::read_ledger::IndexFamily;
#[allow(unused_imports)]
pub(crate) use crate::analyzer::semantic::read_ledger::READ_KEY_DOMAIN;
/// Domain for the digest of a whole read set.
pub use crate::analyzer::semantic::read_ledger::{FactSubject, WorkspaceFactFamily};

pub use crate::analyzer::semantic::read_ledger::LookupKind;

pub use crate::analyzer::semantic::read_ledger::ReadKey;

/// Domain for the digest of an answer that is a set of declarations.
const DECLARATION_SET_DOMAIN: &[u8] = b"bifrost-read-ledger:declaration-set:v1";
/// Domain for all full declaration identities matching one rendered question.
const DECLARATION_CANDIDATES_DOMAIN: &[u8] = b"bifrost-read-ledger:declaration-candidates:v1";
/// Domain for the exact declaration facts consumed by a language resolver.
const DECLARATION_FACTS_DOMAIN: &[u8] = b"bifrost-read-ledger:declaration-facts:v1";
/// Domain for a declaration-facts question whose declaration is absent.
const ABSENT_DECLARATION_FACTS_DOMAIN: &[u8] = b"bifrost-read-ledger:absent-declaration-facts:v1";
/// Domain for the structured signature metadata of one declaration.
const SIGNATURE_METADATA_DOMAIN: &[u8] = b"bifrost-read-ledger:signature-metadata:v1";
/// Domain for a signature-metadata question whose declaration is absent.
const ABSENT_SIGNATURE_METADATA_DOMAIN: &[u8] = b"bifrost-read-ledger:absent-signature-metadata:v1";
/// Domain for the answer digest of a summary lookup that found nothing.
const ABSENT_SUMMARY_DOMAIN: &[u8] = b"bifrost-read-ledger:absent-summary:v1";
/// Domain for the digest of an answer that is a set of files.
const FILE_SET_DOMAIN: &[u8] = b"bifrost-read-ledger:file-set:v1";

pub use crate::analyzer::semantic::read_ledger::LookupQuestion;

pub use crate::analyzer::semantic::read_ledger::CallSiteLocator;

/// The canonical digest of an answer that is a set of declarations.
///
/// Sorted by mount-free identity, so it is a function of the set and not of the
/// order the producer happened to enumerate it in, and equal across checkouts.
pub fn declaration_set_digest<'a>(units: impl IntoIterator<Item = &'a CodeUnit>) -> StableDigest {
    let mut identities = units
        .into_iter()
        .map(|unit| {
            (
                rel_path_string(unit.source()),
                unit.fq_name(),
                (unit.physical_unit() != unit).then(|| unit.declaration_id()),
            )
        })
        .collect::<Vec<_>>();
    identities.sort();
    identities.dedup();
    let mut hasher = CanonicalHasher::new(DECLARATION_SET_DOMAIN);
    hasher.value(
        &u64::try_from(identities.len())
            .expect("usize fits u64 on supported targets")
            .to_be_bytes(),
    );
    for (path, fq_name, placed) in identities {
        hasher.field(&path, fq_name.as_bytes());
        if let Some(placed) = placed {
            hasher.field("placed_rust_declaration", placed.as_str().as_bytes());
        }
    }
    StableDigest::from_array(hasher.finish())
}

/// Exact parser candidate set for a declaration-shaped question, including an
/// empty set. `DeclarationId` contains every field used by `CodeUnit` equality
/// while spelling the source as a workspace-relative path. A persisted expected
/// unit can test membership in this set without making those fields question
/// fields; its own fragment reads separately certify that expected unit.
pub fn declaration_candidate_set_digest<'a>(
    question: &LookupQuestion,
    units: impl IntoIterator<Item = &'a CodeUnit>,
) -> StableDigest {
    assert!(matches!(question, LookupQuestion::Declaration { .. }));
    let mut identities = units
        .into_iter()
        .filter(|unit| declaration_question_matches(question, unit))
        .map(|unit| unit.declaration_id().to_string())
        .collect::<Vec<_>>();
    identities.sort_unstable();
    identities.dedup();
    let mut hasher = CanonicalHasher::new(DECLARATION_CANDIDATES_DOMAIN);
    hasher.sequence("candidates", &identities, |digest, identity| {
        digest.value(identity.as_bytes());
    });
    StableDigest::from_array(hasher.finish())
}

/// The declaration-shape predicate shared by candidate inventory and digest.
pub fn declaration_question_matches(question: &LookupQuestion, unit: &CodeUnit) -> bool {
    let LookupQuestion::Declaration {
        rel_path,
        fq_name,
        kind,
        signature,
    } = question
    else {
        unreachable!("declaration candidate sets require a declaration question")
    };
    rel_path_string(unit.source()) == **rel_path
        && unit.fq_name() == **fq_name
        && unit.kind() == *kind
        && unit.signature() == signature.as_deref()
}

pub(crate) fn declaration_candidates_lookup_key<'a>(
    kind: LookupKind,
    language: Option<Language>,
    name: impl Into<String>,
    declarations: impl IntoIterator<Item = &'a CodeUnit>,
) -> ReadKey {
    ReadKey::lookup(
        kind,
        LookupQuestion::Name {
            language,
            name: name.into().into(),
        },
        declaration_set_digest(declarations),
    )
}

/// The canonical digest of the exact declaration facts a resolver consumed.
///
/// A declaration identity includes the normalized source path, structured
/// qualified name, kind, synthetic bit, and signature. The optional parent is
/// folded separately so a target whose owner changes cannot retain the old
/// answer even when the target's own identity is unchanged.
pub fn declaration_facts_digest(declaration: &CodeUnit, parent: Option<&CodeUnit>) -> StableDigest {
    let mut hasher = CanonicalHasher::new(DECLARATION_FACTS_DOMAIN);
    hasher.field(
        "declaration",
        declaration.declaration_id().as_str().as_bytes(),
    );
    match parent {
        Some(parent) => hasher.field("parent", parent.declaration_id().as_str().as_bytes()),
        None => hasher.field("parent", b"absent"),
    }
    StableDigest::from_array(hasher.finish())
}

/// The answer digest of a declaration-facts lookup whose declaration is absent.
pub fn absent_declaration_facts_digest() -> StableDigest {
    absent_answer_digest(ABSENT_DECLARATION_FACTS_DOMAIN)
}

/// The exact answer of hydrating one path-backed module, including absence.
pub(crate) fn path_synthetic_module_digest(module: Option<&CodeUnit>) -> StableDigest {
    module.map_or_else(absent_declaration_facts_digest, |module| {
        declaration_facts_digest(module, None)
    })
}

/// Complete eligible path-symbol set, without hydrated declaration facts.
pub(crate) fn path_synthetic_modules_digest(
    language: Language,
    modules: &[(String, crate::analyzer::store::PathSymbolRow, bool)],
) -> StableDigest {
    let mut facts = modules
        .iter()
        .map(|(storage_language, row, has_imports)| {
            (
                storage_language.as_str(),
                row.rel_path.as_str(),
                row.exact_fqn.as_str(),
                crate::analyzer::store::code_unit_kind_to_i64(row.kind),
                row.requires_imports,
                row.requires_imports && *has_imports,
            )
        })
        .collect::<Vec<_>>();
    facts.sort();
    facts.dedup();
    let mut hash = CanonicalHasher::new(b"path-synthetic-modules-set-v2");
    hash.value(language.config_label().as_bytes());
    hash.sequence(
        "modules",
        &facts,
        |hash, (storage, path, identity, kind, requires, present)| {
            hash.value(storage.as_bytes());
            hash.value(path.as_bytes());
            hash.value(identity.as_bytes());
            hash.value(&kind.to_be_bytes());
            hash.value(&[u8::from(*requires), u8::from(*present)]);
        },
    );
    StableDigest::from_array(hash.finish())
}

fn absent_answer_digest(domain: &[u8]) -> StableDigest {
    StableDigest::from_array(CanonicalHasher::new(domain).finish())
}

/// The canonical digest of one declaration's structured signature metadata.
pub fn signature_metadata_digest(
    declaration: &CodeUnit,
    metadata: &[SignatureMetadata],
) -> StableDigest {
    let mut hasher = CanonicalHasher::new(SIGNATURE_METADATA_DOMAIN);
    hasher.field(
        "declaration",
        declaration.declaration_id().as_str().as_bytes(),
    );
    hasher.sequence("metadata", metadata, |hasher, metadata| {
        hasher.value(
            &serde_json::to_vec(&metadata.without_source_positions())
                .expect("signature metadata has a deterministic serialization"),
        );
    });
    StableDigest::from_array(hasher.finish())
}

/// The answer digest of a signature-metadata lookup whose declaration is absent.
pub fn absent_signature_metadata_digest() -> StableDigest {
    absent_answer_digest(ABSENT_SIGNATURE_METADATA_DOMAIN)
}

/// The answer digest of a procedure-summary lookup that found nothing.
///
/// Absence is an answer, and it is keyed the same way a hit is: a solve that
/// read "no summary is retained under this identity" depends on the head still
/// holding none, exactly as a solve that read a summary depends on the head
/// holding the same one. One fixed digest is enough because the identity that
/// was asked about is already in the question.
pub fn absent_summary_digest() -> StableDigest {
    absent_answer_digest(ABSENT_SUMMARY_DOMAIN)
}

/// The canonical digest of an answer that is a set of files.
pub fn file_set_digest<'a>(files: impl IntoIterator<Item = &'a ProjectFile>) -> StableDigest {
    let mut paths = files.into_iter().map(rel_path_string).collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    let mut hasher = CanonicalHasher::new(FILE_SET_DOMAIN);
    hasher.value(
        &u64::try_from(paths.len())
            .expect("usize fits u64 on supported targets")
            .to_be_bytes(),
    );
    for path in paths {
        hasher.value(path.as_bytes());
    }
    StableDigest::from_array(hasher.finish())
}

pub use brokk_bifrost_semantic::analyzer::semantic::derivation_cause::{
    DerivationExecutionCause, reason,
};

// Hash once per routed read, including when several ledgers consume it.
// Equality still compares the entire key; the hash is never an identity.
fn read_key_hash(key: &ReadKey) -> u64 {
    #[cfg(not(feature = "randomized-hash"))]
    {
        rustc_hash::FxBuildHasher.hash_one(key)
    }
    #[cfg(feature = "randomized-hash")]
    {
        static HASHER: std::sync::OnceLock<std::collections::hash_map::RandomState> =
            std::sync::OnceLock::new();
        HASHER.get_or_init(Default::default).hash_one(key)
    }
}

#[derive(Debug, Default, Clone)]
struct LocalReadKeys {
    table: hashbrown::HashTable<(u64, ReadKey)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ReadInputIdentity {
    Receipt(usize),
    Capture(u64),
}

#[derive(Debug, Clone)]
enum ReadInput {
    Receipt(Arc<[ReadKey]>),
    Capture(Arc<ReadSnapshot>),
}

impl ReadInput {
    fn key_entries(&self) -> usize {
        match self {
            Self::Receipt(keys) => keys.len(),
            Self::Capture(snapshot) => snapshot.key_entries,
        }
    }

    fn nodes(&self) -> usize {
        match self {
            Self::Receipt(_) => 1,
            Self::Capture(snapshot) => snapshot.nodes,
        }
    }
}

// Bound transitive reference metadata and Arc drop depth, even for repeated
// captures of the same one-key answer. Crossing the bound compacts into the
// existing owned key table; the recorded set never changes.
const MAX_READ_SNAPSHOT_NODES: usize = 256;
// Referenced payloads are bounded too: overlapping wide receipts must not
// retain many copies of a workspace-sized input set. Larger inputs compact
// into the one owned set the ledger would have held without deferred replay.
const MAX_REFERENCED_READ_KEYS: usize = 16_384;

#[derive(Debug)]
struct ReadSnapshot {
    capture: u64,
    generation: u64,
    local: Arc<LocalReadKeys>,
    inputs: Vec<ReadInput>,
    nodes: usize,
    key_entries: usize,
    // At most one canonical publication per immutable snapshot.
    canonical: OnceLock<Arc<[ReadKey]>>,
}

/// Visit every key `inputs` reach, with its hash, walking each nested snapshot
/// and each receipt once. Keys shared between inputs may be visited more than
/// once. Returns the work done, for the callers' accounting.
fn visit_input_keys<'a>(
    inputs: impl IntoIterator<Item = &'a ReadInput>,
    mut visit: impl FnMut(u64, &'a ReadKey),
) -> usize {
    let mut work = 0usize;
    let mut stack: Vec<&ReadSnapshot> = Vec::new();
    let mut visited = HashSet::default();
    let mut receipts = HashSet::default();
    let mut enqueue = |input: &'a ReadInput,
                       stack: &mut Vec<&'a ReadSnapshot>,
                       work: &mut usize,
                       visit: &mut dyn FnMut(u64, &'a ReadKey)| {
        *work = work.saturating_add(1);
        match input {
            ReadInput::Capture(child) => stack.push(child),
            ReadInput::Receipt(keys) => {
                if receipts.insert(keys.as_ptr()) {
                    for key in keys.iter() {
                        *work = work.saturating_add(1);
                        visit(read_key_hash(key), key);
                    }
                }
            }
        }
    };
    for input in inputs {
        enqueue(input, &mut stack, &mut work, &mut visit);
    }
    while let Some(snapshot) = stack.pop() {
        work = work.saturating_add(1);
        if !visited.insert(std::ptr::from_ref(snapshot)) {
            continue;
        }
        for (hash, key) in &snapshot.local.table {
            work = work.saturating_add(1);
            visit(*hash, key);
        }
        for input in &snapshot.inputs {
            enqueue(input, &mut stack, &mut work, &mut visit);
        }
    }
    work
}

impl ReadSnapshot {
    fn unique_keys(&self) -> hashbrown::HashTable<(u64, &ReadKey)> {
        self.unique_keys_with_work().0
    }

    fn unique_keys_with_work(&self) -> (hashbrown::HashTable<(u64, &ReadKey)>, usize) {
        let mut unique = hashbrown::HashTable::new();
        let mut add = |hash: u64, key| {
            unique
                .entry(hash, |(_, previous)| *previous == key, |(hash, _)| *hash)
                .or_insert((hash, key));
        };
        let mut work = 1usize;
        for (hash, key) in &self.local.table {
            work = work.saturating_add(1);
            add(*hash, key);
        }
        work = work.saturating_add(visit_input_keys(&self.inputs, add));
        (unique, work)
    }

    fn unordered_keys(&self) -> Vec<ReadKey> {
        self.unordered_keys_with_work().0
    }

    fn unordered_keys_with_work(&self) -> (Vec<ReadKey>, usize) {
        let (unique, visits) = self.unique_keys_with_work();
        let work = visits.saturating_add(unique.len());
        (unique.iter().map(|(_, key)| (*key).clone()).collect(), work)
    }

    fn contains(&self, key: &ReadKey) -> bool {
        let hash = read_key_hash(key);
        let mut stack = vec![self];
        let mut visited = HashSet::default();
        while let Some(snapshot) = stack.pop() {
            if !visited.insert(std::ptr::from_ref(snapshot)) {
                continue;
            }
            if snapshot
                .local
                .table
                .find(hash, |(_, previous)| previous == key)
                .is_some()
            {
                return true;
            }
            for input in &snapshot.inputs {
                match input {
                    ReadInput::Capture(child) => stack.push(child),
                    ReadInput::Receipt(keys) if keys.contains(key) => return true,
                    ReadInput::Receipt(_) => {}
                }
            }
        }
        false
    }
}

#[derive(Debug, Default)]
struct RecordedKeys {
    generation: u64,
    local: Arc<LocalReadKeys>,
    last: Option<usize>,
    inputs: HashMap<ReadInputIdentity, ReadInput>,
    nodes: usize,
    referenced_keys: usize,
    // One immutable snapshot of this ledger's current named set. Clear it only
    // when that set changes; diagnostic counts have independent event semantics.
    snapshot: Option<Arc<ReadSnapshot>>,
}

/// The set of inputs one request read, plus the crossings it could not name.
///
/// Shared behind an `Arc` and written from every thread the analyzer spends the
/// request's work on. A replayable funnel's nested capture shadows only its
/// explicitly linked enclosing ledger. Reads follow request attribution carried
/// to each helper task; explicit Broadcast records background inputs on all
/// active ledgers. Ordinary nested scopes carry no ledger and leave
/// their enclosing ledger visible.
#[derive(Debug)]
pub struct ReadLedger {
    runtime_cache_touched: std::sync::atomic::AtomicBool,
    identity: brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity,
    keys: Mutex<RecordedKeys>,
    unattributed_reads: AtomicUsize,
    execution_dependences: AtomicUsize,
    // The part of `execution_dependences` caused by a refused budget charge.
    budget_dependences: AtomicUsize,
    // The part of `execution_dependences` caused by a request-pinned input.
    request_pinned_dependences: AtomicUsize,
    reuse_refused: std::sync::atomic::AtomicBool,
    // A store read failed while this capture was open. Unlike the execution
    // dependences above, no replay may stand in for the failed read: a product
    // built under this capture is never shared (#11534).
    store_failed: std::sync::atomic::AtomicBool,
    persistence_refusals: AtomicUsize,
    // The explicitly returned `ReuseVerdict`, encoded by `verdict_rank` so a
    // join is one `fetch_max`. Shadows the two counts above until every
    // producer returns a verdict; decisions still read the counts.
    explicit_verdict: AtomicU8,
    first_refusal: OnceLock<brokk_bifrost_core::profiling::ReadRefusal>,
    // Nested resolver funnels subsume unattributed inputs, but still forward
    // execution dependence. Retain its origin independently for that channel.
    first_execution_refusal: OnceLock<brokk_bifrost_core::profiling::ReadRefusal>,
    // Profiling only: the token stop count when this capture opened, for the
    // execution census. Zero when profiling is off.
    opened_at_stops: u64,
}

// The join order as a byte, so `ReadLedger::join_verdict` is one `fetch_max`.
const fn verdict_rank(verdict: ReuseVerdict) -> u8 {
    match verdict {
        ReuseVerdict::Content => 0,
        ReuseVerdict::ExecutionDependent(ExecutionCause::ConfiguredCap) => 1,
        ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal) => 2,
        ReuseVerdict::ExecutionDependent(ExecutionCause::RequestPinned) => 3,
        ReuseVerdict::ExecutionDependent(ExecutionCause::Other) => 4,
    }
}

impl Default for ReadLedger {
    fn default() -> Self {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        assert!(id != 0, "read-ledger capture identity exhausted");
        Self {
            runtime_cache_touched: Default::default(),
            identity: brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity(id),
            keys: Mutex::default(),
            unattributed_reads: AtomicUsize::default(),
            execution_dependences: AtomicUsize::default(),
            budget_dependences: AtomicUsize::default(),
            request_pinned_dependences: AtomicUsize::default(),
            reuse_refused: std::sync::atomic::AtomicBool::default(),
            store_failed: std::sync::atomic::AtomicBool::default(),
            persistence_refusals: AtomicUsize::default(),
            explicit_verdict: AtomicU8::new(verdict_rank(ReuseVerdict::Content)),
            first_refusal: OnceLock::new(),
            first_execution_refusal: OnceLock::new(),
            opened_at_stops: brokk_bifrost_core::analyzer::execution_census::stop_observations(),
        }
    }
}

impl Drop for ReadLedger {
    fn drop(&mut self) {
        if brokk_bifrost_core::profiling::enabled() {
            brokk_bifrost_core::analyzer::execution_census::record_capture_closed(
                self.opened_at_stops,
                self.is_bounded(),
                self.execution_dependences() > 0,
                self.explicit_verdict() < self.ambient_verdict(),
            );
        }
    }
}

impl ReadLedger {
    /// Census existing read backing without publishing snapshots or cloning keys.
    /// The caller accounts for this ledger's inline value and Arc header.
    #[doc(hidden)]
    pub fn retained_heap(&self, heap: &mut brokk_bifrost_store_api::cache_budget::RetainedHeap) {
        use brokk_bifrost_store_api::cache_budget::retained_read_key;

        enum Owner<'a> {
            Local(&'a Arc<LocalReadKeys>),
            Snapshot(&'a Arc<ReadSnapshot>),
            Receipt(&'a Arc<[ReadKey]>),
        }
        fn input_owner(input: &ReadInput) -> Owner<'_> {
            match input {
                ReadInput::Receipt(keys) => Owner::Receipt(keys),
                ReadInput::Capture(snapshot) => Owner::Snapshot(snapshot),
            }
        }

        let keys = self.keys.lock().expect("read ledger mutex poisoned");
        heap.map(&keys.inputs);
        let mut pending = vec![Owner::Local(&keys.local)];
        pending.extend(keys.inputs.values().map(input_owner));
        if let Some(snapshot) = &keys.snapshot {
            pending.push(Owner::Snapshot(snapshot));
        }
        while let Some(owner) = pending.pop() {
            match owner {
                Owner::Local(local) => heap.arc(local, |local, heap| {
                    let table = &local.table;
                    heap.add_entries(table.len());
                    // Match RetainedHeap's hash-map bucket/control accounting.
                    if table.capacity() != 0 {
                        let buckets = table
                            .capacity()
                            .saturating_mul(8)
                            .div_ceil(7)
                            .next_power_of_two();
                        // One table allocation: control bytes and buckets together.
                        heap.add_allocation(
                            buckets
                                .saturating_mul(std::mem::size_of::<(u64, ReadKey)>() + 1)
                                .saturating_add(16),
                        );
                    }
                    for (_, key) in table {
                        retained_read_key(heap, key);
                    }
                }),
                Owner::Receipt(keys) => heap.arc(keys, |keys, heap| {
                    // arc already includes the entire slice's inline storage.
                    heap.add_entries(keys.len());
                    for key in keys {
                        retained_read_key(heap, key);
                    }
                }),
                Owner::Snapshot(snapshot) => {
                    let mut first = false;
                    heap.arc(snapshot, |snapshot, heap| {
                        first = true;
                        heap.vec(&snapshot.inputs);
                    });
                    if first {
                        pending.push(Owner::Local(&snapshot.local));
                        pending.extend(snapshot.inputs.iter().map(input_owner));
                        if let Some(keys) = snapshot.canonical.get() {
                            pending.push(Owner::Receipt(keys));
                        }
                    }
                }
            }
        }
        for refusal in [&self.first_refusal, &self.first_execution_refusal] {
            if let Some(refusal) = refusal.get() {
                heap.add_allocation(refusal.reason.capacity());
            }
        }
    }

    /// Runtime cache access affects scoped retry eligibility only.
    pub fn mark_runtime_cache_touched(&self) {
        self.runtime_cache_touched.store(true, Ordering::Relaxed);
    }

    pub fn runtime_cache_touched(&self) -> bool {
        self.runtime_cache_touched.load(Ordering::Relaxed)
    }

    pub const fn capture_identity(
        &self,
    ) -> brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity {
        self.identity
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Record one named input.
    pub fn record(&self, key: ReadKey) {
        self.record_key(Cow::Owned(key), &mut None);
    }

    pub(crate) fn record_borrowed(&self, key: &ReadKey, hash: &mut Option<u64>) {
        self.record_key(Cow::Borrowed(key), hash);
    }

    fn record_key(&self, key: Cow<'_, ReadKey>, hash: &mut Option<u64>) {
        record_evaluation_selection_read(&key);
        let mut keys = self.keys.lock().expect("read ledger mutex poisoned");
        if keys
            .last
            .and_then(|index| keys.local.table.get_bucket(index))
            .is_some_and(|(_, previous)| previous == key.as_ref())
        {
            return;
        }
        let hash = *hash.get_or_insert_with(|| read_key_hash(&key));
        if let Some(index) = keys
            .local
            .table
            .find_bucket_index(hash, |(_, previous)| previous == key.as_ref())
        {
            keys.last = Some(index);
            return;
        }
        keys.snapshot = None;
        keys.generation = keys
            .generation
            .checked_add(1)
            .expect("read ledger generation exhausted");
        let index = Arc::make_mut(&mut keys.local)
            .table
            .insert_unique(hash, (hash, key.into_owned()), |(hash, _)| *hash)
            .bucket_index();
        keys.last = Some(index);
    }

    fn snapshot(&self) -> Arc<ReadSnapshot> {
        let mut keys = self.keys.lock().expect("read ledger mutex poisoned");
        if let Some(snapshot) = &keys.snapshot {
            return Arc::clone(snapshot);
        }
        let snapshot = Arc::new(ReadSnapshot {
            capture: self.identity.0,
            generation: keys.generation,
            local: Arc::clone(&keys.local),
            inputs: keys.inputs.values().cloned().collect(),
            nodes: 1 + keys.nodes,
            key_entries: keys.local.table.len().saturating_add(keys.referenced_keys),
            canonical: OnceLock::new(),
        });
        debug_assert!(snapshot.nodes <= MAX_READ_SNAPSHOT_NODES);
        keys.snapshot = Some(Arc::clone(&snapshot));
        snapshot
    }

    pub(crate) fn absorb_receipt(&self, receipt: &Arc<[ReadKey]>) {
        for key in receipt.iter() {
            record_evaluation_selection_read(key);
        }
        if receipt.is_empty() {
            return;
        }
        self.absorb(
            ReadInputIdentity::Receipt(receipt.as_ptr() as usize),
            ReadInput::Receipt(Arc::clone(receipt)),
        );
    }

    pub(crate) fn absorb_capture(&self, capture: &ReadLedger) {
        if brokk_bifrost_core::analyzer::carried_context::current_evaluation().is_some() {
            capture.keys_satisfy(|key| {
                record_evaluation_selection_read(key);
                true
            });
        }
        if self.identity == capture.identity || capture.is_empty() {
            return;
        }
        let snapshot = capture.snapshot();
        self.absorb(
            ReadInputIdentity::Capture(snapshot.capture),
            ReadInput::Capture(snapshot),
        );
    }

    fn absorb(&self, identity: ReadInputIdentity, input: ReadInput) {
        let mut keys = self.keys.lock().expect("read ledger mutex poisoned");
        if let Some(previous) = keys.inputs.get(&identity) {
            let same = match (previous, &input) {
                (ReadInput::Receipt(a), ReadInput::Receipt(b)) => Arc::ptr_eq(a, b),
                // Captures grow monotonically, but concurrent forwards may
                // arrive out of order. An older version cannot withdraw keys.
                (ReadInput::Capture(a), ReadInput::Capture(b)) => a.generation >= b.generation,
                _ => unreachable!("input identity determines its kind"),
            };
            if same {
                return;
            }
        }
        keys.snapshot = None;
        keys.generation = keys
            .generation
            .checked_add(1)
            .expect("read ledger generation exhausted");
        let added = input.nodes();
        let added_keys = input.key_entries();
        if let Some(previous) = keys.inputs.insert(identity, input) {
            keys.nodes -= previous.nodes();
            keys.referenced_keys -= previous.key_entries();
        }
        keys.nodes += added;
        keys.referenced_keys = keys.referenced_keys.saturating_add(added_keys);
        if 1 + keys.nodes > MAX_READ_SNAPSHOT_NODES
            || keys.referenced_keys > MAX_REFERENCED_READ_KEYS
        {
            // Fold only the inputs into the owned table. Rebuilding the table
            // with its existing keys made each compaction cost the whole
            // ledger, so a capture that absorbs many small inputs paid
            // quadratically in its size. The table is copied only while a
            // snapshot still shares it.
            let inputs = std::mem::take(&mut keys.inputs);
            let local = &mut Arc::make_mut(&mut keys.local).table;
            visit_input_keys(inputs.values(), |hash, key| {
                if let hashbrown::hash_table::Entry::Vacant(vacant) =
                    local.entry(hash, |(_, previous)| previous == key, |(hash, _)| *hash)
                {
                    vacant.insert((hash, key.clone()));
                }
            });
            keys.nodes = 0;
            keys.referenced_keys = 0;
            keys.last = None;
        }
    }

    /// Record one funnel crossing whose input could not be named.
    ///
    /// This is the self-check that makes the reuse claim sound: a unit whose
    /// ledger counted one of these read something the ledger cannot verify, so
    /// the unit is `Unbounded` and is never reused.
    #[track_caller]
    pub fn record_unattributed(&self) {
        self.record_unattributed_reads(1);
    }

    #[track_caller]
    pub fn record_unattributed_reads(&self, count: usize) {
        if count > 0
            && brokk_bifrost_core::profiling::enabled()
            && self.first_refusal.get().is_none()
        {
            let refusal = brokk_bifrost_core::profiling::current_read_refusal("unattributed")
                .expect("timing is enabled");
            self.first_refusal.get_or_init(|| refusal);
        }
        self.unattributed_reads.fetch_add(count, Ordering::Relaxed);
    }

    #[track_caller]
    pub fn refuse_read_reuse(&self) {
        if brokk_bifrost_core::profiling::enabled() && self.first_refusal.get().is_none() {
            let refusal = brokk_bifrost_core::profiling::current_read_refusal("reuse_refused")
                .expect("timing is enabled");
            self.first_refusal.get_or_init(|| refusal);
        }
        self.reuse_refused.store(true, Ordering::Relaxed);
    }

    /// Execution depended on state that named content reads cannot reproduce.
    /// Use the same admission rule as an unattributable read.
    #[track_caller]
    pub fn mark_execution_dependent(&self) {
        self.mark_execution_dependent_reads(1);
    }

    #[track_caller]
    pub fn mark_execution_dependent_reads(&self, count: usize) {
        if count > 0 {
            brokk_bifrost_core::analyzer::carried_context::join_evaluation_verdict(
                ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
            );
        }
        if count > 0 && brokk_bifrost_core::profiling::enabled() {
            brokk_bifrost_core::analyzer::execution_census::record_ledger_mark(
                std::panic::Location::caller(),
            );
        }
        if count > 0
            && brokk_bifrost_core::profiling::enabled()
            && self.first_execution_refusal.get().is_none()
        {
            let refusal =
                brokk_bifrost_core::profiling::current_read_refusal("execution_dependent")
                    .expect("timing is enabled");
            self.first_refusal.get_or_init(|| refusal.clone());
            let execution = brokk_bifrost_core::profiling::current_execution_read_refusal()
                .expect("timing is enabled");
            self.first_execution_refusal.get_or_init(|| execution);
        }
        self.execution_dependences
            .fetch_add(count, Ordering::Relaxed);
    }

    /// An execution dependence caused by a refused budget charge.
    #[track_caller]
    pub fn mark_budget_dependent(&self) {
        self.mark_execution_dependent_reads(1);
        self.record_budget_dependences(1);
    }

    /// Attribute `count` of the execution dependences already recorded to a
    /// refused budget charge. Used when a receipt's dependences are forwarded
    /// or replayed, so the cause travels with the count.
    pub fn record_budget_dependences(&self, count: usize) {
        self.budget_dependences.fetch_add(count, Ordering::Relaxed);
    }

    /// Mark `count` execution dependences on inputs this request pinned but a
    /// later request cannot verify (#14322). Unlike
    /// [`Self::mark_execution_dependent_reads`], the carried evaluation verdict
    /// joins `RequestPinned`, not `Other`: a forwarded or replayed capture
    /// keeps its cause on both channels. Forwarders mark the other execution
    /// dependences with `mark_execution_dependent_reads` and these with this.
    pub fn mark_request_pinned_dependences(&self, count: usize) {
        if count == 0 {
            return;
        }
        brokk_bifrost_core::analyzer::carried_context::join_evaluation_verdict(
            ReuseVerdict::ExecutionDependent(ExecutionCause::RequestPinned),
        );
        self.execution_dependences
            .fetch_add(count, Ordering::Relaxed);
        self.request_pinned_dependences
            .fetch_add(count, Ordering::Relaxed);
    }

    pub(crate) fn first_execution_refusal(
        &self,
    ) -> Option<brokk_bifrost_core::profiling::ReadRefusal> {
        self.first_execution_refusal.get().cloned()
    }

    #[cfg(test)]
    pub(crate) fn set_test_refusal_origins(
        &self,
        read: brokk_bifrost_core::profiling::ReadRefusal,
        execution: brokk_bifrost_core::profiling::ReadRefusal,
    ) {
        self.first_refusal.get_or_init(|| read);
        self.first_execution_refusal.get_or_init(|| execution);
    }

    pub fn first_refusal(&self) -> Option<brokk_bifrost_core::profiling::ReadRefusal> {
        self.first_refusal.get().cloned()
    }

    /// Execution events survive resolver narrowing: they are not input reads.
    pub fn execution_dependences(&self) -> usize {
        self.execution_dependences.load(Ordering::Relaxed)
    }

    /// The execution dependences caused by a refused budget charge.
    pub fn budget_dependences(&self) -> usize {
        self.budget_dependences.load(Ordering::Relaxed)
    }

    /// The execution dependences caused by a request-pinned input.
    pub fn request_pinned_dependences(&self) -> usize {
        self.request_pinned_dependences.load(Ordering::Relaxed)
    }

    /// The execution dependences of every cause but a request-pinned input,
    /// which a forwarder marks with [`Self::mark_execution_dependent_reads`].
    pub fn unpinned_execution_dependences(&self) -> usize {
        self.channels().unpinned_execution_dependences()
    }

    pub fn reuse_refused(&self) -> bool {
        self.reuse_refused.load(Ordering::Relaxed)
    }

    /// A store read failed under this capture. The product it captured must
    /// not be published for another consumer: that consumer would replay the
    /// failure as an incomplete answer instead of making its own read, and
    /// would carry no store error of its own (#11534). The failure also
    /// refuses reuse, so every publisher that already checks `reuse_refused`
    /// declines the product without a separate rule.
    #[track_caller]
    pub fn record_store_failure(&self) {
        self.store_failed.store(true, Ordering::Relaxed);
        self.refuse_read_reuse();
    }

    /// Whether a store read failed under this capture. Publishers whose
    /// product has no read receipt ask this directly.
    pub fn store_failed(&self) -> bool {
        self.store_failed.load(Ordering::Relaxed)
    }

    pub fn refuse_persistence(&self) {
        self.record_persistence_refusals(1);
    }

    pub fn record_persistence_refusals(&self, count: usize) {
        self.persistence_refusals
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn persistence_refusals(&self) -> usize {
        self.persistence_refusals.load(Ordering::Relaxed)
    }

    /// Join a verdict a computation returned into this capture's.
    pub fn join_verdict(&self, verdict: ReuseVerdict) {
        brokk_bifrost_core::analyzer::carried_context::join_evaluation_verdict(verdict);
        self.explicit_verdict
            .fetch_max(verdict_rank(verdict), Ordering::Relaxed);
    }

    pub fn explicit_verdict(&self) -> ReuseVerdict {
        match self.explicit_verdict.load(Ordering::Relaxed) {
            0 => ReuseVerdict::Content,
            1 => ReuseVerdict::ExecutionDependent(ExecutionCause::ConfiguredCap),
            2 => ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal),
            3 => ReuseVerdict::ExecutionDependent(ExecutionCause::RequestPinned),
            4 => ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
            rank => unreachable!("reuse verdict rank {rank} was never encoded"),
        }
    }

    /// The verdict today's execution-dependence counts imply.
    pub fn ambient_verdict(&self) -> ReuseVerdict {
        ReuseVerdict::from_counts(
            self.execution_dependences(),
            self.budget_dependences(),
            self.request_pinned_dependences(),
        )
    }

    #[track_caller]
    fn debug_assert_explicit_not_stricter(&self) {
        if cfg!(debug_assertions) {
            self.explicit_verdict()
                .debug_assert_not_stricter_than(self.ambient_verdict());
        }
    }

    pub fn channels(&self) -> brokk_bifrost_core::analyzer::memo_attribution::ReadChannels {
        self.debug_assert_explicit_not_stricter();
        brokk_bifrost_core::analyzer::memo_attribution::ReadChannels {
            unattributed_reads: self.unattributed_reads(),
            execution_dependences: self.execution_dependences(),
            budget_dependences: self.budget_dependences(),
            request_pinned_dependences: self.request_pinned_dependences(),
            reuse_refused: self.reuse_refused(),
            store_failed: self.store_failed(),
            persistence_refusals: self.persistence_refusals(),
            explicit_verdict: self.explicit_verdict(),
        }
    }

    /// Whether every read this ledger observed was named.
    pub fn is_bounded(&self) -> bool {
        self.debug_assert_explicit_not_stricter();
        self.channels().is_bounded()
    }

    /// The keys to publish to disk, or `None` when this ledger must not be
    /// published: it is unbounded, a read refused persistence, or it holds a
    /// key that [`ReadKey::is_persistable`] refuses. Every publisher of a
    /// ledger's reads applies this one check.
    pub fn publishable_keys(&self) -> Option<Vec<ReadKey>> {
        if !self.is_bounded() || self.persistence_refusals() > 0 {
            return None;
        }
        let keys = self.keys();
        if !keys.iter().all(ReadKey::is_persistable) {
            return None;
        }
        brokk_bifrost_core::analyzer::reuse_verdict::admit(
            brokk_bifrost_core::analyzer::reuse_verdict::CapBinding::Unbound,
            keys,
            self.explicit_verdict(),
            self.ambient_verdict(),
            brokk_bifrost_core::analyzer::reuse_verdict::SelectionEvidence::NotApplicable,
        )
        .map(|admitted| admitted.into_inner())
    }

    /// How many funnel crossings could not be attributed to a key.
    pub fn unattributed_reads(&self) -> usize {
        self.unattributed_reads.load(Ordering::Relaxed)
    }

    /// How many distinct inputs were recorded.
    pub fn len(&self) -> usize {
        let keys = self.keys.lock().expect("read ledger mutex poisoned");
        if keys.inputs.is_empty() {
            return keys.local.table.len();
        }
        drop(keys);
        self.snapshot().unique_keys().len()
    }

    pub fn is_empty(&self) -> bool {
        let keys = self.keys.lock().expect("read ledger mutex poisoned");
        keys.local.table.is_empty() && keys.inputs.is_empty()
    }

    /// Search immutable inputs without flattening them or cloning their keys.
    pub(crate) fn contains_read_key(&self, key: &ReadKey) -> bool {
        self.snapshot().contains(key)
    }

    /// Weigh a completed capture, including shared DAG containers and the
    /// canonical key publications its immutable snapshots can memoize later.
    pub(crate) fn retained_snapshot_bytes(&self) -> usize {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        use std::mem::size_of;
        const ARC_HEADER: usize = 2 * size_of::<usize>();
        let snapshot = self.snapshot();
        let keys = self.keys.lock().expect("read ledger mutex poisoned");
        debug_assert_eq!(keys.generation, snapshot.generation);
        let mut bytes = size_of::<Self>()
            + ARC_HEADER
            + keys.inputs.capacity().next_power_of_two()
                * (size_of::<(ReadInputIdentity, ReadInput)>() + 1);
        for refusal in [self.first_refusal.get(), self.first_execution_refusal.get()]
            .into_iter()
            .flatten()
        {
            bytes += refusal.reason.capacity();
        }
        let mut stack = vec![snapshot.as_ref()];
        let mut snapshots = HashSet::default();
        let mut locals = HashSet::default();
        let mut receipts = HashSet::default();
        let mut receipt_bytes = |keys: &Arc<[ReadKey]>| {
            if receipts.insert(keys.as_ptr() as usize) {
                ARC_HEADER
                    + keys
                        .iter()
                        .map(RetainedBytes::retained_bytes)
                        .sum::<usize>()
            } else {
                0
            }
        };
        while let Some(snapshot) = stack.pop() {
            if !snapshots.insert(std::ptr::from_ref(snapshot)) {
                continue;
            }
            bytes += size_of::<ReadSnapshot>()
                + ARC_HEADER
                + snapshot.inputs.capacity() * size_of::<ReadInput>();
            if locals.insert(Arc::as_ptr(&snapshot.local)) {
                bytes += size_of::<LocalReadKeys>()
                    + ARC_HEADER
                    + snapshot.local.table.capacity().next_power_of_two()
                        * (size_of::<(u64, ReadKey)>() + 1)
                    + snapshot
                        .local
                        .table
                        .iter()
                        .map(|(_, key)| key.retained_bytes() - size_of::<ReadKey>())
                        .sum::<usize>();
            }
            bytes += match snapshot.canonical.get() {
                Some(keys) => receipt_bytes(keys),
                // Reserve the lazy publication now: populating it later must
                // not grow an already admitted arena beyond its charge.
                None => {
                    ARC_HEADER
                        + snapshot
                            .unique_keys()
                            .iter()
                            .map(|(_, key)| key.retained_bytes())
                            .sum::<usize>()
                }
            };
            for input in &snapshot.inputs {
                match input {
                    ReadInput::Capture(child) => stack.push(child),
                    ReadInput::Receipt(keys) => bytes += receipt_bytes(keys),
                }
            }
        }
        bytes
    }

    /// Set-valued receipts and internal forwarding do not require ordering.
    #[doc(hidden)]
    pub fn unordered_keys(&self) -> Vec<ReadKey> {
        self.snapshot().unordered_keys()
    }

    /// Gather once and return actual DAG/node/key visits before deduplication.
    #[doc(hidden)]
    pub fn unordered_keys_with_work(&self) -> (Vec<ReadKey>, usize) {
        self.snapshot().unordered_keys_with_work()
    }

    /// Inspect a completed read set by reference, without cloning or ordering
    /// its keys. Used to certify that a memo hit replayed its named inputs.
    #[doc(hidden)]
    pub fn keys_satisfy(&self, mut predicate: impl FnMut(&ReadKey) -> bool) -> bool {
        let snapshot = self.snapshot();
        snapshot.unique_keys().iter().all(|(_, key)| predicate(key))
    }

    /// Share the one canonical publication of this immutable read snapshot.
    #[doc(hidden)]
    pub fn canonical_keys(&self) -> Arc<[ReadKey]> {
        let snapshot = self.snapshot();
        Arc::clone(snapshot.canonical.get_or_init(|| {
            let mut keys = snapshot.unordered_keys();
            keys.sort();
            keys.into()
        }))
    }

    /// Every recorded key, in canonical order.
    pub fn keys(&self) -> Vec<ReadKey> {
        self.canonical_keys().to_vec()
    }

    /// The digest of this read set: the sorted canonical encodings of its keys,
    /// folded in order under one domain.
    ///
    /// Deliberately independent of insertion order and of the set's hash seed,
    /// and, because every key is mount-free, of the workspace root.
    pub fn digest(&self) -> ReadSetDigest {
        read_set_digest(&self.unordered_keys())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::synthetic_oid as oid;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: selected-entry receipts retained uncounted shared read DAG allocations"
    )]
    fn retained_receipts_count_owners_without_publishing_or_flattening() {
        use brokk_bifrost_store_api::cache_budget::RetainedHeap;

        fn bytes(ledgers: &[&Arc<ReadLedger>]) -> usize {
            let mut heap = RetainedHeap::default();
            for ledger in ledgers {
                heap.arc(ledger, |ledger, heap| ledger.retained_heap(heap));
            }
            let flat = heap
                .shared_allocations()
                .map(|(_, bytes)| bytes)
                .sum::<usize>();
            let exclusive = heap.exclusive_bytes();
            let total = heap.total();
            assert_eq!(
                exclusive + flat,
                total,
                "flat records exclude nested Arc owners"
            );
            total
        }
        let key = ReadKey::index(IndexFamily::DefinitionExact, "long-name".repeat(1024));
        let source = ReadLedger::new();
        source.record(key.clone());
        let middle = ReadLedger::new();
        middle.absorb_capture(&source);
        let left = Arc::new(ReadLedger::new());
        left.absorb_capture(&middle);
        let right = Arc::new(ReadLedger::new());
        right.absorb_capture(&middle);
        let source_snapshot = source.snapshot();
        let middle_snapshot = middle.snapshot();
        let shared = bytes(&[&left, &right]);
        assert_eq!(shared, bytes(&[&left, &right, &left]));
        assert!(source_snapshot.canonical.get().is_none());
        assert!(middle_snapshot.canonical.get().is_none());
        assert!(left.keys.lock().unwrap().snapshot.is_none());
        assert!(right.keys.lock().unwrap().snapshot.is_none());

        // Equal key values in a different backing are real retained memory.
        let independent_source = ReadLedger::new();
        independent_source.record(key);
        let independent_middle = ReadLedger::new();
        independent_middle.absorb_capture(&independent_source);
        let independent_right = Arc::new(ReadLedger::new());
        independent_right.absorb_capture(&independent_middle);
        assert!(bytes(&[&left, &independent_right]) > shared + 8192);
    }

    // The collector never names a family: a family declared a selection
    // authority beside the read vocabulary is collected, and one that is not
    // declared is not.
    #[test]
    fn every_declared_selection_family_is_collected_without_collector_changes() {
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        let mut declared = 0;
        for (family, label) in WorkspaceFactFamily::LABELS {
            let evaluation = Arc::new(EvaluationExecution::default());
            let _installed = evaluation.install();
            let key = ReadKey::Lookup {
                kind: LookupKind::WorkspaceFact,
                question: LookupQuestion::WorkspaceFact {
                    family: *family,
                    language: Language::None,
                    subject: FactSubject::Whole,
                },
                digest: StableDigest::from_array([3; 32]),
            };
            ReadLedger::new().record(key.clone());
            let collected = evaluation
                .selection_reads::<EvaluationSelectionReads>()
                .keys();
            assert_eq!(
                collected,
                if family.is_selection_authority() {
                    vec![key]
                } else {
                    Vec::new()
                },
                "{label}"
            );
            declared += usize::from(family.is_selection_authority());
        }
        assert!(declared > 0);
    }

    fn file_key(path: &str, byte: u8) -> ReadKey {
        ReadKey::file(
            Language::Rust,
            path,
            oid(byte),
            brokk_bifrost_core::gitblob::ParseVariant::Empty,
        )
    }

    #[test]
    fn a_read_set_digest_is_a_function_of_the_set_and_not_of_its_insertion_order() {
        let forward = ReadLedger::new();
        forward.record(file_key("src/a.rs", 1));
        forward.record(ReadKey::index(IndexFamily::DefinitionExact, "crate::a::f"));
        forward.record(file_key("src/b.rs", 2));

        let backward = ReadLedger::new();
        backward.record(file_key("src/b.rs", 2));
        backward.record(ReadKey::index(IndexFamily::DefinitionExact, "crate::a::f"));
        backward.record(file_key("src/a.rs", 1));

        assert_eq!(forward.digest(), backward.digest());
        let keys = forward.keys();
        assert_eq!(keys, backward.keys());
        assert_eq!(read_set_digest(&keys), forward.digest());
        let mut reversed = keys.clone();
        reversed.reverse();
        assert_eq!(read_set_digest(&reversed), forward.digest());
    }

    #[test]
    fn absorbed_snapshots_freeze_keys_and_keep_later_versions() {
        let source = ReadLedger::new();
        source.record(file_key("first.rs", 1));
        let target = ReadLedger::new();
        target.absorb_capture(&source);
        target.absorb_capture(&source);
        let first = target.keys();
        assert_eq!(first, vec![file_key("first.rs", 1)]);
        source.record(file_key("later.rs", 2));
        assert_eq!(target.keys(), first);
        target.absorb_capture(&source);
        let mut expected = vec![file_key("first.rs", 1), file_key("later.rs", 2)];
        expected.sort();
        assert_eq!(target.keys(), expected);
        assert!(target.contains_read_key(&expected[0]));
        assert_eq!(target.digest(), read_set_digest(&expected));
        let receipt: Arc<[ReadKey]> = vec![file_key("receipt.rs", 3)].into();
        target.absorb_receipt(&receipt);
        target.absorb_receipt(&receipt);
        assert_eq!(target.len(), 3);
        target.absorb_capture(&target);
        assert_eq!(target.len(), 3);
    }

    #[test]
    fn out_of_order_capture_versions_cannot_withdraw_inputs() {
        let source = ReadLedger::new();
        source.record(file_key("first.rs", 1));
        let older = source.snapshot();
        source.record(file_key("second.rs", 2));
        let newer = source.snapshot();
        let target = ReadLedger::new();
        let identity = ReadInputIdentity::Capture(source.capture_identity().0);
        target.absorb(identity, ReadInput::Capture(newer));
        target.absorb(identity, ReadInput::Capture(older));
        assert_eq!(target.keys(), source.keys());
        assert_eq!(target.len(), 2);
    }

    #[test]
    fn long_capture_chains_compact_without_losing_inputs() {
        let mut previous = ReadLedger::new();
        let mut expected = Vec::new();
        for index in 0..1024 {
            let next = ReadLedger::new();
            next.absorb_capture(&previous);
            let key = ReadKey::index(IndexFamily::DefinitionExact, format!("item{index}"));
            next.record(key.clone());
            expected.push(key);
            assert!(next.snapshot().nodes <= MAX_READ_SNAPSHOT_NODES);
            previous = next;
        }
        expected.sort();
        assert_eq!(previous.keys(), expected);
        assert_eq!(previous.digest(), read_set_digest(&expected));
    }

    #[test]
    fn compaction_folds_inputs_without_changing_an_outstanding_snapshot() {
        // Compaction folds inputs into the owned table in place; a snapshot
        // taken earlier shares that table and must keep its own key set.
        let ledger = ReadLedger::new();
        let own = ReadKey::index(IndexFamily::DefinitionExact, "own");
        ledger.record(own.clone());
        let before = ledger.snapshot();
        let mut expected = vec![own.clone()];
        for index in 0..MAX_READ_SNAPSHOT_NODES {
            let child = ReadLedger::new();
            let key = ReadKey::index(IndexFamily::DefinitionExact, format!("child{index}"));
            child.record(key.clone());
            // A key the table already holds folds in once.
            child.record(own.clone());
            ledger.absorb_capture(&child);
            expected.push(key);
        }
        assert!(ledger.keys.lock().unwrap().inputs.is_empty());
        expected.sort();
        assert_eq!(ledger.keys(), expected);
        assert_eq!(before.unordered_keys(), vec![own.clone()]);
        // The repeat shortcut must not point into the pre-compaction table.
        ledger.record(own);
        assert_eq!(ledger.len(), expected.len());
    }

    #[test]
    fn wide_receipts_compact_instead_of_retaining_duplicate_payloads() {
        let receipt: Arc<[ReadKey]> = (0..=MAX_REFERENCED_READ_KEYS)
            .map(|index| ReadKey::index(IndexFamily::DefinitionExact, format!("wide{index}")))
            .collect::<Vec<_>>()
            .into();
        let ledger = ReadLedger::new();
        ledger.absorb_receipt(&receipt);
        assert!(ledger.keys.lock().unwrap().inputs.is_empty());
        assert_eq!(ledger.len(), receipt.len());
        assert_eq!(ledger.digest(), read_set_digest(&receipt));
    }

    #[test]
    fn repeated_keys_and_snapshots_preserve_the_set_across_table_growth() {
        let ledger = ReadLedger::new();
        let mut expected = Vec::new();
        for index in 0..512 {
            let key = ReadKey::index(IndexFamily::DefinitionExact, format!("item{index}"));
            // Both owned and borrowed recording must keep the one-entry repeat
            // shortcut valid after insertion grows and rehashes the table.
            ledger.record(key.clone());
            ledger.record_borrowed(&key, &mut None);
            expected.push(key);
            if index % 31 == 0 {
                let mut sorted = expected.clone();
                sorted.sort();
                assert_eq!(ledger.keys(), sorted);
            }
        }
        for key in expected.iter().rev() {
            ledger.record_borrowed(key, &mut None);
            ledger.record(key.clone());
            assert!(ledger.contains_read_key(key));
        }
        expected.sort();
        assert_eq!(ledger.keys(), expected);
        assert_eq!(ledger.len(), expected.len());
        assert_eq!(ledger.digest(), read_set_digest(&expected));
    }

    #[test]
    fn keys_of_different_shapes_cannot_share_an_encoding() {
        let digests = [
            file_key("src/a.rs", 1),
            ReadKey::index(IndexFamily::DefinitionExact, "src/a.rs"),
            ReadKey::index(IndexFamily::DefinitionIdentifier, "src/a.rs"),
            ReadKey::path_absent(Language::Rust, "src/a.rs"),
            ReadKey::path_absent(Language::TypeScript, "src/a.rs"),
            ReadKey::lookup(
                LookupKind::Callers,
                LookupQuestion::File {
                    rel_path: Box::from("src/a.rs"),
                },
                StableDigest::sha256("answer"),
            ),
            ReadKey::lookup(
                LookupKind::Usages,
                LookupQuestion::File {
                    rel_path: Box::from("src/a.rs"),
                },
                StableDigest::sha256("answer"),
            ),
            ReadKey::Models(StableDigest::sha256("models")),
            ReadKey::Configuration(StableDigest::sha256("models")),
            ReadKey::Epoch(StableDigest::sha256("models")),
        ]
        .map(|key| key.canonical_digest());
        let unique = digests.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), digests.len(), "{digests:?}");
    }

    #[test]
    fn an_absent_path_is_not_the_same_input_as_the_file_at_that_path() {
        let absent = ReadKey::path_absent(Language::Rust, "src/a.rs");
        assert_ne!(
            absent.canonical_digest(),
            file_key("src/a.rs", 1).canonical_digest(),
            "`no file here` and `this blob here` are opposite answers about one path"
        );
        assert_ne!(
            absent.canonical_digest(),
            ReadKey::path_absent(Language::Rust, "src/b.rs").canonical_digest(),
        );
        assert_eq!(absent.stable_label(), "path_absent");
    }

    #[test]
    fn an_absent_path_key_carries_no_root() {
        let working_directory =
            std::env::current_dir().expect("test working directory must be available");
        let base = ProjectFile::new(working_directory.join("bifrost-base-export"), "src/a.rs");
        let head = ProjectFile::new(working_directory.join("checkout"), "src/a.rs");
        assert_eq!(
            ReadKey::path_absent(Language::Rust, rel_path_string(&base).as_str()),
            ReadKey::path_absent(Language::Rust, rel_path_string(&head).as_str()),
        );
    }

    #[test]
    fn a_composite_name_question_is_distinct_from_each_delegate_question() {
        let answer = StableDigest::sha256("answer");
        let composite = ReadKey::lookup(
            LookupKind::Definitions,
            LookupQuestion::Name {
                language: None,
                name: Box::from("crate::a::f"),
            },
            answer,
        );
        let rust = ReadKey::lookup(
            LookupKind::Definitions,
            LookupQuestion::Name {
                language: Some(Language::Rust),
                name: Box::from("crate::a::f"),
            },
            answer,
        );
        let java = ReadKey::lookup(
            LookupKind::Definitions,
            LookupQuestion::Name {
                language: Some(Language::Java),
                name: Box::from("crate::a::f"),
            },
            answer,
        );
        assert_ne!(composite.canonical_digest(), rust.canonical_digest());
        assert_ne!(rust.canonical_digest(), java.canonical_digest());
    }

    #[test]
    fn the_same_question_at_two_roots_encodes_identically() {
        let working_directory =
            std::env::current_dir().expect("test working directory must be available");
        let base = ProjectFile::new(working_directory.join("bifrost-base-export"), "src/a.rs");
        let head = ProjectFile::new(working_directory.join("checkout"), "src/a.rs");
        assert_eq!(LookupQuestion::file(&base), LookupQuestion::file(&head));
        assert_eq!(
            ReadKey::lookup(
                LookupKind::Importers,
                LookupQuestion::file(&base),
                StableDigest::sha256("answer"),
            )
            .canonical_digest(),
            ReadKey::lookup(
                LookupKind::Importers,
                LookupQuestion::file(&head),
                StableDigest::sha256("answer"),
            )
            .canonical_digest(),
        );
    }

    #[test]
    fn questions_of_different_shapes_cannot_share_an_encoding() {
        let digests = [
            LookupQuestion::Declaration {
                rel_path: Box::from("src/a.rs"),
                fq_name: Box::from("f"),
                kind: brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
                signature: None,
            },
            LookupQuestion::File {
                rel_path: Box::from("src/a.rs"),
            },
            LookupQuestion::CallSite {
                rel_path: Box::from("src/a.rs"),
                procedure: StableDigest::sha256("artifact"),
                site: CallSiteLocator { ordinal: 0 },
            },
            LookupQuestion::Summary {
                identity: StableDigest::sha256("artifact"),
            },
            LookupQuestion::ExternalSelection {
                question_digest: *StableDigest::sha256("artifact").as_bytes(),
            },
        ]
        .map(|question| {
            ReadKey::lookup(
                LookupKind::Callers,
                question,
                StableDigest::sha256("answer"),
            )
            .canonical_digest()
        });
        let unique = digests.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), digests.len(), "{digests:?}");
    }

    #[test]
    fn a_kind_names_exactly_one_funnel() {
        let question = LookupQuestion::File {
            rel_path: Box::from("src/a.rs"),
        };
        let answer = StableDigest::sha256("answer");
        assert_ne!(
            ReadKey::lookup(LookupKind::Callers, question.clone(), answer).canonical_digest(),
            ReadKey::lookup(LookupKind::Callees, question.clone(), answer).canonical_digest(),
        );
        assert_ne!(
            ReadKey::lookup(LookupKind::Callees, question.clone(), answer).canonical_digest(),
            ReadKey::lookup(LookupKind::Usages, question, answer).canonical_digest(),
        );
        let subject = StableDigest::sha256("subject");
        assert_ne!(
            ReadKey::lookup(
                LookupKind::Dispatch,
                LookupQuestion::CallSite {
                    rel_path: Box::from("src/a.rs"),
                    procedure: subject,
                    site: CallSiteLocator { ordinal: 0 },
                },
                answer,
            )
            .canonical_digest(),
            ReadKey::lookup(
                LookupKind::ProcedureDispatch,
                LookupQuestion::CallSite {
                    rel_path: Box::from("src/a.rs"),
                    procedure: subject,
                    site: CallSiteLocator { ordinal: 0 },
                },
                answer,
            )
            .canonical_digest(),
        );
    }

    #[test]
    fn an_unattributed_read_does_not_enter_the_digest() {
        let bounded = ReadLedger::new();
        bounded.record(file_key("src/a.rs", 1));
        let unbounded = ReadLedger::new();
        unbounded.record(file_key("src/a.rs", 1));
        unbounded.record_unattributed();
        assert_eq!(bounded.digest(), unbounded.digest());
        assert!(!unbounded.is_bounded());
    }

    #[test]
    fn recording_one_key_twice_records_one_input() {
        let ledger = ReadLedger::new();
        ledger.record(file_key("src/a.rs", 1));
        ledger.record(file_key("src/a.rs", 1));
        assert_eq!(ledger.len(), 1);
    }

    #[test]
    fn an_unattributed_read_makes_the_ledger_unbounded() {
        let ledger = ReadLedger::new();
        assert!(ledger.is_bounded());
        ledger.record_unattributed();
        assert!(!ledger.is_bounded());
        assert_eq!(ledger.unattributed_reads(), 1);
    }

    #[test]
    fn a_lookup_question_round_trips_through_serde() {
        let questions = [
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::CSharpDependencyInputs,
                language: Language::CSharp,
                subject: FactSubject::Whole,
            },
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::CSharpArtifactInputs,
                language: Language::CSharp,
                subject: FactSubject::Whole,
            },
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::CSharpCompilationMembershipCompleteness,
                language: Language::CSharp,
                subject: FactSubject::Whole,
            },
            LookupQuestion::StructuralRoleName {
                language: Language::Rust,
                role: brokk_bifrost_core::analyzer::structural::kinds::Role::Callee,
                name: "put".into(),
                keyword: false,
                authority: StableDigest::sha256("selection"),
            },
            LookupQuestion::StructuralName {
                language: Language::Rust,
                name: "put".into(),
                authority: StableDigest::sha256("selection"),
            },
            LookupQuestion::StructuralRecovered {
                language: Language::Rust,
                authority: StableDigest::sha256("selection"),
            },
            LookupQuestion::Name {
                language: Some(Language::Rust),
                name: Box::from("crate::a::f"),
            },
            LookupQuestion::Name {
                language: None,
                name: Box::from("crate::a::f"),
            },
            LookupQuestion::Declaration {
                rel_path: Box::from("src/a.rs"),
                fq_name: Box::from("crate::a::f"),
                kind: brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
                signature: None,
            },
            LookupQuestion::File {
                rel_path: Box::from("src/a.rs"),
            },
            LookupQuestion::CallSite {
                rel_path: Box::from("src/a.rs"),
                procedure: StableDigest::sha256("artifact"),
                site: CallSiteLocator { ordinal: 0 },
            },
            LookupQuestion::CallSite {
                rel_path: Box::from("src/a.rs"),
                procedure: StableDigest::sha256("procedure"),
                site: CallSiteLocator { ordinal: 1 },
            },
            LookupQuestion::CallSite {
                rel_path: Box::from("src/a.rs"),
                procedure: StableDigest::sha256("artifact"),
                site: CallSiteLocator { ordinal: 0 },
            },
            LookupQuestion::Summary {
                identity: StableDigest::sha256("summary"),
            },
            LookupQuestion::ExternalSelection {
                question_digest: [9; 32],
            },
        ];
        for question in questions {
            let encoded = serde_json::to_string(&question).expect("question serializes");
            let decoded: LookupQuestion =
                serde_json::from_str(&encoded).expect("question deserializes");
            assert_eq!(decoded, question, "{encoded}");
        }
    }
}
