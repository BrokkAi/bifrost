//! Generation-lived route caches and the typed completion evidence they keep.
//!
//! These bounded caches answer cross-file Rust route questions: module files,
//! owner roots, alias routes, export chains, macro scopes and include expansion.
//! The cache value types live here so the store producer, the import-graph
//! provider and the selected native engine no longer depend on the legacy walk
//! module for them. Every fill replays the reads it made, and a completed fill
//! carries the typed causes that distinguish Closed from Open.

use std::cell::Cell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Weak};

use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::internal_memo_partitions;
use brokk_bifrost_core::analyzer::memo_attribution::{
    CapturedMemoReads, ReplayingMemo, ReplayingMemoEntry,
};
use brokk_bifrost_core::analyzer::project_reads::{
    ErasedCapturedReads, OpaqueReadReceipt, ReadCapability,
};
use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
use brokk_bifrost_core::analyzer::rust_facts::RustIncludeBindingKind;
use brokk_bifrost_core::analyzer::usages::model::ImportKind;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_core::retention_budget::{
    Accounted, BudgetRegion, BudgetedValue, RetainedBytes, RetentionBudget, SharedAllocation,
};

use crate::cache::{
    weight_alias_routes, weight_binding_edges, weight_forward_import_edges, weight_include_routes,
    weight_macro_scope_edges, weight_macro_visible_ranges, weight_module_bindings,
    weight_module_declarations, weight_module_domains, weight_module_probe, weight_origin_routes,
    weight_project_file_list,
};
use crate::rust_paths::{
    Domain, ModuleKey, RustImportEdge, RustMacroScopeEdge, RustMacroScopeRanges,
    RustModuleAliasRoute, RustOriginRoute, RustSymbolIdentity, RustSymbolNamespace,
};

/// Textual-scope escape classification of one Rust macro declaration (#14196).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacroEscapeKind {
    /// `#[macro_export]`, `#[cfg_attr(...)]`, non-inert/proc-macro attribute,
    /// `#[proc_macro]`, Macro 2.0 `decl_macro`, or syntax unavailable: may be
    /// visible cross-crate.
    MayExportCrossCrate,
    /// Non-`#[macro_export]` `macro_rules!` trapped inside an inline `mod` or
    /// function/block/impl/trait in its declaring file with no escape path to
    /// any other file. Provably unreachable from any `site_file != decl_file`
    /// (even under `include!` or incomplete Cargo routes).
    TrappedInDeclaringFile,
    /// Non-`#[macro_export]` `macro_rules!` that can escape its declaring file
    /// via textual `#[macro_use] mod` / child `mod` / `include!`, or same-crate
    /// `use` re-export, but cannot cross a crate boundary (`rustc` E0364).
    CrateLocal { may_reexport_via_use: bool },
}

impl MacroEscapeKind {
    pub(crate) fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::MayExportCrossCrate, _) | (_, Self::MayExportCrossCrate) => {
                Self::MayExportCrossCrate
            }
            (
                Self::CrateLocal {
                    may_reexport_via_use: left,
                },
                Self::CrateLocal {
                    may_reexport_via_use: right,
                },
            ) => Self::CrateLocal {
                may_reexport_via_use: left || right,
            },
            (local @ Self::CrateLocal { .. }, Self::TrappedInDeclaringFile)
            | (Self::TrappedInDeclaringFile, local @ Self::CrateLocal { .. }) => local,
            (Self::TrappedInDeclaringFile, Self::TrappedInDeclaringFile) => {
                Self::TrappedInDeclaringFile
            }
        }
    }
}

/// One file/module binding closure, optionally projected by exposed name and namespace.
pub(crate) type RustModuleBindingKey = (ProjectFile, ModuleKey, Option<BindingName>);

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct BindingName {
    pub(crate) name: String,
    pub(crate) namespace: RustSymbolNamespace,
}

impl RetainedBytes for BindingName {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + crate::cache::string_bytes(&self.name)
    }
}

pub(crate) type ModuleDeclarations = HashMap<String, Vec<ProjectFile>>;
pub(crate) type OriginRouteMap = HashMap<String, Vec<RustOriginRoute>>;

/// Immutable completion evidence captured by the concrete analyzer. It owns
/// typed causes, not a query token or a borrowed reader. Named input reads are
/// retained separately by the existing replaying walk entry.
#[doc(hidden)]
pub trait WalkCompletionReceipt: Send + Sync + std::any::Any {
    fn matches_binding(&self, binding: &dyn std::any::Any) -> bool;
    fn collect_causes(&self, into: &mut Vec<WalkCauseKey>);
    fn witness(&self) -> Option<&WalkCauseKey>;
    fn digest(&self) -> [u8; 32];
    fn allocated_bytes(&self) -> usize;
    /// Completion-only replay: the walk entry restores its read channels.
    fn replay(&self);
}

/// A completed capture, possibly open. The receipt's owned typed reasons are
/// the authority for completion; no independent route-completeness bit lives
/// beside them. An operationally stopped capture produces no such handle.
#[doc(hidden)]
#[derive(Clone)]
pub struct WalkCompletion(Arc<dyn WalkCompletionReceipt>);

impl WalkCompletion {
    pub fn captured(receipt: impl WalkCompletionReceipt) -> Self {
        Self(Arc::new(receipt))
    }

    pub fn receipt(&self) -> &dyn WalkCompletionReceipt {
        self.0.as_ref()
    }

    pub fn is_open(&self) -> bool {
        self.0.witness().is_some()
    }

    pub fn digest(&self) -> [u8; 32] {
        self.0.digest()
    }

    pub fn replay(&self) {
        self.0.replay();
    }

    fn allocated_bytes(&self) -> usize {
        self.0.allocated_bytes()
    }
}

/// The outcome of capturing one leaf route read.
#[doc(hidden)]
pub enum LeafCompletion {
    /// An operational cause stopped the capture; nothing may be retained.
    Aborted(Vec<QueryReadIncomplete>),
    /// No typed cause was recorded. Closed reads are never observed.
    Closed,
    Open(WalkCompletion),
}

/// Full canonical typed-cause encoding, ordered by its bytes. This is not a
/// rendered diagnostic or a lossy hash: the minimum has an unambiguous total
/// order even when a non-witness cause changes.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalkCauseKey(Arc<[u8]>);
impl WalkCauseKey {
    pub fn from_canonical_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes.into())
    }
    /// Share an already interned canonical encoding without copying it.
    pub fn from_shared(bytes: std::sync::Arc<[u8]>) -> Self {
        Self(bytes)
    }
    pub fn allocated_bytes(&self) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(
            self.0.len() + 2 * std::mem::size_of::<usize>(),
        )
    }
}

/// Canonical identity covers the complete returned typed cause set, not only
/// the minimum witness used to distinguish Open from Closed.
#[doc(hidden)]
pub fn walk_completion_digest(mut causes: Vec<WalkCauseKey>) -> [u8; 32] {
    causes.sort_unstable();
    causes.dedup();
    sorted_walk_completion_digest(&causes)
}

/// The digest of an already sorted, deduplicated cause set: byte-identical to
/// `walk_completion_digest` of the same causes, without copying or re-sorting.
#[doc(hidden)]
pub fn sorted_walk_completion_digest(causes: &[WalkCauseKey]) -> [u8; 32] {
    debug_assert!(causes.windows(2).all(|pair| pair[0] < pair[1]));
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"rust-walk-completion:v1",
    );
    hash.field("complete", &[u8::from(causes.is_empty())]);
    hash.sequence("causes", causes, |hash, cause| hash.value(&cause.0));
    hash.finish()
}

pub(crate) fn missing_route_failure_cause() -> QueryReadIncomplete {
    QueryReadIncomplete::InternalInvariant("route_read: failed producer recorded no typed cause")
}

/// One cross-file walk cache kept in a region of the owner's budget.
pub(crate) struct WalkCache<K, T> {
    region: BudgetRegion<K, Option<SharedAllocation<Accounted<T>>>>,
    budget: RetentionBudget,
    weigh: fn(&K, &T) -> u32,
    name: &'static str,
    /// Reads answered from a kept entry, for the hit-path read parity test.
    hits: AtomicU64,
}

impl<K, T> WalkCache<K, T>
where
    K: Eq + std::hash::Hash + Clone + Send + Sync + RetainedBytes + 'static,
    T: Send + Sync + 'static,
{
    pub(crate) fn new(
        budget: &RetentionBudget,
        name: &'static str,
        weigh: fn(&K, &T) -> u32,
    ) -> Self {
        Self::new_capped(budget, name, None, weigh)
    }

    pub(crate) fn new_capped(
        budget: &RetentionBudget,
        name: &'static str,
        entry_cap: Option<usize>,
        weigh: fn(&K, &T) -> u32,
    ) -> Self {
        Self {
            region: budget.region(name, entry_cap),
            budget: budget.clone(),
            weigh,
            name,
            hits: AtomicU64::new(0),
        }
    }

    /// The cache's name and its count of reads answered from a kept entry.
    pub(crate) fn hit_count(&self) -> (&'static str, u64) {
        (self.name, self.hits.load(AtomicOrdering::Relaxed))
    }

    pub(crate) fn get(&self, key: &K) -> Option<Arc<Accounted<T>>> {
        self.get_optional(key).flatten()
    }

    pub(crate) fn keep(&self, key: K, value: T) -> Arc<Accounted<T>> {
        self.keep_optional(key, Some(value)).expect("present value")
    }

    pub(crate) fn get_optional(&self, key: &K) -> Option<Option<Arc<Accounted<T>>>> {
        let kept = self
            .region
            .get(key)
            .map(|value| value.as_ref().as_ref().map(|shared| shared.arc().clone()));
        if kept.is_some() {
            self.hits.fetch_add(1, AtomicOrdering::Relaxed);
        }
        kept
    }

    pub(crate) fn keep_optional(&self, key: K, value: Option<T>) -> Option<Arc<Accounted<T>>> {
        let kept = value.map(|value| {
            let bytes = (self.weigh)(&key, &value) as usize;
            Arc::new(Accounted::charged_with_bytes(&self.budget, value, bytes))
        });
        drop(self.region.insert(
            key,
            kept.as_ref().map(|arc| SharedAllocation::new(arc.clone())),
        ));
        kept
    }

    pub(crate) fn invalidate_all(&self) {
        self.region.invalidate_all();
    }
}

/// The values one fill kept, the asked key's first, together with the reads
/// the fill made. They are one allocation with one charge: the budget charges
/// the receipt once however many keys the walk settled, and evicting the fill
/// frees all of it at once.
pub(crate) type WalkEntry<K, T> = ReplayingMemoEntry<WalkValues<K, T>, OpaqueReadReceipt>;

pub(crate) struct WalkValues<K, T> {
    pub(crate) values: Vec<(K, WalkState<T>)>,
    // The graph is charged once by the fill. Alias projections borrow that
    // backing through Arcs; caller-held `Walked` values keep the charged fill
    // alive until they drop, while walker observations record only status.
    pub(crate) graph: Option<Arc<CompletionGraph>>,
}
impl<K, T> std::ops::Deref for WalkValues<K, T> {
    type Target = [(K, WalkState<T>)];
    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

pub(crate) type ReadPartition = Arc<ErasedCapturedReads>;

fn clone_read_recipe(
    reads: &CapturedMemoReads<OpaqueReadReceipt>,
) -> CapturedMemoReads<OpaqueReadReceipt> {
    reads.clone()
}

pub(crate) struct CycleCompletions<K> {
    pub(crate) direct: HashMap<K, Option<Vec<WalkCompletion>>>,
    pub(crate) reads: HashMap<K, Vec<ReadPartition>>,
    pub(crate) dependencies: HashMap<K, Vec<K>>,
}

impl<K> CycleCompletions<K> {
    pub(crate) fn partitions(&self) -> impl Iterator<Item = &ErasedCapturedReads> {
        self.reads.values().flatten().map(Arc::as_ref)
    }
}

pub(crate) struct CapturedCycleStep {
    pub(crate) completion: Option<WalkCompletion>,
    pub(crate) reads: Vec<ReadPartition>,
}

struct CompletionNode {
    direct: Vec<WalkCompletion>,
    reads: Vec<ReadPartition>,
    dependencies: Vec<usize>,
    // A node whose actual direct causes witness this projection's openness.
    // None is the closed projection after reverse reachability completes.
    witness: Option<WalkCauseKey>,
    // The completion's canonical digest, computed once on first use and owned
    // here: every alias hit reads it instead of re-collecting the cause set.
    digest: std::sync::OnceLock<[u8; 32]>,
}

/// One immutable graph per fill, not one transitive receipt list per alias.
/// Storage follows the captured work and dependency edges, including cycles.
pub(crate) struct CompletionGraph {
    currency: WalkCompletion,
    common: ReadPartition,
    nodes: Vec<CompletionNode>,
}
impl CompletionGraph {
    pub(crate) fn new<K: Eq + std::hash::Hash>(
        keys: &[K],
        mut captured: CycleCompletions<K>,
        currency: WalkCompletion,
        common: ReadPartition,
        current: &dyn Fn(&WalkCompletion) -> bool,
    ) -> Option<Self> {
        let indices: HashMap<_, _> = keys.iter().enumerate().map(|(at, key)| (key, at)).collect();
        let mut nodes = Vec::with_capacity(keys.len());
        for key in keys {
            let direct = captured.direct.remove(key)??;
            if direct.iter().any(|receipt| !current(receipt)) {
                return None;
            }
            let mut unique = HashSet::default();
            let direct = direct
                .into_iter()
                .filter(|receipt| receipt.is_open() && unique.insert(receipt.digest()))
                .collect::<Vec<_>>();
            let dependencies = captured
                .dependencies
                .remove(key)
                .unwrap_or_default()
                .iter()
                .map(|key| indices.get(key).copied())
                .collect::<Option<Vec<_>>>()?;
            nodes.push(CompletionNode {
                witness: None,
                digest: std::sync::OnceLock::new(),
                direct,
                reads: captured.reads.remove(key).unwrap_or_default(),
                dependencies,
            });
        }
        let mut dependents = vec![Vec::new(); nodes.len()];
        let mut pending = std::collections::BinaryHeap::new();
        for (at, node) in nodes.iter().enumerate() {
            if let Some(witness) = node
                .direct
                .iter()
                .filter_map(|receipt| receipt.receipt().witness())
                .min()
            {
                pending.push(std::cmp::Reverse((witness.clone(), at)));
            }
            for dependency in &node.dependencies {
                dependents[*dependency].push(at);
            }
        }
        // Multi-source minimum propagation finalizes each node once. Witness
        // choice uses the total order of full typed causes, never traversal or
        // HashMap order. This does not change the value walk's work queue.
        while let Some(std::cmp::Reverse((witness, at))) = pending.pop() {
            if nodes[at].witness.is_some() {
                continue;
            }
            nodes[at].witness = Some(witness.clone());
            for parent in &dependents[at] {
                if nodes[*parent].witness.is_none() {
                    pending.push(std::cmp::Reverse((witness.clone(), *parent)));
                }
            }
        }
        Some(Self {
            currency,
            common,
            nodes,
        })
    }

    fn visit(&self, root: usize, mut visit: impl FnMut(&WalkCompletion)) {
        let mut pending = vec![root];
        let mut seen = HashSet::default();
        while let Some(at) = pending.pop() {
            if !seen.insert(at) {
                continue;
            }
            let node = &self.nodes[at];
            // Settlement already proved that this node reaches no Open cause.
            // Closed alias hits must not re-walk an empty completion closure.
            if node.witness.is_none() {
                continue;
            }
            for receipt in &node.direct {
                visit(receipt);
            }
            pending.extend(node.dependencies.iter().rev().copied());
        }
    }

    fn recipe(&self, root: usize) -> CapturedMemoReads<OpaqueReadReceipt> {
        let mut pending = vec![root];
        let mut seen = HashSet::default();
        let mut parts = vec![self.common.as_ref()];
        while let Some(at) = pending.pop() {
            if !seen.insert(at) {
                continue;
            }
            let node = &self.nodes[at];
            // Closed completion does not mean no input reads. Every reachable
            // node contributes its own leaves, including Closed dependencies.
            parts.extend(node.reads.iter().map(Arc::as_ref));
            pending.extend(node.dependencies.iter().rev().copied());
        }
        internal_memo_partitions::recipe(parts)
    }

    fn allocated_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        let read_bytes = internal_memo_partitions::retained_bytes(
            std::iter::once(&self.common)
                .chain(self.nodes.iter().flat_map(|node| node.reads.iter())),
        );
        let mut seen = HashSet::default();
        seen.insert(Arc::as_ptr(&self.currency.0) as *const () as usize);
        self.nodes.iter().fold(
            allocation_size(std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>())
                + crate::cache::vec_buffer_bytes(&self.nodes)
                + read_bytes,
            |bytes, node| {
                bytes
                    + crate::cache::vec_buffer_bytes(&node.direct)
                    + crate::cache::vec_buffer_bytes(&node.reads)
                    + crate::cache::vec_buffer_bytes(&node.dependencies)
                    + node
                        .direct
                        .iter()
                        .filter(|receipt| {
                            seen.insert(Arc::as_ptr(&receipt.0) as *const () as usize)
                        })
                        .map(WalkCompletion::allocated_bytes)
                        .sum::<usize>()
            },
        )
    }
}

pub(crate) struct ProjectedCompletion {
    pub(crate) graph: Arc<CompletionGraph>,
    pub(crate) root: usize,
}
impl WalkCompletionReceipt for ProjectedCompletion {
    fn matches_binding(&self, binding: &dyn std::any::Any) -> bool {
        self.graph.currency.receipt().matches_binding(binding)
    }
    fn witness(&self) -> Option<&WalkCauseKey> {
        self.graph.nodes[self.root].witness.as_ref()
    }
    fn collect_causes(&self, into: &mut Vec<WalkCauseKey>) {
        self.graph
            .visit(self.root, |receipt| receipt.receipt().collect_causes(into));
    }
    fn digest(&self) -> [u8; 32] {
        *self.graph.nodes[self.root].digest.get_or_init(|| {
            let mut causes = Vec::new();
            self.collect_causes(&mut causes);
            walk_completion_digest(causes)
        })
    }
    fn allocated_bytes(&self) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(
            std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>(),
        )
    }
    fn replay(&self) {
        self.graph.visit(self.root, WalkCompletion::replay);
    }
}

/// A region slot for one key. The asked key's slot owns its fill. Each other
/// key the walk settled holds the fill weakly, so evicting the owner's slot
/// frees the fill, and those keys then miss. Each slot is charged on its own:
/// a settled key's slot is charged for its slot and for the fill's inline
/// block, which its weak reference keeps allocated.
pub(crate) enum WalkSlot<K, T> {
    Owner(SharedAllocation<WalkEntry<K, T>>),
    Settled {
        fill: Weak<WalkEntry<K, T>>,
        index: usize,
    },
}

impl<K, T> RetainedBytes for WalkSlot<K, T> {
    fn retained_bytes(&self) -> usize {
        match self {
            Self::Owner(fill) => fill.retained_bytes(),
            Self::Settled { .. } => {
                std::mem::size_of::<Self>().saturating_add(std::mem::size_of::<WalkEntry<K, T>>())
            }
        }
    }
    fn eviction_bytes(&self) -> usize {
        match self {
            Self::Owner(fill) => fill.eviction_bytes(),
            Self::Settled { .. } => self.retained_bytes(),
        }
    }
    fn reclaimable_bytes_as_resident(
        &self,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &Arc<std::sync::atomic::AtomicU64>,
    ) -> Option<(u64, bool)> {
        match self {
            Self::Owner(fill) => fill.reclaimable_bytes_as_resident(
                entry_charge,
                backing,
                already_selected_shared,
                owner_accounted,
            ),
            Self::Settled { .. } => None,
        }
    }
    fn residency_charge(&self) -> Option<&brokk_bifrost_core::retention_budget::AllocationCharge> {
        match self {
            Self::Owner(fill) => fill.residency_charge(),
            Self::Settled { .. } => None,
        }
    }
}

/// The one semantic state of a walk value. An unfinished fixed point is
/// provisional; persistent incompleteness is a settled answer with causes.
pub(crate) enum WalkState<T> {
    Provisional(T),
    SettledClosed {
        value: T,
        completion: WalkCompletion,
    },
    SettledOpen {
        value: T,
        completion: WalkCompletion,
    },
}

impl<T> WalkState<T> {
    pub(crate) fn settled(value: T, completion: WalkCompletion) -> Self {
        if completion.is_open() {
            Self::SettledOpen { value, completion }
        } else {
            Self::SettledClosed { value, completion }
        }
    }

    pub(crate) fn value(&self) -> &T {
        match self {
            Self::Provisional(value)
            | Self::SettledClosed { value, .. }
            | Self::SettledOpen { value, .. } => value,
        }
    }

    pub(crate) fn completion(&self) -> Option<&WalkCompletion> {
        match self {
            Self::Provisional(_) => None,
            Self::SettledClosed { completion, .. } | Self::SettledOpen { completion, .. } => {
                Some(completion)
            }
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        matches!(self, Self::SettledClosed { .. })
    }
}

trait FillValue<T>: Send + Sync {
    fn completion_at(&self, index: usize) -> Option<&WalkCompletion>;
    fn closed_at(&self, index: usize) -> bool;
    fn value_at(&self, index: usize) -> &T;
}
impl<K: Send + Sync, T: Send + Sync> FillValue<T> for WalkEntry<K, T> {
    fn completion_at(&self, index: usize) -> Option<&WalkCompletion> {
        self.value()[index].1.completion()
    }
    fn closed_at(&self, index: usize) -> bool {
        self.value()[index].1.is_closed()
    }
    fn value_at(&self, index: usize) -> &T {
        self.value()[index].1.value()
    }
}
impl<T: Send + Sync> FillValue<T> for WalkState<T> {
    fn completion_at(&self, _: usize) -> Option<&WalkCompletion> {
        self.completion()
    }
    fn closed_at(&self, _: usize) -> bool {
        self.is_closed()
    }
    fn value_at(&self, _: usize) -> &T {
        self.value()
    }
}

/// Aborted computations have no settled state and no region slot.
struct UncapturedWalkValue<T>(T);
impl<T: Send + Sync> FillValue<T> for UncapturedWalkValue<T> {
    fn completion_at(&self, _: usize) -> Option<&WalkCompletion> {
        None
    }
    fn closed_at(&self, _: usize) -> bool {
        false
    }
    fn value_at(&self, _: usize) -> &T {
        &self.0
    }
}

/// A caller-held value. Retained fills remain charged through their last
/// holder; in-flight and aborted results never have a region slot.
pub struct Walked<T> {
    fill: Arc<dyn FillValue<T>>,
    index: usize,
}

impl<T: Send + Sync + 'static> Walked<T> {
    pub(crate) fn request_only(value: T) -> Self {
        Self {
            fill: Arc::new(UncapturedWalkValue(value)),
            index: 0,
        }
    }

    pub(crate) fn request_state(value: WalkState<T>) -> Self {
        Self {
            fill: Arc::new(value),
            index: 0,
        }
    }
}

impl<T> Walked<T> {
    pub fn ptr_eq(this: &Self, other: &Self) -> bool {
        Arc::ptr_eq(&this.fill, &other.fill) && this.index == other.index
    }

    /// Closed-only projections use this after the lookup has observed its
    /// completion. An empty open value does not establish absence.
    pub fn is_closed(&self) -> bool {
        self.fill.closed_at(self.index)
    }

    pub(crate) fn completion(&self) -> Option<&WalkCompletion> {
        self.fill.completion_at(self.index)
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Walked<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (**self).fmt(f)
    }
}
impl<T> Clone for Walked<T> {
    fn clone(&self) -> Self {
        Self {
            fill: Arc::clone(&self.fill),
            index: self.index,
        }
    }
}
impl<T> std::ops::Deref for Walked<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.fill.value_at(self.index)
    }
}

/// The answer of one walk cache fill: the value to hand back, and whether the
/// walk settled it (and any further keys it settled on the way) or only
/// produced a provisional value inside a cycle that is still open.
pub(crate) enum WalkFill<K, T> {
    Provisional(T),
    Settled(T),
    Group {
        value: T,
        also: Vec<(K, T)>,
        completions: CycleCompletions<K>,
    },
}
impl<K, T> WalkFill<K, T> {
    pub(crate) fn settled(value: T) -> Self {
        Self::Settled(value)
    }
}

/// A [`WalkCache`] whose entries keep the reads their fill made and replay them
/// into every consumer that hits, through the shared [`ReplayingMemo`]. The
/// caches are generation-lived and shared by every unit that runs on the
/// generation, so a hit that recorded nothing would leave a consumer holding
/// fewer read keys than the unit whose fill computed the value: the consumer
/// could then be reused after a change to a key only the fill recorded.
pub(crate) struct ReplayingWalkCache<K, T> {
    memo: ReplayingMemo<BudgetRegion<K, WalkSlot<K, T>>>,
    budget: RetentionBudget,
    weigh: fn(&K, &T) -> u32,
    name: &'static str,
    /// Reads answered from a kept fill, for the hit-path read parity test.
    hits: AtomicU64,
}

impl<K, T> ReplayingWalkCache<K, T>
where
    K: Eq + std::hash::Hash + Clone + Send + Sync + RetainedBytes + 'static,
    T: Send + Sync + 'static,
{
    pub(crate) fn new(
        budget: &RetentionBudget,
        name: &'static str,
        weigh: fn(&K, &T) -> u32,
    ) -> Self {
        Self {
            memo: ReplayingMemo::new(budget.region(name, None)),
            budget: budget.clone(),
            weigh,
            name,
            hits: AtomicU64::new(0),
        }
    }

    /// The kept value for `key`, replaying its fill's reads, or the result of
    /// `compute`, whose reads are captured, forwarded to the active capture and
    /// kept with the value. `compute` does its own cancellation checks and
    /// fails before anything is kept.
    pub(crate) fn get_or_try_fill<E>(
        &self,
        reads: &ReadCapability,
        key: &K,
        current: &dyn Fn(&WalkCompletion) -> bool,
        compute: impl FnOnce() -> Result<(WalkFill<K, T>, Option<WalkCompletion>), E>,
    ) -> Result<Walked<T>, E> {
        let mut uncached = None;
        let built_here = Cell::new(false);
        let result = self
            .memo
            .read(&reads.memo_attribution(), |region, capture| {
                if let Some(slot) = region.get(key) {
                    let candidate = match &*slot {
                        WalkSlot::Owner(fill) => Some((Arc::clone(fill.arc()), 0)),
                        WalkSlot::Settled { fill, index } => {
                            fill.upgrade().map(|fill| (fill, *index))
                        }
                    };
                    if let Some((fill, at)) = candidate
                        && fill.value()[at].1.completion().is_some_and(current)
                    {
                        self.hits.fetch_add(1, AtomicOrdering::Relaxed);
                        let recipe = if let Some(graph) = &fill.value().graph {
                            graph.recipe(at)
                        } else {
                            clone_read_recipe(fill.captured_reads())
                        };
                        // Only this transient selection entry is presented to
                        // automatic replay. It drops before the accessor returns.
                        return Ok(Arc::new(ReplayingMemoEntry::from_parts(
                            Walked { fill, index: at },
                            recipe,
                        )));
                    }
                }
                built_here.set(true);
                let (((fill, completion), common, retained_recipe), cold_recipe) = capture
                    .try_build(|| {
                        // The common partition contains only work outside the direct
                        // queue steps. Those steps carry their own backend leaves.
                        let (result, common) = internal_memo_partitions::capture(reads, compute);
                        let common = Arc::new(common);
                        let mut parts = vec![common.as_ref()];
                        if let Ok((WalkFill::Group { completions, .. }, _)) = &result {
                            parts.extend(completions.partitions());
                        }
                        let recipe = internal_memo_partitions::recipe(parts);
                        ReplayingMemoEntry::from_parts((), clone_read_recipe(&recipe))
                            .replay(&reads.memo_attribution());
                        // This ordinary outer capture forwards the executed recipe
                        // once even on error. Its cold selection is recognized by
                        // MemoReadCapture, so it is not forwarded a second time.
                        result.map(|result| (result, common, recipe))
                    })
                    .map_err(Some)?
                    .into_parts();
                let (value, also, captured) = match fill {
                    WalkFill::Provisional(value) => {
                        uncached = Some(Walked::request_state(WalkState::Provisional(value)));
                        return Err(None);
                    }
                    WalkFill::Settled(value) => (value, Vec::new(), None),
                    WalkFill::Group {
                        value,
                        also,
                        completions,
                    } => (value, also, Some(completions)),
                };
                let Some(completion) = completion else {
                    uncached = Some(Walked::request_only(value));
                    return Err(None);
                };
                let content = cold_recipe.channels.execution_dependences == 0
                    && !cold_recipe.channels.reuse_refused
                    && !cold_recipe.channels.store_failed
                    && !cold_recipe.channels.has_noncontent_verdict()
                    && cold_recipe.first_execution_refusal.is_none();
                if !content || !current(&completion) {
                    uncached = Some(Walked::request_state(WalkState::settled(value, completion)));
                    return Err(None);
                }
                let graph = if let Some(captured) = captured {
                    let mut keys = Vec::with_capacity(1 + also.len());
                    keys.push(key.clone());
                    keys.extend(also.iter().map(|(key, _)| key.clone()));
                    let Some(graph) =
                        CompletionGraph::new(&keys, captured, completion.clone(), common, current)
                    else {
                        uncached =
                            Some(Walked::request_state(WalkState::settled(value, completion)));
                        return Err(None);
                    };
                    Some(Arc::new(graph))
                } else {
                    None
                };
                let root = WalkState::settled(value, completion);
                let mut values = Vec::with_capacity(1 + also.len());
                values.push((key.clone(), root));
                for (at, (key, value)) in also.into_iter().enumerate() {
                    let graph =
                        Arc::clone(graph.as_ref().expect("only a settled group has aliases"));
                    let completion = WalkCompletion::captured(ProjectedCompletion {
                        graph,
                        root: at + 1,
                    });
                    values.push((key, WalkState::settled(value, completion)));
                }
                let bytes = values.iter().fold(
                    std::mem::size_of::<WalkValues<K, T>>()
                        + crate::cache::vec_buffer_bytes(&values)
                        + graph.as_ref().map_or(0, |graph| graph.allocated_bytes()),
                    |bytes, (key, state)| {
                        bytes
                            .saturating_add((self.weigh)(key, state.value()) as usize)
                            .saturating_add(key.retained_bytes())
                            .saturating_sub(std::mem::size_of::<(K, T)>())
                            .saturating_add(
                                state
                                    .completion()
                                    .map_or(0, WalkCompletion::allocated_bytes),
                            )
                    },
                );
                let mut fill = ReplayingMemoEntry::from_parts_weighted(
                    WalkValues { values, graph },
                    retained_recipe,
                    bytes,
                );
                if fill.value().graph.is_some() {
                    // All opaque leaf payloads are already counted by the shared
                    // graph. The entry accounts for its recipe's own array only.
                    fill.charge_allocated(&self.budget, |_| 0);
                } else {
                    fill.charge_allocated(&self.budget, OpaqueReadReceipt::retained_bytes);
                }
                let fill = Arc::new(fill);
                if let BudgetedValue::Retained(_) = region.insert(
                    key.clone(),
                    WalkSlot::Owner(SharedAllocation::new(Arc::clone(&fill))),
                ) {
                    for (at, (other, _)) in fill.value().iter().enumerate().skip(1) {
                        drop(region.insert(
                            other.clone(),
                            WalkSlot::Settled {
                                fill: Arc::downgrade(&fill),
                                index: at,
                            },
                        ));
                    }
                }
                Ok(Arc::new(ReplayingMemoEntry::from_parts(
                    Walked { fill, index: 0 },
                    cold_recipe,
                )))
            });
        match result {
            Ok(selected) => {
                let value = (*selected).clone();
                if !built_here.get()
                    && let Some(completion) = value.completion()
                {
                    completion.replay();
                }
                Ok(value)
            }
            Err(Some(error)) => Err(error),
            Err(None) => Ok(uncached.expect("an unretained fill returned its own value")),
        }
    }
}

/// The bounded caches the walks memoize into.
///
/// The plan names three: `module_resolution`, `export_chain` and `resolve`.
/// Those are three concerns, not three fields -- the cache is typed, so
/// each value shape needs its own. The grouping is:
///
/// * `module_resolution`: `module_files`, `owner_roots`, `module_domains`.
/// * `resolve`: `alias_routes` and the `forward_import_edges` they feed.
/// * `export_chain`: `module_bindings` and `origin_routes`, plus the macro
///   scope chain, which is the same walk over `mod` items rather than `use`
///   items.
///
/// Every key is the query alone. The analyzer instance is the generation:
/// `update` / `update_all` build a fresh analyzer with a fresh `RustWalkCaches`,
/// which is the correct invalidation for analyzer-derived state and the same
/// argument the Milestone 2b Decision Log records for `declaration_facts`.
pub struct RustWalkCaches {
    pub(crate) module_files: ReplayingWalkCache<String, Vec<ProjectFile>>,
    /// Module declarations of one short name, grouped by the module package
    /// each names. The store lookup is keyed on this short name.
    pub(crate) module_declarations: ReplayingWalkCache<String, ModuleDeclarations>,
    /// Store lookups performed by the grouped module-declaration cache.
    pub(crate) module_declaration_lookups: AtomicU64,
    /// The four-candidate filesystem probe, per candidate module path. Not a
    /// fourth concern: it is the leaf of `module_resolution`, split out only
    /// because its key is a path rather than a package name.
    pub(crate) module_probes: ReplayingWalkCache<PathBuf, Vec<ProjectFile>>,
    /// Probe executions, for the memo's pin. On the analyzer's own hot path the
    /// increment happens once per miss, not once per lookup.
    pub(crate) module_probe_computations: AtomicU64,
    /// Alias-aware module-route resolutions, for the usage-walk regression pin.
    pub(crate) route_resolutions: AtomicU64,
    pub(crate) route_memo_hits: AtomicU64,
    pub(crate) owner_roots: ReplayingWalkCache<ProjectFile, Vec<ProjectFile>>,
    /// The transitive Cargo dependency closure of one target root, including
    /// the root. Empty is unknown: a known closure always holds its own root.
    pub(crate) dependency_closures: ReplayingWalkCache<ProjectFile, Vec<ProjectFile>>,
    /// Whether any crate in a target root's dependency closure contains a
    /// non-literal, qualified, or macro-nested `include!` (or could not be
    /// proven free of one). `true` disables macro-root pruning for sites in
    /// that target.
    pub(crate) closure_dynamic_includes: ReplayingWalkCache<ProjectFile, bool>,
    /// Whether any file in a site target root's crate (including literal
    /// `include!` targets) has an unmodeled macro expansion boundary (an
    /// item-level macro invocation, an expandable attribute/derive macro, or a
    /// macro body/invocation containing a `mod` or `include` token), or could
    /// not be proven free of one. `true` disables Tier 2 crate-local macro
    /// pruning for that target.
    pub(crate) site_crate_unmodeled_macro_expansions: ReplayingWalkCache<ProjectFile, bool>,
    /// Textual-scope escape classification of one macro declaration.
    pub(crate) macro_escape_kind: ReplayingWalkCache<CodeUnit, MacroEscapeKind>,
    /// Files with an `include!` whose literal ends in one file name.
    pub(crate) include_named: ReplayingWalkCache<String, Vec<ProjectFile>>,
    pub(crate) module_domains: ReplayingWalkCache<ModuleKey, Option<Vec<Domain>>>,
    pub(crate) alias_routes: ReplayingWalkCache<ModuleKey, Vec<RustModuleAliasRoute>>,
    pub(crate) forward_import_edges: ReplayingWalkCache<ProjectFile, Vec<RustImportEdge>>,
    pub(crate) binding_edges: ReplayingWalkCache<RustSymbolIdentity, Vec<RustImportEdge>>,
    pub(crate) module_bindings: ReplayingWalkCache<RustModuleBindingKey, Vec<RustModuleBinding>>,
    pub(crate) origin_routes: ReplayingWalkCache<ProjectFile, OriginRouteMap>,
    pub(crate) macro_scope_edges: ReplayingWalkCache<ProjectFile, Vec<RustMacroScopeEdge>>,
    pub(crate) macro_visible_ranges: ReplayingWalkCache<CodeUnit, RustMacroScopeRanges>,
    /// Composed include-expansion routes, per included file. The backward walk
    /// that fills it is in `usage_includes.rs`; the cache lives here with every
    /// other cross-file walk's, so it retires with the analyzer generation.
    pub(crate) include_routes: ReplayingWalkCache<ProjectFile, Vec<RustIncludeRoute>>,
}

pub(crate) fn inline_payload_weight<K, T>(_: &K, _: &T) -> u32 {
    std::mem::size_of::<T>() as u32
}

impl RustWalkCaches {
    pub fn new(budget: &RetentionBudget) -> Self {
        Self {
            module_files: ReplayingWalkCache::new(
                budget,
                "rust.walk.module_files",
                weight_project_file_list,
            ),
            module_declarations: ReplayingWalkCache::new(
                budget,
                "rust.walk.module_declarations",
                weight_module_declarations,
            ),
            module_declaration_lookups: AtomicU64::new(0),
            owner_roots: ReplayingWalkCache::new(
                budget,
                "rust.walk.owner_roots",
                weight_project_file_list,
            ),
            dependency_closures: ReplayingWalkCache::new(
                budget,
                "rust.walk.dependency_closures",
                weight_project_file_list,
            ),
            closure_dynamic_includes: ReplayingWalkCache::new(
                budget,
                "rust.walk.closure_dynamic_includes",
                inline_payload_weight,
            ),
            site_crate_unmodeled_macro_expansions: ReplayingWalkCache::new(
                budget,
                "rust.walk.site_crate_unmodeled_macro_expansions",
                inline_payload_weight,
            ),
            macro_escape_kind: ReplayingWalkCache::new(
                budget,
                "rust.walk.macro_escape_kind",
                inline_payload_weight,
            ),
            include_named: ReplayingWalkCache::new(
                budget,
                "rust.walk.include_named",
                weight_project_file_list,
            ),
            module_domains: ReplayingWalkCache::new(
                budget,
                "rust.walk.module_domains",
                weight_module_domains,
            ),
            alias_routes: ReplayingWalkCache::new(
                budget,
                "rust.walk.alias_routes",
                weight_alias_routes,
            ),
            forward_import_edges: ReplayingWalkCache::new(
                budget,
                "rust.walk.forward_import_edges",
                weight_forward_import_edges,
            ),
            binding_edges: ReplayingWalkCache::new(
                budget,
                "rust.walk.binding_edges",
                weight_binding_edges,
            ),
            module_bindings: ReplayingWalkCache::new(
                budget,
                "rust.walk.module_bindings",
                weight_module_bindings,
            ),
            origin_routes: ReplayingWalkCache::new(
                budget,
                "rust.walk.origin_routes",
                weight_origin_routes,
            ),
            macro_scope_edges: ReplayingWalkCache::new(
                budget,
                "rust.walk.macro_scope_edges",
                weight_macro_scope_edges,
            ),
            macro_visible_ranges: ReplayingWalkCache::new(
                budget,
                "rust.walk.macro_visible_ranges",
                weight_macro_visible_ranges,
            ),
            module_probes: ReplayingWalkCache::new(
                budget,
                "rust.walk.module_probes",
                weight_module_probe,
            ),
            include_routes: ReplayingWalkCache::new(
                budget,
                "rust.walk.include_routes",
                weight_include_routes,
            ),
            module_probe_computations: AtomicU64::new(0),
            route_resolutions: AtomicU64::new(0),
            route_memo_hits: AtomicU64::new(0),
        }
    }

    /// How many times the four-candidate filesystem probe actually ran, for the
    /// memo's regression pin.
    pub fn module_probe_computations(&self) -> u64 {
        self.module_probe_computations.load(AtomicOrdering::Relaxed)
    }

    pub fn module_declaration_lookups(&self) -> u64 {
        self.module_declaration_lookups
            .load(AtomicOrdering::Relaxed)
    }

    pub fn route_resolutions(&self) -> u64 {
        self.route_resolutions.load(AtomicOrdering::Relaxed)
    }

    /// The request memo of the Cargo route and package-file indexes answered a
    /// read from a kept entry.
    pub fn note_route_memo_hit(&self) {
        self.route_memo_hits.fetch_add(1, AtomicOrdering::Relaxed);
    }

    /// Request-memo hits of the route and package-file indexes.
    pub fn route_memo_hits(&self) -> u64 {
        self.route_memo_hits.load(AtomicOrdering::Relaxed)
    }

    /// Each replaying walk cache's name and its count of reads answered from a
    /// kept fill, for the hit-path read parity test.
    pub fn hit_counts(&self) -> [(&'static str, u64); 18] {
        macro_rules! hits {
            ($($cache:ident),*) => {
                [$((self.$cache.name, self.$cache.hits.load(AtomicOrdering::Relaxed))),*]
            };
        }
        hits!(
            module_files,
            module_declarations,
            module_probes,
            owner_roots,
            dependency_closures,
            closure_dynamic_includes,
            site_crate_unmodeled_macro_expansions,
            macro_escape_kind,
            include_named,
            module_domains,
            alias_routes,
            forward_import_edges,
            binding_edges,
            module_bindings,
            origin_routes,
            macro_scope_edges,
            macro_visible_ranges,
            include_routes
        )
    }
}

/// One name bound in one module, with the declaration it really names.
///
/// This is the per-module slice of what the v1 build derived globally: the
/// worklist in `build_origin_routes` seeded every declaration identity in the
/// workspace and pushed propagated aliases onto the same queue. Asking one
/// module what it binds is the same relation read from the other end.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RustModuleBinding {
    pub name: String,
    pub namespace: RustSymbolNamespace,
    /// The declaration this name ultimately refers to, unchanged along a
    /// re-export chain.
    pub origin: RustSymbolIdentity,
    pub domain: Domain,
    /// Files that carried this binding from its declaration to this module.
    /// Sorted and deduplicated so cyclic propagation reaches a fixed point.
    pub route_files: Vec<ProjectFile>,
}

/// The lexical owner route for a physical file consumed by `include!(...)`.
///
/// The declaration index keeps the included file's physical identity. Rust
/// resolves its imports at the macro host, so this route carries the crate and
/// module package that the included tokens inherit from that host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RustIncludeRoute {
    pub root_file: ProjectFile,
    pub crate_package: String,
    pub module_package: String,
    pub host_bindings: Vec<RustIncludeHostBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RustIncludeHostBinding {
    pub local_name: String,
    pub module_specifier: String,
    pub imported_name: Option<String>,
    pub module_package: String,
    pub scope_start: usize,
    pub kind: RustIncludeBindingKind,
}

impl RustIncludeHostBinding {
    /// The binding shape the shared import vocabulary speaks, for the callers
    /// that hand a host binding to a general resolver.
    pub fn import_kind(&self) -> ImportKind {
        match self.kind {
            RustIncludeBindingKind::Named => ImportKind::Named,
            RustIncludeBindingKind::Namespace => ImportKind::Namespace,
            RustIncludeBindingKind::Glob => ImportKind::Glob,
        }
    }
}
