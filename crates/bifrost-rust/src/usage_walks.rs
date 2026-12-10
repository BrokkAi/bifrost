//! Bounded, memoized cross-file walks over the per-file Rust usage facts.
//!
//! This layer handles genuinely cross-file questions: module-file resolution,
//! physical ownership and alias routes, effective module domains, forward
//! import edges, export chains, and macro scope visibility.
//!
//! These facts are now loaded as bounded, seed-based walks on the analyzer.
//! The analyzer instance IS the generation: `RustAnalyzer::update` and
//! `update_all` construct a fresh analyzer with fresh caches, so a cache living
//! here uses the query key and validates the fill's exact live reader binding.
//! Every derivation below consults analyzer state such as structural parents,
//! visibility, Cargo routes, and the analyzed-file set. A content-hash key alone
//! would claim an invariance these values do not have. Completed Open walks
//! retain and replay their typed causes; in-flight or aborted work is not kept.

use brokk_bifrost_core::analyzer::internal_memo_partitions;
use brokk_bifrost_core::analyzer::memo_attribution::{
    CapturedMemoReads, ReplayingMemo, ReplayingMemoEntry,
};
use brokk_bifrost_core::analyzer::project::SelectedSourceMembership;
use brokk_bifrost_core::analyzer::project_reads::{
    ErasedCapturedReads, OpaqueReadReceipt, ReadCapability,
};
use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix;
use brokk_bifrost_core::path_utils::workspace_relative_slash_path;
use brokk_bifrost_core::retention_budget::{
    Accounted, BudgetRegion, BudgetedValue, RetainedBytes, RetentionBudget, SharedAllocation,
};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Weak};

use brokk_bifrost_core::analyzer::capabilities::{
    ImportLookupDependency, ImportResolutionDependencies,
};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};

use crate::graph_support::{
    RustCargoRouteError, RustFactSource, RustRoutedAnswer, source_membership_with_completion,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};

use crate::cache::{
    weight_alias_routes, weight_binding_edges, weight_forward_import_edges, weight_include_routes,
    weight_macro_scope_edges, weight_macro_visible_ranges, weight_module_bindings,
    weight_module_declarations, weight_module_domains, weight_module_probe, weight_origin_routes,
    weight_project_file_list,
};
use crate::cargo_routes::{
    RustCargoModuleDeclaration, RustCargoRouteKind, RustCargoTargetRelation, RustFileRoutes,
    RustUnscopedLibraries,
};
use crate::graph_support::{
    RustPackageFileIndex, is_rust_macro_export_declaration, rust_module_files_at,
    rust_relative_module_path, rust_relative_module_segments,
};
use crate::imports::{
    RustImportBindingName, resolve_rust_module_path_with_crate,
    resolve_rust_module_segments_with_crate, rust_crate_root_package_with,
    rust_external_module_segments, rust_target_kind_root_alternative_with,
};
use crate::lexical_scope::RustCfgCondition;
use crate::usage::{
    Domain, ModuleKey, RustBindingSeeds, RustImportEdge, RustImportEdgeKind, RustImportExtent,
    RustMacroInvocationCandidate, RustMacroInvocationResolution, RustMacroInvocationRoute,
    RustMacroScopeEdge, RustMacroScopeKey, RustMacroScopeRanges, RustModuleAliasRoute,
    RustOriginRoute, RustReferenceNamespace, RustResolvedModuleRoute, RustRouteProvenance,
    RustSymbolIdentity, RustSymbolNamespace, direct_import_scope_for_module_with_identity,
    edge_target_matches_exact_module_with, imported_identity_domain, module_route_for_identity,
    rust_mod_item_has_macro_use,
};
use crate::usage_queries::{RustImportBinding, RustUsageQueries};
use brokk_bifrost_core::analyzer::rust_facts::{
    RUST_OCCURRENCE_CODE, RUST_OCCURRENCE_MACRO, RustMacroUseForm,
};

fn is_include_macro_path(name: &str) -> bool {
    name == "include" || name.ends_with("::include")
}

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
    fn join(self, other: Self) -> Self {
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
type RustModuleBindingKey = (ProjectFile, ModuleKey, Option<BindingName>);

#[derive(Clone, PartialEq, Eq, Hash)]
struct BindingName {
    name: String,
    namespace: RustSymbolNamespace,
}

impl RetainedBytes for BindingName {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + crate::cache::string_bytes(&self.name)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum ImportEdgeSelection {
    All,
    Named,
    Namespace,
    Glob,
}

type ModuleDeclarations = HashMap<String, Vec<ProjectFile>>;
type OriginRouteMap = HashMap<String, Vec<RustOriginRoute>>;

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

fn missing_route_failure_cause() -> QueryReadIncomplete {
    QueryReadIncomplete::InternalInvariant("route_read: failed producer recorded no typed cause")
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

fn import_module_path_key(module: &ModuleKey) -> String {
    format!("{}::{}", module.crate_root, module.components.join("::"))
}

impl RetainedBytes for ModuleKey {
    fn retained_bytes(&self) -> usize {
        self.weight_bytes()
    }
}

impl RetainedBytes for RustSymbolIdentity {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + crate::cache::string_bytes(&self.name)
            + self.module.weight_bytes()
            - std::mem::size_of::<ModuleKey>()
            + self.file.allocated_heap_bytes()
    }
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
type WalkEntry<K, T> = ReplayingMemoEntry<WalkValues<K, T>, OpaqueReadReceipt>;

struct WalkValues<K, T> {
    values: Vec<(K, WalkState<T>)>,
    // The graph is charged once by the fill. Alias projections borrow that
    // backing through Arcs; caller-held `Walked` values keep the charged fill
    // alive until they drop, while walker observations record only status.
    graph: Option<Arc<CompletionGraph>>,
}
impl<K, T> std::ops::Deref for WalkValues<K, T> {
    type Target = [(K, WalkState<T>)];
    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

type ReadPartition = Arc<ErasedCapturedReads>;

fn clone_read_recipe(
    reads: &CapturedMemoReads<OpaqueReadReceipt>,
) -> CapturedMemoReads<OpaqueReadReceipt> {
    reads.clone()
}

pub(crate) struct CycleCompletions<K> {
    direct: HashMap<K, Option<Vec<WalkCompletion>>>,
    reads: HashMap<K, Vec<ReadPartition>>,
    dependencies: HashMap<K, Vec<K>>,
}

impl<K> CycleCompletions<K> {
    fn partitions(&self) -> impl Iterator<Item = &ErasedCapturedReads> {
        self.reads.values().flatten().map(Arc::as_ref)
    }
}

struct CapturedCycleStep {
    completion: Option<WalkCompletion>,
    reads: Vec<ReadPartition>,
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
struct CompletionGraph {
    currency: WalkCompletion,
    common: ReadPartition,
    nodes: Vec<CompletionNode>,
}
impl CompletionGraph {
    fn new<K: Eq + std::hash::Hash>(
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

struct ProjectedCompletion {
    graph: Arc<CompletionGraph>,
    root: usize,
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
enum WalkSlot<K, T> {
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
enum WalkState<T> {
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
    fn settled(value: T, completion: WalkCompletion) -> Self {
        if completion.is_open() {
            Self::SettledOpen { value, completion }
        } else {
            Self::SettledClosed { value, completion }
        }
    }

    fn value(&self) -> &T {
        match self {
            Self::Provisional(value)
            | Self::SettledClosed { value, .. }
            | Self::SettledOpen { value, .. } => value,
        }
    }

    fn completion(&self) -> Option<&WalkCompletion> {
        match self {
            Self::Provisional(_) => None,
            Self::SettledClosed { completion, .. } | Self::SettledOpen { completion, .. } => {
                Some(completion)
            }
        }
    }

    fn is_closed(&self) -> bool {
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

/// Monotone summary of typed completions observed by one `RustUsageWalks`.
///
/// Updated only from `LeafCompletion` and `Walked`'s immutable `WalkState`
/// (`SettledClosed` or `SettledOpen` is fixed at construction; provisional
/// cycle values have no completion and are never observed). Recording only
/// this status lets `BudgetRegion` evict and reclaim observed open fills
/// immediately instead of pinning their payloads for the walker's lifetime
/// (#14196).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum ObservedCompletion {
    #[default]
    Closed,
    Open,
    Aborted,
}

impl ObservedCompletion {
    fn observe_open(self) -> Self {
        match self {
            Self::Closed => Self::Open,
            Self::Open | Self::Aborted => self,
        }
    }

    fn observe_aborted(self) -> Self {
        Self::Aborted
    }

    fn observe_walk<T>(self, walked: &Walked<T>) -> Self {
        if walked.completion().is_some_and(WalkCompletion::is_open) {
            self.observe_open()
        } else {
            self
        }
    }

    fn observe_leaf(self, completion: LeafCompletion) -> (Self, Vec<QueryReadIncomplete>) {
        match completion {
            LeafCompletion::Open(_) => (self.observe_open(), Vec::new()),
            LeafCompletion::Aborted(reasons) => (self.observe_aborted(), reasons),
            LeafCompletion::Closed => (self, Vec::new()),
        }
    }

    fn is_closed(self) -> bool {
        matches!(self, Self::Closed)
    }

    fn is_aborted(self) -> bool {
        matches!(self, Self::Aborted)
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

    fn request_state(value: WalkState<T>) -> Self {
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

    fn completion(&self) -> Option<&WalkCompletion> {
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
    module_files: ReplayingWalkCache<String, Vec<ProjectFile>>,
    /// Module declarations of one short name, grouped by the module package
    /// each names. The store lookup is keyed on this short name.
    module_declarations: ReplayingWalkCache<String, ModuleDeclarations>,
    /// Store lookups performed by the grouped module-declaration cache.
    module_declaration_lookups: AtomicU64,
    /// The four-candidate filesystem probe, per candidate module path. Not a
    /// fourth concern: it is the leaf of `module_resolution`, split out only
    /// because its key is a path rather than a package name.
    module_probes: ReplayingWalkCache<PathBuf, Vec<ProjectFile>>,
    /// Probe executions, for the memo's pin. On the analyzer's own hot path the
    /// increment happens once per miss, not once per lookup.
    module_probe_computations: AtomicU64,
    /// Alias-aware module-route resolutions, for the usage-walk regression pin.
    route_resolutions: AtomicU64,
    route_memo_hits: AtomicU64,
    owner_roots: ReplayingWalkCache<ProjectFile, Vec<ProjectFile>>,
    /// The transitive Cargo dependency closure of one target root, including
    /// the root. Empty is unknown: a known closure always holds its own root.
    dependency_closures: ReplayingWalkCache<ProjectFile, Vec<ProjectFile>>,
    /// Whether any crate in a target root's dependency closure contains a
    /// non-literal, qualified, or macro-nested `include!` (or could not be
    /// proven free of one). `true` disables macro-root pruning for sites in
    /// that target.
    closure_dynamic_includes: ReplayingWalkCache<ProjectFile, bool>,
    /// Whether any file in a site target root's crate (including literal
    /// `include!` targets) has an unmodeled macro expansion boundary (an
    /// item-level macro invocation, an expandable attribute/derive macro, or a
    /// macro body/invocation containing a `mod` or `include` token), or could
    /// not be proven free of one. `true` disables Tier 2 crate-local macro
    /// pruning for that target.
    site_crate_unmodeled_macro_expansions: ReplayingWalkCache<ProjectFile, bool>,
    /// Textual-scope escape classification of one macro declaration.
    macro_escape_kind: ReplayingWalkCache<CodeUnit, MacroEscapeKind>,
    /// Files with an `include!` whose literal ends in one file name.
    include_named: ReplayingWalkCache<String, Vec<ProjectFile>>,
    module_domains: ReplayingWalkCache<ModuleKey, Option<Vec<Domain>>>,
    alias_routes: ReplayingWalkCache<ModuleKey, Vec<RustModuleAliasRoute>>,
    forward_import_edges: ReplayingWalkCache<ProjectFile, Vec<RustImportEdge>>,
    binding_edges: ReplayingWalkCache<RustSymbolIdentity, Vec<RustImportEdge>>,
    module_bindings: ReplayingWalkCache<RustModuleBindingKey, Vec<RustModuleBinding>>,
    origin_routes: ReplayingWalkCache<ProjectFile, OriginRouteMap>,
    macro_scope_edges: ReplayingWalkCache<ProjectFile, Vec<RustMacroScopeEdge>>,
    macro_visible_ranges: ReplayingWalkCache<CodeUnit, RustMacroScopeRanges>,
    /// Composed include-expansion routes, per included file. The backward walk
    /// that fills it is in `usage_includes.rs`; the cache lives here with every
    /// other cross-file walk's, so it retires with the analyzer generation.
    pub(crate) include_routes:
        ReplayingWalkCache<ProjectFile, Vec<crate::usage_includes::RustIncludeRoute>>,
}

fn inline_payload_weight<K, T>(_: &K, _: &T) -> u32 {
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

/// Provisional dependencies are request-local cycle keys, never a retained
/// authority or a second memo. A completed group discharges its own keys.
#[derive(Clone, PartialEq, Eq, Hash)]
enum WalkDependency {
    Alias(ModuleKey),
    Binding(RustModuleBindingKey),
}

type DependencyStack = RefCell<Vec<HashSet<WalkDependency>>>;
struct DependencyCapture<'a>(Option<&'a DependencyStack>);
impl<'a> DependencyCapture<'a> {
    fn new(stack: &'a DependencyStack) -> Self {
        stack.borrow_mut().push(HashSet::default());
        Self(Some(stack))
    }
    fn finish(mut self) -> HashSet<WalkDependency> {
        self.0
            .take()
            .expect("active dependency scope")
            .borrow_mut()
            .pop()
            .expect("dependency scope")
    }
}
impl Drop for DependencyCapture<'_> {
    fn drop(&mut self) {
        if let Some(stack) = self.0.take() {
            stack.borrow_mut().pop().expect("dependency scope");
        }
    }
}

/// A view that answers the cross-file usage questions by walking, borrowing the
/// analyzer for its store handle, its Cargo routes, and its bounded caches.
///
/// Cheap to construct: everything expensive is behind a cache on the analyzer,
/// and the only per-walker state is the cycle bookkeeping the alias recursion
/// needs.
///
/// Owner evidence and its replaying request state, shared by native consumers
/// and the legacy walker.
pub struct RustOwnerProof<'a> {
    analyzer: &'a dyn RustFactSource,
    /// Proof that the request scope this walker serves is open. The walker is
    /// a per-query object whose lifetime is inside the scope's, so it carries
    /// the proof for the syntax reads its walks make (issue #2414 step 3).
    token: QueryToken<'a>,
    queries: RustUsageQueries<'a>,
    /// Monotone status of typed open/aborted route reads observed by this
    /// request. Closed reads leave the state unchanged, and observed open
    /// fills are not retained. This derives negative-proof coverage and abort
    /// suppression, not cache admission; each memo value carries its own
    /// completion.
    observed: Cell<ObservedCompletion>,
    /// Request-local suppression of failed file-route demands. Each later
    /// consumer replays the original failure into its own completion owner.
    /// These causes never enter the generation cache.
    failed_routes: RefCell<HashMap<ProjectFile, Vec<QueryReadIncomplete>>>,
    dependencies: DependencyStack,
    files: RustPackageFileIndex<'a>,
    pub caches: Arc<RustWalkCaches>,
    /// Replays a kept walk value's fill reads into this walker's consumer.
    reads: ReadCapability,
    /// The request's cooperative-cancellation predicate, when the caller
    /// supplied one. Every unbounded loop below polls it, and no cache is
    /// written after it trips: a scan whose budget expired must stop doing
    /// work, and the truncated answer it was holding must not be memoized for
    /// the rest of the generation.
    keep_going: Option<&'a dyn Fn() -> bool>,
}

pub struct RustUsageWalks<'a> {
    proof: RustOwnerProof<'a>,
    /// The alias recursion's cycle state. The v1 builds reached a fixed point
    /// by iterating the whole workspace; a recursion has to close its own
    /// cycles, which is what [`CycleWalk`] does.
    alias_walk: RefCell<CycleWalk<ModuleKey, Arc<Vec<RustModuleAliasRoute>>>>,
    /// The same for the export-chain recursion: a re-export cycle (`a`
    /// publishes `b`'s name, `b` publishes `a`'s) has to terminate, and a
    /// module that imports from itself -- `pub(crate) use target_macro;` beside
    /// the `macro_rules!` it republishes -- is a cycle of length one.
    binding_walk: RefCell<CycleWalk<RustModuleBindingKey, Arc<Vec<RustModuleBinding>>>>,
    /// How many times a fixed-point body ran, for the #1809 regression pin.
    computations: Cell<usize>,
    target_binding_visits: Cell<usize>,
}

/// The state of one memoized fixed-point walk over a graph that can contain
/// cycles.
///
/// The rule is dependency-driven chaotic iteration over everything the root
/// reaches. A nested lookup records a dependency and returns the value known
/// so far instead of consuming another Rust stack frame. When that value
/// grows, its dependents return to the explicit work queue. Both walks
/// accumulate their results through `push_unique`, so values only ever grow;
/// an empty queue is therefore the fixed point and every computed key can be
/// memoized together.
///
/// What this replaces, and why it had to: the first form answered a re-entry
/// from a partial and then iterated THAT frame to a local fixed point, keeping
/// its result out of the analyzer cache because it came out of a partial. In a
/// cycle every member does both, so every member re-runs its whole subtree
/// twice or more and nothing is ever memoized -- the cost is exponential in
/// the cycle. Measured on the synthetic fixture in this file's tests, one
/// `bindings_at` on eight modules importing three neighbours each ran the
/// recursion body 25,214 times and grew about fourfold per added module, which
/// is issue #1809's ">600 s at twenty-four modules".
struct CycleWalk<K, V> {
    /// The value so far for every key this walk has reached.
    partial: HashMap<K, V>,
    /// Keys whose computation has completed at least once.
    resolved: HashSet<K>,
    /// Keys waiting to be computed. `queued` makes enqueueing idempotent.
    queue: VecDeque<K>,
    queued: HashSet<K>,
    /// Reverse dependency edges used to revisit a key when one of its inputs
    /// grows. A key can depend on itself in a one-module re-export cycle.
    dependents: HashMap<K, HashSet<K>>,
    dependencies: HashMap<K, Vec<K>>,
    completions: HashMap<K, Option<Vec<WalkCompletion>>>,
    read_partitions: HashMap<K, Vec<ReadPartition>>,
    /// The key whose compute body is currently running, if any. Nested calls
    /// to `resolve_with_cycles` use this to register a dependency instead of
    /// recursing.
    current: Option<K>,
    /// Whether this walk owns the active explicit work queue. A nested lookup
    /// on the same walk is a dependency request; a top-level lookup starts a
    /// new queue.
    running: bool,
}

impl<K, V> Default for CycleWalk<K, V> {
    fn default() -> Self {
        Self {
            partial: HashMap::default(),
            resolved: HashSet::default(),
            queue: VecDeque::new(),
            queued: HashSet::default(),
            dependents: HashMap::default(),
            dependencies: HashMap::default(),
            completions: HashMap::default(),
            read_partitions: HashMap::default(),
            current: None,
            running: false,
        }
    }
}

/// What [`resolve_with_cycles`] hands back.
enum CycleAnswer<K, V> {
    /// The outermost frame closed its walk: `value` is final, and so is every
    /// `(key, value)` in `settled`.
    Settled {
        value: V,
        settled: Vec<(K, V)>,
        completions: CycleCompletions<K>,
    },
    /// A value from a walk that is still running, or one that cancellation cut
    /// short. Correct for the frame that asked; not correct in general, so it
    /// must not reach the analyzer cache.
    Provisional(V),
}

/// Resolve `key` under [`CycleWalk`]'s explicit work-queue rule.
///
/// `compute` asks this function for the keys it depends on. While the queue is
/// running, those nested calls register reverse dependency edges and return
/// partial values rather than recursing. `seed` supplies the first partial
/// value -- for the export chain that is the module's own declarations, which
/// is what the v1 worklist seeded before it propagated anything.
fn capture_cycle_step<T, E>(
    capture: &dyn Fn(&mut dyn FnMut()) -> CapturedCycleStep,
    forward: &dyn Fn(&[ReadPartition]),
    compute: impl FnOnce() -> Result<T, E>,
) -> Result<(T, CapturedCycleStep), E> {
    let mut compute = Some(compute);
    let mut result = None;
    let receipt = capture(&mut || result = Some(compute.take().expect("one cycle step")()));
    match result.expect("the completion capture ran its cycle step") {
        Ok(value) => Ok((value, receipt)),
        Err(error) => {
            forward(&receipt.reads);
            Err(error)
        }
    }
}

#[cfg(test)]
fn resolve_with_cycles<K, V, E>(
    walk: &RefCell<CycleWalk<K, Arc<Vec<V>>>>,
    key: &K,
    cancelled: &dyn Fn() -> bool,
    seed: &dyn Fn(&K) -> Result<Vec<V>, E>,
    compute: &dyn Fn(&K) -> Result<Vec<V>, E>,
) -> Result<CycleAnswer<K, Arc<Vec<V>>>, E>
where
    K: Clone + Eq + std::hash::Hash,
    V: Eq + std::hash::Hash,
{
    resolve_with_cycles_captured(
        walk,
        key,
        cancelled,
        seed,
        compute,
        &|build| {
            build();
            CapturedCycleStep {
                completion: None,
                reads: Vec::new(),
            }
        },
        &|_| {},
    )
}

fn resolve_with_cycles_captured<K, V, E>(
    walk: &RefCell<CycleWalk<K, Arc<Vec<V>>>>,
    key: &K,
    cancelled: &dyn Fn() -> bool,
    seed: &dyn Fn(&K) -> Result<Vec<V>, E>,
    compute: &dyn Fn(&K) -> Result<Vec<V>, E>,
    capture: &dyn Fn(&mut dyn FnMut()) -> CapturedCycleStep,
    forward: &dyn Fn(&[ReadPartition]),
) -> Result<CycleAnswer<K, Arc<Vec<V>>>, E>
where
    K: Clone + Eq + std::hash::Hash,
    V: Eq + std::hash::Hash,
{
    // A nested request is a dependency edge, not a recursive call. Return the
    // value currently known for the dependency and queue it for computation.
    if walk.borrow().running {
        let dependency = key.clone();
        let needs_seed = !walk.borrow().partial.contains_key(&dependency);
        let seeded = needs_seed
            .then(|| capture_cycle_step(capture, forward, || seed(&dependency)))
            .transpose()?
            .map(|(value, completion)| (Arc::new(value), completion));
        let mut state = walk.borrow_mut();
        if let Some((value, completion)) = seeded {
            state.partial.insert(dependency.clone(), value);
            state.completions.insert(
                dependency.clone(),
                completion.completion.map(|receipt| vec![receipt]),
            );
            state
                .read_partitions
                .insert(dependency.clone(), completion.reads);
        }
        let parent = state
            .current
            .clone()
            .expect("nested cycle lookup must have an active work item");
        if state
            .dependents
            .entry(dependency.clone())
            .or_default()
            .insert(parent.clone())
        {
            state
                .dependencies
                .entry(parent)
                .or_default()
                .push(dependency.clone());
        }
        if !state.resolved.contains(&dependency) && state.queued.insert(dependency.clone()) {
            // Work newly discovered dependencies before older pending work.
            // This keeps an acyclic export ladder linear while retaining the
            // same monotone chaotic fixed point for cycles.
            state.queue.push_front(dependency);
        }
        return Ok(CycleAnswer::Provisional(Arc::clone(&state.partial[key])));
    }

    let (initial, completion) = capture_cycle_step(capture, forward, || seed(key))?;
    {
        let mut state = walk.borrow_mut();
        let initial = Arc::new(initial);
        state.completions.insert(
            key.clone(),
            completion.completion.map(|receipt| vec![receipt]),
        );
        state.read_partitions.insert(key.clone(), completion.reads);
        state.running = true;
        state.partial.insert(key.clone(), initial);
        state.queue.push_back(key.clone());
        state.queued.insert(key.clone());
    }

    let mut first_item = true;
    loop {
        let next = walk.borrow_mut().queue.pop_front();
        let Some(next) = next else { break };
        walk.borrow_mut().queued.remove(&next);
        // Preserve the old cancellation behavior: the root frame is allowed
        // to return its seed/declarations, but no queued dependency may start
        // after the request has expired.
        if !first_item && cancelled() {
            break;
        }
        first_item = false;
        walk.borrow_mut().current = Some(next.clone());
        let (value, completion) = match capture_cycle_step(capture, forward, || compute(&next)) {
            Ok(value) => value,
            Err(error) => {
                let mut state = walk.borrow_mut();
                let reads = std::mem::take(&mut state.read_partitions)
                    .into_values()
                    .flatten()
                    .collect::<Vec<_>>();
                state.partial.clear();
                state.resolved.clear();
                state.queue.clear();
                state.queued.clear();
                state.dependents.clear();
                state.dependencies.clear();
                state.completions.clear();
                state.current = None;
                state.running = false;
                drop(state);
                forward(&reads);
                return Err(error);
            }
        };
        let dependents = {
            let mut state = walk.borrow_mut();
            state.current = None;
            state.resolved.insert(next.clone());
            state
                .read_partitions
                .entry(next.clone())
                .or_default()
                .extend(completion.reads);
            match (state.completions.get_mut(&next), completion.completion) {
                (Some(Some(receipts)), Some(receipt)) => receipts.push(receipt),
                _ => {
                    state.completions.insert(next.clone(), None);
                }
            }
            let value = Arc::new(value);
            // A round rebuilds the value from scratch, so the same elements can
            // come back in another order. Compare the two rounds as sets: equal
            // sets are an unchanged value for every field, including route
            // files merged into a binding that was already present.
            let changed = state
                .partial
                .insert(next.clone(), Arc::clone(&value))
                .is_none_or(|previous| {
                    previous.iter().collect::<HashSet<_>>() != value.iter().collect::<HashSet<_>>()
                });
            if changed {
                state.dependents.get(&next).cloned().unwrap_or_default()
            } else {
                HashSet::default()
            }
        };
        if !dependents.is_empty() {
            let mut state = walk.borrow_mut();
            for dependent in dependents {
                if state.queued.insert(dependent.clone()) {
                    state.queue.push_front(dependent);
                }
            }
        }
    }

    let mut state = walk.borrow_mut();
    let stopped = cancelled();
    let closed = !stopped && state.queue.is_empty();
    let value = Arc::clone(&state.partial[key]);
    let settled = if closed {
        state
            .resolved
            .iter()
            .map(|key| (key.clone(), Arc::clone(&state.partial[key])))
            .collect()
    } else {
        Vec::new()
    };
    let completions = CycleCompletions {
        direct: std::mem::take(&mut state.completions),
        reads: std::mem::take(&mut state.read_partitions),
        dependencies: std::mem::take(&mut state.dependencies),
    };
    state.partial.clear();
    state.resolved.clear();
    state.queue.clear();
    state.queued.clear();
    state.dependents.clear();
    state.dependencies.clear();
    state.completions.clear();
    state.current = None;
    state.running = false;
    drop(state);
    if closed {
        Ok(CycleAnswer::Settled {
            value,
            settled,
            completions,
        })
    } else {
        // No graph is retained for a stop, but all work already executed is
        // still input to the interrupted caller.
        let reads = completions
            .reads
            .into_values()
            .flatten()
            .collect::<Vec<_>>();
        forward(&reads);
        Ok(CycleAnswer::Provisional(value))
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

fn declared_value_for_identity<T: Clone>(
    values: &[(RustSymbolIdentity, T)],
    identity: &RustSymbolIdentity,
) -> Option<T> {
    values
        .iter()
        .find(|(candidate, _)| candidate == identity)
        .map(|(_, value)| value.clone())
}

/// The crates every Rust 2018+ crate sees in its extern prelude without a
/// manifest dependency: the standard-library crates the compiler ships.
pub fn rust_sysroot_extern_prelude_name(name: &str) -> bool {
    matches!(name, "std" | "core" | "alloc" | "proc_macro" | "test")
}

impl<'a> RustOwnerProof<'a> {
    pub fn new_while(
        analyzer: &'a dyn RustFactSource,
        token: QueryToken<'a>,
        keep_going: &'a dyn Fn() -> bool,
        certified: bool,
    ) -> Result<Self, RustCargoRouteError> {
        Ok(Self::with_progress(
            analyzer,
            token,
            Some(keep_going),
            certified,
        ))
    }
    fn with_progress(
        analyzer: &'a dyn RustFactSource,
        token: QueryToken<'a>,
        keep_going: Option<&'a dyn Fn() -> bool>,
        certified: bool,
    ) -> Self {
        let files = if certified {
            RustPackageFileIndex::certified(analyzer, token, keep_going)
        } else {
            RustPackageFileIndex::new(analyzer, token, keep_going)
        };
        Self {
            analyzer,
            token,
            queries: RustUsageQueries::new(analyzer),
            observed: Cell::new(ObservedCompletion::default()),
            failed_routes: RefCell::new(HashMap::default()),
            dependencies: RefCell::new(Vec::new()),
            files,
            caches: Arc::clone(analyzer.walk_caches()),
            reads: analyzer.read_capability(),
            keep_going,
        }
    }
    fn observe(&self, completion: LeafCompletion) -> Vec<QueryReadIncomplete> {
        let (next, reasons) = self.observed.get().observe_leaf(completion);
        self.observed.set(next);
        reasons
    }

    fn observe_walk<T>(&self, walked: &Walked<T>) {
        self.observed.set(self.observed.get().observe_walk(walked));
    }

    fn route_read_with_leaf_status<T>(
        &self,
        read: impl FnOnce() -> Result<T, RustCargoRouteError>,
    ) -> Result<(T, bool), (RustCargoRouteError, Vec<QueryReadIncomplete>)> {
        let mut read = Some(read);
        let mut result = None;
        let completion = self.analyzer.capture_leaf_completion(&mut || {
            result = Some(read.take().expect("one route read")());
        });
        let result = result.expect("the completion capture ran its builder");
        let leaf_closed = matches!(completion, LeafCompletion::Closed);
        let mut reasons = self.observe(completion);
        match result {
            Ok(value) => Ok((value, leaf_closed)),
            Err(error) => {
                debug_assert!(
                    !reasons.is_empty(),
                    "a failed route read records its typed cause"
                );
                if reasons.is_empty() {
                    reasons.push(missing_route_failure_cause());
                    self.analyzer.replay_route_failure(&reasons);
                    self.observed.set(self.observed.get().observe_aborted());
                }
                Err((error, reasons))
            }
        }
    }

    fn route_read<T>(
        &self,
        read: impl FnOnce() -> Result<T, RustCargoRouteError>,
    ) -> Result<T, (RustCargoRouteError, Vec<QueryReadIncomplete>)> {
        self.route_read_with_leaf_status(read)
            .map(|(value, _)| value)
    }

    /// The request asked this walk to stop.
    ///
    /// Every loop that can visit an unbounded number of candidates polls this,
    /// and every cache write is gated on it. Fallible walks report `Cancelled`
    /// instead of publishing a truncated answer for the rest of the generation.
    pub fn cancelled(&self) -> bool {
        self.keep_going.is_some_and(|keep_going| !keep_going())
    }

    /// The routes of the units that hold `file`.
    ///
    /// Every successful question asks the analyzer. Its request memo answers a repeated
    /// question and replays the answer's reads into the consumer asking now,
    /// so a walk-cache fill that asks what another fill already asked still
    /// records the routes it depends on. A walker-local copy would give that
    /// second fill the answer without its reads, and a later request that hits
    /// the fill would not see the routes change.
    ///
    /// A route error leaves the answer empty and incomplete: the producer has
    /// recorded the structured failure on the query scope, which rejects the
    /// enclosing result, and a cancelled walk is stopped by its own polling.
    /// An unavailable question is not asked again. Its original typed causes
    /// are replayed into each later consumer, and the aborted observation
    /// keeps later values of this walker out of the shared caches.
    /// Cancellation is retried so each consumer observes its typed cause and
    /// a progress predicate that resumes can ask the producer again.
    pub fn file_routes(&self, file: &ProjectFile) -> RustFileRoutes {
        if let Some(reasons) = self.failed_routes.borrow().get(file) {
            self.analyzer.replay_route_failure(reasons);
            return RustFileRoutes::with_completeness(Vec::new(), false);
        }
        match self.route_read(|| self.analyzer.file_routes(file, self.keep_going)) {
            Ok(routes) => routes,
            Err((RustCargoRouteError::Unavailable, reasons)) => {
                self.failed_routes
                    .borrow_mut()
                    .insert(file.clone(), reasons);
                RustFileRoutes::with_completeness(Vec::new(), false)
            }
            Err((RustCargoRouteError::Cancelled, _)) => {
                RustFileRoutes::with_completeness(Vec::new(), false)
            }
        }
    }

    pub(crate) fn cached_walk<K, T, E>(
        &self,
        cache: impl FnOnce(&RustWalkCaches) -> &ReplayingWalkCache<K, T>,
        key: &K,
        compute: impl FnOnce() -> Result<WalkFill<K, T>, E>,
    ) -> Result<Walked<T>, E>
    where
        K: Eq + std::hash::Hash + Clone + Send + Sync + RetainedBytes + 'static,
        T: Send + Sync + 'static,
    {
        let result = cache(&self.caches).get_or_try_fill(
            &self.reads,
            key,
            &|completion| self.analyzer.walk_completion_is_current(completion),
            || {
                let capture = DependencyCapture::new(&self.dependencies);
                let mut compute = Some(compute);
                let mut result = None;
                let completion = self.analyzer.capture_walk_completion(&mut || {
                    result = Some(compute.take().expect("one walk build")());
                });
                let fill = result.expect("the completion capture ran its builder")?;
                let pending = capture.finish();
                let fill = match fill {
                    WalkFill::Group {
                        value, completions, ..
                    } if !pending.is_empty() => {
                        ReplayingMemoEntry::from_parts(
                            (),
                            internal_memo_partitions::recipe(completions.partitions()),
                        )
                        .replay(&self.reads.memo_attribution());
                        WalkFill::Provisional(value)
                    }
                    WalkFill::Settled(value) if !pending.is_empty() => WalkFill::Provisional(value),
                    other => other,
                };
                let completion = if self.observed.get().is_aborted() {
                    None
                } else {
                    completion
                };
                Ok((fill, completion))
            },
        )?;
        self.observe_walk(&result);
        Ok(result)
    }

    fn cached_walk_value<K, T>(
        &self,
        cache: impl FnOnce(&RustWalkCaches) -> &ReplayingWalkCache<K, T>,
        key: &K,
        compute: impl FnOnce() -> T,
    ) -> Walked<T>
    where
        K: Eq + std::hash::Hash + Clone + Send + Sync + RetainedBytes + 'static,
        T: Send + Sync + 'static,
    {
        self.cached_walk(cache, key, || {
            Ok::<_, std::convert::Infallible>(WalkFill::settled(compute()))
        })
        .unwrap_or_else(|never| match never {})
    }

    /// Membership in the analyzed-file set, from the package listing of the
    /// units that name `file`. A positive answer keeps its meaning. A negative
    /// from an incomplete answer is unknown and reads as a member: the callers
    /// use this to drop candidates, and dropping one on missing evidence would
    /// close a scope. A route error reads the same way; the source has recorded
    /// it on the query scope (which rejects the enclosing result) unless the
    /// request was cancelled, which the walk's own polling reports.
    pub fn is_analyzed(&self, file: &ProjectFile) -> bool {
        self.analyzed_candidate(file).value
    }

    fn analyzed_candidate(&self, file: &ProjectFile) -> RustRoutedAnswer<bool> {
        match source_membership_with_completion(self.analyzer, file) {
            SelectedSourceMembership::Selected(_) => self
                .route_read(|| self.files.contains(file))
                .map(|answer| RustRoutedAnswer {
                    value: answer.value || !answer.complete,
                    complete: answer.complete,
                })
                .unwrap_or_else(|_| RustRoutedAnswer::incomplete(true)),
            SelectedSourceMembership::Absent => RustRoutedAnswer::complete(false),
            SelectedSourceMembership::Unavailable => {
                self.observed.set(self.observed.get().observe_open());
                RustRoutedAnswer::incomplete(false)
            }
        }
    }

    /// The files that back the module named `package`.
    ///
    /// Two sources, matching the two maps `RustModuleFiles` built: the files
    /// whose path-derived package IS this module, and the files that declare a
    /// module of this fq name. The second lookup goes through the store's
    /// short-name index rather than `definitions(fq_name)`, because
    /// `definitions` keeps one declaration per fq name and two files can
    /// legitimately declare the same module path (see Surprises).
    pub fn files_in_module_package(&self, package: &str) -> Walked<Vec<ProjectFile>> {
        self.cached_walk(
            |c| &c.module_files,
            &package.to_string(),
            || {
                let mut files = self
                    .route_read(|| self.files.files_in_package(package))
                    .map(|answer| answer.value)
                    .unwrap_or_default();
                if let Some(short_name) = package.rsplit('.').next().filter(|name| !name.is_empty())
                {
                    files.extend(
                        self.module_declarations_named(short_name)
                            .get(package)
                            .into_iter()
                            .flatten()
                            .cloned(),
                    );
                }
                files.sort();
                files.dedup();
                Ok::<_, std::convert::Infallible>(WalkFill::settled(files))
            },
        )
        .unwrap_or_else(|never| match never {})
    }

    fn module_declarations_named(&self, short_name: &str) -> Walked<ModuleDeclarations> {
        self.cached_walk_value(
            |c| &c.module_declarations,
            &short_name.to_string(),
            || {
                self.caches
                    .module_declaration_lookups
                    .fetch_add(1, AtomicOrdering::Relaxed);
                let mut by_package: HashMap<String, Vec<ProjectFile>> = HashMap::default();
                for declaration in self.analyzer.lookup_candidates_by_identifier(short_name) {
                    if !declaration.is_module() || !self.is_analyzed(declaration.source()) {
                        continue;
                    }
                    by_package
                        .entry(declaration.fq_name())
                        .or_default()
                        .push(declaration.source().clone());
                }
                by_package
            },
        )
    }

    pub fn files_for_module(&self, module: &ModuleKey) -> Walked<Vec<ProjectFile>> {
        self.files_in_module_package(&module.package())
    }

    /// Possible declaring files, from the indexed parent module and the
    /// physical path. Check their source availability for coverage. A candidate
    /// does not witness any owner root.
    fn parent_candidates_of(&self, file: &ProjectFile) -> RustRoutedAnswer<Vec<ProjectFile>> {
        let identity = self.queries.path_identity_of(file);
        let module = self.queries.module_key_of(file, &identity.package);
        let mut candidates = path_parent_candidates(file);
        let mut complete = true;
        if let Some(parent) = module.parent() {
            let indexed = self.files_for_module(&parent);
            complete = indexed.is_closed();
            candidates.extend(indexed.iter().cloned());
        }
        candidates.retain(|candidate| candidate != file);
        candidates.sort();
        candidates.dedup();
        RustRoutedAnswer {
            value: candidates,
            complete,
        }
    }

    /// The crate roots that own `file`, through any chain of `mod name;` edges.
    pub fn owner_roots_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Walked<Vec<ProjectFile>>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.owner_roots,
            file,
            || {
                let admission = self.analyzed_candidate(file);
                let mut ownership_open = !admission.complete;
                let mut roots = Vec::new();
                if admission.value {
                    let routes = self.file_routes(file);
                    let (mut witnessed, complete) = routes.owner_roots(file);
                    ownership_open |= !complete;
                    let identity = self.queries.path_identity_of(file);
                    if complete && identity.package == identity.crate_root_package {
                        roots.push(file.clone());
                    }
                    let (detached, detached_complete) = routes.detached_owners();
                    ownership_open |= !detached_complete;
                    for (root, active) in detached {
                        let identity = self.queries.path_identity_of(root);
                        if *active && identity.package == identity.crate_root_package {
                            witnessed.push(root.clone());
                        } else {
                            ownership_open = true;
                        }
                    }
                    for root in witnessed {
                        if matches!(
                            source_membership_with_completion(self.analyzer, &root),
                            SelectedSourceMembership::Selected(_)
                        ) {
                            roots.push(root);
                        } else {
                            ownership_open = true;
                        }
                    }

                    let parents = self.parent_candidates_of(file);
                    ownership_open |= !parents.complete;
                    for parent in parents.value {
                        if self.cancelled() {
                            return Err(RustCargoRouteError::Cancelled);
                        }
                        ownership_open |= !self.analyzed_candidate(&parent).complete;
                    }
                }
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                roots.sort();
                roots.dedup();
                // A found root does not close ownership: another target that
                // owns this module may sit outside the selection.
                if ownership_open {
                    self.analyzer
                        .replay_route_failure(&[QueryReadIncomplete::SemanticEvidenceGap(
                        format!(
                            "Rust module ownership is incomplete in the selected sources for {:?}",
                            workspace_relative_slash_path(file.rel_path())
                        )
                        .into_boxed_str()
                        .into(),
                    )]);
                }
                Ok(WalkFill::settled(roots))
            },
        )
    }
}

impl<'a> std::ops::Deref for RustUsageWalks<'a> {
    type Target = RustOwnerProof<'a>;
    fn deref(&self) -> &Self::Target {
        &self.proof
    }
}

impl<'a> RustUsageWalks<'a> {
    pub fn new(
        analyzer: &'a dyn RustFactSource,
        token: QueryToken<'a>,
    ) -> Result<Self, RustCargoRouteError> {
        Self::with_progress(analyzer, token, None)
    }

    /// The request-scope proof this walker was built with (issue #2414 step 3).
    pub fn token(&self) -> QueryToken<'a> {
        self.token
    }

    /// The cancellable constructor. The walks themselves are the longer
    /// unbounded region, so the predicate is kept and polled by every loop
    /// below rather than being consumed here.
    pub fn new_while(
        analyzer: &'a dyn RustFactSource,
        token: QueryToken<'a>,
        keep_going: &'a dyn Fn() -> bool,
    ) -> Result<Self, RustCargoRouteError> {
        Self::with_progress(analyzer, token, Some(keep_going))
    }

    /// Macro identity used by a primitive proof requires strict Main topology.
    pub fn new_certified_while(
        analyzer: &'a dyn RustFactSource,
        token: QueryToken<'a>,
        keep_going: &'a dyn Fn() -> bool,
    ) -> Result<Self, RustCargoRouteError> {
        Ok(Self::from_proof(RustOwnerProof::with_progress(
            analyzer,
            token,
            Some(keep_going),
            true,
        )))
    }

    /// A walk starts from the publication currently visible to the caller.
    /// Missing canonical facts are an explicit route error; this constructor
    /// never performs an unbounded parser catch-up inline.
    fn with_progress(
        analyzer: &'a dyn RustFactSource,
        token: QueryToken<'a>,
        keep_going: Option<&'a dyn Fn() -> bool>,
    ) -> Result<Self, RustCargoRouteError> {
        Ok(Self::from_proof(RustOwnerProof::with_progress(
            analyzer, token, keep_going, false,
        )))
    }

    fn from_proof(proof: RustOwnerProof<'a>) -> Self {
        Self {
            proof,
            alias_walk: RefCell::new(CycleWalk::default()),
            binding_walk: RefCell::new(CycleWalk::default()),
            computations: Cell::new(0),
            target_binding_visits: Cell::new(0),
        }
    }

    fn note_provisional(&self, key: WalkDependency) {
        for capture in self.dependencies.borrow_mut().iter_mut() {
            capture.insert(key.clone());
        }
    }

    fn settle_dependencies(&self, keys: impl IntoIterator<Item = WalkDependency>) {
        let keys = keys.into_iter().collect::<HashSet<_>>();
        for capture in self.dependencies.borrow_mut().iter_mut() {
            capture.retain(|key| !keys.contains(key));
        }
    }

    pub fn package_files(&self) -> &RustPackageFileIndex<'a> {
        &self.files
    }

    /// Whether this demand has observed only closed route reads.
    pub fn has_closed_reads(&self) -> bool {
        self.observed.get().is_closed()
    }

    /// How many times a cycle-closing recursion body ran on this walker. The
    /// #1809 regression pin: on a cyclic module graph this used to grow
    /// exponentially in the number of modules.
    pub fn recursion_computations(&self) -> usize {
        self.computations.get()
    }

    /// Number of binding records considered by import target expansion.
    pub fn import_target_binding_visits(&self) -> usize {
        self.target_binding_visits.get()
    }

    pub fn queries(&self) -> &RustUsageQueries<'a> {
        &self.queries
    }

    /// Number of files whose persisted import rows this walk has decoded.
    /// Cyclic fixed-point rounds should reuse one query-scoped decode per file.
    pub fn import_binding_computations(&self) -> u64 {
        self.queries.import_binding_computations()
    }

    // ------------------------------------------------------------ routes
    // The Cargo route questions, asked per file. An answer that may omit units
    // is flagged `is_complete() == false` and the analyzer has already recorded
    // the route evidence gap on the query scope, so the enclosing result is
    // incomplete. These methods decide only what a walk does meanwhile: a
    // positive keeps its meaning, and a negative or universal claim drawn from
    // a partial answer does not close a scope or reject a candidate.

    /// Coverage is derived from the typed route products this walker observed.
    /// A hit observes its own completion before returning its value.
    pub fn routes_are_complete(&self) -> bool {
        self.observed.get().is_closed()
    }

    pub(crate) fn walk_caches(&self) -> &RustWalkCaches {
        &self.caches
    }

    fn capture_cycle(&self, build: &mut dyn FnMut()) -> CapturedCycleStep {
        let (completion, reads) = internal_memo_partitions::capture(&self.reads, || {
            self.analyzer.capture_walk_completion(build)
        });
        CapturedCycleStep {
            completion,
            reads: vec![Arc::new(reads)],
        }
    }

    fn forward_partitions(&self, parts: &[ReadPartition]) {
        ReplayingMemoEntry::from_parts(
            (),
            internal_memo_partitions::recipe(parts.iter().map(Arc::as_ref)),
        )
        .replay(&self.reads.memo_attribution());
    }

    /// The Cargo target roots that hold `file`. A positive list; a partial
    /// answer may omit roots.
    pub fn target_roots_of(&self, file: &ProjectFile) -> Vec<ProjectFile> {
        self.file_routes(file).target_roots(file)
    }

    /// Whether `file` is itself a Cargo target root. A partial answer that
    /// does not show it is "unknown", which reads as a root: the narrower
    /// reading would shrink a visibility domain on missing evidence.
    pub fn file_may_be_target_root(&self, file: &ProjectFile) -> bool {
        let routes = self.file_routes(file);
        routes.target_roots(file).contains(file) || !routes.is_complete()
    }

    /// Whether `file` uses Rust 2015 paths. "Every target is 2015" is a
    /// universal claim, so a partial answer reads as 2015: the narrower
    /// reading would stop a leading `::` from resolving crate-locally.
    pub fn uses_rust_2015_edition(&self, file: &ProjectFile) -> bool {
        let routes = self.file_routes(file);
        routes.uses_rust_2015_edition(file) || !routes.is_complete()
    }

    /// Whether `file`'s Cargo route answer is complete, `file` belongs to at
    /// least one Cargo target, and every target holding `file` uses Rust 2018
    /// or later. Detached, incomplete, mixed-edition, or 2015 files return
    /// `false` so callers fail closed to the general path resolver.
    pub fn file_is_provably_2018_plus_edition(&self, file: &ProjectFile) -> bool {
        self.file_routes(file)
            .file_is_provably_2018_plus_edition(file)
    }

    /// The target relation of two files. `Disjoint` needs both answers
    /// complete.
    pub fn target_relation(
        &self,
        left: &ProjectFile,
        right: &ProjectFile,
    ) -> RustCargoTargetRelation {
        self.file_routes(left)
            .target_relation(left, &self.file_routes(right), right)
    }

    /// Whether two files share a Cargo target, for a gate that admits a
    /// candidate. A partial answer admits: rejecting on it would drop the
    /// candidate whose unit was omitted.
    pub fn files_may_share_target(&self, left: &ProjectFile, right: &ProjectFile) -> bool {
        let (left_routes, right_routes) = (self.file_routes(left), self.file_routes(right));
        left_routes.target_relation(left, &right_routes, right) == RustCargoTargetRelation::Shared
            || !left_routes.is_complete()
            || !right_routes.is_complete()
    }

    /// Whether `file` can name something in `target_file`'s target roots, for
    /// a gate that admits a candidate: only a complete negative rejects.
    pub fn file_may_reference_target_of(
        &self,
        file: &ProjectFile,
        target_file: &ProjectFile,
    ) -> bool {
        self.file_routes(file).file_can_reference_target_of(
            file,
            &self.file_routes(target_file),
            target_file,
        ) != Some(false)
    }

    /// The files that can name something in the target roots of `file`, with
    /// completeness of the returned domain. An incomplete answer may omit
    /// files and records its typed cause on the query scope.
    pub fn files_that_can_reference_target_of(
        &self,
        file: &ProjectFile,
    ) -> RustRoutedAnswer<Vec<ProjectFile>> {
        match self.route_read_with_leaf_status(|| {
            self.analyzer
                .files_that_can_reference_target_of(file, self.keep_going)
        }) {
            Ok((answer, leaf_closed)) => {
                if !answer.complete && leaf_closed {
                    let fallback = vec![QueryReadIncomplete::SemanticEvidenceGap(
                        format!(
                            "Rust route reachability is incomplete for {:?}",
                            workspace_relative_slash_path(file.rel_path())
                        )
                        .into_boxed_str()
                        .into(),
                    )];
                    self.analyzer.replay_route_failure(&fallback);
                    self.observed.set(self.observed.get().observe_aborted());
                }
                answer
            }
            Err(_) => RustRoutedAnswer::incomplete(Vec::new()),
        }
    }

    /// Whether one of the file's units declares a dependency under this name
    /// that its targets can use. `None` is unknown: a negative needs a
    /// complete answer.
    pub fn has_available_declared_dependency(
        &self,
        file: &ProjectFile,
        route_name: &str,
    ) -> Option<bool> {
        self.file_routes(file)
            .has_available_declared_dependency(file, route_name)
    }

    /// The `mod` declarations written in `file`. The flag is false when a unit
    /// may be missing, and a caller must then keep its scope open.
    pub fn module_declarations_declared_in(
        &self,
        file: &ProjectFile,
    ) -> (Vec<RustCargoModuleDeclaration>, bool) {
        let declarations = self.file_routes(file).module_declarations_declared_in(file);
        (declarations.declarations, declarations.complete)
    }

    /// The `mod` declarations that name `file` as their target.
    pub fn module_declarations_targeting(
        &self,
        file: &ProjectFile,
    ) -> (Vec<RustCargoModuleDeclaration>, bool) {
        let declarations = self.file_routes(file).module_declarations_targeting(file);
        (declarations.declarations, declarations.complete)
    }

    /// The crate-name question for a file that no unit's target holds: the
    /// library roots under a normalized name.
    fn unscoped_libraries(&self, normalized: &str) -> RustUnscopedLibraries {
        self.route_read(|| {
            self.analyzer
                .unscoped_libraries(normalized, self.keep_going)
        })
        .unwrap_or_else(|_| RustUnscopedLibraries::incomplete(Vec::new()))
    }

    fn resolve_crate_root_file(&self, file: &ProjectFile, specifier: &str) -> Option<ProjectFile> {
        self.file_routes(file)
            .resolve_crate_root_file_or_unscoped(file, specifier, &|name| {
                self.unscoped_libraries(name)
            })
    }

    fn resolve_module_package(&self, file: &ProjectFile, specifier: &str) -> Option<String> {
        self.file_routes(file)
            .resolve_module_package_or_unscoped(file, specifier, &|name| {
                self.unscoped_libraries(name)
            })
    }

    fn resolve_crate_root_file_segments_with_kind(
        &self,
        file: &ProjectFile,
        segments: &[String],
    ) -> Option<(ProjectFile, RustCargoRouteKind)> {
        self.file_routes(file)
            .resolve_crate_root_file_segments_with_kind_or_unscoped(file, segments, &|name| {
                self.unscoped_libraries(name)
            })
    }

    fn resolve_module_package_segments_with_kind(
        &self,
        file: &ProjectFile,
        segments: &[String],
    ) -> Option<(String, RustCargoRouteKind)> {
        self.file_routes(file)
            .resolve_module_package_segments_with_kind_or_unscoped(file, segments, &|name| {
                self.unscoped_libraries(name)
            })
    }

    // ---------------------------------------------------------------- layer 1
    // Module-file resolution. `RustModuleFiles::by_package` was the analyzed
    // file listing bucketed by package name, which `RustPackageFileIndex`
    // already is, and `inline_by_name` was every module declaration keyed by
    // fq name, which is an indexed `code_units` lookup. Neither needs a new
    // index; both need the analyzed-set filter, because the store can offer a
    // declaration from a path that is no longer analyzed.

    /// An empty open package is unknown, never authoritative absence.
    fn module_package_is_provably_empty(&self, package: &str) -> bool {
        let files = self.files_in_module_package(package);
        files.is_closed() && files.is_empty()
    }

    fn module_candidate_files(
        &self,
        resolved_module: &str,
        probed_files: &[ProjectFile],
    ) -> Vec<ProjectFile> {
        let mut files = self
            .files_in_module_package(resolved_module)
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        files.extend(probed_files.iter().cloned());
        files.sort();
        files.dedup();
        files
    }

    /// `rust_module_files_from_path`, memoized.
    pub fn probed_module_files_from_path(
        &self,
        file: &ProjectFile,
        module_specifier: &str,
    ) -> Walked<Vec<ProjectFile>> {
        self.probed_module_files_for_relative_path(
            file,
            rust_relative_module_path(self.analyzer.crate_naming_caches(), file, module_specifier),
        )
    }

    /// `rust_module_files_from_segments`, memoized.
    pub fn probed_module_files_from_segments(
        &self,
        file: &ProjectFile,
        segments: &[String],
    ) -> Walked<Vec<ProjectFile>> {
        self.probed_module_files_for_relative_path(
            file,
            rust_relative_module_segments(self.analyzer.crate_naming_caches(), file, segments),
        )
    }

    fn probed_module_files_for_relative_path(
        &self,
        file: &ProjectFile,
        relative_module: Option<PathBuf>,
    ) -> Walked<Vec<ProjectFile>> {
        match relative_module {
            Some(relative_module) => self.probe_module_files(file, relative_module),
            None => Walked::request_only(Vec::new()),
        }
    }

    /// The four-candidate filesystem probe for one module path.
    ///
    /// Every import specifier in every file asks for one of these, and the
    /// answers repeat heavily: a crate's modules are named by many of its
    /// files. Uncached this is four `ProjectFile` constructions and four
    /// `exists()` syscalls per ask. The empty answer is memoized too -- most
    /// probes find nothing, so that is the case worth keeping.
    fn probe_module_files(
        &self,
        file: &ProjectFile,
        relative_module: PathBuf,
    ) -> Walked<Vec<ProjectFile>> {
        self.cached_walk_value(
            |c| &c.module_probes,
            &relative_module,
            || {
                let files = rust_module_files_at(file, &relative_module, |candidate| {
                    self.analyzer.workspace_file_exists(candidate)
                });
                self.caches
                    .module_probe_computations
                    .fetch_add(1, AtomicOrdering::Relaxed);
                files
            },
        )
    }

    /// `RustModuleFiles::resolve`, verbatim over the lazy lookups.
    ///
    /// Deliberately not `RustAnalyzer::resolve_module_files`: that look-alike
    /// additionally drops external module declarations and disambiguates rooted
    /// collisions by Cargo target relation, so substituting it changes answers.
    pub fn resolve(
        &self,
        importing_file: &ProjectFile,
        module_specifier: &str,
    ) -> Vec<ProjectFile> {
        if let Some(root_file) = self.resolve_crate_root_file(importing_file, module_specifier) {
            return if self.is_analyzed(&root_file) {
                vec![root_file]
            } else {
                Vec::new()
            };
        }
        let identity = self.queries.path_identity_of(importing_file);
        let package = &identity.package;
        let crate_package = &identity.crate_root_package;
        let Some(resolved_module) = self
            .resolve_module_package(importing_file, module_specifier)
            .or_else(|| {
                resolve_rust_module_path_with_crate(package, crate_package, module_specifier)
            })
        else {
            return self
                .probed_module_files_from_path(importing_file, module_specifier)
                .iter()
                .cloned()
                .collect();
        };

        let probed_files = self.probed_module_files_from_path(importing_file, module_specifier);
        self.module_candidate_files(&resolved_module, &probed_files)
    }

    /// `RustModuleFiles::resolve_segments`: module resolution with no alias
    /// knowledge, the fallback the alias-aware form drops to.
    fn resolve_segments_plain(
        &self,
        importing_file: &ProjectFile,
        importing_module: &str,
        segments: &[String],
    ) -> Result<Vec<RustResolvedModuleRoute>, RustCargoRouteError> {
        if let Some((root_file, kind)) =
            self.resolve_crate_root_file_segments_with_kind(importing_file, segments)
        {
            let Some((package, _)) =
                self.resolve_module_package_segments_with_kind(importing_file, segments)
            else {
                return Ok(Vec::new());
            };
            if !self.is_analyzed(&root_file) {
                return Ok(Vec::new());
            }
            return Ok(vec![RustResolvedModuleRoute {
                target_module: self.queries.module_key_of(&root_file, &package),
                target_file: root_file,
                provenance: RustRouteProvenance::from(kind),
            }]);
        }
        let crate_package = &self
            .queries
            .path_identity_of(importing_file)
            .crate_root_package;
        if let Some((resolved_module, kind)) =
            self.resolve_module_package_segments_with_kind(importing_file, segments)
        {
            let provenance = RustRouteProvenance::from(kind);
            return Ok(self
                .files_in_module_package(&resolved_module)
                .iter()
                .map(|file| RustResolvedModuleRoute {
                    target_module: self.queries.module_key_of(file, &resolved_module),
                    target_file: file.clone(),
                    provenance,
                })
                .collect());
        }

        let rooted_path = matches!(
            segments.first().map(String::as_str),
            Some("crate" | "self" | "super")
        );
        // The module spellings to try. A relative spelling that names no file
        // yields to the crate-package spelling only when the listing proves it
        // names none; an incomplete listing keeps both.
        let resolved_modules = if rooted_path {
            let Some(resolved) =
                resolve_rust_module_segments_with_crate(importing_module, crate_package, segments)
            else {
                return Ok(Vec::new());
            };
            vec![resolved]
        } else {
            let relative = self
                .queries
                .module_key_of(importing_file, importing_module)
                .with_suffix(segments);
            let relative_package = relative.package();
            if !self.files_in_module_package(&relative_package).is_empty() {
                vec![relative_package]
            } else {
                let crate_spelling = resolve_rust_module_segments_with_crate(
                    importing_module,
                    crate_package,
                    segments,
                );
                match crate_spelling {
                    Some(spelling) if self.module_package_is_provably_empty(&relative_package) => {
                        vec![spelling]
                    }
                    Some(spelling) if spelling != relative_package => {
                        vec![relative_package, spelling]
                    }
                    _ => vec![relative_package],
                }
            }
        };

        let mut routes = Vec::new();
        let probed_files = self.probed_module_files_from_segments(importing_file, segments);
        for resolved_module in &resolved_modules {
            let files = self.module_candidate_files(resolved_module, &probed_files);
            routes.extend(files.into_iter().map(|file| RustResolvedModuleRoute {
                target_module: self.queries.module_key_of(&file, resolved_module),
                target_file: file,
                provenance: RustRouteProvenance::Local,
            }));
            // Second candidate for a target root file: the same name spelled
            // under the kind root, where the modules shared with sibling
            // targets live. Appended, so the target's own route still comes
            // first.
            if let Some(alternative) = self.kind_root_alternative(importing_file, resolved_module) {
                for file in self.files_in_module_package(&alternative).iter() {
                    if routes.iter().all(|route| route.target_file != *file) {
                        routes.push(RustResolvedModuleRoute {
                            target_module: self.queries.module_key_of(file, &alternative),
                            target_file: file.clone(),
                            provenance: RustRouteProvenance::Local,
                        });
                    }
                }
            }
        }
        let mut retained = Vec::with_capacity(routes.len());
        for route in routes {
            let keep = if rooted_path {
                self.files_may_share_target(importing_file, &route.target_file)
                    || self.owners_intersect(importing_file, &route.target_file)?
            } else {
                self.target_relation(importing_file, &route.target_file)
                    != RustCargoTargetRelation::Disjoint
            };
            if keep {
                retained.push(route);
            }
        }
        Ok(retained)
    }

    /// Re-spell `package` -- a name resolved against `importing_file`'s own
    /// `crate::` root -- under the kind root shared with its sibling targets,
    /// when that names files and the own-root spelling did not.
    ///
    /// This is the second half of the target-root chain: `crate::common::x` and
    /// `common::x` in `benches/b.rs` first mean this bench's own `common`, and
    /// only then the `benches/common/mod.rs` every bench shares.
    fn kind_root_alternative(&self, importing_file: &ProjectFile, package: &str) -> Option<String> {
        let alternative = rust_target_kind_root_alternative_with(
            self.analyzer.crate_naming_caches(),
            importing_file,
            package,
        )?;
        (!self.files_in_module_package(&alternative).is_empty()).then_some(alternative)
    }

    // ---------------------------------------------------------------- layer 2
    // Alias routes. The v1 build was a fixed point over every import in the
    // workspace; the lazy form asks one question -- "what does the module named
    // K route to" -- and recurses only into the imports that could answer it.

    /// Every route registered under the module alias `alias`.
    ///
    /// An alias key is `owner module + local name`, so the files that can
    /// contribute are the files backing `owner module`, and the contributing
    /// bindings are that module's own module-scope `use` items: a named import
    /// binding `local name`, or a glob that republishes an alias of that name
    /// from the module it imports.
    pub fn alias_routes_at(
        &self,
        alias: &ModuleKey,
    ) -> Result<Walked<Vec<RustModuleAliasRoute>>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.alias_routes,
            alias,
            || match resolve_with_cycles_captured(
                &self.alias_walk,
                alias,
                &|| self.cancelled(),
                &|_| Ok(Vec::new()),
                &|key| self.compute_alias_routes(key),
                &|build| self.capture_cycle(build),
                &|parts| self.forward_partitions(parts),
            )? {
                CycleAnswer::Provisional(routes) => {
                    self.note_provisional(WalkDependency::Alias(alias.clone()));
                    if self.cancelled() {
                        Err(RustCargoRouteError::Cancelled)
                    } else {
                        Ok(WalkFill::Provisional(routes.as_ref().clone()))
                    }
                }
                CycleAnswer::Settled {
                    value,
                    settled,
                    completions,
                } => {
                    if self.cancelled() {
                        ReplayingMemoEntry::from_parts(
                            (),
                            internal_memo_partitions::recipe(completions.partitions()),
                        )
                        .replay(&self.reads.memo_attribution());
                        return Err(RustCargoRouteError::Cancelled);
                    }
                    self.settle_dependencies(
                        settled
                            .iter()
                            .map(|(key, _)| WalkDependency::Alias(key.clone())),
                    );
                    Ok(WalkFill::Group {
                        completions,
                        value: value.as_ref().clone(),
                        also: settled
                            .into_iter()
                            .filter(|(key, _)| key != alias)
                            .map(|(key, routes)| (key, routes.as_ref().clone()))
                            .collect(),
                    })
                }
            },
        )
    }

    fn compute_alias_routes(
        &self,
        alias: &ModuleKey,
    ) -> Result<Vec<RustModuleAliasRoute>, RustCargoRouteError> {
        self.computations.set(self.computations.get() + 1);
        let (Some(owner), Some(name)) = (alias.parent(), alias.components.last().cloned()) else {
            return Ok(Vec::new());
        };
        let owner_package = owner.package();
        let mut routes: Vec<RustModuleAliasRoute> = Vec::new();
        for file in self.files_for_module(&owner).iter() {
            if self.cancelled() {
                break;
            }
            // Two files can share a package name across crates; only the file
            // whose own crate root matches declares this alias key.
            if self.queries.module_key_of(file, &owner_package) != owner {
                continue;
            }
            for binding in self.queries.import_bindings_of(file)?.iter() {
                if !matches!(binding.extent, RustImportExtent::Module { .. })
                    || binding.owner_module != owner_package
                {
                    continue;
                }
                let path_identity = self.queries.path_identity_of(file);
                let Some(domain) = direct_import_scope_for_module_with_identity(
                    &owner_package,
                    binding.visibility.clone(),
                    self.file_may_be_target_root(file),
                    &path_identity,
                ) else {
                    continue;
                };
                if binding.local_name.is_glob() {
                    for imported in self.resolve_segments(file, &owner_package, &binding.path)? {
                        let inherited = self.alias_routes_at(
                            &imported
                                .target_module
                                .with_suffix(std::slice::from_ref(&name)),
                        )?;
                        for route in inherited
                            .iter()
                            .filter(|route| route.domain.contains_module(&imported.target_module))
                        {
                            let Some(effective) = route.domain.intersect(&domain) else {
                                continue;
                            };
                            push_unique(
                                &mut routes,
                                RustModuleAliasRoute {
                                    target_file: route.target_file.clone(),
                                    target_module: route.target_module.clone(),
                                    domain: effective,
                                    provenance: route.provenance,
                                },
                            );
                        }
                    }
                    continue;
                }
                if !binding
                    .local_name
                    .named()
                    .is_some_and(|local| crate::imports::rust_binding_name_matches(local, &name))
                {
                    continue;
                }
                for resolved in self.resolve_segments(file, &owner_package, &binding.path)? {
                    push_unique(
                        &mut routes,
                        RustModuleAliasRoute {
                            target_file: resolved.target_file,
                            target_module: resolved.target_module,
                            domain: domain.clone(),
                            provenance: resolved.provenance,
                        },
                    );
                }
            }
        }
        Ok(routes)
    }

    /// Whether `first` belongs to `file`'s Rust 2018+ extern prelude: a
    /// standard-library extern crate, a declared available Cargo dependency, or
    /// a crate root reachable from `file` (which already scopes a package's own
    /// library name to non-library targets).
    pub fn is_in_extern_prelude(&self, file: &ProjectFile, first: &str) -> bool {
        rust_sysroot_extern_prelude_name(first)
            || self.has_available_declared_dependency(file, first) == Some(true)
            || self.resolve_crate_root_file(file, first).is_some()
    }

    /// Whether any crate root owning `file` declares `extern crate X as <first>;`
    /// (binding `<first>` at crate root to a different crate or `self`), or
    /// whether crate-root bindings cannot be read (failing closed to `true`).
    pub fn crate_root_has_extern_crate_alias_for(
        &self,
        file: &ProjectFile,
        first: &str,
    ) -> Result<bool, RustCargoRouteError> {
        let roots = self.file_routes(file).target_roots(file);
        if roots.is_empty() {
            return Ok(true);
        }
        for root in &roots {
            if !self.is_analyzed(root) || self.queries.facts_of(root)?.is_none() {
                return Ok(true);
            }
            let root_package = &self.queries.path_identity_of(root).package;
            let root_module = self.queries.module_key_of(root, root_package);
            let bindings = self.queries.import_bindings_of(root)?;
            let shadowed = bindings.iter().any(|binding| {
                binding.is_extern_crate
                    && !binding.extent.is_local_only()
                    && binding.importer_module == root_module
                    && binding.local_name.named().is_some_and(|local| {
                        crate::imports::rust_binding_name_matches(local, first)
                    })
                    && !matches!(
                        binding.path.as_slice(),
                        [original] if crate::imports::rust_binding_name_matches(original, first)
                    )
            });
            if shadowed {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `RustModuleAliasRoutes::resolve_segments`: alias-aware module resolution.
    ///
    /// The longest alias prefix wins, and it is chosen WITHOUT domain
    /// filtering, exactly as v1 chose it. Filtering first would let a private
    /// alias at a shorter prefix shadow the public one the source really means.
    /// If every route at the winning length is filtered out, the answer falls
    /// through to plain module resolution rather than to a shorter alias.
    pub fn resolve_segments(
        &self,
        importing_file: &ProjectFile,
        importing_module: &str,
        segments: &[String],
    ) -> Result<Vec<RustResolvedModuleRoute>, RustCargoRouteError> {
        self.walk_caches()
            .route_resolutions
            .fetch_add(1, AtomicOrdering::Relaxed);
        // Resolve bare paths against the physical module graph first. A child
        // module with the same name as an ancestor alias owns that path in
        // Rust's module namespace, so the ancestor walk below must not reach
        // past it. Cargo paths keep their routed provenance.
        if let Some(first) = segments
            .first()
            .map(String::as_str)
            .filter(|first| !matches!(*first, "crate" | "self" | "super"))
        {
            let direct = self.resolve_segments_plain(importing_file, importing_module, segments)?;
            if !direct.is_empty() {
                return Ok(direct);
            }
            // In Rust 2018+, bare paths starting with an extern prelude crate
            // resolve directly to the extern prelude unless shadowed in the
            // importing module or by a crate-root `extern crate X as <first>`
            // alias. Skip the ancestor `owner_candidates` loop so external
            // paths stay O(1) per `(module, crate)` instead of synthesizing
            // `ancestor::extern_crate::...` alias keys (#14196).
            if self.file_is_provably_2018_plus_edition(importing_file)
                && self.is_in_extern_prelude(importing_file, first)
                && !self.crate_root_has_extern_crate_alias_for(importing_file, first)?
            {
                let importing_key = self.queries.module_key_of(importing_file, importing_module);
                let local_child = importing_key.with_suffix(std::slice::from_ref(&segments[0]));
                if self.module_package_is_provably_empty(&local_child.package())
                    && self.alias_routes_at(&local_child)?.is_empty()
                {
                    return self.resolve_external_facade_segments(importing_file, segments);
                }
            }
        }
        let crate_package = &self
            .queries
            .path_identity_of(importing_file)
            .crate_root_package;
        let owner_relative = if segments.is_empty() {
            Some(importing_module.to_string())
        } else if matches!(
            segments.first().map(String::as_str),
            Some("crate" | "self" | "super")
        ) {
            resolve_rust_module_segments_with_crate(importing_module, crate_package, segments)
        } else {
            None
        };
        let importing_key = self.queries.module_key_of(importing_file, importing_module);
        // A module alias is visible in its declaring module and in every child
        // module, so a relative path is tried against the current module first
        // and then against each lexical ancestor. Without the ancestor walk an
        // `extern crate dep as alias;` at a crate root is invisible to any
        // nested module, which is where test modules write it. A rooted path
        // (`crate::`, `self::`, `super::`) names exactly one owner and takes no
        // ancestors.
        let owner_candidates = match owner_relative {
            Some(owner_relative) => {
                vec![self.queries.module_key_of(importing_file, &owner_relative)]
            }
            None => (0..=importing_key.components.len())
                .rev()
                .map(|length| ModuleKey {
                    crate_root: importing_key.crate_root.clone(),
                    components: importing_key.components[..length]
                        .iter()
                        .cloned()
                        .chain(segments.iter().cloned())
                        .collect(),
                })
                .collect(),
        };
        for candidate in owner_candidates {
            let mut longest = None;
            for length in (1..=candidate.components.len()).rev() {
                let prefix = ModuleKey {
                    crate_root: candidate.crate_root.clone(),
                    components: candidate.components[..length].to_vec(),
                };
                let routes = self.alias_routes_at(&prefix)?;
                if !routes.is_empty() {
                    longest = Some((length, routes));
                    break;
                }
            }
            if let Some((length, alias_routes)) = longest {
                let suffix = &candidate.components[length..];
                let mut resolved = Vec::new();
                for route in alias_routes
                    .iter()
                    .filter(|route| route.domain.contains_module(&importing_key))
                {
                    let target_module = route.target_module.with_suffix(suffix);
                    let mut target_files: Vec<_> = self
                        .files_for_module(&target_module)
                        .iter()
                        .cloned()
                        .collect();
                    if suffix.is_empty() && !target_files.contains(&route.target_file) {
                        target_files.push(route.target_file.clone());
                    }
                    resolved.extend(
                        target_files
                            .into_iter()
                            .map(|file| RustResolvedModuleRoute {
                                target_file: file,
                                target_module: target_module.clone(),
                                provenance: route.provenance,
                            }),
                    );
                }
                sort_routes(&mut resolved);
                resolved.dedup();
                if !resolved.is_empty() {
                    return Ok(resolved);
                }
            }
        }

        // A dependency crate can expose a module only through facade
        // re-exports, for example `pub use backend::*;` followed by
        // `pub use modules::*;`. The ordinary module resolver intentionally
        // works on physical module packages, so it cannot turn
        // `dependency::ops::conv` into the physical facade target package.
        // Follow the structured export index when Cargo identifies the root;
        // an external registry crate without an analyzed root remains absent.
        let facade_routes = self.resolve_external_facade_segments(importing_file, segments)?;
        if !facade_routes.is_empty() {
            return Ok(facade_routes);
        }

        Ok(self
            .resolve_segments_plain(importing_file, importing_module, segments)?
            .into_iter()
            .filter(|route| self.is_analyzed(&route.target_file))
            .collect())
    }

    /// Resolve a dependency-rooted module path through the dependency's
    /// structured `pub use` export chain. Walking one segment at a time keeps
    /// the physical file and module identity needed by import edges.
    fn resolve_external_facade_segments(
        &self,
        importing_file: &ProjectFile,
        segments: &[String],
    ) -> Result<Vec<RustResolvedModuleRoute>, RustCargoRouteError> {
        let Some((root, _nested)) = rust_external_module_segments(segments) else {
            return Ok(Vec::new());
        };
        let Some(root_file) = self.resolve_crate_root_file(importing_file, root) else {
            return Ok(Vec::new());
        };
        if !self.is_analyzed(&root_file) {
            return Ok(Vec::new());
        }

        let mut module_files = vec![root_file];
        let mut module_routes = Vec::new();
        for segment in segments[1..].iter().filter(|segment| !segment.is_empty()) {
            let exports = self
                .export_targets_from_files(self.analyzer, &module_files, segment)?
                .ok_or(RustCargoRouteError::Cancelled)?;
            let mut next_files = Vec::new();
            let mut next_routes = Vec::new();
            for (target_file, target_name) in exports {
                let path_identity = self.queries.path_identity_of(&target_file);
                let package = &path_identity.package;
                let target_module = self
                    .queries
                    .module_key_of(&target_file, package)
                    .with_suffix(std::slice::from_ref(&target_name));
                let files = self.files_for_module(&target_module);
                if files.is_empty() {
                    continue;
                }
                next_files.extend(files.iter().cloned());
                next_routes.extend(files.iter().cloned().map(|file| RustResolvedModuleRoute {
                    target_file: file,
                    target_module: target_module.clone(),
                    provenance: RustRouteProvenance::Dependency,
                }));
            }
            next_files.sort();
            next_files.dedup();
            next_routes.sort_by(|left, right| {
                left.target_file.cmp(&right.target_file).then_with(|| {
                    left.target_module
                        .package()
                        .cmp(&right.target_module.package())
                })
            });
            next_routes.dedup();
            if next_files.is_empty() {
                return Ok(Vec::new());
            }
            module_files = next_files;
            module_routes = next_routes;
        }
        Ok(module_routes)
    }

    // ---------------------------------------------------------------- layer 0
    // Physical roots and crate roots: per-file predicates, no walk at all.

    pub fn physical_root_of(&self, file: &ProjectFile) -> Option<ModuleKey> {
        self.is_analyzed(file).then(|| {
            self.queries
                .module_key_of(file, &self.queries.path_identity_of(file).package)
        })
    }

    pub fn is_actual_crate_root(&self, file: &ProjectFile) -> bool {
        if !self.is_analyzed(file) {
            return false;
        }
        let identity = self.queries.path_identity_of(file);
        identity.package == identity.crate_root_package || self.file_may_be_target_root(file)
    }

    // -------------------------------------------------------------- layer 1b

    /// The transitive Cargo dependency closure of target root `root`, including
    /// `root`, under the dependency classes each target kind may use. Empty is
    /// unknown: one step of the walk had a partial or unrouted answer.
    fn dependency_closure_of_root(
        &self,
        root: &ProjectFile,
    ) -> Result<Walked<Vec<ProjectFile>>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.dependency_closures,
            root,
            || {
                let mut closure = HashSet::default();
                let mut pending = vec![root.clone()];
                while let Some(current) = pending.pop() {
                    if self.cancelled() {
                        return Err(RustCargoRouteError::Cancelled);
                    }
                    if !closure.insert(current.clone()) {
                        continue;
                    }
                    let Some(visible) = self.file_routes(&current).roots_visible_from(&current)
                    else {
                        return Ok(WalkFill::settled(Vec::new()));
                    };
                    pending.extend(visible.into_iter().filter(|root| !closure.contains(root)));
                }
                let mut closure = closure.into_iter().collect::<Vec<_>>();
                closure.sort();
                Ok(WalkFill::settled(closure))
            },
        )
    }

    /// Whether any crate in `root`'s transitive Cargo dependency closure
    /// contains a non-literal, qualified, or macro-nested `include!`, or
    /// could not be proven free of one. Uses existing persisted macro-input,
    /// literal-include, and identifier-occurrence facts without adding new
    /// persisted fact rows.
    fn closure_has_dynamic_include(
        &self,
        root: &ProjectFile,
    ) -> Result<Walked<bool>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.closure_dynamic_includes,
            root,
            || {
                let closure = self.dependency_closure_of_root(root)?;
                if !closure.is_closed() || closure.is_empty() {
                    return Ok(WalkFill::settled(true));
                }
                let snapshot = self.analyzer.live_blobs();
                let mut include_candidates: HashMap<ProjectFile, u32> = HashMap::default();
                for (oid, mask) in self.analyzer.rust_identifier_occurrence_blobs("include")? {
                    if self.cancelled() {
                        return Err(RustCargoRouteError::Cancelled);
                    }
                    if mask & (RUST_OCCURRENCE_CODE | RUST_OCCURRENCE_MACRO) == 0 {
                        continue;
                    }
                    for file in snapshot.paths_for_oid(oid) {
                        *include_candidates.entry(file).or_default() |= mask;
                    }
                }
                if include_candidates.is_empty() {
                    return Ok(WalkFill::settled(false));
                }
                let mut by_file_name: HashMap<String, Vec<ProjectFile>> = HashMap::default();
                for file in include_candidates.keys() {
                    if let Some(name) = file.rel_path().file_name().and_then(|n| n.to_str()) {
                        by_file_name
                            .entry(name.to_owned())
                            .or_default()
                            .push(file.clone());
                    }
                }
                let mut pending = Vec::new();
                let mut visited = HashSet::default();
                for crate_root in closure.iter() {
                    if self.cancelled() {
                        return Err(RustCargoRouteError::Cancelled);
                    }
                    let Some(crate_files) = self
                        .file_routes(crate_root)
                        .files_in_target_root(crate_root)
                    else {
                        return Ok(WalkFill::settled(true));
                    };
                    for file in crate_files {
                        if include_candidates.contains_key(&file) && visited.insert(file.clone()) {
                            pending.push(file);
                        }
                    }
                }
                while let Some(file) = pending.pop() {
                    if self.cancelled() {
                        return Err(RustCargoRouteError::Cancelled);
                    }
                    let mask = include_candidates[&file];
                    let (unmodeled, literal_names) =
                        self.file_has_unmodeled_include(&file, mask)?;
                    if unmodeled {
                        return Ok(WalkFill::settled(true));
                    }
                    for name in literal_names {
                        if let Some(targets) = by_file_name.get(&name) {
                            for target in targets {
                                if visited.insert(target.clone()) {
                                    pending.push(target.clone());
                                }
                            }
                        }
                    }
                }
                Ok(WalkFill::settled(false))
            },
        )
    }

    fn file_has_unmodeled_include(
        &self,
        file: &ProjectFile,
        mask: u32,
    ) -> Result<(bool, Vec<String>), RustCargoRouteError> {
        // Any `include` token inside a macro token tree (including `cfg_if!`,
        // `macro_rules!` bodies, or metavariable forwarding like `load!(include)`)
        // cannot be proven free of a dynamic `include!`.
        if mask & RUST_OCCURRENCE_MACRO != 0 {
            return Ok((true, Vec::new()));
        }
        let Some(usage) = self.queries().facts_of(file)? else {
            return Ok((true, Vec::new()));
        };
        // Rebinding `include` under another local name (e.g. `use core::include as load`)
        // lets this file or another file in the closure invoke it under that alias.
        if usage.import_targets.iter().any(|import| {
            import.imported_name.as_deref() == Some("include")
                && import
                    .bound_name
                    .as_deref()
                    .is_some_and(|bound| bound != "include")
        }) {
            return Ok((true, Vec::new()));
        }
        let hierarchy = self
            .analyzer
            .canonical_rust_hierarchy_source_facts(file, &|| !self.cancelled())?;
        let literal_include_ids: HashSet<_> = usage
            .include_edges
            .iter()
            .filter_map(|edge| edge.invocation_occurrence_id)
            .collect();
        for input in &hierarchy.items.macro_inputs {
            let is_unmodeled_primary = match input.macro_name.as_deref() {
                None => true,
                Some(name) => {
                    is_include_macro_path(name) && !literal_include_ids.contains(&input.invocation)
                }
            };
            if is_unmodeled_primary {
                return Ok((true, Vec::new()));
            }
        }
        let literal_names = usage
            .include_edges
            .iter()
            .map(|edge| edge.file_name.clone())
            .collect();
        Ok((false, literal_names))
    }

    /// Whether any file in `root`'s crate (including files spliced into it by
    /// literal `include!`) has an unmodeled macro expansion boundary (an
    /// item-level macro invocation other than a tracked literal `include!`, an
    /// expandable procedural attribute or non-builtin derive macro, or a macro
    /// definition/invocation containing a `mod` or `include` token), or could
    /// not be proven free of one. Such expansions can emit
    /// `#[path = "..."] #[macro_use] mod` without lowering Cargo route
    /// completeness, so Tier 2 must fail closed.
    fn site_crate_has_unmodeled_macro_expansion(
        &self,
        root: &ProjectFile,
    ) -> Result<Walked<bool>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.site_crate_unmodeled_macro_expansions,
            root,
            || {
                let Some(crate_files) = self.file_routes(root).files_in_target_root(root) else {
                    return Ok(WalkFill::settled(true));
                };
                let mut pending = Vec::new();
                let mut visited = HashSet::default();
                for file in crate_files {
                    if visited.insert(file.clone()) {
                        pending.push(file);
                    }
                }
                while let Some(file) = pending.pop() {
                    if self.cancelled() {
                        return Err(RustCargoRouteError::Cancelled);
                    }
                    let Some(usage) = self.queries().facts_of(&file)? else {
                        return Ok(WalkFill::settled(true));
                    };
                    let mut literal_include_starts = HashSet::default();
                    for edge in &usage.include_edges {
                        literal_include_starts.insert(edge.include_start);
                        let Some(target) = crate::usage_includes::resolve_include_target(
                            &file,
                            &edge.relative_path,
                        ) else {
                            return Ok(WalkFill::settled(true));
                        };
                        if visited.insert(target.clone()) {
                            pending.push(target);
                        }
                    }
                    let Some(prepared) = self.analyzer.prepared_syntax(self.token, &file) else {
                        return Ok(WalkFill::settled(true));
                    };
                    if syntax_has_unmodeled_macro_expansion(
                        prepared.tree().root_node(),
                        prepared.source(),
                        &literal_include_starts,
                    ) {
                        return Ok(WalkFill::settled(true));
                    }
                }
                Ok(WalkFill::settled(false))
            },
        )
    }

    fn site_roots_have_unmodeled_macro_expansion(
        &self,
        site_roots: &[ProjectFile],
    ) -> Result<bool, RustCargoRouteError> {
        for site_root in site_roots {
            let has_unmodeled = self.site_crate_has_unmodeled_macro_expansion(site_root)?;
            if !has_unmodeled.is_closed() || *has_unmodeled {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `site_file` itself invokes a non-item macro (inside a function
    /// or block body) that is not a known unshadowed standard macro. A
    /// function-local procedural macro cannot export modules out of its own
    /// function, but it can emit `#[path = "..."] #[macro_use] mod` into that
    /// same function body.
    fn site_file_has_unmodeled_local_macro_invocation(
        &self,
        site_file: &ProjectFile,
    ) -> Result<bool, RustCargoRouteError> {
        if !self.macro_use_extern_crate_bindings(site_file)?.is_empty() {
            return Ok(true);
        }
        let Some(usage) = self.queries().facts_of(site_file)? else {
            return Ok(true);
        };
        let Some(prepared) = self.analyzer.prepared_syntax(self.token, site_file) else {
            return Ok(true);
        };
        let literal_include_starts: HashSet<usize> = usage
            .include_edges
            .iter()
            .map(|edge| edge.include_start)
            .collect();
        let has_glob_import = usage.import_targets.iter().any(|import| import.is_glob);
        let imported_names: HashSet<&str> = usage
            .import_targets
            .iter()
            .filter_map(|import| import.bound_name.as_deref())
            .collect();
        Ok(syntax_has_unmodeled_local_macro_invocation(
            prepared.tree().root_node(),
            prepared.source(),
            &literal_include_starts,
            has_glob_import,
            &imported_names,
        ))
    }

    /// Classify whether `declaration` can escape its declaring file or crate
    /// under Rust's textual macro-scope rules.
    pub fn macro_escape_kind(
        &self,
        declaration: &CodeUnit,
    ) -> Result<Walked<MacroEscapeKind>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.macro_escape_kind,
            declaration,
            || {
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                let decl_file = declaration.source();
                let Some(prepared) = self.analyzer.prepared_syntax(self.token, decl_file) else {
                    return Ok(WalkFill::settled(MacroEscapeKind::MayExportCrossCrate));
                };
                let ranges = self.analyzer.ranges(declaration);
                if ranges.is_empty() {
                    return Ok(WalkFill::settled(MacroEscapeKind::MayExportCrossCrate));
                }
                let root = prepared.tree().root_node();
                let source = prepared.source();
                let mut file_may_reexport: Option<bool> = None;
                let mut combined: Option<MacroEscapeKind> = None;
                for range in ranges {
                    let kind = classify_macro_range_escape_kind(
                        declaration,
                        root,
                        source,
                        range,
                        &mut file_may_reexport,
                    );
                    combined = Some(match combined {
                        Some(existing) => existing.join(kind),
                        None => kind,
                    });
                    if combined == Some(MacroEscapeKind::MayExportCrossCrate) {
                        break;
                    }
                }
                Ok(WalkFill::settled(
                    combined.unwrap_or(MacroEscapeKind::MayExportCrossCrate),
                ))
            },
        )
    }

    /// Whether `declaring_file` may be spliced by a literal `include!` naming
    /// its file name or by a dynamic/unmodeled `include!` anywhere in the
    /// dependency closure of `site_roots`.
    fn file_may_be_included_by_site_roots(
        &self,
        declaring_file: &ProjectFile,
        site_roots: &[ProjectFile],
    ) -> Result<bool, RustCargoRouteError> {
        let Some(file_name) = declaring_file
            .rel_path()
            .file_name()
            .and_then(|name| name.to_str())
        else {
            return Ok(true);
        };
        let includers = self.cached_walk(
            |c| &c.include_named,
            &file_name.to_owned(),
            || {
                Ok::<_, RustCargoRouteError>(WalkFill::settled(
                    self.queries().files_with_include_named(file_name)?,
                ))
            },
        )?;
        if !includers.is_closed() || !includers.is_empty() {
            return Ok(true);
        }
        for site_root in site_roots {
            let has_dynamic_include = self.closure_has_dynamic_include(site_root)?;
            if !has_dynamic_include.is_closed() || *has_dynamic_include {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `file`'s own root makes it a `macro_use` module when another
    /// file mounts it (#15837): the same classifier as the stored form, over
    /// the same root inner attributes, read from the file's syntax. A file with
    /// no syntax may be anything, so it is a possible `macro_use` module.
    fn root_macro_use_form_of(&self, file: &ProjectFile) -> RustMacroUseForm {
        let Some(prepared) = self.analyzer.prepared_syntax(self.token, file) else {
            return RustMacroUseForm::Possible;
        };
        RustMacroUseForm::of_inner_attributes(&crate::facts::rust_root_inner_attributes(
            prepared.tree().root_node(),
            prepared.source(),
        ))
    }

    fn file_may_reexport_macro_via_use(
        &self,
        file: &ProjectFile,
    ) -> Result<bool, RustCargoRouteError> {
        let Some(prepared) = self.analyzer.prepared_syntax(self.token, file) else {
            return Ok(true);
        };
        Ok(file_has_item_use_or_macro(
            prepared.tree().root_node(),
            prepared.source(),
        ))
    }

    /// Whether `declaration` can be visible at `site_file` whose target roots
    /// are `site_roots` (from [`Self::macro_visibility_roots`]).
    ///
    /// Applies Rust's two-tier textual macro scope filter before falling back
    /// to Cargo dependency-closure visibility:
    /// - Tier 1 (`TrappedInDeclaringFile`): a non-`#[macro_export]`
    ///   `macro_rules!` trapped inside an inline `mod` or body container in
    ///   its declaring file cannot reach any other file, even under `include!`
    ///   or incomplete Cargo routes.
    /// - Tier 2 (`CrateLocal`): a non-`#[macro_export]` `macro_rules!` cannot
    ///   cross a crate boundary (`rustc` E0364) and reaches other files only
    ///   via textual `#[macro_use] mod` / child `mod`, same-crate `use`
    ///   re-export, or `include!`.
    /// - Tier 3 (`MayExportCrossCrate`): falls back to
    ///   [`Self::declaration_may_be_visible_from`].
    pub fn macro_declaration_may_be_visible_from(
        &self,
        site_file: &ProjectFile,
        site_roots: Option<&[ProjectFile]>,
        declaration: &CodeUnit,
    ) -> Result<bool, RustCargoRouteError> {
        let decl_file = declaration.source();
        if decl_file == site_file {
            return Ok(true);
        }
        match *self.macro_escape_kind(declaration)? {
            MacroEscapeKind::TrappedInDeclaringFile => Ok(false),
            MacroEscapeKind::CrateLocal {
                may_reexport_via_use,
            } => {
                let Some(site_roots) = site_roots else {
                    return Ok(true);
                };
                if self.file_may_be_included_by_site_roots(decl_file, site_roots)? {
                    return Ok(true);
                }
                if self.site_roots_have_unmodeled_macro_expansion(site_roots)?
                    || self.site_file_has_unmodeled_local_macro_invocation(site_file)?
                {
                    return Ok(true);
                }
                if !may_reexport_via_use {
                    match self.macro_visible_ranges_of(declaration) {
                        Ok(visible) => {
                            if !visible.is_closed() {
                                return Ok(true);
                            }
                            if visible.keys().any(|scope| scope.file == *site_file) {
                                return Ok(true);
                            }
                            // Another file where the macro is textually visible
                            // (for example a parent `lib.rs` with `#[macro_use]
                            // mod macros; pub(crate) use m;`) can still
                            // re-export it within the same crate.
                            let mut other_visible_files: Vec<ProjectFile> = visible
                                .keys()
                                .filter(|scope| scope.file != *decl_file)
                                .map(|scope| scope.file.clone())
                                .collect();
                            other_visible_files.sort();
                            other_visible_files.dedup();
                            let mut any_visible_may_reexport = false;
                            for visible_file in &other_visible_files {
                                if self.cancelled() {
                                    return Err(RustCargoRouteError::Cancelled);
                                }
                                if self.file_may_reexport_macro_via_use(visible_file)? {
                                    any_visible_may_reexport = true;
                                    break;
                                }
                            }
                            if !any_visible_may_reexport {
                                return Ok(false);
                            }
                        }
                        Err(RustCargoRouteError::Unavailable) => {
                            // Incomplete module-declaration routes cannot prove
                            // absence; fall through to the cross-crate check.
                        }
                        Err(error) => return Err(error),
                    }
                }
                let declaring_routes = self.file_routes(decl_file);
                let declaring_roots = declaring_routes.target_roots(decl_file);
                if declaring_routes.is_complete()
                    && !declaring_roots.is_empty()
                    && !declaring_roots.iter().any(|root| site_roots.contains(root))
                {
                    return Ok(false);
                }
                Ok(true)
            }
            MacroEscapeKind::MayExportCrossCrate => {
                self.declaration_may_be_visible_from(site_roots, decl_file)
            }
        }
    }

    /// The Cargo target roots a macro visibility proof at `site` starts from,
    /// read once per proof. `None` is unknown (incomplete routes, or a site in
    /// no Cargo target): every declaration then stays a candidate.
    pub fn macro_visibility_roots(&self, site: &ProjectFile) -> Option<Vec<ProjectFile>> {
        let routes = self.file_routes(site);
        let roots = routes.target_roots(site);
        (routes.is_complete() && !roots.is_empty()).then_some(roots)
    }

    /// Whether an item declared in `declaring_file` can be visible at a site
    /// whose target roots are `site_roots` (from [`Self::macro_visibility_roots`]):
    /// the two share a target root, or a root of the declaring file is in the
    /// dependency closure of a site root. A macro reaches another crate only
    /// along dependency edges (`#[macro_export]`, `#[macro_use] extern crate`,
    /// a re-export) or by `include!`, so `false` proves it cannot bind at the
    /// site. Every unknown answer, including a declaration in no Cargo target
    /// or a crate in the site's closure with a non-literal `include!`, is `true`.
    pub fn declaration_may_be_visible_from(
        &self,
        site_roots: Option<&[ProjectFile]>,
        declaring_file: &ProjectFile,
    ) -> Result<bool, RustCargoRouteError> {
        let Some(site_roots) = site_roots else {
            return Ok(true);
        };
        let declaring_routes = self.file_routes(declaring_file);
        let declaring_roots = declaring_routes.target_roots(declaring_file);
        if !declaring_routes.is_complete() || declaring_roots.is_empty() {
            return Ok(true);
        }
        // The site's own target is the common case: no dependency walk needed.
        if declaring_roots.iter().any(|root| site_roots.contains(root)) {
            return Ok(true);
        }
        // `include!` splices a file into a host whatever target it belongs to,
        // so any include naming its file name or dynamic include in the site's
        // closure keeps the declaration.
        if self.file_may_be_included_by_site_roots(declaring_file, site_roots)? {
            return Ok(true);
        }
        for site_root in site_roots {
            let closure = self.dependency_closure_of_root(site_root)?;
            if !closure.is_closed()
                || closure.is_empty()
                || declaring_roots
                    .iter()
                    .any(|root| closure.binary_search(root).is_ok())
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Infer a detached crate only after the owner set and the root package
    /// both establish absence.
    fn inferred_crate_of(
        &self,
        file: &ProjectFile,
        roots: &Walked<Vec<ProjectFile>>,
    ) -> Result<Option<String>, RustCargoRouteError> {
        if !roots.is_closed() || !roots.is_empty() {
            return Ok(None);
        }
        let Some(root) = self.physical_root_of(file) else {
            return Ok(None);
        };
        let candidates = self.files_in_module_package(&root.crate_root);
        if !candidates.is_closed() {
            return Ok(None);
        }
        for candidate in candidates.iter() {
            let candidate_roots = self.owner_roots_of(candidate)?;
            if !candidate_roots.is_closed() || candidate_roots.contains(candidate) {
                return Ok(None);
            }
        }
        Ok(Some(root.crate_root))
    }

    pub fn owners_intersect(
        &self,
        left: &ProjectFile,
        right: &ProjectFile,
    ) -> Result<bool, RustCargoRouteError> {
        if self.target_relation(left, right) == RustCargoTargetRelation::Disjoint {
            return Ok(false);
        }
        let left_roots = self.owner_roots_of(left)?;
        let right_roots = self.owner_roots_of(right)?;
        if !left_roots.is_empty() || !right_roots.is_empty() {
            Ok(left_roots.iter().any(|root| right_roots.contains(root)))
        } else {
            let left_crate = self.inferred_crate_of(left, &left_roots)?;
            Ok(
                left_crate.is_some()
                    && left_crate == self.inferred_crate_of(right, &right_roots)?,
            )
        }
    }

    pub fn owned_by(
        &self,
        file: &ProjectFile,
        root: &ProjectFile,
    ) -> Result<bool, RustCargoRouteError> {
        Ok(self.owner_roots_of(file)?.contains(root))
    }

    pub fn has_owners(&self, file: &ProjectFile) -> Result<bool, RustCargoRouteError> {
        let roots = self.owner_roots_of(file)?;
        Ok(!roots.is_empty() || self.inferred_crate_of(file, &roots)?.is_some())
    }

    // ------------------------------------------------------- module domains
    // `effective_module_domains` intersected each declared module's own domain
    // with its parent's, over the whole workspace at once. Walking one module's
    // parent chain answers the same question for one key.

    /// The domains `module` is declared with, before the parent chain narrows
    /// them. Empty when nothing declares it.
    fn direct_module_domains_of(
        &self,
        module: &ModuleKey,
    ) -> Result<Vec<Domain>, RustCargoRouteError> {
        let mut domains = Vec::new();
        if let Some(parent) = module.parent() {
            for file in self.files_for_module(&parent).iter() {
                domains.extend(
                    self.queries
                        .declaration_facts_of(file)?
                        .declared_module_domains
                        .iter()
                        .filter(|(declared, _)| declared == module)
                        .map(|(_, domain)| domain.clone()),
                );
            }
        }
        // The external `mod name;` items that name a file backing this module,
        // asked per backing file. A partial answer may omit a declaration, so
        // the module also gets the widest declared domain: its own narrowing
        // then comes only from its parents, never from missing evidence.
        let mut declarations_complete = true;
        for target_file in self.files_for_module(module).iter() {
            if self.cancelled() {
                break;
            }
            if !self.is_analyzed(target_file)
                || self.queries.module_key_of(
                    target_file,
                    &self.queries.path_identity_of(target_file).package,
                ) != *module
            {
                continue;
            }
            let (declarations, complete) = self.module_declarations_targeting(target_file);
            declarations_complete &= complete;
            for declaration in declarations {
                let path_identity = self.queries.path_identity_of(&declaration.declaring_file);
                if let Some(domain) = direct_import_scope_for_module_with_identity(
                    &declaration.declaring_module,
                    declaration.visibility.clone(),
                    self.is_actual_crate_root(&declaration.declaring_file),
                    &path_identity,
                ) {
                    domains.push(domain);
                }
            }
        }
        if !declarations_complete {
            domains.push(Domain::Public);
        }
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(domains)
    }

    /// `module_domains`: the declared domains narrowed by every enclosing
    /// module. `None` means the module is not declared anywhere, which is a
    /// different answer from "declared but reachable from nowhere".
    pub fn effective_module_domains_of(
        &self,
        module: &ModuleKey,
    ) -> Result<Walked<Option<Vec<Domain>>>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.module_domains,
            module,
            || {
                let direct = self.direct_module_domains_of(module)?;
                let effective = if direct.is_empty() {
                    None
                } else {
                    let parent_domains = match module.parent() {
                        Some(parent) => self
                            .effective_module_domains_of(&parent)?
                            .as_ref()
                            .cloned()
                            .unwrap_or_else(|| vec![Domain::Public]),
                        None => vec![Domain::Public],
                    };
                    Some(
                        direct
                            .iter()
                            .flat_map(|direct| {
                                parent_domains
                                    .iter()
                                    .filter_map(|parent| direct.intersect(parent))
                            })
                            .collect::<Vec<_>>(),
                    )
                };
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                Ok(WalkFill::settled(effective))
            },
        )
    }

    /// The structured lookup facts for selected source import ordinals. An
    /// empty selection produces no facts; None means every import in the file.
    pub fn import_resolution_dependencies_for_ordinals(
        &self,
        file: &ProjectFile,
        selected_ordinals: Option<&[u32]>,
    ) -> Result<ImportResolutionDependencies, RustCargoRouteError> {
        let bindings = self.queries.import_bindings_of(file)?;
        let selected = selected_ordinals.map(|ordinals| {
            let mut selected = HashSet::default();
            for ordinal in ordinals {
                assert!(
                    usize::try_from(*ordinal).is_ok_and(|index| index < bindings.len()),
                    "selected Rust import ordinal exists in the source facts"
                );
                selected.insert(*ordinal);
            }
            selected
        });
        let path_identity = self.queries.path_identity_of(file);
        let mut dependencies = ImportResolutionDependencies::default();
        let mut seen_lookups = HashSet::default();
        let mut seen_missing = HashSet::default();
        let mut route_pending = VecDeque::new();

        for (ordinal, binding) in bindings.iter().enumerate() {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            let import_ordinal = u32::try_from(ordinal)
                .expect("one Rust source cannot contain more than u32 imports");
            if selected
                .as_ref()
                .is_some_and(|selected| !selected.contains(&import_ordinal))
            {
                continue;
            }
            for prefix_len in 0..=binding.path.len() {
                if prefix_len == 0
                    && matches!(
                        binding.path.first().map(String::as_str),
                        Some("crate" | "self" | "super")
                    )
                {
                    continue;
                }
                let name = binding.path.get(prefix_len).map(String::as_str);
                let prefix = &binding.path[..prefix_len];
                let requested_path = binding.path[prefix_len..].to_vec();
                let mut candidate_modules = Vec::new();
                if prefix.is_empty()
                    || !matches!(
                        prefix.first().map(String::as_str),
                        Some("crate" | "self" | "super")
                    )
                {
                    for depth in (0..=binding.importer_module.components.len()).rev() {
                        let mut components = binding.importer_module.components[..depth].to_vec();
                        components.extend(prefix.iter().cloned());
                        candidate_modules.push(crate::usage::ModuleKey {
                            crate_root: binding.importer_module.crate_root.clone(),
                            components,
                        });
                    }
                } else if let Some(package) = resolve_rust_module_segments_with_crate(
                    &binding.owner_module,
                    &path_identity.crate_root_package,
                    prefix,
                ) {
                    candidate_modules.push(crate::usage::ModuleKey::with_crate_root(
                        &path_identity.crate_root_package,
                        &package,
                    ));
                }
                if let Some(module) = self.external_candidate_module(file, prefix) {
                    candidate_modules.push(module);
                }
                candidate_modules.sort_by_key(crate::usage::ModuleKey::package);
                candidate_modules.dedup();

                let mut candidate_files = HashSet::default();
                for module in &candidate_modules {
                    let module_files = self.files_in_module_package(&module.package());
                    if !prefix.is_empty()
                        && !self.module_package_is_present(module, &module_files)?
                    {
                        let key = import_module_path_key(module);
                        if seen_missing.insert((import_ordinal, key.clone())) {
                            dependencies
                                .missing_module_path_keys
                                .push((import_ordinal, key));
                        }
                    }
                    for module_file in module_files.iter() {
                        candidate_files.insert(module_file.clone());
                        if !requested_path.is_empty() {
                            route_pending.push_back((
                                module_file.clone(),
                                module.clone(),
                                import_ordinal,
                                requested_path.clone(),
                            ));
                        }
                    }
                }
                if !prefix.is_empty() {
                    for route in self.resolve_segments(file, &binding.owner_module, prefix)? {
                        candidate_files.insert(route.target_file.clone());
                        if !requested_path.is_empty() {
                            route_pending.push_back((
                                route.target_file,
                                route.target_module,
                                import_ordinal,
                                requested_path.clone(),
                            ));
                        }
                    }
                }
                for consulted_file in candidate_files {
                    let Some(name) = name.or_else(|| binding.local_name.is_glob().then_some("*"))
                    else {
                        continue;
                    };
                    let key = (import_ordinal, consulted_file.clone(), name.to_owned());
                    if seen_lookups.insert(key) {
                        dependencies.lookups.push(ImportLookupDependency {
                            import_ordinal,
                            consulted_file,
                            name: name.to_owned(),
                        });
                    }
                }
            }
        }

        let mut visited_routes = HashSet::default();
        while let Some((route_file, route_module, import_ordinal, requested_path)) =
            route_pending.pop_front()
        {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            if !visited_routes.insert((
                route_file.clone(),
                route_module.clone(),
                import_ordinal,
                requested_path.clone(),
            )) {
                continue;
            }
            let Some(imported_name) = requested_path.first() else {
                continue;
            };
            let route_identity = self.queries.path_identity_of(&route_file);
            let dependency_key = (import_ordinal, route_file.clone(), imported_name.clone());
            if seen_lookups.insert(dependency_key) {
                dependencies.lookups.push(ImportLookupDependency {
                    import_ordinal,
                    consulted_file: route_file.clone(),
                    name: imported_name.clone(),
                });
            }
            let requested_name = imported_name.as_str();
            for nested in self
                .queries
                .import_bindings_of(&route_file)?
                .iter()
                .filter(|binding| {
                    binding.importer_module == route_module
                        && matches!(binding.extent, RustImportExtent::Module { .. })
                        && (binding.local_name.is_glob()
                            || binding.local_name.named().is_some_and(|local| {
                                crate::imports::rust_binding_name_matches(local, requested_name)
                            }))
                })
            {
                let remaining_path = if nested.local_name.is_glob() {
                    requested_path.clone()
                } else {
                    requested_path[1..].to_vec()
                };
                for prefix_len in 0..=nested.path.len() {
                    let nested_name = nested.path.get(prefix_len).map(String::as_str);
                    if prefix_len == 0
                        && matches!(
                            nested.path.first().map(String::as_str),
                            Some("crate" | "self" | "super")
                        )
                    {
                        continue;
                    }
                    let prefix = &nested.path[..prefix_len];
                    let mut modules = Vec::new();
                    if prefix.is_empty()
                        || !matches!(
                            prefix.first().map(String::as_str),
                            Some("crate" | "self" | "super")
                        )
                    {
                        for depth in (0..=nested.importer_module.components.len()).rev() {
                            let mut components =
                                nested.importer_module.components[..depth].to_vec();
                            components.extend(prefix.iter().cloned());
                            modules.push(ModuleKey {
                                crate_root: nested.importer_module.crate_root.clone(),
                                components,
                            });
                        }
                    } else if let Some(package) = resolve_rust_module_segments_with_crate(
                        &nested.owner_module,
                        &route_identity.crate_root_package,
                        prefix,
                    ) {
                        modules.push(ModuleKey::with_crate_root(
                            &route_identity.crate_root_package,
                            &package,
                        ));
                    }
                    if let Some(module) = self.external_candidate_module(&route_file, prefix) {
                        modules.push(module);
                    }
                    modules.sort_by_key(ModuleKey::package);
                    modules.dedup();
                    for module in modules {
                        let module_files = self.files_in_module_package(&module.package());
                        if !prefix.is_empty()
                            && !self.module_package_is_present(&module, &module_files)?
                        {
                            let key = import_module_path_key(&module);
                            if seen_missing.insert((import_ordinal, key.clone())) {
                                dependencies
                                    .missing_module_path_keys
                                    .push((import_ordinal, key));
                            }
                        }
                        for consulted_file in module_files.iter() {
                            let Some(nested_name) =
                                nested_name.or_else(|| nested.local_name.is_glob().then_some("*"))
                            else {
                                continue;
                            };
                            let key = (
                                import_ordinal,
                                consulted_file.clone(),
                                nested_name.to_owned(),
                            );
                            if seen_lookups.insert(key) {
                                dependencies.lookups.push(ImportLookupDependency {
                                    import_ordinal,
                                    consulted_file: consulted_file.clone(),
                                    name: nested_name.to_owned(),
                                });
                            }
                            if prefix_len == nested.path.len() && !remaining_path.is_empty() {
                                route_pending.push_back((
                                    consulted_file.clone(),
                                    module.clone(),
                                    import_ordinal,
                                    remaining_path.clone(),
                                ));
                            }
                        }
                    }
                    if !prefix.is_empty() {
                        for route in
                            self.resolve_segments(&route_file, &nested.owner_module, prefix)?
                        {
                            let Some(nested_name) =
                                nested_name.or_else(|| nested.local_name.is_glob().then_some("*"))
                            else {
                                continue;
                            };
                            let key = (
                                import_ordinal,
                                route.target_file.clone(),
                                nested_name.to_owned(),
                            );
                            if seen_lookups.insert(key) {
                                dependencies.lookups.push(ImportLookupDependency {
                                    import_ordinal,
                                    consulted_file: route.target_file.clone(),
                                    name: nested_name.to_owned(),
                                });
                            }
                            if prefix_len == nested.path.len() && !remaining_path.is_empty() {
                                route_pending.push_back((
                                    route.target_file,
                                    route.target_module,
                                    import_ordinal,
                                    remaining_path.clone(),
                                ));
                            }
                        }
                    }
                }
            }
        }

        for route in self.origin_routes_of(file)?.values().flatten() {
            let import_ordinal = route.import_ordinal;
            if selected
                .as_ref()
                .is_some_and(|selected| !selected.contains(&import_ordinal))
            {
                continue;
            }
            let mut names = vec![route.origin.name.as_str()];
            if let Some(route_name) = route.path.first()
                && !names.contains(&route_name.as_str())
            {
                names.push(route_name);
            }
            for consulted_file in &route.route_files {
                for name in &names {
                    let key = (import_ordinal, consulted_file.clone(), (*name).to_owned());
                    if seen_lookups.insert(key) {
                        dependencies.lookups.push(ImportLookupDependency {
                            import_ordinal,
                            consulted_file: consulted_file.clone(),
                            name: (*name).to_owned(),
                        });
                    }
                }
            }
        }

        dependencies.lookups.sort_by(|left, right| {
            left.import_ordinal
                .cmp(&right.import_ordinal)
                .then_with(|| left.consulted_file.cmp(&right.consulted_file))
                .then_with(|| left.name.cmp(&right.name))
        });
        dependencies.missing_module_path_keys.sort_unstable();
        Ok(dependencies)
    }

    fn external_candidate_module(
        &self,
        importing_file: &ProjectFile,
        segments: &[String],
    ) -> Option<ModuleKey> {
        let (package, _) =
            self.resolve_module_package_segments_with_kind(importing_file, segments)?;
        let root_segments = segments.first().cloned().into_iter().collect::<Vec<_>>();
        let (root_file, _) =
            self.resolve_crate_root_file_segments_with_kind(importing_file, &root_segments)?;
        let crate_root = self
            .queries
            .path_identity_of(&root_file)
            .crate_root_package
            .clone();
        Some(ModuleKey::with_crate_root(&crate_root, &package))
    }

    fn module_package_is_present(
        &self,
        module: &ModuleKey,
        candidate_files: &[ProjectFile],
    ) -> Result<bool, RustCargoRouteError> {
        let package = module.package();
        for file in candidate_files {
            let identity = self.queries.path_identity_of(file);
            if identity.package == package {
                return Ok(true);
            }
            let facts = self
                .queries
                .facts_of(file)?
                .expect("module candidate files have live Rust facts");
            if facts
                .modules
                .iter()
                .filter(|fact| fact.is_inline)
                .any(|fact| {
                    let declared_package = if fact.module_name.is_empty() {
                        identity.package.clone()
                    } else {
                        format!("{}.{}", identity.package, fact.module_name)
                    };
                    ModuleKey::with_crate_root(&identity.crate_root_package, &declared_package)
                        == *module
                })
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // ---------------------------------------------------------------- layer 3
    // Forward import edges. `build_importer_reverse` produced these for every
    // file in the workspace and then bucketed them by target; one file's edges
    // are a per-file question once module resolution is lazy, and the reverse
    // direction becomes candidates-then-verify over them.

    /// The canonical source-order import bindings used by edge and candidate
    /// dependency ordinals.
    pub fn import_bindings_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Arc<Vec<RustImportBinding>>, RustCargoRouteError> {
        self.queries.import_bindings_of(file)
    }

    /// Every import edge `file` originates, in source order.
    pub fn forward_import_edges_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Walked<Vec<RustImportEdge>>, RustCargoRouteError> {
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        self.cached_walk(
            |c| &c.forward_import_edges,
            file,
            || {
                let mut edges: Vec<RustImportEdge> = Vec::new();
                for (ordinal, binding) in self.queries.import_bindings_of(file)?.iter().enumerate()
                {
                    if self.cancelled() {
                        break;
                    }
                    self.append_forward_import_edges(
                        file,
                        u32::try_from(ordinal)
                            .expect("one Rust file cannot contain more than u32 imports"),
                        binding,
                        ImportEdgeSelection::All,
                        &mut edges,
                    )?;
                }
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                Ok(WalkFill::settled(edges))
            },
        )
    }

    fn append_forward_import_edges(
        &self,
        file: &ProjectFile,
        import_ordinal: u32,
        binding: &RustImportBinding,
        selection: ImportEdgeSelection,
        edges: &mut Vec<RustImportEdge>,
    ) -> Result<(), RustCargoRouteError> {
        let owner = &binding.owner_module;
        let propagate_alias = matches!(binding.extent, RustImportExtent::Module { .. });
        let path_identity = self.queries.path_identity_of(file);
        let Some(edge_domain) = direct_import_scope_for_module_with_identity(
            owner,
            binding.visibility.clone(),
            self.file_may_be_target_root(file),
            &path_identity,
        ) else {
            return Ok(());
        };
        let template = |target: RustResolvedModuleRoute, kind: RustImportEdgeKind| RustImportEdge {
            importer: file.clone(),
            import_ordinal,
            importer_module: binding.importer_module.clone(),
            extent: binding.extent.clone(),
            source_path: binding.path.clone(),
            target_file: target.target_file,
            target_module: target.target_module,
            kind,
            propagate_alias,
            domain: edge_domain.clone(),
            namespace: None,
            provenance: target.provenance,
            cfg_condition: binding.cfg_condition.clone(),
        };
        if binding.local_name.is_glob() {
            for resolved in self.resolve_segments(file, owner, &binding.path)? {
                self.admit_import_edge(edges, template(resolved, RustImportEdgeKind::Glob))?;
            }
            return Ok(());
        }
        let Some(imported_name) = binding.path.last().cloned() else {
            return Ok(());
        };
        if matches!(&binding.local_name, RustImportBindingName::Unnamed) {
            for resolved in
                self.resolve_segments(file, owner, &binding.path[..binding.path.len() - 1])?
            {
                self.admit_import_edge(
                    edges,
                    template(
                        resolved,
                        RustImportEdgeKind::Unnamed {
                            imported_name: imported_name.clone(),
                        },
                    ),
                )?;
            }
            return Ok(());
        }
        // `extern crate dep as tk;` binds only the crate namespace. Giving
        // it a named edge would also bind whatever `dep` names in this
        // module, so `tk::Item` would reach a same-named local `mod dep`.
        let local_name = binding
            .local_name
            .named()
            .expect("non-glob, non-underscore import edges have a local binding name")
            .to_string();
        if !binding.is_extern_crate
            && matches!(
                selection,
                ImportEdgeSelection::All | ImportEdgeSelection::Named
            )
        {
            for resolved in
                self.resolve_segments(file, owner, &binding.path[..binding.path.len() - 1])?
            {
                self.admit_import_edge(
                    edges,
                    template(
                        resolved,
                        RustImportEdgeKind::Named {
                            imported_name: imported_name.clone(),
                            local_name: local_name.clone(),
                        },
                    ),
                )?;
            }
        }
        if matches!(
            selection,
            ImportEdgeSelection::All | ImportEdgeSelection::Namespace
        ) {
            for resolved in self.resolve_segments(file, owner, &binding.path)? {
                self.admit_import_edge(
                    edges,
                    template(
                        resolved,
                        RustImportEdgeKind::Namespace {
                            local_name: local_name.clone(),
                        },
                    ),
                )?;
            }
        }
        Ok(())
    }

    /// `add_import_edge`: an edge only exists when the two files can actually
    /// see each other.
    fn admit_import_edge(
        &self,
        edges: &mut Vec<RustImportEdge>,
        edge: RustImportEdge,
    ) -> Result<(), RustCargoRouteError> {
        let cross_file = edge.target_file != edge.importer;
        let owners_intersect = self.owners_intersect(&edge.importer, &edge.target_file)?
            || (self.files_may_share_target(&edge.importer, &edge.target_file)
                && edge_target_matches_exact_module_with(
                    self.analyzer.crate_naming_caches(),
                    &edge,
                    &self
                        .queries
                        .path_identity_of(&edge.target_file)
                        .crate_root_package,
                ));
        let admitted = match edge.provenance {
            RustRouteProvenance::Local => !cross_file || owners_intersect,
            RustRouteProvenance::CurrentLibrary => {
                !cross_file
                    || owners_intersect
                    || (self.has_owners(&edge.importer)? && self.has_owners(&edge.target_file)?)
            }
            RustRouteProvenance::Dependency => true,
        };
        if admitted {
            edges.push(edge);
        }
        Ok(())
    }

    /// Files whose structured imports may bind the identity, before resolution.
    pub fn importer_candidates_for(
        &self,
        identity: &RustSymbolIdentity,
    ) -> Result<Vec<ProjectFile>, RustCargoRouteError> {
        self.binding_importer_candidates(identity)
            .map(|(files, _)| files)
    }

    fn binding_importer_candidates(
        &self,
        identity: &RustSymbolIdentity,
    ) -> Result<(Vec<ProjectFile>, Vec<ModuleKey>), RustCargoRouteError> {
        let mut candidates = self
            .queries
            .files_importing_module_component(strip_raw_identifier_prefix(&identity.name))?;
        let route_module = module_route_for_identity(identity);
        let mut visited_modules: HashSet<_> = [identity.module.clone()].into_iter().collect();
        let mut queue = VecDeque::from([(
            identity.module.clone(),
            Some(identity.file.clone()),
            None::<String>,
        )]);
        if visited_modules.insert(route_module.clone()) {
            queue.push_back((route_module, Some(identity.file.clone()), None));
        }
        // An inherited name asks which glob imports of this module also
        // publish that alias. Those files are not themselves target importers.
        let mut target_modules = Vec::new();
        let mut visited_glob_sources = HashSet::default();
        while let Some((module, target_file, inherited_name)) = queue.pop_front() {
            let module_candidates =
                self.module_importer_candidates(&module, target_file.as_ref())?;
            if inherited_name.is_none() {
                target_modules.push(module.clone());
                candidates.extend(module_candidates.iter().cloned());
            }
            for candidate in module_candidates {
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                for binding in self.queries.import_bindings_of(&candidate)?.iter() {
                    if !matches!(binding.extent, RustImportExtent::Module { .. }) {
                        continue;
                    }
                    let (local_name, inherited_name) = if binding.local_name.is_glob() {
                        let Some(name) = &inherited_name else {
                            continue;
                        };
                        // A glob republishes the alias only if it imports the
                        // module declaring it. It does not rename that alias.
                        if !self.binding_path_targets_module(
                            &candidate,
                            binding,
                            &binding.path,
                            &module,
                        )? {
                            continue;
                        }
                        (name.as_str(), None)
                    } else {
                        let Some(name) = binding.local_name.named() else {
                            continue;
                        };
                        if !self.binding_can_alias_module(&candidate, binding, &module)? {
                            continue;
                        }
                        (name, inherited_name.clone())
                    };
                    let alias = binding
                        .importer_module
                        .with_suffix(&[local_name.to_owned()]);
                    if let Some(name) = inherited_name {
                        if visited_glob_sources.insert((alias.clone(), name.clone())) {
                            queue.push_back((alias, None, Some(name)));
                        }
                    } else if visited_modules.insert(alias.clone()) {
                        let owner = binding.importer_module.clone();
                        let name = local_name.to_owned();
                        queue.push_back((alias, None, None));
                        if visited_glob_sources.insert((owner.clone(), name.clone())) {
                            queue.push_back((owner, Some(candidate.clone()), Some(name)));
                        }
                    }
                }
            }
        }
        candidates.push(identity.file.clone());
        candidates.sort();
        candidates.dedup();
        let mut analyzed = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::ImporterCandidates,
                1,
            );
            if self.is_analyzed(&candidate) {
                analyzed.push(candidate);
            }
        }
        Ok((analyzed, target_modules))
    }

    /// Candidate sources for bindings that name the module rather than the item.
    fn module_importer_candidates(
        &self,
        module: &ModuleKey,
        target_file: Option<&ProjectFile>,
    ) -> Result<Vec<ProjectFile>, RustCargoRouteError> {
        let mut candidates = Vec::new();
        match module.components.last() {
            Some(last) => {
                for candidate in self
                    .queries
                    .files_importing_module_component(strip_raw_identifier_prefix(last))?
                {
                    if self.cancelled() {
                        return Err(RustCargoRouteError::Cancelled);
                    }
                    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::ImporterCandidates,
                        1,
                    );
                    for binding in self.queries.import_bindings_of(&candidate)?.iter() {
                        if binding_names_module_component(binding, last)
                            && self.binding_could_reach_module(&candidate, binding, module)?
                        {
                            candidates.push(candidate);
                            break;
                        }
                    }
                }
            }
            None => {
                for candidate in self.queries.files_importing_module_path("crate")? {
                    if self.cancelled() {
                        return Err(RustCargoRouteError::Cancelled);
                    }
                    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::ImporterCandidates,
                        1,
                    );
                    let path = self.queries.path_identity_of(&candidate);
                    if self
                        .queries
                        .module_key_of(&candidate, &path.crate_root_package)
                        == *module
                        || match target_file {
                            Some(target) => self.owners_intersect(&candidate, target)?,
                            None => false,
                        }
                    {
                        candidates.push(candidate);
                    }
                }
                if let Some(file) = target_file {
                    candidates.extend(self.files_that_can_reference_target_of(file).value);
                }
            }
        }
        candidates.extend(self.files_for_module(module).iter().cloned());
        candidates.extend(self.parent_module_importer_candidates(module)?);
        candidates.sort();
        candidates.dedup();
        Ok(candidates)
    }

    fn binding_can_alias_module(
        &self,
        candidate: &ProjectFile,
        binding: &RustImportBinding,
        module: &ModuleKey,
    ) -> Result<bool, RustCargoRouteError> {
        let Some((last, prefix)) = binding.path.split_last() else {
            return Ok(false);
        };
        let names_module = match module.components.last() {
            Some(component) => {
                crate::imports::rust_binding_name_matches(last, component)
                    || (last == "self"
                        && prefix.last().is_some_and(|part| {
                            crate::imports::rust_binding_name_matches(part, component)
                        }))
                    || (last == "self" && prefix.is_empty() && binding.importer_module == *module)
                    || (last == "self" || last == "super")
                        && ancestor_relative_import_reaches(binding, module, true)
            }
            None => {
                binding.is_extern_crate
                    || binding.path.len() == 1
                    || matches!(last.as_str(), "crate" | "self" | "super")
            }
        };
        if !names_module || !self.binding_could_reach_module(candidate, binding, module)? {
            return Ok(false);
        }
        // A named item import may have exactly the same spelling as a module
        // import. Follow the alias only when the path resolves as a module.
        let path = if last == "self" && !prefix.is_empty() {
            prefix
        } else {
            &binding.path
        };
        self.binding_path_targets_module(candidate, binding, path, module)
    }

    fn binding_path_targets_module(
        &self,
        candidate: &ProjectFile,
        binding: &RustImportBinding,
        path: &[String],
        module: &ModuleKey,
    ) -> Result<bool, RustCargoRouteError> {
        let routes = self.resolve_segments(candidate, &binding.owner_module, path)?;
        if routes.iter().any(|route| route.target_module == *module) {
            return Ok(true);
        }
        if routes.is_empty() || module.components.is_empty() {
            return Ok(false);
        }
        // A written alias resolves to its underlying module key.
        let aliases = self.alias_routes_at(module)?;
        Ok(routes.iter().any(|route| {
            aliases.iter().any(|alias| {
                route.target_module == alias.target_module && route.target_file == alias.target_file
            })
        }))
    }

    /// Files with a relative import whose leading `super` qualifiers reach `module`.
    fn parent_module_importer_candidates(
        &self,
        module: &ModuleKey,
    ) -> Result<Vec<ProjectFile>, RustCargoRouteError> {
        let mut matching = Vec::new();
        for candidate in self.queries.files_importing_from_parent()? {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::ImporterCandidates,
                1,
            );
            let file_module = self.queries.module_key_of(
                &candidate,
                &self.queries.path_identity_of(&candidate).package,
            );
            // A physical file can also declare the requested module inline.
            // Compare both directions before checking each binding's owner.
            if !file_module.contains(module) && !module.contains(&file_module) {
                continue;
            }
            if self
                .queries
                .import_bindings_of(&candidate)?
                .iter()
                .any(|binding| {
                    ancestor_relative_import_reaches(binding, module, binding.local_name.is_glob())
                })
            {
                matching.push(candidate);
            }
        }
        Ok(matching)
    }

    /// Bare paths can resolve through ancestor aliases. A rooted path can
    /// reach a different physical module only through an alias prefix.
    fn binding_could_reach_module(
        &self,
        candidate: &ProjectFile,
        binding: &RustImportBinding,
        module: &ModuleKey,
    ) -> Result<bool, RustCargoRouteError> {
        if !matches!(
            binding.path.first().map(String::as_str),
            Some("crate" | "self" | "super")
        ) {
            return Ok(true);
        }
        let crate_package = &self.queries.path_identity_of(candidate).crate_root_package;
        let path = binding.path.as_slice();
        let prefix =
            (!binding.local_name.is_glob() && path.len() > 1).then(|| &path[..path.len() - 1]);
        let keys: Vec<_> = std::iter::once(path)
            .chain(prefix)
            .filter_map(|path| {
                resolve_rust_module_segments_with_crate(&binding.owner_module, crate_package, path)
            })
            .map(|resolved| self.queries.module_key_of(candidate, &resolved))
            .collect();
        if keys.contains(module) {
            return Ok(true);
        }
        for mut key in keys {
            while !key.components.is_empty() {
                if !self.alias_routes_at(&key)?.is_empty() {
                    return Ok(true);
                }
                key.components.pop();
            }
        }
        Ok(false)
    }

    /// The import edges that bind `identity`, computed from candidate files
    /// rather than from a workspace-wide reverse map.
    pub fn edges_binding_identity(
        &self,
        identity: &RustSymbolIdentity,
    ) -> Result<Vec<RustImportEdge>, RustCargoRouteError> {
        let _scope = brokk_bifrost_core::profiling::scope("rust_usage_walks::binding_edges");
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        let edges = self.cached_walk(
            |c| &c.binding_edges,
            identity,
            || {
                let mut edges = Vec::new();
                let (candidates, modules) = self.binding_importer_candidates(identity)?;
                let target_last_components: HashSet<_> = modules
                    .iter()
                    .filter_map(|module| module.components.last())
                    .map(|name| strip_raw_identifier_prefix(name))
                    .collect();
                let targets_crate_root = modules.iter().any(|module| module.components.is_empty());
                brokk_bifrost_core::profiling::note_with(|| {
                    format!(
                        "rust binding identity={} candidates={}",
                        identity.name,
                        candidates.len(),
                    )
                });
                for candidate in candidates {
                    if self.cancelled() {
                        break;
                    }
                    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::ImporterCandidates,
                        1,
                    );
                    // Use the normal current-entry lookup and replay. A
                    // miss leaves the full-file cache empty.
                    if let Ok(cached) = self.caches.forward_import_edges.get_or_try_fill(
                        &self.reads,
                        &candidate,
                        &|completion| self.analyzer.walk_completion_is_current(completion),
                        || Err(()),
                    ) {
                        self.observe_walk(&cached);
                        edges.extend(
                            cached
                                .iter()
                                .filter(|edge| edge_binds_identity(edge, identity))
                                .cloned(),
                        );
                        continue;
                    }
                    let mut candidate_edges = Vec::new();
                    for (ordinal, binding) in self
                        .queries
                        .import_bindings_of(&candidate)?
                        .iter()
                        .enumerate()
                    {
                        if self.cancelled() {
                            return Err(RustCargoRouteError::Cancelled);
                        }
                        if binding_could_bind_identity(
                            binding,
                            identity,
                            &target_last_components,
                            targets_crate_root,
                        ) {
                            self.append_forward_import_edges(
                                &candidate,
                                u32::try_from(ordinal)
                                    .expect("one Rust file cannot contain more than u32 imports"),
                                binding,
                                ImportEdgeSelection::All,
                                &mut candidate_edges,
                            )?;
                        }
                    }
                    edges.extend(
                        candidate_edges
                            .into_iter()
                            .filter(|edge| edge_binds_identity(edge, identity)),
                    );
                }
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                Ok(WalkFill::settled(edges))
            },
        )?;
        Ok(edges.iter().cloned().collect())
    }

    /// `module_importers`: the files with an import edge onto module `module`.
    pub fn importers_of_module(
        &self,
        module: &ModuleKey,
    ) -> Result<Vec<ProjectFile>, RustCargoRouteError> {
        let targets = self.files_for_module(module);
        let mut candidates = self.module_importer_candidates(module, targets.first())?;
        candidates.retain(|candidate| {
            brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::ImporterCandidates,
                1,
            );
            self.is_analyzed(candidate)
        });
        candidates.sort();
        candidates.dedup();
        let mut importers = Vec::new();
        for candidate in candidates.into_iter().take_while(|_| !self.cancelled()) {
            brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::ImporterCandidates,
                1,
            );
            if self
                .forward_import_edges_of(&candidate)?
                .iter()
                .any(|edge| edge.target_module == *module)
            {
                importers.push(candidate);
            }
        }
        importers.sort();
        importers.dedup();
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(importers)
    }

    /// The glob edges that consume an unnamed binding exported by one exact
    /// module file. The target file check matters when two files declare the
    /// same module key under different Cargo roots or target layouts.
    pub(crate) fn unnamed_glob_import_edges_of(
        &self,
        module: &ModuleKey,
        target_file: &ProjectFile,
    ) -> Result<Vec<RustImportEdge>, RustCargoRouteError> {
        let mut edges = Vec::new();
        for importer in self.importers_of_module(module)? {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::ImporterCandidates,
                1,
            );
            edges.extend(
                self.forward_import_edges_of(&importer)?
                    .iter()
                    .filter(|edge| {
                        matches!(&edge.kind, RustImportEdgeKind::Glob)
                            && edge.target_module == *module
                            && edge.target_file == *target_file
                    })
                    .cloned(),
            );
        }
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(edges)
    }

    // ---------------------------------------------------- export chain walks

    /// Module keys whose bindings are authored in `file`, including its path-
    /// derived root module. The caller can ask `bindings_at` only for these
    /// modules instead of scanning every module in the workspace.
    pub fn binding_modules_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Vec<ModuleKey>, RustCargoRouteError> {
        let identity = self.queries.path_identity_of(file);
        let mut modules = HashSet::default();
        modules.insert(self.queries.module_key_of(file, &identity.package));
        for (module, _) in &self
            .queries
            .declaration_facts_of(file)?
            .declared_module_domains
        {
            modules.insert(module.clone());
        }
        let mut modules = modules.into_iter().collect::<Vec<_>>();
        modules.sort_by(|left, right| {
            left.crate_root
                .cmp(&right.crate_root)
                .then_with(|| left.components.cmp(&right.components))
        });
        Ok(modules)
    }

    /// Every name bound in `module` of `file`, declared there or imported into
    /// it, with the declaration each name ultimately reaches.
    pub fn bindings_at(
        &self,
        file: &ProjectFile,
        module: &ModuleKey,
    ) -> Result<Walked<Vec<RustModuleBinding>>, RustCargoRouteError> {
        self.bindings_for(&(file.clone(), module.clone(), None))
    }

    fn bindings_at_name(
        &self,
        edge: &RustImportEdge,
        name: &str,
        namespace: RustSymbolNamespace,
    ) -> Result<Walked<Vec<RustModuleBinding>>, RustCargoRouteError> {
        self.bindings_for(&(
            edge.target_file.clone(),
            edge.target_module.clone(),
            Some(BindingName {
                name: name.to_owned(),
                namespace,
            }),
        ))
    }

    fn bindings_for(
        &self,
        key: &RustModuleBindingKey,
    ) -> Result<Walked<Vec<RustModuleBinding>>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.module_bindings,
            key,
            || {
                brokk_bifrost_core::profile_count!("closure.builds", 1);
                // The v1 worklist seeded every declaration in the workspace
                // before it propagated anything, so an import that republishes
                // a name declared beside it always found that declaration
                // already present. Seeding the cycle answer with the declared
                // half reproduces that.
                match resolve_with_cycles_captured(
                    &self.binding_walk,
                    key,
                    &|| self.cancelled(),
                    &|key| self.declared_bindings_at(&key.0, &key.1, key.2.as_ref()),
                    &|key| self.compute_bindings_at(&key.0, &key.1, key.2.as_ref()),
                    &|build| self.capture_cycle(build),
                    &|parts| self.forward_partitions(parts),
                )? {
                    CycleAnswer::Provisional(bindings) => {
                        self.note_provisional(WalkDependency::Binding(key.clone()));
                        if self.cancelled() {
                            Err(RustCargoRouteError::Cancelled)
                        } else {
                            Ok(WalkFill::Provisional(bindings.as_ref().clone()))
                        }
                    }
                    CycleAnswer::Settled {
                        value,
                        settled,
                        completions,
                    } => {
                        if self.cancelled() {
                            ReplayingMemoEntry::from_parts(
                                (),
                                internal_memo_partitions::recipe(completions.partitions()),
                            )
                            .replay(&self.reads.memo_attribution());
                            return Err(RustCargoRouteError::Cancelled);
                        }
                        self.settle_dependencies(
                            settled
                                .iter()
                                .map(|(key, _)| WalkDependency::Binding(key.clone())),
                        );
                        Ok(WalkFill::Group {
                            completions,
                            value: value.as_ref().clone(),
                            also: settled
                                .into_iter()
                                .filter(|(settled_key, _)| settled_key != key)
                                .map(|(key, bindings)| (key, bindings.as_ref().clone()))
                                .collect(),
                        })
                    }
                }
            },
        )
    }

    /// The half of `bindings_at` that needs no other module: what this file
    /// declares in this module.
    fn declared_bindings_at(
        &self,
        file: &ProjectFile,
        module: &ModuleKey,
        demand: Option<&BindingName>,
    ) -> Result<Vec<RustModuleBinding>, RustCargoRouteError> {
        let mut bindings: Vec<RustModuleBinding> = Vec::new();
        let facts = self.queries.declaration_facts_of(file)?;
        let mut push_domains = |(identity, domains): &(RustSymbolIdentity, Vec<Domain>)| {
            for domain in domains {
                push_unique_binding(
                    &mut bindings,
                    RustModuleBinding {
                        name: identity.name.clone(),
                        namespace: identity.namespace,
                        origin: identity.clone(),
                        domain: domain.clone(),
                        route_files: vec![identity.file.clone()],
                    },
                );
            }
        };
        if let Some(demand) = demand {
            if let Some(domains) = facts.domains_at_name(module, demand.namespace, &demand.name) {
                push_domains(domains);
            }
        } else {
            for entry in facts
                .domains
                .iter()
                .filter(|(identity, _)| identity.module == *module)
            {
                push_domains(entry);
            }
        }
        Ok(bindings)
    }

    fn compute_bindings_at(
        &self,
        file: &ProjectFile,
        module: &ModuleKey,
        demand: Option<&BindingName>,
    ) -> Result<Vec<RustModuleBinding>, RustCargoRouteError> {
        self.computations.set(self.computations.get() + 1);
        let mut bindings = self.declared_bindings_at(file, module, demand)?;
        let mut unconditional_declarations = HashSet::default();
        for binding in &bindings {
            // `macro_rules!` has its own lexical and export precedence; the
            // macro-scope graph adjudicates it separately.
            if binding.namespace != RustSymbolNamespace::Macro
                && self
                    .declared_cfg_conditions_of(&binding.origin)?
                    .is_some_and(|conditions| conditions.contains(&RustCfgCondition::Always))
            {
                unconditional_declarations.insert((binding.name.clone(), binding.namespace));
            }
        }
        let full_edges;
        let demanded_edges;
        let edges: &[RustImportEdge] = if let Some(demand) = demand {
            demanded_edges = self.forward_import_edges_selected(file, |binding| {
                if binding.importer_module != *module
                    || !matches!(binding.extent, RustImportExtent::Module { .. })
                {
                    return None;
                }
                if binding.local_name.is_glob() {
                    Some(ImportEdgeSelection::Glob)
                } else if !binding.is_extern_crate
                    && binding.local_name.named() == Some(demand.name.as_str())
                {
                    Some(ImportEdgeSelection::Named)
                } else {
                    None
                }
            })?;
            &demanded_edges
        } else {
            full_edges = self.forward_import_edges_of(file)?;
            &full_edges
        };
        for edge in edges
            .iter()
            .filter(|edge| edge.propagate_alias && edge.importer_module == *module)
        {
            if self.cancelled() {
                break;
            }
            let name = match &edge.kind {
                RustImportEdgeKind::Named { local_name, .. } => Some(local_name.clone()),
                RustImportEdgeKind::Glob => None,
                RustImportEdgeKind::Unnamed { .. }
                | RustImportEdgeKind::Namespace { .. }
                | RustImportEdgeKind::Qualified(_) => continue,
            };
            let targets = if let Some(demand) = demand {
                if name.as_ref().is_some_and(|name| *name != demand.name) {
                    continue;
                }
                let imported = match &edge.kind {
                    RustImportEdgeKind::Named { imported_name, .. } => imported_name,
                    RustImportEdgeKind::Glob => &demand.name,
                    _ => unreachable!("only named and glob edges propagate bindings"),
                };
                let incoming = self.bindings_at_name(edge, imported, demand.namespace)?;
                self.collect_edge_targets(edge, &incoming)
            } else {
                self.edge_targets(edge)?
            };
            for (target, incoming) in targets {
                let bound_name = name.clone().unwrap_or_else(|| target.name.clone());
                if unconditional_declarations.contains(&(bound_name.clone(), target.namespace)) {
                    continue;
                }
                let Some(effective) =
                    self.effective_import_domain(&target, &incoming.domain, edge)?
                else {
                    continue;
                };
                let mut route_files = incoming.route_files;
                route_files.push(file.clone());
                route_files.sort();
                route_files.dedup();
                push_unique_binding(
                    &mut bindings,
                    RustModuleBinding {
                        name: bound_name,
                        namespace: target.namespace,
                        origin: incoming.origin,
                        domain: effective,
                        route_files,
                    },
                );
            }
        }
        if demand.is_some() && self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(bindings)
    }

    /// The bindings at an edge's target that the edge actually binds.
    fn edge_targets(
        &self,
        edge: &RustImportEdge,
    ) -> Result<Vec<(RustSymbolIdentity, RustModuleBinding)>, RustCargoRouteError> {
        let bindings = self.bindings_at(&edge.target_file, &edge.target_module)?;
        Ok(self.collect_edge_targets(edge, &bindings))
    }

    fn collect_edge_targets(
        &self,
        edge: &RustImportEdge,
        bindings: &[RustModuleBinding],
    ) -> Vec<(RustSymbolIdentity, RustModuleBinding)> {
        self.target_binding_visits.set(
            self.target_binding_visits
                .get()
                .saturating_add(bindings.len()),
        );
        bindings
            .iter()
            .filter(|binding| match &edge.kind {
                RustImportEdgeKind::Named { imported_name, .. }
                | RustImportEdgeKind::Unnamed { imported_name } => binding.name == *imported_name,
                RustImportEdgeKind::Namespace { .. } | RustImportEdgeKind::Glob => true,
                RustImportEdgeKind::Qualified(_) => false,
            })
            .map(|binding| (edge_target_identity(edge, binding), binding.clone()))
            .collect()
    }

    /// The domain an imported name carries in the importing module, or `None`
    /// when the import cannot see it at all.
    pub(crate) fn effective_import_domain(
        &self,
        target: &RustSymbolIdentity,
        domain: &Domain,
        edge: &RustImportEdge,
    ) -> Result<Option<Domain>, RustCargoRouteError> {
        // A module-private alias may flow into descendant modules, including
        // modules backed by another file, but two files are never the same
        // module: without this guard lib.rs and main.rs collapse to one key.
        if matches!(domain, Domain::Module(module)
            if *module == target.module
                && *module == edge.importer_module
                && target.file != edge.importer)
        {
            return Ok(None);
        }
        if self
            .effective_module_domains_of(&edge.target_module)?
            .as_ref()
            .as_ref()
            .is_some_and(|domains| {
                !domains
                    .iter()
                    .any(|domain| domain.contains_module(&edge.importer_module))
            })
        {
            return Ok(None);
        }
        let Some(effective) = imported_identity_domain(target, domain, edge) else {
            return Ok(None);
        };
        Ok(effective
            .contains_module(&edge.importer_module)
            .then_some(effective))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn origin_routes_for_point(
        &self,
        file: &ProjectFile,
        module: &ModuleKey,
        byte: usize,
        segments: &[&str],
        namespace: RustReferenceNamespace,
        provenance_admitted: impl Fn(RustRouteProvenance) -> bool,
    ) -> Result<Vec<RustOriginRoute>, RustCargoRouteError> {
        self.origin_routes_for_path(
            file,
            module,
            segments,
            namespace,
            |extent| extent.contains(byte),
            provenance_admitted,
        )
    }

    pub(crate) fn origin_routes_for_module_name(
        &self,
        file: &ProjectFile,
        module: &ModuleKey,
        name: &str,
        namespace: RustReferenceNamespace,
    ) -> Result<Vec<RustOriginRoute>, RustCargoRouteError> {
        self.origin_routes_for_path(file, module, &[name], namespace, |_| true, |_| true)
    }

    fn origin_routes_for_path(
        &self,
        file: &ProjectFile,
        module: &ModuleKey,
        segments: &[&str],
        namespace: RustReferenceNamespace,
        extent_admitted: impl Fn(&RustImportExtent) -> bool,
        provenance_admitted: impl Fn(RustRouteProvenance) -> bool,
    ) -> Result<Vec<RustOriginRoute>, RustCargoRouteError> {
        let edges = self.forward_import_edges_selected(file, |binding| {
            if binding.importer_module != *module || !extent_admitted(&binding.extent) {
                return None;
            }
            match segments {
                [_] if binding.local_name.is_glob() => Some(ImportEdgeSelection::Glob),
                [name] if !binding.is_extern_crate && binding.local_name.named() == Some(*name) => {
                    Some(ImportEdgeSelection::Named)
                }
                [alias, _] if binding.local_name.named() == Some(*alias) => {
                    Some(ImportEdgeSelection::Namespace)
                }
                _ => None,
            }
        })?;
        let mut routes = Vec::new();
        for edge in edges.iter() {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            if edge.importer_module != *module
                || !extent_admitted(&edge.extent)
                || !provenance_admitted(edge.provenance)
            {
                continue;
            }
            let name = match (&edge.kind, segments) {
                (
                    RustImportEdgeKind::Named {
                        local_name,
                        imported_name,
                    },
                    [name],
                ) if local_name == *name => imported_name.as_str(),
                (RustImportEdgeKind::Namespace { local_name }, [alias, name])
                    if local_name == *alias =>
                {
                    *name
                }
                (RustImportEdgeKind::Glob, [name]) => *name,
                _ => continue,
            };
            for concrete in Self::binding_namespaces(namespace) {
                let bindings = self.bindings_at_name(edge, name, concrete)?;
                for (target, binding) in self.collect_edge_targets(edge, &bindings) {
                    if let Some(route) = self.origin_route(edge, &target, binding)? {
                        routes.push(route);
                    }
                }
            }
        }
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(routes)
    }

    fn binding_namespaces(
        namespace: RustReferenceNamespace,
    ) -> impl Iterator<Item = RustSymbolNamespace> {
        use RustSymbolNamespace::{Macro, Module, Type, Value};
        [Type, Value, Macro, Module]
            .into_iter()
            .filter(move |kind| kind.accepts(namespace))
    }

    /// Resolve every selected authored route eagerly using the full walk's
    /// edge producer. Alias resolution still reads the original import facts,
    /// including binders that cannot themselves supply the demanded name.
    /// No workspace edge is a valid outcome, for example for a library import.
    fn forward_import_edges_selected(
        &self,
        file: &ProjectFile,
        select: impl Fn(&RustImportBinding) -> Option<ImportEdgeSelection>,
    ) -> Result<Vec<RustImportEdge>, RustCargoRouteError> {
        self.analyzer.record_import_binding_inputs(file)?;
        let mut edges = Vec::new();
        for (ordinal, binding) in self.queries.import_bindings_of(file)?.iter().enumerate() {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            let Some(selection) = select(binding) else {
                continue;
            };
            self.append_forward_import_edges(
                file,
                u32::try_from(ordinal).expect("one Rust file cannot contain more than u32 imports"),
                binding,
                selection,
                &mut edges,
            )?;
        }
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(edges)
    }

    /// Presence in the old file-wide route bucket suppresses the bare
    /// reference-context fallback, even across lexical extents and namespaces.
    pub fn has_any_origin_route_for_first_segment(
        &self,
        file: &ProjectFile,
        name: &str,
    ) -> Result<bool, RustCargoRouteError> {
        let edges = self.forward_import_edges_selected(file, |binding| {
            (binding.local_name.is_glob() || binding.local_name.named() == Some(name))
                .then_some(ImportEdgeSelection::All)
        })?;
        for edge in edges.iter() {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            let imported = match &edge.kind {
                RustImportEdgeKind::Named {
                    local_name,
                    imported_name,
                } if local_name == name => imported_name,
                RustImportEdgeKind::Glob => name,
                RustImportEdgeKind::Namespace { local_name } if local_name == name => {
                    let bindings = self.bindings_at(&edge.target_file, &edge.target_module)?;
                    if self.edge_has_visible_binding(edge, &bindings)? {
                        return Ok(true);
                    }
                    continue;
                }
                _ => continue,
            };
            for concrete in Self::binding_namespaces(RustReferenceNamespace::Any) {
                let bindings = self.bindings_at_name(edge, imported, concrete)?;
                if self.edge_has_visible_binding(edge, &bindings)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn edge_has_visible_binding(
        &self,
        edge: &RustImportEdge,
        bindings: &[RustModuleBinding],
    ) -> Result<bool, RustCargoRouteError> {
        for binding in bindings {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            if self
                .effective_import_domain(
                    &edge_target_identity(edge, binding),
                    &binding.domain,
                    edge,
                )?
                .is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn origin_route(
        &self,
        edge: &RustImportEdge,
        target: &RustSymbolIdentity,
        binding: RustModuleBinding,
    ) -> Result<Option<RustOriginRoute>, RustCargoRouteError> {
        let Some(domain) = self.effective_import_domain(target, &binding.domain, edge)? else {
            return Ok(None);
        };
        let path = match &edge.kind {
            RustImportEdgeKind::Named { local_name, .. } => vec![local_name.clone()],
            RustImportEdgeKind::Namespace { local_name } => {
                vec![local_name.clone(), target.name.clone()]
            }
            RustImportEdgeKind::Glob => vec![target.name.clone()],
            RustImportEdgeKind::Unnamed { .. } => return Ok(None),
            RustImportEdgeKind::Qualified(path) => path.clone(),
        };
        Ok(Some(RustOriginRoute {
            import_ordinal: edge.import_ordinal,
            importer_module: edge.importer_module.clone(),
            extent: edge.extent.clone(),
            path,
            is_glob_import: matches!(&edge.kind, RustImportEdgeKind::Glob),
            namespace: target.namespace,
            origin: binding.origin,
            domain,
            route_files: binding.route_files,
            provenance: edge.provenance,
            cfg_condition: edge.cfg_condition.clone(),
        }))
    }

    /// `origin_routes_by_file`: the paths one file can write to reach a
    /// declaration, keyed by the path's first segment.
    pub fn origin_routes_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Walked<OriginRouteMap>, RustCargoRouteError> {
        brokk_bifrost_core::profile_count!("origin_routes_of.calls", 1);
        self.cached_walk(
            |c| &c.origin_routes,
            file,
            || {
                let mut routes: OriginRouteMap = HashMap::default();
                for edge in self.forward_import_edges_of(file)?.iter() {
                    if self.cancelled() {
                        break;
                    }
                    for (target, binding) in self.edge_targets(edge)? {
                        if let Some(route) = self.origin_route(edge, &target, binding)? {
                            routes.entry(route.path[0].clone()).or_default().push(route);
                        }
                    }
                }
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                Ok(WalkFill::settled(routes))
            },
        )
    }

    // --------------------------------------------------------- macro scopes

    /// Structured `#[macro_use]` candidates for one bare invocation.
    ///
    /// The module route reuses the exact scope-edge walk. The extern-crate
    /// route reuses the existing imported-declaration walk, but records which
    /// binding and dependency route selected the macro. Neither route expands
    /// a macro or infers visibility from an unresolved candidate.
    pub fn macro_use_invocation_candidates_named(
        &self,
        file: &ProjectFile,
        name: &str,
        byte: usize,
    ) -> Result<Vec<RustMacroInvocationCandidate>, RustCargoRouteError> {
        let mut module_candidates = Vec::new();
        let Some(scope) =
            self.queries
                .module_at_byte(file, byte)?
                .map(|module| RustMacroScopeKey {
                    file: file.clone(),
                    module,
                })
        else {
            return Ok(Vec::new());
        };
        let declarations = self.macro_declarations_named(name)?;
        // Read the site's routes only when there is a candidate to check.
        let site_roots = (!declarations.is_empty())
            .then(|| self.macro_visibility_roots(file))
            .flatten();
        for declaration in declarations {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            // A declaration whose crate or textual scope cannot reach the site
            // has no `#[macro_use]` route here either; skip its module walk.
            if !self.macro_declaration_may_be_visible_from(
                file,
                site_roots.as_deref(),
                &declaration,
            )? {
                continue;
            }
            let identity = match self.macro_identity_of(&declaration)? {
                Some(identity) => identity,
                None => continue,
            };
            if let Some(route) = self.macro_use_module_route_of(&declaration, &scope, byte)? {
                module_candidates.push(RustMacroInvocationCandidate {
                    identity,
                    route,
                    provenance: RustRouteProvenance::Local,
                });
            }
        }

        let mut candidates = module_candidates;
        let extern_crate_candidates = self.macro_use_extern_crate_candidates_named(file, name)?;
        candidates.extend(extern_crate_candidates);
        candidates.sort_by(|left, right| {
            left.identity
                .file
                .cmp(&right.identity.file)
                .then_with(|| left.provenance.cmp(&right.provenance))
        });
        candidates.dedup();
        Ok(candidates)
    }

    /// Whether the selected crate targets provide Rust's standard macro
    /// prelude. Prelude macro names are compiler/library imports rather than
    /// source declarations, so they do not appear in `macro_declarations_named`.
    /// Inspect the selected crate-root syntax at query time; retain no
    /// workspace-wide prelude index.
    pub fn standard_macro_prelude_enabled(
        &self,
        file: &ProjectFile,
    ) -> Result<bool, RustCargoRouteError> {
        // Macro resolution requires a published Cargo target root. The type
        // prover's standalone-root fallback does not establish macro dispatch.
        let routes = self.file_routes(file);
        if routes.target_roots(file).is_empty() {
            // "No target holds this file" is a negative: a partial answer
            // cannot say it, so the prelude question is unavailable.
            return if routes.is_complete() {
                Ok(false)
            } else {
                Err(RustCargoRouteError::Unavailable)
            };
        }
        self.implicit_prelude_contains_type(file, "String")
    }

    /// Read the selected crate roots' prelude controls and any controls in the
    /// current module file. No workspace-wide prelude index is retained.
    pub fn implicit_prelude_contains_type(
        &self,
        file: &ProjectFile,
        name: &str,
    ) -> Result<bool, RustCargoRouteError> {
        let routes = self.file_routes(file);
        let mut roots = routes.target_roots(file);
        if roots.is_empty()
            && !crate::usage::rust_file_is_actual_crate_root_with(self.analyzer, file)?
        {
            // As in standard_macro_prelude_enabled: a partial answer cannot
            // say that no target holds the file.
            return if routes.is_complete() {
                Ok(false)
            } else {
                Err(RustCargoRouteError::Unavailable)
            };
        }
        roots.push(file.clone());
        roots.sort_unstable();
        roots.dedup();
        for root_file in roots {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            let Some(prepared) = self.analyzer.prepared_syntax(self.token, &root_file) else {
                return Err(RustCargoRouteError::Unavailable);
            };
            if !crate::syntax::rust_implicit_prelude_contains_type(
                prepared.tree().root_node(),
                prepared.source(),
                name,
            ) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Structured candidates from selected synthetic-std roots and exact
    /// `#[macro_use]` routes.
    pub fn selected_macro_invocation_candidates_named(
        &self,
        seeds: &RustBindingSeeds,
        file: &ProjectFile,
        name: &str,
        byte: usize,
    ) -> Result<Vec<RustMacroInvocationCandidate>, RustCargoRouteError> {
        let mut candidates = self.macro_use_invocation_candidates_named(file, name, byte)?;
        let implicit_prelude_enabled =
            self.analyzer
                .prepared_syntax(self.token, file)
                .is_some_and(|prepared| {
                    crate::syntax::rust_implicit_prelude_contains_type(
                        prepared.tree().root_node(),
                        prepared.source(),
                        "Option",
                    )
                });
        // The standard prelude is selected only when no unindexed
        // `#[macro_use] extern crate` could export the same name ahead of it.
        if !implicit_prelude_enabled || !self.unenumerated_macro_use_extern_crates(file)?.is_empty()
        {
            return Ok(candidates);
        }
        for root in seeds.roots().filter(|root| {
            root.is_macro()
                && root.identifier() == name
                && root.is_synthetic()
                && rust_crate_root_package_with(self.analyzer.crate_naming_caches(), root.source())
                    == "std"
        }) {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            let Some(identity) = self.identity_of(root)? else {
                continue;
            };
            candidates.push(RustMacroInvocationCandidate {
                identity,
                route: RustMacroInvocationRoute::SelectedPrelude,
                provenance: RustRouteProvenance::CurrentLibrary,
            });
        }
        Ok(candidates)
    }

    /// Resolve one invocation without flattening cancellation into absence.
    pub fn resolve_selected_macro_invocation(
        &self,
        seeds: &RustBindingSeeds,
        file: &ProjectFile,
        name: &str,
        byte: usize,
    ) -> Result<RustMacroInvocationResolution, RustCargoRouteError> {
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        let candidates =
            self.selected_macro_invocation_candidates_named(seeds, file, name, byte)?;
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(seeds.resolve_macro_invocation_targets(&candidates))
    }

    /// Every crate-root `#[macro_use] extern crate` binding that reaches `file`,
    /// with the crate root that holds it. `#[macro_use]` on an extern crate is
    /// only legal at the crate root, so these are all the bindings that can put
    /// a crate's macros into `file`'s macro-use prelude.
    fn macro_use_extern_crate_bindings(
        &self,
        file: &ProjectFile,
    ) -> Result<Vec<(ProjectFile, RustImportBinding)>, RustCargoRouteError> {
        let mut bindings = Vec::new();
        for root in self.owner_roots_of(file)?.iter() {
            let Some(root_module) = self.queries.module_at_byte(root, 0)? else {
                continue;
            };
            bindings.extend(
                self.queries
                    .import_bindings_of(root)?
                    .iter()
                    .filter(|binding| {
                        binding.is_extern_crate
                            && binding.is_macro_use
                            && !binding.extent.is_local_only()
                            && binding.importer_module == root_module
                    })
                    .map(|binding| (root.clone(), binding.clone())),
            );
        }
        Ok(bindings)
    }

    /// The crates named by a `#[macro_use] extern crate` that reaches `file`
    /// and whose macro exports this walk cannot enumerate: no indexed source
    /// backs the crate (a registry dependency, an unresolved name). Its macros
    /// are unknown, so it might export a macro that shadows a standard-prelude
    /// macro of the same name, and a standard identity is not proven while any
    /// such crate is in scope. `std`, `core` and `alloc` export the standard
    /// macros themselves. A crate with indexed source is enumerable: its
    /// `#[macro_export]` macros are found by `macro_use_extern_crate_candidates_named`.
    pub fn unenumerated_macro_use_extern_crates(
        &self,
        file: &ProjectFile,
    ) -> Result<Vec<String>, RustCargoRouteError> {
        let mut unenumerated = Vec::new();
        for (root, binding) in self.macro_use_extern_crate_bindings(file)? {
            if let [name] = binding.path.as_slice()
                && matches!(name.as_str(), "std" | "core" | "alloc")
                && !self
                    .analyzer
                    .selected_declares_non_standard_dependency(&root, name)?
            {
                continue;
            }
            if self
                .resolve_segments(&root, &binding.owner_module, &binding.path)?
                .is_empty()
            {
                unenumerated.push(binding.path.join("::"));
            }
        }
        unenumerated.sort_unstable();
        unenumerated.dedup();
        Ok(unenumerated)
    }

    fn macro_use_extern_crate_candidates_named(
        &self,
        file: &ProjectFile,
        name: &str,
    ) -> Result<Vec<RustMacroInvocationCandidate>, RustCargoRouteError> {
        let mut candidates = Vec::new();
        // `#[macro_use] extern crate` imports every `#[macro_export]` macro of the
        // crate. Such a macro lives at the crate root wherever it is defined, and
        // the export index lists items, not macro_rules! definitions, so name the
        // exporting declarations directly. Without them a dependency's matches!
        // was invisible here and the call read as the standard macro (#11251).
        let named_macros = self.macro_declarations_named(name)?;
        for (root, binding) in self.macro_use_extern_crate_bindings(file)? {
            let root = &root;
            let binding = &binding;
            for route in self.resolve_segments(root, &binding.owner_module, &binding.path)? {
                for declaration in &named_macros {
                    let Some(identity) = self.macro_identity_of(declaration)? else {
                        continue;
                    };
                    if identity.module.crate_root == route.target_module.crate_root
                        && is_rust_macro_export_declaration(self.analyzer, declaration)?
                    {
                        candidates.push(RustMacroInvocationCandidate {
                            identity,
                            route: RustMacroInvocationRoute::MacroUseExternCrate {
                                crate_root: root.clone(),
                                importer_module: binding.importer_module.clone(),
                                extent: binding.extent.clone(),
                            },
                            provenance: route.provenance,
                        });
                    }
                }
                let module_files = [route.target_file];
                let exports = self
                    .export_targets_from_files(self.analyzer, &module_files, name)?
                    .ok_or(RustCargoRouteError::Cancelled)?;
                for (target_file, target_name) in exports {
                    for declaration in
                        self.analyzer
                            .declarations(&target_file)
                            .iter()
                            .filter(|candidate| {
                                candidate.identifier() == target_name && candidate.is_macro()
                            })
                    {
                        let Some(identity) = self.macro_identity_of(declaration)? else {
                            continue;
                        };
                        candidates.push(RustMacroInvocationCandidate {
                            identity,
                            route: RustMacroInvocationRoute::MacroUseExternCrate {
                                crate_root: root.clone(),
                                importer_module: binding.importer_module.clone(),
                                extent: binding.extent.clone(),
                            },
                            provenance: route.provenance,
                        });
                    }
                }
            }
        }
        Ok(candidates)
    }

    /// Base module key under which out-of-root external `mod` children of
    /// `file` attach for one of `file`'s root identities. A crate root whose
    /// physical root carries a file stem (`src/main.rs` -> `pkg.main`,
    /// `build.rs` -> `pkg.build`) places its external submodules directly below
    /// its crate root (`pkg::child`), matching `rust_container_placement_prefixes`.
    fn macro_scope_submodule_base(
        &self,
        file: &ProjectFile,
        root_module: &ModuleKey,
        physical_root: &ModuleKey,
    ) -> ModuleKey {
        if *root_module == *physical_root
            && !root_module.components.is_empty()
            && self.is_actual_crate_root(file)
        {
            ModuleKey {
                crate_root: root_module.crate_root.clone(),
                components: Vec::new(),
            }
        } else {
            root_module.clone()
        }
    }

    /// Module roots under which `file` can appear in the macro scope graph: its
    /// physical path identity plus every transitive `#[path]` / external `mod`
    /// mount targeting `file`.
    fn macro_scope_root_modules_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Vec<ModuleKey>, RustCargoRouteError> {
        let mut visiting = HashSet::default();
        self.collect_macro_scope_root_modules(file, &mut visiting)
    }

    fn collect_macro_scope_root_modules(
        &self,
        file: &ProjectFile,
        visiting: &mut HashSet<ProjectFile>,
    ) -> Result<Vec<ModuleKey>, RustCargoRouteError> {
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        let physical_root = self
            .queries
            .module_key_of(file, &self.queries.path_identity_of(file).package);
        let mut roots = vec![physical_root];
        if !visiting.insert(file.clone()) {
            return Ok(roots);
        }
        let result = (|| -> Result<Vec<ModuleKey>, RustCargoRouteError> {
            let (targeting, complete) = self.module_declarations_targeting(file);
            if !complete {
                return Err(RustCargoRouteError::Unavailable);
            }
            for declaration in &targeting {
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                if declaration.declaring_file == *file
                    || !self.owners_intersect(&declaration.declaring_file, file)?
                {
                    continue;
                }
                if visiting.contains(&declaration.declaring_file) {
                    continue;
                }
                let parent_physical_root = self.queries.module_key_of(
                    &declaration.declaring_file,
                    &self
                        .queries
                        .path_identity_of(&declaration.declaring_file)
                        .package,
                );
                let parent_roots =
                    self.collect_macro_scope_root_modules(&declaration.declaring_file, visiting)?;
                for declared in &declaration.declared_modules {
                    let suffix = brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
                        brokk_bifrost_core::analyzer::Language::Rust,
                        &declared.module_suffix,
                    );
                    if suffix.is_empty() {
                        continue;
                    }
                    for parent_root in &parent_roots {
                        let base = self.macro_scope_submodule_base(
                            &declaration.declaring_file,
                            parent_root,
                            &parent_physical_root,
                        );
                        roots.push(base.with_suffix(&suffix));
                    }
                }
            }
            roots.sort_by(|left, right| {
                left.crate_root
                    .cmp(&right.crate_root)
                    .then_with(|| left.components.cmp(&right.components))
            });
            roots.dedup();
            Ok(roots)
        })();
        visiting.remove(file);
        result
    }

    /// One file's macro scope edges: the `mod` items it declares, with the
    /// bytes at which each becomes visible and whether it imports macros.
    ///
    /// The v1 build produced these for every file up front, which meant opening
    /// every syntax tree in the workspace. Splitting the pass per file is what
    /// makes the macro walk pay only for the files it reaches.
    pub fn macro_scope_edges_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Walked<Vec<RustMacroScopeEdge>>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.macro_scope_edges,
            file,
            || {
                let mut edges = Vec::new();
                let physical_root = self
                    .queries
                    .module_key_of(file, &self.queries.path_identity_of(file).package);
                let root_modules = self.macro_scope_root_modules_of(file)?;
                if let Some(prepared) = self.analyzer.prepared_syntax(self.token, file) {
                    let source = prepared.source();
                    let mut pending = root_modules
                        .iter()
                        .cloned()
                        .map(|root_module| (prepared.tree().root_node(), root_module))
                        .collect::<Vec<_>>();
                    while let Some((node, owner)) = pending.pop() {
                        if self.cancelled() {
                            break;
                        }
                        let mut cursor = node.walk();
                        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
                        for child in children.into_iter().rev() {
                            if child.kind() != "mod_item" {
                                pending.push((child, owner.clone()));
                                continue;
                            }
                            let Some(name) = child.child_by_field_name("name").and_then(|name| {
                                source
                                    .get(name.start_byte()..name.end_byte())
                                    .map(str::trim)
                                    .map(strip_raw_identifier_prefix)
                                    .filter(|name| !name.is_empty())
                            }) else {
                                continue;
                            };
                            let child_module = owner.with_suffix(&[name.to_string()]);
                            let parent = RustMacroScopeKey {
                                file: file.clone(),
                                module: owner.clone(),
                            };
                            let declared_macro_use = rust_mod_item_has_macro_use(child, source);
                            if let Some(body) = child.child_by_field_name("body") {
                                edges.push(RustMacroScopeEdge {
                                    parent,
                                    child: RustMacroScopeKey {
                                        file: file.clone(),
                                        module: child_module.clone(),
                                    },
                                    declaration_start: child.start_byte(),
                                    visibility_start: child.end_byte(),
                                    macro_use: if declared_macro_use {
                                        RustMacroUseForm::Yes
                                    } else {
                                        RustMacroUseForm::No
                                    },
                                });
                                pending.push((body, child_module));
                                continue;
                            }
                            for child_file in self.files_for_module(&child_module).iter() {
                                if child_file == file || !self.owners_intersect(file, child_file)? {
                                    continue;
                                }
                                // The child file's own root can make the mount a
                                // `macro_use` one (#15837); a root that may is a
                                // possible import, which a macro visibility proof
                                // must not rule out and a target must not use.
                                let macro_use = if declared_macro_use {
                                    RustMacroUseForm::Yes
                                } else {
                                    self.root_macro_use_form_of(child_file)
                                };
                                edges.push(RustMacroScopeEdge {
                                    parent: parent.clone(),
                                    child: RustMacroScopeKey {
                                        file: child_file.clone(),
                                        module: child_module.clone(),
                                    },
                                    declaration_start: child.start_byte(),
                                    visibility_start: child.end_byte(),
                                    macro_use,
                                });
                            }
                        }
                    }
                }
                // Passthrough item macros can introduce external `mod` items that are
                // absent from the declaring file's syntax tree. Cargo route
                // composition has recovered those edges structurally; merge them into
                // this same scope graph so declaration order and `#[macro_use]` remain
                // authoritative for generated modules too.
                let (declarations, complete) = self.module_declarations_declared_in(file);
                if !complete {
                    return Err(RustCargoRouteError::Unavailable);
                }
                for declaration in &declarations {
                    if !self.owners_intersect(file, &declaration.target_file)? {
                        continue;
                    }
                    let physical_child_module = self.queries.module_key_of(
                        &declaration.target_file,
                        &self
                            .queries
                            .path_identity_of(&declaration.target_file)
                            .package,
                    );
                    // Mounted `#[path]` targets carry their declared module
                    // identity under each root placement of `file` rather than
                    // only its physical path identity (#14928). Each merged
                    // declaration retains its own byte offset and `#[macro_use]`
                    // metadata so sibling `#[path]` mounts of the same file do
                    // not share declaration order or macro-use imports.
                    let mut emitted_declared = false;
                    for declared in &declaration.declared_modules {
                        let suffix = brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
                            brokk_bifrost_core::analyzer::Language::Rust,
                            &declared.module_suffix,
                        );
                        if let Some((_mod_name, inline_prefix)) = suffix.split_last() {
                            emitted_declared = true;
                            for root_module in &root_modules {
                                let parent_module = root_module.with_suffix(inline_prefix);
                                let parent = RustMacroScopeKey {
                                    file: file.clone(),
                                    module: parent_module,
                                };
                                let child_base = self.macro_scope_submodule_base(
                                    file,
                                    root_module,
                                    &physical_root,
                                );
                                let mounted_child = child_base.with_suffix(&suffix);
                                edges.push(RustMacroScopeEdge {
                                    parent: parent.clone(),
                                    child: RustMacroScopeKey {
                                        file: declaration.target_file.clone(),
                                        module: mounted_child.clone(),
                                    },
                                    declaration_start: declared.declaration_start_byte,
                                    visibility_start: declared.visibility_start_byte,
                                    macro_use: declared.macro_use,
                                });
                                // Shared target-dir submodules (e.g. `tests/common/mod.rs`
                                // mounted as `mod common;` from `tests/t.rs`) keep their
                                // physical path identity whose module components match the
                                // mounted child under the target's parent directory root.
                                if physical_child_module != mounted_child
                                    && physical_child_module.components == mounted_child.components
                                {
                                    edges.push(RustMacroScopeEdge {
                                        parent,
                                        child: RustMacroScopeKey {
                                            file: declaration.target_file.clone(),
                                            module: physical_child_module.clone(),
                                        },
                                        declaration_start: declared.declaration_start_byte,
                                        visibility_start: declared.visibility_start_byte,
                                        macro_use: declared.macro_use,
                                    });
                                }
                            }
                        }
                    }
                    if !emitted_declared {
                        let parent_module = self
                            .queries
                            .module_key_of(file, &declaration.declaring_module);
                        edges.push(RustMacroScopeEdge {
                            parent: RustMacroScopeKey {
                                file: file.clone(),
                                module: parent_module,
                            },
                            child: RustMacroScopeKey {
                                file: declaration.target_file.clone(),
                                module: physical_child_module,
                            },
                            declaration_start: declaration.declaration_start_byte,
                            visibility_start: declaration.visibility_start_byte,
                            macro_use: declaration.macro_use,
                        });
                    }
                }
                edges.sort_by(|left, right| {
                    left.parent
                        .file
                        .cmp(&right.parent.file)
                        .then_with(|| {
                            left.parent
                                .module
                                .crate_root
                                .cmp(&right.parent.module.crate_root)
                                .then_with(|| {
                                    left.parent
                                        .module
                                        .components
                                        .cmp(&right.parent.module.components)
                                })
                        })
                        .then_with(|| left.child.file.cmp(&right.child.file))
                        .then_with(|| {
                            left.child
                                .module
                                .crate_root
                                .cmp(&right.child.module.crate_root)
                                .then_with(|| {
                                    left.child
                                        .module
                                        .components
                                        .cmp(&right.child.module.components)
                                })
                        })
                        .then_with(|| left.declaration_start.cmp(&right.declaration_start))
                        .then_with(|| left.visibility_start.cmp(&right.visibility_start))
                        .then_with(|| left.macro_use.cmp(&right.macro_use))
                });
                edges.dedup_by(|left, right| {
                    left.parent == right.parent
                        && left.child == right.child
                        && left.declaration_start == right.declaration_start
                        && left.visibility_start == right.visibility_start
                        && left.macro_use == right.macro_use
                });
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                Ok(WalkFill::settled(edges))
            },
        )
    }

    /// Find the structured route that admits a macro at one invocation scope.
    ///
    /// This repeats the stateful walk in `macro_visible_ranges_of` with the
    /// admitting edge retained. The two walks keep the same guards: a child
    /// imports macros only at its visibility byte, and a descendant module
    /// admits its parent's macros only after that module starts.
    fn macro_use_module_route_of(
        &self,
        declaration: &CodeUnit,
        caller_scope: &RustMacroScopeKey,
        caller_byte: usize,
    ) -> Result<Option<RustMacroInvocationRoute>, RustCargoRouteError> {
        let Some(identity) = self.macro_identity_of(declaration)? else {
            return Ok(None);
        };
        let Some(definition_end) = self
            .analyzer
            .ranges(declaration)
            .into_iter()
            .map(|range| range.end_byte)
            .min()
        else {
            return Ok(None);
        };
        let mut possible = None;
        let mut visited = HashSet::default();
        let mut pending = vec![(
            RustMacroScopeKey {
                file: identity.file.clone(),
                module: identity.module.clone(),
            },
            definition_end,
            RustMacroInvocationRoute::LocalModule {
                scope: RustMacroScopeKey {
                    file: identity.file.clone(),
                    module: identity.module.clone(),
                },
            },
        )];
        while let Some((scope, visible_after, arrival_route)) = pending.pop() {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            let arrived_possibly = matches!(
                arrival_route,
                RustMacroInvocationRoute::PossibleMacroUseModule { .. }
            );
            if !visited.insert((scope.clone(), visible_after, arrived_possibly)) {
                continue;
            }
            let shadow_start =
                self.macro_shadow_start(declaration, &scope, &identity.name, visible_after)?;
            if scope == *caller_scope && visible_after <= caller_byte && caller_byte < shadow_start
            {
                // A certain route wins over a possible one; keep looking
                // until one is found or the walk ends.
                if arrived_possibly {
                    possible.get_or_insert(arrival_route);
                    continue;
                }
                return Ok(Some(arrival_route));
            }
            for edge in self.macro_scope_edges_into(&scope)? {
                if edge.macro_use != RustMacroUseForm::No && edge.visibility_start < shadow_start {
                    let route = if edge.macro_use == RustMacroUseForm::Possible || arrived_possibly
                    {
                        RustMacroInvocationRoute::PossibleMacroUseModule {
                            declaration_start: edge.declaration_start,
                            visibility_start: edge.visibility_start,
                            parent: edge.parent.clone(),
                            child: edge.child,
                        }
                    } else {
                        RustMacroInvocationRoute::MacroUseModule {
                            declaration_start: edge.declaration_start,
                            visibility_start: edge.visibility_start,
                            parent: edge.parent.clone(),
                            child: edge.child,
                        }
                    };
                    pending.push((edge.parent, edge.visibility_start, route));
                }
            }
            for edge in self.macro_scope_edges_out_of(&scope)? {
                if edge.declaration_start >= visible_after && edge.declaration_start < shadow_start
                {
                    pending.push((edge.child.clone(), 0, arrival_route.clone()));
                }
            }
        }
        Ok(possible)
    }

    /// Scope edges whose child is `scope`. An inline module's parent is in the
    /// same file; a file-backed module's parent is one of the files backing the
    /// module above it, or any file declaring a `#[path = "..."] mod` that
    /// targets `scope.file`.
    fn macro_scope_edges_into(
        &self,
        scope: &RustMacroScopeKey,
    ) -> Result<Vec<RustMacroScopeEdge>, RustCargoRouteError> {
        let mut declaring: Vec<ProjectFile> = vec![scope.file.clone()];
        if let Some(parent) = scope.module.parent() {
            declaring.extend(self.files_for_module(&parent).iter().cloned());
        }
        let (targeting, targeting_complete) = self.module_declarations_targeting(&scope.file);
        if !targeting_complete {
            return Err(RustCargoRouteError::Unavailable);
        }
        declaring.extend(
            targeting
                .into_iter()
                .map(|declaration| declaration.declaring_file),
        );
        declaring.sort();
        declaring.dedup();
        let mut edges = Vec::new();
        for file in declaring {
            edges.extend(
                self.macro_scope_edges_of(&file)?
                    .iter()
                    .filter(|edge| edge.child == *scope)
                    .cloned(),
            );
        }
        Ok(edges)
    }

    fn macro_scope_edges_out_of(
        &self,
        scope: &RustMacroScopeKey,
    ) -> Result<Vec<RustMacroScopeEdge>, RustCargoRouteError> {
        Ok(self
            .macro_scope_edges_of(&scope.file)?
            .iter()
            .filter(|edge| edge.parent == *scope)
            .cloned()
            .collect())
    }

    /// The macro-namespace identity a declaration introduces, if it is a macro
    /// at module scope at all.
    fn macro_identity_of(
        &self,
        declaration: &CodeUnit,
    ) -> Result<Option<RustSymbolIdentity>, RustCargoRouteError> {
        Ok(self
            .queries
            .declaration_facts_of(declaration.source())?
            .identities
            .iter()
            .find(|(candidate, identity)| {
                candidate == declaration && identity.namespace == RustSymbolNamespace::Macro
            })
            .map(|(_, identity)| identity.clone()))
    }

    fn macro_definitions_in_scope(
        &self,
        scope: &RustMacroScopeKey,
        name: &str,
    ) -> Result<Vec<(CodeUnit, usize)>, RustCargoRouteError> {
        Ok(self
            .queries
            .declaration_facts_of(&scope.file)?
            .identities
            .iter()
            .filter(|(_, identity)| {
                identity.namespace == RustSymbolNamespace::Macro
                    && identity.module == scope.module
                    && identity.name == name
            })
            .filter_map(|(declaration, _)| {
                self.analyzer
                    .ranges(declaration)
                    .into_iter()
                    .map(|range| range.start_byte)
                    .min()
                    .map(|start| (declaration.clone(), start))
            })
            .collect())
    }

    fn macro_shadow_start(
        &self,
        declaration: &CodeUnit,
        scope: &RustMacroScopeKey,
        name: &str,
        visible_after: usize,
    ) -> Result<usize, RustCargoRouteError> {
        Ok(self
            .macro_definitions_in_scope(scope, name)?
            .into_iter()
            .filter(|(candidate, start)| candidate != declaration && *start >= visible_after)
            .map(|(_, start)| start)
            .min()
            .unwrap_or(usize::MAX))
    }

    /// `macro_visible_ranges` for one macro: the byte ranges in which it is in
    /// scope, per scope, walking its own scope graph outward instead of
    /// building every macro's ranges up front.
    pub fn macro_visible_ranges_of(
        &self,
        declaration: &CodeUnit,
    ) -> Result<Walked<RustMacroScopeRanges>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.macro_visible_ranges,
            declaration,
            || {
                let mut visible: RustMacroScopeRanges = HashMap::default();
                if let Some(identity) = self.macro_identity_of(declaration)?
                    && let Some(definition_end) = self
                        .analyzer
                        .ranges(declaration)
                        .into_iter()
                        .map(|range| range.end_byte)
                        .min()
                {
                    let mut visited = HashSet::default();
                    let mut pending = vec![(
                        RustMacroScopeKey {
                            file: identity.file.clone(),
                            module: identity.module.clone(),
                        },
                        definition_end,
                    )];
                    while let Some((scope, visible_after)) = pending.pop() {
                        if self.cancelled() {
                            break;
                        }
                        if !visited.insert((scope.clone(), visible_after)) {
                            continue;
                        }
                        let shadow_start = self.macro_shadow_start(
                            declaration,
                            &scope,
                            &identity.name,
                            visible_after,
                        )?;
                        visible
                            .entry(scope.clone())
                            .or_default()
                            .push((visible_after, shadow_start));
                        pending.extend(
                            self.macro_scope_edges_into(&scope)?
                                .into_iter()
                                .filter(|edge| {
                                    edge.macro_use != RustMacroUseForm::No
                                        && edge.visibility_start < shadow_start
                                })
                                .map(|edge| (edge.parent, edge.visibility_start)),
                        );
                        pending.extend(
                            self.macro_scope_edges_out_of(&scope)?
                                .into_iter()
                                .filter(|edge| {
                                    edge.declaration_start >= visible_after
                                        && edge.declaration_start < shadow_start
                                })
                                .map(|edge| (edge.child, 0)),
                        );
                    }
                }
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                Ok(WalkFill::settled(visible))
            },
        )
    }

    fn declaration_identity_from_facts(
        facts: &[(CodeUnit, RustSymbolIdentity)],
        declaration: &CodeUnit,
    ) -> Option<RustSymbolIdentity> {
        facts
            .iter()
            .filter(|(candidate, _)| candidate == declaration)
            .map(|(_, identity)| identity.clone())
            .next_back()
    }

    /// The identity one declaration introduces.
    ///
    /// The v1 `declaration_identities` map was a `HashMap<CodeUnit, _>` filled
    /// by `extend`, so a file that produced the same key twice kept the last
    /// entry; taking the last match here reproduces that.
    pub fn identity_of(
        &self,
        declaration: &CodeUnit,
    ) -> Result<Option<RustSymbolIdentity>, RustCargoRouteError> {
        let facts = self.queries.declaration_facts_of(declaration.source())?;
        Ok(Self::declaration_identity_from_facts(
            &facts.identities,
            declaration,
        ))
    }

    /// The exact source declarations that introduce `identity`.
    pub fn declarations_of_identity(
        &self,
        identity: &RustSymbolIdentity,
    ) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
        let facts = self.queries.declaration_facts_of(&identity.file)?;
        Ok(facts
            .identities
            .iter()
            .chain(&facts.value_constructors)
            .filter(|(_, candidate)| candidate == identity)
            .map(|(declaration, _)| declaration.clone())
            .collect())
    }

    /// The value-namespace identity a tuple struct or tuple variant's
    /// constructor introduces.
    pub fn value_constructor_identity_of(
        &self,
        declaration: &CodeUnit,
    ) -> Result<Option<RustSymbolIdentity>, RustCargoRouteError> {
        let facts = self.queries.declaration_facts_of(declaration.source())?;
        Ok(Self::declaration_identity_from_facts(
            &facts.value_constructors,
            declaration,
        ))
    }

    /// `declaration_domains` for one identity: the visibility domains the
    /// declaring file gave it. `None` when that file declares no such identity.
    pub fn declared_domains_of(
        &self,
        identity: &RustSymbolIdentity,
    ) -> Result<Option<Vec<Domain>>, RustCargoRouteError> {
        let facts = self.queries.declaration_facts_of(&identity.file)?;
        Ok(declared_value_for_identity(&facts.domains, identity))
    }

    /// `declaration_cfg_conditions` for one identity: the `#[cfg(...)]`
    /// predicates the declaring file's items for it were written under.
    ///
    /// An identity the declaring file does not carry proves nothing about its
    /// guard, so the caller reads the absent answer as `Unknown` rather than as
    /// `Always`.
    pub fn declared_cfg_conditions_of(
        &self,
        identity: &RustSymbolIdentity,
    ) -> Result<Option<Vec<RustCfgCondition>>, RustCargoRouteError> {
        let facts = self.queries.declaration_facts_of(&identity.file)?;
        Ok(declared_value_for_identity(&facts.cfg_conditions, identity))
    }

    /// The exact visibility-domain/cfg pairs for one declaration identity.
    /// Unlike the separately grouped legacy views, each pair remains attached
    /// to the declaration occurrence that produced it.
    pub fn declared_domain_cfg_occurrences_of(
        &self,
        identity: &RustSymbolIdentity,
    ) -> Result<Option<Vec<(Domain, RustCfgCondition)>>, RustCargoRouteError> {
        let facts = self.queries.declaration_facts_of(&identity.file)?;
        Ok(declared_value_for_identity(
            &facts.domain_cfg_occurrences,
            identity,
        ))
    }

    /// Macro declarations in the workspace named `name`. The v1 lookup scanned
    /// every macro's visible-range entry; this is the store's indexed short-name
    /// lookup plus the per-candidate check that the name really is a macro.
    pub fn macro_declarations_named(
        &self,
        name: &str,
    ) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
        let mut declarations = Vec::new();
        for candidate in self
            .analyzer
            .lookup_candidates_by_identifier(name)
            .into_iter()
            .take_while(|_| !self.cancelled())
        {
            if self.is_analyzed(candidate.source()) && self.macro_identity_of(&candidate)?.is_some()
            {
                declarations.push(candidate);
            }
        }
        if self.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(declarations)
    }
}

fn push_unique(routes: &mut Vec<RustModuleAliasRoute>, route: RustModuleAliasRoute) {
    if !routes.contains(&route) {
        routes.push(route);
    }
}

fn binding_names_module_component(binding: &RustImportBinding, component: &str) -> bool {
    binding
        .path
        .last()
        .is_some_and(|part| crate::imports::rust_binding_name_matches(part, component))
        || (!binding.local_name.is_glob()
            && binding.path.len() > 1
            && crate::imports::rust_binding_name_matches(
                &binding.path[binding.path.len() - 2],
                component,
            ))
}

fn ancestor_relative_import_reaches(
    binding: &RustImportBinding,
    module: &ModuleKey,
    module_path_only: bool,
) -> bool {
    let qualifiers = binding
        .path
        .iter()
        .take_while(|part| matches!(part.as_str(), "self" | "super"));
    let (length, depth) = qualifiers.fold((0, 0), |(length, depth), part| {
        (length + 1, depth + usize::from(part == "super"))
    });
    depth != 0
        && (length == binding.path.len() || (!module_path_only && length + 1 == binding.path.len()))
        && module.contains(&binding.importer_module)
        && module.components.len() + depth == binding.importer_module.components.len()
}

fn binding_could_bind_identity(
    binding: &RustImportBinding,
    identity: &RustSymbolIdentity,
    target_last_components: &HashSet<&str>,
    targets_crate_root: bool,
) -> bool {
    if binding.local_name.is_glob() {
        return true;
    }
    let Some(last) = binding.path.last() else {
        return false;
    };
    if crate::imports::rust_binding_name_matches(last, &identity.name) {
        return true;
    }
    if matches!(binding.local_name, RustImportBindingName::Unnamed) {
        return false;
    }
    let last = strip_raw_identifier_prefix(last);
    matches!(last, "self" | "super" | "crate")
        || target_last_components.contains(last)
        || (targets_crate_root && (binding.is_extern_crate || binding.path.len() == 1))
}

fn edge_target_identity(edge: &RustImportEdge, binding: &RustModuleBinding) -> RustSymbolIdentity {
    RustSymbolIdentity {
        file: edge.target_file.clone(),
        module: edge.target_module.clone(),
        name: binding.name.clone(),
        namespace: binding.namespace,
    }
}

/// Whether a forward import edge binds one identity.
fn edge_binds_identity(edge: &RustImportEdge, identity: &RustSymbolIdentity) -> bool {
    if edge.target_file != identity.file
        || (edge.target_module != identity.module
            && edge.target_module != module_route_for_identity(identity))
    {
        return false;
    }
    match &edge.kind {
        RustImportEdgeKind::Named { imported_name, .. }
        | RustImportEdgeKind::Unnamed { imported_name } => imported_name == &identity.name,
        RustImportEdgeKind::Glob
        | RustImportEdgeKind::Namespace { .. }
        | RustImportEdgeKind::Qualified(_) => true,
    }
}

/// The v1 worklist visited each `(target, origin, domain)` triple once; the
/// same triple reached twice through different edges must not bind twice here
/// either.
fn push_unique_binding(bindings: &mut Vec<RustModuleBinding>, binding: RustModuleBinding) {
    if let Some(existing) = bindings.iter_mut().find(|existing| {
        existing.name == binding.name
            && existing.namespace == binding.namespace
            && existing.origin == binding.origin
            && existing.domain == binding.domain
    }) {
        existing.route_files.extend(binding.route_files);
        existing.route_files.sort();
        existing.route_files.dedup();
    } else {
        bindings.push(binding);
    }
}

fn sort_routes(routes: &mut [RustResolvedModuleRoute]) {
    routes.sort_by(|left, right| {
        left.target_file
            .cmp(&right.target_file)
            .then_with(|| {
                left.target_module
                    .crate_root
                    .cmp(&right.target_module.crate_root)
            })
            .then_with(|| {
                left.target_module
                    .components
                    .cmp(&right.target_module.components)
            })
            .then_with(|| left.provenance.cmp(&right.provenance))
    });
}

/// Declaring-file candidates derived from `file`'s own path.
///
/// `probed_module_files_from_segments` builds a child path as
/// `module_root / segments`, where `module_root` is the declaring file's
/// directory when its stem is `lib`, `main` or `mod` and its directory plus
/// stem otherwise, optionally under a `src` prefix. Inverting that for one
/// child means trying every prefix of the child's own module path as the
/// declaring file's `module_root`, which is four candidate files per level.
fn path_parent_candidates(file: &ProjectFile) -> Vec<ProjectFile> {
    let relative = file.rel_path();
    let Some(stem) = relative.file_stem().and_then(OsStr::to_str) else {
        return Vec::new();
    };
    let directory = relative.parent().unwrap_or(Path::new(""));
    let module_path: PathBuf = if stem == "mod" {
        directory.to_path_buf()
    } else {
        directory.join(stem)
    };
    let components: Vec<&OsStr> = module_path.iter().collect();
    let mut roots: Vec<&[&OsStr]> = vec![components.as_slice()];
    if components.first() == Some(&OsStr::new("src")) {
        roots.push(&components[1..]);
    }
    let mut candidates = Vec::new();
    for base in roots {
        for length in 0..base.len() {
            let mut prefix = PathBuf::new();
            for component in &base[..length] {
                prefix.push(component);
            }
            for declaring_stem in ["lib", "main", "mod"] {
                candidates.push(file.with_rel_path(prefix.join(format!("{declaring_stem}.rs"))));
            }
            if length > 0 {
                candidates.push(file.with_rel_path(prefix.with_extension("rs")));
            }
        }
    }
    candidates
}

fn classify_macro_range_escape_kind(
    declaration: &CodeUnit,
    root: tree_sitter::Node<'_>,
    source: &str,
    range: brokk_bifrost_core::analyzer::Range,
    file_may_reexport: &mut Option<bool>,
) -> MacroEscapeKind {
    let Some(node) = rust_macro_definition_node_at_range(declaration, root, source, range) else {
        return MacroEscapeKind::MayExportCrossCrate;
    };
    if macro_definition_may_export_cross_crate(node, source) {
        return MacroEscapeKind::MayExportCrossCrate;
    }

    let decl_name = strip_raw_identifier_prefix(declaration.identifier());

    // Tier 1: walk ancestors up to `source_file` looking for an inline `mod`
    // or body container that traps this `macro_rules!` inside `decl_file`.
    // Any ancestor with an expandable attribute (procedural attribute macro or
    // `cfg_attr`, excluding plain `#[macro_use]` on a `mod_item`) can rewrite
    // its body to add `#[macro_export]`, so classify as `MayExportCrossCrate`.
    let mut trapped = false;
    let mut current = node;
    while let Some(ancestor) = crate::syntax::parent_outside_attributes(current) {
        let unwrapped = crate::syntax::unwrap_attributes(ancestor);
        if item_has_non_inert_non_builtin_attribute(unwrapped, source)
            || container_has_expandable_inner_attribute(unwrapped, source)
        {
            return MacroEscapeKind::MayExportCrossCrate;
        }
        if !trapped {
            trapped = match unwrapped.kind() {
                "function_item" | "block" | "impl_item" | "trait_item" => {
                    !body_container_has_escape(unwrapped, node, decl_name, source)
                }
                "mod_item" if unwrapped.child_by_field_name("body").is_some() => {
                    !trapping_mod_has_escape(unwrapped, node, decl_name, source)
                }
                _ => false,
            };
        }
        if unwrapped.kind() == "source_file" {
            break;
        }
        current = unwrapped;
    }
    if trapped {
        return MacroEscapeKind::TrappedInDeclaringFile;
    }

    // Tier 2: non-`#[macro_export]` `macro_rules!` can escape the file textually
    // or via same-crate `use`, but cannot cross a crate boundary (`rustc` E0364).
    let may_reexport_via_use =
        *file_may_reexport.get_or_insert_with(|| file_has_item_use_or_macro(root, source));
    MacroEscapeKind::CrateLocal {
        may_reexport_via_use,
    }
}

fn rust_macro_definition_node_at_range<'tree>(
    declaration: &CodeUnit,
    root: tree_sitter::Node<'tree>,
    source: &str,
    range: brokk_bifrost_core::analyzer::Range,
) -> Option<tree_sitter::Node<'tree>> {
    let mut node = root.descendant_for_byte_range(range.start_byte, range.end_byte)?;
    let expected = strip_raw_identifier_prefix(declaration.identifier());
    loop {
        let unwrapped = crate::syntax::unwrap_attributes(node);
        if unwrapped.kind() == "macro_definition" {
            let name = unwrapped.child_by_field_name("name")?;
            let actual = strip_raw_identifier_prefix(
                crate::declarations::rust_node_text(name, source).trim(),
            );
            return (actual == expected).then_some(unwrapped);
        }
        if matches!(
            unwrapped.kind(),
            "function_item" | "decl_macro" | "macro_invocation" | "mod_item" | "source_file"
        ) {
            return None;
        }
        node = node.parent()?;
    }
}

fn macro_definition_may_export_cross_crate(node: tree_sitter::Node<'_>, source: &str) -> bool {
    if node.has_error() {
        return true;
    }
    crate::syntax::outer_attributes(node).any(|attr| {
        crate::syntax::attribute_item_has_path(attr, source, "macro_export")
            || crate::syntax::attribute_item_has_path(attr, source, "cfg_attr")
            || crate::resolution::rust_attribute_item_can_expand(attr, source)
    })
}

fn attribute_disqualifies_trapping_root(attr: tree_sitter::Node<'_>, source: &str) -> bool {
    crate::syntax::attribute_item_has_path(attr, source, "macro_use")
        || crate::syntax::attribute_item_has_path(attr, source, "cfg_attr")
        || crate::resolution::rust_attribute_item_can_expand(attr, source)
}

fn attribute_disqualifies_nested_inline_mod(attr: tree_sitter::Node<'_>, source: &str) -> bool {
    if crate::syntax::attribute_item_has_path(attr, source, "cfg_attr") {
        return true;
    }
    if crate::syntax::attribute_item_has_path(attr, source, "macro_use") {
        // `#[macro_use]` on a descendant inline `mod` exports only into its
        // parent module, which is still inside the outer trapping module.
        return false;
    }
    crate::resolution::rust_attribute_item_can_expand(attr, source)
}

fn attr_may_expand_item_or_module(
    attr: tree_sitter::Node<'_>,
    allow_macro_use: bool,
    source: &str,
) -> bool {
    if crate::syntax::attribute_item_has_path(attr, source, "cfg_attr") {
        return true;
    }
    if allow_macro_use && crate::syntax::attribute_item_has_path(attr, source, "macro_use") {
        return false;
    }
    crate::resolution::rust_attribute_item_can_expand(attr, source)
}

fn item_has_non_inert_non_builtin_attribute(node: tree_sitter::Node<'_>, source: &str) -> bool {
    let allow_macro_use = node.kind() == "mod_item";
    crate::syntax::outer_attributes(node)
        .any(|attr| attr_may_expand_item_or_module(attr, allow_macro_use, source))
}

fn container_has_expandable_inner_attribute(node: tree_sitter::Node<'_>, source: &str) -> bool {
    let (container, allow_macro_use) = match node.kind() {
        "declaration_list" => {
            let is_mod_body =
                crate::syntax::parent_outside_attributes(node).is_some_and(|parent| {
                    crate::syntax::unwrap_attributes(parent).kind() == "mod_item"
                });
            (node, is_mod_body)
        }
        "source_file" | "block" => (node, false),
        _ => return false,
    };
    let mut cursor = container.walk();
    container
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "inner_attribute_item")
        .any(|attr| attr_may_expand_item_or_module(attr, allow_macro_use, source))
}

/// Whether `macro_definition`'s transcriber token trees contain no `!`, `mod`,
/// or `include` tokens (so invoking the trapped macro itself cannot expand into
/// an aliased `include!`, another macro invocation, or a `mod` declaration).
fn macro_definition_body_is_trapped_safe(node: tree_sitter::Node<'_>, source: &str) -> bool {
    if node.kind() != "macro_definition" || node.has_error() {
        return false;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "macro_rule" {
            continue;
        }
        let Some(right) = child.child_by_field_name("right") else {
            return false;
        };
        if token_tree_contains_bang_mod_or_include(right, source) {
            return false;
        }
    }
    true
}

fn token_tree_contains_bang_mod_or_include(root: tree_sitter::Node<'_>, source: &str) -> bool {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.is_error() || node.is_missing() {
            return true;
        }
        if node.kind() == "!"
            || node.kind() == "mod"
            || (crate::declarations::rust_identifier_like_node_kind(node.kind())
                && strip_raw_identifier_prefix(crate::declarations::rust_node_text(node, source))
                    == "include")
        {
            return true;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if !child.is_extra() {
                pending.push(child);
            }
        }
    }
    false
}

/// Whether a non-item `macro_invocation` inside a trapping container is a safe
/// unqualified call to the trapped macro itself (in textual scope after its
/// definition, with no nested macro invocations, `mod`, or `include` tokens in
/// its arguments). Any other macro invocation could be an aliased `include!`
/// (e.g. `crate::inc!("part.rs")`) or a macro expanding to `mod` or `include!`.
fn macro_invocation_is_safe_self_call(
    invocation: tree_sitter::Node<'_>,
    decl_node: tree_sitter::Node<'_>,
    decl_name: &str,
    decl_body_safe: bool,
    source: &str,
) -> bool {
    if !decl_body_safe || decl_name == "include" || invocation.start_byte() < decl_node.end_byte() {
        return false;
    }
    let Some(path) = invocation.child_by_field_name("macro") else {
        return false;
    };
    if crate::graph_support::rust_path_is_leading_absolute(path) {
        return false;
    }
    let Some(segments) = crate::graph_support::rust_path_segments(path) else {
        return false;
    };
    let [single] = segments.as_slice() else {
        return false;
    };
    if strip_raw_identifier_prefix(crate::declarations::rust_node_text(*single, source).trim())
        != decl_name
    {
        return false;
    }
    let Some(arguments) = crate::declarations::rust_macro_invocation_arguments(invocation) else {
        return false;
    };
    !token_tree_contains_bang_mod_or_include(arguments, source)
}

fn trapping_mod_has_escape(
    module: tree_sitter::Node<'_>,
    decl_node: tree_sitter::Node<'_>,
    decl_name: &str,
    source: &str,
) -> bool {
    if module.has_error() {
        return true;
    }
    if crate::syntax::outer_attributes(module)
        .any(|attr| attribute_disqualifies_trapping_root(attr, source))
    {
        return true;
    }
    let Some(body) = module.child_by_field_name("body") else {
        return true;
    };
    let decl_body_safe = macro_definition_body_is_trapped_safe(decl_node, source);

    enum TrappedScanFrame<'tree> {
        ModuleItems {
            body: tree_sitter::Node<'tree>,
            is_trapping_root: bool,
        },
        NonItemSubtree(tree_sitter::Node<'tree>),
    }

    let mut pending = vec![TrappedScanFrame::ModuleItems {
        body,
        is_trapping_root: true,
    }];
    while let Some(frame) = pending.pop() {
        match frame {
            TrappedScanFrame::ModuleItems {
                body,
                is_trapping_root,
            } => {
                let mut cursor = body.walk();
                for raw_child in body.named_children(&mut cursor) {
                    if raw_child.is_error() || raw_child.is_missing() {
                        return true;
                    }
                    if raw_child.kind() == "inner_attribute_item" {
                        let disqualifies = if is_trapping_root {
                            attribute_disqualifies_trapping_root(raw_child, source)
                        } else {
                            attribute_disqualifies_nested_inline_mod(raw_child, source)
                        };
                        if disqualifies {
                            return true;
                        }
                        continue;
                    }
                    let item = crate::syntax::unwrap_attributes(raw_child);
                    if item.is_error() || item.is_missing() {
                        return true;
                    }
                    match item.kind() {
                        "mod_item" => {
                            let Some(inner_body) = item.child_by_field_name("body") else {
                                return true;
                            };
                            if crate::syntax::outer_attributes(item)
                                .any(|attr| attribute_disqualifies_nested_inline_mod(attr, source))
                            {
                                return true;
                            }
                            pending.push(TrappedScanFrame::ModuleItems {
                                body: inner_body,
                                is_trapping_root: false,
                            });
                        }
                        "use_declaration" | "macro_invocation" => return true,
                        "macro_definition" | "decl_macro" => {
                            if item_has_non_inert_non_builtin_attribute(item, source)
                                || !macro_definition_body_is_trapped_safe(item, source)
                            {
                                return true;
                            }
                        }
                        _ => {
                            if item_has_non_inert_non_builtin_attribute(item, source) {
                                return true;
                            }
                            pending.push(TrappedScanFrame::NonItemSubtree(item));
                        }
                    }
                }
            }
            TrappedScanFrame::NonItemSubtree(node) => {
                let mut cursor = node.walk();
                for raw_child in node.named_children(&mut cursor) {
                    if raw_child.is_error() || raw_child.is_missing() {
                        return true;
                    }
                    if raw_child.kind() == "inner_attribute_item" {
                        if attribute_disqualifies_trapping_root(raw_child, source) {
                            return true;
                        }
                        continue;
                    }
                    let inner = crate::syntax::unwrap_attributes(raw_child);
                    if item_has_non_inert_non_builtin_attribute(inner, source) {
                        return true;
                    }
                    match inner.kind() {
                        "mod_item" => {
                            let Some(inner_body) = inner.child_by_field_name("body") else {
                                return true;
                            };
                            if crate::syntax::outer_attributes(inner)
                                .any(|attr| attribute_disqualifies_nested_inline_mod(attr, source))
                            {
                                return true;
                            }
                            pending.push(TrappedScanFrame::ModuleItems {
                                body: inner_body,
                                is_trapping_root: false,
                            });
                        }
                        "macro_invocation" => {
                            if !macro_invocation_is_safe_self_call(
                                inner,
                                decl_node,
                                decl_name,
                                decl_body_safe,
                                source,
                            ) {
                                return true;
                            }
                        }
                        "use_declaration" => {
                            if use_declaration_may_import_include(inner, source) {
                                return true;
                            }
                        }
                        "macro_definition" | "decl_macro" => {
                            if !macro_definition_body_is_trapped_safe(inner, source) {
                                return true;
                            }
                        }
                        _ => pending.push(TrappedScanFrame::NonItemSubtree(inner)),
                    }
                }
            }
        }
    }
    false
}

fn body_container_has_escape(
    container: tree_sitter::Node<'_>,
    decl_node: tree_sitter::Node<'_>,
    decl_name: &str,
    source: &str,
) -> bool {
    if container.has_error() || item_has_non_inert_non_builtin_attribute(container, source) {
        return true;
    }
    let decl_body_safe = macro_definition_body_is_trapped_safe(decl_node, source);
    let mut pending = vec![container];
    while let Some(node) = pending.pop() {
        let mut cursor = node.walk();
        for raw_child in node.named_children(&mut cursor) {
            if raw_child.is_error() || raw_child.is_missing() {
                return true;
            }
            if raw_child.kind() == "inner_attribute_item" {
                if attribute_disqualifies_trapping_root(raw_child, source) {
                    return true;
                }
                continue;
            }
            let inner = crate::syntax::unwrap_attributes(raw_child);
            if item_has_non_inert_non_builtin_attribute(inner, source) {
                return true;
            }
            match inner.kind() {
                "mod_item" => {
                    if inner.child_by_field_name("body").is_none()
                        || crate::syntax::outer_attributes(inner)
                            .any(|attr| attribute_disqualifies_nested_inline_mod(attr, source))
                    {
                        return true;
                    }
                    pending.push(inner);
                }
                "macro_invocation" => {
                    let in_item_list = crate::syntax::parent_outside_attributes(inner)
                        .is_some_and(|parent| parent.kind() == "declaration_list");
                    if in_item_list
                        || !macro_invocation_is_safe_self_call(
                            inner,
                            decl_node,
                            decl_name,
                            decl_body_safe,
                            source,
                        )
                    {
                        return true;
                    }
                }
                "use_declaration" => {
                    if use_declaration_may_import_include(inner, source) {
                        return true;
                    }
                }
                "macro_definition" | "decl_macro" => {
                    if !macro_definition_body_is_trapped_safe(inner, source) {
                        return true;
                    }
                }
                _ => pending.push(inner),
            }
        }
    }
    false
}

fn file_has_item_use_or_macro(root: tree_sitter::Node<'_>, source: &str) -> bool {
    let mut pending = vec![root];
    while let Some(container) = pending.pop() {
        let mut cursor = container.walk();
        for raw_child in container.named_children(&mut cursor) {
            if raw_child.is_error() || raw_child.is_missing() {
                return true;
            }
            if raw_child.kind() == "inner_attribute_item" {
                if attribute_disqualifies_nested_inline_mod(raw_child, source) {
                    return true;
                }
                continue;
            }
            let item = crate::syntax::unwrap_attributes(raw_child);
            if item.is_error() || item.is_missing() {
                return true;
            }
            match item.kind() {
                "use_declaration" | "macro_invocation" => return true,
                "mod_item" => {
                    if let Some(body) = item.child_by_field_name("body") {
                        if crate::syntax::outer_attributes(item)
                            .any(|attr| attribute_disqualifies_nested_inline_mod(attr, source))
                        {
                            return true;
                        }
                        pending.push(body);
                    } else if item_has_non_inert_non_builtin_attribute(item, source) {
                        return true;
                    }
                }
                _ => {
                    if item_has_non_inert_non_builtin_attribute(item, source) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn use_declaration_may_import_include(node: tree_sitter::Node<'_>, source: &str) -> bool {
    let mut pending = vec![node];
    while let Some(current) = pending.pop() {
        if current.is_error() || current.is_missing() || current.kind() == "use_wildcard" {
            return true;
        }
        if crate::declarations::rust_identifier_like_node_kind(current.kind())
            && strip_raw_identifier_prefix(crate::declarations::rust_node_text(current, source))
                == "include"
        {
            return true;
        }
        let mut cursor = current.walk();
        for child in current.named_children(&mut cursor) {
            pending.push(child);
        }
    }
    false
}

fn syntax_has_unmodeled_macro_expansion(
    root: tree_sitter::Node<'_>,
    source: &str,
    literal_include_starts: &HashSet<usize>,
) -> bool {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.is_error() || node.is_missing() {
            return true;
        }
        if node.kind() == "inner_attribute_item" {
            let parent = crate::syntax::parent_outside_attributes(node);
            let allow_macro_use = parent
                .and_then(crate::syntax::parent_outside_attributes)
                .is_some_and(|owner| crate::syntax::unwrap_attributes(owner).kind() == "mod_item");
            if attr_may_expand_item_or_module(node, allow_macro_use, source) {
                return true;
            }
            continue;
        }
        let item = crate::syntax::unwrap_attributes(node);
        if item.is_error() || item.is_missing() {
            return true;
        }
        if item_has_non_inert_non_builtin_attribute(item, source) {
            return true;
        }
        match item.kind() {
            "macro_definition" | "decl_macro" => {
                let shadows_standard_with_bang =
                    item.child_by_field_name("name").is_some_and(|name| {
                        let ident = strip_raw_identifier_prefix(
                            crate::declarations::rust_node_text(name, source).trim(),
                        );
                        KNOWN_STANDARD_NON_MODULE_MACROS.contains(&ident)
                    }) && !macro_definition_body_is_trapped_safe(item, source);
                if shadows_standard_with_bang
                    || node_token_trees_contain_mod_or_include(item, source)
                {
                    return true;
                }
            }
            "macro_invocation" => {
                if literal_include_starts.contains(&item.start_byte()) {
                    continue;
                }
                let is_item_level =
                    crate::syntax::parent_outside_attributes(item).is_some_and(|parent| {
                        matches!(parent.kind(), "source_file" | "declaration_list")
                    });
                if is_item_level || node_token_trees_contain_mod_or_include(item, source) {
                    return true;
                }
            }
            _ => {
                let mut cursor = item.walk();
                for child in item.named_children(&mut cursor) {
                    pending.push(child);
                }
            }
        }
    }
    false
}

const KNOWN_STANDARD_NON_MODULE_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "cfg",
    "column",
    "compile_error",
    "concat",
    "dbg",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "env",
    "eprint",
    "eprintln",
    "file",
    "format",
    "format_args",
    "include_bytes",
    "include_str",
    "line",
    "matches",
    "module_path",
    "option_env",
    "panic",
    "print",
    "println",
    "stringify",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

fn syntax_has_unmodeled_local_macro_invocation(
    root: tree_sitter::Node<'_>,
    source: &str,
    literal_include_starts: &HashSet<usize>,
    has_glob_import: bool,
    imported_names: &HashSet<&str>,
) -> bool {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.is_error() || node.is_missing() {
            return true;
        }
        let item = crate::syntax::unwrap_attributes(node);
        match item.kind() {
            "macro_definition" | "decl_macro" => {}
            "macro_invocation" => {
                if literal_include_starts.contains(&item.start_byte()) {
                    continue;
                }
                let Some(path) = item.child_by_field_name("macro") else {
                    return true;
                };
                if crate::graph_support::rust_path_is_leading_absolute(path) {
                    return true;
                }
                let Some(segments) = crate::graph_support::rust_path_segments(path) else {
                    return true;
                };
                let [single] = segments.as_slice() else {
                    return true;
                };
                let name = strip_raw_identifier_prefix(
                    crate::declarations::rust_node_text(*single, source).trim(),
                );
                if !KNOWN_STANDARD_NON_MODULE_MACROS.contains(&name)
                    || has_glob_import
                    || imported_names.contains(name)
                {
                    return true;
                }
                let Some(arguments) = crate::declarations::rust_macro_invocation_arguments(item)
                else {
                    return true;
                };
                if token_tree_contains_bang_mod_or_include(arguments, source) {
                    return true;
                }
            }
            _ => {
                let mut cursor = item.walk();
                for child in item.named_children(&mut cursor) {
                    pending.push(child);
                }
            }
        }
    }
    false
}

fn node_token_trees_contain_mod_or_include(root: tree_sitter::Node<'_>, source: &str) -> bool {
    let mut pending = vec![(root, false)];
    while let Some((node, in_token_tree)) = pending.pop() {
        let now_in_tree = in_token_tree || node.kind() == "token_tree";
        if now_in_tree
            && (node.kind() == "mod"
                || (crate::declarations::rust_identifier_like_node_kind(node.kind())
                    && strip_raw_identifier_prefix(crate::declarations::rust_node_text(
                        node, source,
                    )) == "include"))
        {
            return true;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if !child.is_extra() {
                pending.push((child, now_in_tree));
            }
        }
    }
    false
}

#[cfg(test)]
mod completion_graph_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13024: missing producer evidence must remain incomplete outside debug assertions"
    )]
    fn missing_route_failure_is_a_nonreusable_internal_invariant() {
        let cause = missing_route_failure_cause();
        assert!(
            matches!(cause, QueryReadIncomplete::InternalInvariant(detail) if detail.contains("route_read"))
        );
        assert_eq!(cause.label(), "internal_invariant");
        assert!(cause.invalidates_positive_evidence());
        assert!(cause.is_execution_dependent());
        assert!(cause.canonical_replay_key().is_none());
        assert!(cause.stable_replay_reason().is_none());
    }

    struct Causes(Vec<WalkCauseKey>);
    impl WalkCompletionReceipt for Causes {
        fn matches_binding(&self, _: &dyn std::any::Any) -> bool {
            true
        }
        fn collect_causes(&self, into: &mut Vec<WalkCauseKey>) {
            into.extend_from_slice(&self.0);
        }
        fn witness(&self) -> Option<&WalkCauseKey> {
            self.0.iter().min()
        }
        fn digest(&self) -> [u8; 32] {
            walk_completion_digest(self.0.clone())
        }
        fn allocated_bytes(&self) -> usize {
            0
        }
        fn replay(&self) {}
    }
    fn cause(bytes: &[u8]) -> WalkCauseKey {
        WalkCauseKey::from_canonical_bytes(bytes.to_vec())
    }
    fn projection(order: &[u8], second: &[u8], reverse_edges: bool) -> ProjectedCompletion {
        let mut dependencies = HashMap::default();
        dependencies.insert(
            0,
            if reverse_edges {
                vec![2, 1]
            } else {
                vec![1, 2]
            },
        );
        dependencies.insert(1, vec![2]);
        dependencies.insert(2, vec![1]);
        let direct = order
            .iter()
            .map(|key| {
                let causes = match key {
                    1 => vec![cause(b"typed-A")],
                    2 => vec![cause(second)],
                    3 => vec![cause(b"unreachable")],
                    _ => vec![],
                };
                (*key, Some(vec![WalkCompletion::captured(Causes(causes))]))
            })
            .collect();
        let currency = WalkCompletion::captured(Causes(vec![]));
        let graph = Arc::new(
            CompletionGraph::new(
                order,
                CycleCompletions {
                    direct,
                    reads: HashMap::default(),
                    dependencies,
                },
                currency,
                Arc::new(ErasedCapturedReads {
                    receipt: OpaqueReadReceipt::new(Arc::new(()), 0),
                    channels: Default::default(),
                    first_refusal: None,
                    first_execution_refusal: None,
                    forwarded_to: None,
                }),
                &|_| true,
            )
            .unwrap(),
        );
        ProjectedCompletion {
            graph,
            root: order.iter().position(|key| *key == 0).unwrap(),
        }
    }

    struct OrderedCauses {
        causes: Vec<WalkCauseKey>,
        replayed: Arc<std::sync::Mutex<Vec<WalkCauseKey>>>,
    }
    impl WalkCompletionReceipt for OrderedCauses {
        fn matches_binding(&self, _: &dyn std::any::Any) -> bool {
            true
        }
        fn collect_causes(&self, into: &mut Vec<WalkCauseKey>) {
            into.extend_from_slice(&self.causes);
        }
        fn witness(&self) -> Option<&WalkCauseKey> {
            self.causes.iter().min()
        }
        fn digest(&self) -> [u8; 32] {
            walk_completion_digest(self.causes.clone())
        }
        fn allocated_bytes(&self) -> usize {
            0
        }
        fn replay(&self) {
            self.replayed
                .lock()
                .unwrap()
                .extend_from_slice(&self.causes);
        }
    }

    // Execute the actual queue, recording a stable cause when each producer
    // computes. One variant discovers D only after B's value becomes available.
    fn ordered_queue_trace(
        root: u8,
        delayed_dependency: bool,
        replayed: &Arc<std::sync::Mutex<Vec<WalkCauseKey>>>,
    ) -> (Vec<u8>, CycleCompletions<u8>, Vec<WalkCauseKey>) {
        let walk = RefCell::new(CycleWalk::<u8, Arc<Vec<u8>>>::default());
        let observed = RefCell::new(Vec::<WalkCauseKey>::new());
        let capture = |build: &mut dyn FnMut()| {
            let start = observed.borrow().len();
            build();
            CapturedCycleStep {
                completion: Some(WalkCompletion::captured(OrderedCauses {
                    causes: observed.borrow()[start..].to_vec(),
                    replayed: Arc::clone(replayed),
                })),
                reads: Vec::new(),
            }
        };
        let seed = |_: &u8| Ok::<_, std::convert::Infallible>(Vec::<u8>::new());
        let compute = |key: &u8| {
            let mut values = vec![*key];
            if [1, 2, 3].contains(key) {
                observed.borrow_mut().push(cause(&[b'A' + *key]));
            }
            let mut dependencies = match key {
                7 => vec![0],
                0 => vec![1, 2],
                2 if delayed_dependency => vec![1],
                _ => Vec::new(),
            };
            while let Some(dependency) = dependencies.first().copied() {
                dependencies.remove(0);
                let answer = resolve_with_cycles_captured(
                    &walk,
                    &dependency,
                    &|| false,
                    &seed,
                    &|_| Ok(Vec::new()),
                    &capture,
                    &|_| {},
                )
                .unwrap();
                let CycleAnswer::Provisional(value) = answer else {
                    panic!("a running queue returns its partial value")
                };
                if *key == 2 && delayed_dependency && dependency == 1 && value.contains(&1) {
                    dependencies.push(3);
                }
                for value in value.iter() {
                    if !values.contains(value) {
                        values.push(*value);
                    }
                }
            }
            Ok(values)
        };
        let answer = resolve_with_cycles_captured(
            &walk,
            &root,
            &|| false,
            &seed,
            &compute,
            &capture,
            &|_| {},
        )
        .unwrap();
        let CycleAnswer::Settled {
            settled,
            completions,
            ..
        } = answer
        else {
            panic!("the queue must settle")
        };
        let keys = std::iter::once(root)
            .chain(
                settled
                    .into_iter()
                    .map(|(key, _)| key)
                    .filter(|key| *key != root),
            )
            .collect();
        let mut seen = HashSet::default();
        let cold = observed
            .into_inner()
            .into_iter()
            .filter(|cause| seen.insert(cause.clone()))
            .collect();
        (keys, completions, cold)
    }

    fn ordered_alias_projection_matches_cold(delayed_dependency: bool) {
        let replayed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (keys, captured, _) = ordered_queue_trace(7, delayed_dependency, &replayed);
        let graph = Arc::new(
            CompletionGraph::new(
                &keys,
                captured,
                WalkCompletion::captured(Causes(vec![])),
                Arc::new(ErasedCapturedReads {
                    receipt: OpaqueReadReceipt::new(Arc::new(()), 0),
                    channels: Default::default(),
                    first_refusal: None,
                    first_execution_refusal: None,
                    forwarded_to: None,
                }),
                &|_| true,
            )
            .unwrap(),
        );
        ProjectedCompletion {
            root: keys.iter().position(|key| *key == 0).unwrap(),
            graph,
        }
        .replay();
        let (_, _, mut cold) = ordered_queue_trace(
            0,
            delayed_dependency,
            &Arc::new(std::sync::Mutex::new(Vec::new())),
        );
        let mut seen = HashSet::default();
        let mut warm = replayed
            .lock()
            .unwrap()
            .iter()
            .filter(|cause| seen.insert((*cause).clone()))
            .cloned()
            .collect::<Vec<_>>();
        // Completion presentation canonicalizes these same typed cause sets;
        // replay does not reproduce the queue's scheduling history.
        assert_ne!(
            warm, cold,
            "pin the observed cold/warm scheduling difference"
        );
        warm.sort();
        cold.sort();
        assert_eq!(warm, cold, "the queue and alias must carry the same causes");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13024: alias DFS and cold queue discover Open causes in different orders"
    )]
    fn alias_cause_set_matches_cold_branch_queue() {
        ordered_alias_projection_matches_cold(false);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13024: late dependency discovery cannot be reproduced by reversing alias DFS"
    )]
    fn alias_cause_set_matches_cold_late_discovery_queue() {
        ordered_alias_projection_matches_cold(true);
    }

    #[test]
    fn open_cycle_digest_covers_non_witness_causes_and_witness_is_order_independent() {
        let baseline = projection(&[0, 1, 2, 3], b"typed-B", false);
        assert_eq!(baseline.witness(), Some(&cause(b"typed-A")));
        let changed = projection(&[0, 1, 2, 3], b"typed-C", false);
        assert_eq!(baseline.witness(), changed.witness());
        assert_ne!(baseline.digest(), changed.digest());
        let mut full = vec![];
        baseline.collect_causes(&mut full);
        full.sort_unstable();
        full.dedup();
        assert_eq!(full, vec![cause(b"typed-A"), cause(b"typed-B")]);
        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]] {
            for reverse in [false, true] {
                for _ in 0..3 {
                    let repeated = projection(&order, b"typed-B", reverse);
                    assert_eq!(repeated.witness(), baseline.witness());
                    assert_eq!(repeated.digest(), baseline.digest());
                }
            }
        }
    }
}

#[cfg(test)]
mod replaying_walk_cache_budget {
    use super::*;
    use brokk_bifrost_core::analyzer::memo_attribution::{CaptureIdentity, ReadChannels};
    use brokk_bifrost_core::analyzer::project::Project;
    use brokk_bifrost_core::analyzer::project_reads::{
        ErasedCapturedReads, ErasedReadAttribution, ProjectRead, ProjectReadReceipt,
    };
    use brokk_bifrost_core::retention_budget::AllocationCharge;

    const CAPACITY: u64 = 100_000;
    const RECEIPT_BYTES: usize = 80_000;

    /// Every fill reads one receipt of `RECEIPT_BYTES`.
    struct LargeReceipt;
    impl brokk_bifrost_core::analyzer::internal_memo_partitions::DeferredMemoAttribution
        for LargeReceipt
    {
        fn capture_deferred(&self, build: &mut dyn FnMut()) -> ErasedCapturedReads {
            self.capture(build)
        }
    }
    impl ErasedReadAttribution for LargeReceipt {
        fn is_live(&self) -> bool {
            true
        }
        fn is_capturing(&self) -> bool {
            false
        }
        fn record(&self, _: &dyn Project, _: ProjectRead<'_>, _: ProjectReadReceipt) {
            unimplemented!()
        }
        fn record_inventory(
            &self,
            _: &brokk_bifrost_core::analyzer::project_reads::InventoryReadReceipt,
        ) {
            unimplemented!()
        }
        fn capture_identity(&self) -> Option<CaptureIdentity> {
            None
        }
        fn record_unattributed(&self) {
            unimplemented!()
        }
        fn capture(&self, build: &mut dyn FnMut()) -> ErasedCapturedReads {
            build();
            ErasedCapturedReads {
                receipt: OpaqueReadReceipt::new(Arc::new(()), RECEIPT_BYTES),
                channels: ReadChannels::default(),
                first_refusal: None,
                first_execution_refusal: None,
                forwarded_to: None,
            }
        }
        fn capture_authority(&self, _: &mut dyn FnMut()) -> ErasedCapturedReads {
            unimplemented!()
        }
        fn replay(&self, _: &[OpaqueReadReceipt], _: ReadChannels) {}
    }

    struct ClosedCompletion;
    impl WalkCompletionReceipt for ClosedCompletion {
        fn matches_binding(&self, _: &dyn std::any::Any) -> bool {
            true
        }
        fn collect_causes(&self, _: &mut Vec<WalkCauseKey>) {}
        fn witness(&self) -> Option<&WalkCauseKey> {
            None
        }
        fn digest(&self) -> [u8; 32] {
            [0; 32]
        }
        fn allocated_bytes(&self) -> usize {
            32
        }
        fn replay(&self) {}
    }

    struct OpenCompletion(WalkCauseKey);
    impl OpenCompletion {
        fn new(label: &[u8]) -> Self {
            Self(WalkCauseKey::from_canonical_bytes(label.to_vec()))
        }
    }
    impl WalkCompletionReceipt for OpenCompletion {
        fn matches_binding(&self, _: &dyn std::any::Any) -> bool {
            true
        }
        fn collect_causes(&self, into: &mut Vec<WalkCauseKey>) {
            into.push(self.0.clone());
        }
        fn witness(&self) -> Option<&WalkCauseKey> {
            Some(&self.0)
        }
        fn digest(&self) -> [u8; 32] {
            walk_completion_digest(vec![self.0.clone()])
        }
        fn allocated_bytes(&self) -> usize {
            32 + self.0.allocated_bytes()
        }
        fn replay(&self) {}
    }

    #[test]
    fn evicting_a_cycle_fill_frees_its_shared_receipt() {
        let budget = RetentionBudget::for_test_capacity(CAPACITY);
        let cache = ReplayingWalkCache::<u8, Vec<u8>>::new(&budget, "test.walk", |_, value| {
            value.len() as u32
        });
        let reads = ReadCapability::new(LargeReceipt);
        let root = cache
            .get_or_try_fill(&reads, &0, &|_| true, || {
                Ok::<_, std::convert::Infallible>((
                    WalkFill::Group {
                        value: vec![0; 50],
                        also: (1..6).map(|key| (key, vec![key; 50])).collect(),
                        completions: CycleCompletions {
                            reads: HashMap::default(),
                            direct: (0..6)
                                .map(|key| {
                                    (
                                        key,
                                        Some(vec![WalkCompletion::captured(OpenCompletion::new(
                                            &[key],
                                        ))]),
                                    )
                                })
                                .collect(),
                            dependencies: HashMap::default(),
                        },
                    },
                    Some(WalkCompletion::captured(OpenCompletion::new(b"root"))),
                ))
            })
            .unwrap();
        let settled = cache
            .get_or_try_fill(
                &reads,
                &3,
                &|_| true,
                || -> Result<_, std::convert::Infallible> {
                    panic!("a key the walk settled hits its fill")
                },
            )
            .unwrap();
        assert_eq!(*settled, vec![3; 50]);
        let accounted = budget.accounted_bytes();
        assert!(
            (RECEIPT_BYTES as u64..2 * RECEIPT_BYTES as u64).contains(&accounted),
            "the fill's receipt is charged once: {accounted}"
        );
        for _ in 0..16 {
            let selected = cache
                .get_or_try_fill(
                    &reads,
                    &3,
                    &|_| true,
                    || -> Result<_, std::convert::Infallible> {
                        panic!("the selected alias remains a hit")
                    },
                )
                .unwrap();
            assert_eq!(*selected, vec![3; 50]);
            assert_eq!(
                budget.accounted_bytes(),
                accounted,
                "transient selection adds no retained charge"
            );
        }
        // A caller holding `Walked` still keeps the charged fill pinned
        // against eviction until `Walked` drops.
        let refused = AllocationCharge::acquire(&budget, 60_000);
        assert!(
            !refused.is_charged(),
            "caller-held Walked still owns the charged backing"
        );
        drop(refused);
        // Recording an observation keeps only status, never the charged fill,
        // so once `Walked` drops eviction frees the fill and its receipt even
        // while the open observation remains live (#14196).
        let observation = ObservedCompletion::default().observe_walk(&root);
        assert!(!observation.is_closed());
        assert!(!observation.is_aborted());
        drop((root, settled));
        let fresh = AllocationCharge::acquire(&budget, 60_000);
        assert!(
            fresh.is_charged(),
            "evicting the fill frees its receipt while observed; accounted {}",
            budget.accounted_bytes()
        );
        assert!(!observation.is_closed());
        assert!(!observation.is_aborted());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14196: observing many open fills pinned evicted payloads and exhausted the retention budget"
    )]
    fn observing_many_open_fills_does_not_pin_evicted_payloads() {
        let budget = RetentionBudget::for_test_capacity(CAPACITY);
        let cache = ReplayingWalkCache::<u16, Vec<u8>>::new(&budget, "test.walk.open", |_, v| {
            v.len() as u32
        });
        let reads = ReadCapability::new(LargeReceipt);
        let mut observed = ObservedCompletion::default();
        for key in 0u16..32 {
            let walked = cache
                .get_or_try_fill(&reads, &key, &|_| true, || {
                    let cause = format!("open-{key}");
                    let completion =
                        WalkCompletion::captured(OpenCompletion::new(cause.as_bytes()));
                    if key % 2 == 0 {
                        Ok::<_, std::convert::Infallible>((
                            WalkFill::Settled(vec![key as u8; 50]),
                            Some(completion),
                        ))
                    } else {
                        let alias = 1000 + key;
                        let mut direct = HashMap::default();
                        direct.insert(key, Some(vec![completion.clone()]));
                        direct.insert(alias, Some(vec![completion.clone()]));
                        Ok((
                            WalkFill::Group {
                                value: vec![key as u8; 50],
                                also: vec![(alias, vec![key as u8; 50])],
                                completions: CycleCompletions {
                                    reads: HashMap::default(),
                                    direct,
                                    dependencies: HashMap::default(),
                                },
                            },
                            Some(completion),
                        ))
                    }
                })
                .unwrap();
            assert!(!walked.is_closed());
            observed = observed.observe_walk(&walked);
            drop(walked);
            assert!(
                budget.accounted_bytes() <= CAPACITY,
                "key {key}: evicted open fills must release their charge; accounted {}",
                budget.accounted_bytes()
            );
        }
        assert!(!observed.is_closed());
        assert!(!observed.is_aborted());
        let fresh = AllocationCharge::acquire(&budget, 60_000);
        assert!(
            fresh.is_charged(),
            "observing 32 open fills must not pin any payload; accounted {}",
            budget.accounted_bytes()
        );
    }

    #[test]
    fn observed_completion_lattice_transitions_and_abort_dominance() {
        let closed_walk = Walked::request_state(WalkState::settled(
            (),
            WalkCompletion::captured(ClosedCompletion),
        ));
        let open_walk = Walked::request_state(WalkState::settled(
            (),
            WalkCompletion::captured(OpenCompletion::new(b"open")),
        ));
        let provisional_walk = Walked::request_state(WalkState::Provisional(()));
        let uncaptured_walk = Walked::request_only(());

        // Closed stays Closed across Closed, Provisional, and Uncaptured walks.
        let mut state = ObservedCompletion::default();
        assert!(state.is_closed());
        assert!(!state.is_aborted());
        state = state.observe_walk(&closed_walk);
        state = state.observe_walk(&provisional_walk);
        state = state.observe_walk(&uncaptured_walk);
        let (next, reasons) = state.observe_leaf(LeafCompletion::Closed);
        assert!(reasons.is_empty());
        assert!(next.is_closed());
        assert!(!next.is_aborted());

        // Open transitions Closed -> Open, and Aborted dominates Open.
        let open_from_walk = ObservedCompletion::default().observe_walk(&open_walk);
        assert!(!open_from_walk.is_closed());
        assert!(!open_from_walk.is_aborted());

        let (open_from_leaf, reasons) = ObservedCompletion::default().observe_leaf(
            LeafCompletion::Open(WalkCompletion::captured(OpenCompletion::new(b"leaf"))),
        );
        assert!(reasons.is_empty());
        assert_eq!(open_from_leaf, ObservedCompletion::Open);

        let (aborted_after_open, reasons) = open_from_walk
            .observe_leaf(LeafCompletion::Aborted(vec![missing_route_failure_cause()]));
        assert_eq!(reasons.len(), 1);
        assert!(!aborted_after_open.is_closed());
        assert!(aborted_after_open.is_aborted());

        // Aborted stays Aborted across subsequent Open and Closed observations.
        let aborted = ObservedCompletion::default().observe_aborted();
        assert!(!aborted.is_closed());
        assert!(aborted.is_aborted());
        assert_eq!(
            aborted.observe_walk(&open_walk),
            ObservedCompletion::Aborted
        );
        assert_eq!(
            aborted.observe_walk(&closed_walk),
            ObservedCompletion::Aborted
        );
        let (still_aborted, reasons) = aborted.observe_leaf(LeafCompletion::Open(
            WalkCompletion::captured(OpenCompletion::new(b"after-abort")),
        ));
        assert!(reasons.is_empty());
        assert_eq!(still_aborted, ObservedCompletion::Aborted);
        let (still_aborted, reasons) = aborted.observe_leaf(LeafCompletion::Closed);
        assert!(reasons.is_empty());
        assert_eq!(still_aborted, ObservedCompletion::Aborted);
    }
}

#[cfg(test)]
mod cycle_walk_properties {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn failed_or_cancelled_cycles_forward_each_executed_partition_once() {
        #[derive(Clone, Copy)]
        enum Outcome {
            SeedFailure,
            StepFailure,
            Cancelled,
        }
        for outcome in [
            Outcome::SeedFailure,
            Outcome::StepFailure,
            Outcome::Cancelled,
        ] {
            let walk = RefCell::new(CycleWalk::<usize, Arc<Vec<usize>>>::default());
            let stopped = Cell::new(false);
            let captured = RefCell::new(Vec::<ReadPartition>::new());
            let forwarded = RefCell::new(Vec::<ReadPartition>::new());
            let capture = |build: &mut dyn FnMut()| {
                build();
                let partition = Arc::new(ErasedCapturedReads {
                    receipt: OpaqueReadReceipt::new(Arc::new(()), 0),
                    channels: Default::default(),
                    first_refusal: None,
                    first_execution_refusal: None,
                    forwarded_to: None,
                });
                captured.borrow_mut().push(Arc::clone(&partition));
                CapturedCycleStep {
                    completion: None,
                    reads: vec![partition],
                }
            };
            let forward = |parts: &[ReadPartition]| {
                // The backend is called after queue borrows are released.
                let _state = walk.borrow_mut();
                forwarded.borrow_mut().extend_from_slice(parts);
            };
            let seed = |key: &usize| {
                if matches!(outcome, Outcome::SeedFailure) {
                    Err("seed failure")
                } else {
                    Ok(vec![*key])
                }
            };
            let compute = |key: &usize| {
                if *key == 1 {
                    return Err("dependency failure");
                }
                let nested = resolve_with_cycles_captured(
                    &walk,
                    &1,
                    &|| stopped.get(),
                    &seed,
                    &|_| Ok(Vec::new()),
                    &capture,
                    &forward,
                )?;
                assert!(matches!(nested, CycleAnswer::Provisional(_)));
                if matches!(outcome, Outcome::Cancelled) {
                    stopped.set(true);
                }
                Ok(vec![0])
            };
            let result = resolve_with_cycles_captured(
                &walk,
                &0,
                &|| stopped.get(),
                &seed,
                &compute,
                &capture,
                &forward,
            );
            if matches!(outcome, Outcome::Cancelled) {
                assert!(matches!(result, Ok(CycleAnswer::Provisional(_))));
            } else {
                assert!(result.is_err());
            }
            let identities = |parts: &[ReadPartition]| {
                let mut ids = parts
                    .iter()
                    .map(|part| Arc::as_ptr(part) as usize)
                    .collect::<Vec<_>>();
                ids.sort_unstable();
                ids
            };
            let expected = identities(&captured.borrow());
            let actual = identities(&forwarded.borrow());
            assert!(!expected.is_empty());
            assert_eq!(
                actual, expected,
                "all executed leaves forwarded once; no failed graph retained"
            );
            let state = walk.borrow();
            assert!(!state.running);
            assert!(state.partial.is_empty());
            assert!(state.read_partitions.is_empty());
        }
    }

    #[test]
    #[hardwon("a48b9658c627: qs3 triage: a failed initial seed left the cycle walk marked running")]
    fn failed_initial_seed_can_retry() {
        let walk = RefCell::new(CycleWalk::default());
        let fail = Cell::new(true);
        let seed = |key: &usize| {
            if fail.replace(false) {
                Err("initial seed")
            } else {
                Ok(vec![*key])
            }
        };
        assert!(resolve_with_cycles(&walk, &0, &|| false, &seed, &seed).is_err());
        let answer = resolve_with_cycles(&walk, &0, &|| false, &seed, &seed).unwrap();
        let CycleAnswer::Settled { value, settled, .. } = answer else {
            panic!("retry did not settle")
        };
        assert_eq!(*value, vec![0]);
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].0, 0);
        assert_eq!(*settled[0].1, vec![0]);
    }
}

#[cfg(test)]
mod cycle_walk_growth {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    /// A binding whose only varying part is the files that carried it.
    fn binding(route_files: &[&ProjectFile]) -> RustModuleBinding {
        let module = ModuleKey {
            crate_root: "krate".to_owned(),
            components: Vec::new(),
        };
        let file = ProjectFile::new(std::env::temp_dir(), "src/lib.rs");
        RustModuleBinding {
            name: "Item".to_owned(),
            namespace: RustSymbolNamespace::Type,
            origin: RustSymbolIdentity {
                file,
                module,
                name: "Item".to_owned(),
                namespace: RustSymbolNamespace::Type,
            },
            domain: Domain::Public,
            route_files: route_files.iter().map(|file| (*file).clone()).collect(),
        }
    }

    #[test]
    #[hardwon("#11799: a merge that only added route_files did not re-queue dependents")]
    fn a_round_that_only_adds_route_files_requeues_dependents() {
        type Value = Arc<Vec<RustModuleBinding>>;
        let root = std::env::temp_dir();
        let carried_by_a = ProjectFile::new(root.clone(), "src/a.rs");
        let carried_by_b = ProjectFile::new(root, "src/b.rs");
        let walk: RefCell<CycleWalk<usize, Value>> = RefCell::new(CycleWalk::default());
        let seed = |_: &usize| Ok::<_, &'static str>(Vec::new());
        let ask = |key: usize| match resolve_with_cycles(&walk, &key, &|| false, &seed, &|_| {
            panic!("a nested lookup must not run compute")
        })
        .expect("nested lookup")
        {
            CycleAnswer::Provisional(value) => value,
            CycleAnswer::Settled { .. } => panic!("a nested lookup is provisional"),
        };

        // 0 republishes what 1 publishes, and 1 publishes one binding carried by
        // itself plus whatever 2 carries. 2 is asked for before it has run, so
        // 1's first round binds the item with 1's own file only; 2's later
        // answer makes 1's second round carry both files in a binding that is
        // already there. The binding count never changes after round one.
        let answer = resolve_with_cycles(&walk, &0, &|| false, &seed, &|key| {
            Ok(match *key {
                0 => ask(1).as_ref().clone(),
                1 => {
                    let mut carried = vec![&carried_by_a];
                    let from_two = ask(2);
                    carried.extend(from_two.iter().flat_map(|binding| &binding.route_files));
                    vec![binding(&carried)]
                }
                2 => vec![binding(&[&carried_by_b])],
                _ => unreachable!(),
            })
        })
        .expect("uncancelled walk");
        let CycleAnswer::Settled { value, .. } = answer else {
            panic!("the outermost walk settles")
        };
        let carried: Vec<&Vec<ProjectFile>> =
            value.iter().map(|binding| &binding.route_files).collect();
        assert_eq!(
            carried,
            vec![&vec![carried_by_a, carried_by_b]],
            "0 must carry the files that 1's second round added"
        );
    }
}

#[cfg(test)]
mod reachable_labels_properties {
    use super::*;
    use proptest::prelude::*;
    use std::collections::{BTreeMap, BTreeSet};

    type Walk = RefCell<CycleWalk<usize, Arc<Vec<usize>>>>;
    type Answer = CycleAnswer<usize, Arc<Vec<usize>>>;

    // Independent oracle: an ordinary BFS, without partial values or requeueing.
    fn bfs(graph: &[Vec<usize>], root: usize) -> BTreeSet<usize> {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::from([root]);
        while let Some(node) = queue.pop_front() {
            if seen.insert(node) {
                queue.extend(graph[node].iter().copied());
            }
        }
        seen
    }

    fn evaluate(
        walk: &Walk,
        graph: &[Vec<usize>],
        root: usize,
        cancelled: &dyn Fn() -> bool,
        after_compute: &dyn Fn() -> Result<(), &'static str>,
        provisional_edges: &Cell<usize>,
    ) -> Result<Answer, &'static str> {
        let seed = |key: &usize| Ok(vec![*key]);
        resolve_with_cycles(walk, &root, cancelled, &seed, &|key| {
            let mut labels = vec![*key];
            for dependency in &graph[*key] {
                let answer = resolve_with_cycles(walk, dependency, cancelled, &seed, &|_| {
                    panic!("nested lookup must not run compute")
                })?;
                let CycleAnswer::Provisional(value) = answer else {
                    panic!("nested edge must be provisional")
                };
                provisional_edges.set(provisional_edges.get() + 1);
                labels.extend(value.iter().copied());
            }
            labels.sort_unstable();
            labels.dedup();
            after_compute()?;
            Ok(labels)
        })
    }

    fn settled(
        graph: &[Vec<usize>],
        root: usize,
        answer: Answer,
    ) -> BTreeMap<usize, BTreeSet<usize>> {
        let CycleAnswer::Settled { value, settled, .. } = answer else {
            panic!("outermost walk must settle")
        };
        assert_eq!(
            value.iter().copied().collect::<BTreeSet<_>>(),
            bfs(graph, root)
        );
        let values: BTreeMap<_, _> = settled
            .into_iter()
            .map(|(key, value)| (key, value.iter().copied().collect::<BTreeSet<_>>()))
            .collect();
        assert_eq!(
            values.keys().copied().collect::<BTreeSet<_>>(),
            bfs(graph, root)
        );
        for (key, value) in &values {
            assert_eq!(*value, bfs(graph, *key));
        }
        values
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn closure_and_retry_match_bfs(
            graph in (1usize..7).prop_flat_map(|n| {
                proptest::collection::vec(any::<bool>(), n*n).prop_map(move |edges| {
                    (0..n).map(|from| (0..n).filter(|to| edges[from*n+to]).collect::<Vec<_>>()).collect::<Vec<_>>()
                })
            })
        ) {
            let provisional_edges = Cell::new(0);
            // Always include the important shapes, including unreachable vertices.
            for mut graph in [
                vec![vec![0]],
                vec![vec![1, 2], vec![3], vec![3], vec![], vec![]],
                vec![vec![1], vec![2], vec![0, 3], vec![4], vec![], vec![]],
                graph,
            ] {
                for _ in 0..2 {
                    for root in 0..graph.len() {
                        let walk = Walk::default();
                        let fresh = settled(&graph, root, evaluate(&walk, &graph, root, &|| false, &|| Ok(()), &provisional_edges).unwrap());

                        // Cancellation after the root computed must publish no entries.
                        let computes = Cell::new(0);
                        let cancelled = || computes.get() > 0;
                        let cancel_after_compute = || { computes.set(computes.get() + 1); Ok(()) };
                        let answer = evaluate(&walk, &graph, root, &cancelled, &cancel_after_compute, &provisional_edges).unwrap();
                        assert!(computes.get() > 0, "cancelled path must actually compute");
                        assert!(matches!(answer, CycleAnswer::Provisional(_)), "cancelled walk must remain provisional");
                        assert_eq!(settled(&graph, root, evaluate(&walk, &graph, root, &|| false, &|| Ok(()), &provisional_edges).unwrap()), fresh);

                        // Fail a later queued compute where the graph reaches another node.
                        let fail_at = if fresh.len() > 1 { 2 } else { 1 };
                        let computes = Cell::new(0);
                        let fail_compute = || {
                            computes.set(computes.get() + 1);
                            if computes.get() == fail_at { Err("compute failed") } else { Ok(()) }
                        };
                        assert!(matches!(evaluate(&walk, &graph, root, &|| false, &fail_compute, &provisional_edges), Err("compute failed")));
                        assert_eq!(computes.get(), fail_at);
                        assert_eq!(settled(&graph, root, evaluate(&walk, &graph, root, &|| false, &|| Ok(()), &provisional_edges).unwrap()), fresh);
                    }
                    for neighbours in &mut graph { neighbours.reverse(); }
                }
            }
            assert!(provisional_edges.get() > 0, "no nested dependency edge was traversed");
        }
    }

    #[test]
    fn walk_slot_owner_forwards_reclaim_hooks() {
        use brokk_bifrost_core::retention_budget::{
            RetentionBudget, SharedAllocation, assert_wrapper_reclaim_forwarding,
        };
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let mut fill: WalkEntry<u64, u64> = ReplayingMemoEntry::from_parts_weighted(
            WalkValues {
                values: vec![(1, WalkState::Provisional(42))],
                graph: None,
            },
            brokk_bifrost_core::analyzer::memo_attribution::CapturedMemoReads::flat(
                Arc::from([]),
                false,
                Default::default(),
                None,
                None,
            ),
            4_096,
        );
        fill.charge_allocated(&budget, OpaqueReadReceipt::retained_bytes);
        let fill = Arc::new(fill);
        let wrapped = WalkSlot::Owner(SharedAllocation::new(Arc::clone(&fill)));
        assert_wrapper_reclaim_forwarding(&budget, wrapped, Some(fill), 4_096);
    }
}

#[cfg(test)]
mod inline_payload_tests {
    use super::*;

    #[test]
    fn scalar_walks_charge_their_payload() {
        assert!(inline_payload_weight(&(), &false) as usize >= std::mem::size_of::<bool>());
        assert!(
            inline_payload_weight(&(), &MacroEscapeKind::MayExportCrossCrate) as usize
                >= std::mem::size_of::<MacroEscapeKind>()
        );
    }
}
