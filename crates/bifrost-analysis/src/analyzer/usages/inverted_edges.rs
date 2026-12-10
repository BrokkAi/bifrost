//! The driver for the inverted whole-workspace edge build.
//!
//! `usage_graph` builds a caller→callee graph. The scalable shape is a single
//! pass over files: walk each file once, resolve every reference to the callee it
//! names, and attribute it to its enclosing declaration. This module owns
//! everything except the walk:
//!
//! - [`build_file_declarations`] — the per-file declaration index, from an
//!   `IAnalyzer` or a cached `FileState`.
//! - [`parse_and_collect`] — parse one file on demand, hand the language a
//!   [`FileEdgeScanInput`], and drop the tree when it returns.
//! - [`build_edge_output`] — the parallel fan-out over files.
//! - [`merge_and_cap`] — sum per-file results and drop callees past the call-site
//!   cap into `truncated`.
//!
//! A language supplies one function per file: `FnOnce(&FileEdgeScanInput<K>) ->
//! PerFileEdges<K>`. Both of those types, and the per-reference accounting rules
//! on `PerFileEdges`, live in `brokk-bifrost-core`, so the scan is pure logic
//! over core types and a language crate can implement it without depending on
//! this one. See the Go implementation in [`super::go_graph`] for the reference
//! shape.
//!
//! The engine is generic over its node-key type `K` (see [`NodeKey`]). Most
//! languages are package-scoped: a bare fqn is globally unique, so `K = String`
//! (the default). Module-scoped ecosystems (JS/TS), where the same bare export
//! name in two files is two distinct symbols, instantiate the same engine with
//! `K = UsageNodeKey` so endpoints carry the file. There is one implementation of
//! every accounting rule — only the key type differs.

pub(crate) use brokk_bifrost_core::analyzer::usages::inverted_edges::{
    CallSite, ClassRangeIndex, FileDeclarations, FileEdgeScanInput, JsTsScopedUsageEdges, NodeKey,
    PerFileEdges, UnprovenCallSite, UsageEdgeWeights, UsageEdges, UsageNodeKey,
    UsageReferenceCounts,
};

use brokk_bifrost_core::analyzer::model::CodeUnitType;
use brokk_bifrost_core::analyzer::usages::inverted_edges::{TerminalCatalog, terminal_index};

use crate::analyzer::common::declaration_language_for_file;
use crate::analyzer::tree_sitter_analyzer::{FileState, enclosing_code_unit_order};
use crate::analyzer::usages::parsed_tree::{ParseSpec, ParsedTreeHandle, parse_tree_sitter_source};
use crate::analyzer::{AnalyzerQueryScope, CodeUnit, IAnalyzer, ProjectFile, QueryScope, Range};
use crate::hash::{HashMap, HashSet};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::mem::size_of;
use std::sync::Arc;

/// [`ClassRangeIndex`] over a persisted file state, for scans that already
/// hydrated one and would otherwise pay the declaration/range queries twice.
#[doc(hidden)]
pub fn class_range_index_from_state(state: &FileState) -> ClassRangeIndex {
    class_range_index_from_declaration_ranges(&state.declarations, &state.ranges)
}

/// [`class_range_index_from_state`] over the two maps it actually reads, for a
/// scan whose per-file record is a language crate's decode of the state rather
/// than the state itself.
#[doc(hidden)]
pub fn class_range_index_from_declaration_ranges(
    declarations: &HashSet<CodeUnit>,
    ranges: &HashMap<CodeUnit, Vec<Range>>,
) -> ClassRangeIndex {
    ClassRangeIndex::from_class_spans(declarations.iter().filter(|unit| unit.is_class()).flat_map(
        |unit| {
            ranges
                .get(unit)
                .into_iter()
                .flatten()
                .map(move |range| (unit.clone(), *range))
        },
    ))
}

/// A callee with more distinct call sites than this is reported as truncated and
/// contributes no edges. Tied to the per-symbol scan's guardrail
/// (`DEFAULT_MAX_USAGES`) so `usage_graph`'s truncation matches `scan_usages`.
#[doc(hidden)]
pub const MAX_CALLSITES: usize = crate::analyzer::usages::DEFAULT_MAX_USAGES;

/// The endpoint-admission contract for one inverted edge build.
///
/// Weight consumers retain a closed graph domain. The public rooted graph uses
/// an open callee domain so it can start with only its caller frontier and
/// validate exact resolved targets after the scan. Inbound consumers invert
/// that shape: every indexed enclosing declaration may be a caller, while the
/// requested callee catalog remains closed.
#[doc(hidden)]
pub enum EdgeNodeDomain<'a, K = String> {
    Closed(&'a HashSet<K>),
    ClosedWithCatalog(&'a HashSet<K>, &'a TerminalCatalog<'a, K>),
    Rooted(&'a HashSet<K>),
    Inbound(&'a HashSet<K>),
}

impl<K> Copy for EdgeNodeDomain<'_, K> {}

impl<K> Clone for EdgeNodeDomain<'_, K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, K> EdgeNodeDomain<'a, K> {
    #[doc(hidden)]
    pub fn callers(self) -> &'a HashSet<K> {
        match self {
            Self::Closed(nodes) | Self::ClosedWithCatalog(nodes, _) | Self::Rooted(nodes) => nodes,
            Self::Inbound(_) => unreachable!("inbound domains do not enumerate callers"),
        }
    }
}

/// Selects how a whole-workspace per-file scan is finalized. Language builders
/// are generic over this trait so the AST walk is written once while callers can
/// request either site-bearing API edges or compact weights for graph algorithms.
/// A whole-workspace edge build, accumulated one file at a time.
///
/// The build used to collect every file's [`PerFileEdges`] into a `Vec` and
/// merge at the end, so peak memory was the sum over the workspace rather than
/// the size of the result. On OpenBankProject/OBP-API -- 1,486 Scala files
/// totalling 20 MB of source -- that reached 150 GB of resident memory for a
/// scan that returns no usages, measured at ~0.1 GB per file over a ~1 GB
/// baseline. Absorbing each file as it is produced keeps only one partial per
/// rayon worker alive, so peak tracks the merged result and the worker count,
/// not the file count.
///
/// Both merges are order-insensitive -- `UsageEdges` sorts each edge's sites in
/// [`finish`](Self::finish) and `UsageEdgeWeights` accumulates counts -- so
/// absorbing in parallel and combining partials cannot change the output.
#[doc(hidden)]
pub trait UsageEdgeBuildOutput<K: NodeKey>: Sized {
    /// Partial state for a subset of the workspace's files.
    type Partial: Default + Send;

    /// Fold one file's edges into `partial`, consuming them.
    fn absorb(partial: &mut Self::Partial, per_file: PerFileEdges<K>);

    /// Combine two partials built from disjoint file subsets.
    fn combine(left: Self::Partial, right: Self::Partial) -> Self::Partial;

    /// Apply the call-site cap and any ordering the output guarantees.
    fn finish(partial: Self::Partial) -> Self;
}

/// The result of a whole-workspace edge build that also records whether every
/// selected file produced a per-file result.
///
/// The ordinary usage-graph callers retain their historical best-effort
/// behaviour and may consume the output from an omitted file. Dead-code bulk
/// proofs use this status to avoid retaining such a graph: a missing parse,
/// file state, or provider result is evidence that the graph is incomplete.
#[doc(hidden)]
pub enum UsageEdgeBuildResult<Output> {
    Complete(Output),
    Uncacheable {
        output: Output,
        omitted_files: Vec<ProjectFile>,
    },
}

impl<Output> UsageEdgeBuildResult<Output> {
    pub(crate) fn mark_uncacheable(self) -> Self {
        match self {
            Self::Complete(output) => Self::Uncacheable {
                output,
                omitted_files: Vec::new(),
            },
            uncacheable @ Self::Uncacheable { .. } => uncacheable,
        }
    }
}

/// Cache shape used by dead-code bulk proofs. The owner is one language
/// analyzer instance, so the key only needs the canonical target FQNs; the
/// analyzer instance supplies the generation and language domain.
#[doc(hidden)]
#[derive(Clone)]
pub struct UsageEdgesCache {
    budget: brokk_bifrost_core::retention_budget::RetentionBudget,
    region: brokk_bifrost_core::retention_budget::BudgetRegion<
        crate::analyzer::common::BudgetedKey<Arc<[String]>>,
        brokk_bifrost_core::retention_budget::SharedAllocation<UsageEdges>,
    >,
}

impl UsageEdgesCache {
    pub fn new(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        name: &'static str,
        byte_cap: u64,
    ) -> Self {
        Self {
            budget: budget.clone(),
            region: budget.region_with_byte_cap(name, byte_cap),
        }
    }

    pub fn get(&self, key: &Arc<[String]>) -> Option<Arc<UsageEdges>> {
        let lookup = crate::analyzer::common::BudgetedKey::lookup(Arc::clone(key));
        self.region
            .get(&lookup)
            .or_else(|| self.region.revive(&lookup))
            .map(|hit| Arc::clone(hit.arc()))
    }

    pub fn insert(&self, key: Arc<[String]>, edges: Arc<UsageEdges>) {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::retention_budget::{SelfCharged, SharedAllocation};
        let key_bytes = allocation_size(
            key.len()
                .saturating_mul(size_of::<String>())
                .saturating_add(2 * size_of::<usize>()),
        )
        .saturating_add(
            key.iter()
                .map(|target| allocation_size(target.capacity()))
                .sum::<usize>(),
        );
        let payload_bytes = allocation_size(size_of::<UsageEdges>() + 2 * size_of::<usize>())
            .saturating_add(weight_usage_edge_contents(0, &edges) as usize);
        if edges.charge_to_budget(&self.budget, payload_bytes)
            && edges.allocation_charge().is_charged()
        {
            drop(self.region.insert_shared(
                crate::analyzer::common::BudgetedKey::new(key, key_bytes),
                SharedAllocation::new(edges),
            ));
        }
    }

    pub fn invalidate_all(&self) {
        self.region.invalidate_all();
    }

    pub fn run_pending_tasks(&self) {
        self.region.run_pending_tasks();
    }

    pub fn entry_count(&self) -> u64 {
        self.region.stats().entries as u64
    }
}

pub(crate) fn sorted_usage_edge_targets(targets: &HashSet<String>) -> Arc<[String]> {
    let mut targets = targets.iter().cloned().collect::<Vec<_>>();
    targets.sort_unstable();
    targets.into()
}

fn weight_usage_edge_contents(key_bytes: usize, edges: &UsageEdges) -> u32 {
    let edge_bytes = edges
        .edges
        .iter()
        .map(|((caller, callee), sites)| {
            caller.len()
                + callee.len()
                + sites
                    .iter()
                    .map(|site| size_of::<CallSite>() + site.path.len())
                    .sum::<usize>()
        })
        .sum::<usize>();
    let summary_bytes = edges
        .truncated
        .keys()
        .chain(edges.unproven_inbound.keys())
        .map(|name| size_of::<String>() + name.len() + size_of::<usize>())
        .sum::<usize>();
    let unresolved_bytes = edges
        .unproven_sites
        .iter()
        .map(|((caller, name), sites)| {
            caller.as_deref().map_or(0, str::len)
                + name.len()
                + sites
                    .iter()
                    .map(|site| {
                        size_of::<UnprovenCallSite>()
                            + site.path.len()
                            // Charge shared identities conservatively per site.
                            + site.enclosing.as_ref().map_or(0, |unit| {
                                unit.fq_name_str().len()
                                    + unit.signature().map_or(0, str::len)
                                    + unit.source().retained_bytes()
                            })
                    })
                    .sum::<usize>()
        })
        .sum::<usize>();
    let missing_import_bytes = edges
        .unresolved_relative_imports
        .iter()
        .map(|(path, targets)| {
            path.len()
                + targets
                    .iter()
                    .map(|gap| gap.target.len() + std::mem::size_of_val(&gap.kind))
                    .sum::<usize>()
        })
        .sum::<usize>();
    (key_bytes + edge_bytes + summary_bytes + unresolved_bytes + missing_import_bytes)
        .clamp(1, u32::MAX as usize) as u32
}

/// Cache a dead-code bulk graph only when its builder explicitly reports that
/// every selected input was processed. A best-effort graph from an omitted
/// input remains available to the current report, but is never published into
/// the generation-local cache.
#[doc(hidden)]
pub fn cached_dead_code_usage_edges(
    analyzer: &dyn IAnalyzer,
    cache: &UsageEdgesCache,
    targets: &HashSet<String>,
    build: impl FnOnce(
        brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    ) -> Option<UsageEdgeBuildResult<UsageEdges>>,
) -> Option<Arc<UsageEdges>> {
    let cancellation = analyzer.active_query_cancellation();
    if cancellation
        .as_ref()
        .is_some_and(crate::CancellationToken::is_cancelled)
    {
        return None;
    }
    let scope = match cancellation.as_ref() {
        Some(cancellation) => AnalyzerQueryScope::with_cancellation(analyzer, cancellation),
        None => AnalyzerQueryScope::new(analyzer),
    };
    let result = cache_complete_usage_edges(cache, targets, || {
        let result = build(scope.token())?;
        if cancellation
            .as_ref()
            .is_some_and(crate::CancellationToken::is_cancelled)
            || scope.store_error().is_some()
        {
            Some(result.mark_uncacheable())
        } else {
            Some(result)
        }
    });
    if cancellation
        .as_ref()
        .is_some_and(crate::CancellationToken::is_cancelled)
    {
        None
    } else {
        result
    }
}

fn cache_complete_usage_edges(
    cache: &UsageEdgesCache,
    targets: &HashSet<String>,
    build: impl FnOnce() -> Option<UsageEdgeBuildResult<UsageEdges>>,
) -> Option<Arc<UsageEdges>> {
    let key = sorted_usage_edge_targets(targets);
    if let Some(cached) = cache.get(&key) {
        return Some(cached);
    }
    match build()? {
        UsageEdgeBuildResult::Complete(edges) => {
            let edges = Arc::new(edges);
            cache.insert(key, Arc::clone(&edges));
            Some(edges)
        }
        UsageEdgeBuildResult::Uncacheable {
            output,
            omitted_files,
        } => {
            debug_assert!(omitted_files.windows(2).all(|files| files[0] < files[1]));
            Some(Arc::new(output))
        }
    }
}

impl<K: NodeKey + Send> UsageEdgeBuildOutput<K> for UsageEdges<K> {
    type Partial = EdgeSitesPartial<K>;

    fn absorb(partial: &mut Self::Partial, per_file: PerFileEdges<K>) {
        partial.absorb(per_file);
    }

    fn combine(mut left: Self::Partial, right: Self::Partial) -> Self::Partial {
        left.combine(right);
        left
    }

    fn finish(partial: Self::Partial) -> Self {
        partial.finish()
    }
}

impl<K: NodeKey + Send> UsageEdgeBuildOutput<K> for UsageEdgeWeights<K> {
    type Partial = EdgeWeightsPartial<K>;

    fn absorb(partial: &mut Self::Partial, per_file: PerFileEdges<K>) {
        partial.absorb(per_file);
    }

    fn combine(mut left: Self::Partial, right: Self::Partial) -> Self::Partial {
        left.combine(right);
        left
    }

    fn finish(partial: Self::Partial) -> Self {
        partial.finish()
    }
}

#[doc(hidden)]
pub fn build_file_declarations<K: NodeKey>(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> FileDeclarations<K> {
    build_file_declarations_with_file_scope(analyzer, file, false)
}

#[doc(hidden)]
pub fn build_file_declarations_with_file_scope<K: NodeKey>(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    include_file_scope: bool,
) -> FileDeclarations<K> {
    let mut enclosers = Vec::new();
    let mut enclosing_units = HashMap::default();
    let mut definitions: HashMap<K, Vec<(usize, usize)>> = HashMap::default();
    for unit in analyzer
        .declarations(file)
        .into_iter()
        .filter(|unit| include_file_scope || !unit.is_file_scope())
    {
        let ranges = analyzer.ranges(&unit);
        append_file_declaration_ranges(
            &unit,
            &ranges,
            &mut enclosers,
            &mut enclosing_units,
            &mut definitions,
        );
    }
    if include_file_scope {
        let file_scope = CodeUnit::file_scope(file.clone());
        let ranges = analyzer.ranges(&file_scope);
        append_file_declaration_ranges(
            &file_scope,
            &ranges,
            &mut enclosers,
            &mut enclosing_units,
            &mut definitions,
        );
    }
    FileDeclarations {
        enclosers,
        enclosing_units,
        definitions,
    }
}

fn append_file_declaration_ranges<K: NodeKey>(
    unit: &CodeUnit,
    ranges: &[crate::analyzer::Range],
    enclosers: &mut Vec<(usize, usize, K)>,
    enclosing_units: &mut HashMap<(usize, usize, K), CodeUnit>,
    definitions: &mut HashMap<K, Vec<(usize, usize)>>,
) {
    let key = K::from_unit(unit);
    for range in ranges {
        let span = (range.start_byte, range.end_byte);
        // Scala primary constructors share the class's full source span.
        // Retain their definitions while the source class owns references;
        // equal-span caller selection must not depend on iteration order.
        let synthetic_scala_constructor = unit.is_synthetic()
            && unit.is_function()
            && declaration_language_for_file(unit.source()) == crate::analyzer::Language::Scala;
        if !synthetic_scala_constructor {
            let entry = (span.0, span.1, key.clone());
            match enclosing_units.entry(entry.clone()) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(unit.clone());
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    // A Java record component declares its field and implicit
                    // accessor over one range and name. Keep the declaration
                    // `enclosing_code_unit` selects for that span, whatever
                    // order the declarations arrive in.
                    let order = enclosing_code_unit_order((range, unit), (range, slot.get()));
                    debug_assert!(
                        order.is_ne() || slot.get() == unit,
                        "conflicting enclosing declarations: previous={:?}, incoming={unit:?}",
                        slot.get()
                    );
                    if order.is_lt() {
                        slot.insert(unit.clone());
                    }
                }
            }
            enclosers.push(entry);
        }
        definitions.entry(key.clone()).or_default().push(span);
    }
}

#[doc(hidden)]
pub fn build_file_declarations_from_state<K: NodeKey>(state: &FileState) -> FileDeclarations<K> {
    build_file_declarations_from_state_with_file_scope(state, false)
}

#[doc(hidden)]
pub fn build_file_declarations_from_state_with_file_scope<K: NodeKey>(
    state: &FileState,
    include_file_scope: bool,
) -> FileDeclarations<K> {
    build_file_declarations_from_declaration_ranges_with_file_scope(
        &state.declarations,
        &state.ranges,
        include_file_scope,
    )
}

/// [`build_file_declarations_from_state`] over the two maps it actually reads,
/// with a declaration filter; see [`class_range_index_from_declaration_ranges`].
#[doc(hidden)]
pub fn build_file_declarations_from_declaration_ranges_filtered<K: NodeKey>(
    declarations: &HashSet<CodeUnit>,
    ranges: &HashMap<CodeUnit, Vec<Range>>,
    include: impl Fn(&CodeUnit) -> bool,
) -> FileDeclarations<K> {
    build_file_declarations_from_declaration_ranges_with_filter(
        declarations,
        ranges,
        false,
        include,
    )
}

pub(crate) fn build_file_declarations_from_declaration_ranges_with_file_scope<K: NodeKey>(
    declarations: &HashSet<CodeUnit>,
    ranges: &HashMap<CodeUnit, Vec<Range>>,
    include_file_scope: bool,
) -> FileDeclarations<K> {
    build_file_declarations_from_declaration_ranges_with_filter(
        declarations,
        ranges,
        include_file_scope,
        |_| true,
    )
}

fn build_file_declarations_from_declaration_ranges_with_filter<K: NodeKey>(
    declarations: &HashSet<CodeUnit>,
    ranges: &HashMap<CodeUnit, Vec<Range>>,
    include_file_scope: bool,
    include: impl Fn(&CodeUnit) -> bool,
) -> FileDeclarations<K> {
    let mut enclosers = Vec::new();
    let mut enclosing_units = HashMap::default();
    let mut definitions: HashMap<K, Vec<(usize, usize)>> = HashMap::default();
    for unit in declarations
        .iter()
        .filter(|unit| include_file_scope || !unit.is_file_scope())
        .filter(|unit| include(unit))
    {
        let unit_ranges = ranges.get(unit).map(Vec::as_slice).unwrap_or(&[]);
        append_file_declaration_ranges(
            unit,
            unit_ranges,
            &mut enclosers,
            &mut enclosing_units,
            &mut definitions,
        );
    }
    FileDeclarations {
        enclosers,
        enclosing_units,
        definitions,
    }
}

/// Drive a whole-workspace inverted edge build over `files` in parallel, where each
/// language closure produces one file's [`PerFileEdges`] (or `None` to skip it).
///
/// This owns the language-agnostic parts — the parallel fan-out and the final
/// merge/cap — and leaves each language a single `scan(file) -> Option<PerFileEdges>`
/// closure. The closure obtains the file's source/tree/line starts (the local-parse
/// languages parse it on demand via [`super::parsed_tree::parse_tree_sitter_source`];
/// the graph-based languages borrow it from their project graph), then builds its
/// edges with [`collect_file_edges`]. Because nothing is borrowed across the walk,
/// a closure that parses on demand can drop its tree before returning — so at most a
/// handful of trees (≈ the rayon worker count) are live at once instead of the whole
/// workspace.
///
/// `keep_file` drops out-of-scope caller files (tests / path filter) before the
/// closure runs. See the Go implementation in [`super::go_graph`] for the canonical
/// `scan` shape.
#[allow(clippy::redundant_closure)] // the closure borrows `scan`; see the note above
#[doc(hidden)]
pub fn build_edge_weights<K, KeepFn, ScanFn>(
    files: &[ProjectFile],
    keep_file: KeepFn,
    scan: ScanFn,
) -> UsageEdgeWeights<K>
where
    K: NodeKey + Send,
    KeepFn: Fn(&ProjectFile) -> bool + Sync,
    ScanFn: Fn(&ProjectFile) -> Option<PerFileEdges<K>> + Sync,
{
    build_edge_output(files, keep_file, scan)
}

#[allow(clippy::redundant_closure)] // the closure borrows `scan`; see the note above
#[doc(hidden)]
pub fn build_edge_output<K, Output, KeepFn, ScanFn>(
    files: &[ProjectFile],
    keep_file: KeepFn,
    scan: ScanFn,
) -> Output
where
    K: NodeKey + Send,
    Output: UsageEdgeBuildOutput<K>,
    KeepFn: Fn(&ProjectFile) -> bool + Sync,
    ScanFn: Fn(&ProjectFile) -> Option<PerFileEdges<K>> + Sync,
{
    // Stream: fold each file into a per-worker partial and drop it, rather than
    // collecting every file's edges and merging at the end. Peak memory then
    // tracks the merged result plus one partial per rayon worker, instead of the
    // whole workspace at once.
    let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
    let partial = files
        .par_iter()
        .filter(|file| context.run(|| keep_file(file)))
        // Borrow `scan` rather than move it: it's `Sync` but not necessarily `Send`,
        // and rayon shares one mapper across worker threads.
        .filter_map(|file| context.run(|| scan(file)))
        .fold(Output::Partial::default, |mut partial, per_file| {
            Output::absorb(&mut partial, per_file);
            partial
        })
        .reduce(Output::Partial::default, Output::combine);
    Output::finish(partial)
}

/// Drive a whole-workspace edge build while retaining the identities of files
/// whose scan could not produce a per-file result.
///
/// This is deliberately an opt-in sibling of [`build_edge_output`]. Existing
/// usage paths continue to receive their best-effort graph, while callers that
/// publish a graph beyond the current request can fail closed on omitted input.
#[doc(hidden)]
pub fn build_edge_output_with_completeness<K, Output, KeepFn, ScanFn>(
    files: &[ProjectFile],
    keep_file: KeepFn,
    scan: ScanFn,
) -> UsageEdgeBuildResult<Output>
where
    K: NodeKey + Send,
    Output: UsageEdgeBuildOutput<K>,
    KeepFn: Fn(&ProjectFile) -> bool + Sync,
    ScanFn: Fn(&ProjectFile) -> Option<PerFileEdges<K>> + Sync,
{
    // Streamed for the same reason as `build_edge_output`: the omitted-file
    // identities are small and must be kept, but the per-file edge maps are not
    // and must not accumulate.
    let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
    let (partial, mut omitted_files) = files
        .par_iter()
        .filter(|file| context.run(|| keep_file(file)))
        .map(|file| context.run(|| scan(file).map_or_else(|| Err(file.clone()), Ok)))
        .fold(
            || (Output::Partial::default(), Vec::new()),
            |(mut partial, mut omitted), result| {
                match result {
                    Ok(per_file) => Output::absorb(&mut partial, per_file),
                    Err(file) => omitted.push(file),
                }
                (partial, omitted)
            },
        )
        .reduce(
            || (Output::Partial::default(), Vec::new()),
            |(left_partial, mut left_omitted), (right_partial, right_omitted)| {
                left_omitted.extend(right_omitted);
                (Output::combine(left_partial, right_partial), left_omitted)
            },
        );
    omitted_files.sort_unstable();
    omitted_files.dedup();
    let output = Output::finish(partial);
    if omitted_files.is_empty() {
        UsageEdgeBuildResult::Complete(output)
    } else {
        UsageEdgeBuildResult::Uncacheable {
            output,
            omitted_files,
        }
    }
}

#[allow(clippy::redundant_closure)] // the closure borrows `scan`; see the note below
/// Build one file's edges: construct its declaration index and the
/// [`FileEdgeScanInput`] the language reads, run the language `scan`, and stamp the
/// file path onto the result. Every borrow the input hands out is scoped to this
/// call, so the caller is free to drop the parsed tree / source / line starts as
/// soon as this returns.
#[doc(hidden)]
pub fn collect_file_edges<K, S>(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    nodes: &HashSet<K>,
    parsed: &dyn ParsedTreeHandle,
    scan: S,
) -> PerFileEdges<K>
where
    K: NodeKey,
    S: FnOnce(&FileEdgeScanInput<'_, K>) -> PerFileEdges<K>,
{
    let declarations = build_file_declarations(analyzer, file);
    collect_file_edges_with_declarations(file, nodes, parsed, declarations, scan)
}

pub(crate) fn collect_file_edges_with_declarations<K, S>(
    file: &ProjectFile,
    nodes: &HashSet<K>,
    parsed: &dyn ParsedTreeHandle,
    declarations: FileDeclarations<K>,
    scan: S,
) -> PerFileEdges<K>
where
    K: NodeKey,
    S: FnOnce(&FileEdgeScanInput<'_, K>) -> PerFileEdges<K>,
{
    collect_file_edges_with_domain(
        file,
        EdgeNodeDomain::Closed(nodes),
        parsed,
        declarations,
        scan,
    )
}

#[doc(hidden)]
pub fn collect_file_edges_with_domain<K, S>(
    file: &ProjectFile,
    domain: EdgeNodeDomain<'_, K>,
    parsed: &dyn ParsedTreeHandle,
    declarations: FileDeclarations<K>,
    scan: S,
) -> PerFileEdges<K>
where
    K: NodeKey,
    S: FnOnce(&FileEdgeScanInput<'_, K>) -> PerFileEdges<K>,
{
    // A closed or inbound domain groups its callees by terminal name, and where
    // a rendered qualified name's terminal segment starts is decided by the
    // spelling rules of the language that named the declaration -- the same
    // rules that rendered it. One edge build covers one language, so the
    // scanned file answers for its callees (#3033).
    let language = declaration_language_for_file(file);
    let knowledge = crate::analyzer::languages::language_knowledge(language)
        .expect("edge scans require registered language knowledge");
    let default_catalog;
    let (callers, callees, catalog) = match domain {
        EdgeNodeDomain::Closed(nodes) => {
            default_catalog = terminal_index(knowledge, nodes, |_| vec![CodeUnitType::Function]);
            (Some(nodes), Some(nodes), &default_catalog)
        }
        EdgeNodeDomain::ClosedWithCatalog(nodes, catalog) => (Some(nodes), Some(nodes), catalog),
        EdgeNodeDomain::Rooted(callers) => {
            default_catalog = HashMap::default();
            (Some(callers), None, &default_catalog)
        }
        EdgeNodeDomain::Inbound(callees) => {
            default_catalog = terminal_index(knowledge, callees, |_| vec![CodeUnitType::Function]);
            (None, Some(callees), &default_catalog)
        }
    };
    let input = FileEdgeScanInput::new(
        brokk_bifrost_core::analyzer::usages::inverted_edges::FileEdgeSyntax {
            tree: parsed.tree(),
            source: parsed.source(),
            line_starts: parsed.line_starts(),
        },
        knowledge,
        callers,
        callees,
        &declarations,
        catalog,
    );
    let mut out = scan(&input);
    out.path = crate::path_utils::rel_path_string(file);
    out
}

/// Parse `file` on demand, build its edges via [`collect_file_edges`], and drop the
/// tree / source / line starts when this returns — bounding live trees to ≈ the rayon
/// worker count. Returns `None` for unavailable source or a failed parse. The `scan`
/// closure receives the file's [`FileEdgeScanInput`] and owns the language AST walk.
/// Centralizing source access, parsing, and tree-lifetime scoping here
/// keeps the six local-parse adapters from each repeating them, and gives a single
/// home for any later parse-failure handling, tracing, or memory instrumentation.
/// See the Java builder for the shape.
///
/// String-keyed only: the six local-parse package languages are package-scoped, so
/// generalizing this over [`NodeKey`] would push file-scoping bounds onto code that
/// has no business knowing about it. Module-scoped languages route through their own
/// cross-file index instead of this on-demand parse.
#[doc(hidden)]
pub fn parse_and_collect_with_domain<S>(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    domain: EdgeNodeDomain<'_>,
    spec: ParseSpec<'_>,
    scan: S,
) -> Option<PerFileEdges>
where
    S: FnOnce(&FileEdgeScanInput<'_>) -> PerFileEdges,
{
    let parsed = parse_tree_sitter_source(analyzer.indexed_source(file)?, spec)?;
    let declarations = build_file_declarations(analyzer, file);
    Some(collect_file_edges_with_domain(
        file,
        domain,
        &parsed,
        declarations,
        scan,
    ))
}

#[doc(hidden)]
pub fn parse_and_collect_with_declarations_and_domain<S>(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    domain: EdgeNodeDomain<'_>,
    spec: ParseSpec<'_>,
    declarations: FileDeclarations,
    scan: S,
) -> Option<PerFileEdges>
where
    S: FnOnce(&FileEdgeScanInput<'_>) -> PerFileEdges,
{
    let parsed = parse_tree_sitter_source(analyzer.indexed_source(file)?, spec)?;
    Some(collect_file_edges_with_domain(
        file,
        domain,
        &parsed,
        declarations,
        scan,
    ))
}

#[doc(hidden)]
pub fn parse_source_and_collect_with_declarations_and_domain<S>(
    source: String,
    file: &ProjectFile,
    domain: EdgeNodeDomain<'_>,
    spec: ParseSpec<'_>,
    declarations: FileDeclarations,
    scan: S,
) -> Option<PerFileEdges>
where
    S: FnOnce(&FileEdgeScanInput<'_>) -> PerFileEdges,
{
    let parsed = parse_tree_sitter_source(source, spec)?;
    Some(collect_file_edges_with_domain(
        file,
        domain,
        &parsed,
        declarations,
        scan,
    ))
}

/// Sum per-file results and drop callees past [`MAX_CALLSITES`] into `truncated`.
/// Call sites accumulated so far, before the call-site cap is applied.
///
/// Each file's `edge_lines` already holds the distinct lines for that file, so
/// concatenating per-file `(path, line)` pairs yields distinct `(file, line)`
/// sites per edge. Unioning line numbers across files would instead collapse
/// the same line number appearing in two files (e.g. a partial class) and
/// undercount.
#[doc(hidden)]
pub struct EdgeSitesPartial<K: NodeKey> {
    edge_sites: BTreeMap<(K, K), Vec<CallSite>>,
    callsites: BTreeMap<K, usize>,
    unproven_inbound: BTreeMap<K, usize>,
    unproven_sites: BTreeMap<(Option<K>, String), Vec<UnprovenCallSite>>,
    unresolved_relative_imports: BTreeMap<
        String,
        Vec<brokk_bifrost_core::analyzer::usages::inverted_edges::RelativeImportGap>,
    >,
}

impl<K: NodeKey> Default for EdgeSitesPartial<K> {
    fn default() -> Self {
        Self {
            edge_sites: BTreeMap::new(),
            callsites: BTreeMap::new(),
            unproven_inbound: BTreeMap::new(),
            unproven_sites: BTreeMap::new(),
            unresolved_relative_imports: BTreeMap::new(),
        }
    }
}

impl<K: NodeKey> EdgeSitesPartial<K> {
    fn absorb(&mut self, file: PerFileEdges<K>) {
        if !file.unresolved_relative_imports.is_empty() {
            self.unresolved_relative_imports
                .entry(file.path.clone())
                .or_default()
                .extend(file.unresolved_relative_imports.iter().cloned());
        }
        for (key, lines) in file.edge_lines {
            let sites = self.edge_sites.entry(key).or_default();
            sites.extend(lines.into_iter().map(|(line, mut evidence)| {
                evidence.spans.sort_unstable();
                CallSite {
                    path: file.path.clone(),
                    line,
                    spans: evidence.spans,
                    exact_targets: evidence.exact_targets,
                }
            }));
        }
        let unproven_path: Arc<str> = file.path.into();
        for (key, ranges) in file.unproven_sites {
            self.unproven_sites
                .entry(key)
                .or_default()
                .extend(
                    ranges
                        .into_iter()
                        .map(|(range, evidence)| UnprovenCallSite {
                            name: evidence.name,
                            path: Arc::clone(&unproven_path),
                            range,
                            enclosing: evidence.enclosing,
                        }),
                );
        }
        accumulate_site_counts(&mut self.callsites, file.callsites, |sites| sites.len());
        accumulate_site_counts(&mut self.unproven_inbound, file.unproven_inbound, |sites| {
            sites.len()
        });
    }

    fn combine(&mut self, other: Self) {
        for (path, targets) in other.unresolved_relative_imports {
            self.unresolved_relative_imports
                .entry(path)
                .or_default()
                .extend(targets);
        }
        for (key, sites) in other.unproven_sites {
            self.unproven_sites.entry(key).or_default().extend(sites);
        }
        for (key, sites) in other.edge_sites {
            self.edge_sites.entry(key).or_default().extend(sites);
        }
        for (callee, total) in other.callsites {
            *self.callsites.entry(callee).or_insert(0) += total;
        }
        for (callee, total) in other.unproven_inbound {
            *self.unproven_inbound.entry(callee).or_insert(0) += total;
        }
    }

    fn finish(self) -> UsageEdges<K> {
        let mut result = cap_edge_sites(
            self.edge_sites,
            self.callsites,
            self.unproven_inbound,
            self.unproven_sites,
        );
        result.unresolved_relative_imports = self.unresolved_relative_imports;
        for targets in result.unresolved_relative_imports.values_mut() {
            targets.sort();
            targets.dedup();
        }
        result
    }
}

#[doc(hidden)]
pub fn merge_and_cap<K: NodeKey>(per_file: Vec<PerFileEdges<K>>) -> UsageEdges<K> {
    let mut partial = EdgeSitesPartial::default();
    for file in per_file {
        partial.absorb(file);
    }
    partial.finish()
}

fn cap_edge_sites<K: NodeKey>(
    edge_sites: BTreeMap<(K, K), Vec<CallSite>>,
    callsites: BTreeMap<K, usize>,
    unproven_inbound: BTreeMap<K, usize>,
    mut unproven_sites: BTreeMap<(Option<K>, String), Vec<UnprovenCallSite>>,
) -> UsageEdges<K> {
    let truncated = truncated_call_sites(callsites);
    let edges: BTreeMap<(K, K), Vec<CallSite>> = edge_sites
        .into_iter()
        .filter(|((_, callee), _)| !truncated.contains_key(callee))
        .map(|(key, mut sites)| {
            // Deterministic output independent of file/line hash iteration order.
            sites.sort();
            (key, sites)
        })
        .collect();

    let mut unproven_sites_complete = true;
    unproven_sites.retain(|_, sites| {
        sites.sort_unstable();
        sites.dedup();
        if sites.len() > MAX_CALLSITES {
            unproven_sites_complete = false;
            return false;
        }
        true
    });
    UsageEdges {
        edges,
        truncated,
        unproven_inbound,
        unproven_sites,
        unproven_sites_complete,
        unresolved_relative_imports: BTreeMap::new(),
        incomplete_inventory: None,
        retention_charge: Default::default(),
    }
}

/// Reference-kind counts accumulated so far, before the call-site cap.
#[doc(hidden)]
pub struct EdgeWeightsPartial<K: NodeKey> {
    edge_weights: BTreeMap<(K, K), UsageReferenceCounts>,
    callsites: BTreeMap<K, usize>,
    unproven_inbound: BTreeMap<K, usize>,
}

impl<K: NodeKey> Default for EdgeWeightsPartial<K> {
    fn default() -> Self {
        Self {
            edge_weights: BTreeMap::new(),
            callsites: BTreeMap::new(),
            unproven_inbound: BTreeMap::new(),
        }
    }
}

impl<K: NodeKey> EdgeWeightsPartial<K> {
    fn absorb(&mut self, file: PerFileEdges<K>) {
        for (key, lines) in file.edge_lines {
            let counts = self.edge_weights.entry(key).or_default();
            for evidence in lines.into_values() {
                counts.record(evidence.kind);
            }
        }
        accumulate_site_counts(&mut self.callsites, file.callsites, |sites| sites.len());
        accumulate_site_counts(&mut self.unproven_inbound, file.unproven_inbound, |sites| {
            sites.len()
        });
    }

    fn combine(&mut self, other: Self) {
        for (key, counts) in other.edge_weights {
            let target = self.edge_weights.entry(key).or_default();
            target.calls = target.calls.saturating_add(counts.calls);
            target.members = target.members.saturating_add(counts.members);
            target.types = target.types.saturating_add(counts.types);
            target.other = target.other.saturating_add(counts.other);
        }
        for (callee, total) in other.callsites {
            *self.callsites.entry(callee).or_insert(0) += total;
        }
        for (callee, total) in other.unproven_inbound {
            *self.unproven_inbound.entry(callee).or_insert(0) += total;
        }
    }

    fn finish(self) -> UsageEdgeWeights<K> {
        cap_edge_weights(self.edge_weights, self.callsites, self.unproven_inbound)
    }
}

/// Merge an already-materialised file set into weights. The whole-workspace
/// driver streams instead (see [`UsageEdgeBuildOutput`]), so this remains only
/// for tests that construct their file set directly.
#[cfg(test)]
pub(crate) fn merge_weights_and_cap<K: NodeKey>(
    per_file: Vec<PerFileEdges<K>>,
) -> UsageEdgeWeights<K> {
    let mut partial = EdgeWeightsPartial::default();
    for file in per_file {
        partial.absorb(file);
    }
    partial.finish()
}

fn cap_edge_weights<K: NodeKey>(
    edge_weights: BTreeMap<(K, K), UsageReferenceCounts>,
    callsites: BTreeMap<K, usize>,
    unproven_inbound: BTreeMap<K, usize>,
) -> UsageEdgeWeights<K> {
    let truncated = truncated_call_sites(callsites);
    let edges: BTreeMap<(K, K), UsageReferenceCounts> = edge_weights
        .into_iter()
        .filter(|((_, callee), _)| !truncated.contains_key(callee))
        .collect();

    UsageEdgeWeights {
        edges,
        truncated,
        unproven_inbound,
    }
}

fn accumulate_site_counts<K: NodeKey, Sites>(
    totals: &mut BTreeMap<K, usize>,
    sites_by_callee: impl IntoIterator<Item = (K, Sites)>,
    site_count: impl Fn(&Sites) -> usize,
) {
    for (callee, sites) in sites_by_callee {
        *totals.entry(callee).or_insert(0) += site_count(&sites);
    }
}

fn truncated_call_sites<K: NodeKey>(callsites: BTreeMap<K, usize>) -> BTreeMap<K, usize> {
    callsites
        .into_iter()
        .filter(|(_, total)| *total > MAX_CALLSITES)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::Language;
    use crate::text_utils::find_line_index_for_offset;
    use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageReferenceKind;
    use brokk_bifrost_core::analyzer::usages::inverted_edges::classify_reference_node;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Node;

    fn find_node<'tree>(root: Node<'tree>, source: &str, kind: &str, text: &str) -> Node<'tree> {
        let mut found = None;
        brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(root, true, |node| {
            if node.kind() == kind
                && source
                    .get(node.start_byte()..node.end_byte())
                    .is_some_and(|candidate| candidate == text)
            {
                found = Some(node);
                brokk_bifrost_core::analyzer::tree_walk::WalkControl::Break
            } else {
                brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
            }
        });
        found.unwrap_or_else(|| panic!("missing {kind} node {text:?}"))
    }

    fn assert_reference_classifier(
        language: &str,
        grammar: tree_sitter::Language,
        source: &str,
        expected: &[(&str, &str, UsageReferenceKind)],
    ) {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&grammar).unwrap();
        let tree = parser
            .parse(source, None)
            .unwrap_or_else(|| panic!("{language} source"));
        let root = tree.root_node();
        for (kind, text, expected) in expected {
            assert_eq!(
                classify_reference_node(find_node(root, source, kind, text)),
                *expected,
                "{language} {kind} {text}"
            );
        }
    }

    #[test]
    fn structured_reference_classifier_distinguishes_language_kinds() {
        let rust = "fn caller(value: Model) { helper(); value.member; value.run(); OTHER; }";
        assert_reference_classifier(
            "Rust",
            tree_sitter_rust::LANGUAGE.into(),
            rust,
            &[
                ("type_identifier", "Model", UsageReferenceKind::Type),
                ("identifier", "helper", UsageReferenceKind::Call),
                ("field_identifier", "member", UsageReferenceKind::Member),
                ("field_identifier", "run", UsageReferenceKind::Call),
                ("identifier", "OTHER", UsageReferenceKind::Other),
            ],
        );

        let source = "def caller(value: Model):\n    helper()\n    value.member\n    value.run()\n";
        assert_reference_classifier(
            "Python",
            tree_sitter_python::LANGUAGE.into(),
            source,
            &[
                ("identifier", "Model", UsageReferenceKind::Type),
                ("identifier", "helper", UsageReferenceKind::Call),
                ("identifier", "member", UsageReferenceKind::Member),
                ("identifier", "run", UsageReferenceKind::Call),
            ],
        );

        let typescript =
            "function caller(value: Model) { helper(); value.member; value.run(); OTHER; }";
        assert_reference_classifier(
            "TypeScript",
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            typescript,
            &[
                ("type_identifier", "Model", UsageReferenceKind::Type),
                ("identifier", "helper", UsageReferenceKind::Call),
                ("property_identifier", "member", UsageReferenceKind::Member),
                ("property_identifier", "run", UsageReferenceKind::Call),
                ("identifier", "OTHER", UsageReferenceKind::Other),
            ],
        );
    }

    fn per_file_with_edge(path: &str, caller: &str, callee: &str, line: usize) -> PerFileEdges {
        let mut edges = PerFileEdges {
            path: path.to_string(),
            ..PerFileEdges::default()
        };
        edges
            .edge_lines
            .entry((caller.to_string(), callee.to_string()))
            .or_default()
            .insert(
                line,
                brokk_bifrost_core::analyzer::usages::inverted_edges::UsageLineEvidence {
                    kind: UsageReferenceKind::Other,
                    spans: vec![(line, line + 1)],
                    exact_targets: Vec::new(),
                },
            );
        edges
    }

    #[test]
    fn edge_weight_merges_count_distinct_file_line_sites() {
        // The same (caller, callee) edge from two files, both on line 5. Distinct
        // (file, line) sites = 2; unioning line sets would collapse to 1.
        let input = || {
            vec![
                per_file_with_edge("a.rs", "caller", "callee", 5),
                per_file_with_edge("b.rs", "caller", "callee", 5),
            ]
        };
        let merged = merge_and_cap(input());
        let sites = merged
            .edges
            .get(&("caller".to_string(), "callee".to_string()))
            .expect("edge present");
        // Weight is the site count.
        assert_eq!(sites.len(), 2);
        // Sites carry their file path and 1-based line, sorted by (path, line).
        assert_eq!(
            sites,
            &vec![
                CallSite {
                    path: "a.rs".to_string(),
                    line: 5,
                    spans: vec![(5, 6)],
                    exact_targets: Vec::new(),
                },
                CallSite {
                    path: "b.rs".to_string(),
                    line: 5,
                    spans: vec![(5, 6)],
                    exact_targets: Vec::new(),
                },
            ],
        );
        let merged = merge_weights_and_cap(input());

        assert_eq!(
            merged
                .edges
                .get(&("caller".to_string(), "callee".to_string())),
            Some(&UsageReferenceCounts {
                other: 2,
                ..UsageReferenceCounts::default()
            })
        );
        let weights: Vec<_> = merged
            .edges
            .into_iter()
            .map(|((caller, callee), weight)| (caller, callee, weight))
            .collect();
        assert_eq!(
            weights,
            vec![(
                "caller".to_string(),
                "callee".to_string(),
                UsageReferenceCounts {
                    other: 2,
                    ..UsageReferenceCounts::default()
                }
            )]
        );
    }

    #[test]
    fn strongest_kind_wins_when_one_edge_repeats_on_a_line() {
        let mut per_file = per_file_with_edge("a.rs", "caller", "callee", 5);
        per_file
            .edge_lines
            .get_mut(&("caller".to_string(), "callee".to_string()))
            .unwrap()
            .insert(
                5,
                brokk_bifrost_core::analyzer::usages::inverted_edges::UsageLineEvidence {
                    kind: UsageReferenceKind::Call,
                    spans: vec![(5, 6)],
                    exact_targets: Vec::new(),
                },
            );

        let merged = merge_weights_and_cap(vec![per_file]);
        assert_eq!(
            merged
                .edges
                .get(&("caller".to_string(), "callee".to_string())),
            Some(&UsageReferenceCounts {
                calls: 1,
                ..UsageReferenceCounts::default()
            })
        );
    }

    #[test]
    fn reference_counts_keep_the_legacy_edge_payload_size() {
        assert_eq!(std::mem::size_of::<UsageReferenceCounts>(), 8);
    }

    #[test]
    fn edge_weight_only_merge_matches_truncation_cap() {
        let mut per_file = PerFileEdges {
            path: "a.rs".to_string(),
            ..PerFileEdges::default()
        };
        for index in 0..=MAX_CALLSITES {
            per_file
                .edge_lines
                .entry(("caller".to_string(), "callee".to_string()))
                .or_default()
                .insert(
                    index + 1,
                    brokk_bifrost_core::analyzer::usages::inverted_edges::UsageLineEvidence {
                        kind: UsageReferenceKind::Other,
                        spans: vec![(index, index + 1)],
                        exact_targets: Vec::new(),
                    },
                );
            per_file
                .callsites
                .entry("callee".to_string())
                .or_default()
                .insert(index);
        }

        let site_merged = merge_and_cap(vec![per_file]);
        let mut weight_file = PerFileEdges {
            path: "a.rs".to_string(),
            ..PerFileEdges::default()
        };
        for index in 0..=MAX_CALLSITES {
            weight_file
                .edge_lines
                .entry(("caller".to_string(), "callee".to_string()))
                .or_default()
                .insert(
                    index + 1,
                    brokk_bifrost_core::analyzer::usages::inverted_edges::UsageLineEvidence {
                        kind: UsageReferenceKind::Other,
                        spans: vec![(index, index + 1)],
                        exact_targets: Vec::new(),
                    },
                );
            weight_file
                .callsites
                .entry("callee".to_string())
                .or_default()
                .insert(index);
        }
        let weight_merged = merge_weights_and_cap(vec![weight_file]);

        assert!(site_merged.edges.is_empty());
        assert!(weight_merged.edges.is_empty());
        assert_eq!(site_merged.truncated, weight_merged.truncated);
        assert_eq!(
            weight_merged.truncated.get("callee"),
            Some(&(MAX_CALLSITES + 1))
        );
    }

    // Regression guard for the #190 off-by-one: the file-aware (`UsageNodeKey`)
    // engine instantiation must record 1-based lines, exactly like the String one.
    // The bug was a `record()` that omitted the `+ 1` for the scoped path; after
    // unifying to one `record()` there is a single code path, and this pins it.
    #[test]
    fn record_emits_one_based_line_for_file_scoped_key() {
        use crate::analyzer::ProjectFile;

        // The scan input carries a parsed tree the language would walk; this pin
        // exercises only the offset arithmetic, so any tree will do.
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse("const a = 1;\n", None).unwrap();

        // `temp_dir()` is absolute on every platform (a bare "/repo" is not
        // absolute on Windows, which `ProjectFile::new` asserts).
        let file = ProjectFile::new(std::env::temp_dir(), "src/a.ts");
        let caller = UsageNodeKey::new(file.clone(), "caller".to_string());
        let callee = UsageNodeKey::new(file.clone(), "callee".to_string());

        // Line starts for a 3-line file; the reference sits on line 3 (offset 20),
        // well past line 1 so an off-by-one cannot pass by reading `0 + 1 == 1`.
        // Lines begin at byte offsets [0, 10, 18]; `find_line_index_for_offset(20)`
        // returns index 2, so the recorded line must be 3.
        let line_starts = [0usize, 10, 18];
        let offset = 20usize;
        let expected_line = find_line_index_for_offset(&line_starts, offset) + 1;
        assert_eq!(expected_line, 3, "fixture sanity: reference is on line 3");

        // The caller declaration spans the whole file; the callee is declared
        // elsewhere (a different file) so the reference is a real edge, not a
        // self/definition-overlap exclusion.
        let mut nodes: HashSet<UsageNodeKey> = HashSet::default();
        nodes.insert(caller.clone());
        nodes.insert(callee.clone());
        let declarations: FileDeclarations<UsageNodeKey> = FileDeclarations {
            enclosers: vec![(0, 100, caller.clone())],
            definitions: HashMap::default(),
            enclosing_units: HashMap::default(),
        };

        let terminal_catalog = brokk_bifrost_core::analyzer::usages::inverted_edges::terminal_index(
            crate::analyzer::languages::language_knowledge(Language::TypeScript).unwrap(),
            &nodes,
            |_| vec![brokk_bifrost_core::analyzer::model::CodeUnitType::Function],
        );
        let input = FileEdgeScanInput::new(
            brokk_bifrost_core::analyzer::usages::inverted_edges::FileEdgeSyntax {
                tree: &tree,
                source: "",
                line_starts: &line_starts,
            },
            crate::analyzer::languages::language_knowledge(Language::TypeScript).unwrap(),
            Some(&nodes),
            Some(&nodes),
            &declarations,
            &terminal_catalog,
        );
        let mut per_file: PerFileEdges<UsageNodeKey> = PerFileEdges::default();
        per_file.record_kind(
            &input,
            callee.clone(),
            UsageReferenceKind::Other,
            offset,
            offset + 2,
        );

        let lines = per_file
            .edge_lines
            .get(&(caller, callee))
            .expect("edge recorded");
        assert_eq!(
            lines.keys().copied().collect::<Vec<_>>(),
            vec![3],
            "file-scoped record must emit a 1-based line (3), not 0-based (2)"
        );
    }

    #[test]
    #[hardwon(
        "#2603: Runs the callee prefilter over a real tree-sitter TypeScript AST and checks bounded inbound evidence against the AST-selected call nodes"
    )]
    fn inbound_domain_bounds_callees_but_keeps_all_indexed_callers() {
        let source = "function caller() { target(); unknown(); }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let caller = "app.caller".to_string();
        let callee = "app.target".to_string();
        let other = "app.other".to_string();
        let callees = HashSet::from_iter([callee.clone()]);
        let declarations = FileDeclarations {
            enclosers: vec![(0, source.len(), caller.clone())],
            definitions: HashMap::default(),
            enclosing_units: HashMap::default(),
        };
        let terminal_catalog = brokk_bifrost_core::analyzer::usages::inverted_edges::terminal_index(
            crate::analyzer::languages::language_knowledge(Language::TypeScript).unwrap(),
            &callees,
            |_| vec![brokk_bifrost_core::analyzer::model::CodeUnitType::Function],
        );
        let input = FileEdgeScanInput::new(
            brokk_bifrost_core::analyzer::usages::inverted_edges::FileEdgeSyntax {
                tree: &tree,
                source,
                line_starts: &[0],
            },
            crate::analyzer::languages::language_knowledge(Language::TypeScript).unwrap(),
            None,
            Some(&callees),
            &declarations,
            &terminal_catalog,
        );
        assert!(input.may_match_terminal("target"));
        assert!(!input.may_match_terminal("unknown"));

        let callers = HashSet::from_iter([caller.clone()]);
        let terminal_catalog = Default::default();
        let rooted = FileEdgeScanInput::new(
            brokk_bifrost_core::analyzer::usages::inverted_edges::FileEdgeSyntax {
                tree: &tree,
                source,
                line_starts: &[0],
            },
            crate::analyzer::languages::language_knowledge(Language::TypeScript).unwrap(),
            Some(&callers),
            None,
            &declarations,
            &terminal_catalog,
        );
        assert!(rooted.may_match_terminal("unknown"));
        let mut file = PerFileEdges::default();

        file.record_kind(&input, callee.clone(), UsageReferenceKind::Call, 22, 28);
        file.record_kind(&input, other.clone(), UsageReferenceKind::Call, 30, 37);
        file.record_unproven(&input, callee.clone(), 22, 28);
        file.record_unproven(&input, other, 30, 37);

        assert!(file.edge_lines.contains_key(&(caller, callee.clone())));
        assert!(
            !file
                .edge_lines
                .keys()
                .any(|(_, recorded_callee)| recorded_callee == "app.other")
        );
        assert_eq!(file.unproven_inbound[&callee].len(), 1);
        assert!(!file.unproven_inbound.contains_key("app.other"));
    }

    /// #3033: the callee terminal index is grouped by the *language's* own
    /// segment rules, so a Scala backtick-quoted name carrying a dot
    /// (`` scalaz.`zio.ZIO` ``, one interned segment) is indexed and matched
    /// under the spelling a Scala source site writes. Splitting the rendered
    /// name on `.` indexed it under `` ZIO` ``, which no source site can spell,
    /// so every reference to such a class failed the pre-filter.
    ///
    /// The parsed tree is irrelevant to terminal matching -- the index is built
    /// from the callee set alone -- so this reuses the TypeScript grammar the
    /// module already links.
    #[test]
    #[hardwon(
        "#3033: Keeps Scala quoted dotted identifiers and symbolic operators as whole terminal segments"
    )]
    fn callee_terminals_follow_the_language_segment_rules() {
        let source = "function caller() {}";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let quoted = "scalaz.`zio.ZIO`".to_string();
        let plain = "scalaz.Plain".to_string();
        let symbolic = "scalaz.Plain.::".to_string();
        let callees = HashSet::from_iter([quoted.clone(), plain.clone(), symbolic.clone()]);
        let declarations = FileDeclarations {
            enclosers: vec![(0, source.len(), "scalaz.Uses".to_string())],
            definitions: HashMap::default(),
            enclosing_units: HashMap::default(),
        };
        let terminal_catalog = brokk_bifrost_core::analyzer::usages::inverted_edges::terminal_index(
            crate::analyzer::languages::language_knowledge(Language::Scala).unwrap(),
            &callees,
            |_| vec![brokk_bifrost_core::analyzer::model::CodeUnitType::Function],
        );
        let input = FileEdgeScanInput::new(
            brokk_bifrost_core::analyzer::usages::inverted_edges::FileEdgeSyntax {
                tree: &tree,
                source,
                line_starts: &[0],
            },
            crate::analyzer::languages::language_knowledge(Language::Scala).unwrap(),
            None,
            Some(&callees),
            &declarations,
            &terminal_catalog,
        );

        assert!(
            input.may_match_terminal("`zio.ZIO`"),
            "the quoted dotted name must be indexed under its own single segment"
        );
        assert!(
            !input.may_match_terminal("ZIO`"),
            "and never under the tail of a `.`-split of the rendered name"
        );
        assert!(input.may_match_terminal("Plain"));
        assert!(
            input.may_match_terminal("::"),
            "a symbolic Scala member is its own terminal segment"
        );

        let mut file = PerFileEdges::default();
        file.record_unproven_name(&input, "`zio.ZIO`", 10, 19);
        assert_eq!(
            file.unproven_inbound.keys().collect::<Vec<_>>(),
            vec![&quoted],
            "record_unproven_name must reach the quoted callee: {:?}",
            file.unproven_inbound
        );
    }

    fn usage_edges_cache() -> UsageEdgesCache {
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        UsageEdgesCache::new(&budget, "test.usage_edges", 1024 * 1024)
    }

    fn cached_edges_fixture() -> UsageEdges {
        UsageEdges {
            edges: BTreeMap::from([(
                ("caller".to_string(), "target".to_string()),
                vec![CallSite {
                    path: "src/caller.rs".to_string(),
                    line: 7,
                    spans: vec![(41, 47)],
                    exact_targets: Vec::new(),
                }],
            )]),
            truncated: BTreeMap::from([("busy".to_string(), 12)]),
            unproven_inbound: BTreeMap::from([("uncertain".to_string(), 2)]),
            ..Default::default()
        }
    }

    #[test]
    fn dead_code_cache_keys_are_order_insensitive_and_preserve_evidence_on_hit() {
        let cache = usage_edges_cache();
        let first_targets = HashSet::from_iter(["z.target".to_string(), "a.target".to_string()]);
        let second_targets = HashSet::from_iter(["a.target".to_string(), "z.target".to_string()]);
        let builds = std::sync::atomic::AtomicUsize::new(0);

        let first = cache_complete_usage_edges(&cache, &first_targets, || {
            builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(UsageEdgeBuildResult::Complete(cached_edges_fixture()))
        })
        .expect("complete graph should be returned");
        let second = cache_complete_usage_edges(&cache, &second_targets, || {
            builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(UsageEdgeBuildResult::Complete(UsageEdges::default()))
        })
        .expect("canonical key should hit");

        assert_eq!(builds.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        assert_eq!(second.edges, first.edges);
        assert_eq!(second.truncated, BTreeMap::from([("busy".to_string(), 12)]));
        assert_eq!(
            second.unproven_inbound,
            BTreeMap::from([("uncertain".to_string(), 2)])
        );
    }

    #[test]
    fn incomplete_file_results_are_observable_and_never_published() {
        let root = std::env::temp_dir();
        let missing = ProjectFile::new(root.clone(), "missing.rs");
        let present = ProjectFile::new(root, "present.rs");
        let files = vec![missing.clone(), present.clone(), missing.clone()];
        let result = build_edge_output_with_completeness::<String, UsageEdges, _, _>(
            &files,
            |_| true,
            |file| {
                (file == &present).then(|| per_file_with_edge("present.rs", "caller", "target", 3))
            },
        );

        let UsageEdgeBuildResult::Uncacheable {
            output,
            omitted_files,
        } = result
        else {
            panic!("an omitted file must make the result uncacheable");
        };
        assert_eq!(omitted_files, vec![missing]);
        assert_eq!(output.edges.len(), 1);

        let cache = usage_edges_cache();
        let targets = HashSet::from_iter(["target".to_string()]);
        let builds = std::sync::atomic::AtomicUsize::new(0);
        let first = cache_complete_usage_edges(&cache, &targets, || {
            builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(UsageEdgeBuildResult::Uncacheable {
                output: cached_edges_fixture(),
                omitted_files: vec![ProjectFile::new(std::env::temp_dir(), "unreadable.rs")],
            })
        })
        .expect("current incomplete request still receives its graph");
        let second = cache_complete_usage_edges(&cache, &targets, || {
            builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(UsageEdgeBuildResult::Complete(cached_edges_fixture()))
        })
        .expect("a later complete request should rebuild");

        assert_eq!(builds.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert!(!std::sync::Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn none_results_are_not_published_and_ordinary_output_is_unchanged() {
        let cache = usage_edges_cache();
        let targets = HashSet::from_iter(["target".to_string()]);
        let builds = std::sync::atomic::AtomicUsize::new(0);
        assert!(
            cache_complete_usage_edges(&cache, &targets, || {
                builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                None
            })
            .is_none()
        );
        assert!(
            cache_complete_usage_edges(&cache, &targets, || {
                builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Some(UsageEdgeBuildResult::Complete(cached_edges_fixture()))
            })
            .is_some()
        );
        assert_eq!(builds.load(std::sync::atomic::Ordering::Relaxed), 2);

        let files = vec![
            ProjectFile::new(std::env::temp_dir(), "one.rs"),
            ProjectFile::new(std::env::temp_dir(), "two.rs"),
        ];
        let ordinary: UsageEdges = build_edge_output(
            &files,
            |_| true,
            |file| {
                Some(per_file_with_edge(
                    &file.rel_path().to_string_lossy(),
                    "caller",
                    "target",
                    3,
                ))
            },
        );
        let checked: UsageEdgeBuildResult<UsageEdges> = build_edge_output_with_completeness(
            &files,
            |_| true,
            |file| {
                Some(per_file_with_edge(
                    &file.rel_path().to_string_lossy(),
                    "caller",
                    "target",
                    3,
                ))
            },
        );
        let UsageEdgeBuildResult::Complete(checked) = checked else {
            panic!("all successful files should be complete");
        };
        assert_eq!(ordinary.edges, checked.edges);
        assert_eq!(ordinary.truncated, checked.truncated);
        assert_eq!(ordinary.unproven_inbound, checked.unproven_inbound);
    }
}
