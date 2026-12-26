//! The products of the inverted whole-workspace edge build, and the per-file
//! contract a language scan implements to produce them.
//!
//! `usage_graph` builds a caller->callee graph in a single pass over files. The
//! driver -- the parallel fan-out, building the per-file declaration index from
//! an `IAnalyzer`, parsing on demand, and the final merge/cap -- needs an
//! analyzer handle and a parsed-file cache, so it lives in
//! `brokk-bifrost-analysis`. What it hands a language ([`FileEdgeScanInput`]),
//! what a language hands back ([`PerFileEdges`]), and the accounting rules that
//! turn one resolved reference into an edge live here, so a language pass is a
//! pure function over core types.
//!
//! The engine is generic over its node-key type `K` (see [`NodeKey`]). Most
//! languages are package-scoped: a bare fqn is globally unique, so `K = String`
//! (the default). Module-scoped ecosystems (JS/TS), where the same bare export
//! name in two files is two distinct symbols, instantiate the same engine with
//! `K = UsageNodeKey` so endpoints carry the file. There is one implementation of
//! every accounting rule -- only the key type differs.

use crate::analyzer::code_unit_index::CodeUnitIndex;
use crate::analyzer::language_knowledge::LanguageKnowledge;
use crate::analyzer::model::{CodeUnitType, Range};
use crate::analyzer::symbol_path::rendered_terminal_segment;
use crate::analyzer::usages::local_inference::LocalInferenceEngine;
use crate::analyzer::{CodeUnit, Language, ProjectFile};
use crate::hash::{HashMap, HashSet};
use crate::text_utils::find_line_index_for_offset;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::hash::Hash;
use std::sync::Arc;
use tree_sitter::{Node, Tree};

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RelativeImportGapKind {
    Absent,
    OutsideWorkspace,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RelativeImportGap {
    pub target: String,
    pub kind: RelativeImportGapKind,
}

/// Relative import route evidence for one usage-graph request: the importer's
/// workspace-relative path, the path-bearing gap when an admitted use demands
/// the route (`None` records an unused import), and the route's open-resolution label.
#[doc(hidden)]
pub type RelativeImportRouteEvidence = (String, Option<RelativeImportGap>, String);

/// The precise binding for `name`. Shared by the per-language receiver typing.
///
/// Every caller reads an engine that seeds one target per symbol
/// (`seed_symbol`, `seed_or_shadow`, aliases of those): C++, C#'s declared-type
/// bindings, Java and Ruby. A multi-target set comes only from
/// `seed_symbol_many`, and taking one member of it would depend on hash
/// iteration order, so such a set is a caller error. Use [`unique_precise`]
/// or read every target instead.
pub fn first_precise<T: Clone + Eq + Hash>(
    bindings: &LocalInferenceEngine<T>,
    name: &str,
) -> Option<T> {
    let targets = bindings.resolve_symbol_ref(name)?.as_precise()?;
    debug_assert_eq!(
        targets.len(),
        1,
        "first_precise needs a single-target binding for {name}"
    );
    targets.iter().next().cloned()
}

/// The only target for `name`, when the engine resolved it precisely and
/// exactly one target remains.
pub fn unique_precise<T: Clone + Eq + Hash>(
    bindings: &LocalInferenceEngine<T>,
    name: &str,
) -> Option<T> {
    let targets = bindings.resolve_symbol_ref(name)?.as_precise()?;
    (targets.len() == 1).then(|| targets.iter().next().expect("len checked").clone())
}

/// Remove equality-duplicate items while retaining their first occurrence.
pub fn dedup_preserving_order<T: Clone + Eq + Hash>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut seen = HashSet::default();
    items
        .into_iter()
        .filter(|item| seen.insert(item.clone()))
        .collect()
}

/// Per-file index of class-like declaration spans, for attributing an
/// unqualified / `this` / `self` reference to its enclosing class. Sources the
/// analyzer's own fqns, so nested classes resolve to whatever fqn the analyzer
/// emits.
#[derive(Clone, Debug)]
pub struct ClassRangeIndex {
    ranges: Vec<(usize, usize, CodeUnit, String)>,
}

impl ClassRangeIndex {
    /// The general constructor: every class-like declaration paired with each
    /// span it occupies. Callers that hold a declaration index use
    /// [`Self::build`]; callers that already have the declarations and ranges
    /// in hand (a persisted file state, say) pass them straight in.
    pub fn from_class_spans(spans: impl IntoIterator<Item = (CodeUnit, Range)>) -> Self {
        let ranges = spans
            .into_iter()
            .map(|(unit, range)| {
                let fqn = unit.fq_name();
                (range.start_byte, range.end_byte, unit, fqn)
            })
            .collect();
        Self { ranges }
    }

    pub fn build<I: CodeUnitIndex + ?Sized>(index: &I, file: &ProjectFile) -> Self {
        Self::from_class_spans(
            index
                .declarations(file)
                .into_iter()
                .filter(|unit| unit.is_class())
                .flat_map(|unit| {
                    index
                        .ranges(&unit)
                        .into_iter()
                        .map(move |range| (unit.clone(), range))
                }),
        )
    }

    /// The fqn of the smallest class declaration containing `byte`.
    pub fn enclosing(&self, byte: usize) -> Option<&str> {
        self.smallest_enclosing(byte)
            .map(|(_, _, _, fqn)| fqn.as_str())
    }

    /// The exact declaration identity of the smallest class containing `byte`.
    pub fn enclosing_unit(&self, byte: usize) -> Option<&CodeUnit> {
        self.smallest_enclosing(byte).map(|(_, _, unit, _)| unit)
    }

    fn smallest_enclosing(&self, byte: usize) -> Option<&(usize, usize, CodeUnit, String)> {
        self.ranges
            .iter()
            .filter(|(start, end, _, _)| *start <= byte && byte < *end)
            .min_by_key(|(start, end, _, _)| end - start)
    }

    /// The indexed class-like declaration whose parser span is exactly
    /// `[start, end)`. Local templates have no entry and are resolved from
    /// their parser-recorded supertypes by the Scala usage scanners.
    pub fn unit_for_exact_span(&self, start: usize, end: usize) -> Option<&CodeUnit> {
        self.ranges
            .iter()
            .find(|(range_start, range_end, _, _)| *range_start == start && *range_end == end)
            .map(|(_, _, unit, _)| unit)
    }

    /// Apply `resolve` to class/object declarations containing `byte`, choosing
    /// the successful result from the innermost owner. This preserves exact
    /// analyzer identities without allocating or reconstructing lexical parents
    /// from rendered fqns.
    pub fn find_in_enclosing_units<T>(
        &self,
        byte: usize,
        mut resolve: impl FnMut(&CodeUnit) -> Option<T>,
    ) -> Option<T> {
        self.ranges
            .iter()
            .filter(|(start, end, _, _)| *start <= byte && byte < *end)
            .filter_map(|(start, end, unit, _)| {
                resolve(unit).map(|resolved| (end - start, resolved))
            })
            .min_by_key(|(length, _)| *length)
            .map(|(_, resolved)| resolved)
    }

    pub fn estimated_retained_bytes(&self) -> usize {
        use crate::allocation_size::allocation_size;
        use crate::hash::allocated_vec_slot_bytes;
        std::mem::size_of::<Self>()
            + allocated_vec_slot_bytes(&self.ranges)
            + self
                .ranges
                .iter()
                .map(|(_, _, unit, fqn)| {
                    unit.retained_bytes()
                        .saturating_sub(std::mem::size_of::<CodeUnit>())
                        .saturating_add(allocation_size(fqn.capacity()))
                })
                .sum::<usize>()
    }
}

impl crate::retention_budget::RetainedBytes for ClassRangeIndex {
    fn retained_bytes(&self) -> usize {
        self.estimated_retained_bytes()
    }
}

/// Broad semantic category of a proven usage reference. The categories stay
/// deliberately small so every supported grammar can classify sites without
/// inventing language-specific public vocabulary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum UsageReferenceKind {
    #[default]
    Other,
    Type,
    Member,
    Call,
}

/// Distinct source-line counts for one caller/callee pair, split by reference kind.
/// Summing the fields reproduces the legacy unit-per-line edge weight.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsageReferenceCounts {
    pub calls: u16,
    pub members: u16,
    pub types: u16,
    pub other: u16,
}

impl UsageReferenceCounts {
    pub fn total(self) -> usize {
        usize::from(self.calls)
            + usize::from(self.members)
            + usize::from(self.types)
            + usize::from(self.other)
    }

    pub fn record(&mut self, kind: UsageReferenceKind) {
        match kind {
            UsageReferenceKind::Call => self.calls = self.calls.saturating_add(1),
            UsageReferenceKind::Member => self.members = self.members.saturating_add(1),
            UsageReferenceKind::Type => self.types = self.types.saturating_add(1),
            UsageReferenceKind::Other => self.other = self.other.saturating_add(1),
        }
    }
}

/// Classify a resolved reference from tree-sitter structure. Language scanners
/// pass the precise identifier/member/type node they resolved; walking only its
/// named ancestors keeps this independent of source spelling while covering the
/// common grammar shapes used by Bifrost's supported languages.
pub fn classify_reference_node(node: Node<'_>) -> UsageReferenceKind {
    if matches!(
        node.kind(),
        "type_identifier"
            | "scoped_type_identifier"
            | "generic_type"
            | "template_type"
            | "predefined_type"
            | "nullable_type"
            | "array_type"
            | "pointer_type"
            | "reference_type"
            | "union_type"
            | "intersection_type"
            | "type_projection"
            | "stable_type_identifier"
    ) {
        return UsageReferenceKind::Type;
    }

    let site_start = node.start_byte();
    let site_end = node.end_byte();
    let mut current = node;
    let mut member = false;
    for _ in 0..4 {
        let Some(parent) = current.parent() else {
            break;
        };
        let kind = parent.kind();
        if matches!(
            kind,
            "type_annotation"
                | "generic_type"
                | "type_arguments"
                | "type_parameters"
                | "base_list"
                | "superclass"
                | "extends_type_clause"
                | "implements_clause"
                | "trait_bounds"
        ) || field_contains_site(
            parent,
            &["type", "return_type", "superclass"],
            site_start,
            site_end,
        ) {
            return UsageReferenceKind::Type;
        }
        if matches!(
            kind,
            "member_expression"
                | "field_expression"
                | "member_access_expression"
                | "selector_expression"
                | "navigation_expression"
                | "scope_resolution_expression"
                | "attribute"
                | "field_access"
                | "scoped_property_access_expression"
        ) && field_contains_site(
            parent,
            &["property", "field", "name", "attribute"],
            site_start,
            site_end,
        ) {
            member = true;
        }
        if matches!(
            kind,
            "call"
                | "call_expression"
                | "method_invocation"
                | "invocation_expression"
                | "function_call_expression"
                | "member_call_expression"
                | "scoped_call_expression"
                | "command"
        ) && field_contains_site(
            parent,
            &["function", "name", "method", "call"],
            site_start,
            site_end,
        ) {
            return UsageReferenceKind::Call;
        }
        if matches!(
            kind,
            "function_item"
                | "function_declaration"
                | "method_declaration"
                | "method_definition"
                | "class_declaration"
        ) {
            break;
        }
        current = parent;
    }

    if member {
        UsageReferenceKind::Member
    } else {
        UsageReferenceKind::Other
    }
}

fn field_contains_site(
    node: Node<'_>,
    fields: &[&str],
    site_start: usize,
    site_end: usize,
) -> bool {
    fields.iter().any(|field| {
        node.child_by_field_name(field)
            .is_some_and(|child| child.start_byte() <= site_start && site_end <= child.end_byte())
    })
}

impl std::ops::AddAssign for UsageReferenceCounts {
    fn add_assign(&mut self, rhs: Self) {
        self.calls = self.calls.saturating_add(rhs.calls);
        self.members = self.members.saturating_add(rhs.members);
        self.types = self.types.saturating_add(rhs.types);
        self.other = self.other.saturating_add(rhs.other);
    }
}

/// A single resolved call site for an edge: a workspace-relative file path and the
/// 1-based line where a reference to the callee occurs. Lines are 1-based to match
/// `scan_usages` hit lines and node `start_line`. The set of call sites for an edge
/// is exactly its distinct `(file, line, caller)` reference sites, so an edge's
/// weight equals its call-site count.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallSite {
    pub path: String,
    pub line: usize,
    /// Structured reference-token spans retained for exact endpoint joins.
    /// The public graph still counts one site per `(path, line, caller)`.
    pub spans: Vec<(usize, usize)>,
    /// Exact targets retained by a language resolver before legacy graph-key
    /// aggregation. Empty means the common consumer must resolve the spans.
    pub exact_targets: Vec<CodeUnit>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsageLineEvidence {
    pub kind: UsageReferenceKind,
    pub spans: Vec<(usize, usize)>,
    pub exact_targets: Vec<CodeUnit>,
}

/// The identity of a usage-graph node, as seen by the edge engine. Implemented for
/// `String` (package-scoped languages: the fqn is globally unique) and
/// [`UsageNodeKey`] (module-scoped languages: the fqn plus its file). The engine is
/// generic over this trait so there is one implementation of every accounting rule.
pub trait NodeKey: Clone + Ord + Hash {
    /// The node key for a declaration.
    fn from_unit(unit: &CodeUnit) -> Self;
    /// The fqn component used for terminal-name matching.
    fn fqn(&self) -> &str;

    /// This key's terminal name segment: what a source occurrence of the
    /// declaration spells at its reference site, and so the name a structural
    /// pre-filter matches against ([`FileEdgeScanInput::may_match_terminal`]).
    ///
    /// A key is a *rendered* qualified name -- the package-scoped
    /// instantiation is literally `String` -- so the terminal is recovered
    /// through the shared rendered-name splitter, which knows that a Scala
    /// backtick-quoted segment may itself contain a `.` (#2219) and that a
    /// method may be named `+` or `::`. Wherever the declaration itself is
    /// still in hand, take `CodeUnit::terminal_name` instead of coming here.
    fn terminal(&self, language: Language) -> &str {
        rendered_terminal_segment(language, self.fqn())
    }
}

impl NodeKey for String {
    fn from_unit(unit: &CodeUnit) -> Self {
        unit.fq_name()
    }

    fn fqn(&self) -> &str {
        self
    }
}

/// File-scoped declaration identity for languages where a bare fqn/export name is
/// not globally unique.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UsageNodeKey {
    pub file: ProjectFile,
    pub fqn: String,
}

impl UsageNodeKey {
    pub fn new(file: ProjectFile, fqn: String) -> Self {
        Self { file, fqn }
    }
}

impl NodeKey for UsageNodeKey {
    fn from_unit(unit: &CodeUnit) -> Self {
        UsageNodeKey::new(unit.source().clone(), unit.fq_name())
    }

    fn fqn(&self) -> &str {
        &self.fqn
    }
}

/// One unresolved structured reference, addressed within its scanned file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnprovenCallSite {
    pub path: Arc<str>,
    pub range: Range,
    pub enclosing: Option<CodeUnit>,
    /// Source or declared spelling, independent of the normalized group key.
    pub name: String,
}

/// Aggregated result of an inverted edge build, keyed by node-key type `K`.
///
/// `BTreeMap` rather than `HashMap`, deliberately: the maps are consumed at
/// ordered boundaries -- the scan_usages tool renders edges directly into its
/// response, the workspace-graph builders fold them into further keyed
/// products, and diagnostics format the complete key set -- so map order is
/// output order. One ordered insert per edge at build time buys stable output
/// at every one of those boundaries without per-consumer sorts; no profile
/// has shown the build-side inserts on a hot path (#1732).
#[derive(Clone)]
pub struct UsageEdges<K = String> {
    /// `(caller, callee) -> call sites`. The site count is the edge weight
    /// (distinct `(file, line, caller)` sites); sites are sorted by `(path, line)`.
    pub edges: BTreeMap<(K, K), Vec<CallSite>>,
    /// Callees past the call-site cap: `callee -> total call sites`.
    pub truncated: BTreeMap<K, usize>,
    /// Per-callee count of structurally matching call/member sites whose receiver
    /// could not be resolved to a proven edge.
    pub unproven_inbound: BTreeMap<K, usize>,
    /// Sites that may use a callee outside the graph, including field types,
    /// initializers and bare qualifiers with proven or ambiguous targets. Only
    /// dead-code analysis reads these counts as inconclusive evidence. The native
    /// graph's `proven_non_graph_inbound_by_file` is the corresponding concept.
    pub non_graph_inbound: BTreeMap<K, usize>,
    /// Unresolved sites grouped by optional enclosing caller and terminal name.
    /// No indexed enclosing declaration is represented by a `None` caller.
    /// Evidence belongs to this query, just like drawn edge sites.
    pub unproven_sites: BTreeMap<(Option<K>, String), Vec<UnprovenCallSite>>,
    /// False only when one `(caller, terminal name)` group exceeds MAX_CALLSITES;
    /// sites without an enclosing declaration share the no-caller group.
    /// Drawn edges instead cap by callee across callers. Native routes have no
    /// numeric call-site cap.
    pub unproven_sites_complete: bool,
    /// Missing local import targets observed at admitted reference sites.
    pub unresolved_relative_imports: BTreeMap<String, Vec<RelativeImportGap>>,
    /// The typed causes of an incomplete source inventory the edges were
    /// resolved over, `None` when the inventory was complete. The edges stand;
    /// what they do not hold may be in a source the inventory missed.
    pub incomplete_inventory: Option<Vec<crate::analyzer::query_batch::QueryIncompleteReason>>,
    #[doc(hidden)]
    pub retention_charge: crate::retention_budget::LazyRetentionCharge,
}

impl<K> crate::retention_budget::SelfCharged for UsageEdges<K> {
    fn allocation_charge(&self) -> &crate::retention_budget::AllocationCharge {
        self.retention_charge.allocation_charge()
    }
}

impl<K> UsageEdges<K> {
    #[doc(hidden)]
    pub fn charge_to_budget(
        &self,
        budget: &crate::retention_budget::RetentionBudget,
        payload_bytes: usize,
    ) -> bool {
        self.retention_charge.ensure_charged(budget.owner_id(), || {
            crate::retention_budget::AllocationCharge::acquire(budget, payload_bytes)
        })
    }
}

// Hand-written so the bound is `K: Ord` (BTreeMap), not `K: Default` that
// `#[derive(Default)]` would impose -- `UsageNodeKey` has no `Default`.
impl<K: Ord> Default for UsageEdges<K> {
    fn default() -> Self {
        Self {
            edges: BTreeMap::new(),
            truncated: BTreeMap::new(),
            unproven_inbound: BTreeMap::new(),
            non_graph_inbound: BTreeMap::new(),
            unproven_sites: BTreeMap::new(),
            unproven_sites_complete: true,
            unresolved_relative_imports: BTreeMap::new(),
            incomplete_inventory: None,
            retention_charge: Default::default(),
        }
    }
}

impl<K: NodeKey> UsageEdges<K> {
    /// Iterate edges as `(caller, callee, weight)`, where weight is the call-site
    /// count. The single place edge weight is derived from the site list, so
    /// weight-only consumers (e.g. dead-code inbound counts) stay decoupled from
    /// how -- or whether -- per-site locations are stored.
    pub fn edge_weights(&self) -> impl Iterator<Item = (&K, &K, usize)> {
        self.edges
            .iter()
            .map(|((caller, callee), sites)| (caller, callee, sites.len()))
    }
}

/// Aggregated edge weights for callers that do not need per-site locations.
///
/// `BTreeMap` for the same ordered-boundary reasons as [`UsageEdges`].
pub struct UsageEdgeWeights<K = String> {
    /// `(caller, callee) -> reference-kind counts`, with each distinct
    /// `(file, line, caller)` site assigned to exactly one kind.
    pub edges: BTreeMap<(K, K), UsageReferenceCounts>,
    /// Callees past the call-site cap: `callee -> total call sites`.
    pub truncated: BTreeMap<K, usize>,
    /// Per-callee count of structurally matching call/member sites whose receiver
    /// could not be resolved to a proven edge.
    pub unproven_inbound: BTreeMap<K, usize>,
}

impl<K: Ord> Default for UsageEdgeWeights<K> {
    fn default() -> Self {
        Self {
            edges: BTreeMap::new(),
            truncated: BTreeMap::new(),
            unproven_inbound: BTreeMap::new(),
        }
    }
}

/// Why a scoped node did or did not become a proof seed.
///
/// Lives beside [`UsageEdgeWeights`] for the reason this module is generic at
/// all: the module-scoped ecosystem (JS/TS) is the one that needs a per-node
/// verdict, and the framework's dead-code proof reads all three variants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsTsScopedNodeStatus {
    Resolved,
    Ambiguous,
    Unseedable,
}

/// Module-scoped edge weights plus the per-node seeding verdict that produced
/// them.
///
/// `node_status` is a `BTreeMap` rather than a `HashMap`: the dead-code proof
/// walks it, and a deterministic order keeps a proof's reported candidates
/// stable across runs.
pub struct JsTsScopedUsageEdges {
    pub edges: UsageEdgeWeights<UsageNodeKey>,
    pub node_status: BTreeMap<UsageNodeKey, JsTsScopedNodeStatus>,
}

/// Per-file declaration index for one source file, built in a single pass over
/// the file's declarations. The driver builds it from an analyzer handle; a
/// language scan only reads it, through [`FileEdgeScanInput`].
pub struct FileDeclarations<K = String> {
    /// `(start_byte, end_byte, key)` for every declaration -- attribute a reference
    /// to its smallest enclosing declaration (the caller).
    pub enclosers: Vec<(usize, usize, K)>,
    /// Exact identities alongside the legacy keys, including overloads and
    /// synthetic declarations that share enclosing spans.
    pub enclosing_units: HashMap<(usize, usize, K), CodeUnit>,
    /// `key -> declaration byte spans in *this* file` -- exclude a reference that
    /// falls inside the callee's own declaration. Keyed per file (not globally) so
    /// a callee declared in a *different* file can never spuriously match a
    /// caller-file reference whose byte offset happens to overlap.
    pub definitions: HashMap<K, Vec<(usize, usize)>>,
}

impl<K: NodeKey> FileDeclarations<K> {
    /// Add a whole-file caller span for a graph-specific synthetic scope.
    ///
    /// Public declaration APIs omit file scopes. A language edge pass can use
    /// this narrow hook when a file-level construct has no named declaration.
    pub fn add_file_scope(&mut self, unit: CodeUnit, source_len: usize) {
        let entry = (0, source_len, K::from_unit(&unit));
        let previous = self.enclosing_units.insert(entry.clone(), unit.clone());
        debug_assert!(
            previous.as_ref().is_none_or(|previous| previous == &unit),
            "conflicting enclosing declarations: previous={previous:?}, incoming={unit:?}"
        );
        self.enclosers.push(entry);
    }
}

/// Borrowed syntax for one parsed file's edge scan.
pub struct FileEdgeSyntax<'a> {
    pub tree: &'a Tree,
    pub source: &'a str,
    pub line_starts: &'a [usize],
}

/// Everything one file's edge scan reads: the parsed tree and its source text,
/// the caller frontier, the optional closed callee domain, and this file's
/// declaration index.
///
/// The driver constructs one of these per file and hands it to the language
/// scan, which returns [`PerFileEdges`]. Nothing here borrows an analyzer, so a
/// language crate can implement the scan without depending on
/// `brokk-bifrost-analysis`.
pub struct FileEdgeScanInput<'a, K = String> {
    pub tree: &'a Tree,
    pub source: &'a str,
    pub line_starts: &'a [usize],
    language: Language,
    knowledge: &'a dyn LanguageKnowledge,
    /// Only keys in this set may become callers. A rooted graph supplies its
    /// current breadth-first frontier; a whole-workspace graph supplies every
    /// eligible node. `None` admits any indexed enclosing declaration, which
    /// is the inbound graph shape used when the callee catalog is bounded but
    /// callers are not.
    callers: Option<&'a HashSet<K>>,
    /// `Some` retains the legacy closed-world rule that callees must already be
    /// catalogued. `None` lets a rooted scan stage exact resolved callees for
    /// endpoint hydration by its analysis-owned caller.
    callees: Option<&'a HashSet<K>>,
    pub declarations: &'a FileDeclarations<K>,
    /// `normalized terminal name -> callees`, borrowing unchanged names from
    /// the callee set. Empty for a rooted scan, whose callee domain is open.
    nodes_by_terminal: &'a TerminalCatalog<'a, K>,
}

impl<'a, K: NodeKey> FileEdgeScanInput<'a, K> {
    /// Construct one scan with an explicit caller/callee domain and terminal catalog.
    /// The shared driver supplies callable-only defaults; a language query may
    /// borrow a catalog built once from its indexed declaration kinds.
    pub fn new(
        syntax: FileEdgeSyntax<'a>,
        knowledge: &'a dyn LanguageKnowledge,
        callers: Option<&'a HashSet<K>>,
        callees: Option<&'a HashSet<K>>,
        declarations: &'a FileDeclarations<K>,
        nodes_by_terminal: &'a TerminalCatalog<'a, K>,
    ) -> Self {
        Self {
            tree: syntax.tree,
            source: syntax.source,
            line_starts: syntax.line_starts,
            callers,
            language: knowledge.language(),
            knowledge,
            callees,
            declarations,
            nodes_by_terminal,
        }
    }

    pub fn root(&self) -> Node<'a> {
        self.tree.root_node()
    }

    pub fn is_node(&self, key: &K) -> bool {
        self.accepts_callee(key)
    }

    /// Whether a structurally extracted terminal name can belong to a requested
    /// callee. Rooted scans leave the callee domain open, so every terminal is a
    /// possible match; closed and inbound scans can reject names before a
    /// language resolver performs its more expensive work.
    pub fn may_match_terminal(&self, name: &str) -> bool {
        self.callees.is_none()
            || self.nodes_by_terminal.iter().any(|(kind, index)| {
                index.contains_key(self.knowledge.normalize_terminal_name(name, *kind).as_ref())
            })
    }

    /// Whether the callee domain is open (a rooted scan): the catalog is empty,
    /// so a name-only site cannot be matched here and is recorded as pending.
    pub fn callee_domain_is_open(&self) -> bool {
        self.callees.is_none()
    }

    /// Borrow the requested callee catalog only for a reverse (inbound) scan.
    /// Computed member names may remain candidates for these explicit targets;
    /// graph scans must not nominate their entire node catalog for an open name.
    pub fn inbound_callees(&self) -> impl Iterator<Item = &K> {
        self.callees
            .into_iter()
            .filter(|_| self.callers.is_none())
            .flat_map(|callees| callees.iter())
    }

    pub fn is_caller(&self, key: &K) -> bool {
        self.callers.is_none_or(|callers| callers.contains(key))
    }

    fn accepts_callee(&self, key: &K) -> bool {
        self.callees.is_none_or(|callees| callees.contains(key))
    }

    /// The key of the smallest declaration whose byte span contains `[start, end)`
    /// -- the call site's enclosing caller. Mirrors `IAnalyzer::enclosing_code_unit`.
    pub fn enclosing(&self, start: usize, end: usize) -> Option<&K> {
        self.enclosing_entry(start, end).map(|(_, _, key)| key)
    }

    fn enclosing_entry(&self, start: usize, end: usize) -> Option<&(usize, usize, K)> {
        self.declarations
            .enclosers
            .iter()
            .filter(|(unit_start, unit_end, _)| *unit_start <= start && end <= *unit_end)
            .min_by_key(|(unit_start, unit_end, _)| unit_end - unit_start)
    }

    fn cloned_enclosing(&self, start: usize, end: usize) -> Option<K>
    where
        K: Clone,
    {
        self.enclosing(start, end).cloned()
    }

    /// Whether an unproven site at `[start, end)` must not be recorded against
    /// `callee`: the site is inside `callee` itself (a recursive call) or inside
    /// one of its definitions in this file. The one rule of the closed recorder
    /// and of the `own` set a deferred site carries.
    fn excludes_unproven_target(&self, callee: &K, start: usize, end: usize) -> bool {
        self.enclosing(start, end)
            .is_some_and(|caller| caller == callee)
            || self.overlaps_definition(callee, start, end)
    }

    fn overlaps_definition(&self, callee: &K, start: usize, end: usize) -> bool {
        self.declarations
            .definitions
            .get(callee)
            .is_some_and(|spans| spans.iter().any(|(s, e)| *s < end && start < *e))
    }
}

/// Declaration kinds already read by a graph's indexed node inventory.
pub type DeclarationKinds = HashMap<String, Vec<CodeUnitType>>;

/// Retain every kind for a rendered name, including names shared across kinds.
/// This consumes indexed facts without resolving the names a second time.
pub fn declaration_kind_index<'a>(
    declarations: impl IntoIterator<Item = &'a CodeUnit>,
) -> DeclarationKinds {
    let mut kinds = DeclarationKinds::default();
    for unit in declarations {
        let entry = kinds.entry(unit.fq_name()).or_default();
        if !entry.contains(&unit.kind()) {
            entry.push(unit.kind());
        }
    }
    kinds
}

/// Query-local terminals grouped by declaration kind and normalized name.
pub type TerminalCatalog<'a, K> = HashMap<CodeUnitType, HashMap<Cow<'a, str>, Vec<&'a K>>>;

/// Group callees by the language-normalized [`NodeKey::terminal`], borrowing
/// names when normalization leaves their spelling unchanged.
pub fn terminal_index<'a, K: NodeKey>(
    knowledge: &dyn LanguageKnowledge,
    callees: &'a HashSet<K>,
    kinds: impl Fn(&K) -> Vec<CodeUnitType>,
) -> TerminalCatalog<'a, K> {
    let mut index: TerminalCatalog<'a, K> = HashMap::default();
    for node in callees {
        let mut kinds = kinds(node);
        assert!(
            !kinds.is_empty(),
            "callee has no indexed definition: {}",
            node.fqn()
        );
        kinds.sort_unstable();
        kinds.dedup();
        for kind in kinds {
            index
                .entry(kind)
                .or_default()
                .entry(knowledge.normalize_terminal_name(node.terminal(knowledge.language()), kind))
                .or_default()
                .push(node);
        }
    }
    index
}

/// Function keys grouped by their structured owner and normalized member.
pub type OwnerMemberIndex<K> = HashMap<String, HashMap<String, Vec<K>>>;

/// Build one owner/member inventory without interpreting rendered owner names.
pub fn owner_member_index<'a, K: NodeKey>(
    knowledge: &dyn LanguageKnowledge,
    units: impl IntoIterator<Item = &'a CodeUnit>,
) -> OwnerMemberIndex<K> {
    let mut index = OwnerMemberIndex::<K>::default();
    for unit in units {
        if !unit.is_function() {
            continue;
        }
        let Some(owner) = unit.owner_identifier() else {
            continue;
        };
        let key = K::from_unit(unit);
        let member = knowledge
            .normalize_terminal_name(key.terminal(knowledge.language()), CodeUnitType::Function);
        index
            .entry(owner.to_owned())
            .or_default()
            .entry(member.into_owned())
            .or_default()
            .push(key);
    }
    for members in index.values_mut() {
        for keys in members.values_mut() {
            keys.sort_unstable();
            keys.dedup();
        }
    }
    index
}

/// A name-only site recorded under an open callee domain, where the scan has
/// no catalog to say whether `normalized` names a workspace declaration.
///
/// The site becomes an unproven row exactly when a catalog holding every
/// workspace graph declaration would have produced one: some declaration of `kind`
/// whose normalized terminal is `normalized`, other than the ones in `own`
/// (the enclosing caller and the declarations whose own definition the site
/// overlaps, which `record_unproven_target` skips through the same
/// [`FileEdgeScanInput::excludes_unproven_target`]). When `arity_filter` is
/// present, at least one non-own catalog key must also pass that filter.
#[derive(Clone, Debug)]
pub struct PendingNameSite<K> {
    pub kind: CodeUnitType,
    pub normalized: String,
    pub caller: Option<K>,
    /// Keys of same-named declarations that must not count as a match here.
    pub own: Vec<K>,
    pub range: Range,
    /// Source spelling, which the row reports.
    pub name: String,
    pub enclosing: Option<CodeUnit>,
    /// Deferred call-site arity evidence, if the scan needs a per-key filter.
    pub arity_filter: Option<PendingArityFilter>,
    /// Restrict deferred candidates to members of this simple owner name.
    pub owner_terminal_filter: Option<String>,
}

/// Evidence needed to evaluate a deferred minimum-arity call filter.
#[derive(Clone, Debug)]
pub struct PendingArityFilter {
    pub file: ProjectFile,
    pub call_start: usize,
    pub minimum_arguments: usize,
}

/// Display and enclosing declaration for one unresolved source range.
pub struct UnprovenSiteEvidence {
    pub name: String,
    pub enclosing: Option<CodeUnit>,
}

/// One file's edge contributions -- what a language scan returns and the driver
/// merges. The `record_*` methods are the per-reference rules: drop
/// self-references and references inside the callee's own definition, require
/// both endpoints to be nodes, count distinct call sites for the cap, and dedup
/// edge weight by `(file, line, caller)`.
pub struct PerFileEdges<K = String> {
    /// Workspace-relative path of the file these edges came from. Every reference is
    /// recorded in the file being scanned, so a single path covers all of this
    /// file's sites; the driver's merge pairs it with each line to build `CallSite`s.
    /// The driver stamps it once the scan returns.
    pub path: String,
    /// `(caller, callee) -> distinct 1-based lines and their strongest observed
    /// kind`. A line remains one legacy site even if the scanner resolves the same
    /// declaration more than once on that line.
    pub edge_lines: BTreeMap<(K, K), HashMap<usize, UsageLineEvidence>>,
    /// `callee -> distinct call-site offsets` (for the cap).
    pub callsites: BTreeMap<K, HashSet<usize>>,
    /// `callee -> distinct unresolved structural member offsets`.
    pub unproven_inbound: BTreeMap<K, HashSet<usize>>,
    /// Non-graph sites that may use each callee; only dead-code analysis reads them.
    pub non_graph_inbound: BTreeMap<K, HashSet<usize>>,
    /// `(optional enclosing caller, terminal name) -> unresolved structured ranges`.
    pub unproven_sites: BTreeMap<(Option<K>, String), BTreeMap<Range, UnprovenSiteEvidence>>,
    /// Name-only sites of an open callee domain; see [`PendingNameSite`].
    pub pending_name_sites: Vec<PendingNameSite<K>>,
    /// This file's definition keys by `(kind, normalized terminal)`, built on
    /// the first pending site of a kind so each site only checks same-named keys.
    #[doc(hidden)]
    pub same_name_definitions: HashMap<CodeUnitType, HashMap<String, Vec<K>>>,
    pub unresolved_relative_imports: HashSet<RelativeImportGap>,
}

impl<K: Ord> Default for PerFileEdges<K> {
    fn default() -> Self {
        Self {
            path: String::new(),
            edge_lines: BTreeMap::new(),
            callsites: BTreeMap::new(),
            unproven_inbound: BTreeMap::new(),
            non_graph_inbound: BTreeMap::new(),
            unproven_sites: BTreeMap::new(),
            pending_name_sites: Vec::new(),
            same_name_definitions: HashMap::default(),
            unresolved_relative_imports: HashSet::default(),
        }
    }
}

impl<K: NodeKey> PerFileEdges<K> {
    /// Record a reference at `[start, end)` that resolves to `callee`. Updates the
    /// per-callee call-site count (for the cap) and, when the site is a real edge,
    /// the `(caller, callee)` weight.
    pub fn record_kind(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        callee: K,
        kind: UsageReferenceKind,
        start: usize,
        end: usize,
    ) {
        if !input.accepts_callee(&callee) {
            return;
        }
        let Some(caller) = input.cloned_enclosing(start, end) else {
            return;
        };
        self.record_with_caller_kind(input, caller, callee, kind, start, end);
    }

    /// Record a reference using the call-site classification from its syntax node.
    pub fn record_reference(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        callee: K,
        node: Node<'_>,
    ) {
        self.record_kind(
            input,
            callee,
            classify_reference_node(node),
            node.start_byte(),
            node.end_byte(),
        );
    }

    pub fn record_with_caller_kind(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        caller: K,
        callee: K,
        kind: UsageReferenceKind,
        start: usize,
        end: usize,
    ) {
        if !self.record_callee_site(input, Some(&caller), &callee, start) {
            return;
        }

        // Edge-only exclusions (the cap count above ignores these): a reference
        // overlapping the callee's own declaration *in this file*, and a caller
        // that is not a node a consumer can rank.
        if input.overlaps_definition(&callee, start, end) {
            return;
        }
        if !input.is_caller(&caller) {
            return;
        }
        // 1-based, matching `scan_usages` hit lines and node `start_line`.
        let line = find_line_index_for_offset(input.line_starts, start) + 1;
        let line_evidence = self.edge_lines.entry((caller, callee)).or_default();
        let evidence = line_evidence.entry(line).or_default();
        evidence.kind = evidence.kind.max(kind);
        if !evidence.spans.contains(&(start, end)) {
            evidence.spans.push((start, end));
        }
    }

    /// Count a proven site for the cap, including one with no enclosing unit.
    /// Returns false when the callee is excluded or the reference is recursive.
    pub fn record_callee_site(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        caller: Option<&K>,
        callee: &K,
        start: usize,
    ) -> bool {
        if !input.accepts_callee(callee) || caller == Some(callee) {
            return false;
        }
        self.callsites
            .entry(callee.clone())
            .or_default()
            .insert(start);
        true
    }

    pub fn record_exact_kind(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        callee: CodeUnit,
        kind: UsageReferenceKind,
        start: usize,
        end: usize,
    ) {
        let Some(caller) = input.cloned_enclosing(start, end) else {
            return;
        };
        self.record_with_caller_exact_kind(input, caller, callee, kind, start, end);
    }

    pub fn record_with_caller_exact_kind(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        caller: K,
        callee: CodeUnit,
        kind: UsageReferenceKind,
        start: usize,
        end: usize,
    ) {
        let target = callee.clone();
        let callee = K::from_unit(&callee);
        self.record_with_caller_kind(input, caller.clone(), callee.clone(), kind, start, end);
        let line = find_line_index_for_offset(input.line_starts, start) + 1;
        if let Some(evidence) = self
            .edge_lines
            .get_mut(&(caller, callee))
            .and_then(|lines| lines.get_mut(&line))
            && !evidence.exact_targets.contains(&target)
        {
            evidence.exact_targets.push(target);
        }
    }

    /// Record that a structured call/member site with terminal member `name`
    /// matched requested nodes but could not be resolved to a proven callee.
    pub fn record_unproven_name(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        name: &str,
        start: usize,
        end: usize,
    ) {
        self.record_unproven_name_kind(input, name, CodeUnitType::Function, start, end);
    }

    /// Record a structurally selected terminal using its language namespace kind.
    pub fn record_unproven_name_kind(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        name: &str,
        kind: CodeUnitType,
        start: usize,
        end: usize,
    ) {
        if input.callee_domain_is_open() {
            self.record_pending_name_site(input, name, kind, start, end);
            return;
        }
        let normalized = input.knowledge.normalize_terminal_name(name, kind);
        let Some(candidates) = input
            .nodes_by_terminal
            .get(&kind)
            .and_then(|index| index.get(normalized.as_ref()))
        else {
            return;
        };
        for &callee in candidates {
            self.record_unproven_target(input, callee.clone(), name, kind, start, end);
        }
    }

    /// Defer a name-only site to the resolver that owns the workspace
    /// declarations; see [`PendingNameSite`]. Returns the recorded site, or
    /// `None` when its caller is outside the scan's frontier.
    fn record_pending_name_site(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        name: &str,
        kind: CodeUnitType,
        start: usize,
        end: usize,
    ) -> Option<&mut PendingNameSite<K>> {
        let entry = input.enclosing_entry(start, end);
        if entry.is_some_and(|(_, _, caller)| !input.is_caller(caller)) {
            return None;
        }
        let normalized = input
            .knowledge
            .normalize_terminal_name(name, kind)
            .into_owned();
        let same_name_definitions = self.same_name_definitions.entry(kind).or_insert_with(|| {
            let mut index: HashMap<String, Vec<K>> = HashMap::default();
            for key in input.declarations.definitions.keys() {
                index
                    .entry(
                        input
                            .knowledge
                            .normalize_terminal_name(key.terminal(input.language), kind)
                            .into_owned(),
                    )
                    .or_default()
                    .push(key.clone());
            }
            index
        });
        // The same-named definitions the closed recorder would skip for this
        // site, plus the enclosing caller when it is not a definition key.
        let mut own: Vec<K> = Vec::new();
        for key in same_name_definitions
            .get(&normalized)
            .into_iter()
            .flatten()
            .chain(entry.map(|(_, _, caller)| caller).filter(|caller| {
                input
                    .knowledge
                    .normalize_terminal_name(caller.terminal(input.language), kind)
                    == normalized.as_str()
            }))
        {
            if input.excludes_unproven_target(key, start, end) && !own.contains(key) {
                own.push(key.clone());
            }
        }
        self.pending_name_sites.push(PendingNameSite {
            kind,
            normalized,
            caller: entry.map(|(_, _, caller)| caller.clone()),
            own,
            range: Range {
                start_byte: start,
                end_byte: end,
                start_line: find_line_index_for_offset(input.line_starts, start) + 1,
                end_line: find_line_index_for_offset(input.line_starts, end) + 1,
            },
            name: name.to_owned(),
            enclosing: entry
                .and_then(|entry| input.declarations.enclosing_units.get(entry))
                .cloned(),
            arity_filter: None,
            owner_terminal_filter: None,
        });
        self.pending_name_sites.last_mut()
    }

    /// Record matching terminal candidates accepted by the caller.
    ///
    /// `keep` filters closed-domain candidates; open domains defer the
    /// evidence for evaluation by the owning language pass.
    pub fn record_unproven_name_filtered(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        name: &str,
        start: usize,
        end: usize,
        filter: PendingArityFilter,
        keep: impl FnMut(&K) -> bool,
    ) {
        let kind = CodeUnitType::Function;
        if input.callee_domain_is_open() {
            if let Some(site) = self.record_pending_name_site(input, name, kind, start, end) {
                site.arity_filter = Some(filter);
            }
            return;
        }
        self.record_unproven_name_closed(input, name, start, end, keep);
    }

    /// Restrict an unresolved member to a structurally written owner name.
    pub fn record_unproven_name_owner_filtered(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        name: &str,
        start: usize,
        end: usize,
        owner: &str,
        candidates: &[K],
    ) {
        let kind = CodeUnitType::Function;
        if input.callee_domain_is_open() {
            if let Some(site) = self.record_pending_name_site(input, name, kind, start, end) {
                site.owner_terminal_filter = Some(owner.to_owned());
            }
            return;
        }
        for callee in candidates {
            self.record_unproven_target(input, callee.clone(), name, kind, start, end);
        }
    }

    fn record_unproven_name_closed(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        name: &str,
        start: usize,
        end: usize,
        mut keep: impl FnMut(&K) -> bool,
    ) {
        let kind = CodeUnitType::Function;
        let normalized = input.knowledge.normalize_terminal_name(name, kind);
        let Some(candidates) = input
            .nodes_by_terminal
            .get(&kind)
            .and_then(|index| index.get(normalized.as_ref()))
        else {
            return;
        };
        for &callee in candidates.iter().filter(|candidate| keep(candidate)) {
            self.record_unproven_target(input, callee.clone(), name, kind, start, end);
        }
    }

    /// Record a syntax node as an unresolved reference to the matching names.
    pub fn record_unproven_name_at_node(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        name: &str,
        node: Node<'_>,
    ) {
        self.record_unproven_name(input, name, node.start_byte(), node.end_byte());
    }

    /// The binding was selected lexically, but its local module target is absent
    /// or leaves the workspace. The hook returns a gap only when normal language
    /// resolution finds no target.
    pub fn record_missing_relative_import_site<B>(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        name: &str,
        binding: &B,
        node: Node<'_>,
        missing: impl FnOnce(&B) -> Option<RelativeImportGap>,
    ) -> bool {
        let Some(target) = missing(binding) else {
            return false;
        };
        let start = node.start_byte();
        let end = node.end_byte();
        if input
            .enclosing_entry(start, end)
            .is_some_and(|(_, _, caller)| !input.is_caller(caller))
        {
            return false;
        }
        self.record_unproven_site(input, name, CodeUnitType::Function, start, end);
        self.unresolved_relative_imports.insert(target);
        true
    }

    /// Record that a structured call/member site matched `callee` exactly but
    /// could not be resolved to a proven edge.
    pub fn record_unproven(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        callee: K,
        start: usize,
        end: usize,
    ) {
        let name = callee.terminal(input.language).to_owned();
        self.record_unproven_target(input, callee, &name, CodeUnitType::Function, start, end);
    }

    /// Preserve possible liveness without adding graph edges or unresolved sites.
    pub fn record_non_graph_inbound(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        callee: K,
        start: usize,
        end: usize,
    ) {
        if input.callee_domain_is_open() || !input.accepts_callee(&callee) {
            return;
        }
        if input
            .enclosing(start, end)
            .is_some_and(|caller| caller == &callee)
        {
            return;
        }
        if input.overlaps_definition(&callee, start, end) {
            return;
        }
        self.non_graph_inbound
            .entry(callee)
            .or_default()
            .insert(start);
    }

    fn record_unproven_target(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        callee: K,
        name: &str,
        kind: CodeUnitType,
        start: usize,
        end: usize,
    ) {
        if !input.accepts_callee(&callee) {
            return;
        }
        if input.excludes_unproven_target(&callee, start, end) {
            return;
        }
        self.record_unproven_site(input, name, kind, start, end);
        self.unproven_inbound
            .entry(callee)
            .or_default()
            .insert(start);
    }

    fn record_unproven_site(
        &mut self,
        input: &FileEdgeScanInput<'_, K>,
        name: &str,
        kind: CodeUnitType,
        start: usize,
        end: usize,
    ) {
        let entry = input.enclosing_entry(start, end);
        if entry.is_some_and(|(_, _, caller)| !input.is_caller(caller)) {
            return;
        }
        self.unproven_sites
            .entry((
                entry.map(|(_, _, caller)| caller.clone()),
                input
                    .knowledge
                    .normalize_terminal_name(name, kind)
                    .into_owned(),
            ))
            .or_default()
            .insert(
                Range {
                    start_byte: start,
                    end_byte: end,
                    start_line: find_line_index_for_offset(input.line_starts, start) + 1,
                    end_line: find_line_index_for_offset(input.line_starts, end) + 1,
                },
                UnprovenSiteEvidence {
                    name: name.to_owned(),
                    enclosing: entry
                        .and_then(|entry| input.declarations.enclosing_units.get(entry))
                        .cloned(),
                },
            );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
    use crate::analyzer::model::CodeUnitType;
    use brokk_bifrost_test_macros::hardwon;

    struct ScalaKnowledge;

    impl LanguageKnowledge for ScalaKnowledge {
        fn declared_type_is_referent_immutable(&self, _canonical_type: &str) -> bool {
            false
        }

        fn language(&self) -> Language {
            Language::Scala
        }
        fn parser_language(
            &self,
            _: crate::analyzer::language_knowledge::ParserFlavor,
        ) -> tree_sitter::Language {
            unimplemented!()
        }
        fn structural_spec(
            &self,
        ) -> &'static dyn crate::analyzer::structural::spec::StructuralSpec {
            unimplemented!()
        }
        fn highlight_query(&self) -> Option<&'static str> {
            None
        }
    }

    /// A Scala declaration whose name is `package.terminal`, with `terminal`
    /// interned verbatim as one segment -- exactly what the Scala declaration
    /// walk records for a backtick-quoted name (#2219).
    fn scala_class(package: &str, terminal: &str) -> CodeUnit {
        let mut fq = FqName::new();
        fq.push(segment_interner().intern(package, SegmentKind::Package));
        fq.push(segment_interner().intern(terminal, SegmentKind::Type));
        CodeUnit::from_fq(
            // `temp_dir()` is absolute on every platform, which `ProjectFile`
            // asserts; the `.scala` extension is what makes this a Scala name.
            ProjectFile::new(std::env::temp_dir(), "scalaz/Zio.scala"),
            CodeUnitType::Class,
            fq,
            1,
            None,
            false,
        )
    }

    /// #3033: the key's terminal must be the segment the extractor recorded,
    /// not the tail of a `.`-split of the rendered name. Split that way,
    /// `` scalaz.`zio.ZIO` `` yields `` ZIO` ``, which no source site spells.
    #[test]
    #[hardwon(
        "#3033: inverted-edge lookup derived a false terminal by splitting a dotted Scala name"
    )]
    fn scala_backtick_quoted_dotted_terminal_is_one_segment() {
        let unit = scala_class("scalaz", "`zio.ZIO`");
        assert_eq!(unit.fq_name(), "scalaz.`zio.ZIO`");
        assert_eq!(unit.terminal_name(), "`zio.ZIO`");

        let key = String::from_unit(&unit);
        assert_eq!(
            key.terminal(Language::Scala),
            unit.terminal_name(),
            "the key's terminal must agree with the recorded segment"
        );
    }

    /// The control: an ordinary dotted name still yields its last segment, and
    /// a Scala member whose own name is a delimiter of the *selector* grammar
    /// (`::`, `+`) is still its own terminal -- which is why the rendered-name
    /// splitter, not `symbol_path_segments`, answers here.
    #[test]
    #[hardwon("#3033: terminal recovery for unaffected names regressed during the Scala fix")]
    fn ordinary_and_symbolic_terminals_are_unchanged() {
        let plain = String::from_unit(&scala_class("scalaz", "Plain"));
        assert_eq!(plain.terminal(Language::Scala), "Plain");

        assert_eq!(
            "app.a.b.target".to_string().terminal(Language::Java),
            "target"
        );
        assert_eq!("scala.Int.+".to_string().terminal(Language::Scala), "+");
        assert_eq!("scalaz.List.::".to_string().terminal(Language::Scala), "::");
        assert_eq!("single".to_string().terminal(Language::Go), "single");
    }

    /// The terminal index the closed and inbound scan shapes consult groups the
    /// callee set by that same terminal, so a source site spelling
    /// `` `zio.ZIO` `` reaches its callee.
    #[test]
    #[hardwon(
        "#3033: the inverted index stored a derived fragment instead of the recorded Scala terminal"
    )]
    fn terminal_index_groups_callees_by_recorded_terminal() {
        let quoted = String::from_unit(&scala_class("scalaz", "`zio.ZIO`"));
        let plain = String::from_unit(&scala_class("scalaz", "Plain"));
        let callees: HashSet<String> = HashSet::from_iter([quoted.clone(), plain.clone()]);

        let index = terminal_index(&ScalaKnowledge, &callees, |_| vec![CodeUnitType::Function])
            .remove(&CodeUnitType::Function)
            .expect("callable catalog");
        assert_eq!(index.get("`zio.ZIO`"), Some(&vec![&quoted]));
        assert_eq!(index.get("Plain"), Some(&vec![&plain]));
        assert!(
            !index.contains_key("ZIO`"),
            "the `.`-split tail must not be an index key: {index:?}"
        );
    }

    /// A file-scoped key answers from its own fqn, so the module-scoped
    /// ecosystem shares the one derivation.
    #[test]
    #[hardwon(
        "#3033: file-scoped usage keys followed a different terminal split from package keys"
    )]
    fn file_scoped_keys_share_the_terminal_derivation() {
        let key = UsageNodeKey::new(
            ProjectFile::new(std::env::temp_dir(), "src/a.ts"),
            "mod.Widget.render".to_string(),
        );
        assert_eq!(key.terminal(Language::TypeScript), "render");
    }
}

/// Properties of the per-file class span index and the small shared helpers
/// next to it. Each oracle is a brute-force reference written independently of
/// the production iterator chains.
#[cfg(test)]
mod class_range_index_properties {
    use super::*;
    use crate::analyzer::model::CodeUnitType;
    use crate::analyzer::project::TestProject;
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    fn file() -> ProjectFile {
        ProjectFile::new(std::env::temp_dir(), "Spans.java")
    }

    fn unit(kind: CodeUnitType, name: &str) -> CodeUnit {
        CodeUnit::new(file(), kind, "", name)
    }

    fn range(start: usize, end: usize) -> Range {
        Range {
            start_byte: start,
            end_byte: end,
            start_line: 0,
            end_line: 0,
        }
    }

    /// A span list with nesting, partial overlap, equal spans and empty spans.
    fn spans() -> impl Strategy<Value = Vec<(usize, usize)>> {
        proptest::collection::vec((0usize..30, 0usize..20), 0..12).prop_map(|raw| {
            raw.into_iter()
                .map(|(start, length)| (start, start + length))
                .collect()
        })
    }

    /// Reference for the smallest enclosing span. A span `[start, end)` encloses
    /// `byte` when it holds that byte, so an empty span never encloses
    /// anything. Among enclosing spans the shortest wins; equal lengths go to
    /// the span that appears first in the input.
    fn reference_enclosing(spans: &[(usize, usize)], byte: usize) -> Option<usize> {
        let mut best: Option<usize> = None;
        for (index, (start, end)) in spans.iter().enumerate() {
            if !(*start <= byte && byte < *end) {
                continue;
            }
            best = match best {
                Some(current) if spans[current].1 - spans[current].0 <= end - start => {
                    Some(current)
                }
                _ => Some(index),
            };
        }
        best
    }

    struct FakeIndex {
        project: TestProject,
        file: ProjectFile,
        units: Vec<(CodeUnit, Vec<Range>)>,
    }

    impl CodeUnitIndex for FakeIndex {
        fn project(&self) -> &dyn crate::analyzer::project::Project {
            &self.project
        }
        fn languages(&self) -> BTreeSet<Language> {
            unimplemented!()
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            unimplemented!()
        }
        fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit(&self, _: &ProjectFile, _: &Range) -> Option<CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<CodeUnit> {
            unimplemented!()
        }
        fn get_skeleton(&self, _: &CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_skeleton_header(&self, _: &CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_sources(&self, _: &CodeUnit, _: bool) -> BTreeSet<String> {
            unimplemented!()
        }
        fn declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
            assert_eq!(file, &self.file);
            self.units.iter().map(|(unit, _)| unit.clone()).collect()
        }
        fn ranges(&self, code_unit: &CodeUnit) -> Vec<Range> {
            self.units
                .iter()
                .find(|(unit, _)| unit == code_unit)
                .map(|(_, ranges)| ranges.clone())
                .expect("only declared units are asked for ranges")
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14310: the unsupported indexed-inventory default returned no incomplete reason"
    )]
    fn unsupported_indexed_inventory_names_its_unknown_domain() {
        let index = FakeIndex {
            project: TestProject::new(std::env::temp_dir(), Language::Java),
            file: file(),
            units: Vec::new(),
        };
        let inventory = index.indexed_source_files();
        assert!(!inventory.complete);
        assert_eq!(
            inventory.incomplete_reasons,
            vec![crate::analyzer::query_batch::QueryIncompleteReason::unknown_inventory()]
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Lookups on a span list equal a linear scan that picks the shortest
        /// enclosing span, first in input order on equal length; the exact-span
        /// lookup returns the first span with equal bounds; and the resolving
        /// lookup applies the same rule among only the units `resolve` accepts.
        #[test]
        fn lookups_equal_a_linear_scan(
            spans in spans(),
            accepted in proptest::collection::vec(any::<bool>(), 12),
            probe in 0usize..55,
            exact in (0usize..30, 0usize..20),
        ) {
            let units: Vec<CodeUnit> = (0..spans.len())
                .map(|i| unit(CodeUnitType::Class, &format!("C{i}")))
                .collect();
            let index = ClassRangeIndex::from_class_spans(
                units.iter().cloned().zip(spans.iter().map(|&(s, e)| range(s, e))),
            );

            for byte in 0..=probe {
                let expected = reference_enclosing(&spans, byte);
                prop_assert_eq!(index.enclosing_unit(byte), expected.map(|i| &units[i]));
                let expected_fqn = expected.map(|i| units[i].fq_name());
                prop_assert_eq!(index.enclosing(byte), expected_fqn.as_deref());

                let mut visited = Vec::new();
                let resolved = index.find_in_enclosing_units(byte, |candidate| {
                    visited.push(candidate.fq_name());
                    let i = units.iter().position(|u| u == candidate).unwrap();
                    accepted[i].then_some(i)
                });
                let enclosing: Vec<usize> = (0..spans.len())
                    .filter(|&i| spans[i].0 <= byte && byte < spans[i].1)
                    .collect();
                // A rejected unit becomes an empty span, which can never be chosen.
                let accepted_spans: Vec<(usize, usize)> = enclosing
                    .iter()
                    .map(|&i| if accepted[i] { spans[i] } else { (0, 0) })
                    .collect();
                let expected_resolved =
                    reference_enclosing(&accepted_spans, byte).map(|k| enclosing[k]);
                prop_assert_eq!(resolved, expected_resolved);
                let expected_visits: Vec<String> =
                    enclosing.iter().map(|&i| units[i].fq_name()).collect();
                prop_assert_eq!(visited, expected_visits, "resolve sees exactly the enclosing units");
            }

            let (start, length) = exact;
            let end = start + length;
            let expected_exact = spans.iter().position(|&s| s == (start, end));
            prop_assert_eq!(
                index.unit_for_exact_span(start, end),
                expected_exact.map(|i| &units[i])
            );
            if let Some(&(s, e)) = spans.first() {
                prop_assert_eq!(index.unit_for_exact_span(s, e), units.first());
            }
        }

        /// `build` indexes every range of every class-like declaration and no
        /// other declaration kind. Which of two equally short enclosing classes
        /// wins follows the declaration set's order, which is not part of the
        /// contract, so the oracle accepts any shortest enclosing class.
        #[test]
        fn build_indexes_each_class_range_and_only_classes(
            decls in proptest::collection::vec(
                (
                    any::<bool>(),
                    proptest::collection::vec((0usize..30, 0usize..20), 1..4),
                ),
                0..8,
            ),
        ) {
            let mut units = Vec::new();
            for (i, (is_class, raw)) in decls.iter().enumerate() {
                let kind = if *is_class { CodeUnitType::Class } else { CodeUnitType::Function };
                let ranges = raw.iter().map(|&(s, l)| range(s, s + l)).collect();
                units.push((unit(kind, &format!("D{i}")), ranges));
            }
            let index = FakeIndex {
                project: TestProject::new(std::env::temp_dir(), Language::Java),
                file: file(),
                units: units.clone(),
            };
            let built = ClassRangeIndex::build(&index, &file());

            let class_spans: Vec<(&CodeUnit, &Range)> = units
                .iter()
                .filter(|(unit, _)| unit.is_class())
                .flat_map(|(unit, ranges)| ranges.iter().map(move |r| (unit, r)))
                .collect();
            for byte in 0..50usize {
                let shortest = class_spans
                    .iter()
                    .filter(|(_, r)| r.start_byte <= byte && byte < r.end_byte)
                    .map(|(_, r)| r.end_byte - r.start_byte)
                    .min();
                match (built.enclosing_unit(byte), shortest) {
                    (None, None) => {}
                    (Some(found), Some(length)) => {
                        prop_assert!(
                            class_spans.iter().any(|(u, r)| {
                                *u == found
                                    && r.start_byte <= byte
                                    && byte < r.end_byte
                                    && r.end_byte - r.start_byte == length
                            }),
                            "{} is not a shortest enclosing class of byte {}", found.fq_name(), byte
                        );
                    }
                    (found, shortest) => prop_assert!(
                        false, "byte {byte}: found {found:?}, shortest enclosing length {shortest:?}"
                    ),
                }
            }
            for (unit, range) in &class_spans {
                prop_assert!(
                    built.unit_for_exact_span(range.start_byte, range.end_byte).is_some(),
                    "{} span {:?} is missing", unit.fq_name(), range
                );
            }
            for (unit, ranges) in units.iter().filter(|(u, _)| !u.is_class()) {
                for r in ranges {
                    let exact = built.unit_for_exact_span(r.start_byte, r.end_byte);
                    prop_assert!(
                        exact.is_none_or(|found| found.is_class()),
                        "{} is not class-like but was indexed", unit.fq_name()
                    );
                }
            }
        }

        /// Deduplication equals "keep an item iff no equal item precedes it".
        #[test]
        fn dedup_preserving_order_keeps_first_occurrences(
            items in proptest::collection::vec(0u8..6, 0..24),
        ) {
            let expected: Vec<u8> = items
                .iter()
                .enumerate()
                .filter(|(i, item)| !items[..*i].contains(item))
                .map(|(_, item)| *item)
                .collect();
            let deduped = dedup_preserving_order(items.iter().copied());
            prop_assert_eq!(&deduped, &expected);
            prop_assert_eq!(dedup_preserving_order(deduped.iter().copied()), deduped);
        }

        /// A name seeded with `k` distinct targets resolves precisely for
        /// `1..=4` targets (the default cap), becomes ambiguous above the cap,
        /// and is unknown at zero. Only a precise single target is "unique" or
        /// "first"; `first_precise` asserts that it never sees several.
        #[test]
        fn precise_target_helpers_follow_the_resolution_state(
            targets in proptest::collection::btree_set(any::<i32>(), 0..8),
            shadow_afterwards in any::<bool>(),
        ) {
            let mut engine = LocalInferenceEngine::<i32>::default();
            engine.seed_symbol_many("name", targets.iter().copied());
            if shadow_afterwards {
                engine.declare_shadow("name");
            }
            let precise = !shadow_afterwards && (1..=4).contains(&targets.len());

            let single = precise && targets.len() == 1;
            if single || !precise {
                prop_assert_eq!(
                    first_precise(&engine, "name"),
                    single.then(|| *targets.iter().next().expect("one target"))
                );
            }
            let unique = unique_precise(&engine, "name");
            if single {
                prop_assert_eq!(unique, targets.iter().next().copied());
            } else {
                prop_assert_eq!(unique, None);
            }
            prop_assert_eq!(first_precise(&engine, "never seeded"), None);
            prop_assert_eq!(unique_precise(&engine, "never seeded"), None);
        }
    }
}
