//! The per-language boundary of structural search.
//!
//! A [`StructuralSpec`] is everything a language contributes: a static table
//! mapping its tree-sitter node-type names onto [`NormalizedKind`]s, an
//! optional context-sensitive kind refinement (Python turns a `function`
//! directly inside a `class` into `method`), and role extraction that reads
//! tree-sitter AST *fields* — never source-text splitting — to attach
//! `callee`/`receiver`/`args`/... edges to facts. Everything else (walking,
//! matching, planning, tooling) is language-independent.

use super::callable::{CallSiteContext, CallSiteFacts};
use super::edges::ReferenceEdgeSupport;
use super::facts::{ArgumentMode, AssignmentShape, IntegerLiteralValue, Span};
use super::kinds::{
    KindRoleSupport, NormalizedKind, Role, RoleCoverage, RoleCoverageGap, RoleCoverageGaps,
};
use super::materialization::{DeclarationMaterializationSupport, SourceExportFacts};
use super::occurrences::{
    Namespace, OccurrenceRole, OccurrenceRoleSupport, default_occurrence_namespace,
};
use super::resolution::{
    BindingActivation, BindingScopeCandidate, BindingScopeSelection, ImportActivation,
    LexicalEnvironmentSupport, ScopeFormation, default_scope_formation,
};
use super::routes::{CuratedExportSurface, IdentityRouteSupport, RouteHopKind};
use crate::analyzer::model::AmbientUseRole;
use crate::analyzer::source_facts::{
    SourceOccurrenceId, SourceOccurrenceProvenance, SourceOccurrenceSink,
};
use crate::analyzer::tree_walk::ParentIndex;
use crate::analyzer::{Language, Range};
use crate::cancellation::CancellationToken;
use tree_sitter::{Language as TsLanguage, Node};

/// Compact exact kind/role lookup for repeated matcher checks.
#[derive(Debug)]
pub struct KindRoleCapabilityCache([u128; super::kinds::ALL_KINDS.len()]);

impl KindRoleCapabilityCache {
    pub const fn from_capabilities(caps: &[(NormalizedKind, Role, KindRoleSupport)]) -> Self {
        assert!(super::kinds::PERSISTED_ROLES.len() <= 64);
        let mut cache = Self([0; super::kinds::ALL_KINDS.len()]);
        let mut i = 0;
        while i < caps.len() {
            let (kind, role, support) = caps[i];
            assert!(support.valid_for_role(role), "invalid kind/role support");
            assert!(
                cache.support(kind, role).is_none(),
                "duplicate kind/role capability"
            );
            let bits = match support {
                KindRoleSupport::Total => 1,
                KindRoleSupport::CheckedPerFact => 2,
                KindRoleSupport::EmittedWithoutCoverage => 3,
            };
            cache.0[kind as usize] |= bits << (2 * role as u32);
            i += 1;
        }
        cache
    }
    pub const fn support(&self, kind: NormalizedKind, role: Role) -> Option<KindRoleSupport> {
        match (self.0[kind as usize] >> (2 * role as u32)) & 3 {
            0 => None,
            1 => Some(KindRoleSupport::Total),
            2 => Some(KindRoleSupport::CheckedPerFact),
            3 => Some(KindRoleSupport::EmittedWithoutCoverage),
            _ => unreachable!(),
        }
    }
}

/// Statically validated capabilities and their compact exact lookup.
#[derive(Debug)]
pub struct KindRoleCapabilityTable {
    entries: &'static [(NormalizedKind, Role, KindRoleSupport)],
    cache: KindRoleCapabilityCache,
}
impl KindRoleCapabilityTable {
    pub const EMPTY: Self = Self::new(&[]);
    pub const fn new(entries: &'static [(NormalizedKind, Role, KindRoleSupport)]) -> Self {
        Self {
            entries,
            cache: KindRoleCapabilityCache::from_capabilities(entries),
        }
    }
    pub const fn entries(&self) -> &'static [(NormalizedKind, Role, KindRoleSupport)] {
        self.entries
    }
    pub const fn support(&self, kind: NormalizedKind, role: Role) -> Option<KindRoleSupport> {
        self.cache.support(kind, role)
    }

    pub fn role_coverage_certified_for_fact(
        &self,
        primary: NormalizedKind,
        secondary: Option<NormalizedKind>,
        role: Role,
    ) -> bool {
        if !role.has_coverage() {
            return false;
        }
        let mut kinds = std::iter::once(primary)
            .chain(secondary)
            .filter(|&kind| role.valid_for(kind))
            .peekable();
        kinds.peek().is_some()
            && kinds.all(|kind| self.support(kind, role) == Some(KindRoleSupport::CheckedPerFact))
    }
}

/// Shared interpretation of adapter kind/role capability declarations.
#[derive(Clone, Copy)]
pub struct KindRoleCapabilityView<'a> {
    pub language: Language,
    pub reachable: &'a [NormalizedKind],
    pub table: Option<&'static KindRoleCapabilityTable>,
    pub legacy_pairs: &'static [(NormalizedKind, Role)],
    pub operator_values: &'static [(NormalizedKind, &'static str)],
}

impl<'a> KindRoleCapabilityView<'a> {
    pub fn exact_owner_support(&self, kind: NormalizedKind, role: Role) -> Option<KindRoleSupport> {
        self.table.and_then(|table| table.support(kind, role))
    }

    pub fn exact_owner_role_supported(
        &self,
        kind: NormalizedKind,
        role: Role,
        value: Option<&str>,
    ) -> bool {
        let pair = match self.table {
            None => role.kind_capability_supported(kind, self.legacy_pairs),
            Some(_) => {
                !role.is_public()
                    || !role.valid_for(kind)
                    || self.exact_owner_support(kind, role).is_some()
            }
        };
        pair || (role == Role::Operator
            && value.is_some_and(|value| self.operator_values.contains(&(kind, value))))
    }

    pub fn kind_role_feature_supported(
        &self,
        kind: NormalizedKind,
        role: Role,
        value: Option<&str>,
        if_emitted: bool,
        via_broad: bool,
    ) -> bool {
        if if_emitted && !self.reachable.contains(&kind) {
            return true;
        }
        if self.table.is_some()
            && via_broad
            && self.language == Language::Python
            && kind == NormalizedKind::ComparisonChain
            && matches!(role, Role::Left | Role::Right | Role::Operator)
            && self.exact_owner_role_supported(NormalizedKind::Comparison, role, value)
        {
            return true;
        }
        self.exact_owner_role_supported(kind, role, value)
    }

    pub fn expanded_owner_feature_supported(
        &self,
        kind: NormalizedKind,
        role: Role,
        value: Option<&str>,
    ) -> bool {
        self.table.is_none() || self.kind_role_feature_supported(kind, role, value, true, true)
    }

    pub fn broad_owner_feature_supported(
        &self,
        kind: NormalizedKind,
        role: Role,
        value: Option<&str>,
    ) -> bool {
        self.kind_role_feature_supported(kind, role, value, self.table.is_some(), false)
    }

    pub fn exact_owner_absence_certified(
        &self,
        kind: NormalizedKind,
        role: Role,
        legacy: &[Role],
    ) -> bool {
        match self.table {
            Some(_) => self.exact_owner_support(kind, role) == Some(KindRoleSupport::Total),
            None => legacy.contains(&role),
        }
    }
}

pub const fn supports_role_without_iterable_or_element(role: Role) -> bool {
    !matches!(role, Role::Iterable | Role::Element)
}

pub const fn supports_role_without_kwarg(role: Role) -> bool {
    !matches!(role, Role::Kwarg)
}

/// Whether `kind` is a language-specific extra or is satisfied by a grammar
/// kind-table entry.
pub fn supports_kind_from_table(
    kind: NormalizedKind,
    extra_kinds: &[NormalizedKind],
    kind_table: &[(&str, NormalizedKind)],
) -> bool {
    extra_kinds.contains(&kind)
        || kind_table
            .iter()
            .any(|(_, fact_kind)| fact_kind.satisfies(kind))
}

/// One operator in a transient comparison-chain domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComparisonOperator {
    pub span: Span,
    pub canonical_name: Option<&'static str>,
}

/// A binding whose name is written outside its owning scope.
/// The name retains its source token identity; the consuming scope owns its
/// activation, as for a parameter written directly in that scope.
#[derive(Debug, Clone, Copy)]
pub struct ImplicitScopeBinder<'tree> {
    pub name: Node<'tree>,
}

/// One source-backed fact parsed from a structured value inside a primary node.
///
/// The descriptor is owned because the secondary parse tree does not survive
/// structural extraction. Facts are supplied in pre-order; `parent` indexes a
/// prior fact in the same vector, or `None` attaches below the primary node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedLeafFact {
    pub kind: NormalizedKind,
    pub range: Range,
    pub parent: Option<usize>,
    pub construct: Option<String>,
    pub occurrence_role: Option<OccurrenceRole>,
}

/// A source-backed tree replacing the opaque children of one parser node.
/// Only `range` is exposed: synthetic fragment wrappers are never extracted.
#[derive(Debug)]
pub struct EmbeddedSyntaxTree {
    pub anchor: usize,
    pub tree: tree_sitter::Tree,
    pub range: tree_sitter::Range,
    /// Byte length of the exact wrapped input parsed for this tree.
    pub wrapped_bytes: usize,
}

impl EmbeddedSyntaxTree {
    pub fn root(&self) -> Node<'_> {
        self.tree
            .root_node()
            .descendant_for_byte_range(self.range.start_byte, self.range.end_byte)
            .expect("embedded syntax retains its admitted range")
    }
}

#[derive(Debug)]
struct EmbeddedSyntaxParent {
    host: Option<usize>,
    range: Span,
    kind: u16,
}

#[derive(Debug)]
pub struct EmbeddedSyntaxForest {
    trees: Vec<EmbeddedSyntaxTree>,
    parents: Vec<EmbeddedSyntaxParent>,
    by_root: crate::hash::HashMap<usize, usize>,
    by_anchor: crate::hash::HashMap<usize, Vec<usize>>,
}

#[derive(Debug, Clone, Copy)]
pub enum EmbeddedSyntaxStop {
    Exceeded,
    Cancelled,
    Memory(crate::execution_memory_budget::MemoryBudgetExceeded),
}

impl From<crate::execution_memory_budget::MemoryBudgetExceeded> for EmbeddedSyntaxStop {
    fn from(error: crate::execution_memory_budget::MemoryBudgetExceeded) -> Self {
        Self::Memory(error)
    }
}

/// The shared structural construction admission interface.
pub use super::admission::StructuralAdmission as EmbeddedSyntaxAdmission;

struct UnboundedEmbeddedSyntaxAdmission;

impl EmbeddedSyntaxAdmission for UnboundedEmbeddedSyntaxAdmission {
    fn reserve(
        &mut self,
        _bytes: usize,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(())
    }

    fn release(&mut self, _bytes: usize) {}
}

#[doc(hidden)]
pub use super::admission::{
    AdmissionFrame as ForestAdmission, reserve_vec as forest_vec_reserve,
    vec_bytes as forest_vec_bytes,
};

fn forest_allocation_overflow() -> crate::execution_memory_budget::MemoryBudgetExceeded {
    crate::execution_memory_budget::MemoryBudgetExceeded {
        scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
        attempted_bytes: usize::MAX,
        live_bytes: 0,
        capacity_bytes: usize::MAX,
    }
}

fn forest_table_bytes<T>(
    capacity: usize,
) -> Result<usize, crate::execution_memory_budget::MemoryBudgetExceeded> {
    let entry_size = std::mem::size_of::<T>();
    if capacity
        .checked_mul(entry_size.saturating_add(4))
        .is_none_or(|bytes| bytes > isize::MAX as usize / 2)
    {
        return Err(forest_allocation_overflow());
    }
    let bytes = crate::allocation_size::hash_table_heap_bytes(capacity, entry_size);
    if bytes == usize::MAX {
        Err(forest_allocation_overflow())
    } else {
        Ok(bytes)
    }
}

fn forest_vec_drop<T>(vec: Vec<T>, admission: &mut dyn EmbeddedSyntaxAdmission) {
    let bytes = forest_vec_bytes::<T>(vec.capacity())
        .expect("admitted vector capacity remains representable");
    drop(vec);
    admission.release(bytes);
}

impl EmbeddedSyntaxForest {
    /// Owned Rust buffers only; the caller counts each native tree backing.
    pub fn retained_structure_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.trees.capacity() * std::mem::size_of::<EmbeddedSyntaxTree>()
            + self.parents.capacity() * std::mem::size_of::<EmbeddedSyntaxParent>()
            + self.by_root.capacity() * (std::mem::size_of::<(usize, usize)>() + 1)
            + self.by_anchor.capacity() * (std::mem::size_of::<(usize, Vec<usize>)>() + 1)
            + self
                .by_anchor
                .values()
                .map(|indices| indices.capacity() * std::mem::size_of::<usize>())
                .sum::<usize>()
    }

    /// One bounded file/query parse. Trees are dropped with this forest, never
    /// retained in a workspace index or an unbounded cache.
    pub fn parse(
        spec: &dyn StructuralSpec,
        root: Node<'_>,
        source: &str,
        max_trees: usize,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Self, EmbeddedSyntaxStop> {
        Self::parse_with_admission(
            spec,
            root,
            source,
            max_trees,
            cancellation,
            &mut UnboundedEmbeddedSyntaxAdmission,
        )
    }

    /// Admit forest-owned buffers; each language hook separately admits its
    /// parser and fragment allocations. The caller holds `admission` until
    /// after the returned forest is dropped or transferred to a retained owner.
    #[doc(hidden)]
    pub fn parse_with_admission(
        spec: &dyn StructuralSpec,
        root: Node<'_>,
        source: &str,
        max_trees: usize,
        cancellation: Option<&CancellationToken>,
        admission: &mut dyn EmbeddedSyntaxAdmission,
    ) -> Result<Self, EmbeddedSyntaxStop> {
        if spec.embedded_syntax_kinds().is_empty() {
            return Ok(Self {
                trees: Vec::new(),
                parents: Vec::new(),
                by_root: crate::hash::HashMap::default(),
                by_anchor: crate::hash::HashMap::default(),
            });
        }
        let mut admission = ForestAdmission::new(admission);
        let mut trees: Vec<EmbeddedSyntaxTree> = Vec::new();
        let mut parents = Vec::new();
        let mut index = 0;
        let mut retained_nodes = 0usize;
        loop {
            let root = if index == 0 {
                root
            } else {
                trees[index - 1].root()
            };
            let mut additions = Vec::new();
            let mut pending = Vec::new();
            forest_vec_reserve(&mut pending, 1, &mut admission)?;
            pending.push(root);
            while let Some(node) = pending.pop() {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return Err(EmbeddedSyntaxStop::Cancelled);
                }
                let mut embedded = if spec.embedded_syntax_kinds().contains(&node.kind()) {
                    spec.embedded_syntax(node, source, &mut admission)
                        .map_err(EmbeddedSyntaxStop::Memory)?
                } else {
                    Vec::new()
                };
                if !embedded.is_empty() {
                    retained_nodes = embedded.iter().try_fold(retained_nodes, |total, tree| {
                        total
                            .checked_add(tree.root().descendant_count())
                            .ok_or_else(forest_allocation_overflow)
                    })?;
                    if retained_nodes > max_trees {
                        return Err(EmbeddedSyntaxStop::Exceeded);
                    }
                    let batch_base = trees
                        .len()
                        .checked_add(additions.len())
                        .ok_or_else(forest_allocation_overflow)?;
                    for fragment in &embedded {
                        let (anchor, host) = if fragment.anchor == node.id() {
                            (node, index.checked_sub(1))
                        } else {
                            let mut found = None;
                            for (offset, sibling) in embedded.iter().enumerate() {
                                let mut pending = Vec::new();
                                forest_vec_reserve(&mut pending, 1, &mut admission)?;
                                pending.push(sibling.root());
                                while let Some(candidate) = pending.pop() {
                                    if candidate.id() == fragment.anchor {
                                        found = Some((
                                            candidate,
                                            Some(
                                                batch_base
                                                    .checked_add(offset)
                                                    .ok_or_else(forest_allocation_overflow)?,
                                            ),
                                        ));
                                        break;
                                    }
                                    forest_vec_reserve(
                                        &mut pending,
                                        candidate.child_count(),
                                        &mut admission,
                                    )?;
                                    crate::analyzer::tree_walk::push_children_reversed(
                                        candidate,
                                        &mut pending,
                                    );
                                }
                                forest_vec_drop(pending, &mut admission);
                                if found.is_some() {
                                    break;
                                }
                            }
                            found.expect("an embedded anchor belongs to its host or its batch")
                        };
                        forest_vec_reserve(&mut parents, 1, &mut admission)?;
                        parents.push(EmbeddedSyntaxParent {
                            host,
                            range: Span {
                                start_byte: anchor.start_byte(),
                                end_byte: anchor.end_byte(),
                            },
                            kind: anchor.kind_id(),
                        });
                    }
                    forest_vec_reserve(&mut additions, embedded.len(), &mut admission)?;
                    additions.append(&mut embedded);
                } else {
                    forest_vec_reserve(&mut pending, node.named_child_count(), &mut admission)?;
                    crate::analyzer::tree_walk::push_named_children_reversed_as(
                        node,
                        &mut pending,
                        |child| child,
                    );
                }
                forest_vec_drop(embedded, &mut admission);
            }
            forest_vec_drop(pending, &mut admission);
            forest_vec_reserve(&mut trees, additions.len(), &mut admission)?;
            trees.append(&mut additions);
            forest_vec_drop(additions, &mut admission);
            index = index
                .checked_add(1)
                .ok_or_else(forest_allocation_overflow)?;
            if index > trees.len() {
                break;
            }
        }
        let mut by_anchor: crate::hash::HashMap<usize, Vec<usize>> =
            crate::hash::HashMap::default();
        for (index, tree) in trees.iter().enumerate() {
            if !by_anchor.contains_key(&tree.anchor) && by_anchor.len() == by_anchor.capacity() {
                let old = forest_table_bytes::<(usize, Vec<usize>)>(by_anchor.capacity())?;
                let needed = by_anchor
                    .len()
                    .checked_add(1)
                    .ok_or_else(forest_allocation_overflow)?;
                let new = forest_table_bytes::<(usize, Vec<usize>)>(needed)?;
                admission.reserve(new)?;
                by_anchor
                    .try_reserve(1)
                    .map_err(|_| forest_allocation_overflow())?;
                assert!(forest_table_bytes::<(usize, Vec<usize>)>(by_anchor.capacity())? <= new);
                admission.release(old);
            }
            let indices = by_anchor.entry(tree.anchor).or_default();
            forest_vec_reserve(indices, 1, &mut admission)?;
            indices.push(index);
        }
        let root_bytes = forest_table_bytes::<(usize, usize)>(trees.len())?;
        admission.reserve(root_bytes)?;
        let mut by_root = crate::hash::HashMap::default();
        by_root
            .try_reserve(trees.len())
            .map_err(|_| forest_allocation_overflow())?;
        assert!(forest_table_bytes::<(usize, usize)>(by_root.capacity())? <= root_bytes);
        for (index, tree) in trees.iter().enumerate() {
            by_root.insert(tree.root().id(), index);
        }
        admission.finish();
        Ok(Self {
            trees,
            parents,
            by_root,
            by_anchor,
        })
    }

    /// Cross an admitted fragment boundary through its recorded host anchor.
    pub fn logical_parent<'a>(
        &'a self,
        primary: &'a tree_sitter::Tree,
        node: Node<'a>,
    ) -> Option<Node<'a>> {
        self.logical_parent_in_context(primary, node, (), |_| ())
            .map(|(_, node)| node)
    }

    /// Preserve the actual physical Tree through ordinary and recorded host hops.
    /// Recorded anchor coordinates select a node only after its host is known;
    /// they never select or infer the owning Tree.
    pub fn logical_parent_with_owner<'a>(
        &'a self,
        primary: &'a tree_sitter::Tree,
        owner: &'a tree_sitter::Tree,
        node: Node<'a>,
    ) -> Option<(&'a tree_sitter::Tree, Node<'a>)> {
        assert_eq!(
            node.into_raw().tree,
            owner.root_node().into_raw().tree,
            "logical parent input retains its physical Tree"
        );
        if let Some(index) = self.by_root.get(&node.id()) {
            assert_eq!(
                owner.root_node().into_raw().tree,
                self.trees[*index].tree.root_node().into_raw().tree,
                "admitted root uses its recorded physical Tree"
            );
        }
        self.logical_parent_in_context(primary, node, owner, |host| host)
    }

    /// Physical hosts of one embedded node, closest first, including the
    /// primary source when a recorded host chain reaches it.
    pub fn enclosing_tree_hosts<'a>(
        &'a self,
        primary: &'a tree_sitter::Tree,
        mut owner: &'a tree_sitter::Tree,
        mut node: Node<'a>,
    ) -> Vec<&'a tree_sitter::Tree> {
        let mut hosts = Vec::new();
        while let Some((host, parent)) = self.logical_parent_with_owner(primary, owner, node) {
            if !std::ptr::eq(host, owner) {
                hosts.push(host);
            }
            owner = host;
            node = parent;
        }
        hosts
    }

    fn logical_parent_in_context<'a, C>(
        &'a self,
        primary: &'a tree_sitter::Tree,
        node: Node<'a>,
        context: C,
        host_context: impl FnOnce(&'a tree_sitter::Tree) -> C,
    ) -> Option<(C, Node<'a>)> {
        let Some(index) = self.by_root.get(&node.id()) else {
            return node.parent().map(|parent| (context, parent));
        };
        let parent = &self.parents[*index];
        let host = parent.host.map_or(primary, |index| &self.trees[index].tree);
        let anchor = host
            .root_node()
            .descendant_for_byte_range(parent.range.start_byte, parent.range.end_byte)
            .expect("recorded embedded anchor remains in its host");
        assert_eq!(
            anchor.kind_id(),
            parent.kind,
            "recorded embedded anchor kind"
        );
        assert_eq!(
            anchor.byte_range(),
            parent.range.start_byte..parent.range.end_byte
        );
        Some((host_context(host), anchor))
    }

    /// The source root reached without visiting synthetic fragment wrappers.
    pub fn logical_root<'a>(
        &'a self,
        primary: &'a tree_sitter::Tree,
        mut node: Node<'a>,
    ) -> Node<'a> {
        while let Some(parent) = self.logical_parent(primary, node) {
            node = parent;
        }
        node
    }

    /// Select syntax by original source coordinates before interpreting a site.
    /// The narrowest admitted fragment owns its interior; synthetic wrappers
    /// never acquire source authority. This is independent of lookup success.
    pub fn tree_for_range<'a>(
        &'a self,
        primary: &'a tree_sitter::Tree,
        start: usize,
        end: usize,
    ) -> &'a tree_sitter::Tree {
        self.trees
            .iter()
            .filter(|tree| tree.range.start_byte <= start && end <= tree.range.end_byte)
            .min_by_key(|tree| tree.range.end_byte - tree.range.start_byte)
            .map_or(primary, |tree| &tree.tree)
    }

    /// Physical owners for admitted children of this exact parser anchor.
    pub fn trees_at_anchor(
        &self,
        anchor: usize,
    ) -> Option<impl DoubleEndedIterator<Item = &EmbeddedSyntaxTree>> {
        self.by_anchor
            .get(&anchor)
            .map(|indices| indices.iter().map(|index| &self.trees[*index]))
    }

    pub fn children(&self, anchor: usize) -> Option<impl DoubleEndedIterator<Item = Node<'_>>> {
        self.by_anchor
            .get(&anchor)
            .map(|indices| indices.iter().map(|index| self.trees[*index].root()))
    }

    /// Establish fragment provenance before any ordinary structural role asks
    /// to intern the same live node. Only one file's admitted trees are walked.
    pub fn register_occurrences(
        &self,
        collector: &mut crate::analyzer::source_facts::PrimarySourceFactCollector<'_>,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        self.try_register_occurrences(collector, cancellation)
            .is_ok()
    }

    /// As above, preserving the reason the source arena could not be filled.
    pub fn try_register_occurrences(
        &self,
        collector: &mut crate::analyzer::source_facts::PrimarySourceFactCollector<'_>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<(), super::collector::StructuralFactCollectorStop> {
        self.for_each_node(|_, node| {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(super::collector::StructuralFactCollectorStop::Cancelled);
            }
            collector
                .try_intern_embedded_node(node)
                .ok_or(super::collector::StructuralFactCollectorStop::IndexOverflow)?;
            Ok(())
        })
    }

    /// Register embedded occurrences with the source arena's admission owner.
    pub fn try_register_occurrences_with_admission(
        &self,
        collector: &mut crate::analyzer::source_facts::PrimarySourceFactCollector<'_>,
        cancellation: Option<&CancellationToken>,
        admission: &mut dyn super::admission::StructuralAdmission,
    ) -> Result<(), super::collector::StructuralFactCollectorStop> {
        self.for_each_node(|_, node| {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(super::collector::StructuralFactCollectorStop::Cancelled);
            }
            collector
                .try_intern_node_with_admission(
                    node,
                    SourceOccurrenceProvenance::Embedded,
                    admission,
                )
                .map_err(super::collector::StructuralFactCollectorStop::Memory)?
                .ok_or(super::collector::StructuralFactCollectorStop::IndexOverflow)?;
            Ok(())
        })
    }

    /// Visit admitted nodes in forest order. An anchor from a parent fragment
    /// has already been visited when its embedded children are reached.
    pub fn for_each_node<'tree, E>(
        &'tree self,
        mut visit: impl FnMut(usize, Node<'tree>) -> Result<(), E>,
    ) -> Result<(), E> {
        for tree in &self.trees {
            crate::analyzer::tree_walk::try_walk_named_children_preorder(tree.root(), |node| {
                visit(tree.anchor, node)
            })?;
        }
        Ok(())
    }

    pub fn trees(&self) -> &[EmbeddedSyntaxTree] {
        &self.trees
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingSyntax {
    pub immediate_parent_kind: String,
    pub whole_let_initializer: bool,
    pub whole_match_arm_identifier: bool,
}

/// Selects the owner of a binder from its nearest scope and successive parents.
/// The producer owns that iterative walk; the selector classifies only one
/// candidate at a time. Unknown ownership withholds the binding and leaves
/// intervals incomplete.
pub trait BindingScopeSelector {
    fn select(
        &mut self,
        binder: Node<'_>,
        candidate: BindingScopeCandidate<'_>,
    ) -> BindingScopeSelection;
}

/// The default selector: the nearest scope owns every binder.
pub struct NearestBindingScope;

impl BindingScopeSelector for NearestBindingScope {
    fn select(
        &mut self,
        _binder: Node<'_>,
        _candidate: BindingScopeCandidate<'_>,
    ) -> BindingScopeSelection {
        BindingScopeSelection::Use
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingCandidateVerdict {
    Binding,
    ValueItem,
    Open,
}

/// A deterministic engine work limit, distinct from a source identity gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingWorkLimit {
    pub bound: BindingWorkBound,
    pub limit: usize,
    pub value: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingWorkBound {
    OrPatternBytes,
    OrPatternCandidates,
}

pub type BindingAnchorAnswer = Result<Option<(usize, usize)>, BindingWorkLimit>;

/// Caller-owned per-file hooks using syntax already admitted by the caller.
pub trait StructuralFileHooks<'tree> {
    fn callee_provenance(
        &self,
        node: Node<'tree>,
        source: &str,
        charge: &mut dyn FnMut(usize) -> Result<(), super::collector::StructuralFactCollectorStop>,
        admission: Option<&mut dyn super::admission::StructuralAdmission>,
    ) -> Result<
        Option<super::callable::CalleeProvenanceFact>,
        super::collector::StructuralFactCollectorStop,
    >;
}

/// Evaluation frequency of a loop syntax node child or descendant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopChildFrequency {
    PerIteration,
    OncePerEntry,
    /// Classify this child's named children instead (at most two descents).
    Descend,
    Unknown,
}

pub trait StructuralSpec: Send + Sync + 'static {
    fn language(&self) -> Language;

    /// Whether `terminal`, one spelling of a queried name's last segment, is
    /// shaped like a name this language synthesizes: a declaration the
    /// resolvers report but no source token spells (#21856). A file that lost
    /// declarations to error recovery may have lost the owner of such a name,
    /// so a name tool treats it as possible in every malformed file of the
    /// language. Plain source names are not synthesized names.
    fn is_synthesized_name(&self, _terminal: &str) -> bool {
        false
    }

    /// The words synthesized names are built from, for a pattern query: a
    /// pattern literal that is part of one of them may match a synthesized
    /// declaration whose words the source never spells.
    fn synthesized_name_vocabulary(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether a decorator's callee is implicitly applied to its declaration.
    fn decorator_callee_is_implicit_application(&self) -> bool {
        false
    }

    /// Whether every normalized BooleanLiteral is a reserved, non-shadowable keyword.
    fn boolean_literal_is_reserved(&self) -> bool {
        false
    }

    /// Whether every normalized NullLiteral is a reserved, non-shadowable keyword.
    fn null_literal_is_reserved(&self) -> bool {
        false
    }

    /// Classify a child or descendant of a loop. Unsupported or recovered layouts
    /// must return Unknown; callers must not treat it as a negative proof.
    /// Descend requests classification of the child's named children with the
    /// same loop node; after two descents, Descend is treated as Unknown.
    fn loop_child_frequency(&self, _loop_node: Node<'_>, _child: Node<'_>) -> LoopChildFrequency {
        LoopChildFrequency::Unknown
    }

    /// Passing modes whose absence from argument role edges this adapter can
    /// prove. An adapter may declare a mode only when every argument container
    /// in its grammar emits an argument edge carrying that mode; no adapter
    /// has been audited to that standard yet, so the default declares none.
    fn recorded_argument_modes(&self) -> &'static [ArgumentMode] {
        &[]
    }

    /// Grammar-specific node-type name → normalized kind. Compiled once per
    /// extraction into an id-indexed lookup via `Language::id_for_node_kind`;
    /// a per-language test must assert every entry resolves (id != 0) so
    /// grammar bumps that rename nodes fail loudly.
    fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)];

    /// Exact kinds produced outside the kind table by refinement or embedded facts.
    fn extra_emitted_kinds(&self) -> &'static [NormalizedKind] {
        &[]
    }

    fn emitted_kinds(&self) -> Vec<NormalizedKind> {
        let mut kinds = self
            .kind_table()
            .iter()
            .map(|(_, kind)| *kind)
            .collect::<Vec<_>>();
        kinds.extend_from_slice(self.extra_emitted_kinds());
        kinds.push(NormalizedKind::SyntaxError);
        kinds.sort_unstable();
        kinds.dedup();
        kinds
    }

    fn kind_role_capabilities(&self) -> Option<&'static KindRoleCapabilityTable> {
        None
    }

    fn supports_role_from_capabilities(&self, role: Role) -> Option<bool> {
        let table = self.kind_role_capabilities()?;
        Some(
            table
                .entries()
                .iter()
                .any(|&(kind, candidate, _)| candidate == role && self.emits_kind(kind))
                || (role == Role::Operator
                    && self
                        .supported_kind_operator_values()
                        .iter()
                        .any(|&(kind, _)| self.emits_kind(kind))),
        )
    }

    fn role_coverage_certified_for(&self, kind: NormalizedKind, role: Role) -> bool {
        match self.kind_role_capabilities() {
            Some(table) => table.support(kind, role) == Some(KindRoleSupport::CheckedPerFact),
            None => self.certified_role_kinds(role).contains(&kind),
        }
    }

    fn role_coverage_certified_for_fact(
        &self,
        primary: NormalizedKind,
        secondary: Option<NormalizedKind>,
        role: Role,
    ) -> bool {
        if !role.has_coverage() {
            return false;
        }
        let mut kinds = std::iter::once(primary)
            .chain(secondary)
            .filter(|&kind| role.valid_for(kind))
            .peekable();
        kinds.peek().is_some() && kinds.all(|kind| self.role_coverage_certified_for(kind, role))
    }

    fn emits_kind(&self, kind: NormalizedKind) -> bool {
        kind == NormalizedKind::SyntaxError
            || self
                .kind_table()
                .iter()
                .any(|(_, candidate)| *candidate == kind)
            || self.extra_emitted_kinds().contains(&kind)
    }

    /// Exact emitted kinds for which every modifier value is recorded or known empty.
    fn authoritative_modifier_kinds(&self) -> &'static [NormalizedKind] {
        &[]
    }

    /// Exact emitted kinds for which every type-kind value is recorded or known empty.
    fn authoritative_type_kind_kinds(&self) -> &'static [NormalizedKind] {
        &[]
    }

    /// Byte ranges of `source` the parser may read, or `None` to parse the
    /// whole file.
    ///
    /// Only C# overrides this. Its grammar cannot represent a preprocessor
    /// directive inside a declaration, so C# hides directive lines and inactive
    /// conditional branches from the parser (issue #1803). Ranges select bytes
    /// of the original source, so every fact keeps its raw-file offset.
    fn parser_included_ranges(&self, _source: &str) -> Option<Vec<tree_sitter::Range>> {
        None
    }

    /// Conditional-compilation evidence for this file. Consumers may persist
    /// conservative coverage gaps derived from its uncertain regions.
    fn preprocess(
        &self,
        _source: &str,
    ) -> Option<std::sync::Arc<dyn crate::analyzer::prepared_syntax::SourcePreprocessor>> {
        None
    }

    /// Whether admitted extraction requires a resident source preprocessor.
    fn requires_preprocessor(&self) -> bool {
        false
    }

    /// A tree re-parsed around syntax the bundled grammar cannot represent, or
    /// `None` when `tree` stands as parsed.
    ///
    /// Only Go overrides this. Its grammar models `new` as a keyword whose
    /// argument must be a type, so Go 1.26's `new(expr)` fails to parse and
    /// recovery swallows the expression -- and sometimes the statement after it
    /// (issue #3325). Whether a file contains that shape is only visible in a
    /// tree, which is why this runs after the parse rather than before it.
    fn reparse_grammar_gap(
        &self,
        _source: &str,
        _tree: &tree_sitter::Tree,
        _cancellation: Option<&crate::cancellation::CancellationToken>,
    ) -> Option<tree_sitter::Tree> {
        None
    }

    /// Context-sensitive refinement applied after table lookup. `enclosing`
    /// is the kind of the nearest enclosing normalized node, and `context` is
    /// the per-file [`CallSiteContext`] from [`Self::call_site_context`], for
    /// refinements that depend on file-wide facts (Ruby's value-position bare
    /// calls).
    fn refine_kind(
        &self,
        _node: Node<'_>,
        kind: NormalizedKind,
        _enclosing: Option<NormalizedKind>,
        _source: &str,
        _context: &CallSiteContext,
    ) -> NormalizedKind {
        kind
    }

    /// Context-sensitive refinement with the parent index owned by the
    /// structural walk. Adapters that need ancestry can override this hook so
    /// each question is an indexed lookup rather than a tree-sitter re-descent.
    fn refine_kind_with_parents<'tree>(
        &self,
        node: Node<'tree>,
        kind: NormalizedKind,
        enclosing: Option<NormalizedKind>,
        source: &str,
        context: &CallSiteContext,
        _parents: &ParentIndex<'tree>,
    ) -> NormalizedKind {
        self.refine_kind(node, kind, enclosing, source, context)
    }

    /// Whether this normalized node should become a fact at all. Use this for
    /// grammar nodes whose normalized kind is conditional on fields, such as
    /// variable declarators that are assignments only when they have values.
    fn should_extract(&self, _node: Node<'_>, _kind: NormalizedKind) -> bool {
        true
    }

    /// An optional orthogonal normalized kind this AST node also satisfies
    /// alongside its primary kind (for example, an initialized Rust
    /// `const_item` or `static_item` whose primary kind is `Assignment` and
    /// which is also a `Declaration`). Neither kind may satisfy the other.
    fn secondary_kind(
        &self,
        _node: Node<'_>,
        _primary_kind: NormalizedKind,
    ) -> Option<NormalizedKind> {
        None
    }

    /// Source-local statement aggregation is unsupported unless the adapter
    /// supplies grammar roles and the evidence absent from normalized kinds.
    fn statement_fact_syntax(
        &self,
    ) -> Option<&dyn crate::analyzer::statement_facts::producer::StatementFactSyntax> {
        None
    }

    /// A grammar-backed construct label for semantic generator rules.
    ///
    /// The label describes source syntax only. It must not describe generated
    /// behavior. Adapters must derive it from the tree-sitter node and fields.
    fn generator_construct(
        &self,
        _node: Node<'_>,
        _kind: NormalizedKind,
        _source: &str,
    ) -> Option<&'static str> {
        None
    }

    /// Per-file variant for adapters whose construct labels need a bounded
    /// preparation result. The default preserves every existing adapter.
    fn generator_construct_with_context(
        &self,
        node: Node<'_>,
        kind: NormalizedKind,
        source: &str,
        _context: &CallSiteContext,
    ) -> Option<&'static str> {
        self.generator_construct(node, kind, source)
    }

    /// Per-file knowledge this adapter needs before it can classify any call
    /// site, gathered once from the file's own parse tree.
    ///
    /// The default is empty, which is the honest answer for a language whose
    /// call sites are decided by their own grammar node alone. C and C++
    /// override it to collect the function-like macro names of the
    /// translation unit, because whether `FOO(a, b)` has a readable argument
    /// list is a fact about the file's `#define`s, not about the call.
    fn call_site_context(&self, _root: Node<'_>, _source: &str) -> CallSiteContext {
        CallSiteContext::default()
    }

    /// Bounded variant used by structural extraction. Language adapters with
    /// a whole-file preparation pass can stop before the collector is built.
    fn call_site_context_limited(
        &self,
        root: Node<'_>,
        source: &str,
        _max_work_items: usize,
        _cancellation: Option<&crate::cancellation::CancellationToken>,
    ) -> Result<CallSiteContext, super::collector::StructuralFactCollectorStop> {
        Ok(self.call_site_context(root, source))
    }

    /// Admission-aware per-file context construction.
    fn call_site_context_limited_with_admission(
        &self,
        root: Node<'_>,
        source: &str,
        max_work_items: usize,
        cancellation: Option<&crate::cancellation::CancellationToken>,
        _admission: Option<&mut dyn super::admission::StructuralAdmission>,
    ) -> Result<CallSiteContext, super::collector::StructuralFactCollectorStop> {
        self.call_site_context_limited(root, source, max_work_items, cancellation)
    }

    /// What this adapter's grammar says about the call site at `node`, whose
    /// normalized kind satisfies [`NormalizedKind::Call`].
    ///
    /// `None` means "this language does not refine this site", which keeps the
    /// shared baseline: the call kind follows receiver presence, coverage is
    /// exact, and the site owns its own argument lists. Adapters must read
    /// grammar node types and AST fields only — a call kind that source text
    /// would have to be re-parsed to discover is left unrefined instead.
    fn call_site_facts(
        &self,
        _node: Node<'_>,
        _source: &str,
        _context: &CallSiteContext,
    ) -> Option<CallSiteFacts> {
        None
    }

    /// Blob-local callee provenance, charged against structural extraction's
    /// existing work allowance. Other adapters do not publish this fact.
    fn callee_provenance(
        &self,
        _node: Node<'_>,
        _source: &str,
        _charge: &mut dyn FnMut(usize) -> Result<(), super::collector::StructuralFactCollectorStop>,
        _admission: Option<&mut dyn super::admission::StructuralAdmission>,
    ) -> Result<
        Option<super::callable::CalleeProvenanceFact>,
        super::collector::StructuralFactCollectorStop,
    > {
        Ok(None)
    }

    /// Whether this adapter can model `role` precisely enough to evaluate a
    /// query that asks for it.
    fn supports_role(&self, role: Role) -> bool {
        !matches!(role, Role::Block)
    }

    /// Kind/role combinations whose queries this adapter answers completely.
    /// Declare a pair only when every grammar form of that kind emits the role
    /// or provably has no such role; the default supports none of the gated pairs.
    fn supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
        &[]
    }

    /// Operator values for which every matching owner is modeled completely.
    /// Declared kinds must have no subtypes: capability checks use the same
    /// owner-kind semantics as whole-pair certificates.
    fn supported_kind_operator_values(&self) -> &'static [(NormalizedKind, &'static str)] {
        &[]
    }

    /// Exact normalized owner kinds for which this adapter certifies a list role.
    /// The default certifies nothing.
    fn certified_role_kinds(&self, _role: Role) -> &'static [NormalizedKind] {
        &[]
    }

    /// Roles for which this adapter emits an edge from every construct that
    /// has the role, so that the absence of an edge is proof (see
    /// `Role::absence_needs_certification`). Declare a role only when every
    /// grammar form that can carry it is handled; the default declares none.
    fn certified_roles(&self) -> &'static [Role] {
        &[]
    }

    /// Whether this adapter can state the exact language-neutral value of
    /// every boolean-literal fact it extracts. The default is deliberately
    /// unsupported so a third-party adapter cannot silently answer an exact
    /// value query from kind alone.
    fn supports_boolean_literal_value(&self) -> bool {
        false
    }

    /// Whether this adapter publishes parenthesized-expression state for all
    /// normalized string-literal facts.
    fn supports_string_literal_parenthesized(&self) -> bool {
        false
    }

    /// Whether this adapter can decode supported string-literal source forms
    /// into their language-neutral value. Individual unsupported forms may
    /// still return `None`, which exact-value queries report as incomplete.
    fn supports_string_literal_value(&self) -> bool {
        false
    }

    /// Whether this normalized string-literal node has a known reason to lack
    /// a decoded UTF-8 value, such as a byte string or parser-reported invalid
    /// literal syntax. This per-node exception must not mask a missing decoder
    /// for an otherwise supported valid literal.
    fn string_literal_value_may_be_absent(&self, _node: Node<'_>, _source: &str) -> bool {
        false
    }

    /// Admission-aware form of the absent-value check.
    fn try_string_literal_value_may_be_absent(
        &self,
        node: Node<'_>,
        source: &str,
        _admission: Option<&mut dyn super::admission::StructuralAdmission>,
    ) -> Result<bool, crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(self.string_literal_value_may_be_absent(node, source))
    }

    /// Whether the source spelling of a normalized string-literal fact names a
    /// literal that has no string value by construction, such as a character,
    /// byte-string or C-string literal. An exact-value query then decides it as
    /// a non-match; a literal that lacks a value for any other reason (an
    /// undecodable escape, an interpolation) stays incomplete. The spelling is
    /// the text of a node the grammar already selected; implementations
    /// classify its prefix and must not parse it.
    fn string_literal_has_no_str_value(&self, _spelling: &str) -> bool {
        false
    }

    /// Exact decoded value of a node normalized as
    /// [`NormalizedKind::StringLiteral`]. The adapter must read the grammar's
    /// string-content and escape nodes rather than trimming source text.
    fn string_literal_value(&self, _node: Node<'_>, _source: &str) -> Option<String> {
        None
    }

    /// Decode a value with prospective admission for its returned backing.
    fn try_string_literal_value(
        &self,
        node: Node<'_>,
        source: &str,
        _admission: Option<&mut dyn super::admission::StructuralAdmission>,
    ) -> Result<Option<String>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(self.string_literal_value(node, source))
    }

    /// Whether a normalized string-literal expression has parenthesized
    /// expression wrappers around it.
    fn string_literal_parenthesized(&self, _node: Node<'_>) -> Option<bool> {
        None
    }

    /// Complete comparison operator spans from this grammar node. Unknown by
    /// default. This transient shape is only a negative candidate proof: it
    /// does not publish singular roles or correlated operand pairs.
    /// Each span and optional canonical name must match the corresponding
    /// Operator role, retaining raw source text for text predicates.
    /// Call `step` before inspecting each child or growing the result and once
    /// before returning a complete answer; a stopped callback must return None.
    fn comparison_operator_spans(
        &self,
        _node: Node<'_>,
        _step: &mut dyn FnMut() -> bool,
    ) -> Option<Vec<ComparisonOperator>> {
        None
    }

    /// Whether this adapter records directly paired tuple/list assignment
    /// shapes for the supported syntax it recognizes.
    fn supports_assignment_shape(&self) -> bool {
        false
    }

    /// Paired direct sequence sides of a multiple assignment, if both sides
    /// have a supported tuple/list shape.
    fn assignment_shape(&self, _node: Node<'_>) -> Option<AssignmentShape> {
        None
    }

    /// Whether this adapter publishes integer literal values and permission bits.
    fn supports_integer_literal_value(&self) -> bool {
        false
    }

    /// Canonical decimal value, when queryable, and low 32 bits for a
    /// grammar-backed integer literal.
    fn integer_literal_value(&self, _node: Node<'_>, _source: &str) -> Option<IntegerLiteralValue> {
        None
    }

    /// Admit the shared decimal decoder and optional separator-compaction
    /// buffer before an adapter constructs a canonical integer value.
    fn try_integer_literal_value(
        &self,
        node: Node<'_>,
        source: &str,
        admission: Option<&mut dyn super::admission::StructuralAdmission>,
    ) -> Result<Option<IntegerLiteralValue>, crate::execution_memory_budget::MemoryBudgetExceeded>
    {
        use super::admission::{AdmissionFrame, reserve_array, vec_bytes};
        let Some(admission) = admission.filter(|_| self.supports_integer_literal_value()) else {
            return Ok(self.integer_literal_value(node, source));
        };
        let source_bytes = node.end_byte() - node.start_byte();
        let decimal_capacity = super::facts::integer_literal_decimal_capacity(source_bytes).ok_or(
            crate::execution_memory_budget::MemoryBudgetExceeded {
                scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
                attempted_bytes: usize::MAX,
                live_bytes: 0,
                capacity_bytes: usize::MAX,
            },
        )?;
        let mut frame = AdmissionFrame::new(admission);
        reserve_array::<u8>(source_bytes, &mut frame)?;
        reserve_array::<u8>(decimal_capacity, &mut frame)?;
        reserve_array::<u8>(decimal_capacity, &mut frame)?;
        let value = self.integer_literal_value(node, source);
        if let Some(decimal) = value.as_ref().and_then(|value| value.decimal.as_ref()) {
            frame.transfer(vec_bytes::<u8>(decimal.capacity())?);
        }
        Ok(value)
    }

    /// Whether a Python dictionary entry repeats an earlier key by decoded
    /// literal value. `None` means the key syntax is outside the supported
    /// literal subset.
    fn duplicate_dictionary_key(&self, _node: Node<'_>, _source: &str) -> Option<bool> {
        None
    }

    /// Classify a duplicate key with scoped admission for temporary values.
    fn try_duplicate_dictionary_key(
        &self,
        node: Node<'_>,
        source: &str,
        _admission: Option<&mut dyn super::admission::StructuralAdmission>,
    ) -> Result<Option<bool>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(self.duplicate_dictionary_key(node, source))
    }

    /// Whether this adapter can classify duplicate keys in dictionary
    /// literals, including reporting unsupported key forms as incomplete.
    fn supports_duplicate_dictionary_keys(&self) -> bool {
        false
    }

    /// Whether this adapter records unsafe context for every call fact.
    fn supports_unsafe_context(&self) -> bool {
        false
    }

    /// Called only for call nodes while their AST is available. Syntax work
    /// shares the collector allowance used by callee provenance.
    fn unsafe_context_value(
        &self,
        _node: Node<'_>,
        _charge: &mut dyn FnMut(usize) -> Result<(), super::collector::StructuralFactCollectorStop>,
    ) -> Result<Option<bool>, super::collector::StructuralFactCollectorStop> {
        Ok(None)
    }

    /// Source-written attributes of declarations supported by this adapter.
    fn declaration_attributes(
        &self,
        _node: Node<'_>,
        _source: &str,
        _admission: Option<&mut dyn super::admission::StructuralAdmission>,
    ) -> Result<
        Option<super::facts::DeclarationAttributes>,
        crate::execution_memory_budget::MemoryBudgetExceeded,
    > {
        Ok(None)
    }

    /// Whether this adapter records AST-backed async modifiers for callable facts.
    fn supports_async_callable_value(&self) -> bool {
        false
    }

    /// Exact value of a node normalized as [`NormalizedKind::BooleanLiteral`].
    /// This default reads tree-sitter's underlying grammar symbol identity,
    /// which remains structured even when a grammar aliases both tokens to a
    /// common named `boolean_literal` node. For grammars that retain a named
    /// wrapper, it reads that wrapper's sole non-extra child. It never reads
    /// source text.
    fn boolean_literal_value(&self, node: Node<'_>) -> Option<bool> {
        if let Some(value) = super::adapter_helpers::boolean_literal_value(node.grammar_name()) {
            return Some(value);
        }
        let mut cursor = node.walk();
        let mut children = node.children(&mut cursor).filter(|child| !child.is_extra());
        let child = children.next()?;
        if children.next().is_some() {
            return None;
        }
        super::adapter_helpers::boolean_literal_value(child.grammar_name())
    }

    /// Exact async property of a normalized callable. The default leaves the
    /// property unknown; adapters must read callable modifiers from AST nodes.
    fn async_callable_value(&self, _node: Node<'_>) -> Option<bool> {
        None
    }

    /// Which occurrence roles this adapter classifies during [`Self::extract`].
    ///
    /// Deliberately has no default: the table is total, so a default would let
    /// a new adapter (or a new role) advertise support nobody implemented.
    /// Adapters that do not classify occurrences yet return
    /// [`super::occurrences::NO_OCCURRENCE_ROLE_SUPPORT`].
    fn occurrence_role_support(&self) -> &OccurrenceRoleSupport;

    /// Which parts of a file's lexical environment this adapter answers:
    /// its scope tree, the interval each binding is in effect over, the local
    /// names its imports introduce, its package clause, and what its resolver
    /// reports about the candidates it considered.
    ///
    /// Deliberately has no default, for the same reason as
    /// [`Self::occurrence_role_support`]: the table is total, so a default
    /// would let a new adapter (or a new axis) advertise support nobody
    /// implemented. Adapters that derive no environment yet return
    /// [`super::resolution::NO_LEXICAL_ENVIRONMENT_SUPPORT`].
    fn lexical_environment_support(&self) -> &LexicalEnvironmentSupport;

    /// Which parts of a file's declaration-materialization story this adapter
    /// answers: the origin and state of its declarations, its generation
    /// sites and their generated sets, its export declarations, the link from
    /// a declaration-only signature to its implementation, and which
    /// declarations are gated by a preprocessing configuration.
    ///
    /// Deliberately has no default, for the same reason as
    /// [`Self::occurrence_role_support`]: the table is total, so a default
    /// would let a new adapter (or a new axis) advertise support nobody
    /// implemented. Adapters that record no materialization provenance yet
    /// return [`super::materialization::NO_MATERIALIZATION_SUPPORT`].
    fn materialization_support(&self) -> &DeclarationMaterializationSupport;

    /// Query-time source export facts and their curated surface, read together.
    /// None means the step callback stopped the read; the inner None means
    /// the adapter has no source-export facts.
    fn source_exports(
        &self,
        _root: Node<'_>,
        _source: &str,
        _step: &mut dyn FnMut() -> bool,
    ) -> Option<(Option<SourceExportFacts>, CuratedExportSurface)> {
        Some((None, CuratedExportSurface::Absent))
    }

    /// Which parts of the reference-edge domain this adapter answers: whether
    /// forward (site-to-target) and inverse (target-to-site) edge projections
    /// exist for it, and which classification axes those edges carry.
    ///
    /// Deliberately has no default, for the same reason as
    /// [`Self::occurrence_role_support`]: the table is total, so a default
    /// would let a new adapter (or a new axis) advertise support nobody
    /// implemented. Adapters that derive no edges yet return
    /// [`super::edges::NO_REFERENCE_EDGE_SUPPORT`].
    fn reference_edge_support(&self) -> &ReferenceEdgeSupport;
    /// Which parts of the identity/route surface this adapter answers: whether
    /// it can group and decode qualified paths, resolve segment prefixes,
    /// project canonical identities, group physical occurrences, and which
    /// indirection relations it supplies route edges for.
    /// [`Self::occurrence_role_support`]: the tables are total, so a default
    /// would let a new adapter (or a new axis or relation) advertise support
    /// nobody implemented. Adapters that answer nothing yet return
    /// [`super::routes::NO_IDENTITY_ROUTE_SUPPORT`].
    fn identity_route_support(&self) -> &IdentityRouteSupport;

    /// How a fact of normalized kind `kind` participates in this language's
    /// lexical scope tree: whether it opens a scope at all, and whether the
    /// binders written directly inside it are lexical bindings or members.
    ///
    /// The default is the C-family and Python answer
    /// ([`default_scope_formation`]). An adapter overrides it when its
    /// language disagrees about what a scope is rather than bending its kind
    /// table to fit: Ruby's `while`, `for` and `rescue` do not open
    /// variable scopes (a local assigned inside one outlives it), its
    /// `module` bodies do, and a bare assignment in a `class` body is an
    /// ordinary local rather than a member.
    fn scope_formation(&self, kind: NormalizedKind) -> ScopeFormation {
        default_scope_formation(kind)
    }

    /// Whether this scope kind needs syntax to decide if a particular node opens a scope.
    fn scope_formation_needs_syntax(&self, _kind: NormalizedKind) -> bool {
        false
    }

    /// Refine a scope-forming fact using its exact syntax node.
    fn scope_node_opens_scope(&self, _node: Node<'_>, _kind: NormalizedKind) -> bool {
        true
    }

    /// Whether unqualified binding lookup stops after consulting this scope.
    fn scope_stops_binding_lookup(
        &self,
        _kind: NormalizedKind,
        _namespace: Option<Namespace>,
    ) -> bool {
        false
    }

    /// The selector that picks each binder's owner while deriving one file's
    /// lexical environment from `source`. One is made per file, so an adapter
    /// can remember scope-wide facts it needs for many binders.
    fn binding_scope_selector<'a>(
        &'a self,
        _source: &'a str,
    ) -> Box<dyn BindingScopeSelector + 'a> {
        Box::new(NearestBindingScope)
    }

    /// The declaration whose signature and body are in scope for this formal.
    fn type_parameter_owner<'tree>(&self, _name: Node<'tree>) -> Option<Node<'tree>> {
        None
    }

    /// Whether this syntax owner stops inheritance of enclosing type formals.
    /// Owners without ordinary lexical scopes (for example static fields) are
    /// barriers over their syntax range as well.
    fn type_parameter_scope_barrier(&self, _owner: Node<'_>) -> bool {
        false
    }

    /// Source-backed binders implicitly introduced by this syntax scope.
    ///
    /// These tokens need not be descendants of `scope_node`. Their binding
    /// kind and activation use [`Self::binding_activation`] with this scope's
    /// range, just like ordinary binder tokens. `None` means the syntax does
    /// not establish the implicit bindings and makes binding intervals incomplete.
    fn implicit_scope_binders<'tree>(
        &self,
        _scope_node: Node<'tree>,
    ) -> Option<Vec<ImplicitScopeBinder<'tree>>> {
        Some(Vec::new())
    }

    /// What binding `binder` introduces into the scope whose range is `scope`,
    /// and over which byte interval it is in effect.
    ///
    /// `binder` is the identifier token the adapter classified as
    /// [`OccurrenceRole::Binder`]; `scope` is the range of the declaring scope selected by
    /// [`Self::binding_scope_selection`]. Ownership and activation use the same row.
    ///
    /// `None` means the adapter cannot state an interval for this binder. The
    /// file's `BindingIntervals` axis then becomes incomplete and reaching
    /// bindings over it refuse to answer — an interval is never guessed. The
    /// default is `None` for exactly that reason: an adapter that declares the
    /// axis supported but implements nothing reports incomplete rather than
    /// wrong.
    fn binding_activation(&self, _binder: Node<'_>, _scope: Range) -> Option<BindingActivation> {
        None
    }

    /// A syntax-classified binder that intentionally introduces no value.
    /// Unlike an unknown activation, this is a complete exclusion.
    fn binding_candidate_excluded(&self, _binder: Node<'_>) -> bool {
        false
    }

    /// Resolve a syntax-only binder candidate during the file-local query.
    /// `Open` cannot be interpreted as a complete absence of a binding.
    fn binding_candidate_verdict(
        &self,
        _root: Node<'_>,
        _source: &str,
        _binder: Node<'_>,
    ) -> BindingCandidateVerdict {
        BindingCandidateVerdict::Binding
    }

    /// Request-local batch of binder verdicts, in `binders` order. Languages
    /// with scope-wide lexical selection can index each scope once; the
    /// default preserves every existing per-node adapter result.
    fn binding_candidate_verdicts(
        &self,
        root: Node<'_>,
        source: &str,
        binders: &[Node<'_>],
    ) -> Vec<BindingCandidateVerdict> {
        binders
            .iter()
            .map(|binder| self.binding_candidate_verdict(root, source, *binder))
            .collect()
    }

    /// Source-byte anchor shared by all occurrences of one logical binder.
    /// `None` means syntax cannot prove the identity; callers must keep the
    /// binding environment incomplete rather than infer absence of use.
    fn logical_binding_anchor(&self, binder: Node<'_>, _source: &str) -> Option<(usize, usize)> {
        Some((binder.start_byte(), binder.end_byte()))
    }

    /// Request-local batch of source anchors, in `binders` order. Adapters
    /// with shared pattern identity may override this to walk each pattern
    /// once; the default preserves existing language behavior.
    fn logical_binding_anchors(
        &self,
        binders: &[Node<'_>],
        source: &str,
    ) -> Vec<Option<(usize, usize)>> {
        binders
            .iter()
            .map(|binder| self.logical_binding_anchor(*binder, source))
            .collect()
    }

    /// Anchors with deterministic engine limits preserved as typed evidence.
    fn logical_binding_anchor_checked(
        &self,
        binder: Node<'_>,
        source: &str,
    ) -> BindingAnchorAnswer {
        Ok(self.logical_binding_anchor(binder, source))
    }

    fn logical_binding_anchors_checked(
        &self,
        binders: &[Node<'_>],
        source: &str,
    ) -> Vec<BindingAnchorAnswer> {
        self.logical_binding_anchors(binders, source)
            .into_iter()
            .map(Ok)
            .collect()
    }

    /// Syntax that belongs to the binder, independent of name resolution.
    fn binding_syntax(&self, _binder: Node<'_>) -> Option<BindingSyntax> {
        None
    }

    /// What lexical binding, if any, a declaration-name token introduces.
    ///
    /// Most declaration names are not pure binders: their occurrence role
    /// remains [`OccurrenceRole::DeclarationName`]. Some languages also have
    /// declaration heads, such as named function declarations, that introduce
    /// a lexical name while retaining that declaration role. Those adapters
    /// state the environment fact here without emitting a second occurrence
    /// row with [`OccurrenceRole::Binder`].
    fn declaration_binding_activation(
        &self,
        _declaration_name: Node<'_>,
        _scope: Range,
    ) -> Option<BindingActivation> {
        None
    }

    /// The interval the local name of the import declaration spanning
    /// `declaration` is in effect over, inside the scope whose range is
    /// `scope` and whose normalized kind is `scope_kind` (`None` for the
    /// synthesized whole-file scope).
    ///
    /// This is the import-binder counterpart of [`Self::binding_activation`]:
    /// the derivation layer knows which scope an import is written in, and the
    /// adapter states when the name it introduces starts being in effect. The
    /// default is scope-wide, which every language whose imports either hoist
    /// or are required at the top of their scope keeps by not overriding it.
    /// Scala overrides it because a block-local `import` is in effect from the
    /// import statement onward (#2925).
    ///
    /// There is no `None` here, unlike [`Self::binding_activation`]: the
    /// import row exists either way, and the scope it is written in is always
    /// an interval the layer can state, so an adapter that says nothing is
    /// stating the scope-wide answer rather than failing to answer.
    fn import_binder_activation(
        &self,
        _declaration: Range,
        scope: Range,
        _scope_kind: Option<NormalizedKind>,
    ) -> ImportActivation {
        ImportActivation::scope_wide(scope)
    }

    /// Whether these roles encode an unresolved classification for one token.
    fn withholds_ambiguous_occurrence_roles(&self, _roles: &[OccurrenceRole]) -> bool {
        false
    }

    /// The namespace an occurrence of `role` resolves in, where `declares` is
    /// the normalized kind of the fact this token names -- the enclosing fact
    /// whose own name span is exactly this token, and `None` when the token
    /// names no fact.
    ///
    /// `None` means the adapter cannot say; the occurrence row is dropped and
    /// the file's occurrence result becomes incomplete for that role, so no
    /// consumer ever reads a guessed namespace.
    fn occurrence_namespace(
        &self,
        role: OccurrenceRole,
        declares: Option<NormalizedKind>,
    ) -> Option<Namespace> {
        default_occurrence_namespace(role, declares)
    }

    /// The indirection relation an import/export token participates in:
    /// `Import` for a plain import, `Export` for an export of a local
    /// declaration, `ReExport` for an export whose subject comes from
    /// elsewhere (`pub use`, `export ... from`, a name on Python's `__all__`).
    /// Read from the token's enclosing statement through AST fields, plus the
    /// file's `surface` from [`Self::source_exports`].
    ///
    /// `None` means the adapter cannot classify this token; the derivation
    /// layer then treats an import-target token as a plain `Import` — which is
    /// what the occurrence role already states — and reports the file's
    /// import, export and re-export rows as incomplete, so absence of a
    /// re-export row proves nothing.
    fn indirection_relation(
        &self,
        _token: Node<'_>,
        _source: &str,
        _surface: &CuratedExportSurface,
    ) -> Option<RouteHopKind> {
        None
    }

    /// The contextual role the declaration at `node` carries: whether importing
    /// it can consume it without the importing file spelling the imported name.
    ///
    /// `node` is a declaration node, located from an analyzer declaration range
    /// rather than from source text. The answer is a positive syntax fact, so
    /// `None` means this adapter does not establish a role for this node kind
    /// and a consumer must treat the declaration as unreviewed. The default is
    /// `None`, which is the honest answer for a language whose imports cannot be
    /// consumed without spelling the imported name at all -- absence of the
    /// spelling already decides those.
    fn declaration_ambient_use(&self, _node: Node<'_>) -> Option<AmbientUseRole> {
        None
    }

    /// The root node of the qualified-path chain `token` participates in: the
    /// outermost chain node (a `scoped_identifier`, `dotted_name`,
    /// `nested_identifier`, or language equivalent) whose ordered segments
    /// include this token. `None` when the token is not part of a qualified
    /// path — including when it is a bare single identifier, which is not a
    /// path.
    ///
    /// Must not cross a branching construct: for a Rust
    /// `use a::{B, C}` the shared prefix chain is one path and each list item
    /// stands alone, because a path is a linear sequence of segments.
    fn qualified_path_root<'tree>(&self, _token: Node<'tree>) -> Option<Node<'tree>> {
        None
    }

    /// Every segment token of the qualified-path chain rooted at `root`, in
    /// source order, read from the grammar's own chain structure (AST fields,
    /// never text splitting). Includes segment tokens that are not facts
    /// (Rust's `crate`/`self`/`super` path keywords), so ordinals state the
    /// real position of each segment within the path.
    ///
    /// The default is empty, which the derivation layer treats as "this
    /// adapter cannot enumerate the chain" — the path is skipped and the
    /// file's path axis reports incomplete, never a partial ordering.
    fn path_segment_tokens<'tree>(&self, _root: Node<'tree>) -> Vec<Node<'tree>> {
        Vec::new()
    }

    /// The number of generic (type) arguments the source spells at `token`'s
    /// segment position, read from the grammar's argument-list field. `None`
    /// means no generic arguments are spelled there — which is a statement
    /// about the source text, not about the declaration's own arity.
    fn segment_generic_arity(&self, _token: Node<'_>) -> Option<u32> {
        None
    }

    /// The spelling `raw` denotes once the grammar's identifier escaping is
    /// removed (Rust's `r#type` is the identifier `type`).
    ///
    /// `Some` only when decoding changes the spelling, so a consumer can treat
    /// the presence of a decoded spelling as "this token was escaped".
    fn decode_spelling(&self, _raw: &str) -> Option<String> {
        None
    }

    /// Parse source-backed facts hidden inside an otherwise opaque node.
    ///
    /// The returned facts are in pre-order; a fact with no `parent` becomes a
    /// direct normalized child of `node`, and other facts become children of
    /// their earlier local parent. Every span must be contained by its parent
    /// and by `node`. Adapters must use a structured parser and must return no
    /// fact when an exact source range is unavailable.
    /// Parse expression trees hidden below an opaque grammar node. Returned
    /// roots use exact source coordinates and replace that anchor's children.
    fn embedded_syntax_kinds(&self) -> &'static [&'static str] {
        &[]
    }

    fn embedded_syntax(
        &self,
        _node: Node<'_>,
        _source: &str,
        _admission: &mut dyn EmbeddedSyntaxAdmission,
    ) -> Result<Vec<EmbeddedSyntaxTree>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(Vec::new())
    }

    fn embedded_leaf_facts(
        &self,
        _node: Node<'_>,
        _kind: NormalizedKind,
        _source: &str,
        _cancellation: Option<&CancellationToken>,
        _sink: &mut EmbeddedLeafSink<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(())
    }

    /// Whether this adapter can produce facts satisfying `kind`.
    fn supports_kind(&self, kind: NormalizedKind) -> bool {
        supports_kind_from_table(kind, &[NormalizedKind::SyntaxError], self.kind_table())
    }

    /// Attach the fact's name and role edges by reading AST fields of `node`.
    fn extract(&self, node: Node<'_>, kind: NormalizedKind, sink: &mut RoleSink<'_>);
}

/// Admission-aware buffer of source-backed embedded leaf facts.
pub struct EmbeddedLeafSink<'a> {
    facts: Vec<EmbeddedLeafFact>,
    admission: Option<&'a mut dyn super::admission::StructuralAdmission>,
    construct_bytes: usize,
}

impl<'a> EmbeddedLeafSink<'a> {
    pub fn new(admission: Option<&'a mut dyn super::admission::StructuralAdmission>) -> Self {
        Self {
            facts: Vec::new(),
            admission,
            construct_bytes: 0,
        }
    }

    pub fn push(
        &mut self,
        fact: EmbeddedLeafFact,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        if let Some(admission) = &mut self.admission {
            super::admission::try_push(&mut self.facts, fact, *admission)
        } else {
            self.facts.push(fact);
            Ok(())
        }
    }

    pub fn extend(
        &mut self,
        facts: impl IntoIterator<Item = EmbeddedLeafFact>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        for fact in facts {
            self.push(fact)?;
        }
        Ok(())
    }

    /// Hold a temporary producer allocation while facts are streamed into this sink.
    pub fn temporary(
        &mut self,
        bytes: usize,
    ) -> Result<EmbeddedLeafTemporary<'_, 'a>, crate::execution_memory_budget::MemoryBudgetExceeded>
    {
        if let Some(admission) = &mut self.admission {
            admission.reserve(bytes)?;
        }
        Ok(EmbeddedLeafTemporary { sink: self, bytes })
    }

    pub fn finish(self) -> Vec<EmbeddedLeafFact> {
        let (facts, bytes) = self.finish_with_charges();
        assert_eq!(bytes, 0, "charged constructs require finish_with_charges");
        facts
    }

    pub fn finish_with_charges(mut self) -> (Vec<EmbeddedLeafFact>, usize) {
        (
            std::mem::take(&mut self.facts),
            std::mem::take(&mut self.construct_bytes),
        )
    }
}

impl Drop for EmbeddedLeafSink<'_> {
    fn drop(&mut self) {
        if let Some(admission) = &mut self.admission {
            let bytes = super::admission::vec_bytes::<EmbeddedLeafFact>(self.facts.capacity())
                .expect("allocated leaf vector has representable size");
            admission.release(bytes);
            admission.release(self.construct_bytes);
        }
    }
}

/// Releases a producer's temporary charge after its backing allocation dies.
pub struct EmbeddedLeafTemporary<'a, 'sink> {
    sink: &'a mut EmbeddedLeafSink<'sink>,
    bytes: usize,
}

impl EmbeddedLeafTemporary<'_, '_> {
    /// Transfer a construct already charged to this guard into the sink.
    pub fn push_with_construct_charge(
        &mut self,
        fact: EmbeddedLeafFact,
        bytes: usize,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        assert!(
            bytes <= self.bytes,
            "construct charge must belong to the guard"
        );
        let total = self
            .sink
            .construct_bytes
            .checked_add(bytes)
            .expect("admitted charge fits");
        self.sink.push(fact)?;
        self.bytes -= bytes;
        self.sink.construct_bytes = total;
        Ok(())
    }
}

impl<'sink> std::ops::Deref for EmbeddedLeafTemporary<'_, 'sink> {
    type Target = EmbeddedLeafSink<'sink>;

    fn deref(&self) -> &Self::Target {
        self.sink
    }
}

impl std::ops::DerefMut for EmbeddedLeafTemporary<'_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.sink
    }
}

impl super::admission::StructuralAdmission for EmbeddedLeafTemporary<'_, '_> {
    fn reserve(
        &mut self,
        bytes: usize,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let live = self.bytes.checked_add(bytes).ok_or(
            crate::execution_memory_budget::MemoryBudgetExceeded {
                scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
                attempted_bytes: bytes,
                live_bytes: self.bytes,
                capacity_bytes: usize::MAX,
            },
        )?;
        if let Some(admission) = &mut self.sink.admission {
            admission.reserve(bytes)?;
        }
        self.bytes = live;
        Ok(())
    }

    fn release(&mut self, bytes: usize) {
        assert!(bytes <= self.bytes, "cannot release unreserved bytes");
        if let Some(admission) = &mut self.sink.admission {
            admission.release(bytes);
        }
        self.bytes -= bytes;
    }
}

impl Drop for EmbeddedLeafTemporary<'_, '_> {
    fn drop(&mut self) {
        if let Some(admission) = &mut self.sink.admission {
            admission.release(self.bytes);
        }
    }
}

#[cfg(test)]
mod embedded_leaf_admission_tests {
    use super::*;
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};

    #[derive(Default)]
    struct Owner {
        live: usize,
        limit: usize,
    }

    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.limit,
                });
            }
            self.live += bytes;
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }

    #[test]
    fn temporary_scratch_releases_after_refusal() {
        let mut owner = Owner { live: 0, limit: 64 };
        {
            let mut sink = EmbeddedLeafSink::new(Some(&mut owner));
            let mut scratch = sink.temporary(8).unwrap();
            {
                let mut frame = AdmissionFrame::new(&mut scratch);
                frame.reserve(56).unwrap();
                assert!(frame.reserve(1).is_err());
            }
            scratch.reserve(56).unwrap();
        }
        assert_eq!(owner.live, 0);
    }

    #[test]
    fn sink_refusal_releases_transferred_constructs_and_backing() {
        let mut owner = Owner {
            live: 0,
            limit: 4096,
        };
        {
            let mut sink = EmbeddedLeafSink::new(Some(&mut owner));
            let mut scratch = sink.temporary(0).unwrap();
            let bytes = crate::allocation_size::conservative_heap_bytes(1);
            scratch.reserve(bytes).unwrap();
            let fact = EmbeddedLeafFact {
                kind: NormalizedKind::RegexPattern,
                range: Range {
                    start_byte: 0,
                    end_byte: 1,
                    start_line: 1,
                    end_line: 1,
                },
                parent: None,
                construct: Some("x".to_owned()),
                occurrence_role: None,
            };
            scratch.push_with_construct_charge(fact, bytes).unwrap();
            assert!(scratch.reserve(4096).is_err());
        }
        assert_eq!(owner.live, 0);
    }
}

/// Kind-table lookup compiled against a concrete grammar: node kind id →
/// normalized kind, O(1) per node during extraction walks.
pub struct CompiledKinds {
    by_id: Vec<Option<NormalizedKind>>,
}

impl CompiledKinds {
    pub fn compile(grammar: &TsLanguage, table: &[(&'static str, NormalizedKind)]) -> Self {
        let mut by_id = vec![None; grammar.node_kind_count() + 1];
        for (name, kind) in table {
            let id = grammar.id_for_node_kind(name, true);
            if id != 0 {
                by_id[id as usize] = Some(*kind);
            }
        }
        Self { by_id }
    }

    pub fn kind_of(&self, node: &Node<'_>) -> Option<NormalizedKind> {
        self.by_id.get(node.kind_id() as usize).copied().flatten()
    }
}

/// A role edge captured before the coordinated structural walk has seen every
/// normalized node. The collector resolves `target_node` against the complete
/// AST-node key map when extraction finishes.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct PendingRoleTarget {
    pub canonical_operator: Option<&'static str>,
    pub role: Role,
    pub mode: ArgumentMode,
    pub keyword: Option<SourceOccurrenceId>,
    pub target: PendingRoleTargetKind,
    pub occurrence: SourceOccurrenceId,
    pub name: Option<SourceOccurrenceId>,
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub enum PendingRoleTargetKind {
    Node(usize),
    Span(Span),
}

/// An occurrence-role classification captured before the collector has built
/// the complete AST-node key map.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct PendingOccurrenceRole {
    pub target_node: usize,
    pub role: OccurrenceRole,
}

/// Disposition of a non-skipped direct named collection child.
pub enum CollectionElement<'tree> {
    Include(Node<'tree>),
    IncludeWithGap(Node<'tree>, RoleCoverageGap),
}

/// Whether an owner is refused before its edges or certified after the walk.
pub enum CollectionCoverage {
    Before(RoleCoverage),
    After(RoleCoverage),
}

/// Collects the name and role edges for one fact during extraction. Target
/// nodes remain exact tree-sitter node keys until the structural collector has
/// seen every event in the language-owned walk.
pub struct RoleSink<'a> {
    source: &'a str,
    parents: &'a crate::analyzer::tree_walk::ParentIndex<'a>,
    call_site_context: Option<&'a CallSiteContext>,
    source_facts: &'a mut dyn SourceOccurrenceSink,
    name: Option<SourceOccurrenceId>,
    extra_names: Vec<SourceOccurrenceId>,
    roles: Vec<PendingRoleTarget>,
    occurrence_roles: Vec<PendingOccurrenceRole>,
    coverage: Vec<(Role, RoleCoverage, Option<Span>)>,
    max_roles: usize,
    cancellation: Option<&'a CancellationToken>,
    stop: Option<RoleSinkStop>,
    admission: Option<&'a mut dyn super::admission::StructuralAdmission>,
}

/// The adapter's explicit treatment of one direct child of a covered list.
pub enum CoveredChildDisposition<'tree> {
    Include(Node<'tree>),
    /// Classify the direct named children of an intermediate syntax node.
    Flatten(
        Node<'tree>,
        fn(Node<'tree>) -> CoveredChildDisposition<'tree>,
    ),
    Exclude(&'static str),
    Gap(RoleCoverageGap),
}

pub type RoleSinkParts = (
    Option<SourceOccurrenceId>,
    Vec<SourceOccurrenceId>,
    Vec<PendingRoleTarget>,
    Vec<PendingOccurrenceRole>,
    Vec<(Role, RoleCoverage, Option<Span>)>,
    Option<RoleSinkStop>,
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleSinkStop {
    Exceeded,
    Cancelled,
    IndexOverflow,
    Memory(crate::execution_memory_budget::MemoryBudgetExceeded),
}

fn push_role_value<T>(
    admission: &mut Option<&mut dyn super::admission::StructuralAdmission>,
    stop: &mut Option<RoleSinkStop>,
    values: &mut Vec<T>,
    value: T,
) -> bool {
    if stop.is_some() {
        return false;
    }
    if let Some(admission) = admission {
        if let Err(error) = super::admission::try_push(values, value, *admission) {
            *stop = Some(RoleSinkStop::Memory(error));
            return false;
        }
    } else {
        values.push(value);
    }
    true
}

impl<'a> RoleSink<'a> {
    fn checked_node(&mut self, node: Node<'_>) -> Option<SourceOccurrenceId> {
        if self.stop.is_some() {
            return None;
        }
        let result = if let Some(admission) = &mut self.admission {
            match self.source_facts.try_intern_node_admitted(node, *admission) {
                Ok(result) => result,
                Err(error) => {
                    self.stop.get_or_insert(RoleSinkStop::Memory(error));
                    return None;
                }
            }
        } else {
            self.source_facts.try_intern_node(node)
        };
        if result.is_none() {
            self.stop.get_or_insert(RoleSinkStop::IndexOverflow);
        }
        result
    }

    fn checked_span(&mut self, span: Span) -> Option<SourceOccurrenceId> {
        if self.stop.is_some() {
            return None;
        }
        let result = if let Some(admission) = &mut self.admission {
            match self.source_facts.try_intern_subspan_bytes_admitted(
                span.start_byte,
                span.end_byte,
                SourceOccurrenceProvenance::ExplicitSubspan,
                *admission,
            ) {
                Ok(result) => result,
                Err(error) => {
                    self.stop.get_or_insert(RoleSinkStop::Memory(error));
                    return None;
                }
            }
        } else {
            self.source_facts.try_intern_subspan_bytes(
                span.start_byte,
                span.end_byte,
                SourceOccurrenceProvenance::ExplicitSubspan,
            )
        };
        if result.is_none() {
            self.stop.get_or_insert(RoleSinkStop::IndexOverflow);
        }
        result
    }

    /// Walk direct named children in source order, including extras: skipping
    /// extras is a language rule supplied by `skip`. A stopped sink aborts
    /// the entire file collection, so no partial owner outcome is published.
    pub fn collection_elements<'tree>(
        &mut self,
        owner: Node<'tree>,
        policy: CollectionCoverage,
        mut skip: impl FnMut(Node<'tree>) -> bool,
        mut classify: impl FnMut(Node<'tree>, &str) -> CollectionElement<'tree>,
        name_of: impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    ) {
        let mut coverage = match policy {
            CollectionCoverage::Before(coverage) => {
                self.record_role_coverage(Role::Element, coverage, None);
                None
            }
            CollectionCoverage::After(mut coverage) => {
                if owner.has_error() {
                    coverage.add_gap(RoleCoverageGap::Recovery);
                }
                Some(coverage)
            }
        };
        let mut cursor = owner.walk();
        for child in owner.named_children(&mut cursor) {
            if skip(child) {
                continue;
            }
            if !self.should_continue() {
                return;
            }
            let (target, gap) = match classify(child, self.source()) {
                CollectionElement::Include(target) => (target, None),
                CollectionElement::IncludeWithGap(target, gap) => (target, Some(gap)),
            };
            if let (Some(coverage), Some(gap)) = (&mut coverage, gap) {
                coverage.add_gap(gap);
            }
            super::adapter_helpers::attach_role_with_derived_name(
                self,
                Role::Element,
                target,
                &name_of,
            );
        }
        if let Some(coverage) = coverage {
            self.record_role_coverage(Role::Element, coverage, Some(owner));
        }
    }

    /// Record the outcome of a list whose edges are emitted by the adapter's
    /// budget-checked walk. A stopped sink aborts collection instead of
    /// publishing a partial coverage outcome.
    pub fn record_role_coverage(
        &mut self,
        role: Role,
        coverage: RoleCoverage,
        container: Option<Node<'_>>,
    ) {
        debug_assert!(role.has_coverage());
        push_role_value(
            &mut self.admission,
            &mut self.stop,
            &mut self.coverage,
            (
                role,
                coverage,
                container.map(|node| Span {
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                }),
            ),
        );
    }

    /// Visit each direct named, non-extra child of a certified written list.
    /// `container` is an error when the list has no syntactic container; the
    /// adapter supplies the precise refusal gap in that case.
    pub fn covered_list<'tree>(
        &mut self,
        role: Role,
        container: Result<Node<'tree>, RoleCoverageGaps>,
        owner_gaps: &[RoleCoverageGap],
        mut disposition: impl FnMut(Node<'tree>) -> CoveredChildDisposition<'tree>,
    ) -> RoleCoverage {
        debug_assert!(role.has_coverage());
        let mut coverage = RoleCoverage::Complete;
        for &gap in owner_gaps {
            coverage.add_gap(gap);
        }
        let container = match container {
            Ok(container) => container,
            Err(gaps) => {
                for gap in gaps.iter() {
                    coverage.add_gap(gap);
                }
                push_role_value(
                    &mut self.admission,
                    &mut self.stop,
                    &mut self.coverage,
                    (role, coverage, None),
                );
                return coverage;
            }
        };
        let mut cursor = container.walk();
        for child in container
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra())
        {
            if self.stop.is_some() {
                break;
            }
            if child.is_error() || child.is_missing() {
                coverage.add_gap(RoleCoverageGap::Recovery);
                continue;
            }
            match disposition(child) {
                CoveredChildDisposition::Include(target) => self.role(role, target),
                CoveredChildDisposition::Flatten(root, classify) => {
                    let mut stack = Vec::new();
                    for index in (0..root.named_child_count()).rev() {
                        let child = root
                            .named_child(index)
                            .expect("named child index in bounds");
                        if !push_role_value(
                            &mut self.admission,
                            &mut self.stop,
                            &mut stack,
                            (child, classify),
                        ) {
                            break;
                        }
                    }
                    while let Some((node, classify)) = stack.pop() {
                        if self.stop.is_some() {
                            break;
                        }
                        match classify(node) {
                            CoveredChildDisposition::Include(target) => self.role(role, target),
                            CoveredChildDisposition::Flatten(root, classify) => {
                                for index in (0..root.named_child_count()).rev() {
                                    let child = root
                                        .named_child(index)
                                        .expect("named child index in bounds");
                                    if !push_role_value(
                                        &mut self.admission,
                                        &mut self.stop,
                                        &mut stack,
                                        (child, classify),
                                    ) {
                                        break;
                                    }
                                }
                            }
                            CoveredChildDisposition::Exclude(rule) => {
                                debug_assert!(!rule.is_empty())
                            }
                            CoveredChildDisposition::Gap(gap) => coverage.add_gap(gap),
                        }
                    }
                    let bytes = crate::allocation_size::conservative_heap_bytes(
                        stack.capacity().saturating_mul(std::mem::size_of::<(
                            Node<'tree>,
                            fn(Node<'tree>) -> CoveredChildDisposition<'tree>,
                        )>()),
                    );
                    drop(stack);
                    if let Some(admission) = &mut self.admission {
                        admission.release(bytes);
                    }
                }
                CoveredChildDisposition::Exclude(rule) => debug_assert!(!rule.is_empty()),
                CoveredChildDisposition::Gap(gap) => coverage.add_gap(gap),
            }
        }
        push_role_value(
            &mut self.admission,
            &mut self.stop,
            &mut self.coverage,
            (
                role,
                coverage,
                Some(Span {
                    start_byte: container.start_byte(),
                    end_byte: container.end_byte(),
                }),
            ),
        );
        coverage
    }
    pub fn new(
        source: &'a str,
        source_facts: &'a mut dyn SourceOccurrenceSink,
        max_roles: usize,
        cancellation: Option<&'a CancellationToken>,
        parents: &'a ParentIndex<'a>,
    ) -> Self {
        Self {
            source,
            source_facts,
            name: None,
            extra_names: Vec::new(),
            roles: Vec::new(),
            occurrence_roles: Vec::new(),
            coverage: Vec::new(),
            max_roles,
            cancellation,
            stop: None,
            admission: None,
            parents,
            call_site_context: None,
        }
    }

    pub fn with_admission(
        mut self,
        admission: &'a mut dyn super::admission::StructuralAdmission,
    ) -> Self {
        self.admission = Some(admission);
        self
    }

    pub fn with_call_site_context(mut self, context: &'a CallSiteContext) -> Self {
        self.call_site_context = Some(context);
        self
    }

    pub fn binding_candidate_verdict_at(
        &self,
        syntax_id: usize,
    ) -> Option<BindingCandidateVerdict> {
        self.call_site_context
            .and_then(|context| context.binding_candidate_verdict_at(syntax_id))
    }

    /// Push onto a short-lived adapter traversal stack, admitting its growth.
    pub fn push_scratch<T>(&mut self, stack: &mut Vec<T>, value: T) -> bool {
        push_role_value(&mut self.admission, &mut self.stop, stack, value)
    }

    /// Drop a stack created with `push_scratch` and release its backing charge.
    pub fn drop_scratch<T>(&mut self, stack: Vec<T>) {
        let bytes = super::admission::vec_bytes::<T>(stack.capacity())
            .expect("admitted scratch vector capacity");
        drop(stack);
        if let Some(admission) = &mut self.admission {
            admission.release(bytes);
        }
    }

    /// Source snapshot for adapters whose selected AST node contains an
    /// opaque token tree that needs a grammar-backed secondary parse.
    pub fn source(&self) -> &'a str {
        self.source
    }

    /// The AST parent of `node`, answered from the walk's index.
    ///
    /// Identical to [`Node::parent`] -- the index is built from the same
    /// visible-child relation -- but constant time rather than a re-descent
    /// from the root.
    pub fn parent(&self, node: Node<'a>) -> Option<Node<'a>> {
        self.parents.parent(node)
    }

    /// The walk's parent index, for spec helpers that climb ancestors
    /// themselves rather than asking one question.
    pub fn parents(&self) -> &'a ParentIndex<'a> {
        self.parents
    }

    /// Classify one identifier-bearing node's occurrence role.
    ///
    /// `target` must itself be a fact — an occurrence is addressed by the
    /// `(content identity, fact id)` pair every later layer joins on, so a
    /// classification for a node the kind table does not admit has nowhere to
    /// live. Adapters extend their kind table rather than emitting here.
    pub fn occurrence_role(&mut self, target: Node<'_>, role: OccurrenceRole) {
        if self.checked_node(target).is_none() {
            return;
        }
        push_role_value(
            &mut self.admission,
            &mut self.stop,
            &mut self.occurrence_roles,
            PendingOccurrenceRole {
                target_node: target.id(),
                role,
            },
        );
    }

    pub fn into_parts(self) -> RoleSinkParts {
        (
            self.name,
            self.extra_names,
            self.roles,
            self.occurrence_roles,
            self.coverage,
            self.stop,
        )
    }

    /// Poll cancellation and the role-edge admission cap before adapters
    /// inspect or append the next variable-length role.
    pub fn should_continue(&mut self) -> bool {
        if self.stop.is_some() {
            return false;
        }
        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.stop = Some(RoleSinkStop::Cancelled);
            return false;
        }
        if self.roles.len() >= self.max_roles {
            self.stop = Some(RoleSinkStop::Exceeded);
            return false;
        }
        true
    }

    /// Stop extraction as exceeded when an adapter's own bounded walk runs past
    /// its limit, so the file fails closed rather than silently losing a role.
    pub fn stop_exceeded(&mut self) {
        self.stop.get_or_insert(RoleSinkStop::Exceeded);
    }

    /// Set the fact's own name from the given node's span.
    pub fn set_name(&mut self, name_node: Node<'_>) {
        let Some(name) = self.checked_node(name_node) else {
            return;
        };
        self.name = Some(name);
        self.extra_names.clear();
    }

    /// Record a bound name on a binding fact in source order. The first call
    /// sets the primary `name`; subsequent distinct occurrences append to
    /// `extra_names` (so single-name bindings keep `extra_names` empty).
    pub fn add_name(&mut self, name_node: Node<'_>) {
        let Some(occ) = self.checked_node(name_node) else {
            return;
        };
        match self.name {
            None => self.name = Some(occ),
            Some(existing) if existing == occ => {}
            Some(_) => {
                if !self.extra_names.contains(&occ) {
                    push_role_value(
                        &mut self.admission,
                        &mut self.stop,
                        &mut self.extra_names,
                        occ,
                    );
                }
            }
        }
    }

    /// Collect loop frequency roles while admitting only the bounded-depth walk stack.
    pub(super) fn loop_roles(&mut self, spec: &dyn StructuralSpec, root: Node<'_>) {
        let mut pending = Vec::new();
        let mut cursor = root.walk();
        if cursor.goto_first_child() {
            push_role_value(
                &mut self.admission,
                &mut self.stop,
                &mut pending,
                (cursor, true, 0usize),
            );
        }
        while let Some((cursor, valid, depth)) = pending.last_mut() {
            if self.stop.is_some() {
                break;
            }
            if self
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                self.stop = Some(RoleSinkStop::Cancelled);
                break;
            }
            if !*valid {
                pending.pop();
                continue;
            }
            let child = cursor.node();
            *valid = cursor.goto_next_sibling();
            let child_depth = *depth;
            if !child.is_named() {
                continue;
            }
            match spec.loop_child_frequency(root, child) {
                LoopChildFrequency::PerIteration => self.role(Role::LoopPerIteration, child),
                LoopChildFrequency::OncePerEntry => self.role(Role::LoopOncePerEntry, child),
                LoopChildFrequency::Descend if child_depth < 2 => {
                    let mut child_cursor = child.walk();
                    if child_cursor.goto_first_child() {
                        push_role_value(
                            &mut self.admission,
                            &mut self.stop,
                            &mut pending,
                            (child_cursor, true, child_depth + 1),
                        );
                    }
                }
                LoopChildFrequency::Unknown | LoopChildFrequency::Descend => {}
            }
        }
        let bytes =
            crate::allocation_size::conservative_heap_bytes(pending.capacity().saturating_mul(
                std::mem::size_of::<(tree_sitter::TreeCursor<'_>, bool, usize)>(),
            ));
        drop(pending);
        if let Some(admission) = &mut self.admission {
            admission.release(bytes);
        }
    }

    /// Attach a role edge without a derived name.
    pub fn role(&mut self, role: Role, target: Node<'_>) {
        let _ = self.push(role, ArgumentMode::Plain, None, target, None);
    }

    /// Attach a role edge whose name is the span of `name_node`.
    pub fn role_named(&mut self, role: Role, target: Node<'_>, name_node: Node<'_>) {
        let _ = self.push(role, ArgumentMode::Plain, None, target, Some(name_node));
    }

    /// Attach a selected operator node with a grammar-proven spelling.
    pub fn canonical_operator_node(&mut self, node: Node<'_>, spelling: &'static str) {
        if self.push(Role::Operator, ArgumentMode::Plain, None, node, Some(node)) {
            let target = self.roles.last_mut().expect("operator edge was pushed");
            assert_eq!(target.role, Role::Operator);
            target.canonical_operator = Some(spelling);
        }
    }

    /// Attach an operator with a grammar-proven canonical spelling and exact span.
    pub fn canonical_operator(&mut self, span: Span, spelling: &'static str) {
        if !self.should_continue() {
            return;
        }
        let Some(occurrence) = self.checked_span(span) else {
            return;
        };
        push_role_value(
            &mut self.admission,
            &mut self.stop,
            &mut self.roles,
            PendingRoleTarget {
                canonical_operator: Some(spelling),
                role: Role::Operator,
                mode: ArgumentMode::Plain,
                keyword: None,
                target: PendingRoleTargetKind::Span(span),
                occurrence,
                name: Some(occurrence),
            },
        );
    }

    /// Attach the terminal name of a path and, when it spans multiple nodes,
    /// the full path span as a second name edge.
    pub fn role_named_between_nodes(
        &mut self,
        role: Role,
        target: Node<'_>,
        first: Node<'_>,
        last: Node<'_>,
    ) {
        self.role_named(role, target, last);
        self.role_named_span(
            role,
            target,
            crate::analyzer::common::span_from_nodes(first, last),
        );
    }

    /// Attach an argument role, preserving whether it came from a
    /// spread/unpack expression.
    pub fn argument_maybe_named(&mut self, target: Node<'_>, name: Option<Node<'_>>, spread: bool) {
        self.argument_with_mode(
            target,
            name,
            if spread {
                ArgumentMode::Spread
            } else {
                ArgumentMode::Plain
            },
        );
    }

    pub fn argument_with_mode(
        &mut self,
        target: Node<'_>,
        name: Option<Node<'_>>,
        mode: ArgumentMode,
    ) {
        let _ = self.push(Role::Arg, mode, None, target, name);
    }

    /// Attach a role edge with a derived name when the language spec found
    /// one, otherwise attach the raw role target. This keeps fallback
    /// semantics consistent across adapters.
    pub fn role_maybe_named(&mut self, role: Role, target: Node<'_>, name: Option<Node<'_>>) {
        match name {
            Some(name) => self.role_named(role, target, name),
            None => self.role(role, target),
        }
    }

    /// Attach a role edge whose name is a precise span inside `target`.
    pub fn role_named_span(&mut self, role: Role, target: Node<'_>, name: Span) {
        let _ = self.push_span(role, ArgumentMode::Plain, None, target, name);
    }

    /// Attach a keyword-argument edge (`shell=True` → keyword `shell`,
    /// target the value node).
    pub fn kwarg(&mut self, keyword_node: Node<'_>, value: Node<'_>) {
        self.kwarg_with_mode(keyword_node, value, ArgumentMode::Plain);
    }

    pub fn kwarg_with_mode(&mut self, keyword_node: Node<'_>, value: Node<'_>, mode: ArgumentMode) {
        let _ = self.push(Role::Kwarg, mode, Some(keyword_node), value, None);
    }

    /// Attach a keyword whose decoded name occupies an exact source subspan.
    /// The language adapter proves that the subspan is the keyword's value.
    pub fn kwarg_span(&mut self, keyword: Span, value: Node<'_>) {
        if !self.should_continue() {
            return;
        }
        let Some(keyword) = self.checked_span(keyword) else {
            return;
        };
        let Some(occurrence) = self.checked_node(value) else {
            return;
        };
        push_role_value(
            &mut self.admission,
            &mut self.stop,
            &mut self.roles,
            PendingRoleTarget {
                canonical_operator: None,
                role: Role::Kwarg,
                mode: ArgumentMode::Plain,
                keyword: Some(keyword),
                target: PendingRoleTargetKind::Node(value.id()),
                occurrence,
                name: None,
            },
        );
    }

    /// Attach a positional argument represented by an exact source span.
    pub fn argument_span(&mut self, value: Span) {
        self.push_argument_span(None, value);
    }

    /// Attach a keyword argument whose value has no single covering AST node.
    pub fn kwarg_value_span(&mut self, keyword: Node<'_>, value: Span) {
        self.push_argument_span(Some(keyword), value);
    }

    fn push_argument_span(&mut self, keyword: Option<Node<'_>>, value: Span) {
        assert!(value.start_byte <= value.end_byte && value.end_byte <= self.source.len());
        if !self.should_continue() {
            return;
        }
        let Some(occurrence) = self.checked_span(value) else {
            return;
        };
        let keyword = match keyword {
            Some(node) => match self.checked_node(node) {
                Some(id) => Some(id),
                None => return,
            },
            None => None,
        };
        push_role_value(
            &mut self.admission,
            &mut self.stop,
            &mut self.roles,
            PendingRoleTarget {
                canonical_operator: None,
                role: if keyword.is_some() {
                    Role::Kwarg
                } else {
                    Role::Arg
                },
                mode: ArgumentMode::Plain,
                keyword,
                target: PendingRoleTargetKind::Span(value),
                occurrence,
                name: None,
            },
        );
    }

    fn push(
        &mut self,
        role: Role,
        mode: ArgumentMode,
        keyword: Option<Node<'_>>,
        target: Node<'_>,
        name: Option<Node<'_>>,
    ) -> bool {
        if !self.should_continue() {
            return false;
        }
        let keyword = match keyword {
            Some(node) => match self.checked_node(node) {
                Some(id) => Some(id),
                None => return false,
            },
            None => None,
        };
        let Some(occurrence) = self.checked_node(target) else {
            return false;
        };
        let name = match name {
            Some(node) => match self.checked_node(node) {
                Some(id) => Some(id),
                None => return false,
            },
            None => None,
        };
        push_role_value(
            &mut self.admission,
            &mut self.stop,
            &mut self.roles,
            PendingRoleTarget {
                canonical_operator: None,
                role,
                mode,
                keyword,
                target: PendingRoleTargetKind::Node(target.id()),
                occurrence,
                name,
            },
        )
    }

    fn push_span(
        &mut self,
        role: Role,
        mode: ArgumentMode,
        keyword: Option<Node<'_>>,
        target: Node<'_>,
        name: Span,
    ) -> bool {
        if !self.should_continue() {
            return false;
        }
        let keyword = match keyword {
            Some(node) => match self.checked_node(node) {
                Some(id) => Some(id),
                None => return false,
            },
            None => None,
        };
        let Some(occurrence) = self.checked_node(target) else {
            return false;
        };
        let Some(name) = self.checked_span(name) else {
            return false;
        };
        push_role_value(
            &mut self.admission,
            &mut self.stop,
            &mut self.roles,
            PendingRoleTarget {
                canonical_operator: None,
                role,
                mode,
                keyword,
                target: PendingRoleTargetKind::Node(target.id()),
                occurrence,
                name: Some(name),
            },
        )
    }
}

#[cfg(test)]
mod kind_role_capability_tests {
    use super::*;

    #[test]
    fn checked_per_fact_and_total_have_distinct_absence_certificates() {
        let reachable = [NormalizedKind::Function, NormalizedKind::Call];
        let view = KindRoleCapabilityView {
            language: Language::Python,
            reachable: &reachable,
            table: Some(
                const {
                    &KindRoleCapabilityTable::new(&[
                        (
                            NormalizedKind::Function,
                            Role::Parameters,
                            KindRoleSupport::CheckedPerFact,
                        ),
                        (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
                    ])
                },
            ),
            legacy_pairs: &[],
            operator_values: &[],
        };
        assert!(view.exact_owner_role_supported(NormalizedKind::Function, Role::Parameters, None));
        assert!(!view.exact_owner_absence_certified(
            NormalizedKind::Function,
            Role::Parameters,
            &[]
        ));
        assert!(view.exact_owner_absence_certified(NormalizedKind::Call, Role::Callee, &[]));
        assert!(!view.exact_owner_role_supported(NormalizedKind::Call, Role::Receiver, None));
        assert!(view.kind_role_feature_supported(
            NormalizedKind::Method,
            Role::Parameters,
            None,
            true,
            false
        ));
        assert!(!view.kind_role_feature_supported(
            NormalizedKind::ComparisonChain,
            Role::Left,
            None,
            false,
            true
        ));
        assert!(!view.kind_role_feature_supported(
            NormalizedKind::ComparisonChain,
            Role::Left,
            None,
            false,
            false
        ));
        let supported = KindRoleCapabilityView {
            table: Some(
                const {
                    &KindRoleCapabilityTable::new(&[(
                        NormalizedKind::Comparison,
                        Role::Left,
                        KindRoleSupport::Total,
                    )])
                },
            ),
            ..view
        };
        assert!(supported.kind_role_feature_supported(
            NormalizedKind::ComparisonChain,
            Role::Left,
            None,
            false,
            true
        ));
        assert!(!supported.kind_role_feature_supported(
            NormalizedKind::ComparisonChain,
            Role::Left,
            None,
            false,
            false
        ));
    }
}

#[cfg(test)]
mod kind_role_contract_tests {
    use super::*;

    #[test]
    fn three_support_states_round_trip() {
        use KindRoleSupport::*;
        let caps = &[
            (NormalizedKind::Call, Role::Callee, Total),
            (NormalizedKind::Function, Role::Parameters, CheckedPerFact),
            (
                NormalizedKind::CollectionLiteral,
                Role::Element,
                EmittedWithoutCoverage,
            ),
        ];
        let cache = KindRoleCapabilityCache::from_capabilities(caps);
        let view = KindRoleCapabilityView {
            language: Language::Python,
            reachable: &[],
            table: Some(
                const {
                    &KindRoleCapabilityTable::new(&[
                        (NormalizedKind::Call, Role::Callee, Total),
                        (NormalizedKind::Function, Role::Parameters, CheckedPerFact),
                        (
                            NormalizedKind::CollectionLiteral,
                            Role::Element,
                            EmittedWithoutCoverage,
                        ),
                    ])
                },
            ),
            legacy_pairs: &[],
            operator_values: &[],
        };
        for &(kind, role, support) in caps {
            assert_eq!(cache.support(kind, role), Some(support));
            assert_eq!(view.exact_owner_support(kind, role), Some(support));
            assert!(view.exact_owner_role_supported(kind, role, None));
            assert_eq!(
                view.exact_owner_absence_certified(kind, role, &[]),
                support == Total
            );
        }
    }

    #[test]
    #[should_panic]
    fn parameters_total_panics() {
        KindRoleCapabilityCache::from_capabilities(&[(
            NormalizedKind::Function,
            Role::Parameters,
            KindRoleSupport::Total,
        )]);
    }
    #[test]
    #[should_panic]
    fn element_total_panics() {
        KindRoleCapabilityCache::from_capabilities(&[(
            NormalizedKind::CollectionLiteral,
            Role::Element,
            KindRoleSupport::Total,
        )]);
    }
    #[test]
    #[should_panic]
    fn callee_checked_panics() {
        KindRoleCapabilityCache::from_capabilities(&[(
            NormalizedKind::Call,
            Role::Callee,
            KindRoleSupport::CheckedPerFact,
        )]);
    }
    #[test]
    #[should_panic]
    fn parameters_uncovered_panics() {
        KindRoleCapabilityCache::from_capabilities(&[(
            NormalizedKind::Function,
            Role::Parameters,
            KindRoleSupport::EmittedWithoutCoverage,
        )]);
    }
}
