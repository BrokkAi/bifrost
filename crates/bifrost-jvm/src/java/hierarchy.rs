//! Java's type hierarchy: which written supertype name each declaration
//! resolves to, and the workspace-wide ancestor-to-descendant index built from
//! the answers.
//!
//! The persisted hierarchy facts themselves stay in `brokk-bifrost-analysis`:
//! [`JavaHierarchyFact`] is the accessor surface the walk below needs, and the
//! analyzer implements it for its own row type so a hydration batch can be
//! handed across without the store's key material crossing with it.

use brokk_bifrost_core::analyzer::CodeUnitIndex;
use brokk_bifrost_core::analyzer::capabilities::{
    DescendantIndexScope, DirectDescendantIndex, TypeHierarchyProvider,
};
use brokk_bifrost_core::analyzer::fq_name::{SegmentKind, segment_interner};
use brokk_bifrost_core::analyzer::model::{
    CodeUnit, ImportInfo, Language, Range, SignatureMetadata,
};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::{HashMap, HashSet};

use crate::java::graph_support::{
    JavaSource, JavaTypeName, JavaTypeTier, java_on_demand_type_accessible, resolve_java_supertype,
    resolve_java_type_tiers,
};
use crate::java::imports::non_static_import_path;
use tree_sitter::Node;

const HIERARCHY_FACT_BATCH_SIZE: usize = 4_096;

/// Why a bounded external-root hierarchy walk could not prove its descendant
/// set complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JavaExternalRootHierarchyIncompleteReason {
    HierarchyFactsUnavailable,
    AmbiguousSupertype,
    UnresolvedSupertype(String),
}

/// Completion status of a workspace hierarchy walk rooted at one exact
/// external JVM type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JavaExternalRootHierarchyStatus {
    Complete,
    Incomplete(JavaExternalRootHierarchyIncompleteReason),
    Cancelled,
    BudgetExhausted,
}

/// Exact workspace descendants of one external Java root.
#[derive(Debug, Clone)]
pub struct JavaExternalRootHierarchyAnswer {
    pub status: JavaExternalRootHierarchyStatus,
    pub descendants: Vec<CodeUnit>,
    pub visited: usize,
    /// Every written supertype of a workspace type that resolved to neither a
    /// workspace type nor the root: the declaration and the name as written.
    /// Such a supertype may be another external type (a JDK class) or a type no
    /// surface can name; the walk cannot tell which, because it reads the
    /// workspace only. A caller that can ask the external surface decides
    /// whether one of them might be an intermediate that overrides a member of
    /// the root. Empty unless the status is `Complete`.
    pub unmatched_supertypes: Vec<(CodeUnit, String)>,
}

impl JavaExternalRootHierarchyAnswer {
    fn stopped(status: JavaExternalRootHierarchyStatus, visited: usize) -> Self {
        debug_assert!(status != JavaExternalRootHierarchyStatus::Complete);
        Self {
            status,
            descendants: Vec::new(),
            visited,
            unmatched_supertypes: Vec::new(),
        }
    }
}

struct JavaHierarchyTypeBucket {
    winner: usize,
    declarations: Vec<usize>,
}

/// One persisted class-like declaration together with the file facts a
/// supertype name resolves against.
///
/// The analyzer's own row carries store key material that cannot cross the
/// crate line, so the walk reads it through these four accessors and hands the
/// unmodified rows back for hydration.
pub trait JavaHierarchyFact: Clone {
    fn declaration(&self) -> &CodeUnit;
    fn primary_range(&self) -> Option<&Range>;
    fn imports(&self) -> &[ImportInfo];
    fn raw_supertypes(&self) -> &[String];
}

/// Why a hierarchy member-selection fact could not be established from the
/// canonical Java declaration metadata.
///
/// The hierarchy walk deliberately keeps this separate from a missing member:
/// an absent or disagreeing type property must not let the walk continue and
/// manufacture a lower-confidence owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JavaHierarchyFactError {
    MetadataUnavailable,
}

/// Whether `code_unit` is declared as an interface rather than a class.
///
/// The answer is a canonical declaration property, so a missing metadata row
/// or disagreeing alternatives is deliberately unavailable instead of being
/// interpreted as an ordinary class.
pub fn java_is_interface(
    source: &dyn CodeUnitIndex,
    code_unit: &CodeUnit,
) -> Result<bool, JavaHierarchyFactError> {
    if !code_unit.is_class() {
        return Ok(false);
    }
    java_interface_metadata_value(&source.signature_metadata(code_unit))
}

fn java_interface_metadata_value(
    alternatives: &[SignatureMetadata],
) -> Result<bool, JavaHierarchyFactError> {
    let first = alternatives
        .first()
        .ok_or(JavaHierarchyFactError::MetadataUnavailable)?;
    let is_interface = first.class_like_is_interface();
    alternatives
        .iter()
        .all(|alternative| alternative.class_like_is_interface() == is_interface)
        .then_some(is_interface)
        .ok_or(JavaHierarchyFactError::MetadataUnavailable)
}

/// Prefer class owners over interface owners at one Java hierarchy
/// level. When no class declares the applicable member, every interface owner
/// remains a peer so callers can preserve honest ambiguity. A single owner is
/// already unambiguous and does not require the interface marker.
pub fn java_preferred_declaring_owners(
    source: &dyn CodeUnitIndex,
    owners: &[CodeUnit],
) -> Result<Vec<CodeUnit>, JavaHierarchyFactError> {
    if owners.len() <= 1 {
        return Ok(owners.to_vec());
    }
    let mut class_owners = Vec::new();
    for owner in owners {
        if !java_is_interface(source, owner)? {
            class_owners.push(owner.clone());
        }
    }
    Ok(if class_owners.is_empty() {
        owners.to_vec()
    } else {
        class_owners
    })
}

/// How the class body that lexically encloses an explicit `super` receiver
/// names its direct superclass.
///
/// `super.m()`, `super.f` and `super::m` read the members of the direct
/// superclass of the class whose body lexically contains them (JLS 15.11.2,
/// 15.12.1, 15.13.1). They never read the enclosing class's own members, so an
/// override that calls `super.m()` does not call itself, and they never read
/// the enclosing class's direct superinterfaces, which only `I.super.m()`
/// names. The tree says which form the enclosing body has; the type hierarchy
/// says which class that form resolves to ([`java_super_receiver_class`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JavaSuperclassForm<'tree> {
    /// A named class's `extends` clause, holding the written superclass type.
    Extends(Node<'tree>),
    /// An anonymous class body, holding the instantiated type. That type is
    /// the superclass when it names a class, and `java.lang.Object` is when it
    /// names an interface (JLS 15.9.5).
    Instantiated(Node<'tree>),
    /// An enum constant's own body, whose superclass is the declaring enum
    /// (JLS 8.9.1).
    EnumConstant,
    /// A body that writes no superclass: a class without `extends` reads
    /// `java.lang.Object`, an enum `java.lang.Enum` and a record
    /// `java.lang.Record`. An interface or annotation body has no superclass,
    /// and a bare `super` member access there does not compile.
    Implicit,
}

/// The superclass form of the innermost class body that lexically encloses
/// `super_node`, or `None` when no class body encloses it.
///
/// The walk stops at the first class-like body, so a `super` written in an
/// anonymous class's constructor arguments (`new Base(super.m()) { ... }`)
/// reads the class around the creation expression, not the anonymous class.
pub fn java_superclass_form(super_node: Node<'_>) -> Option<JavaSuperclassForm<'_>> {
    let mut current = super_node.parent();
    while let Some(node) = current {
        match node.kind() {
            "class_body" => {
                let owner = node.parent()?;
                return match owner.kind() {
                    "class_declaration" => Some(
                        owner
                            .child_by_field_name("superclass")
                            .and_then(|superclass| {
                                let mut cursor = superclass.walk();
                                superclass
                                    .named_children(&mut cursor)
                                    .find(|child| !child.is_extra())
                            })
                            .map_or(JavaSuperclassForm::Implicit, JavaSuperclassForm::Extends),
                    ),
                    "object_creation_expression" => owner
                        .child_by_field_name("type")
                        .map(JavaSuperclassForm::Instantiated),
                    "enum_constant" => Some(JavaSuperclassForm::EnumConstant),
                    "record_declaration" => Some(JavaSuperclassForm::Implicit),
                    _ => None,
                };
            }
            "enum_body" | "interface_body" | "annotation_type_body" => {
                return Some(JavaSuperclassForm::Implicit);
            }
            _ => current = node.parent(),
        }
    }
    None
}

/// What an explicit `super` receiver reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JavaSuperclass {
    /// The direct superclass is this workspace class. Member lookup starts at
    /// it and walks its own hierarchy, exactly as for a receiver of that
    /// static type.
    Indexed(CodeUnit),
    /// The direct superclass is `java.lang.Object`, `java.lang.Enum` or
    /// `java.lang.Record`, whose members no workspace declares.
    Implicit,
    /// The written superclass names no workspace class: it is declared
    /// outside the workspace, or its spelling did not resolve. The member it
    /// reads stays unknown.
    Open,
}

/// The superclass an explicit `super` reads, from the superclass `form` of
/// the enclosing class body and that class's complete direct ancestors.
///
/// A Java class has exactly one direct superclass and every other direct
/// ancestor is an interface, so the superclass is the one ancestor that is
/// not an interface. `direct_ancestors` is called only when the form writes a
/// superclass. `Err` means the canonical interface metadata, the hierarchy
/// answer, or the declaration facts (two class ancestors) cannot say which
/// ancestor is the superclass, so the caller must stay open.
pub fn java_super_receiver_class(
    source: &dyn CodeUnitIndex,
    form: JavaSuperclassForm<'_>,
    direct_ancestors: impl FnOnce() -> Result<Vec<CodeUnit>, JavaHierarchyFactError>,
) -> Result<JavaSuperclass, JavaHierarchyFactError> {
    if form == JavaSuperclassForm::Implicit {
        return Ok(JavaSuperclass::Implicit);
    }
    let ancestors = direct_ancestors()?;
    let mut classes = Vec::new();
    for ancestor in &ancestors {
        if !java_is_interface(source, ancestor)? {
            classes.push(ancestor);
        }
    }
    match classes.as_slice() {
        [superclass] => Ok(JavaSuperclass::Indexed((*superclass).clone())),
        [] if matches!(form, JavaSuperclassForm::Instantiated(_)) && !ancestors.is_empty() => {
            Ok(JavaSuperclass::Implicit)
        }
        [] => Ok(JavaSuperclass::Open),
        _ => Err(JavaHierarchyFactError::MetadataUnavailable),
    }
}

/// Whether code in `site_class` may access `member`, the declaration that
/// member lookup selected through an explicit `super` receiver written in
/// `site_class` (JLS 6.6.1).
///
/// `super.m()` selects the nearest *accessible* implementation, so a site
/// whose nearest declaration is inaccessible does not compile and has no
/// proven target. A public or protected member is accessible: `super` reads a
/// superclass of `site_class`, so a protected member is reached from a
/// subclass (JLS 6.6.2.1). A package-private member is accessible from its own
/// package, and a private member from the body of the top-level class that
/// encloses its declaration. `Err` means the member's canonical visibility is
/// absent, not a Java visibility, or disagrees across its declarations, so
/// the caller must stay open.
pub fn java_super_member_is_accessible(
    source: &dyn CodeUnitIndex,
    member: &CodeUnit,
    site_class: &CodeUnit,
) -> Result<bool, JavaHierarchyFactError> {
    let alternatives = source.signature_metadata(member);
    let visibility = alternatives
        .first()
        .and_then(SignatureMetadata::callable_declared_visibility)
        .ok_or(JavaHierarchyFactError::MetadataUnavailable)?;
    if alternatives
        .iter()
        .any(|alternative| alternative.callable_declared_visibility() != Some(visibility))
    {
        return Err(JavaHierarchyFactError::MetadataUnavailable);
    }
    match visibility {
        DeclaredVisibility::Public | DeclaredVisibility::Protected => Ok(true),
        DeclaredVisibility::PackagePrivate => {
            Ok(member.package_name() == site_class.package_name())
        }
        DeclaredVisibility::Private => {
            let member_top = java_top_level_class(source, member)
                .ok_or(JavaHierarchyFactError::MetadataUnavailable)?;
            Ok(java_top_level_class(source, site_class)
                .is_some_and(|site_top| site_top == member_top))
        }
        DeclaredVisibility::Internal
        | DeclaredVisibility::CrateOrModule
        | DeclaredVisibility::ProtectedInternal
        | DeclaredVisibility::PrivateProtected
        | DeclaredVisibility::Unknown => Err(JavaHierarchyFactError::MetadataUnavailable),
    }
}

/// The outermost class that encloses `unit`, or `unit` itself when it is a
/// top-level class. Local and anonymous classes are reached through the
/// methods that own them.
fn java_top_level_class(source: &dyn CodeUnitIndex, unit: &CodeUnit) -> Option<CodeUnit> {
    let mut top = unit.is_class().then(|| unit.clone());
    let mut current = source.parent_of(unit);
    while let Some(parent) = current {
        if parent.is_class() {
            top = Some(parent.clone());
        }
        current = source.parent_of(&parent);
    }
    top
}

/// The owners on the *nearest* supertype level of `owner` that declare the
/// member `declares` tests for, reduced by [`java_preferred_declaring_owners`].
///
/// Java binds an inherited member to the declaration the receiver's static type
/// provides, searching one level at a time and stopping at the first level that
/// declares the name. A level that declares it answers outright, so a deeper
/// declaration of the same name is the one that level's declaration overrides,
/// never a competing candidate.
///
/// `Ok(None)` means no ancestor level declares the member at all -- either the
/// hierarchy is exhausted or the declaring supertype is outside the workspace.
/// A returned vector holding more than one owner is honest ambiguity: two
/// unrelated interfaces at the same distance both declare the name, and no
/// caller may choose between them. `Err` means the caller's canonical fact
/// predicate could not answer, so the walk must remain unproven.
pub fn java_nearest_declaring_ancestors(
    source: &dyn CodeUnitIndex,
    provider: &dyn TypeHierarchyProvider,
    owner: &CodeUnit,
    mut declares: impl FnMut(&CodeUnit) -> Result<bool, JavaHierarchyFactError>,
) -> Result<Option<Vec<CodeUnit>>, JavaHierarchyFactError> {
    let mut seen = HashSet::from_iter([owner.clone()]);
    let answer = provider.get_direct_ancestors(owner);
    if !answer.is_complete() {
        return Err(JavaHierarchyFactError::MetadataUnavailable);
    }
    let mut level = answer.edges;
    while !level.is_empty() {
        let mut declaring_owners = Vec::new();
        let mut next_level = Vec::new();
        for ancestor in level {
            if !seen.insert(ancestor.clone()) {
                continue;
            }
            if declares(&ancestor)? {
                declaring_owners.push(ancestor.clone());
            }
            let answer = provider.get_direct_ancestors(&ancestor);
            if !answer.is_complete() {
                return Err(JavaHierarchyFactError::MetadataUnavailable);
            }
            next_level.extend(answer.edges);
        }
        if !declaring_owners.is_empty() {
            return java_preferred_declaring_owners(source, &declaring_owners).map(Some);
        }
        level = next_level;
    }
    Ok(None)
}

/// The uncached half of the analyzer's `get_direct_ancestors`.
pub fn java_direct_ancestors(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    code_unit: &CodeUnit,
) -> Vec<CodeUnit> {
    source
        .raw_supertypes_of(code_unit)
        .iter()
        .filter_map(|raw_name| resolve_java_supertype(source, token, code_unit, raw_name))
        .collect()
}

/// The uncached half of the analyzer's `get_direct_descendants` cell: every
/// class-like declaration in the workspace, with an edge from each resolved
/// supertype to the declaration that names it.
///
/// `hydrate` fills the supertype and import facts of one batch in place and
/// reports whether it could; a batch it cannot fill contributes no edges, as
/// before the move.
///
/// `scope` drops out-of-slice declarations before they are hydrated at all, and
/// bounds the hydration pass: `None` means the build stopped short and must not
/// be published (issue #1748).
pub fn build_java_direct_descendant_index<F, H>(
    source: &dyn CodeUnitIndex,
    candidates: Vec<F>,
    overrides: impl Fn(&CodeUnit, &[String]) -> Vec<(usize, Option<CodeUnit>)>,
    hydrate: H,
    scope: &DescendantIndexScope<'_>,
) -> Option<DirectDescendantIndex>
where
    F: JavaHierarchyFact,
    H: Fn(&mut Vec<F>) -> bool,
{
    let mut admitted = Vec::with_capacity(candidates.len());
    for facts in candidates {
        if match scope.admits(facts.declaration()) {
            Ok(value) => value,
            Err(reason) => {
                let _unavailable = reason;
                return None;
            }
        } {
            admitted.push(facts);
        }
    }
    let mut candidates = admitted;
    candidates.sort_by(|left, right| {
        left.declaration()
            .source()
            .cmp(right.declaration().source())
            .then_with(|| left.declaration().cmp(right.declaration()))
    });
    let mut types_by_fq_name: HashMap<String, JavaHierarchyTypeBucket> = HashMap::default();
    for (index, facts) in candidates.iter().enumerate() {
        let candidate = facts.declaration();
        let fq_name = candidate.fq_name();
        if let Some(bucket) = types_by_fq_name.get_mut(&fq_name) {
            let winner = &candidates[bucket.winner];
            if java_definition_sort_key(candidate, facts.primary_range())
                < java_definition_sort_key(winner.declaration(), winner.primary_range())
            {
                bucket.winner = index;
            }
            bucket.declarations.push(index);
        } else {
            types_by_fq_name.insert(
                fq_name,
                JavaHierarchyTypeBucket {
                    winner: index,
                    declarations: vec![index],
                },
            );
        }
    }
    let mut index_by_node = HashMap::default();
    for (index, facts) in candidates.iter().enumerate() {
        index_by_node.insert(
            facts.declaration().clone(),
            u32::try_from(index).expect("Java hierarchy declarations must fit in a u32"),
        );
    }

    let mut edges = Vec::new();
    let mut blocked = Vec::new();
    let mut scoped_open_candidates = Vec::new();
    for batch_start in (0..candidates.len()).step_by(HIERARCHY_FACT_BATCH_SIZE) {
        if scope.cancellation().is_cancelled() {
            return None;
        }
        let batch_end = (batch_start + HIERARCHY_FACT_BATCH_SIZE).min(candidates.len());
        let mut batch = candidates[batch_start..batch_end].to_vec();
        if !hydrate(&mut batch) {
            continue;
        }
        for (offset, facts) in batch.iter().enumerate() {
            let candidate_index = batch_start + offset;
            let candidate = facts.declaration();
            let descendant = u32::try_from(candidate_index)
                .expect("Java hierarchy declarations must fit in a u32");
            let local = overrides(candidate, facts.raw_supertypes());
            for (ordinal, raw) in facts.raw_supertypes().iter().enumerate() {
                if let Some((_, target)) = local.iter().find(|(i, _)| *i == ordinal) {
                    match target {
                        Some(unit) => match index_by_node.get(unit) {
                            Some(&ancestor) => edges.push((ancestor, descendant)),
                            // A proven target outside the index keeps the gap
                            // under that exact ancestor.
                            None => scoped_open_candidates.push((unit.clone(), candidate.clone())),
                        },
                        None => blocked.push((candidate_index, raw.clone())),
                    }
                    continue;
                }
                let resolved = resolve_hierarchy_type_with(
                    raw,
                    candidate,
                    facts.imports(),
                    |fq_name| hierarchy_type_index(&types_by_fq_name, fq_name),
                    |targets| {
                        let mut visible = Vec::new();
                        for index in targets {
                            let fq_name = candidates[index].declaration().fq_name();
                            if let Some(index) = hierarchy_accessible_type_index(
                                source,
                                &candidates,
                                &types_by_fq_name,
                                &fq_name,
                                candidate,
                            ) && !visible.contains(&index)
                            {
                                visible.push(index);
                            }
                        }
                        visible
                    },
                );
                let resolved = match resolved {
                    HierarchyTypeResolution::Resolved(index)
                    | HierarchyTypeResolution::OnDemand(index) => index,
                    HierarchyTypeResolution::AmbiguousWildcard(targets) => {
                        for target in targets {
                            let ancestor = same_source_hierarchy_identity(
                                target,
                                candidate,
                                &candidates,
                                &types_by_fq_name,
                            );
                            scoped_open_candidates.push((
                                candidates[ancestor].declaration().clone(),
                                candidate.clone(),
                            ));
                        }
                        continue;
                    }
                    HierarchyTypeResolution::NoMatch => continue,
                };
                let ancestor = same_source_hierarchy_identity(
                    resolved,
                    candidate,
                    &candidates,
                    &types_by_fq_name,
                );
                edges.push((
                    u32::try_from(ancestor).expect("Java hierarchy declarations must fit in a u32"),
                    descendant,
                ));
            }
        }
    }

    // A blocked simple spelling can only name a type with that simple name
    // (JLS 6.5.5.1, 8.5), so its candidate stays open under exactly those
    // declarations and every other answer stays complete.
    if !blocked.is_empty() {
        let mut by_identifier: HashMap<&str, Vec<usize>> = HashMap::default();
        for (index, facts) in candidates.iter().enumerate() {
            by_identifier
                .entry(facts.declaration().identifier())
                .or_default()
                .push(index);
        }
        for (candidate_index, raw) in blocked {
            if scope.cancellation().is_cancelled() {
                return None;
            }
            let name = JavaTypeName::from_normalized_spelling(&raw);
            let terminal = name.as_ref().map_or(raw.trim(), |name| {
                name.rest().last().map_or(name.first(), String::as_str)
            });
            let candidate = candidates[candidate_index].declaration();
            for &index in by_identifier.get(terminal).into_iter().flatten() {
                if index != candidate_index {
                    scoped_open_candidates
                        .push((candidates[index].declaration().clone(), candidate.clone()));
                }
            }
        }
    }

    let nodes = candidates
        .into_iter()
        .map(|facts| facts.declaration().clone())
        .collect();
    Some(
        DirectDescendantIndex::from_indexed_nodes(nodes, index_by_node, edges)
            .with_scoped_open_candidates(scoped_open_candidates),
    )
}

/// Every admitted workspace Java type, hydrated with the facts its supertype
/// spellings resolve against, ready to answer which types lie below one exact
/// external root.
///
/// This is the external-root counterpart to
/// [`build_java_direct_descendant_index`]. It consumes the same persisted,
/// AST-derived hierarchy facts. Nothing in it depends on the root, so one
/// index answers every root of a snapshot: preparing it reads every class's
/// hierarchy facts once, and [`Self::descendants_of`] is an in-memory pass.
pub struct JavaExternalRootHierarchyIndex<F> {
    candidates: Vec<F>,
    types_by_fq_name: HashMap<String, JavaHierarchyTypeBucket>,
    // Sorted by (candidate, raw ordinal). None blocks all lower tiers.
    local_headers: Vec<(usize, usize, Option<usize>)>,
    retention_charge: brokk_bifrost_core::retention_budget::LazyRetentionCharge,
}

impl<F> brokk_bifrost_core::retention_budget::SelfCharged for JavaExternalRootHierarchyIndex<F> {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        self.retention_charge.allocation_charge()
    }
}

impl<F> JavaExternalRootHierarchyIndex<F> {
    pub fn estimated_retained_bytes_with(&self, weigh_fact: impl Fn(&F) -> usize) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        let map_table = if self.types_by_fq_name.capacity() == 0 {
            0
        } else {
            allocation_size(
                self.types_by_fq_name
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(String, JavaHierarchyTypeBucket)>() + 1),
            )
        };
        let map_entries: usize = self
            .types_by_fq_name
            .iter()
            .map(|(fq_name, bucket)| {
                allocation_size(fq_name.capacity()).saturating_add(allocation_size(
                    bucket
                        .declarations
                        .capacity()
                        .saturating_mul(std::mem::size_of::<usize>()),
                ))
            })
            .fold(0usize, usize::saturating_add);
        let candidates_bytes = allocation_size(
            self.candidates
                .capacity()
                .saturating_mul(std::mem::size_of::<F>()),
        )
        .saturating_add(
            self.candidates
                .iter()
                .map(|fact| weigh_fact(fact).saturating_sub(std::mem::size_of::<F>()))
                .fold(0usize, usize::saturating_add),
        );
        allocation_size(std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>())
            .saturating_add(allocation_size(
                self.local_headers
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(usize, usize, Option<usize>)>()),
            ))
            .saturating_add(candidates_bytes)
            .saturating_add(map_table)
            .saturating_add(map_entries)
    }

    pub fn charge_to_budget_with(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        weigh_fact: impl Fn(&F) -> usize,
    ) -> bool {
        self.retention_charge.ensure_charged(budget.owner_id(), || {
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                budget,
                self.estimated_retained_bytes_with(weigh_fact),
            )
        })
    }
}

impl<F: JavaHierarchyFact> JavaExternalRootHierarchyIndex<F> {
    /// Sort and hydrate `candidates`. `hydrate` fills one batch in place and
    /// reports whether it could; a batch it cannot fill refuses the index,
    /// because a missing supertype edge would silently shrink a family.
    pub fn prepare<H>(
        mut candidates: Vec<F>,
        overrides: impl Fn(&CodeUnit, &[String]) -> Vec<(usize, Option<CodeUnit>)>,
        hydrate: H,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Self, JavaExternalRootHierarchyStatus>
    where
        H: Fn(&mut Vec<F>) -> bool,
    {
        candidates.sort_by(|left, right| {
            left.declaration()
                .source()
                .cmp(right.declaration().source())
                .then_with(|| left.declaration().cmp(right.declaration()))
        });
        let mut types_by_fq_name: HashMap<String, JavaHierarchyTypeBucket> = HashMap::default();
        for (index, facts) in candidates.iter().enumerate() {
            let candidate = facts.declaration();
            let fq_name = candidate.fq_name();
            if let Some(bucket) = types_by_fq_name.get_mut(&fq_name) {
                let winner = &candidates[bucket.winner];
                if java_definition_sort_key(candidate, facts.primary_range())
                    < java_definition_sort_key(winner.declaration(), winner.primary_range())
                {
                    bucket.winner = index;
                }
                bucket.declarations.push(index);
            } else {
                types_by_fq_name.insert(
                    fq_name,
                    JavaHierarchyTypeBucket {
                        winner: index,
                        declarations: vec![index],
                    },
                );
            }
        }
        for batch_start in (0..candidates.len()).step_by(HIERARCHY_FACT_BATCH_SIZE) {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(JavaExternalRootHierarchyStatus::Cancelled);
            }
            let batch_end = (batch_start + HIERARCHY_FACT_BATCH_SIZE).min(candidates.len());
            let mut batch = candidates[batch_start..batch_end].to_vec();
            if !hydrate(&mut batch) {
                return Err(JavaExternalRootHierarchyStatus::Incomplete(
                    JavaExternalRootHierarchyIncompleteReason::HierarchyFactsUnavailable,
                ));
            }
            assert_eq!(
                batch.len(),
                batch_end - batch_start,
                "hydration keeps its batch"
            );
            for (slot, facts) in candidates[batch_start..batch_end].iter_mut().zip(batch) {
                *slot = facts;
            }
        }
        let mut local_headers = Vec::new();
        for (index, facts) in candidates.iter().enumerate() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(JavaExternalRootHierarchyStatus::Cancelled);
            }
            for (ordinal, target) in overrides(facts.declaration(), facts.raw_supertypes()) {
                let admitted = target.and_then(|unit| {
                    types_by_fq_name
                        .get(&unit.fq_name())?
                        .declarations
                        .iter()
                        .copied()
                        .find(|&i| candidates[i].declaration() == &unit)
                });
                local_headers.push((index, ordinal, admitted));
            }
        }
        Ok(Self {
            local_headers,
            candidates,
            types_by_fq_name,
            retention_charge: Default::default(),
        })
    }

    /// The hydrated declarations, for callers that weigh a retained index.
    pub fn candidates(&self) -> &[F] {
        &self.candidates
    }

    /// Enumerate every workspace Java type below one exact external root.
    ///
    /// An edge is retained when Java's type-name tiers resolve a raw supertype
    /// to `external_root_fqn`. The root itself is not represented by a
    /// fabricated [`CodeUnit`]. Instead, direct external edges seed an
    /// iterative walk over the ordinary workspace-to-workspace edges. Those
    /// edges are recomputed for each root: a tier that names the root before a
    /// workspace type binds the root, so the workspace edges depend on it.
    ///
    /// `external_root_fqn` is the resolver-owned canonical identity at the
    /// dispatch boundary. A complete answer, even an empty one, covers every
    /// admitted declaration, so `max_visits` must admit all of them.
    pub fn descendants_of(
        &self,
        external_root_fqn: &str,
        max_visits: usize,
        cancellation: Option<&CancellationToken>,
    ) -> JavaExternalRootHierarchyAnswer {
        self.descendants_of_with_external(external_root_fqn, max_visits, cancellation, |_, _, _| {
            Ok(crate::ExternalSupertypeClosureAnswer::default())
        })
    }

    /// Resolve unmatched workspace edges against a query-local external closure.
    pub fn descendants_of_with_external(
        &self,
        external_root_fqn: &str,
        max_visits: usize,
        cancellation: Option<&CancellationToken>,
        mut external_reaches_root: impl FnMut(
            &CodeUnit,
            &str,
            &mut usize,
        ) -> Result<
            crate::ExternalSupertypeClosureAnswer,
            crate::ExternalSupertypeClosureStop,
        >,
    ) -> JavaExternalRootHierarchyAnswer {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return JavaExternalRootHierarchyAnswer::stopped(
                JavaExternalRootHierarchyStatus::Cancelled,
                0,
            );
        }
        let candidates = &self.candidates;
        if candidates.len() > max_visits {
            return JavaExternalRootHierarchyAnswer::stopped(
                JavaExternalRootHierarchyStatus::BudgetExhausted,
                0,
            );
        }
        let mut visited = candidates.len();
        let types_by_fq_name = &self.types_by_fq_name;
        if types_by_fq_name.contains_key(external_root_fqn) {
            return JavaExternalRootHierarchyAnswer::stopped(
                JavaExternalRootHierarchyStatus::Incomplete(
                    JavaExternalRootHierarchyIncompleteReason::AmbiguousSupertype,
                ),
                visited,
            );
        }

        let mut workspace_edges = vec![Vec::new(); candidates.len()];
        let mut external_descendants = Vec::new();
        let mut unmatched_supertypes = Vec::new();
        // The first external closure that could not be completed. The scan
        // goes on so every unmatched workspace supertype is still collected
        // for the independent unresolved-supertype report. Later external closures
        // may still prove more descendants.
        let mut incomplete = None;
        for (descendant_index, facts) in candidates.iter().enumerate() {
            if descendant_index % HIERARCHY_FACT_BATCH_SIZE == 0
                && cancellation.is_some_and(CancellationToken::is_cancelled)
            {
                return JavaExternalRootHierarchyAnswer::stopped(
                    JavaExternalRootHierarchyStatus::Cancelled,
                    visited,
                );
            }
            let descendant = facts.declaration();
            for (ordinal, raw) in facts.raw_supertypes().iter().enumerate() {
                if let Ok(i) = self
                    .local_headers
                    .binary_search_by_key(&(descendant_index, ordinal), |(candidate, raw, _)| {
                        (*candidate, *raw)
                    })
                {
                    if let Some(ancestor) = self.local_headers[i].2 {
                        workspace_edges[ancestor].push(descendant_index);
                    } else {
                        unmatched_supertypes.push((descendant.clone(), raw.clone()));
                        incomplete.get_or_insert(JavaExternalRootHierarchyStatus::Incomplete(
                            JavaExternalRootHierarchyIncompleteReason::UnresolvedSupertype(
                                raw.clone(),
                            ),
                        ));
                    }
                    continue;
                }
                let resolved = resolve_external_root_hierarchy_type(
                    raw,
                    descendant,
                    facts.imports(),
                    types_by_fq_name,
                    external_root_fqn,
                );
                match resolved {
                    ExternalRootHierarchyResolution::Workspace(ancestor) => {
                        let ancestor = same_source_hierarchy_identity(
                            ancestor,
                            descendant,
                            candidates,
                            types_by_fq_name,
                        );
                        workspace_edges[ancestor].push(descendant_index);
                    }
                    ExternalRootHierarchyResolution::ExternalRoot => {
                        external_descendants.push(descendant_index);
                    }
                    ExternalRootHierarchyResolution::NoMatch => {
                        unmatched_supertypes.push((descendant.clone(), raw.clone()));
                        match external_reaches_root(descendant, raw, &mut visited) {
                            Ok(answer) => {
                                if answer.reaches_root {
                                    external_descendants.push(descendant_index);
                                }
                                if let Some(identity) = answer.unresolved_supertype {
                                    incomplete.get_or_insert(JavaExternalRootHierarchyStatus::Incomplete(
                                        JavaExternalRootHierarchyIncompleteReason::UnresolvedSupertype(identity),
                                    ));
                                }
                            }
                            Err(stop) => {
                                let status = match stop {
                                    crate::ExternalSupertypeClosureStop::Cancelled => {
                                        JavaExternalRootHierarchyStatus::Cancelled
                                    }
                                    crate::ExternalSupertypeClosureStop::BudgetExhausted => {
                                        JavaExternalRootHierarchyStatus::BudgetExhausted
                                    }
                                };
                                let mut answer =
                                    JavaExternalRootHierarchyAnswer::stopped(status, visited);
                                answer.unmatched_supertypes = unmatched_supertypes;
                                return answer;
                            }
                        }
                    }
                    ExternalRootHierarchyResolution::Ambiguous => {
                        return JavaExternalRootHierarchyAnswer::stopped(
                            JavaExternalRootHierarchyStatus::Incomplete(
                                JavaExternalRootHierarchyIncompleteReason::AmbiguousSupertype,
                            ),
                            visited,
                        );
                    }
                }
            }
        }

        let Some(descendants) = crate::hierarchy_descendants_from_edges(
            candidates,
            &workspace_edges,
            external_descendants,
            cancellation,
            JavaHierarchyFact::declaration,
        ) else {
            return JavaExternalRootHierarchyAnswer::stopped(
                JavaExternalRootHierarchyStatus::Cancelled,
                visited,
            );
        };
        // An unresolved supertype leaves the answer incomplete, but the
        // descendants already proven are still descendants: a consumer keeps
        // them as targets while the family stays open.
        JavaExternalRootHierarchyAnswer {
            status: incomplete.unwrap_or(JavaExternalRootHierarchyStatus::Complete),
            descendants,
            visited,
            unmatched_supertypes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExternalRootHierarchyResolution {
    Workspace(usize),
    ExternalRoot,
    NoMatch,
    Ambiguous,
}

fn resolve_external_root_hierarchy_type(
    raw_name: &str,
    candidate: &CodeUnit,
    imports: &[ImportInfo],
    types_by_fq_name: &HashMap<String, JavaHierarchyTypeBucket>,
    external_root_fqn: &str,
) -> ExternalRootHierarchyResolution {
    // External dependency types are not in the workspace inventory. In this
    // proof, a written wildcard remains a possible route even when an indexed
    // workspace declaration is inaccessible or absent. When none resolves,
    // preserve the existing later java.lang fallback.
    let resolution = resolve_hierarchy_type_with(
        raw_name,
        candidate,
        imports,
        |fq_name| {
            hierarchy_type_index(types_by_fq_name, fq_name)
                .map(HierarchyTypeTarget::Workspace)
                .or_else(|| {
                    (fq_name == external_root_fqn).then_some(HierarchyTypeTarget::ExternalRoot)
                })
        },
        |targets| targets,
    );
    if matches!(resolution, HierarchyTypeResolution::OnDemand(_)) {
        let mut first_route: Option<String> = None;
        for import in imports {
            if import.is_wildcard
                && let Some(path) = non_static_import_path(import)
            {
                let name = path.render_segments(".");
                match &first_route {
                    Some(first) if first != &name => {
                        return ExternalRootHierarchyResolution::Ambiguous;
                    }
                    Some(_) => {}
                    None => first_route = Some(name),
                }
            }
        }
    }
    match resolution {
        HierarchyTypeResolution::Resolved(HierarchyTypeTarget::Workspace(index))
        | HierarchyTypeResolution::OnDemand(HierarchyTypeTarget::Workspace(index)) => {
            ExternalRootHierarchyResolution::Workspace(index)
        }
        HierarchyTypeResolution::Resolved(HierarchyTypeTarget::ExternalRoot)
        | HierarchyTypeResolution::OnDemand(HierarchyTypeTarget::ExternalRoot) => {
            ExternalRootHierarchyResolution::ExternalRoot
        }
        HierarchyTypeResolution::NoMatch => ExternalRootHierarchyResolution::NoMatch,
        HierarchyTypeResolution::AmbiguousWildcard(_) => ExternalRootHierarchyResolution::Ambiguous,
    }
}

fn java_definition_sort_key(
    candidate: &CodeUnit,
    range: Option<&Range>,
) -> (usize, String, String, String, String) {
    let (source, fq_name, signature, kind) =
        brokk_bifrost_core::analyzer::code_unit_index::definition_tie_break_key(candidate);
    (
        range.map_or(usize::MAX, |range| range.start_byte),
        source,
        fq_name,
        signature,
        kind,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HierarchyTypeTarget {
    Workspace(usize),
    ExternalRoot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HierarchyTypeResolution<T> {
    Resolved(T),
    /// A single indexed on-demand binding; external proofs also inspect routes.
    OnDemand(T),
    /// Multiple indexed on-demand bindings compete for the spelling.
    AmbiguousWildcard(Vec<T>),
    NoMatch,
}

/// Resolve one persisted Java supertype spelling through Java's hierarchy
/// tiers. Both the ordinary workspace index and the external-root query use
/// this function; only `target_by_fqn` differs, so import and lexical
/// precedence cannot drift between the two paths.
fn resolve_hierarchy_type_with<T: Copy + PartialEq>(
    raw_name: &str,
    candidate: &CodeUnit,
    imports: &[ImportInfo],
    mut target_by_fqn: impl FnMut(&str) -> Option<T>,
    mut filter_tied_targets: impl FnMut(Vec<T>) -> Vec<T>,
) -> HierarchyTypeResolution<T> {
    let normalized = raw_name.trim();
    if normalized.is_empty() {
        return HierarchyTypeResolution::NoMatch;
    }

    if normalized.contains('.')
        && let Some(target) = target_by_fqn(normalized)
    {
        return HierarchyTypeResolution::Resolved(target);
    }

    let package_name = candidate.package_name();
    resolve_java_type_tiers(|tier| match tier {
        JavaTypeTier::Lexical => {
            for fq_name in lexical_hierarchy_type_names(normalized, candidate) {
                if let Some(target) = target_by_fqn(&fq_name) {
                    return Some(HierarchyTypeResolution::Resolved(target));
                }
            }

            None
        }
        JavaTypeTier::SingleImport => {
            for import in imports {
                let Some(import_path) = non_static_import_path(import) else {
                    continue;
                };
                if import.is_wildcard {
                    continue;
                }
                let Some(imported_name) = import.identifier.as_deref() else {
                    continue;
                };
                if normalized == imported_name {
                    return Some(target_by_fqn(&import_path.render_segments(".")).map_or(
                        HierarchyTypeResolution::NoMatch,
                        HierarchyTypeResolution::Resolved,
                    ));
                }
                if let Some(rest) = normalized
                    .strip_prefix(imported_name)
                    .and_then(|rest| rest.strip_prefix('.'))
                {
                    let nested_fqn = format!("{}.{rest}", import_path.render_segments("."));
                    return Some(target_by_fqn(&nested_fqn).map_or(
                        HierarchyTypeResolution::NoMatch,
                        HierarchyTypeResolution::Resolved,
                    ));
                }
            }

            None
        }
        JavaTypeTier::SamePackage => {
            let same_package_fqn = if package_name.is_empty() {
                normalized.to_string()
            } else {
                format!("{package_name}.{normalized}")
            };
            if let Some(target) = target_by_fqn(&same_package_fqn) {
                return Some(HierarchyTypeResolution::Resolved(target));
            }
            if package_name.is_empty()
                && let Some(target) = target_by_fqn(normalized)
            {
                return Some(HierarchyTypeResolution::Resolved(target));
            }
            None
        }
        JavaTypeTier::OnDemand => {
            let mut targets = Vec::new();
            for import in imports {
                let Some(import_path) = non_static_import_path(import) else {
                    continue;
                };
                if !import.is_wildcard {
                    continue;
                }
                let fqn = format!("{}.{normalized}", import_path.render_segments("."));
                if let Some(target) = target_by_fqn(&fqn)
                    && !targets.contains(&target)
                {
                    targets.push(target);
                }
            }
            // A sole indexed binding keeps master behavior and does not read
            // visibility metadata. Visibility is only needed to break a tie.
            if targets.len() > 1 {
                targets = filter_tied_targets(targets);
            }
            match targets.len() {
                0 => None,
                1 => Some(HierarchyTypeResolution::OnDemand(targets[0])),
                _ => Some(HierarchyTypeResolution::AmbiguousWildcard(targets)),
            }
        }
        JavaTypeTier::JavaLang => {
            target_by_fqn(&format!("java.lang.{normalized}")).map(HierarchyTypeResolution::Resolved)
        }
    })
    .unwrap_or(HierarchyTypeResolution::NoMatch)
}

fn lexical_hierarchy_type_names(normalized: &str, candidate: &CodeUnit) -> Vec<String> {
    if normalized.contains('.') {
        return Vec::new();
    }
    let mut names = Vec::new();
    let package_end = candidate.package_segment_count();
    let type_end = candidate.fq().len().saturating_sub(1);
    let interner = segment_interner();
    for owner_end in (package_end.saturating_add(1)..=type_end).rev() {
        let owner = candidate.fq().prefix(owner_end);
        let target = owner.with_pushed(interner.intern(normalized, SegmentKind::Type));
        names.push(target.display_native(Language::Java, interner));
    }
    names
}

/// Prefer the normal representative when it is accessible, otherwise use an
/// accessible declaration from the same fully qualified name bucket.
fn hierarchy_accessible_type_index<F: JavaHierarchyFact>(
    source: &dyn CodeUnitIndex,
    candidates: &[F],
    types_by_fq_name: &HashMap<String, JavaHierarchyTypeBucket>,
    fq_name: &str,
    importing: &CodeUnit,
) -> Option<usize> {
    let bucket = types_by_fq_name.get(fq_name)?;
    let visible = |index: usize| {
        java_on_demand_type_accessible(
            source,
            Some(importing.package_name()),
            candidates[index].declaration(),
        )
    };
    if visible(bucket.winner) {
        return Some(bucket.winner);
    }
    bucket
        .declarations
        .iter()
        .copied()
        .filter(|&index| visible(index))
        .min_by_key(|&index| {
            java_definition_sort_key(
                candidates[index].declaration(),
                candidates[index].primary_range(),
            )
        })
}

fn hierarchy_type_index(
    types_by_fq_name: &HashMap<String, JavaHierarchyTypeBucket>,
    fq_name: &str,
) -> Option<usize> {
    types_by_fq_name.get(fq_name).map(|bucket| bucket.winner)
}

fn same_source_hierarchy_identity<F: JavaHierarchyFact>(
    resolved: usize,
    descendant: &CodeUnit,
    candidates: &[F],
    types_by_fq_name: &HashMap<String, JavaHierarchyTypeBucket>,
) -> usize {
    let bucket = &types_by_fq_name[&candidates[resolved].declaration().fq_name()];
    crate::same_source_hierarchy_declaration(
        resolved,
        &bucket.declarations,
        descendant,
        candidates,
        JavaHierarchyFact::declaration,
    )
}

#[cfg(test)]
mod metadata_tests {
    use super::*;

    #[test]
    fn interface_fact_requires_complete_agreement() {
        let interface =
            SignatureMetadata::new("interface I {}", Vec::new()).with_class_like_interface(true);
        let class = SignatureMetadata::new("class I {}", Vec::new());
        assert_eq!(
            java_interface_metadata_value(std::slice::from_ref(&interface)),
            Ok(true)
        );
        assert_eq!(
            java_interface_metadata_value(&[interface.clone(), interface.clone()]),
            Ok(true)
        );
        assert_eq!(
            java_interface_metadata_value(&[interface, class]),
            Err(JavaHierarchyFactError::MetadataUnavailable)
        );
        assert_eq!(
            java_interface_metadata_value(&[]),
            Err(JavaHierarchyFactError::MetadataUnavailable)
        );
    }
}
