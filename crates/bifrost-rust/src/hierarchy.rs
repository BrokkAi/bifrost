use crate::graph_support::{
    HierarchyReadContext, RustCargoRouteError, RustFactSource, RustImplHeaderOpen,
    RustImplTraitHeader, RustItemMacroDecided, RustPlacedDeclaration, RustProofCompletion,
    RustRoutedAnswer, is_rust_enum_declaration, is_rust_struct_declaration,
    is_rust_trait_declaration, is_rust_type_alias_declaration, is_rust_union_declaration,
    join_rust_fqn, live_file_at, resolve_imported_export_from_binder, resolve_module_files,
};
pub use crate::header_evidence::{CensusCompleteness, CensusGap, SpellingGap, SpellingSet};
use crate::header_evidence::{Implements, WhichTrait};
use crate::hierarchy_source_context::RustSourceContextIndex;
use crate::imports::{
    resolve_rust_module_path_with_crate, resolve_rust_module_segments_with_crate,
};
use crate::usage::exported_targets_from_files;
use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::parsed_file::SourceImportFact;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::rust_facts::{
    RustCallableSourceFact, RustDeclarationKind, RustGenericParameterSourceFact,
    RustImplSourceFact, RustItemBodyChildSourceFact, RustItemMacroExpansion,
    RustItemMacroSourceFact, RustItemMacroSourcePosition, RustItemSourceFacts, RustMacroTokenTree,
    RustSourceContextKind, RustTraitSourceFact, RustTypeSourceFact, RustTypeSourceShape,
    RustTypeWrapperSourceKind,
};
use brokk_bifrost_core::analyzer::source_facts::{
    SourceDeclaration, SourceDeclarationId, SourceOccurrenceId,
};
use brokk_bifrost_core::analyzer::type_relations::{TypeRelation, TypeRelationKind};
use brokk_bifrost_core::analyzer::usages::model::{ImportBinder, ImportKind};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_core::path_utils::rel_path_string;
use std::mem::size_of;

mod owner_selection;
pub use owner_selection::{
    RustMemberOwnerSelection, RustOwnerSelection, RustOwnerSelectionReason,
    rust_member_owner_selections,
};

/// Whether this source item or any enclosing owner has a generated surface.
/// `None` means the enclosing walk was stopped before it finished.
pub fn enclosing_generated_surface_boundary(
    node: tree_sitter::Node<'_>,
    source: &str,
    keep_going: &dyn Fn() -> bool,
) -> Option<bool> {
    let mut current = Some(crate::syntax::unwrap_attributes(node));
    while let Some(item) = current {
        if !keep_going() {
            return None;
        }
        if crate::resolution::rust_item_has_generated_surface_boundary(item, source) {
            return Some(true);
        }
        current = crate::syntax::parent_outside_attributes(item);
    }
    Some(false)
}

/// The canonical, source-owned inputs to Rust hierarchy resolution for one
/// mounted file. These rows are content-addressed; `declaration_units` is the
/// placement-dependent bridge that retains every source declaration link to a
/// mounted `CodeUnit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustHierarchySourceFacts {
    pub items: RustItemSourceFacts,
    pub types: Vec<RustTypeSourceFact>,
    pub declarations: Vec<SourceDeclaration>,
    pub lexical_identifiers: Vec<(SourceDeclarationId, String)>,
    /// Byte spans indexed by retained declaration identity.
    pub declaration_spans: Vec<(usize, usize)>,
    pub declaration_units: Vec<(SourceDeclarationId, CodeUnit)>,
    pub module_names: HashMap<SourceDeclarationId, String>,
    pub imports: Vec<SourceImportFact>,
    /// Exact impl syntax coordinates, used only to inspect cfg and
    /// attribute admission at query time. Identity remains the declaration id.
    pub impl_spans: HashMap<SourceDeclarationId, (usize, usize)>,
    /// The blob these facts were read for. A reader that parses the file's
    /// current bytes must compare it with those bytes before applying
    /// `impl_spans` or any other coordinate to the tree; facts built without
    /// a blob (parsed fixtures) never match.
    pub blob_oid: Option<git2::Oid>,
}

impl RustHierarchySourceFacts {
    /// Heap bytes owned below this DTO, excluding inline fact storage but
    /// including the vector/map allocation slots and their heap strings. The
    /// result is used only as a bounded-cache weight, so it deliberately
    /// follows the source-fact estimate convention.
    pub fn estimated_retained_bytes(&self) -> usize {
        let declaration_units = self
            .declaration_units
            .iter()
            .map(|(_, unit)| unit.allocated_bytes() - size_of::<CodeUnit>())
            .fold(0usize, usize::saturating_add);
        let module_names = self
            .module_names
            .values()
            .map(|name| allocation_size(name.capacity()))
            .fold(0usize, usize::saturating_add);
        let lexical_identifiers = self
            .lexical_identifiers
            .iter()
            .map(|(_, name)| allocation_size(name.capacity()))
            .fold(0usize, usize::saturating_add);
        let buffer =
            |capacity: usize, element: usize| allocation_size(capacity.saturating_mul(element));
        // The item-source aggregate is shared with refusing source admission.
        // Keep that payload raw until both use one allocation census together.
        self.items
            .estimated_retained_bytes()
            .saturating_add(buffer(
                self.types.capacity(),
                size_of::<RustTypeSourceFact>(),
            ))
            .saturating_add(
                self.types
                    .iter()
                    .map(RustTypeSourceFact::allocated_retained_bytes)
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(buffer(
                self.declarations.capacity(),
                size_of::<SourceDeclaration>(),
            ))
            .saturating_add(buffer(
                self.declaration_units.capacity(),
                size_of::<(SourceDeclarationId, CodeUnit)>(),
            ))
            .saturating_add(buffer(
                self.declaration_spans.capacity(),
                size_of::<(usize, usize)>(),
            ))
            .saturating_add(buffer(
                self.lexical_identifiers.capacity(),
                size_of::<(SourceDeclarationId, String)>(),
            ))
            .saturating_add(lexical_identifiers)
            .saturating_add(declaration_units)
            .saturating_add(brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
                SourceDeclarationId,
                String,
            )>(self.module_names.capacity()))
            .saturating_add(module_names)
            .saturating_add(buffer(
                self.imports.capacity(),
                size_of::<SourceImportFact>(),
            ))
            .saturating_add(
                self.imports
                    .iter()
                    .map(SourceImportFact::allocated_retained_bytes)
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
                SourceDeclarationId,
                (usize, usize),
            )>(self.impl_spans.capacity()))
    }
}

/// How many trait-impl member pairs one workspace's enumeration may record.
///
/// Reaching the cap makes the whole enumeration non-exhaustive rather than
/// truncating it silently: every member then answers
/// [`RustMemberFamily::NotEnumerable`].
const MAX_MEMBER_PAIRS: usize = 2_000_000;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEST_MEMBER_PAIR_LIMIT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_member_pair_limit_for_test<T>(limit: usize, run: impl FnOnce() -> T) -> T {
    struct Reset(Option<usize>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_MEMBER_PAIR_LIMIT.with(|slot| slot.set(self.0));
        }
    }
    let previous = TEST_MEMBER_PAIR_LIMIT.with(|slot| slot.replace(Some(limit)));
    let _reset = Reset(previous);
    run()
}

fn member_pair_limit() -> usize {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(limit) = TEST_MEMBER_PAIR_LIMIT.with(std::cell::Cell::get) {
        return limit;
    }
    MAX_MEMBER_PAIRS
}

/// One member-level family edge: the member at the other end of the edge and
/// the trait or type that declares it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RustMemberFamilyEdge {
    pub member: CodeUnit,
    pub owner: CodeUnit,
}

/// What this index can state about one Rust method's trait family.
///
/// Rust writes the relation down: `impl Trait for Type` names both ends, and
/// [`RustHierarchyIndex::build`] resolves both through the file's import
/// binders. The member family is that same proof read one level down -- which
/// method of the impl block answers each method the trait declares -- so an
/// edge exists only inside a resolved trait-impl edge, never where two method
/// names merely agree.
#[derive(Clone, Debug)]
pub enum RustMemberFamily {
    /// The member is not a trait method and not a member of a trait impl, so
    /// it has no trait family to state. An inherent method and a free function
    /// both land here.
    NotTracked,
    /// The member belongs to a trait whose implementations this pass could not
    /// enumerate exhaustively: a blanket impl, an impl for a type the resolver
    /// could not name, an impl whose trait reference did not resolve, or a
    /// workspace-wide failure (a file that did not parse, the pair cap).
    NotEnumerable {
        implements: Vec<RustMemberFamilyEdge>,
        implemented_by: Vec<RustMemberFamilyEdge>,
        reason: brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason,
    },
    /// The complete family over the indexed workspace: the trait methods this
    /// member implements, and the members that implement it.
    Proven {
        implements: Vec<RustMemberFamilyEdge>,
        implemented_by: Vec<RustMemberFamilyEdge>,
    },
}

/// The forward declaration relationship of one Rust impl member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustMemberImplements {
    NotTracked,
    NotEnumerable(Vec<RustMemberFamilyEdge>),
    Proven(Vec<RustMemberFamilyEdge>),
}

pub struct RustHierarchyIndex {
    pub direct_ancestors: HashMap<CodeUnit, Vec<CodeUnit>>,
    pub direct_descendants: HashMap<CodeUnit, HashSet<CodeUnit>>,
    pub relations: Vec<TypeRelation>,
    /// Trait-impl member -> the trait methods it implements.
    member_implements: HashMap<CodeUnit, Vec<RustMemberFamilyEdge>>,
    /// Trait method -> the trait-impl members that implement it. Built by
    /// indexing the same pair vector `member_implements` is built from, so the
    /// two directions cannot disagree.
    member_implemented_by: HashMap<CodeUnit, Vec<RustMemberFamilyEdge>>,
    /// Every member whose family this pass enumerated, mapped to the trait
    /// whose implementation set decides whether that enumeration is
    /// exhaustive. A trait method maps to its own trait; a trait-impl member
    /// maps to the trait its impl block names.
    member_trait: HashMap<CodeUnit, CodeUnit>,
    /// Traits whose implementation set this pass could not enumerate
    /// exhaustively. Every member on either end of such a trait answers
    /// [`RustMemberFamily::NotEnumerable`].
    unenumerable_traits: HashSet<CodeUnit>,
    /// Source alternatives whose ownership or callable shape cannot certify
    /// a method table. These are tracked failures, not non-trait methods.
    unenumerable_members: HashSet<CodeUnit>,
    /// Whether the pass saw the whole workspace. False when a file did not
    /// read or parse, or the pair cap fired, in which case no member's family
    /// can be stated as exhaustive.
    enumeration_complete: bool,
}

impl RustHierarchyIndex {
    /// One member's complete trait family, or the honest reason this index
    /// cannot state it.
    pub fn member_family(&self, member: &CodeUnit) -> RustMemberFamily {
        use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
        let owning_trait = self.member_trait.get(member);
        let reason = if self.unenumerable_members.contains(member) {
            Some(MemberFamilyReason::OwnerUnknown)
        } else if !self.enumeration_complete
            || owning_trait.is_some_and(|owner| self.unenumerable_traits.contains(owner))
        {
            Some(MemberFamilyReason::HierarchyTruncated)
        } else {
            None
        };
        if owning_trait.is_none() && reason.is_none() {
            return RustMemberFamily::NotTracked;
        }
        let implements = self
            .member_implements
            .get(member)
            .cloned()
            .unwrap_or_default();
        let implemented_by = self
            .member_implemented_by
            .get(member)
            .cloned()
            .unwrap_or_default();
        match reason {
            Some(reason) => RustMemberFamily::NotEnumerable {
                implements,
                implemented_by,
                reason,
            },
            None => RustMemberFamily::Proven {
                implements,
                implemented_by,
            },
        }
    }
}

/// One declaration's own placed coordinates: its file, that file's blob, and
/// its declaration ids there.
///
/// A `CodeUnit` can be declared more than once in a file -- the same item under
/// two `cfg`s, or two members that share a unit -- so this keeps every link
/// rather than picking one, exactly as `rust_trait_for_impl_member` does.
fn declaration_sites_of(
    rust: &dyn RustFactSource,
    unit: &CodeUnit,
) -> Result<Vec<RustPlacedDeclaration>, RustCargoRouteError> {
    declaration_sites_of_while(rust, unit, &|| true)
}

fn declaration_sites_of_while(
    rust: &dyn RustFactSource,
    unit: &CodeUnit,
    keep_going: &dyn Fn() -> bool,
) -> Result<Vec<RustPlacedDeclaration>, RustCargoRouteError> {
    check_census(keep_going)?;
    // These persisted declaration coordinates cannot distinguish two mounts
    // of the same source declaration.
    if unit.has_multiple_rust_placements() {
        return Err(RustCargoRouteError::Unavailable);
    }
    let blob = rust
        .live_blobs()
        .oid_for_path(unit.source())
        .ok_or(RustCargoRouteError::Unavailable)?;
    let rel_path = rel_path_string(unit.source());
    let facts = rust.canonical_rust_hierarchy_source_facts(unit.source(), keep_going)?;
    let mut sites = Vec::new();
    for (declaration, candidate) in &facts.declaration_units {
        check_census(keep_going)?;
        if candidate == unit.physical_unit() {
            sites.push(RustPlacedDeclaration {
                rel_path: rel_path.clone(),
                blob,
                declaration: declaration.get(),
            });
        }
    }
    Ok(sites)
}

/// Project one physical declaration unit to its unique selected placement in
/// `rust.code_units()`. Fails closed with [`RustCargoRouteError::Unavailable`]
/// if the declaration is unplaced or has multiple placements that cannot be
/// attributed from its physical coordinate alone.
fn placed_unit_of(
    physical: &CodeUnit,
    declarations: &[CodeUnit],
) -> Result<CodeUnit, RustCargoRouteError> {
    let key = physical.physical_declaration_key();
    let mut placed = declarations
        .iter()
        .filter(|unit| unit.physical_declaration_key() == key);
    let unit = placed.next().ok_or(RustCargoRouteError::Unavailable)?;
    if placed.next().is_some() {
        return Err(RustCargoRouteError::Unavailable);
    }
    Ok(unit.clone())
}

#[cfg(test)]
mod placement_projection_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::{fq_name::FqName, model::CodeUnitType};
    use std::sync::Arc;

    #[test]
    fn hierarchy_named_candidates_require_unique_physical_placement() {
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            "src/lib.rs",
        );
        let physical = CodeUnit::new(file.clone(), CodeUnitType::Class, "a", "Item");
        let unrelated = CodeUnit::new(file, CodeUnitType::Class, "b", "Item");
        let placed = |key| {
            physical.with_rust_placement(
                key,
                Arc::from("crate"),
                FqName::new(),
                FqName::new(),
                true,
                physical.fq().clone(),
                physical.package_segment_count(),
            )
        };
        let first = placed([1; 32]);
        let second = placed([2; 32]);
        assert_eq!(
            placed_unit_of(&physical, &[unrelated, first.clone()]).unwrap(),
            first
        );
        assert!(matches!(
            placed_unit_of(&physical, &[first, second]),
            Err(RustCargoRouteError::Unavailable)
        ));
        assert!(matches!(
            placed_unit_of(&physical, &[]),
            Err(RustCargoRouteError::Unavailable)
        ));
    }
}

/// The placed `CodeUnit`s that placed declarations declare.
///
/// The file a row names is the one unit's file; a blob mounted at another path
/// as well does not answer for it. Each physical declaration is projected to
/// its unique selected placement so relocated traits and types keep their
/// mounted identity, failing closed when placement is ambiguous. The result is
/// this call's own; nothing is retained.
fn units_at_declarations(
    rust: &dyn RustFactSource,
    sites: &[RustPlacedDeclaration],
    keep_going: &dyn Fn() -> bool,
) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
    let mut declarations = HashMap::default();
    units_at_declarations_with_cache(rust, sites, keep_going, &mut declarations)
}

fn units_at_declarations_with_cache(
    rust: &dyn RustFactSource,
    sites: &[RustPlacedDeclaration],
    keep_going: &dyn Fn() -> bool,
    declarations: &mut HashMap<(ProjectFile, String), Vec<CodeUnit>>,
) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
    let mut units = Vec::new();
    for site in sites {
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        let Some(file) = live_file_at(rust, site.blob, &site.rel_path) else {
            continue;
        };
        let facts = rust.canonical_rust_hierarchy_source_facts(&file, keep_going)?;
        for (candidate, physical) in &facts.declaration_units {
            if candidate.get() == site.declaration {
                let complete = declarations
                    .entry((physical.source().clone(), physical.identifier().to_owned()))
                    .or_insert_with(|| {
                        rust.code_units()
                            .declarations_named(physical.source(), physical.identifier())
                    });
                units.push(placed_unit_of(physical, complete)?);
            }
        }
    }
    Ok(units)
}

/// The traits one type declaration implements.
///
/// Read per demand from the trait-implementation rows crate derivation already
/// bound, seeked on the subject index. The cost is the number of impls of the
/// asked type, not the size of the workspace.
pub fn rust_direct_ancestors(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    keep_going: &dyn Fn() -> bool,
) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
    let answer = rust_direct_ancestors_answer(rust, token, unit, keep_going)?;
    if answer.value.complete && matches!(answer.completion, RustProofCompletion::Complete) {
        Ok(answer.value.value)
    } else {
        Err(RustCargoRouteError::Unavailable)
    }
}

/// Keep proven hierarchy edges when an unrelated alias or counterpart is open.
/// Callers must pass a Rust type subject; any other unit answers Open.
pub fn rust_direct_ancestors_answer(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    keep_going: &dyn Fn() -> bool,
) -> Result<
    crate::graph_support::RustProofAnswer<RustRoutedAnswer<Vec<CodeUnit>>>,
    RustCargoRouteError,
> {
    use crate::graph_support::{RustProofAnswer, RustProofCause, RustProofCompletion};
    let reasons = generated_surface_reasons(rust, unit, keep_going)?;
    check_census(keep_going)?;
    let union_root = is_rust_union_declaration(rust, unit)?;
    check_census(keep_going)?;
    let mut causes = reasons.into_iter().map(RustProofCause::GeneratedSurface);
    let mut completion = if union_root {
        RustProofCompletion::Open {
            first: RustProofCause::UnsupportedUnionRoot,
            rest: causes.collect(),
        }
    } else if let Some(first) = causes.next() {
        RustProofCompletion::Open {
            first,
            rest: causes.collect(),
        }
    } else {
        RustProofCompletion::Complete
    };
    // No workspace-wide absence certificate exists for macro-generated impls.
    // Keep this before the alias return: aliases are type subjects too.
    let boundary = RustProofCause::GeneratedSurface(
        crate::graph_support::RustGeneratedSurfaceReason::UnexpandedImplBoundary,
    );
    match &mut completion {
        RustProofCompletion::Complete => {
            completion = RustProofCompletion::Open {
                first: boundary,
                rest: Vec::new(),
            };
        }
        RustProofCompletion::Open { rest, .. } => rest.push(boundary),
    }
    // The hierarchy is keyed by the type, not by a name for it. An alias is a
    // name, so it has no ancestors of its own: `impl Trait for WorkerAlias`
    // makes `Worker` implement the trait, and asking the alias must say
    // nothing rather than answer for the type it denotes.
    if canonical_rust_hierarchy_type(rust, token, unit.clone())?.as_ref() != Some(unit) {
        return Ok(RustProofAnswer {
            value: RustRoutedAnswer::complete(Vec::new()),
            completion,
        });
    }

    // The rows name whichever spelling the `impl` wrote, so a type reached
    // through an alias is recorded under the alias. The descendant direction
    // canonicalises its answers; this direction has to canonicalise its
    // question, which means asking under every alias that denotes this type
    // as well as under the type itself.
    let mut subjects = vec![unit.clone()];
    let mut complete = true;
    match aliases_denoting(rust, token, unit, keep_going) {
        Ok(aliases) => {
            subjects.extend(aliases.value);
            complete &= aliases.complete;
        }
        Err(RustCargoRouteError::Unavailable) => complete = false,
        Err(error) => return Err(error),
    }

    let mut counterparts = Vec::new();
    for subject in &subjects {
        let sites = match declaration_sites_of(rust, subject) {
            Ok(sites) => sites,
            Err(RustCargoRouteError::Unavailable) => {
                complete = false;
                continue;
            }
            Err(error) => return Err(error),
        };
        for declaration in sites {
            match rust.rust_traits_implemented_by_proof(&declaration) {
                Ok(answer) => {
                    if !matches!(answer.completion, RustProofCompletion::Complete) {
                        completion.merge(answer.completion);
                    }
                    counterparts.extend(answer.value);
                }
                Err(RustCargoRouteError::Unavailable) => complete = false,
                Err(error) => return Err(error),
            }
        }
    }
    let mut ancestors = Vec::new();
    let mut declarations = HashMap::default();
    for counterpart in &counterparts {
        match units_at_declarations_with_cache(
            rust,
            std::slice::from_ref(counterpart),
            keep_going,
            &mut declarations,
        ) {
            Ok(rows) => ancestors.extend(rows),
            Err(RustCargoRouteError::Unavailable) => complete = false,
            Err(error) => return Err(error),
        }
    }
    ancestors.sort();
    ancestors.dedup();
    Ok(RustProofAnswer {
        value: RustRoutedAnswer {
            value: ancestors,
            complete,
        },
        completion,
    })
}

/// The recorded generated-surface facts for a declaration in the selected world.
pub fn generated_surface_reasons(
    rust: &dyn RustFactSource,
    unit: &CodeUnit,
    keep_going: &dyn Fn() -> bool,
) -> Result<Vec<crate::graph_support::RustGeneratedSurfaceReason>, RustCargoRouteError> {
    use crate::graph_support::RustGeneratedSurfaceReason;
    let properties = rust.declaration_source_properties(unit.source(), keep_going)?;
    let Some(rows) = properties.get(&unit.physical_declaration_key()) else {
        return Ok(vec![RustGeneratedSurfaceReason::MissingProperty]);
    };
    if rows.is_empty() {
        return Ok(vec![RustGeneratedSurfaceReason::MissingProperty]);
    }
    let mut reasons = Vec::new();
    if rows.iter().any(|property| property.generated_surface) {
        reasons.push(RustGeneratedSurfaceReason::GeneratedSurface);
    }
    if rows.iter().any(|property| property.kind != rows[0].kind) {
        reasons.push(RustGeneratedSurfaceReason::AmbiguousDeclarationKind);
    }
    Ok(reasons)
}

/// The type aliases that denote one type.
///
/// Bounded by the rows: an alias that never writes the type's name cannot
/// denote it, and a file with no alias item declares none, so only files that
/// satisfy both are read. Aliases are rare enough that this is usually empty.
fn aliases_denoting(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    keep_going: &dyn Fn() -> bool,
) -> Result<RustRoutedAnswer<Vec<CodeUnit>>, RustCargoRouteError> {
    let live = rust.live_blobs();
    let mut denoting = Vec::new();
    let mut complete = true;
    for blob in rust.rust_alias_blobs_mentioning(unit.identifier())? {
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        for file in live.paths_for_oid(blob) {
            let properties = match rust.declaration_source_properties(&file, keep_going) {
                Ok(properties) => properties,
                Err(RustCargoRouteError::Unavailable) => {
                    complete = false;
                    continue;
                }
                Err(error) => return Err(error),
            };
            for candidate in rust.code_units().declarations(&file) {
                let physical = candidate.physical_declaration_key();
                if physical.as_unit() == unit.physical_unit()
                    || !properties.get(&physical).is_some_and(|rows| {
                        rows.iter()
                            .any(|property| property.kind == RustDeclarationKind::TypeAlias)
                    })
                {
                    continue;
                }
                match canonical_rust_hierarchy_type(rust, token, candidate.clone()) {
                    Ok(Some(resolved)) if &resolved == unit => denoting.push(candidate),
                    Ok(_) => {}
                    Err(RustCargoRouteError::Unavailable) => complete = false,
                    Err(error) => return Err(error),
                }
            }
        }
    }
    denoting.sort();
    denoting.dedup();
    Ok(RustRoutedAnswer {
        value: denoting,
        complete,
    })
}

/// The implementing types a trait's rows name, each mapped to the type it
/// finally denotes.
///
/// `impl Trait for TypedModel` where `TypedModel` is an alias for
/// `Graph<TypedFact, Box<dyn TypedOp>>` names the alias in the rows, because
/// that is what the source wrote. The hierarchy answer is about the type, so
/// the alias is followed the same way the workspace pass followed it, through
/// `canonical_rust_hierarchy_type`. Without this the reader and the pass
/// disagree about `SpecialOps`, which is implemented for the alias in one
/// crate and asked about by the canonical type in another.
fn canonical_units(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    units: Vec<CodeUnit>,
) -> Result<HashSet<CodeUnit>, RustCargoRouteError> {
    let mut canonical = HashSet::default();
    for unit in units {
        if let Some(resolved) = canonical_rust_hierarchy_type(rust, token, unit)? {
            canonical.insert(resolved);
        }
    }
    Ok(canonical)
}

/// The types that implement one trait declaration. The reverse direction of
/// [`rust_direct_ancestors`], seeked on the trait index.
pub fn rust_direct_descendants(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    keep_going: &dyn Fn() -> bool,
) -> Result<crate::graph_support::RustProofAnswer<HashSet<CodeUnit>>, RustCargoRouteError> {
    let mut counterparts = Vec::new();
    let mut completion = RustProofCompletion::Complete;
    for declaration in declaration_sites_of(rust, unit)? {
        let answer = rust.rust_types_implementing_proof(&declaration)?;
        completion.merge(answer.completion);
        counterparts.extend(answer.value);
    }
    Ok(crate::graph_support::RustProofAnswer {
        value: canonical_units(
            rust,
            token,
            units_at_declarations(rust, &counterparts, keep_going)?,
        )?,
        completion,
    })
}

/// One Rust member's family: the trait member it answers, or the impl members
/// that answer it.
///
/// Answered per demand rather than out of a workspace map. The bound comes
/// from the question: only the member's own file, the owning trait's file and
/// the files the trait-implementation rows place an impl of that trait in can
/// contribute a pair, so those are the files read.
///
/// The one fact that bound set cannot carry is the workspace-wide one: an
/// `impl Trait for Type` whose trait reference never bound has no row in the
/// relation to be found by, and it still means the trait's implementations are
/// not exhaustively known. The unresolved inventory also covers structural
/// subjects without nominal rows, so it is queried for every visible spelling.
/// Enumerate trait spellings, stopping when the census is cancelled.
pub type TraitSpellings<'a> =
    dyn Fn(&CodeUnit, &dyn Fn() -> bool) -> Result<SpellingSet, RustCargoRouteError> + 'a;

pub fn rust_member_family_of(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    member: &CodeUnit,
    trait_spellings: &TraitSpellings<'_>,
) -> Result<RustMemberFamily, RustCargoRouteError> {
    rust_member_family_of_while(rust, token, member, trait_spellings, &|| true)
}

pub fn rust_member_family_of_while(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    member: &CodeUnit,
    trait_spellings: &TraitSpellings<'_>,
    keep_going: &dyn Fn() -> bool,
) -> Result<RustMemberFamily, RustCargoRouteError> {
    let mut headers = rust.hierarchy_read_context(keep_going);
    Ok(
        rust_member_family_and_setup_of_while(rust, &mut *headers, token, member, trait_spellings)?
            .0,
    )
}

/// [`rust_member_family_of_while`], and whether an unavailable setup read (the
/// bound-impl or macro inventory) left the census open. The caller reports that
/// as the operational stop the read itself is (#17938).
///
/// `headers` is the request's context: the owning-trait read and every
/// residual impl header of the family walk share its single operation and its
/// cancellation, and the caller reads `headers.operational_gap()` afterwards to
/// render the request's reason.
pub fn rust_member_family_and_setup_of_while<'a>(
    rust: &dyn RustFactSource,
    headers: &mut dyn HierarchyReadContext<'a>,
    token: QueryToken<'_>,
    member: &CodeUnit,
    trait_spellings: &TraitSpellings<'_>,
) -> Result<(RustMemberFamily, bool), RustCargoRouteError> {
    let keep_going = headers.keep_going();
    check_census(keep_going)?;
    // A member whose own declaration properties cannot be read tells us nothing
    // about an owning trait, but that is not a failed question: the walk over
    // its own file is exactly what the workspace pass did with it, and it
    // answers. Only a genuine read failure propagates. An unproved header is
    // the same: the member's own impl is walked below and reports itself open.
    let (owning_trait, owner_completion) = match owning_trait_of_member_while(rust, headers, member)
    {
        Ok(answer) => (
            match answer.value {
                RustImplMemberTrait::Workspace(unit) => Some(unit),
                _ => None,
            },
            answer.completion,
        ),
        Err(RustCargoRouteError::Unavailable) => (None, RustProofCompletion::Complete),
        Err(error) => return Err(error),
    };
    check_census(keep_going)?;
    if let Some(owning_trait) = owning_trait {
        // An unavailable inventory read leaves the census open rather than
        // failing the question: the member's and trait's own files, and every
        // file the rows that did read name, can still establish edges.
        // Cancellation propagates, and store failures were recorded where
        // they occurred (#17938).
        let plan_answer =
            TraitImplPlan::read_partial(rust, &owning_trait, trait_spellings, keep_going)?;
        let (plan, mut inventory_complete) = plan_answer.value;
        let (namings, macros_complete) = macro_namings(rust, &plan.spellings, keep_going)?;
        inventory_complete &= macros_complete;
        let setup_unavailable = !inventory_complete;
        inventory_complete &= matches!(plan_answer.completion, RustProofCompletion::Complete)
            && matches!(owner_completion, RustProofCompletion::Complete);
        check_census(keep_going)?;
        // Read the member and trait files first, then every remaining file:
        // an open inventory can still contain established later edges.
        let mut rest: Vec<ProjectFile> = plan.files().chain(namings.keys().cloned()).collect();
        rest.push(owning_trait.source().clone());
        rest.retain(|file| file != member.source() && file != owning_trait.source());
        rest.sort();
        rest.dedup();
        let mut files = vec![member.source().clone()];
        if owning_trait.source() != member.source() {
            files.push(owning_trait.source().clone());
        }
        files.extend(rest);
        return RustHierarchyIndex::trait_member_family(
            rust,
            token,
            headers,
            &owning_trait,
            member,
            &files,
            &plan,
            &namings,
            inventory_complete,
        )
        .map(|family| (family, setup_unavailable));
    }

    // No owning trait resolved. Either the member joins no trait family at all,
    // or it sits in an `impl Trait for Type` whose trait reference did not
    // resolve -- and those are opposite answers. The first is a complete
    // answer, the second is a member whose family is real but unattributable,
    // and calling it complete would let dispatch drop a target.
    //
    // A member that is in no impl at all is the overwhelmingly common case --
    // every free function, every struct, every inherent method -- and its own
    // file settles it without any walk.
    if !member_is_declared_in_an_impl_while(rust, member, keep_going)? {
        check_census(keep_going)?;
        return Ok((RustMemberFamily::NotTracked, false));
    }
    let files = [member.source().clone()];
    let index = RustHierarchyIndex::read_over_while(rust, token, headers, &files)?;
    let family = index.member_family(member);
    let family = if matches!(owner_completion, RustProofCompletion::Complete) {
        family
    } else {
        let (implements, implemented_by) = match family {
            RustMemberFamily::Proven {
                implements,
                implemented_by,
            }
            | RustMemberFamily::NotEnumerable {
                implements,
                implemented_by,
                ..
            } => (implements, implemented_by),
            RustMemberFamily::NotTracked => (Vec::new(), Vec::new()),
        };
        RustMemberFamily::NotEnumerable { implements, implemented_by, reason: brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason::CoverageIncomplete }
    };
    Ok((family, false))
}

/// Resolve only the declaration implemented by an authored impl member.
///
/// This is an inspection entry point without a request: it cannot be
/// cancelled. A request uses [`rust_member_implements_of_while`].
pub fn rust_member_implements_of(
    rust: &dyn RustFactSource,
    member: &CodeUnit,
) -> Result<RustMemberImplements, RustCargoRouteError> {
    let keep_going: &dyn Fn() -> bool = &|| true;
    let mut headers = rust.hierarchy_read_context(keep_going);
    rust_member_implements_of_while(rust, &mut *headers, member)
}

/// [`rust_member_implements_of`] for the request whose context is `headers`;
/// the caller reads `headers.operational_gap()` afterwards to render the
/// request's reason.
pub fn rust_member_implements_of_while<'a>(
    rust: &dyn RustFactSource,
    headers: &mut dyn HierarchyReadContext<'a>,
    member: &CodeUnit,
) -> Result<RustMemberImplements, RustCargoRouteError> {
    let keep_going = headers.keep_going();
    if member_is_declared_in_a_trait_while(rust, member, keep_going)?
        || !member_is_declared_in_an_impl_while(rust, member, keep_going)?
    {
        return Ok(RustMemberImplements::NotTracked);
    }
    // The persisted impl-row lookup records no module or re-export dependency,
    // so the header is read natively instead of taking a row.
    let RustImplMemberTrait::Workspace(owning_trait) =
        rust_impl_member_trait_while(rust, headers, member)?
    else {
        // An external, unowned or unproved header all leave the family not
        // enumerable; an unproved one is open rather than external.
        let facts = rust.canonical_rust_hierarchy_source_facts(member.source(), keep_going)?;
        let declarations = member_declarations(&facts, member);
        return Ok(
            if facts.items.impls.iter().any(|implementation| {
                implementation.trait_type.is_some()
                    && declares_any(&implementation.body_children, &declarations)
            }) {
                RustMemberImplements::NotEnumerable(Vec::new())
            } else {
                RustMemberImplements::NotTracked
            },
        );
    };
    let mut builder = RustHierarchyBuilder {
        census_keep_going: Some(keep_going),
        enumeration_complete: true,
        ..RustHierarchyBuilder::default()
    };
    let trait_facts =
        rust.canonical_rust_hierarchy_source_facts(owning_trait.source(), keep_going)?;
    let mut trait_index = RustHierarchyFileIndex::new(
        rust,
        owning_trait.source(),
        trait_facts.as_ref(),
        keep_going,
    )?;
    retain_rust_placement(&mut trait_index, &owning_trait);
    builder.record_trait_methods(&trait_index)?;

    let member_facts = if member.source() == owning_trait.source() {
        trait_facts
    } else {
        rust.canonical_rust_hierarchy_source_facts(member.source(), keep_going)?
    };
    let mut member_index =
        RustHierarchyFileIndex::new(rust, member.source(), member_facts.as_ref(), keep_going)?;
    retain_rust_placement(&mut member_index, member);
    let declarations = member_declarations(&member_facts, member);
    for implementation in &member_facts.items.impls {
        if declares_any(&implementation.body_children, &declarations)
            && member_index
                .contexts
                .is_primary(&member_facts, implementation.context)?
        {
            builder.record_forward_impl_of(&member_index, implementation, &owning_trait);
        }
    }
    // The owning trait is established, so a missing pairing for this impl
    // member is incomplete rather than an untracked inherent item.
    Ok(
        match builder.finish_while(keep_going)?.member_family(member) {
            RustMemberFamily::Proven { implements, .. } => RustMemberImplements::Proven(implements),
            RustMemberFamily::NotEnumerable { implements, .. } => {
                RustMemberImplements::NotEnumerable(implements)
            }
            RustMemberFamily::NotTracked => RustMemberImplements::NotEnumerable(Vec::new()),
        },
    )
}

/// One trait's impls as its crate rows state them, grouped by the live file
/// each impl is in.
///
/// Resolving an impl header is most of what a member walk costs, and the rows
/// have already resolved every header crate derivation could bind. So an impl
/// the rows bind to the trait is taken from the row -- its trait is known and
/// its subject is the row's -- and no other impl header needs resolving
/// unless it could still name the trait: one spelled as the trait's rows spell
/// it that no row binds to the trait. Those are the impls recorded as
/// unresolved under the trait's spelling, impls whose subject has no nominal
/// path (a blanket `impl<T> Trait for T` has no row at all), and any impl whose
/// row the derivation could not bridge to its source declaration.
struct TraitImplPlan {
    /// Impl items bound to the trait, by source declaration, with the subject
    /// the row bound; `None` when the rows disagree or could not bridge it.
    bound: HashMap<ProjectFile, HashMap<u32, Option<RustPlacedDeclaration>>>,
    /// Every other file the rows place an impl of the trait, or of its
    /// spelling, in.
    other_files: HashSet<ProjectFile>,
    /// All visible trait spellings plus those recorded in bound impl rows.
    spellings: HashSet<String>,
    /// The request's placement memo, shared by every consumer of the plan.
    mounts: std::cell::RefCell<crate::graph_support::MountMemo>,
}

impl TraitImplPlan {
    /// Read independent inventory sources even after one becomes unavailable.
    fn read_partial(
        rust: &dyn RustFactSource,
        trait_unit: &CodeUnit,
        trait_spellings: &TraitSpellings<'_>,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<crate::graph_support::RustProofAnswer<(Self, bool)>, RustCargoRouteError> {
        check_census(keep_going)?;
        let mut complete = true;
        let mut completion = RustProofCompletion::Complete;
        let mut plan = Self {
            bound: HashMap::default(),
            other_files: HashSet::default(),
            spellings: std::iter::once(trait_unit.identifier().to_string()).collect(),
            mounts: Default::default(),
        };
        // A partial census keeps the names it read and opens the census.
        match trait_spellings(trait_unit, keep_going) {
            Ok(set) => {
                if set.census != CensusCompleteness::Complete {
                    complete = false;
                }
                plan.spellings.extend(set.names);
            }
            Err(RustCargoRouteError::Cancelled) => return Err(RustCargoRouteError::Cancelled),
            Err(RustCargoRouteError::Unavailable) => complete = false,
        }
        check_census(keep_going)?;
        let declarations = census_read(
            &mut complete,
            declaration_sites_of_while(rust, trait_unit, keep_going),
        )?
        .unwrap_or_default();
        for declaration in declarations {
            check_census(keep_going)?;
            // The spellings of the sites that read are kept when another
            // site's read is unavailable.
            if let Some(spellings) =
                census_read(&mut complete, rust.rust_trait_impl_spellings(&declaration))?
            {
                plan.spellings.extend(spellings);
            }
            // TraitImplPlan is a proof consumer: the impls it binds and the
            // files it nominates are what the selected build proves.
            let Some(rows) =
                census_read(&mut complete, rust.rust_trait_impl_rows_proof(&declaration))?
            else {
                continue;
            };
            completion.merge(rows.completion);
            for row in rows.value {
                check_census(keep_going)?;
                let Some(file) = live_file_at(rust, row.impl_blob, &row.impl_rel_path) else {
                    continue;
                };
                let Some(impl_declaration) = row.impl_declaration else {
                    plan.other_files.insert(file);
                    continue;
                };
                let subjects = plan.bound.entry(file).or_default();
                match subjects.get(&impl_declaration) {
                    None => {
                        subjects.insert(impl_declaration, row.subject);
                    }
                    Some(existing) if *existing != row.subject => {
                        subjects.insert(impl_declaration, None);
                    }
                    Some(_) => {}
                }
            }
        }
        let mut spellings: Vec<_> = plan.spellings.iter().collect();
        spellings.sort_unstable();
        for spelling in spellings {
            check_census(keep_going)?;
            if let Some(unresolved) = census_read(
                &mut complete,
                rust.rust_unresolved_trait_impl_files(spelling),
            )? {
                for row in unresolved {
                    check_census(keep_going)?;
                    plan.other_files
                        .extend(live_file_at(rust, row.impl_blob, &row.impl_rel_path));
                }
            }
        }
        check_census(keep_going)?;
        Ok(crate::graph_support::RustProofAnswer {
            value: (plan, complete),
            completion,
        })
    }

    fn files(&self) -> impl Iterator<Item = ProjectFile> + '_ {
        self.bound.keys().chain(self.other_files.iter()).cloned()
    }
}

/// Why one file's item macros could expand to an impl of the asked trait: the
/// file writes one of its spellings inside a macro token tree (`None`), or it
/// writes the name of a macro defined in a file that does (`Some`, with the
/// macro and its defining files).
type MacroNaming = Option<(String, Vec<ProjectFile>)>;

/// Every live file whose item macros could expand to an impl of a trait with
/// these spellings, and why. An `impl` a macro expands to is not an item until
/// the macro is replayed, and replay reads only an invocation's own tokens, so
/// no fact and no row describes one; these files are where it could come from.
/// The result lives for one question.
///
/// Each spelling is read on its own, as the fact source reads them, so rows
/// from the spellings that read survive one that is unavailable; the flag is
/// false when any did not.
fn macro_namings(
    rust: &dyn RustFactSource,
    spellings: &HashSet<String>,
    keep_going: &dyn Fn() -> bool,
) -> Result<(HashMap<ProjectFile, Vec<MacroNaming>>, bool), RustCargoRouteError> {
    check_census(keep_going)?;
    let mut names: Vec<String> = spellings.iter().cloned().collect();
    names.sort();
    let mut complete = true;
    let mut rows = Vec::new();
    for name in names {
        check_census(keep_going)?;
        rows.extend(
            census_read(
                &mut complete,
                rust.rust_macro_expansion_blobs(std::slice::from_ref(&name)),
            )?
            .unwrap_or_default(),
        );
    }
    rows.sort();
    rows.dedup();
    let live = rust.live_blobs();
    let mut namings: HashMap<ProjectFile, Vec<MacroNaming>> = HashMap::default();
    for row in rows {
        check_census(keep_going)?;
        let naming = row
            .via
            .map(|(name, defining)| (name, live.paths_for_oid(defining)));
        for file in live.paths_for_oid(row.blob) {
            check_census(keep_going)?;
            namings.entry(file).or_default().push(naming.clone());
        }
    }
    Ok((namings, complete))
}

/// Whether a declaration is a direct member of some `impl` block in its own
/// file.
///
/// Read from the member's own source facts, which the reader has already
/// loaded: no resolution, no walk, no other file.
fn member_is_declared_in_an_impl_while(
    rust: &dyn RustFactSource,
    member: &CodeUnit,
    keep_going: &dyn Fn() -> bool,
) -> Result<bool, RustCargoRouteError> {
    check_census(keep_going)?;
    let facts = rust.canonical_rust_hierarchy_source_facts(member.source(), keep_going)?;
    Ok(member_is_direct_child_of(
        &facts,
        member,
        facts
            .items
            .impls
            .iter()
            .map(|impl_fact| impl_fact.body_children.as_slice()),
    ))
}

/// Whether a declaration is a direct member of some `trait` body in its own
/// file. The same read as [`member_is_declared_in_an_impl_while`], for the other
/// item that owns members.
fn member_is_declared_in_a_trait_while(
    rust: &dyn RustFactSource,
    member: &CodeUnit,
    keep_going: &dyn Fn() -> bool,
) -> Result<bool, RustCargoRouteError> {
    check_census(keep_going)?;
    let facts = rust.canonical_rust_hierarchy_source_facts(member.source(), keep_going)?;
    Ok(member_is_direct_child_of(
        &facts,
        member,
        facts
            .items
            .traits
            .iter()
            .map(|trait_fact| trait_fact.body_children.as_slice()),
    ))
}

fn member_is_direct_child_of<'facts>(
    facts: &'facts RustHierarchySourceFacts,
    member: &CodeUnit,
    mut owner_children: impl Iterator<Item = &'facts [RustItemBodyChildSourceFact]>,
) -> bool {
    let declarations = member_declarations(facts, member);
    owner_children.any(|children| declares_any(children, &declarations))
}

/// The source declarations in its own file that link to one unit.
fn member_declarations(
    facts: &RustHierarchySourceFacts,
    member: &CodeUnit,
) -> HashSet<SourceDeclarationId> {
    facts
        .declaration_units
        .iter()
        .filter_map(|(declaration, unit)| (unit == member.physical_unit()).then_some(*declaration))
        .collect()
}

fn declares_any(
    children: &[RustItemBodyChildSourceFact],
    declarations: &HashSet<SourceDeclarationId>,
) -> bool {
    children
        .iter()
        .filter_map(|child| child.declaration)
        .any(|child| declarations.contains(&child))
}

/// The trait one member belongs to, whether it declares the member or answers
/// it.
///
/// A trait's own method is owned by the trait whose body declares it; an impl
/// member is owned by the trait the impl names. The workspace pass recorded
/// both directions in one map, so both have to be asked here.
///
/// Which of the two applies is read from the member's own file before the
/// member's parent is consulted. An impl written outside its self type's
/// module -- `impl Source for RubyAnalyzer` in `ruby/imports.rs`, with the
/// type declared in `ruby/mod.rs` -- hangs its members from a name that has
/// no declaration in that file, so asking whether that parent is a trait has
/// no answer and used to fail the whole question. The reader then walked the
/// member's file alone, never read the trait's method table, and withheld a
/// family the workspace pass proved. Only a trait body child's parent is
/// asked, and that parent is the trait, declared in the same file.
fn owning_trait_of_member_while<'a>(
    rust: &dyn RustFactSource,
    headers: &mut dyn HierarchyReadContext<'a>,
    member: &CodeUnit,
) -> Result<crate::graph_support::RustProofAnswer<RustImplMemberTrait>, RustCargoRouteError> {
    let keep_going = headers.keep_going();
    check_census(keep_going)?;
    if member_is_declared_in_a_trait_while(rust, member, keep_going)?
        && let Some(parent) = rust.parent_of(member)
        && is_rust_trait_declaration(rust, &parent)?
    {
        return Ok(crate::graph_support::RustProofAnswer::complete(
            RustImplMemberTrait::Workspace(parent),
        ));
    }
    check_census(keep_going)?;
    let answer = row_trait_of_impl_member(rust, headers, member)?;
    let value = match answer.value {
        Some(trait_unit) => RustImplMemberTrait::Workspace(trait_unit),
        None => rust_impl_member_trait_while(rust, headers, member)?,
    };
    Ok(crate::graph_support::RustProofAnswer {
        value,
        completion: answer.completion,
    })
}

/// The trait the crate rows say a member's impl states, when they say exactly
/// one. The member's own source facts name its impl item, and the row is
/// sought by that item; an impl the rows could not bind answers `None`, and
/// the caller resolves its header instead.
fn row_trait_of_impl_member<'a>(
    rust: &dyn RustFactSource,
    headers: &mut dyn HierarchyReadContext<'a>,
    member: &CodeUnit,
) -> Result<crate::graph_support::RustProofAnswer<Option<CodeUnit>>, RustCargoRouteError> {
    let keep_going = headers.keep_going();
    check_census(keep_going)?;
    // Persisted impl coordinates cannot distinguish mounts of one file;
    // resolve the header in the member's own placement instead.
    if member.has_multiple_rust_placements() {
        return Ok(crate::graph_support::RustProofAnswer::complete(None));
    }
    let facts = rust.canonical_rust_hierarchy_source_facts(member.source(), keep_going)?;
    let declarations = member_declarations(&facts, member);
    let mut impls = facts
        .items
        .impls
        .iter()
        .filter(|impl_fact| declares_any(&impl_fact.body_children, &declarations));
    let (Some(impl_fact), None) = (impls.next(), impls.next()) else {
        return Ok(crate::graph_support::RustProofAnswer::complete(None));
    };
    // A cfg-conditional impl's row cannot say which world binds it.
    if !headers
        .cfg_conditional(member.source(), &facts, &[impl_fact.declaration])?
        .is_empty()
    {
        return Ok(crate::graph_support::RustProofAnswer::complete(None));
    }
    let Some(blob) = rust.live_blobs().oid_for_path(member.source()) else {
        return Ok(crate::graph_support::RustProofAnswer::complete(None));
    };
    let impl_item = RustPlacedDeclaration {
        rel_path: rel_path_string(member.source()),
        blob,
        declaration: impl_fact.declaration.get(),
    };
    check_census(keep_going)?;
    let answer = rust.rust_traits_of_impl_proof(&impl_item)?;
    let traits = answer.value;
    check_census(keep_going)?;
    let mut units = match units_at_declarations(rust, &traits, keep_going) {
        Ok(units) => units,
        Err(RustCargoRouteError::Unavailable) => {
            return Ok(crate::graph_support::RustProofAnswer {
                value: None,
                completion: answer.completion,
            });
        }
        Err(error) => return Err(error),
    };
    units.sort();
    units.dedup();
    // A row names one placement of the trait: when the trait's file is mounted
    // more than once the header is read in the member's own placement.
    Ok(crate::graph_support::RustProofAnswer {
        value: match units.as_slice() {
            [unit] if !crate::graph_support::rust_file_is_multi_mounted(rust, unit.source()) => {
                Some(unit.clone())
            }
            _ => None,
        },
        completion: answer.completion,
    })
}

/// Query-local trait dispatch information for one authored impl method.
pub struct RustImplicitImplCallers {
    pub implements: Option<CodeUnit>,
    pub method: CodeUnit,
    pub trait_name: String,
    pub self_type: Option<CodeUnit>,
    /// Why the impl's trait header is not proved, when it is not. An external
    /// trait is proved and carries no cause: it is an ordinary implicit
    /// caller, where an unproved header is only the same fallback made without
    /// the proof.
    pub trait_header_open: Option<RustImplHeaderOpen>,
    /// The byte span of the impl item whose header this is.
    pub impl_span: (usize, usize),
}

/// Impl methods with their workspace trait member or implicit-caller fallback.
/// Reads canonical source facts and the native header answer for every trait
/// header, and the hierarchy resolver for the Self type.
/// The returned vector belongs to one graph query. `headers` is the request's
/// own reader, shared by every file so the whole request reads one selected
/// operation.
pub fn rust_implicit_impl_callers_for_file<'a>(
    rust: &dyn RustFactSource,
    headers: &mut dyn HierarchyReadContext<'a>,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> Result<Vec<RustImplicitImplCallers>, RustCargoRouteError> {
    let keep_going = headers.keep_going();
    check_census(keep_going)?;
    let facts = rust.canonical_rust_hierarchy_source_facts(file, keep_going)?;
    let file_index = RustHierarchyFileIndex::new(rust, file, facts.as_ref(), keep_going)?;
    let contexts = &file_index.contexts;
    let types = &file_index.types;
    let wanted: Vec<_> = facts
        .items
        .impls
        .iter()
        .filter(|implementation| {
            implementation.trait_type.is_some() && implementation.negation.is_none()
        })
        .map(|implementation| implementation.declaration)
        .collect();
    let answers = headers.read(file, facts.as_ref(), &wanted)?;
    assert_eq!(answers.len(), wanted.len(), "one header answer per impl");
    let answers: HashMap<_, _> = wanted.into_iter().zip(answers).collect();
    let mut result = Vec::new();
    for implementation in &facts.items.impls {
        check_census(keep_going)?;
        let Some(trait_occurrence) = implementation.trait_type else {
            continue;
        };
        if implementation.negation.is_some() {
            continue;
        }
        let header = &answers[&implementation.declaration];
        if matches!(header.which_trait(), WhichTrait::Inactive) {
            continue;
        }
        let trait_type = types[&trait_occurrence];
        let workspace_trait = match header.which_trait() {
            WhichTrait::Proved(unit) => Some(unit),
            WhichTrait::External | WhichTrait::Inactive | WhichTrait::Gap(_) => None,
        };
        let mut trait_methods = Vec::new();
        if let Some(trait_unit) = workspace_trait {
            let trait_facts =
                rust.canonical_rust_hierarchy_source_facts(trait_unit.source(), keep_going)?;
            let trait_index = RustHierarchyFileIndex::new(
                rust,
                trait_unit.source(),
                trait_facts.as_ref(),
                keep_going,
            )?;
            for trait_fact in &trait_facts.items.traits {
                if trait_index
                    .declarations
                    .get(&trait_fact.declaration)
                    .is_some_and(|units| units.contains(trait_unit))
                    && let TraitMethodTable::Read { unit, methods, .. } =
                        read_trait_method_table(&trait_index, trait_fact)
                    && &unit == trait_unit
                {
                    trait_methods.extend(
                        methods
                            .into_iter()
                            .filter(|method| method.unit.is_function()),
                    );
                }
            }
        }
        let trait_name = match &trait_type.shape {
            RustTypeSourceShape::Path { segments, .. } => segments
                .iter()
                .map(|part| part.name.as_str())
                .collect::<Vec<_>>()
                .join("::"),
            _ => "<unresolved>".to_string(),
        };
        let self_type = if let Some(target) = implementation.target_type {
            let target = types[&target];
            let generic_parameters = facts
                .items
                .generics
                .iter()
                .find(|parameters| parameters.declaration == implementation.declaration)
                .map_or(&[][..], |parameters| parameters.parameters.as_slice());
            if generic_impl_target_is_dependent(generic_parameters, target) {
                None
            } else {
                let binder = contexts.primary_import_binder(
                    facts.as_ref(),
                    implementation.context,
                    keep_going,
                )?;
                resolve_rust_hierarchy_source_ref_in_placement(
                    rust,
                    token,
                    file,
                    file_index.unique_placement_anchor(),
                    contexts,
                    facts.as_ref(),
                    implementation.context,
                    &binder,
                    target,
                    |candidate| {
                        Ok(is_rust_struct_declaration(rust, candidate)?
                            || is_rust_enum_declaration(rust, candidate)?
                            || is_rust_type_alias_declaration(rust, candidate)?)
                    },
                )?
                .map(|unit| canonical_rust_hierarchy_type(rust, token, unit))
                .transpose()?
                .flatten()
            }
        } else {
            None
        };
        for child in &implementation.body_children {
            let Some(declaration) = child.declaration else {
                continue;
            };
            let Some(placed_units) = file_index.declarations.get(&declaration) else {
                continue;
            };
            let unique_placement = placed_units.len() == 1;
            for unit in placed_units {
                if unit.is_function() {
                    let implements = if unique_placement {
                        let mut candidates = trait_methods
                            .iter()
                            .filter(|method| method.name == unit.identifier())
                            .map(|method| method.unit.clone())
                            .collect::<Vec<_>>();
                        candidates.sort();
                        candidates.dedup();
                        // Incomplete source, macro bodies and invalid impl members can
                        // leave no unique authored trait member. Keep the fallback in
                        // that case rather than assuming compiler-valid source.
                        match candidates.as_slice() {
                            [member] => Some(member.clone()),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    result.push(RustImplicitImplCallers {
                        implements,
                        method: unit.clone(),
                        trait_name: trait_name.clone(),
                        self_type: unique_placement.then(|| self_type.clone()).flatten(),
                        trait_header_open: match header.which_trait() {
                            WhichTrait::Gap(gap) => Some(gap.cause),
                            WhichTrait::Proved(_) | WhichTrait::External | WhichTrait::Inactive => {
                                None
                            }
                        },
                        impl_span: facts.declaration_spans[implementation.declaration.index()],
                    });
                }
            }
        }
    }
    Ok(result)
}

/// What the impl an authored member sits in states as its trait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustImplMemberTrait {
    /// Every source alternative of the member sits in an impl of this one
    /// workspace trait.
    Workspace(CodeUnit),
    /// The member is in no trait impl, or its alternatives sit in impls that
    /// state no common trait. A structural answer, not an unproved one.
    Unowned,
    /// The impl states a trait outside the workspace.
    External,
    /// The impl's header is not proved (or its alternatives disagree).
    Open(RustImplHeaderOpen),
}

/// An inspection entry point without a request: it cannot be cancelled. A
/// request uses [`rust_impl_member_trait_while`] with its own context.
pub fn rust_impl_member_trait(
    rust: &dyn RustFactSource,
    member: &CodeUnit,
) -> Result<RustImplMemberTrait, RustCargoRouteError> {
    let keep_going: &dyn Fn() -> bool = &|| true;
    let mut headers = rust.hierarchy_read_context(keep_going);
    rust_impl_member_trait_while(rust, &mut *headers, member)
}

/// [`rust_impl_member_trait`] over a request's own read context.
pub fn rust_impl_member_trait_while<'a>(
    rust: &dyn RustFactSource,
    headers: &mut dyn HierarchyReadContext<'a>,
    member: &CodeUnit,
) -> Result<RustImplMemberTrait, RustCargoRouteError> {
    let keep_going = headers.keep_going();
    check_census(keep_going)?;
    let facts = rust.canonical_rust_hierarchy_source_facts(member.source(), keep_going)?;

    // The publication bridge has unique (declaration, unit) pairs. Retain
    // canonical source order, including the order of fallible resolution.
    let declaration_ids: Vec<_> = facts
        .declaration_units
        .iter()
        .filter_map(|(declaration, unit)| (unit == member.physical_unit()).then_some(*declaration))
        .collect();
    if declaration_ids.is_empty() {
        return Err(RustCargoRouteError::Unavailable);
    }

    let mut impl_by_child = HashMap::default();
    for impl_fact in &facts.items.impls {
        check_census(keep_going)?;
        for child in &impl_fact.body_children {
            check_census(keep_going)?;
            let Some(declaration) = child.declaration else {
                continue;
            };
            assert!(
                impl_by_child.insert(declaration, impl_fact).is_none(),
                "one source declaration cannot be a direct child of two impl items"
            );
        }
    }

    // Every source alternative must describe the same structural owner. All
    // alternatives inherent or otherwise unowned is `Unowned`; a mix of trait
    // and non-trait alternatives is ambiguous and must never select either.
    let mut impls = Vec::new();
    let mut seen_impls = HashSet::default();
    let mut unowned_alternatives = 0usize;
    let mut total_alternatives = 0usize;
    for declaration in declaration_ids {
        check_census(keep_going)?;
        total_alternatives += 1;
        match impl_by_child.get(&declaration).copied() {
            Some(impl_fact) if impl_fact.trait_type.is_some() => {
                if seen_impls.insert(impl_fact.declaration) {
                    impls.push(impl_fact.declaration);
                }
            }
            _ => unowned_alternatives += 1,
        }
    }
    if unowned_alternatives == total_alternatives {
        return Ok(RustImplMemberTrait::Unowned);
    }
    if unowned_alternatives != 0 {
        return Ok(RustImplMemberTrait::Open(RustImplHeaderOpen::Ambiguous));
    }
    let answers = headers.read(member.source(), facts.as_ref(), &impls)?;
    assert_eq!(answers.len(), impls.len(), "one header answer per impl");
    check_census(keep_going)?;
    let mut resolved: Option<RustImplTraitHeader> = None;
    for answer in answers {
        if matches!(answer.which_trait(), WhichTrait::Inactive) {
            continue;
        }
        if let WhichTrait::Gap(gap) = answer.which_trait() {
            return Ok(RustImplMemberTrait::Open(gap.cause));
        }
        match &resolved {
            Some(previous) if previous != &answer => {
                return Ok(RustImplMemberTrait::Open(RustImplHeaderOpen::Ambiguous));
            }
            _ => resolved = Some(answer),
        }
    }
    Ok(match resolved {
        Some(RustImplTraitHeader::Workspace(unit)) => RustImplMemberTrait::Workspace(unit),
        Some(RustImplTraitHeader::External) => RustImplMemberTrait::External,
        Some(RustImplTraitHeader::ProvedInactive(_)) | None => RustImplMemberTrait::Unowned,
        Some(RustImplTraitHeader::Open(_)) => {
            unreachable!("every alternative had a trait header and none was open")
        }
    })
}

#[derive(Clone, Copy)]
enum PackageLookupScope<'a> {
    External,
    OwnCrateLexical {
        lexical_package: &'a str,
        anchor_crate: Option<[u8; 32]>,
    },
    OwnCrateRoot {
        anchor_crate: Option<[u8; 32]>,
    },
}

struct RustLexicalAnchor<'a> {
    lexical_package: &'a str,
    crate_package: &'a str,
    anchor_crate: Option<[u8; 32]>,
}

fn package_at_or_below(package: &str, prefix: &str) -> bool {
    package == prefix
        || package
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn file_belongs_to_target_root(
    rust: &dyn RustFactSource,
    file: &ProjectFile,
    root_file: &ProjectFile,
) -> Result<bool, RustCargoRouteError> {
    if file == root_file {
        return Ok(true);
    }
    let routes = rust.file_routes(file, None)?;
    let (owner_roots, _) = routes.owner_roots(file);
    if !owner_roots.is_empty() {
        return Ok(owner_roots.contains(root_file));
    }
    Ok(routes.target_roots(file).contains(root_file))
}

fn unit_belongs_to_target_root(
    rust: &dyn RustFactSource,
    unit: &CodeUnit,
    root_file: &ProjectFile,
    anchor_crate: Option<[u8; 32]>,
) -> Result<bool, RustCargoRouteError> {
    if unit.source() == root_file {
        return Ok(true);
    }
    if let (Some(unit_crate), Some(anchor_crate)) = (unit.rust_placement_crate(), anchor_crate) {
        return Ok(unit_crate == anchor_crate);
    }
    file_belongs_to_target_root(rust, unit.source(), root_file)
}

fn units_in_package(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    resolved_package: &str,
    crate_package: &str,
    scope: PackageLookupScope<'_>,
    name: &str,
) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
    // When a relative/crate-rooted lookup (`crate::`, `self::`, `super::`)
    // resolves at or below this file's `crate_package` and `file` uniquely
    // belongs to a Cargo target root whose root package differs from
    // `crate_package` (specifically `src/main.rs`, whose root and inline items
    // live under `<crate>.main` rather than `<crate>`), resolve against that
    // target root BEFORE `<crate>` so a sibling `src/lib.rs` never hijacks
    // same-crate lookups from the binary target (#15122).
    //
    // A lexical (`self::`/`super::`/same-module) lookup that started at or
    // below `root_package` and stayed at or below `root_package` is already
    // target-qualified (`self::Worker` in `src/main.rs` is already
    // `<crate>.main`, not `<crate>.main.main`), so it must not be remapped,
    // though its lookup still filters to `root_file`'s target so a sibling
    // `src/lib.rs` `mod main { ... }` cannot collide with `src/main.rs`.
    // External crate paths (`pkg::Worker`) pass `External` and resolve
    // `<crate>` directly.
    let anchor_crate = match scope {
        PackageLookupScope::External => None,
        PackageLookupScope::OwnCrateLexical { anchor_crate, .. }
        | PackageLookupScope::OwnCrateRoot { anchor_crate } => anchor_crate,
    };
    let mut lookup_package = resolved_package.to_owned();
    let mut skip_direct_definitions = false;
    let mut required_target_root: Option<ProjectFile> = None;
    // An unplaced library crate root (`src/lib.rs`: `anchor_crate == None`,
    // file name `lib.rs`, and `rust_package_name_with(file) == crate_package`)
    // is already rooted at `crate_package` and does not need a `file_routes`
    // read (which would also spuriously record partial-route evidence on
    // unrelated `crate::` lookups). Placed declarations (`anchor_crate.is_some()`)
    // and all other files (such as `src/main.rs`, `src/mod.rs`, or submodules)
    // still resolve their Cargo target root (#15122).
    let is_unplaced_lib_root = anchor_crate.is_none()
        && file.rel_path().file_name().and_then(|name| name.to_str()) == Some("lib.rs")
        && crate::declarations::rust_package_name_with(rust.crate_naming_caches(), file)
            == crate_package;
    if !matches!(scope, PackageLookupScope::External)
        && !is_unplaced_lib_root
        && !crate_package.is_empty()
        && let Some(tail) = (resolved_package == crate_package)
            .then_some("")
            .or_else(|| {
                resolved_package
                    .strip_prefix(crate_package)
                    .and_then(|rest| rest.strip_prefix('.'))
            })
    {
        let routes = rust.file_routes(file, None)?;
        let selected_root = anchor_crate
            .and_then(|unit_key| routes.root_for_unit_key(unit_key))
            .or_else(|| {
                let (mut root_files, _) = routes.owner_roots(file);
                if root_files.is_empty() {
                    root_files = routes.target_roots(file);
                }
                (root_files.len() == 1).then(|| root_files.into_iter().next().unwrap())
            });
        if let Some(root_file) = selected_root.as_ref() {
            let root_package =
                crate::declarations::rust_package_name_with(rust.crate_naming_caches(), root_file);
            let already_target_qualified = matches!(
                scope,
                PackageLookupScope::OwnCrateLexical { lexical_package, .. }
                    if package_at_or_below(lexical_package, &root_package)
                        && package_at_or_below(resolved_package, &root_package)
            );
            if root_package == crate_package {
                if anchor_crate.is_some() {
                    required_target_root = Some(root_file.clone());
                }
            } else if already_target_qualified {
                required_target_root = Some(root_file.clone());
            } else {
                let target_package = if tail.is_empty() {
                    root_package.clone()
                } else {
                    join_rust_fqn(&root_package, tail)
                };
                let target_fq = join_rust_fqn(&target_package, name);
                let mut target_candidates = Vec::new();
                for candidate in rust.definitions(&target_fq) {
                    if unit_belongs_to_target_root(rust, &candidate, root_file, anchor_crate)? {
                        target_candidates.push(candidate);
                    }
                }
                if target_candidates.is_empty() && tail.is_empty() {
                    let root_slice = std::slice::from_ref(root_file);
                    for (target_file, target_name) in
                        exported_targets_from_files(rust, token, root_slice, name)?
                    {
                        target_candidates.extend(
                            rust.declarations_named(&target_file, &target_name)
                                .into_iter()
                                .filter(|unit| {
                                    &target_file != root_file
                                        || (unit.package_name() == root_package
                                            && unit.short_name() == target_name)
                                }),
                        );
                    }
                    if target_candidates.is_empty() {
                        target_candidates.extend(
                            rust.declarations_named(root_file, name)
                                .into_iter()
                                .filter(|unit| {
                                    unit.package_name() == root_package && unit.short_name() == name
                                }),
                        );
                    }
                    target_candidates.sort();
                    target_candidates.dedup();
                    // At `crate::<name>` for a unique binary root (`src/main.rs`),
                    // never fall through to `src/lib.rs`'s `<crate>.<name>`.
                    return Ok(target_candidates);
                }
                if !target_candidates.is_empty() {
                    target_candidates.sort();
                    target_candidates.dedup();
                    return Ok(target_candidates);
                }
                // All direct definitions in this binary target already live at
                // `target_package` (`<root_package>.<tail>`), searched above.
                // Skip the direct `rust.definitions(resolved_package.name)`
                // fallback so an unresolved or re-exported binary path (such as
                // `crate::main::m::Worker`) can never collide with `src/main.rs`
                // itself (`<crate>.main...`) or a sibling `src/lib.rs` (#15122).
                required_target_root = Some(root_file.clone());
                skip_direct_definitions = true;
                if package_at_or_below(resolved_package, &root_package) {
                    // Keep the module-file fallback strictly on `target_package`
                    // (`<crate>.main.main...`) so `crate::main...` never scans
                    // `src/main.rs` or its top-level submodules.
                    lookup_package = target_package;
                }
            }
        }
    }

    if !skip_direct_definitions {
        let fq_name = join_rust_fqn(&lookup_package, name);
        let mut candidates = Vec::new();
        for unit in rust.definitions(&fq_name) {
            if let Some(root) = required_target_root.as_ref()
                && !unit_belongs_to_target_root(rust, &unit, root, anchor_crate)?
            {
                continue;
            }
            candidates.push(unit);
        }
        if !candidates.is_empty() {
            candidates.sort();
            candidates.dedup();
            return Ok(candidates);
        }
    }

    let resolved_module = lookup_package.replace('.', "::");
    let mut candidates = Vec::new();
    let mut module_files = resolve_module_files(rust, token, file, &resolved_module)?;
    if let Some(root) = required_target_root.as_ref() {
        let mut target_files = Vec::with_capacity(module_files.len());
        for module_file in module_files {
            if file_belongs_to_target_root(rust, &module_file, root)? {
                target_files.push(module_file);
            }
        }
        module_files = target_files;
    }
    for (target_file, target_name) in exported_targets_from_files(rust, token, &module_files, name)?
    {
        let same_module_file = module_files.contains(&target_file);
        for unit in rust.declarations_named(&target_file, &target_name) {
            if same_module_file
                && let Some(root) = required_target_root.as_ref()
                && !unit_belongs_to_target_root(rust, &unit, root, anchor_crate)?
            {
                continue;
            }
            candidates.push(unit);
        }
    }

    if candidates.is_empty() {
        for module_file in &module_files {
            for unit in rust.declarations_named(module_file, name) {
                if let Some(root) = required_target_root.as_ref()
                    && !unit_belongs_to_target_root(rust, &unit, root, anchor_crate)?
                {
                    continue;
                }
                candidates.push(unit);
            }
        }
    }

    candidates.sort();
    candidates.dedup();
    Ok(candidates)
}

pub fn imported_units(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    binder: &ImportBinder,
    reference: &str,
) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
    let targets = resolve_imported_export_from_binder(rust, token, file, binder, reference)?;
    Ok(units_from_export_targets(rust, targets.into_iter()))
}

/// Declarations a visible `use` binds, resolved against the lexical module in
/// which the impl is written. The ordinary import walk anchors relative paths
/// at the file package, which is wrong for `use super::*` inside an inline
/// module.
fn lexically_imported_units(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    binder: &ImportBinder,
    anchor: &RustLexicalAnchor<'_>,
    reference: &str,
) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
    let has_explicit = binder.bindings.iter().any(|(local_name, binding)| {
        matches!(binding.kind, ImportKind::Named | ImportKind::Namespace) && local_name == reference
    });
    let mut units = Vec::new();
    for (local_name, binding) in &binder.bindings {
        let (module_specifier, imported_name) = match binding.kind {
            ImportKind::Named if local_name == reference => (
                binding.module_specifier.clone(),
                binding
                    .imported_name
                    .as_deref()
                    .unwrap_or(reference)
                    .to_string(),
            ),
            ImportKind::Namespace if local_name == reference => {
                let segments = brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
                    brokk_bifrost_core::analyzer::Language::Rust,
                    &binding.module_specifier,
                );
                let Some((imported, module_segments)) = segments.split_last() else {
                    continue;
                };
                if module_segments.is_empty() {
                    continue;
                }
                (module_segments.join("::"), imported.clone())
            }
            ImportKind::Glob if !has_explicit => {
                (binding.module_specifier.clone(), reference.to_string())
            }
            ImportKind::Named
            | ImportKind::Glob
            | ImportKind::Namespace
            | ImportKind::Default
            | ImportKind::CommonJsRequire => continue,
        };
        let Some(resolved_package) = resolve_rust_module_path_with_crate(
            anchor.lexical_package,
            anchor.crate_package,
            &module_specifier,
        ) else {
            continue;
        };
        units.extend(units_in_package(
            rust,
            token,
            file,
            &resolved_package,
            anchor.crate_package,
            rust_module_specifier_scope(
                &module_specifier,
                anchor.lexical_package,
                anchor.anchor_crate,
            ),
            &imported_name,
        )?);
    }
    units.sort();
    units.dedup();
    Ok(units)
}

pub fn units_from_export_targets(
    rust: &dyn RustFactSource,
    targets: impl Iterator<Item = (ProjectFile, String)>,
) -> Vec<CodeUnit> {
    let mut units: Vec<_> = targets
        .flat_map(|(file, name)| rust.declarations_named(&file, &name))
        .collect();
    units.sort();
    units.dedup();
    units
}
/// Record why one trait left the member family's proven set.
///
/// Set `BIFROST_DEBUG_RUST_FAMILY=1` to print one line per disqualification,
/// which is how the enumeration's real cost was measured at corpus scale --
/// the same route `BIFROST_DEBUG_CHA` gives the dispatch consumer. The rules
/// are all conservative, so this is the only way to tell an honest "no
/// implementor exists" apart from "the resolver could not name this trait".
fn note_disqualified(rule: &str, detail: &str) {
    if std::env::var_os("BIFROST_DEBUG_RUST_FAMILY").is_some() {
        eprintln!("rust_family_disqualified rule={rule} {detail}");
    }
}

/// One method a trait declares, as the member enumeration reads it.
struct TraitMethod {
    name: String,
    /// Parameter count including the `self` receiver, read from the
    /// declaration's `parameters` node rather than from rendered text.
    arity: Option<usize>,
    unit: CodeUnit,
}

/// One member of a resolved trait impl, held until every trait's own method
/// table is known.
///
/// The trait may be declared in a file this pass has not reached yet, and
/// holding tree-sitter nodes across files would mean keeping every parsed tree
/// alive, so the pair is completed after the walk from owned data.
struct PendingImplMember {
    owning_trait: CodeUnit,
    implementer: Option<CodeUnit>,
    member: CodeUnit,
    name: String,
    arity: Option<usize>,
}

/// Borrowed per-file indexes shared by trait-table and primary-impl
/// enumeration. The declaration bridge is intentionally indexed only in the
/// source-declaration direction plus a multiplicity count: no consumer needs
/// a second reverse source-ID vector, and all ownership decisions remain
/// exact source-ID lookups.
struct RustHierarchyFileIndex<'facts> {
    facts: &'facts RustHierarchySourceFacts,
    contexts: RustSourceContextIndex,
    declarations: HashMap<SourceDeclarationId, Vec<CodeUnit>>,
    unique_placement_anchor: Option<CodeUnit>,
    source_count_by_unit: HashMap<CodeUnit, usize>,
    callables: HashMap<SourceDeclarationId, &'facts RustCallableSourceFact>,
    syntax: HashMap<SourceOccurrenceId, bool>,
    types: HashMap<SourceOccurrenceId, &'facts RustTypeSourceFact>,
    generics: HashMap<SourceDeclarationId, &'facts [RustGenericParameterSourceFact]>,
    impls_by_tree_root: HashMap<SourceOccurrenceId, Vec<&'facts RustImplSourceFact>>,
}

/// Restrict a source index to an explicitly selected Rust placement.
fn retain_rust_placement(index: &mut RustHierarchyFileIndex<'_>, anchor: &CodeUnit) {
    if anchor.rust_placement_module().is_some() {
        for units in index.declarations.values_mut() {
            units.retain(|unit| {
                unit.at_same_rust_placement(anchor)
                    && unit.rust_placement_module() == anchor.rust_placement_module()
            });
        }
    }
}

impl<'facts> RustHierarchyFileIndex<'facts> {
    /// Return a placed unit from this file when every placed declaration in the
    /// file shares one unique Rust Cargo placement. Multi-mounted files return
    /// `None` so callers never pick an arbitrary mount.
    fn unique_placement_anchor(&self) -> Option<&CodeUnit> {
        self.unique_placement_anchor.as_ref()
    }

    fn new(
        rust: &dyn RustFactSource,
        file: &ProjectFile,
        facts: &'facts RustHierarchySourceFacts,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Self, RustCargoRouteError> {
        let mut placed_by_physical: HashMap<
            brokk_bifrost_core::analyzer::PhysicalDeclarationKey,
            Vec<CodeUnit>,
        > = HashMap::default();
        for unit in rust.code_units().declarations(file) {
            placed_by_physical
                .entry(unit.physical_declaration_key())
                .or_default()
                .push(unit);
        }
        let mut declarations: HashMap<SourceDeclarationId, Vec<CodeUnit>> = HashMap::default();
        let mut source_count_by_unit: HashMap<CodeUnit, usize> = HashMap::default();
        let mut unique_placement_anchor: Option<CodeUnit> = None;
        let mut placement_anchor_valid = true;
        for (declaration, unit) in &facts.declaration_units {
            if !keep_going() {
                return Err(RustCargoRouteError::Cancelled);
            }
            if let Some(placed_units) = placed_by_physical.get(&unit.physical_declaration_key()) {
                for placed in placed_units {
                    if placement_anchor_valid {
                        if placed.rust_placement_crate().is_none() {
                            placement_anchor_valid = false;
                            unique_placement_anchor = None;
                        } else if let Some(existing) = &unique_placement_anchor {
                            if !existing.at_same_rust_placement(placed) {
                                placement_anchor_valid = false;
                                unique_placement_anchor = None;
                            }
                        } else {
                            unique_placement_anchor = Some(placed.clone());
                        }
                    }
                    declarations
                        .entry(*declaration)
                        .or_default()
                        .push(placed.clone());
                    *source_count_by_unit.entry(placed.clone()).or_default() += 1;
                }
            }
        }

        let mut callables = HashMap::default();
        for callable in &facts.items.callables {
            if !keep_going() {
                return Err(RustCargoRouteError::Cancelled);
            }
            assert!(
                callables.insert(callable.declaration, callable).is_none(),
                "one callable declaration has one canonical source fact"
            );
        }

        let mut syntax = HashMap::default();
        for row in &facts.items.syntax {
            if !keep_going() {
                return Err(RustCargoRouteError::Cancelled);
            }
            assert!(
                syntax.insert(row.occurrence, row.has_error).is_none(),
                "one source occurrence cannot own two syntax facts"
            );
        }
        let mut types = HashMap::default();
        for ty in &facts.types {
            if !keep_going() {
                return Err(RustCargoRouteError::Cancelled);
            }
            assert!(
                types.insert(ty.occurrence, ty).is_none(),
                "one source occurrence cannot own two Rust type facts"
            );
        }
        let mut generics = HashMap::default();
        for generic in &facts.items.generics {
            if !keep_going() {
                return Err(RustCargoRouteError::Cancelled);
            }
            assert!(
                !generic.parameters.is_empty(),
                "published generic groups contain at least one parameter"
            );
            assert!(
                generics
                    .insert(generic.declaration, generic.parameters.as_slice())
                    .is_none(),
                "one source declaration cannot own two generic groups"
            );
        }
        let contexts = RustSourceContextIndex::new(facts, keep_going)?;
        let mut impls_by_tree_root = HashMap::default();
        for impl_fact in &facts.items.impls {
            if !keep_going() {
                return Err(RustCargoRouteError::Cancelled);
            }
            let root = contexts.nearest_tree_root(impl_fact.context)?;
            impls_by_tree_root
                .entry(root)
                .or_insert_with(Vec::new)
                .push(impl_fact);
        }

        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }

        Ok(Self {
            facts,
            contexts,
            declarations,
            unique_placement_anchor,
            source_count_by_unit,
            callables,
            syntax,
            types,
            generics,
            impls_by_tree_root,
        })
    }
}

/// What one trait declaration's own file says about the members it declares.
enum TraitMethodTable {
    /// The trait declaration itself could not be named unambiguously: it links
    /// to no unit, to several, or to a unit the file declares more than once.
    /// Nothing about it can be enumerated, including its members.
    Unnameable {
        traits: Vec<CodeUnit>,
        members: Vec<CodeUnit>,
    },
    /// The trait was named. `complete` is false when the file did not give a
    /// whole picture of the declaration -- unparsed syntax, a missing body, or
    /// a macro invocation in the body that can contribute members -- in which
    /// case the table is a lower bound and no family across it is proven.
    Read {
        unit: CodeUnit,
        methods: Vec<TraitMethod>,
        complete: bool,
        unnameable_members: Vec<CodeUnit>,
    },
}

/// One trait's declared member table, read from the trait's own file.
///
/// This is the whole of what the workspace pass used to record per trait, and
/// it never needed more than the one file: a trait declares its members inline.
/// Lifting it out of the pass is what lets a per-demand reader answer the same
/// question for one trait without walking the workspace to build a map of all
/// of them.
fn read_trait_method_table(
    source_index: &RustHierarchyFileIndex<'_>,
    trait_fact: &RustTraitSourceFact,
) -> TraitMethodTable {
    read_trait_method_table_while(source_index, trait_fact, &|| true)
        .expect("uncancelled trait table")
}

fn read_trait_method_table_while(
    source_index: &RustHierarchyFileIndex<'_>,
    trait_fact: &RustTraitSourceFact,
    keep_going: &dyn Fn() -> bool,
) -> Result<TraitMethodTable, RustCargoRouteError> {
    check_census(keep_going)?;
    let facts = source_index.facts;
    let declarations = &source_index.declarations;
    let source_count_by_unit = &source_index.source_count_by_unit;
    let callables = &source_index.callables;
    let syntax = &source_index.syntax;

    let trait_links = declarations
        .get(&trait_fact.declaration)
        .map_or(&[][..], Vec::as_slice);
    let trait_units = trait_links
        .iter()
        .filter(|unit| unit.is_class())
        .collect::<Vec<_>>();
    let trait_is_ambiguous = trait_units.len() != 1
        || trait_units.len() != trait_links.len()
        || trait_units
            .iter()
            .any(|unit| source_count_by_unit[*unit] != 1);
    if trait_is_ambiguous {
        let mut members = Vec::new();
        for child in &trait_fact.body_children {
            check_census(keep_going)?;
            if matches!(
                child.syntax_kind.as_str(),
                "function_item" | "function_signature_item"
            ) && let Some(links) = child.declaration.and_then(|id| declarations.get(&id))
            {
                members.extend(links.iter().filter(|unit| unit.is_function()).cloned());
            }
        }
        return Ok(TraitMethodTable::Unnameable {
            traits: trait_units.into_iter().cloned().collect(),
            members,
        });
    }

    let trait_unit = trait_units[0];
    let mut methods = Vec::new();
    let mut unnameable_members = Vec::new();
    let mut complete = true;
    let trait_declaration = &facts.declarations[trait_fact.declaration.index()];
    if syntax.get(&trait_declaration.occurrence).copied() != Some(false) {
        complete = false;
    }
    if let Some(body) = trait_fact.body {
        if syntax.get(&body).copied() != Some(false) {
            complete = false;
        }
    } else {
        complete = false;
    }

    let mut name_counts = HashMap::default();
    for child in &trait_fact.body_children {
        check_census(keep_going)?;
        let is_function = match child.syntax_kind.as_str() {
            "function_item" | "function_signature_item" => true,
            "associated_type" | "type_item" => false,
            _ => continue,
        };
        if let Some(links) = child.declaration.and_then(|id| declarations.get(&id)) {
            for unit in links {
                *name_counts
                    .entry((unit.identifier().to_string(), is_function))
                    .or_insert(0usize) += 1;
            }
        }
    }
    for child in &trait_fact.body_children {
        check_census(keep_going)?;
        if syntax.get(&child.occurrence).copied() != Some(false) {
            complete = false;
            if let Some(links) = child.declaration.and_then(|id| declarations.get(&id)) {
                unnameable_members.extend(links.iter().cloned());
            }
            continue;
        }
        match child.syntax_kind.as_str() {
            "function_item" | "function_signature_item" => {
                let Some(declaration) = child.declaration else {
                    complete = false;
                    continue;
                };
                let Some(method_links) = declarations.get(&declaration) else {
                    complete = false;
                    continue;
                };
                let method_units = method_links
                    .iter()
                    .filter(|unit| unit.is_function())
                    .collect::<Vec<_>>();
                let method_is_ambiguous = method_units.len() != 1
                    || method_units.len() != method_links.len()
                    || method_units
                        .iter()
                        .any(|unit| source_count_by_unit[*unit] != 1);
                if method_is_ambiguous {
                    complete = false;
                    unnameable_members.extend(method_units.into_iter().cloned());
                    continue;
                }
                let unit = method_units[0];
                let Some(callable) = callables.get(&declaration) else {
                    unnameable_members.push(unit.clone());
                    complete = false;
                    continue;
                };
                if callable.parameters.is_none() {
                    unnameable_members.push(unit.clone());
                    complete = false;
                    continue;
                }
                let arity = callable
                    .parameter_children
                    .iter()
                    .filter(|parameter| parameter.syntax_kind != "attribute_item")
                    .count();
                methods.push(TraitMethod {
                    name: unit.identifier().to_string(),
                    arity: Some(arity),
                    unit: unit.clone(),
                });
            }
            "associated_type" | "type_item" => {
                let links = child.declaration.and_then(|id| declarations.get(&id));
                let Some([unit]) = links.map(Vec::as_slice) else {
                    complete = false;
                    continue;
                };
                if !unit.is_class() || source_count_by_unit[unit] != 1 {
                    complete = false;
                    continue;
                }
                methods.push(TraitMethod {
                    name: unit.identifier().to_string(),
                    arity: None,
                    unit: unit.clone(),
                });
            }
            "macro_invocation" => {
                note_disqualified(
                    "macro_in_trait_body",
                    &format!("trait={}", trait_unit.fq_name()),
                );
                complete = false;
            }
            _ => {}
        }
    }

    // Rust has no method overloading. Distinct recovered declarations with
    // one name cannot identify an individually valid trait member, even when
    // their parameter counts happen to differ. Types and methods occupy
    // separate namespaces.
    check_census(keep_going)?;
    methods.retain(|method| {
        if name_counts[&(method.name.clone(), method.arity.is_some())] > 1 {
            complete = false;
            unnameable_members.push(method.unit.clone());
            false
        } else {
            true
        }
    });

    Ok(TraitMethodTable::Read {
        unit: trait_unit.clone(),
        methods,
        complete,
        unnameable_members,
    })
}

/// Where an impl's implementer comes from once its trait is known: its own
/// header, resolved through the impl's visible binder, or the subject the
/// crate row already bound.
enum ImplSubject<'a> {
    Resolve(&'a ImportBinder),
    Row(&'a RustPlacedDeclaration),
}

/// The accumulating state of one workspace's hierarchy and member-family walk.
#[derive(Default)]
struct RustHierarchyBuilder<'a> {
    pair_cap_refused: bool,
    census_keep_going: Option<&'a dyn Fn() -> bool>,
    direct_ancestors: HashMap<CodeUnit, Vec<CodeUnit>>,
    direct_descendants: HashMap<CodeUnit, HashSet<CodeUnit>>,
    relations: Vec<TypeRelation>,
    trait_methods: HashMap<CodeUnit, Vec<TraitMethod>>,
    member_trait: HashMap<CodeUnit, CodeUnit>,
    pending: Vec<PendingImplMember>,
    unenumerable_traits: HashSet<CodeUnit>,
    unenumerable_members: HashSet<CodeUnit>,
    /// The terminal identifier of every impl trait reference this pass could
    /// not resolve to a workspace trait. A trait of that name is not
    /// exhaustively enumerated, because one of the impls naming it was never
    /// attributed to any trait.
    unresolved_trait_identifiers: HashSet<String>,
    enumeration_complete: bool,
}

impl RustHierarchyIndex {
    /// The hierarchy and member-family facts carried by one bounded set of
    /// files.
    ///
    /// This used to read `get_analyzed_files()` and was memoized for the life
    /// of the analyzer, which made one changed file cost a rebuild over every
    /// declaration in the workspace. The rules it applies are per file and per
    /// trait, so the same code answers one question when it is given only the
    /// files that question can reach: the member's own file, the owning trait's
    /// file, and the files the trait-implementation rows say hold an impl of
    /// that trait. The result belongs to the call that asked; nothing here is
    /// retained.
    pub fn read_over(
        rust: &dyn RustFactSource,
        token: QueryToken<'_>,
        files: &[ProjectFile],
    ) -> Result<Self, RustCargoRouteError> {
        let keep_going: &dyn Fn() -> bool = &|| true;
        let mut headers = rust.hierarchy_read_context(keep_going);
        Self::read_over_while(rust, token, &mut *headers, files)
    }

    fn read_over_while<'a>(
        rust: &dyn RustFactSource,
        token: QueryToken<'_>,
        headers: &mut dyn HierarchyReadContext<'a>,
        files: &[ProjectFile],
    ) -> Result<Self, RustCargoRouteError> {
        let keep_going = headers.keep_going();
        check_census(keep_going)?;
        let mut builder = RustHierarchyBuilder {
            census_keep_going: Some(keep_going),
            enumeration_complete: true,
            ..RustHierarchyBuilder::default()
        };

        'files: for file in files {
            check_census(keep_going)?;
            let source_facts = rust.canonical_rust_hierarchy_source_facts(file, keep_going)?;
            let source_index =
                RustHierarchyFileIndex::new(rust, file, source_facts.as_ref(), keep_going)?;
            builder.record_common_file_facts(rust, token, file, &source_index)?;
            let mut primary = Vec::new();
            for impl_fact in &source_index.facts.items.impls {
                check_census(keep_going)?;
                if impl_fact.trait_type.is_some()
                    && source_index
                        .contexts
                        .is_primary(source_index.facts, impl_fact.context)?
                {
                    primary.push(impl_fact);
                }
            }
            let declarations: Vec<_> = primary.iter().map(|fact| fact.declaration).collect();
            let answers = read_impl_headers(headers, file, source_index.facts, &declarations)?;
            for impl_fact in primary {
                check_census(keep_going)?;
                builder.record_primary_impl(
                    rust,
                    token,
                    file,
                    &source_index,
                    impl_fact,
                    &answers[&impl_fact.declaration],
                    None,
                )?;
                if builder.pair_cap_refused {
                    break 'files;
                }
            }
        }

        builder.finish_while(keep_going)
    }

    /// The member-family facts of one trait over its bounded file set, with the
    /// trait's impls taken from its crate rows (see [`TraitImplPlan`]).
    ///
    /// Every other fact of each file is read as [`Self::read_over`] reads it:
    /// trait tables, macro trees, and the pairing rules. An impl header the plan
    /// does not bind is resolved only when it could still name the trait: it
    /// has no nominal name to compare, it is spelled as the trait's rows spell
    /// it, or it is the impl that declares `member`, which is where the
    /// member's own impl is classified.
    ///
    /// A file in the set may also hold an item macro whose expansion replay
    /// does not see; see [`RustHierarchyBuilder::account_item_macros`].
    ///
    /// Continue through all files even when the family is open: later files
    /// can still establish edges.
    #[allow(clippy::too_many_arguments)]
    fn trait_member_family<'a>(
        rust: &dyn RustFactSource,
        token: QueryToken<'_>,
        headers: &mut dyn HierarchyReadContext<'a>,
        trait_unit: &CodeUnit,
        member: &CodeUnit,
        files: &[ProjectFile],
        plan: &TraitImplPlan,
        namings: &HashMap<ProjectFile, Vec<MacroNaming>>,
        inventory_complete: bool,
    ) -> Result<RustMemberFamily, RustCargoRouteError> {
        let keep_going = headers.keep_going();
        assert_eq!(
            files.first(),
            Some(member.source()),
            "the member's own file is read first"
        );
        let mut builder = RustHierarchyBuilder {
            census_keep_going: Some(keep_going),
            enumeration_complete: inventory_complete,
            ..RustHierarchyBuilder::default()
        };
        let trait_file_is_multi_mounted = plan
            .mounts
            .borrow_mut()
            .is_multi_mounted(rust, trait_unit.source());
        'files: for file in files {
            check_census(keep_going)?;
            let facts_result = rust.canonical_rust_hierarchy_source_facts(file, keep_going);
            let Some(source_facts) = builder.census_read(facts_result)? else {
                continue;
            };
            let index_result =
                RustHierarchyFileIndex::new(rust, file, source_facts.as_ref(), keep_going);
            let Some(source_index) = builder.census_read(index_result)? else {
                continue;
            };
            builder.record_common_file_facts(rust, token, file, &source_index)?;
            if let Some(namings) = namings.get(file) {
                let result = builder.account_item_macros(
                    rust,
                    token,
                    file,
                    &source_index,
                    trait_unit,
                    &plan.spellings,
                    namings,
                );
                builder.census_unit(result)?;
            }
            let bound = plan.bound.get(file);
            // A row cannot be trusted for an impl of a multi-mounted file (it
            // carries one placement's unit) or for a cfg-conditional impl (it
            // cannot say which cfg world binds it): those are read natively.
            let bound_ids: Vec<_> = source_index
                .facts
                .items
                .impls
                .iter()
                .filter(|fact| bound.is_some_and(|rows| rows.contains_key(&fact.declaration.get())))
                .map(|fact| fact.declaration)
                .collect();
            // Every declaration file a row trusts must have one placement: the
            // impl's file, the trait's file, and the file of the self type
            // the row bound (an unplaced subject is resolved structurally).
            let rows_untrusted_by_placement = trait_file_is_multi_mounted
                || plan.mounts.borrow_mut().is_multi_mounted(rust, file);
            let subject_is_multi_mounted = |declaration: SourceDeclarationId| {
                bound
                    .and_then(|rows| rows.get(&declaration.get()))
                    .and_then(|subject| subject.as_ref())
                    .and_then(|placed| live_file_at(rust, placed.blob, &placed.rel_path))
                    .is_some_and(|subject_file| {
                        plan.mounts
                            .borrow_mut()
                            .is_multi_mounted(rust, &subject_file)
                    })
            };
            let mut untrusted: HashSet<SourceDeclarationId> = if rows_untrusted_by_placement {
                bound_ids.iter().copied().collect()
            } else {
                let read = headers.cfg_conditional(file, source_index.facts, &bound_ids);
                builder
                    .census_read(read)?
                    .unwrap_or_else(|| bound_ids.iter().copied().collect())
            };
            // Each bound impl is visited once, by the id the rows keyed it with.
            for &declaration in &bound_ids {
                check_census(keep_going)?;
                if !untrusted.contains(&declaration) && subject_is_multi_mounted(declaration) {
                    untrusted.insert(declaration);
                }
            }
            let row_of = |impl_fact: &RustImplSourceFact| {
                bound
                    .and_then(|rows| rows.get(&impl_fact.declaration.get()))
                    .filter(|_| !untrusted.contains(&impl_fact.declaration))
            };
            let member_declarations =
                (file == member.source()).then(|| member_declarations(source_index.facts, member));
            // An impl the rows do not bind is read natively only when it could
            // still name the trait: no nominal name to compare, a spelling the
            // trait's rows use, or the impl that declares `member`. Its
            // header spelling decides membership; an unproved header whose
            // spelling is not the trait's cannot open this family.
            let residual = |impl_fact: &RustImplSourceFact| {
                let trait_occurrence = impl_fact.trait_type?;
                if row_of(impl_fact).is_some() {
                    return None;
                }
                match source_type_identifier(source_index.types[&trait_occurrence]) {
                    None => Some(impl_fact.declaration),
                    Some(name) => (plan.spellings.contains(name)
                        || member_declarations.as_ref().is_some_and(|declarations| {
                            declares_any(&impl_fact.body_children, declarations)
                        }))
                    .then_some(impl_fact.declaration),
                }
            };
            let mut wanted = Vec::new();
            for impl_fact in &source_index.facts.items.impls {
                check_census(keep_going)?;
                let Some(declaration) = residual(impl_fact) else {
                    continue;
                };
                let primary = source_index
                    .contexts
                    .is_primary(source_index.facts, impl_fact.context);
                if builder.census_read(primary)? == Some(true) {
                    wanted.push(declaration);
                }
            }
            let read = headers.read(file, source_index.facts, &wanted);
            let answers: HashMap<_, _> = match builder.census_read(read)? {
                Some(answers) => wanted.iter().copied().zip(answers).collect(),
                None => wanted
                    .iter()
                    .map(|declaration| {
                        (
                            *declaration,
                            RustImplTraitHeader::Open(RustImplHeaderOpen::Unavailable),
                        )
                    })
                    .collect(),
            };
            for impl_fact in &source_index.facts.items.impls {
                check_census(keep_going)?;
                let primary = source_index
                    .contexts
                    .is_primary(source_index.facts, impl_fact.context);
                let Some(primary) = builder.census_read(primary)? else {
                    continue;
                };
                if !primary {
                    continue;
                }
                if impl_fact.trait_type.is_none() {
                    continue;
                }
                if let Some(subject) = row_of(impl_fact) {
                    let binder;
                    let subject = match subject {
                        Some(subject) => ImplSubject::Row(subject),
                        None => {
                            let result = source_index.contexts.visible_import_binder(
                                source_index.facts,
                                impl_fact.context,
                                keep_going,
                            );
                            let Some(resolved) = builder.census_read(result)? else {
                                continue;
                            };
                            binder = resolved;
                            ImplSubject::Resolve(&binder)
                        }
                    };
                    let result = builder.record_impl_of(
                        rust,
                        token,
                        file,
                        &source_index,
                        impl_fact,
                        trait_unit,
                        subject,
                    );
                    builder.census_unit(result)?;
                    if builder.pair_cap_refused {
                        break 'files;
                    }
                    continue;
                }
                if let Some(header) = answers.get(&impl_fact.declaration) {
                    let result = builder.record_primary_impl(
                        rust,
                        token,
                        file,
                        &source_index,
                        impl_fact,
                        header,
                        Some(HeaderQuestion {
                            asked: trait_unit,
                            declares_queried_member: member_declarations.as_ref().is_some_and(
                                |declarations| declares_any(&impl_fact.body_children, declarations),
                            ),
                        }),
                    );
                    builder.census_unit(result)?;
                    if builder.pair_cap_refused {
                        break 'files;
                    }
                }
            }
        }

        builder.census_check()?;
        if plan
            .spellings
            .iter()
            .any(|spelling| builder.unresolved_trait_identifiers.contains(spelling))
        {
            builder.unenumerable_traits.insert(trait_unit.clone());
        }
        let index = builder.finish_while(keep_going)?;
        check_census(keep_going)?;
        Ok(index.member_family(member))
    }
}

/// The trait a family census asks about when it reads a residual header.
#[derive(Clone, Copy)]
struct HeaderQuestion<'a> {
    asked: &'a CodeUnit,
    /// Whether this impl declares the member the family is asked for.
    declares_queried_member: bool,
}

/// The native trait-header answers of one file's impls, by source declaration.
fn read_impl_headers<'a>(
    headers: &mut dyn HierarchyReadContext<'a>,
    file: &ProjectFile,
    facts: &RustHierarchySourceFacts,
    impls: &[SourceDeclarationId],
) -> Result<HashMap<SourceDeclarationId, RustImplTraitHeader>, RustCargoRouteError> {
    let answers = headers.read(file, facts, impls)?;
    assert_eq!(answers.len(), impls.len(), "one header answer per impl");
    Ok(impls.iter().copied().zip(answers).collect())
}

fn census_read<T>(
    complete: &mut bool,
    result: Result<T, RustCargoRouteError>,
) -> Result<Option<T>, RustCargoRouteError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(RustCargoRouteError::Unavailable) => {
            *complete = false;
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

impl RustHierarchyBuilder<'_> {
    fn census_check(&self) -> Result<(), RustCargoRouteError> {
        match self.census_keep_going {
            Some(keep_going) => check_census(keep_going),
            None => Ok(()),
        }
    }

    fn census_read<T>(
        &mut self,
        result: Result<T, RustCargoRouteError>,
    ) -> Result<Option<T>, RustCargoRouteError> {
        census_read(&mut self.enumeration_complete, result)
    }

    fn census_unit(
        &mut self,
        result: Result<(), RustCargoRouteError>,
    ) -> Result<(), RustCargoRouteError> {
        self.census_read(result).map(|_| ())
    }

    fn record_common_file_facts(
        &mut self,
        rust: &dyn RustFactSource,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source_index: &RustHierarchyFileIndex<'_>,
    ) -> Result<(), RustCargoRouteError> {
        let result = self.record_trait_methods(source_index);
        self.census_unit(result)?;
        for macro_fact in &source_index.facts.items.macros {
            self.census_check()?;
            let result = self.record_macro_expansion(rust, token, file, source_index, macro_fact);
            self.census_unit(result)?;
        }
        Ok(())
    }

    /// Record the methods one canonical primary-tree trait declares, so that
    /// the pairing pass can join an impl member to the exact declaration it
    /// answers. Embedded traits are retained as source evidence but are not
    /// promoted into this hierarchy index.
    fn record_trait_methods(
        &mut self,
        source_index: &RustHierarchyFileIndex<'_>,
    ) -> Result<(), RustCargoRouteError> {
        let facts = source_index.facts;
        let contexts = &source_index.contexts;

        for trait_fact in &facts.items.traits {
            self.census_check()?;
            let primary = contexts.is_primary(facts, trait_fact.context);
            let Some(primary) = self.census_read(primary)? else {
                continue;
            };
            if !primary {
                continue;
            }
            match read_trait_method_table_while(
                source_index,
                trait_fact,
                self.census_keep_going.unwrap_or(&|| true),
            )? {
                TraitMethodTable::Unnameable { traits, members } => {
                    self.unenumerable_traits.extend(traits);
                    self.unenumerable_members.extend(members);
                }
                TraitMethodTable::Read {
                    unit,
                    methods,
                    complete,
                    unnameable_members,
                } => {
                    self.unenumerable_members.extend(unnameable_members);
                    if !complete {
                        self.unenumerable_traits.insert(unit.clone());
                    }
                    for method in &methods {
                        self.census_check()?;
                        self.member_trait.insert(method.unit.clone(), unit.clone());
                    }
                    self.trait_methods.entry(unit).or_default().extend(methods);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn record_primary_impl(
        &mut self,
        rust: &dyn RustFactSource,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source_index: &RustHierarchyFileIndex<'_>,
        impl_fact: &RustImplSourceFact,
        header: &RustImplTraitHeader,
        question: Option<HeaderQuestion<'_>>,
    ) -> Result<(), RustCargoRouteError> {
        let Some(trait_occurrence) = impl_fact.trait_type else {
            return Ok(());
        };
        let trait_type = source_index
            .types
            .get(&trait_occurrence)
            .copied()
            .expect("published impl trait type has a type source fact");
        let binder = source_index.contexts.visible_import_binder(
            source_index.facts,
            impl_fact.context,
            self.census_keep_going.unwrap_or(&|| true),
        )?;
        // An unproved header leaves the impl unattributed: its spelling opens
        // the family of any trait written that way, and no other trait's. A
        // proved external trait is an exclusion when a trait's census asks
        // (no edge, no gap); only the impl that declares the queried member
        // leaves that member's own family not enumerable.
        let trait_unit = match header.which_trait() {
            WhichTrait::Proved(unit)
                if question.is_none_or(|question| {
                    header.implements(question.asked) == Implements::Proved
                }) =>
            {
                unit
            }
            WhichTrait::Inactive => return Ok(()),
            WhichTrait::Proved(_) | WhichTrait::External if question.is_some() => {
                if question.is_some_and(|question| question.declares_queried_member) {
                    self.mark_source_impl_members_unenumerable(source_index, impl_fact);
                }
                return Ok(());
            }
            WhichTrait::Proved(_) | WhichTrait::External | WhichTrait::Gap(_) => {
                if let Some(identifier) = source_type_identifier(trait_type) {
                    note_disqualified(
                        "unresolved_trait_ref",
                        &format!("ident={identifier} file={file:?}"),
                    );
                    self.unresolved_trait_identifiers
                        .insert(identifier.to_string());
                } else {
                    self.enumeration_complete = false;
                }
                self.mark_source_impl_members_unenumerable(source_index, impl_fact);
                return Ok(());
            }
        };
        self.record_impl_of(
            rust,
            token,
            file,
            source_index,
            impl_fact,
            trait_unit,
            ImplSubject::Resolve(&binder),
        )
    }

    /// Record one impl already known to state `trait_unit`: its checks, its
    /// implementer, and its members. The implementer comes from the crate row
    /// when the caller has one, and is resolved from the header otherwise.
    #[allow(clippy::too_many_arguments)]
    fn record_impl_of(
        &mut self,
        rust: &dyn RustFactSource,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source_index: &RustHierarchyFileIndex<'_>,
        impl_fact: &RustImplSourceFact,
        trait_unit: &CodeUnit,
        subject: ImplSubject<'_>,
    ) -> Result<(), RustCargoRouteError> {
        let trait_unit = trait_unit.clone();
        if impl_fact.negation.is_some() {
            note_disqualified(
                "negative_impl",
                &format!("trait={} file={file:?}", trait_unit.fq_name()),
            );
            self.unenumerable_traits.insert(trait_unit);
            self.mark_source_impl_members_unenumerable(source_index, impl_fact);
            return Ok(());
        }

        let Some(target_occurrence) = impl_fact.target_type else {
            note_disqualified(
                "missing_impl_target",
                &format!("trait={} file={file:?}", trait_unit.fq_name()),
            );
            self.unenumerable_traits.insert(trait_unit);
            self.mark_source_impl_members_unenumerable(source_index, impl_fact);
            return Ok(());
        };
        let target_type = source_index
            .types
            .get(&target_occurrence)
            .copied()
            .expect("published impl target type has a type source fact");
        let generic_parameters = source_index
            .generics
            .get(&impl_fact.declaration)
            .copied()
            .unwrap_or(&[]);
        if generic_impl_target_is_dependent(generic_parameters, target_type) {
            note_disqualified(
                "generic_impl_target",
                &format!("trait={}", trait_unit.fq_name()),
            );
            self.unenumerable_traits.insert(trait_unit);
            self.mark_source_impl_members_unenumerable(source_index, impl_fact);
            return Ok(());
        }

        let named = match subject {
            ImplSubject::Resolve(binder) => resolve_rust_hierarchy_source_ref_in_placement(
                rust,
                token,
                file,
                source_index.unique_placement_anchor(),
                &source_index.contexts,
                source_index.facts,
                impl_fact.context,
                binder,
                target_type,
                |candidate| {
                    Ok(is_rust_struct_declaration(rust, candidate)?
                        || is_rust_enum_declaration(rust, candidate)?
                        || is_rust_type_alias_declaration(rust, candidate)?)
                },
            )?,
            ImplSubject::Row(declaration) => {
                match units_at_declarations(
                    rust,
                    std::slice::from_ref(declaration),
                    self.census_keep_going.unwrap_or(&|| true),
                ) {
                    Ok(mut units) => {
                        units.sort();
                        units.dedup();
                        match units.as_slice() {
                            [unit] => Some(unit.clone()),
                            _ => None,
                        }
                    }
                    Err(RustCargoRouteError::Unavailable) => None,
                    Err(error) => return Err(error),
                }
            }
        };
        let Some(implementer) = named else {
            note_disqualified(
                "unresolved_impl_type",
                &format!("trait={} file={file:?}", trait_unit.fq_name()),
            );
            self.unenumerable_traits.insert(trait_unit);
            self.mark_source_impl_members_unenumerable(source_index, impl_fact);
            return Ok(());
        };
        let Some(implementer) = canonical_rust_hierarchy_type(rust, token, implementer)? else {
            note_disqualified(
                "unresolved_impl_type",
                &format!("trait={} file={file:?}", trait_unit.fq_name()),
            );
            self.unenumerable_traits.insert(trait_unit);
            self.mark_source_impl_members_unenumerable(source_index, impl_fact);
            return Ok(());
        };

        let ancestors = self
            .direct_ancestors
            .entry(implementer.clone())
            .or_default();
        if !ancestors.contains(&trait_unit) {
            ancestors.push(trait_unit.clone());
        }
        self.direct_descendants
            .entry(trait_unit.clone())
            .or_default()
            .insert(implementer.clone());
        self.relations.push(TypeRelation {
            from: implementer.clone(),
            to: trait_unit.clone(),
            kind: TypeRelationKind::TraitImplementation,
        });

        self.record_primary_impl_members(source_index, impl_fact, &trait_unit, Some(&implementer));
        Ok(())
    }

    fn record_forward_impl_of(
        &mut self,
        source_index: &RustHierarchyFileIndex<'_>,
        impl_fact: &RustImplSourceFact,
        trait_unit: &CodeUnit,
    ) {
        let target = impl_fact.target_type.map(|occurrence| {
            source_index
                .types
                .get(&occurrence)
                .copied()
                .expect("published impl target type has a type source fact")
        });
        let generic_parameters = source_index
            .generics
            .get(&impl_fact.declaration)
            .copied()
            .unwrap_or(&[]);
        if impl_fact.negation.is_some()
            || target
                .is_none_or(|target| generic_impl_target_is_dependent(generic_parameters, target))
        {
            self.unenumerable_traits.insert(trait_unit.clone());
            self.mark_source_impl_members_unenumerable(source_index, impl_fact);
            return;
        }
        self.record_primary_impl_members(source_index, impl_fact, trait_unit, None);
    }

    fn record_primary_impl_members(
        &mut self,
        source_index: &RustHierarchyFileIndex<'_>,
        impl_fact: &RustImplSourceFact,
        trait_unit: &CodeUnit,
        implementer: Option<&CodeUnit>,
    ) {
        let Some(body) = impl_fact.body else {
            self.unenumerable_traits.insert(trait_unit.clone());
            self.mark_source_impl_members_unenumerable(source_index, impl_fact);
            return;
        };
        let impl_declaration = source_index
            .facts
            .declarations
            .get(impl_fact.declaration.index())
            .expect("published impl declaration has a source fact");
        if source_index
            .syntax
            .get(&impl_declaration.occurrence)
            .copied()
            != Some(false)
            || source_index.syntax.get(&body).copied() != Some(false)
        {
            self.unenumerable_traits.insert(trait_unit.clone());
            self.mark_source_impl_members_unenumerable(source_index, impl_fact);
            return;
        }

        let mut name_counts: HashMap<(&str, bool), usize> = HashMap::default();
        for child in &impl_fact.body_children {
            if self.census_check().is_err() {
                return;
            }
            let is_function = match child.syntax_kind.as_str() {
                "function_item" => true,
                "type_item" => false,
                _ => continue,
            };
            if let Some(links) = child
                .declaration
                .and_then(|id| source_index.declarations.get(&id))
            {
                for unit in links {
                    *name_counts
                        .entry((unit.identifier(), is_function))
                        .or_default() += 1;
                }
            }
        }
        for child in &impl_fact.body_children {
            if self.census_check().is_err() {
                return;
            }
            match child.syntax_kind.as_str() {
                "function_item" => {
                    let Some(declaration) = child.declaration else {
                        self.unenumerable_traits.insert(trait_unit.clone());
                        continue;
                    };
                    let Some(links) = source_index.declarations.get(&declaration) else {
                        self.unenumerable_traits.insert(trait_unit.clone());
                        continue;
                    };
                    let [member] = links.as_slice() else {
                        self.unenumerable_traits.insert(trait_unit.clone());
                        self.mark_source_impl_child_members_unenumerable(source_index, child);
                        continue;
                    };
                    if !member.is_function() || source_index.source_count_by_unit[member] != 1 {
                        self.unenumerable_traits.insert(trait_unit.clone());
                        self.mark_source_impl_child_members_unenumerable(source_index, child);
                        continue;
                    }
                    if name_counts.get(&(member.identifier(), true)).copied() != Some(1)
                        || source_index.syntax.get(&child.occurrence).copied() != Some(false)
                    {
                        self.unenumerable_traits.insert(trait_unit.clone());
                        self.unenumerable_members.insert(member.clone());
                        continue;
                    }
                    let Some(callable) = source_index.callables.get(&declaration).copied() else {
                        self.unenumerable_traits.insert(trait_unit.clone());
                        self.unenumerable_members.insert(member.clone());
                        continue;
                    };
                    if callable.parameters.is_none() {
                        self.unenumerable_traits.insert(trait_unit.clone());
                        self.unenumerable_members.insert(member.clone());
                        continue;
                    }
                    if self.pending.len() >= member_pair_limit() {
                        self.enumeration_complete = false;
                        self.pair_cap_refused = true;
                        return;
                    }
                    let arity = callable
                        .parameter_children
                        .iter()
                        .filter(|parameter| parameter.syntax_kind != "attribute_item")
                        .count();
                    self.pending.push(PendingImplMember {
                        owning_trait: trait_unit.clone(),
                        implementer: implementer.cloned(),
                        member: member.clone(),
                        name: member.identifier().to_string(),
                        arity: Some(arity),
                    });
                }
                "type_item" => {
                    let links = child
                        .declaration
                        .and_then(|id| source_index.declarations.get(&id));
                    let Some([member]) = links.map(Vec::as_slice) else {
                        self.unenumerable_traits.insert(trait_unit.clone());
                        continue;
                    };
                    if !member.is_class()
                        || source_index.source_count_by_unit[member] != 1
                        || name_counts.get(&(member.identifier(), false)).copied() != Some(1)
                        || source_index.syntax.get(&child.occurrence).copied() != Some(false)
                    {
                        self.unenumerable_traits.insert(trait_unit.clone());
                        continue;
                    }
                    if self.pending.len() >= member_pair_limit() {
                        self.enumeration_complete = false;
                        self.pair_cap_refused = true;
                        return;
                    }
                    self.pending.push(PendingImplMember {
                        owning_trait: trait_unit.clone(),
                        implementer: implementer.cloned(),
                        member: member.clone(),
                        name: member.identifier().to_string(),
                        arity: None,
                    });
                }
                "macro_invocation" => {
                    note_disqualified(
                        "macro_in_impl_body",
                        &format!("trait={}", trait_unit.fq_name()),
                    );
                    self.unenumerable_traits.insert(trait_unit.clone());
                }
                _ => {}
            }
        }
    }

    fn mark_source_impl_members_unenumerable(
        &mut self,
        source_index: &RustHierarchyFileIndex<'_>,
        impl_fact: &RustImplSourceFact,
    ) {
        for child in &impl_fact.body_children {
            if self.census_check().is_err() {
                return;
            }
            if child.syntax_kind != "function_item" {
                continue;
            }
            self.mark_source_impl_child_members_unenumerable(source_index, child);
        }
    }

    fn mark_source_impl_child_members_unenumerable(
        &mut self,
        source_index: &RustHierarchyFileIndex<'_>,
        child: &RustItemBodyChildSourceFact,
    ) {
        let Some(declaration) = child.declaration else {
            return;
        };
        if let Some(links) = source_index.declarations.get(&declaration) {
            self.unenumerable_members
                .extend(links.iter().filter(|unit| unit.is_function()).cloned());
        }
    }

    /// Account for the trait impls that live inside a macro's token tree.
    ///
    /// The declaration walk records items from a parsed direct-item macro
    /// tree, so such an impl *is* part of the indexed workspace even though it
    /// is not an `impl_item` of the file's own parse. This pass does not
    /// enumerate those members; it marks the traits they name so no family
    /// claims to be exhaustive over an impl it cannot read.
    fn record_macro_expansion(
        &mut self,
        rust: &dyn RustFactSource,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source_index: &RustHierarchyFileIndex<'_>,
        macro_fact: &RustItemMacroSourceFact,
    ) -> Result<(), RustCargoRouteError> {
        if macro_fact.position != RustItemMacroSourcePosition::DirectItem
            || !source_index
                .contexts
                .is_primary(source_index.facts, macro_fact.context)?
        {
            return Ok(());
        }

        let root = match macro_fact.expansion {
            RustItemMacroExpansion::Parsed(root) => root,
            RustItemMacroExpansion::EmptyInterior => return Ok(()),
            RustItemMacroExpansion::Unavailable(_) | RustItemMacroExpansion::NotRequested => {
                // A direct item macro whose replay was unavailable cannot
                // support an exhaustive hierarchy result. It is not an
                // empty expansion, so retain uncertainty rather than making
                // a false negative look like a proof.
                self.enumeration_complete = false;
                return Ok(());
            }
        };
        self.record_replayed_impls(rust, token, file, source_index, root)
    }

    /// Account for the item macros of one file that could expand to an impl
    /// of the one trait a bounded walk asks about, on the trait's behalf.
    ///
    /// The file is one [`macro_namings`] found: it writes one of the trait's
    /// spellings inside a macro token tree, or the name of a macro defined in a
    /// file that does. Replay reads only an invocation's own tokens, so what a
    /// macro's rules add to them is seen by no fact and no row, as with
    /// tract's `element_wise!(..);`, whose rules write the impl. An invocation
    /// could name the trait when its own input writes a spelling, or when it
    /// invokes one of the macros that brought the file here; a qualified
    /// invocation's macro has no recorded name, so it could be any of them.
    /// Only an invocation crate derivation decided to be a passthrough (its
    /// rules replay the arguments' items and add nothing but a `cfg`
    /// decoration) is known not to add one; any other such module-level item
    /// invocation makes the trait's implementations not exhaustively known,
    /// and is the reason. A decided statement-position invocation's arguments
    /// are read the way a direct item's are: an impl among them is
    /// uncertainty, never a promoted edge, unless the decoration is inactive
    /// in every crate that places the file, when none of them is compiled.
    /// An invocation in a
    /// trait or impl body cannot declare an impl, and one in a function body
    /// is not at an item position.
    #[allow(clippy::too_many_arguments)]
    fn account_item_macros(
        &mut self,
        rust: &dyn RustFactSource,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source_index: &RustHierarchyFileIndex<'_>,
        trait_unit: &CodeUnit,
        spellings: &HashSet<String>,
        namings: &[MacroNaming],
    ) -> Result<(), RustCargoRouteError> {
        if self.unenumerable_traits.contains(trait_unit) {
            return Ok(());
        }
        let facts = source_index.facts;
        let mut invocations = Vec::new();
        for macro_fact in &facts.items.macros {
            self.census_check()?;
            if macro_fact.position == RustItemMacroSourcePosition::Other {
                continue;
            }
            let primary = source_index.contexts.is_primary(facts, macro_fact.context);
            let Some(primary) = self.census_read(primary)? else {
                continue;
            };
            if !primary {
                continue;
            }
            let context = source_index.contexts.context(facts, macro_fact.context);
            let Some(context) = self.census_read(context)? else {
                continue;
            };
            if matches!(
                context.kind,
                RustSourceContextKind::FileRoot | RustSourceContextKind::Module
            ) {
                invocations.push(macro_fact);
            }
        }
        if invocations.is_empty() {
            return Ok(());
        }
        let invoked: HashSet<&str> = namings
            .iter()
            .flatten()
            .map(|(name, _)| name.as_str())
            .collect();
        let inputs: HashMap<SourceOccurrenceId, &RustMacroTokenTree> = facts
            .items
            .macro_inputs
            .iter()
            .map(|input| (input.invocation, &input.tree))
            .collect();
        let decisions = rust.rust_item_macro_decisions(file)?;
        for macro_fact in invocations {
            self.census_check()?;
            let decision = decisions
                .iter()
                .find(|decision| decision.invocation == macro_fact.invocation)
                .unwrap_or_else(|| {
                    panic!(
                        "an item-position macro invocation has its stored row: {macro_fact:?} \
                         in {file:?}, rows {decisions:?}"
                    )
                });
            let input = inputs.get(&macro_fact.invocation).unwrap_or_else(|| {
                panic!(
                    "an item-position macro invocation has its input: {macro_fact:?} in {file:?}"
                )
            });
            let mut input_names_trait = false;
            for token in &input.tokens {
                self.census_check()?;
                if token.syntax_kind == "identifier" && spellings.contains(input.token_text(token))
                {
                    input_names_trait = true;
                    break;
                }
            }
            let invokes_naming_macro = match decision.name.as_deref() {
                Some(name) => invoked.contains(name),
                None => !invoked.is_empty(),
            };
            if !input_names_trait && !invokes_naming_macro {
                continue;
            }
            match decision.decided {
                // Its items exist in no crate that places the file.
                RustItemMacroDecided::Passthrough { compiled: false } => continue,
                RustItemMacroDecided::Passthrough { compiled: true } => {
                    match (macro_fact.position, macro_fact.expansion) {
                        // `record_macro_expansion` replayed it already.
                        (RustItemMacroSourcePosition::DirectItem, _) => continue,
                        (_, RustItemMacroExpansion::Parsed(root)) => {
                            self.record_replayed_impls(rust, token, file, source_index, root)?;
                            continue;
                        }
                        (_, RustItemMacroExpansion::EmptyInterior) => continue,
                        _ => {}
                    }
                }
                RustItemMacroDecided::Undecided => {}
            }
            note_disqualified(
                "unexpanded_item_macro",
                &format!(
                    "trait={} macro={:?} position={:?} invocation={:?} file={file:?} \
                     input_names_trait={input_names_trait} namings={namings:?}",
                    trait_unit.fq_name(),
                    decision.name,
                    macro_fact.position,
                    macro_fact.invocation
                ),
            );
            self.unenumerable_traits.insert(trait_unit.clone());
            return Ok(());
        }
        Ok(())
    }

    /// Record the impls one replayed macro interior holds: each makes the
    /// trait it names unenumerable, and none is promoted to an edge.
    fn record_replayed_impls(
        &mut self,
        rust: &dyn RustFactSource,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source_index: &RustHierarchyFileIndex<'_>,
        root: SourceOccurrenceId,
    ) -> Result<(), RustCargoRouteError> {
        for impl_fact in source_index
            .impls_by_tree_root
            .get(&root)
            .into_iter()
            .flatten()
        {
            self.census_check()?;
            let Some(trait_occurrence) = impl_fact.trait_type else {
                continue;
            };
            let trait_ref = source_index
                .types
                .get(&trait_occurrence)
                .copied()
                .expect("published macro impl trait type has a type source fact");
            let binder_result = source_index.contexts.primary_import_binder(
                source_index.facts,
                impl_fact.context,
                self.census_keep_going.unwrap_or(&|| true),
            );
            let Some(binder) = self.census_read(binder_result)? else {
                continue;
            };
            let result = resolve_rust_hierarchy_source_ref_in_placement(
                rust,
                token,
                file,
                source_index.unique_placement_anchor(),
                &source_index.contexts,
                source_index.facts,
                impl_fact.context,
                &binder,
                trait_ref,
                |candidate| is_rust_trait_declaration(rust, candidate),
            );
            let Some(resolved) = self.census_read(result)? else {
                continue;
            };
            match resolved {
                Some(trait_unit) => {
                    note_disqualified(
                        "macro_item_impl",
                        &format!("trait={}", trait_unit.fq_name()),
                    );
                    self.unenumerable_traits.insert(trait_unit);
                }
                None => {
                    if let Some(identifier) = source_type_identifier(trait_ref) {
                        self.unresolved_trait_identifiers
                            .insert(identifier.to_string());
                    } else {
                        self.enumeration_complete = false;
                    }
                }
            }
        }
        Ok(())
    }

    /// Join every pending impl member to the trait method it answers, then
    /// index the resulting pairs in both directions from the one vector.
    fn finish_while(
        mut self,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<RustHierarchyIndex, RustCargoRouteError> {
        check_census(keep_going)?;
        let mut named_unresolved = Vec::new();
        for trait_unit in self.trait_methods.keys() {
            check_census(keep_going)?;
            if self
                .unresolved_trait_identifiers
                .contains(trait_unit.identifier())
            {
                named_unresolved.push(trait_unit.clone());
            }
        }
        self.unenumerable_traits.extend(named_unresolved);

        let mut member_implements: HashMap<CodeUnit, Vec<RustMemberFamilyEdge>> =
            HashMap::default();
        let mut member_implemented_by: HashMap<CodeUnit, Vec<RustMemberFamilyEdge>> =
            HashMap::default();
        for pending in std::mem::take(&mut self.pending) {
            check_census(keep_going)?;
            let Some(methods) = self.trait_methods.get(&pending.owning_trait) else {
                // The impl resolved to a trait whose own declaration this pass
                // never read, so there is nothing to match its members against.
                note_disqualified(
                    "trait_never_read",
                    &format!("trait={}", pending.owning_trait.fq_name()),
                );
                self.unenumerable_traits.insert(pending.owning_trait);
                self.unenumerable_members.insert(pending.member);
                continue;
            };
            let mut matches = methods
                .iter()
                .filter(|method| method.name == pending.name && method.arity == pending.arity);
            let Some(declaration) = matches.next() else {
                // Rust requires every member of a trait impl to answer a member
                // the trait declares, so an unmatched member means this pass
                // read the trait's method table incompletely.
                note_disqualified(
                    "unmatched_impl_member",
                    &format!(
                        "trait={} member={}",
                        pending.owning_trait.fq_name(),
                        pending.name
                    ),
                );
                self.unenumerable_traits.insert(pending.owning_trait);
                self.unenumerable_members.insert(pending.member);
                continue;
            };
            if matches.next().is_some() {
                note_disqualified(
                    "ambiguous_impl_member",
                    &format!(
                        "trait={} member={}",
                        pending.owning_trait.fq_name(),
                        pending.name
                    ),
                );
                self.unenumerable_traits.insert(pending.owning_trait);
                self.unenumerable_members.insert(pending.member);
                continue;
            }
            member_implements
                .entry(pending.member.clone())
                .or_default()
                .push(RustMemberFamilyEdge {
                    member: declaration.unit.clone(),
                    owner: pending.owning_trait.clone(),
                });
            if let Some(implementer) = pending.implementer {
                member_implemented_by
                    .entry(declaration.unit.clone())
                    .or_default()
                    .push(RustMemberFamilyEdge {
                        member: pending.member.clone(),
                        owner: implementer,
                    });
            }
            self.member_trait
                .insert(pending.member, pending.owning_trait);
        }

        let order = |edges: &mut Vec<RustMemberFamilyEdge>| {
            edges.sort_by(|left, right| {
                left.member
                    .cmp(&right.member)
                    .then_with(|| left.owner.cmp(&right.owner))
            });
            edges.dedup();
        };
        for edges in member_implements.values_mut() {
            order(edges);
        }
        for edges in member_implemented_by.values_mut() {
            order(edges);
        }

        let index = RustHierarchyIndex {
            direct_ancestors: self.direct_ancestors,
            direct_descendants: self.direct_descendants,
            relations: self.relations,
            member_implements,
            member_implemented_by,
            member_trait: self.member_trait,
            unenumerable_traits: self.unenumerable_traits,
            unenumerable_members: self.unenumerable_members,
            enumeration_complete: self.enumeration_complete,
        };
        note_disqualified(
            "index_summary",
            &format!(
                "enumeration_complete={} ancestors={} descendants={} relations={} \
member_trait={} member_implements={} member_implemented_by={} \
unenumerable_traits={} unenumerable_members={} unresolved_trait_identifiers={}",
                index.enumeration_complete,
                index.direct_ancestors.len(),
                index.direct_descendants.len(),
                index.relations.len(),
                index.member_trait.len(),
                index.member_implements.len(),
                index.member_implemented_by.len(),
                index.unenumerable_traits.len(),
                index.unenumerable_members.len(),
                self.unresolved_trait_identifiers.len(),
            ),
        );
        check_census(keep_going)?;
        Ok(index)
    }
}

fn check_census(keep_going: &dyn Fn() -> bool) -> Result<(), RustCargoRouteError> {
    if keep_going() {
        Ok(())
    } else {
        Err(RustCargoRouteError::Cancelled)
    }
}

pub(crate) fn source_type_identifier(ty: &RustTypeSourceFact) -> Option<&str> {
    match &ty.shape {
        RustTypeSourceShape::Path { segments, .. } => {
            segments.last().map(|segment| segment.name.as_str())
        }
        RustTypeSourceShape::Unsupported { .. } | RustTypeSourceShape::Compound { .. } => None,
    }
}

/// Identify an impl target rooted in one of the impl's declared type
/// parameters before nominal lookup can mistake that name for a workspace
/// declaration. A bare or reference-wrapped parameter is blanket; a qualified
/// use such as `T::Assoc`, or another wrapper, is unsupported generic syntax.
fn generic_impl_target_is_dependent(
    generic_parameters: &[RustGenericParameterSourceFact],
    target: &RustTypeSourceFact,
) -> bool {
    let RustTypeSourceShape::Path {
        leading_absolute,
        segments,
    } = &target.shape
    else {
        return false;
    };
    let Some(root) = segments.first() else {
        return false;
    };
    if *leading_absolute {
        return false;
    }
    generic_parameters.iter().any(|parameter| {
        parameter.kind == "type_parameter"
            && parameter
                .name
                .as_ref()
                .is_some_and(|name| name.name.as_str() == root.name.as_str())
    })
}

pub fn canonical_rust_hierarchy_type(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    unit: CodeUnit,
) -> Result<Option<CodeUnit>, RustCargoRouteError> {
    // A namespace-only external impl owner already names its canonical type;
    // there is no local alias declaration to follow. An indexed declaration
    // still must supply canonical properties below.
    if !rust.declares(unit.source(), &unit) {
        return Ok(Some(unit));
    }
    let properties = rust.declaration_source_properties(unit.source(), &|| true)?;
    let properties = properties
        .get(&unit.physical_declaration_key())
        .ok_or(RustCargoRouteError::Unavailable)?;
    if !properties
        .iter()
        .any(|property| property.kind == RustDeclarationKind::TypeAlias)
    {
        return Ok(Some(unit));
    }
    if properties
        .iter()
        .any(|property| property.kind != RustDeclarationKind::TypeAlias)
    {
        return Ok(None);
    }
    let facts = rust.canonical_rust_hierarchy_source_facts(unit.source(), &|| true)?;
    let contexts = RustSourceContextIndex::new(&facts, &|| true)?;
    let aliases: HashMap<_, _> = facts
        .items
        .aliases
        .iter()
        .map(|alias| (alias.declaration, alias))
        .collect();
    let types: HashMap<_, _> = facts.types.iter().map(|ty| (ty.occurrence, ty)).collect();
    let syntax: HashMap<_, _> = facts
        .items
        .syntax
        .iter()
        .map(|syntax| (syntax.occurrence, syntax.has_error))
        .collect();
    let mut resolved = None;
    for property in properties {
        let alias = aliases
            .get(&property.declaration)
            .ok_or(RustCargoRouteError::Unavailable)?;
        // Legacy hierarchy aliases were primary-tree declarations. Retaining
        // raw macro source facts does not by itself expand that admission.
        if !contexts.is_primary(&facts, alias.context)? {
            continue;
        }
        let declaration = &facts.declarations[alias.declaration.index()];
        if syntax.get(&declaration.occurrence) != Some(&false) {
            return Ok(None);
        }
        let Some(target) = alias.target_type else {
            return Ok(None);
        };
        let target = types
            .get(&target)
            .expect("published alias target has a type source fact");
        let binder = contexts.visible_import_binder(&facts, alias.context, &|| true)?;
        let Some(candidate) = resolve_rust_hierarchy_source_ref_in_placement(
            rust,
            token,
            unit.source(),
            Some(&unit),
            &contexts,
            &facts,
            alias.context,
            &binder,
            target,
            |candidate| {
                Ok(is_rust_struct_declaration(rust, candidate)?
                    || is_rust_enum_declaration(rust, candidate)?)
            },
        )?
        else {
            return Ok(None);
        };
        if resolved
            .as_ref()
            .is_some_and(|previous| previous != &candidate)
        {
            return Ok(None);
        }
        resolved = Some(candidate);
    }
    Ok(resolved)
}

fn dotted_fq_name(fq: &brokk_bifrost_core::analyzer::fq_name::FqName) -> String {
    fq.resolved_segments()
        .map(|(segment, _)| segment)
        .collect::<Vec<_>>()
        .join(".")
}

fn rust_module_specifier_scope<'a>(
    specifier: &str,
    lexical_package: &'a str,
    anchor_crate: Option<[u8; 32]>,
) -> PackageLookupScope<'a> {
    match brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
        brokk_bifrost_core::analyzer::Language::Rust,
        specifier,
    )
    .first()
    .map(String::as_str)
    {
        Some("crate") => PackageLookupScope::OwnCrateRoot { anchor_crate },
        Some("self" | "super") => PackageLookupScope::OwnCrateLexical {
            lexical_package,
            anchor_crate,
        },
        _ => PackageLookupScope::External,
    }
}

fn is_relative_rust_module_specifier(specifier: &str) -> bool {
    !matches!(
        rust_module_specifier_scope(specifier, "", None),
        PackageLookupScope::External
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_rust_hierarchy_source_ref<F>(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    contexts: &RustSourceContextIndex,
    facts: &RustHierarchySourceFacts,
    context: SourceOccurrenceId,
    binder: &ImportBinder,
    ty: &RustTypeSourceFact,
    predicate: F,
) -> Result<Option<CodeUnit>, RustCargoRouteError>
where
    F: Fn(&CodeUnit) -> Result<bool, RustCargoRouteError>,
{
    resolve_rust_hierarchy_source_ref_in_placement(
        rust, token, file, None, contexts, facts, context, binder, ty, predicate,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_rust_hierarchy_source_ref_in_placement<F>(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    anchor: Option<&CodeUnit>,
    contexts: &RustSourceContextIndex,
    facts: &RustHierarchySourceFacts,
    context: SourceOccurrenceId,
    binder: &ImportBinder,
    ty: &RustTypeSourceFact,
    predicate: F,
) -> Result<Option<CodeUnit>, RustCargoRouteError>
where
    F: Fn(&CodeUnit) -> Result<bool, RustCargoRouteError>,
{
    // Hierarchy's nominal projection peels references, not pointers or
    // collection wrappers. Preserve generic qualifier placement as well.
    if ty
        .wrappers
        .iter()
        .any(|wrapper| wrapper.kind != RustTypeWrapperSourceKind::Reference)
    {
        return Ok(None);
    }
    let Some(segments) = crate::type_syntax::declaration_owner_path(ty) else {
        return Ok(None);
    };
    let RustTypeSourceShape::Path {
        leading_absolute, ..
    } = &ty.shape
    else {
        unreachable!("declaration owner path requires a structured path");
    };
    let (terminal, prefix) = segments.split_last().expect("nominal path has a terminal");
    let name = terminal.name.as_str();
    let module_path = contexts.module_path(facts, context, &|| true)?;
    let local_module = module_path.join(".");
    let placed_anchor = anchor.filter(|unit| unit.rust_placement_crate().is_some());
    // Mounted declarations resolve relative and crate-rooted paths in their
    // selected Cargo module + enclosing inline module ancestry (#15122),
    // never the physical file stem.
    let file_package = placed_anchor
        .and_then(CodeUnit::rust_placement_module)
        .map(dotted_fq_name)
        .unwrap_or_else(|| {
            crate::declarations::rust_package_name_with(rust.crate_naming_caches(), file)
        });
    let crate_package = placed_anchor
        .and_then(CodeUnit::rust_placement_crate_root)
        .map(dotted_fq_name)
        .unwrap_or_else(|| {
            crate::imports::rust_crate_root_package_with(rust.crate_naming_caches(), file)
        });
    let lexical_package = if local_module.is_empty() {
        file_package
    } else {
        join_rust_fqn(&file_package, &local_module)
    };
    let anchor_crate = placed_anchor.and_then(CodeUnit::rust_placement_crate);
    let lexical_anchor = RustLexicalAnchor {
        lexical_package: &lexical_package,
        crate_package: &crate_package,
        anchor_crate,
    };
    let mut candidates = Vec::new();
    if let Some((head, tail)) = prefix.split_first() {
        let namespace = (!leading_absolute)
            .then(|| binder.bindings.get(&head.name))
            .flatten()
            .filter(|binding| matches!(binding.kind, ImportKind::Namespace));
        let (package, scope) = if let Some(binding) = namespace {
            // The binder owns a semantic module identity. Resolve that base
            // through the shared helper, then append the source-owned tail.
            let package = resolve_rust_module_path_with_crate(
                &lexical_package,
                &crate_package,
                &binding.module_specifier,
            )
            .map(|mut package| {
                for segment in tail {
                    if !package.is_empty() {
                        package.push('.');
                    }
                    package.push_str(&segment.name);
                }
                package
            });
            (
                package,
                rust_module_specifier_scope(
                    &binding.module_specifier,
                    &lexical_package,
                    anchor_crate,
                ),
            )
        } else {
            let segments: Vec<_> = prefix.iter().map(|segment| segment.name.as_str()).collect();
            let scope = if *leading_absolute {
                PackageLookupScope::External
            } else {
                match segments.first().copied() {
                    Some("crate") => PackageLookupScope::OwnCrateRoot { anchor_crate },
                    Some("self" | "super") => PackageLookupScope::OwnCrateLexical {
                        lexical_package: &lexical_package,
                        anchor_crate,
                    },
                    _ => PackageLookupScope::External,
                }
            };
            (
                resolve_rust_module_segments_with_crate(
                    &lexical_package,
                    &crate_package,
                    &segments,
                ),
                scope,
            )
        };
        if let Some(package) = package {
            candidates.extend(units_in_package(
                rust,
                token,
                file,
                &package,
                &crate_package,
                scope,
                name,
            )?);
        }
    } else if !leading_absolute {
        let short_name = join_rust_fqn(&local_module, name);
        candidates.extend(
            rust.declarations_named(file, name)
                .into_iter()
                .filter(|unit| {
                    unit.short_name() == short_name
                        && placed_anchor.is_none_or(|placed| unit.at_same_rust_placement(placed))
                }),
        );
        if let Some(_placed) = placed_anchor {
            if candidates.is_empty() {
                // An `include!()` file shares its mounted module with sibling
                // declarations in the mounting file.
                candidates.extend(units_in_package(
                    rust,
                    token,
                    file,
                    &lexical_package,
                    &crate_package,
                    PackageLookupScope::OwnCrateLexical {
                        lexical_package: &lexical_package,
                        anchor_crate,
                    },
                    name,
                )?);
            }
            // Local/mounted module declarations and explicit named imports
            // both take precedence over glob imports in Rust, even across
            // relative vs external bindings. Split relative
            // (`self`/`super`/`crate`) and external imports so relative paths
            // anchor at the mounted module/crate root while external paths
            // resolve through Cargo dependency bindings (`imported_units`)
            // before falling back to lexical crate-name lookup.
            let mut has_local_match = false;
            for candidate in &candidates {
                if predicate(candidate)? {
                    has_local_match = true;
                    break;
                }
            }
            let has_explicit_import = binder.bindings.iter().any(|(local_name, binding)| {
                matches!(binding.kind, ImportKind::Named | ImportKind::Namespace)
                    && local_name == name
            });
            let skip_globs = has_local_match || has_explicit_import;
            let mut relative_binder = ImportBinder::empty();
            let mut external_binder = ImportBinder::empty();
            for (local_name, binding) in &binder.bindings {
                if skip_globs && matches!(binding.kind, ImportKind::Glob) {
                    continue;
                }
                if is_relative_rust_module_specifier(&binding.module_specifier) {
                    relative_binder
                        .bindings
                        .insert(local_name.clone(), binding.clone());
                } else {
                    external_binder
                        .bindings
                        .insert(local_name.clone(), binding.clone());
                }
            }
            if !relative_binder.bindings.is_empty() {
                candidates.extend(lexically_imported_units(
                    rust,
                    token,
                    file,
                    &relative_binder,
                    &lexical_anchor,
                    name,
                )?);
            }
            if !external_binder.bindings.is_empty() {
                let external_candidates =
                    imported_units(rust, token, file, &external_binder, name)?;
                if !external_candidates.is_empty() {
                    candidates.extend(external_candidates);
                } else {
                    candidates.extend(lexically_imported_units(
                        rust,
                        token,
                        file,
                        &external_binder,
                        &lexical_anchor,
                        name,
                    )?);
                }
            }
        } else {
            candidates.extend(imported_units(rust, token, file, binder, name)?);
            if candidates.is_empty() {
                candidates.extend(lexically_imported_units(
                    rust,
                    token,
                    file,
                    binder,
                    &lexical_anchor,
                    name,
                )?);
            }
        }
    }
    candidates.sort();
    candidates.dedup();
    let mut resolved = None;
    for candidate in candidates {
        if predicate(&candidate)? {
            if resolved.is_some() {
                return Ok(None);
            }
            resolved = Some(candidate);
        }
    }
    Ok(resolved)
}
