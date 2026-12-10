//! Canonical method families: the exact override/implements relation between
//! members (issue #1477 Milestone 4).
//!
//! Before this module the analyzer had no production override relation at all.
//! `TypeHierarchyProvider` answers about *types*, and `implementation_of` links
//! a declaration-only signature to its body, which is a different relation. A
//! method family is the set of declarations an analyzer can *prove* are the
//! same overridable member contract.
//!
//! Three rules make the contract honest, and they are the reason this is a
//! capability rather than a shared algorithm:
//!
//! 1. **Only forward edges are resolved.** The walk resolves the members a
//!    member overrides or implements. `overridden_by` and `implemented_by` are
//!    derived by bounded inversion over those same forward edges, so the two
//!    directions cannot disagree. [`MemberFamilyProvider::member_family`]
//!    answers both directions from one walk, which is what lets both share one
//!    visit budget and one cancellation token.
//! 2. **The owner relationship comes from the real hierarchy walk.** Ancestors
//!    are the analyzer's own `get_direct_ancestors` edges, walked iteratively
//!    with a seen set and a metered frontier. Nothing is matched by
//!    fully-qualified name or by rendered signature text.
//! 3. **Member matching respects overload identity, and says so when it
//!    cannot.** Each language states a measured [`MemberFamilyCapability`].
//!    When the recorded evidence cannot single out one ancestor member, the
//!    answer is `incomplete` with [`MemberFamilyReason::OverloadIdentityUnproven`]
//!    and *no* edge -- never a guessed edge and never a silently empty answer.
//!
//! Support is stated, never defaulted: [`IAnalyzer::member_family_provider`]
//! returns `None` for every language that has not landed a family, and a
//! provider that exists still answers `unsupported` for a member outside the
//! language family it implements.

use std::collections::VecDeque;

use brokk_bifrost_core::analyzer::capabilities::{
    MemberFamilyParameterType, MemberFamilySupertypeArguments,
};
use brokk_bifrost_core::analyzer::model::CallableOverrideModifier;
use brokk_bifrost_core::analyzer::structural::resolution::{
    DeclaredVisibility, MemberFamilyCapability, MemberFamilyOutcome, MemberFamilyReason,
    MethodFamilyRelation,
};

pub use brokk_bifrost_jvm::realm::{JvmExternalMemberIdentity, JvmReceiverSemantics};

use crate::analyzer::common::language_for_file;
use crate::analyzer::semantic::LengthDelimitedDigest;
use crate::analyzer::{CapabilityProvider, CodeUnit, IAnalyzer, Language, TypeHierarchyProvider};
use crate::cancellation::CancellationToken;

/// Domain separator for a canonical method-family id.
const MEMBER_FAMILY_ID_DOMAIN: &[u8] = b"bifrost.member_family.v1";

/// How many type and member visits one member's whole family answer may spend.
///
/// The budget is shared by every walk the answer performs -- the ancestor walk
/// of the queried member, the ancestor walk of each member the root closure
/// reaches, and the descendant walk of the bounded inversion together with the
/// ancestor walk it runs per candidate below. Sharing it is what caps the
/// *product* of the walks rather than each factor: an inversion over 512
/// descendants can no longer spend 512 ancestor visits apiece.
///
/// Exhausting the budget, like cancelling the request, is reported as
/// [`MemberFamilyReason::HierarchyTruncated`]: the walk stopped before it saw
/// the whole hierarchy, so the answer is `incomplete` and carries no edge.
const MAX_FAMILY_VISITS: usize = 4_096;

/// What one language answers about method families.
///
/// The table below is *total*: it is an exhaustive `match` over every
/// [`Language`] variant with no wildcard arm, so adding a language to the enum
/// fails to compile until someone states what it answers here. That is the
/// point. Eleven independent resolvers cannot honestly inherit a default
/// `supported`, and a language that has landed no family must say so rather
/// than return an empty set a policy would read as proof (#1721).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberFamilySupport {
    /// The language has a provider, and this is the strongest member-identity
    /// evidence its declaration walk records.
    Supported(MemberFamilyCapability),
    /// The language has no provider. The string names the fact that is
    /// missing, so a reader knows what closing the gap requires.
    Unsupported(&'static str),
}

impl MemberFamilySupport {
    /// The capability a member of this language reports. Unsupported languages
    /// report [`MemberFamilyCapability::Unsupported`], never a weaker-but-real
    /// level that would read as a partial answer.
    pub const fn capability(self) -> MemberFamilyCapability {
        match self {
            Self::Supported(capability) => capability,
            Self::Unsupported(_) => MemberFamilyCapability::Unsupported,
        }
    }

    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Supported(_))
    }
}

/// The total per-language method-family support table.
///
/// Every capability below is *measured*, not aspirational: it states what the
/// language's declaration walk actually records, which is why no language
/// claims [`MemberFamilyCapability::ErasedParameterTypes`]. No adapter resolves
/// or erases a parameter's declared type; each records the written spelling.
pub const fn member_family_support(language: Language) -> MemberFamilySupport {
    match language {
        // Nominal hierarchies walked by `nominal_member_family` below.
        Language::Java | Language::CSharp | Language::Scala => {
            MemberFamilySupport::Supported(MemberFamilyCapability::ParameterTypeSpellings)
        }
        // Structural: the workspace satisfaction index answers, and Go has no
        // overloading, so a whole method key singles a member out.
        Language::Go => {
            MemberFamilySupport::Supported(MemberFamilyCapability::ParameterTypeSpellings)
        }
        // Trait members and their impls, answered by the Rust hierarchy index.
        Language::Rust => {
            MemberFamilySupport::Supported(MemberFamilyCapability::ParameterTypeSpellings)
        }
        Language::Kotlin => MemberFamilySupport::Unsupported(
            "get_direct_ancestors does not distinguish a Kotlin interface edge from a superclass \
             edge, so an edge's relation would be unstatable",
        ),
        Language::Php => MemberFamilySupport::Unsupported(
            "a `use`d PHP trait flattens its members into the using class, and whether that is an \
             `implements` edge or no edge at all is an unmade contract decision",
        ),
        Language::Cpp => MemberFamilySupport::Unsupported(
            "the C++ declaration store indexes static and non-static members under one \
             `owner.member` form and no structured `virtual` modifier reaches the resolver",
        ),
        Language::JavaScript | Language::Python => {
            MemberFamilySupport::Unsupported("the language declares no override relation")
        }
        Language::TypeScript => MemberFamilySupport::Unsupported(
            "TypeScript typing is structural, so `implements` is a type-level question rather \
             than a member-level declaration",
        ),
        Language::Ruby => MemberFamilySupport::Unsupported(
            "Ruby module inclusion and singleton reopening resolve at run time, so a declaration \
             proves no family",
        ),
        Language::None => MemberFamilySupport::Unsupported("the file has no analyzed language"),
    }
}

/// One proven family edge from a member to a member it overrides or
/// implements, or -- after inversion -- from a member to a member that
/// overrides or implements it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberFamilyEdge {
    /// The member at the other end of the edge, by exact `CodeUnit` identity.
    pub target: CodeUnit,
    /// The target's owning type, as the hierarchy walk found it.
    pub owner: CodeUnit,
    /// `overrides`/`implements` for a forward edge, `overridden_by`/
    /// `implemented_by` for an inverted one.
    pub relation: MethodFamilyRelation,
    /// Hierarchy hops between the two owners on the route that found this
    /// edge. Always at least one: a member never overrides its own sibling.
    pub depth: usize,
    /// Whether structure singled the target out -- it was the ancestor's only
    /// member of that name and arity, or the only one whose resolved parameter
    /// types agree -- rather than the weaker parameter-spelling discriminator.
    pub structurally_unique: bool,
}

/// One member's family answer.
///
/// `outcome` summarizes both directions. Ancestors close forward edges and
/// roots; descendants close inverse edges. Incomplete answers retain established
/// edges, but never carry a family id.
#[derive(Debug, Clone)]
pub struct MemberFamilyAnswer {
    pub capability: MemberFamilyCapability,
    pub outcome: MemberFamilyOutcome,
    pub reason: Option<MemberFamilyReason>,
    pub ancestors: MemberFamilyCompleteness,
    pub descendants: MemberFamilyCompleteness,
    pub unread_ancestors: Vec<String>,
    /// The forward edges first, each ordered by target identity, then the
    /// bounded inversion of the same relation, likewise ordered. One vector
    /// because one walk produced both under one budget.
    pub edges: Vec<MemberFamilyEdge>,
    /// The deterministically ordered established roots of this member's family: the
    /// members reachable by following forward edges that themselves override
    /// or implement nothing. A member with no forward edges is its own root.
    pub roots: Vec<CodeUnit>,
}

/// Completeness and its reason for one direction of a nominal family.
#[derive(Debug, Clone, Copy)]
pub struct MemberFamilyCompleteness {
    pub outcome: MemberFamilyOutcome,
    pub reason: Option<MemberFamilyReason>,
}

impl MemberFamilyCompleteness {
    pub fn is_proven(self) -> bool {
        matches!(
            self.outcome,
            MemberFamilyOutcome::Proven | MemberFamilyOutcome::NoFamily
        )
    }
}

impl MemberFamilyAnswer {
    fn not_proven(
        capability: MemberFamilyCapability,
        outcome: MemberFamilyOutcome,
        reason: MemberFamilyReason,
    ) -> Self {
        debug_assert!(
            outcome != MemberFamilyOutcome::Proven,
            "a proven family states no reason"
        );
        Self {
            capability,
            outcome,
            reason: Some(reason),
            ancestors: MemberFamilyCompleteness {
                outcome,
                reason: Some(reason),
            },
            descendants: MemberFamilyCompleteness {
                outcome,
                reason: Some(reason),
            },
            unread_ancestors: Vec::new(),
            edges: Vec::new(),
            roots: Vec::new(),
        }
    }

    /// The complete answer for a member the language excludes from families.
    pub fn no_family(capability: MemberFamilyCapability, reason: MemberFamilyReason) -> Self {
        debug_assert!(reason.is_proven_exclusion());
        Self::not_proven(capability, MemberFamilyOutcome::NoFamily, reason)
    }

    pub fn incomplete(capability: MemberFamilyCapability, reason: MemberFamilyReason) -> Self {
        Self::not_proven(capability, MemberFamilyOutcome::Incomplete, reason)
    }

    /// An open family whose retained edges meet the same proof standard as a
    /// proven family's edges. The roots are those established by the walk.
    pub fn incomplete_with_edges(
        capability: MemberFamilyCapability,
        reason: MemberFamilyReason,
        edges: Vec<MemberFamilyEdge>,
        roots: Vec<CodeUnit>,
    ) -> Self {
        Self {
            edges,
            roots,
            ..Self::incomplete(capability, reason)
        }
    }

    /// The answer for a member whose language exposes no family provider at
    /// all. Published so the query layer states `unsupported` rather than
    /// inventing an empty exhaustive family.
    pub fn unsupported_answer() -> Self {
        Self::unsupported()
    }

    fn unsupported() -> Self {
        Self::not_proven(
            MemberFamilyCapability::Unsupported,
            MemberFamilyOutcome::Unsupported,
            MemberFamilyReason::UnsupportedLanguage,
        )
    }

    pub fn is_proven(&self) -> bool {
        self.ancestors.is_proven() && self.descendants.is_proven()
    }
}

#[doc(hidden)]
pub fn proven_member_family_answer(
    capability: MemberFamilyCapability,
    member: &CodeUnit,
    implements: impl IntoIterator<Item = (CodeUnit, CodeUnit)>,
    implemented_by: impl IntoIterator<Item = (CodeUnit, CodeUnit)>,
) -> MemberFamilyAnswer {
    let implements: Vec<_> = implements.into_iter().collect();
    let roots = if implements.is_empty() {
        vec![member.clone()]
    } else {
        let mut roots: Vec<CodeUnit> = implements
            .iter()
            .map(|(member, _)| member.clone())
            .collect();
        roots.sort();
        roots.dedup();
        roots
    };
    let edges = implements
        .into_iter()
        .map(|(target, owner)| MemberFamilyEdge {
            target,
            owner,
            relation: MethodFamilyRelation::Implements,
            depth: 1,
            structurally_unique: true,
        })
        .chain(
            implemented_by
                .into_iter()
                .map(|(target, owner)| MemberFamilyEdge {
                    target,
                    owner,
                    relation: MethodFamilyRelation::ImplementedBy,
                    depth: 1,
                    structurally_unique: true,
                }),
        )
        .collect();
    MemberFamilyAnswer {
        capability,
        outcome: MemberFamilyOutcome::Proven,
        reason: None,
        ancestors: MemberFamilyCompleteness {
            outcome: MemberFamilyOutcome::Proven,
            reason: None,
        },
        descendants: MemberFamilyCompleteness {
            outcome: MemberFamilyOutcome::Proven,
            reason: None,
        },
        unread_ancestors: Vec::new(),
        edges,
        roots,
    }
}

/// Why an external-root workspace member-family query is incomplete even
/// though it is supported and was not cancelled or budget-exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExternalMemberFamilyIncompleteReason {
    ExternalRootUnresolved,
    HierarchyFactsUnavailable,
    MemberFactsUnavailable,
    OverloadIdentityUnproven,
    MixedJvmRealmUnsupported(Language),
}

/// Completion of an external-root workspace member-family query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExternalMemberFamilyStatus {
    Complete,
    Incomplete(ExternalMemberFamilyIncompleteReason),
    Unsupported,
    Cancelled,
    BudgetExhausted,
}

/// Exact workspace declarations that can implement or override one external
/// JVM member.
///
/// `Complete` candidates are every workspace implementation. An
/// `Incomplete(ExternalRootUnresolved)` answer may also carry candidates: the
/// overrides a walk proved before a supertype nothing resolves left the family
/// open (#10497). Consumers keep them as possible targets, and the open status
/// keeps a targetless dispatch boundary, so no partial set is published as an
/// exhaustive answer. Every other status carries no candidates.
#[derive(Debug, Clone)]
pub struct ExternalMemberFamilyAnswer {
    pub status: ExternalMemberFamilyStatus,
    pub candidates: Vec<CodeUnit>,
    pub visited: usize,
}

/// Exact, request-scoped declaration identity, including declarations (such
/// as Rust impl blocks) which have no display CodeUnit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MemberOwnerIdentity {
    pub file: crate::analyzer::ProjectFile,
    pub declaration: brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId,
}

/// A resolved Self and its exact type-parameter replacements. Empty means a
/// non-generic Self, not an unknown substitution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMemberSelf {
    pub declaration: CodeUnit,
    pub substitution: Vec<(
        CodeUnit,
        brokk_bifrost_core::analyzer::model::StructuredTypeIdentity,
    )>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberOwnerUnknownReason {
    Unsupported,
    ContractUnavailable,
    BodyUnavailable,
    DeclarationLinks,
    GeneratedSurface,
    ConditionalSurface,
    UnresolvedSelf,
    GenericOwner,
    NoDefaultBody,
    FactsUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberOwnerSelectionReason {
    OwnItem,
    Default,
    Unknown(MemberOwnerUnknownReason),
}

#[derive(Debug, Clone)]
pub struct MemberOwnerSelection {
    pub owner: MemberOwnerIdentity,
    pub resolved_self: Option<ResolvedMemberSelf>,
    pub selected_method: Option<CodeUnit>,
    pub reason: MemberOwnerSelectionReason,
}

impl MemberOwnerSelection {
    /// Heap retained by an owned selection; inline handles are counted by its container.
    pub fn allocated_bytes(&self) -> usize {
        self.allocated_bytes_with(&mut Default::default())
    }

    #[doc(hidden)]
    pub fn allocated_bytes_with(
        &self,
        census: &mut brokk_bifrost_core::analyzer::model::CodeUnitAllocationCensus,
    ) -> usize {
        self.owner.file.retained_bytes()
            + self
                .selected_method
                .as_ref()
                .map_or(0, |unit| census.allocated_heap_bytes(unit))
            + self.resolved_self.as_ref().map_or(0, |resolved| {
                census.allocated_heap_bytes(&resolved.declaration)
                    + resolved.substitution.capacity()
                        * std::mem::size_of::<(
                            CodeUnit,
                            brokk_bifrost_core::analyzer::model::StructuredTypeIdentity,
                        )>()
                    + resolved
                        .substitution
                        .iter()
                        .map(|(unit, ty)| {
                            census.allocated_heap_bytes(unit) + ty.estimated_retained_bytes()
                        })
                        .sum::<usize>()
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MemberOwnerInventoryReason {
    Cancelled,
    ReaderUnavailable(brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause),
    Unsupported,
    ContractUnavailable,
    FactsUnavailable,
    /// No per-trait readiness certificate exists yet (#13304).
    ImplementorReadinessUnavailable {
        trait_declaration: CodeUnit,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MemberOwnerInventoryStatus {
    Closed,
    Open(Vec<MemberOwnerInventoryReason>),
}

/// An immutable inventory whose required allocation remains charged while a
/// request or consumer holds it.
#[derive(Debug, Clone)]
pub struct MemberOwnerRows(
    Option<
        std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<MemberOwnerSelection>>>,
    >,
    // A filtered clone keeps its source allocation and its charge alive.
    Option<
        std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<MemberOwnerSelection>>>,
    >,
);

impl MemberOwnerRows {
    pub fn new(
        owners: Vec<MemberOwnerSelection>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        if owners.is_empty() {
            return Self::empty();
        }
        let bytes = Self::estimate(&owners)
            + (owners.capacity() - owners.len()) * std::mem::size_of::<MemberOwnerSelection>();
        Self(
            Some(std::sync::Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_required_with_bytes(
                    budget, owners, bytes,
                ),
            )),
            None,
        )
    }

    /// Copy matching rows while retaining the charged source for shared Arc backings.
    pub fn filtered(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        keep: impl Fn(&MemberOwnerSelection) -> bool,
    ) -> Self {
        let count = self.iter().filter(|owner| keep(owner)).count();
        if count == 0 {
            return Self::empty();
        }
        let clone_heap: usize = self
            .iter()
            .filter(|owner| keep(owner))
            .map(|owner| {
                owner.resolved_self.as_ref().map_or(0, |resolved| {
                    resolved.substitution.len()
                        * std::mem::size_of::<(
                            CodeUnit,
                            brokk_bifrost_core::analyzer::model::StructuredTypeIdentity,
                        )>()
                        + resolved
                            .substitution
                            .iter()
                            .map(|(_, ty)| ty.estimated_retained_bytes())
                            .sum::<usize>()
                })
            })
            .sum();
        let bytes = 2 * std::mem::size_of::<usize>()
            + std::mem::size_of::<
                brokk_bifrost_core::retention_budget::Accounted<Vec<MemberOwnerSelection>>,
            >()
            + count * std::mem::size_of::<MemberOwnerSelection>()
            + clone_heap;
        let charge =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(budget, bytes);
        let mut owners = Vec::with_capacity(count);
        owners.extend(self.iter().filter(|owner| keep(owner)).cloned());
        drop(charge);
        Self(
            Some(std::sync::Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_required_with_bytes(
                    budget, owners, bytes,
                ),
            )),
            self.1.clone().or_else(|| self.0.clone()),
        )
    }
    fn estimate(owners: &[MemberOwnerSelection]) -> usize {
        let mut census = Default::default();
        2 * std::mem::size_of::<usize>()
            + std::mem::size_of::<
                brokk_bifrost_core::retention_budget::Accounted<Vec<MemberOwnerSelection>>,
            >()
            + std::mem::size_of_val(owners)
            + owners
                .iter()
                .map(|owner| owner.allocated_bytes_with(&mut census))
                .sum::<usize>()
    }
    pub fn empty() -> Self {
        Self(None, None)
    }
}
impl std::ops::Deref for MemberOwnerRows {
    type Target = [MemberOwnerSelection];
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().map_or(&[], |rows| rows.as_slice())
    }
}
impl<'a> IntoIterator for &'a MemberOwnerRows {
    type Item = &'a MemberOwnerSelection;
    type IntoIter = std::slice::Iter<'a, MemberOwnerSelection>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

pub struct MemberOwnerSelections {
    /// The existing family answer's descendant completion, without promotion.
    pub family_completeness: MemberFamilyCompleteness,
    pub inventory: MemberOwnerInventoryStatus,
    pub owners: MemberOwnerRows,
    budget: Option<brokk_bifrost_core::retention_budget::RetentionBudget>,
    _inventory_charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

impl std::fmt::Debug for MemberOwnerSelections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberOwnerSelections")
            .field("family_completeness", &self.family_completeness)
            .field("inventory", &self.inventory)
            .field("owners", &self.owners)
            .finish()
    }
}
impl Clone for MemberOwnerSelections {
    fn clone(&self) -> Self {
        match &self.budget {
            Some(budget) => Self::new(
                self.family_completeness,
                self.inventory.clone(),
                self.owners.clone(),
                budget,
            ),
            None => Self {
                family_completeness: self.family_completeness,
                inventory: self.inventory.clone(),
                owners: self.owners.clone(),
                budget: None,
                _inventory_charge: Default::default(),
            },
        }
    }
}

impl MemberOwnerSelections {
    pub fn new(
        family_completeness: MemberFamilyCompleteness,
        inventory: MemberOwnerInventoryStatus,
        owners: MemberOwnerRows,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        let mut answer = Self {
            family_completeness,
            inventory,
            owners,
            budget: Some(budget.clone()),
            _inventory_charge: Default::default(),
        };
        answer._inventory_charge =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                budget,
                answer.inventory_retain_bytes(),
            );
        answer
    }

    pub fn inventory_has_operational_failure(&self) -> bool {
        match &self.inventory {
            MemberOwnerInventoryStatus::Closed => false,
            MemberOwnerInventoryStatus::Open(reasons) => reasons.iter().any(|reason| {
                matches!(
                    reason,
                    MemberOwnerInventoryReason::Cancelled
                        | MemberOwnerInventoryReason::FactsUnavailable
                        | MemberOwnerInventoryReason::ReaderUnavailable(_)
                )
            }),
        }
    }

    pub fn inventory_retain_bytes(&self) -> usize {
        match &self.inventory {
            MemberOwnerInventoryStatus::Closed => 0,
            MemberOwnerInventoryStatus::Open(reasons) => {
                reasons.capacity() * std::mem::size_of::<MemberOwnerInventoryReason>()
                    + reasons
                        .iter()
                        .map(|reason| match reason {
                            MemberOwnerInventoryReason::ImplementorReadinessUnavailable {
                                trait_declaration,
                            } => trait_declaration.allocated_bytes(),
                            _ => 0,
                        })
                        .sum::<usize>()
            }
        }
    }

    pub fn unsupported() -> Self {
        Self {
            family_completeness: MemberFamilyAnswer::unsupported_answer().descendants,
            inventory: MemberOwnerInventoryStatus::Open(vec![
                MemberOwnerInventoryReason::Unsupported,
            ]),
            owners: MemberOwnerRows::empty(),
            budget: None,
            _inventory_charge: Default::default(),
        }
    }
}

impl ExternalMemberFamilyAnswer {
    pub fn unsupported() -> Self {
        Self::stopped(ExternalMemberFamilyStatus::Unsupported, 0)
    }

    pub fn incomplete(reason: ExternalMemberFamilyIncompleteReason, visited: usize) -> Self {
        Self::stopped(ExternalMemberFamilyStatus::Incomplete(reason), visited)
    }

    #[doc(hidden)]
    pub fn stopped(status: ExternalMemberFamilyStatus, visited: usize) -> Self {
        debug_assert!(status != ExternalMemberFamilyStatus::Complete);
        Self {
            status,
            candidates: Vec::new(),
            visited,
        }
    }

    pub const fn is_complete(&self) -> bool {
        matches!(self.status, ExternalMemberFamilyStatus::Complete)
    }
}

/// The per-language capability for exact member-family edges.
///
/// There is deliberately no blanket implementation and no default `supported`.
/// A language that has not landed a family exposes no provider at all, and
/// [`crate::analyzer::IAnalyzer::member_family_provider`] returns `None`, which
/// the query layer reports as an `unsupported` outcome row.
pub trait MemberFamilyProvider: CapabilityProvider + Send + Sync {
    /// What this provider can prove about *this* member's overload identity.
    /// A member in a language the provider does not implement is
    /// [`MemberFamilyCapability::Unsupported`].
    fn member_family_capability(&self, member: &CodeUnit) -> MemberFamilyCapability;

    /// One member's whole family: the forward edges (the members it overrides
    /// or implements) followed by the bounded inversion of the same relation
    /// (the members that override or implement it).
    ///
    /// Both directions come from one walk so that they share one visit budget
    /// and one cancellation token; a caller that asked for them separately
    /// would pay for the forward relation twice and could cap neither.
    /// `cancellation` is checked at every visit, and a cancelled or exhausted
    /// walk answers `incomplete` with
    /// [`MemberFamilyReason::HierarchyTruncated`], retaining established edges.
    fn member_family(
        &self,
        member: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> MemberFamilyAnswer;

    /// Exact workspace implementations or overrides of an external JVM
    /// member. `max_visits` is supplied by the caller and covers the complete
    /// workspace hierarchy/member scan; cancellation and exhaustion are
    /// distinguishable so neither can be mistaken for a complete-empty proof.
    fn external_member_family(
        &self,
        _identity: &JvmExternalMemberIdentity,
        _max_visits: usize,
        _cancellation: Option<&CancellationToken>,
    ) -> ExternalMemberFamilyAnswer {
        ExternalMemberFamilyAnswer::unsupported()
    }

    /// Share the actual selected reader across a synchronous owner-selection batch.
    fn with_member_owner_selection_batch(
        &self,
        _member: &CodeUnit,
        _cancellation: Option<&CancellationToken>,
        callback: &mut dyn FnMut(),
    ) {
        callback();
    }

    /// Select each workspace impl owner's own item or proven inherited body.
    /// A concrete Self is an exact identity filter, never an applicability or
    /// blanket-impl matcher. Owners whose Self is unresolved are retained as
    /// Unknown; only known, different Self identities are excluded.
    /// Unknown owner selection and open inventory are independent evidence;
    /// neither permits guessing a default.
    fn member_owner_selections(
        &self,
        _member: &CodeUnit,
        _receiver: brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape,
        _concrete_self: Option<&ResolvedMemberSelf>,
        _call_site: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
    ) -> MemberOwnerSelections {
        MemberOwnerSelections::unsupported()
    }
}

/// Run owner selections in one reader scope without retaining the reader.
pub fn with_member_owner_selection_batch<T>(
    analyzer: &dyn IAnalyzer,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
    run: impl FnOnce() -> T,
) -> T {
    let mut run = Some(run);
    let mut result = None;
    let mut callback = || result = Some(run.take().expect("owner selection batch called once")());
    if let Some(provider) = analyzer.member_family_provider() {
        provider.with_member_owner_selection_batch(member, cancellation, &mut callback);
    } else {
        callback();
    }
    result.expect("owner selection batch callback was called")
}

/// The shared state of one member's family answer: the two sources the walk
/// reads, the request's cancellation token, and the one visit budget every
/// walk of that answer draws from.
struct FamilyWalk<'a> {
    analyzer: &'a dyn IAnalyzer,
    hierarchy: &'a dyn TypeHierarchyProvider,
    query: &'a mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery,
    rules: &'a dyn NominalFamilyRules,
    cancellation: Option<&'a CancellationToken>,
    remaining: usize,
}

impl<'a> FamilyWalk<'a> {
    fn new(
        analyzer: &'a dyn IAnalyzer,
        hierarchy: &'a dyn TypeHierarchyProvider,
        query: &'a mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery,
        rules: &'a dyn NominalFamilyRules,
        cancellation: Option<&'a CancellationToken>,
    ) -> Self {
        Self {
            analyzer,
            hierarchy,
            query,
            rules,
            cancellation,
            remaining: MAX_FAMILY_VISITS,
        }
    }

    /// Charge one type or member visit against the shared budget, and check
    /// the request's cancellation token while doing it.
    ///
    /// Every loop of every walk calls this exactly once per visit it is about
    /// to make, so no loop in this module can run past the budget or past a
    /// cancelled request.
    fn spend(&mut self) -> Result<(), MemberFamilyReason> {
        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
            || self.remaining == 0
        {
            return Err(MemberFamilyReason::HierarchyTruncated);
        }
        self.remaining -= 1;
        Ok(())
    }
}

/// What one member's ancestor walk found.
///
/// `Edges` carries a closed forward enumeration. `Answer` states an
/// exclusion, an unsupported language, or an incomplete enumeration retaining
/// established edges. Inversion can consume those edges while preserving the
/// gap; exact root discovery requires a closed forward enumeration.
enum ForwardStep {
    Edges {
        owner: CodeUnit,
        edges: Vec<MemberFamilyEdge>,
    },
    Answer(MemberFamilyAnswer),
}

/// The forward edges of exactly one member, and nothing else.
///
/// This function is the *only* place an ancestor hierarchy is walked, and it
/// never calls itself, [`family_roots`], or [`inverse_edges`]. Root discovery
/// and inversion are separate iterative closures that call it. That layering is
/// what makes an inheritance cycle safe: before this split, root discovery
/// re-entered the forward walk, each frame started a fresh seen set, and
/// `class A extends B` with `class B extends A` -- which javac rejects but
/// Bifrost parses while the file is being edited -- alternated frames until the
/// stack overflowed.
///
/// A stopped walk returns an incomplete answer retaining the established edges.
fn forward_edges(walk: &mut FamilyWalk<'_>, member: &CodeUnit) -> ForwardStep {
    let language = language_for_file(member.source());
    // Two gates, and they are different questions. The first is whether this
    // rule answers for this member's language at all; the second is whether
    // the support table still lists that language as supported. Consulting the
    // table here is what gives it teeth: removing a language from it disables
    // the provider rather than leaving a stale claim beside live code.
    if language != walk.rules.language() || !member_family_support(language).is_supported() {
        return ForwardStep::Answer(MemberFamilyAnswer::unsupported());
    }
    let Some(facts) = MemberFacts::read(walk.analyzer, member) else {
        return ForwardStep::Answer(MemberFamilyAnswer::incomplete(
            MemberFamilyCapability::Unsupported,
            MemberFamilyReason::ModifiersUnrecorded,
        ));
    };
    let capability = facts.capability;
    if !member.is_function() {
        return ForwardStep::Answer(MemberFamilyAnswer::no_family(
            capability,
            MemberFamilyReason::NotAMethod,
        ));
    }
    if let Some(reason) = walk.rules.exclusion(&facts) {
        return ForwardStep::Answer(MemberFamilyAnswer::no_family(capability, reason));
    }
    let Some(owner) = walk.analyzer.parent_of(member).filter(CodeUnit::is_class) else {
        return ForwardStep::Answer(MemberFamilyAnswer::incomplete(
            capability,
            MemberFamilyReason::OwnerUnknown,
        ));
    };

    // Breadth-first over the analyzer's own ancestor edges. A branch stops at
    // the first ancestor that declares a matching member, because the forward
    // relation is to the nearest redeclaration on that route; deeper members of
    // the same chain are reached transitively through that one's own edges.
    let mut edges: Vec<MemberFamilyEdge> = Vec::new();
    let mut unread_ancestors = Vec::new();
    let mut hierarchy_incomplete = false;
    let mut hierarchy_ambiguous = false;
    // Read once: every ancestor candidate is compared against these.
    let member_types = walk.hierarchy.member_family_parameter_types(member);
    let mut seen = vec![owner.clone()];
    let mut frontier = VecDeque::from([(owner.clone(), 0_usize, Substitution::Identity)]);
    while let Some((type_unit, depth, substitution)) = frontier.pop_front() {
        hierarchy_incomplete |= !walk.query.direct_ancestors(&type_unit).is_complete();
        let ancestors = walk.query.member_family_ancestors(&type_unit);
        hierarchy_ambiguous |= !ancestors.ambiguous.is_empty();
        for ancestor in ancestors.unread {
            if ancestor.inventory.is_none_or(|inventory| {
                walk.hierarchy
                    .member_family_inventory_matches(member, inventory)
            }) {
                unread_ancestors.push(ancestor.name);
            }
        }
        for ancestor in ancestors.resolved {
            if seen.contains(&ancestor) {
                continue;
            }
            if let Err(reason) = walk.spend() {
                return ForwardStep::Answer(MemberFamilyAnswer::incomplete_with_edges(
                    capability,
                    reason,
                    edges,
                    Vec::new(),
                ));
            }
            seen.push(ancestor.clone());
            // Only a structurally read parameter list can name an owner type
            // parameter, so only then is the supertype clause worth reading.
            let ancestor_substitution =
                if member_types.as_ref().is_some_and(|types| !types.is_empty()) {
                    substitution.through(
                        walk.hierarchy
                            .member_family_supertype_arguments(&type_unit, &ancestor),
                    )
                } else {
                    Substitution::Unknown
                };
            let candidate = ParameterEvidence {
                hierarchy: walk.hierarchy,
                member_types: member_types.as_deref(),
                substitution: &ancestor_substitution,
            };
            match matching_member(walk.rules, walk.analyzer, &ancestor, &facts, &candidate) {
                AncestorMatch::None => {
                    frontier.push_back((ancestor, depth + 1, ancestor_substitution))
                }
                AncestorMatch::Unproven(reason) => {
                    return ForwardStep::Answer(MemberFamilyAnswer::incomplete_with_edges(
                        capability,
                        reason,
                        edges,
                        Vec::new(),
                    ));
                }
                AncestorMatch::One {
                    target,
                    relation,
                    structurally_unique,
                } => edges.push(MemberFamilyEdge {
                    target,
                    owner: ancestor,
                    relation,
                    depth: depth + 1,
                    structurally_unique,
                }),
            }
        }
    }
    unread_ancestors.sort();
    unread_ancestors.dedup();
    if hierarchy_ambiguous
        || hierarchy_incomplete
        || !unread_ancestors.is_empty()
        || (edges.is_empty()
            && facts.override_modifier() == Some(CallableOverrideModifier::Override))
    {
        let mut answer = MemberFamilyAnswer::incomplete_with_edges(
            capability,
            if hierarchy_ambiguous {
                MemberFamilyReason::HierarchyAmbiguous
            } else {
                MemberFamilyReason::AncestorExternalUnindexed
            },
            edges,
            Vec::new(),
        );
        answer.unread_ancestors = unread_ancestors;
        return ForwardStep::Answer(answer);
    }
    edges.sort_by(|left, right| left.target.cmp(&right.target));
    ForwardStep::Edges { owner, edges }
}

/// One member's family in both directions for a language whose overriding is
/// *nominal*: a member redefines a member of a named ancestor type.
///
/// Parameterized over three things and no more. `analyzer` holds members and
/// their recorded declaration metadata. `hierarchy` holds ancestor and
/// descendant edges. `rules` is the language's own override rule -- what
/// excludes a member from families, whether an ancestor is a class or an
/// interface, and when an ancestor member is the one this member redefines.
/// Java, C# and Scala differ only in `rules`; the walk, the budget, the seen
/// sets, the root closure, the inversion and the family id are shared, which
/// is what makes their answers comparable rather than merely similar.
///
/// The two are separate parameters because the multi-analyzer must supply its
/// own realm-aware hierarchy: a Kotlin class can extend a Java class, and only
/// the multi-analyzer resolves that edge. Passing the multi-analyzer as both
/// arguments is what makes the delegation correct rather than merely present.
///
/// One call performs three bounded closures under one budget: the queried
/// member's ancestor walk, the root closure over the forward edges that walk
/// found, and the bounded inversion below the member's owner. The forward
/// answer is computed once and reused by the other two.
pub fn nominal_member_family(
    analyzer: &dyn IAnalyzer,
    hierarchy: &dyn TypeHierarchyProvider,
    rules: &dyn NominalFamilyRules,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
) -> MemberFamilyAnswer {
    let mut result = None;
    hierarchy.with_hierarchy_query_for(member, &mut |query| {
        result = Some(nominal_member_family_in_query(
            analyzer,
            hierarchy,
            query,
            rules,
            member,
            cancellation,
        ));
    });
    result.expect("hierarchy query callback runs once")
}

/// Run every family direction inside an existing hierarchy query.
pub fn nominal_member_family_in_query(
    analyzer: &dyn IAnalyzer,
    hierarchy: &dyn TypeHierarchyProvider,
    query: &mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery,
    rules: &dyn NominalFamilyRules,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
) -> MemberFamilyAnswer {
    let capability = nominal_member_family_capability(analyzer, rules, member);
    let mut walk = FamilyWalk::new(analyzer, hierarchy, query, rules, cancellation);
    let (owner, mut edges, mut reason, mut unread_ancestors) =
        match forward_edges(&mut walk, member) {
            ForwardStep::Answer(answer) if answer.outcome == MemberFamilyOutcome::Incomplete => {
                let Some(owner) = analyzer.parent_of(member).filter(CodeUnit::is_class) else {
                    return answer;
                };
                (owner, answer.edges, answer.reason, answer.unread_ancestors)
            }
            ForwardStep::Answer(answer) => return answer,
            ForwardStep::Edges { owner, edges } => (owner, edges, None, Vec::new()),
        };
    let mut roots = Vec::new();
    if (reason.is_none() || !edges.is_empty())
        && let Err(stopped) =
            family_roots(&mut walk, member, &edges, &mut roots, &mut unread_ancestors)
    {
        reason.get_or_insert(stopped);
    }
    edges.sort_by(|left, right| left.target.cmp(&right.target));
    roots.sort();
    let mut inverse = Vec::new();
    // Unresolved supertype names can still hide inverse hierarchy edges;
    // detecting those requires the relational hierarchy work in #7449.
    let descendant_reason = inverse_edges(&mut walk, member, owner, &mut inverse).err();
    inverse.sort_by(|left, right| left.target.cmp(&right.target));
    edges.extend(inverse);
    unread_ancestors.sort();
    unread_ancestors.dedup();
    let direction = |reason: Option<MemberFamilyReason>| MemberFamilyCompleteness {
        outcome: if reason.is_some() {
            MemberFamilyOutcome::Incomplete
        } else {
            MemberFamilyOutcome::Proven
        },
        reason,
    };
    MemberFamilyAnswer {
        capability,
        outcome: if reason.is_some() || descendant_reason.is_some() {
            MemberFamilyOutcome::Incomplete
        } else {
            MemberFamilyOutcome::Proven
        },
        reason: reason.or(descendant_reason),
        ancestors: direction(reason),
        descendants: direction(descendant_reason),
        unread_ancestors,
        edges,
        roots,
    }
}

/// The bounded inversion of the forward relation.
///
/// The frontier is the direct-descendant index the hierarchy capability
/// already builds (`get_direct_descendants`, backed by
/// `build_direct_descendant_index`), so inversion never scans the workspace: it
/// visits the types below the member's owner, asks each of their members for
/// its *forward* edges, and retains the ones that name this member. Every
/// inverse edge is therefore a forward edge read backwards, which is what makes
/// the two directions round trip by construction.
///
/// Both the descendant frontier and each candidate's own ancestor walk draw on
/// the caller's shared budget, so the cost of the inversion is the sum of its
/// visits rather than the product of two independent bounds.
fn inverse_edges(
    walk: &mut FamilyWalk<'_>,
    member: &CodeUnit,
    owner: CodeUnit,
    edges: &mut Vec<MemberFamilyEdge>,
) -> Result<(), MemberFamilyReason> {
    let mut seen = vec![owner.clone()];
    let mut frontier = VecDeque::from([owner]);
    while let Some(type_unit) = frontier.pop_front() {
        let descendants = walk.query.direct_descendants(&type_unit);
        if !descendants.is_complete() {
            // Ambiguous alternatives are an open hierarchy cause; other
            // incomplete descendant boundaries retain the truncation reason.
            return Err(if !descendants.ambiguous.is_empty()
                || descendants.open.iter().any(|reason| {
                    matches!(reason, brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyAmbiguous))
                })
            {
                MemberFamilyReason::HierarchyAmbiguous
            } else {
                MemberFamilyReason::HierarchyTruncated
            });
        }
        for descendant in descendants.edges {
            if seen.contains(&descendant) {
                continue;
            }
            walk.spend()?;
            seen.push(descendant.clone());
            frontier.push_back(descendant.clone());
            let candidates = walk.analyzer.direct_children(&descendant);
            for candidate in candidates {
                if !candidate.is_function() || candidate.identifier() != member.identifier() {
                    continue;
                }
                walk.spend()?;
                // Invert established edges even when this candidate's family
                // is open, and retain the enumeration gap for our own answer.
                let (below, stopped) = match forward_edges(walk, &candidate) {
                    ForwardStep::Edges { edges, .. } => (edges, None),
                    ForwardStep::Answer(answer) => (
                        answer.edges,
                        answer
                            .reason
                            .filter(|_| answer.outcome == MemberFamilyOutcome::Incomplete),
                    ),
                };
                for edge in below.into_iter().filter(|edge| &edge.target == member) {
                    edges.push(MemberFamilyEdge {
                        target: candidate.clone(),
                        owner: descendant.clone(),
                        relation: edge.relation.inverse(),
                        depth: edge.depth,
                        structurally_unique: edge.structurally_unique,
                    });
                }
                if let Some(reason) = stopped
                    .filter(|reason| *reason != MemberFamilyReason::AncestorExternalUnindexed)
                {
                    return Err(reason);
                }
            }
        }
    }
    Ok(())
}

/// The family id: a domain-separated digest over the deterministically ordered
/// exact family roots of *the queried member* plus the language the roots live
/// in.
///
/// The digest input is each root's structured canonical identity -- the same
/// recipe `canonical_member_id` uses on candidate rows -- never a rendered FQN
/// or signature string.
///
/// The guarantee is exactly this: two members carry the same id when their
/// proven root closures coincide, and different ids when they do not. It is
/// therefore an id of a root set, not of a connected component. A member that
/// redeclares one root shares that root's id, which is what makes an override
/// chain round trip. A member that redeclares *several* roots -- `class C
/// implements I1, I2` where both interfaces declare `run()` -- has the root set
/// `{I1.run, I2.run}`, while `I1.run` has `{I1.run}`, so `C.run` and `I1.run`
/// carry different ids even though one edge joins them. Read the id as "these
/// members answer to the same contracts", never as "these members are joined by
/// edges".
///
/// `None` when the answer is not proven or holds no root: an unproven family
/// never gets an id that would read as exact.
pub fn member_family_id(analyzer: &dyn IAnalyzer, answer: &MemberFamilyAnswer) -> Option<String> {
    if !answer.is_proven() || answer.roots.is_empty() {
        return None;
    }
    let mut digest = LengthDelimitedDigest::new(MEMBER_FAMILY_ID_DOMAIN);
    digest.push(
        language_for_file(answer.roots[0].source())
            .config_label()
            .as_bytes(),
    );
    for root in &answer.roots {
        use crate::analyzer::structural::identity_routes::{
            canonical_member_digest_from_identity, canonical_member_identity,
        };
        let (identity, discriminator) = canonical_member_identity(analyzer, root);
        if let Some(discriminator) = discriminator {
            digest.push(
                canonical_member_digest_from_identity(&identity, Some(&discriminator)).as_bytes(),
            );
        } else {
            // Languages without overload discriminators retain their established family ids.
            digest.push(&serde_json::to_vec(&identity).expect("canonical identity serializes"));
        }
    }
    Some(digest.finish().to_string())
}

/// The exact roots of one member's family: follow forward edges until a member
/// overrides and implements nothing.
///
/// One iterative closure with one explicit work stack, one seen set over the
/// *members* it has already expanded, and the caller's shared budget. It calls
/// [`forward_edges`] -- which walks a hierarchy and returns -- and never the
/// whole-family entry point, so no frame of this closure can start a second
/// closure with a fresh seen set.
///
/// A member with no forward edges is its own root, so `Base.run` and
/// `Service.run` agree on the root set and therefore on the family id.
///
/// A parse-level inheritance cycle (`class A extends B` beside `class B extends
/// A`, which javac rejects but Bifrost parses while a file is being edited)
/// reaches every member of the cycle once and then finds nothing left to
/// expand, leaving no member that overrides nothing. There is no root, so there
/// is no exact id, and the family says so with
/// [`MemberFamilyReason::FamilyRootNotCanonical`] instead of publishing a
/// proven family with an empty root set.
fn family_roots(
    walk: &mut FamilyWalk<'_>,
    member: &CodeUnit,
    edges: &[MemberFamilyEdge],
    roots: &mut Vec<CodeUnit>,
    unread_ancestors: &mut Vec<String>,
) -> Result<(), MemberFamilyReason> {
    let mut stopped = None;
    let mut seen = vec![member.clone()];
    let mut stack: Vec<(CodeUnit, Vec<MemberFamilyEdge>)> = vec![(member.clone(), edges.to_vec())];
    while let Some((current, current_edges)) = stack.pop() {
        if current_edges.is_empty() {
            if !roots.contains(&current) {
                roots.push(current);
            }
            continue;
        }
        for edge in current_edges {
            if seen.contains(&edge.target) {
                continue;
            }
            walk.spend()?;
            seen.push(edge.target.clone());
            let above = match forward_edges(walk, &edge.target) {
                ForwardStep::Edges { edges, .. } => edges,
                ForwardStep::Answer(answer) => {
                    if answer.unread_ancestors.is_empty() {
                        // Preserve the legacy root-canonicalization failure for
                        // providers that do not report named unread ancestors.
                        return Err(MemberFamilyReason::FamilyRootNotCanonical);
                    }
                    unread_ancestors.extend(answer.unread_ancestors);
                    stopped.get_or_insert(
                        answer
                            .reason
                            .unwrap_or(MemberFamilyReason::FamilyRootNotCanonical),
                    );
                    if answer.edges.is_empty() {
                        continue;
                    }
                    answer.edges
                }
            };
            stack.push((edge.target, above));
        }
    }
    if let Some(reason) = stopped {
        return Err(reason);
    }
    if roots.is_empty() {
        return Err(MemberFamilyReason::FamilyRootNotCanonical);
    }
    roots.sort();
    Ok(())
}

/// The declaration facts one member states about itself, as its adapter
/// recorded them.
///
/// Public because [`NominalFamilyRules::admits`] receives two of them; the
/// fields stay private because the only facts a language rule needs to read
/// are the ones with accessors below. Everything else the shared walk consumes
/// itself.
pub struct MemberFacts {
    identifier: String,
    is_static: bool,
    is_constructor: bool,
    is_private: bool,
    arity: Option<brokk_bifrost_core::analyzer::model::CallableArity>,
    parameter_types: Option<Vec<String>>,
    /// Which override-family modifier the declaration states, or `None` when
    /// the adapter never read them. The difference matters: a C# member that
    /// declares none *hides* an inherited member, while one whose modifiers
    /// were never read proves nothing either way.
    override_modifier: Option<CallableOverrideModifier>,
    capability: MemberFamilyCapability,
}

impl MemberFacts {
    /// Adjudicate members below a successfully resolved external-root hierarchy.
    /// All direct children consume visits before member filtering.
    ///
    /// `exclusion` is the language's rule for members that join no family,
    /// since what a recorded `static` flag means is the language's business
    /// (see [`MemberFacts::is_static`]). `open` says the hierarchy walk met a
    /// supertype nothing resolves, which may hide another overrider: the
    /// proven candidates still answer, but the family is never claimed
    /// complete (#10497).
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)] // The hierarchy walk's outcome, the member and the visit meter.
    pub fn external_descendant_family(
        analyzer: &dyn IAnalyzer,
        exclusion: fn(&MemberFacts) -> Option<MemberFamilyReason>,
        descendants: &[CodeUnit],
        mut visited: usize,
        open: bool,
        member_name: &str,
        member_arity: usize,
        max_visits: usize,
        cancellation: Option<&CancellationToken>,
    ) -> ExternalMemberFamilyAnswer {
        let mut candidates = Vec::new();
        for descendant in descendants {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return ExternalMemberFamilyAnswer::stopped(
                    ExternalMemberFamilyStatus::Cancelled,
                    visited,
                );
            }
            let children = analyzer.direct_children(descendant);
            if children.len() > max_visits.saturating_sub(visited) {
                return ExternalMemberFamilyAnswer::stopped(
                    ExternalMemberFamilyStatus::BudgetExhausted,
                    visited,
                );
            }
            visited += children.len();
            let mut matching = Vec::new();
            for candidate in children {
                if !candidate.is_function() || candidate.identifier() != member_name {
                    continue;
                }
                let Some(facts) = MemberFacts::read(analyzer, &candidate) else {
                    return ExternalMemberFamilyAnswer::incomplete(
                        ExternalMemberFamilyIncompleteReason::MemberFactsUnavailable,
                        visited,
                    );
                };
                if exclusion(&facts).is_some() {
                    continue;
                }
                let Some(arity) = facts.arity() else {
                    return ExternalMemberFamilyAnswer::incomplete(
                        ExternalMemberFamilyIncompleteReason::MemberFactsUnavailable,
                        visited,
                    );
                };
                if arity.accepts(member_arity) {
                    matching.push(candidate);
                }
            }
            match matching.as_slice() {
                [] => {}
                [candidate] => candidates.push(candidate.clone()),
                _ => {
                    return ExternalMemberFamilyAnswer::incomplete(
                        ExternalMemberFamilyIncompleteReason::OverloadIdentityUnproven,
                        visited,
                    );
                }
            }
        }
        candidates.sort();
        candidates.dedup();
        ExternalMemberFamilyAnswer {
            status: if open {
                ExternalMemberFamilyStatus::Incomplete(
                    ExternalMemberFamilyIncompleteReason::ExternalRootUnresolved,
                )
            } else {
                ExternalMemberFamilyStatus::Complete
            },
            candidates,
            visited,
        }
    }

    #[doc(hidden)]
    pub fn read(analyzer: &dyn IAnalyzer, member: &CodeUnit) -> Option<Self> {
        let alternatives = analyzer.signature_metadata(member);
        let metadata = alternatives.first()?;
        let visibility = metadata.callable_declared_visibility()?;
        if visibility == DeclaredVisibility::Unknown
            || alternatives.iter().any(|alternative| {
                !alternative.callable_modifiers_recorded()
                    || alternative.callable_declared_visibility() != Some(visibility)
                    || alternative.callable_is_static() != metadata.callable_is_static()
                    || alternative.callable_is_constructor() != metadata.callable_is_constructor()
            })
        {
            return None;
        }
        let arity = metadata.callable_arity();
        let parameter_types = metadata.callable_parameter_types().map(<[String]>::to_vec);
        if alternatives.iter().any(|alternative| {
            alternative.callable_arity() != arity
                || alternative.callable_parameter_types() != metadata.callable_parameter_types()
        }) {
            return None;
        }
        let override_modifier = metadata.callable_override_modifier();
        let capability = if parameter_types.is_some() {
            // Measured level for Java: the declaration walk records each
            // parameter's declared type *spelling* from its own `type` node.
            // It does not resolve or erase those spellings, so a spelling is a
            // discriminator inside an already bounded candidate set, never a
            // proof of type identity on its own.
            MemberFamilyCapability::ParameterTypeSpellings
        } else {
            MemberFamilyCapability::NameAndArity
        };
        Some(Self {
            identifier: member.identifier().to_string(),
            is_static: metadata.callable_is_static(),
            is_constructor: metadata.callable_is_constructor(),
            is_private: visibility == DeclaredVisibility::Private,
            arity,
            parameter_types,
            override_modifier,
            capability,
        })
    }

    /// Which override-family modifier this declaration states, or `None` when
    /// the adapter never read its modifier nodes for that family.
    pub fn override_modifier(&self) -> Option<CallableOverrideModifier> {
        self.override_modifier
    }

    /// Whether the declaration is recorded as static.
    ///
    /// What that *means* is the language's business, which is why the family
    /// exclusion asks for it rather than applying it: in Java and C# a static
    /// member is not inherited, while Scala has no `static` keyword at all and
    /// records the flag to mean "member of an `object`" -- and an `object`
    /// extending a trait implements that trait's members.
    pub fn is_static(&self) -> bool {
        self.is_static
    }

    #[doc(hidden)]
    pub fn arity(&self) -> Option<brokk_bifrost_core::analyzer::model::CallableArity> {
        self.arity
    }

    /// The reason this member participates in no family in *any* nominal
    /// language: a constructor is never inherited, and neither is a private
    /// member.
    pub fn universal_exclusion(&self) -> Option<MemberFamilyReason> {
        if self.is_constructor {
            return Some(MemberFamilyReason::ConstructorExcluded);
        }
        if self.is_private {
            return Some(MemberFamilyReason::PrivateMemberExcluded);
        }
        None
    }

    /// The universal exclusions plus `static`, the rule for a language whose
    /// `static` members are not inherited.
    pub fn universal_or_static_exclusion(&self) -> Option<MemberFamilyReason> {
        self.universal_exclusion().or_else(|| {
            self.is_static
                .then_some(MemberFamilyReason::StaticMemberExcluded)
        })
    }
}

/// One language's own override rule.
///
/// Everything a nominal method family needs that differs between languages
/// lives behind this trait; everything that does not -- the metered ancestor
/// walk, the root closure, the bounded inversion, the family id -- is shared.
/// It is a trait with one unit struct per language rather than an enum
/// parameter because these are three different rules, not three modes of one.
pub trait NominalFamilyRules {
    /// The language whose members this rule answers for. A member of any other
    /// language is `unsupported`, even when this provider was reached.
    fn language(&self) -> Language;

    /// Whether an ancestor declares its members in an interface-like space
    /// (`implements`) or a class-like one (`overrides`).
    ///
    /// `None` when nothing recorded the ancestor's kind, which makes the
    /// edge's relation unstatable rather than guessed.
    ///
    /// The default reads the `class_like_is_interface` fact the declaration
    /// walk records, which is genuinely one rule across all three languages
    /// here: a Java interface, a C# interface and a Scala trait are the same
    /// declaration space wearing three names, and each adapter records the
    /// flag on the template itself. A language whose owner kinds do not reduce
    /// to that -- one with two distinct interface-like spaces, say -- must
    /// override this rather than stretch the flag.
    fn relation(
        &self,
        analyzer: &dyn IAnalyzer,
        ancestor: &CodeUnit,
    ) -> Option<MethodFamilyRelation> {
        match owner_is_interface(analyzer, ancestor) {
            Some(true) => Some(MethodFamilyRelation::Implements),
            Some(false) => Some(MethodFamilyRelation::Overrides),
            None => None,
        }
    }

    /// The proven reason this member participates in no family at all, if the
    /// language says there is one.
    ///
    /// The default adds `static` to the two universal exclusions, which is the
    /// rule for a language whose `static` members are not inherited. A
    /// language that records the flag to mean something else must override
    /// this.
    fn exclusion(&self, facts: &MemberFacts) -> Option<MemberFamilyReason> {
        facts.universal_or_static_exclusion()
    }

    /// Whether `ancestor_member` -- already narrowed to the same terminal
    /// identifier, the same recorded arity, and inheritable -- may be the
    /// member that `member` redefines across an edge of `relation`.
    ///
    /// The default admits it, which is the rule for a language where a
    /// redeclaration in a subtype *is* an override (Java, Scala). A language
    /// that requires the redeclaration to opt in overrides this.
    fn admits(
        &self,
        _relation: MethodFamilyRelation,
        _ancestor_member: &MemberFacts,
        _member: &MemberFacts,
    ) -> Admission {
        Admission::Yes
    }
}

/// Whether one already-narrowed ancestor member survives the language's own
/// redefinition rule.
pub enum Admission {
    Yes,
    /// The language proves this ancestor member is not the one redefined --
    /// a C# member hidden by `new`, say. A proven exclusion, not missing
    /// evidence, so the answer stays complete.
    No,
    /// The fact the rule needs was never recorded. The whole family answer
    /// becomes `incomplete` with this reason rather than guessing either way.
    Unproven(MemberFamilyReason),
}

/// Java: a redeclaration in a subtype is an override. The language has no
/// opt-in keyword (`@Override` is an annotation the compiler checks, not a
/// modifier that creates the relation), so structure alone decides.
pub struct JavaFamilyRules;

impl NominalFamilyRules for JavaFamilyRules {
    fn language(&self) -> Language {
        Language::Java
    }
}

/// C#: an interface member is implemented with no keyword at all, but a class
/// member is only *overridden* when the derived member writes `override` and
/// the base member is `virtual`, `abstract`, or itself an `override`.
///
/// The class rule is not pedantry. A derived member that writes `new`, or that
/// writes nothing, *hides* the base member: both keep their own identity and a
/// call through the base type still reaches the base member. Reporting hiding
/// as overriding would be wrong rather than incomplete, and would make the
/// class-hierarchy dispatch expansion in
/// `semantic/workspace_oracle/dispatch.rs` offer a body the call can never
/// reach.
pub struct CSharpFamilyRules;

impl NominalFamilyRules for CSharpFamilyRules {
    fn language(&self) -> Language {
        Language::CSharp
    }

    fn admits(
        &self,
        relation: MethodFamilyRelation,
        ancestor_member: &MemberFacts,
        member: &MemberFacts,
    ) -> Admission {
        // Implicit interface implementation writes no modifier, so an
        // interface edge is admitted on structure alone. (Explicit
        // implementation -- `void IFoo.Bar()` -- is a known gap: the
        // declaration walk records the written name, so the member does not
        // narrow to the interface member's terminal identifier and never
        // reaches this rule.)
        if relation == MethodFamilyRelation::Implements {
            return Admission::Yes;
        }
        let (Some(derived), Some(base)) = (
            member.override_modifier(),
            ancestor_member.override_modifier(),
        ) else {
            return Admission::Unproven(MemberFamilyReason::ModifiersUnrecorded);
        };
        if derived == CallableOverrideModifier::Override && base.is_overridable() {
            Admission::Yes
        } else {
            Admission::No
        }
    }
}

/// Scala: `override` is mandatory only when redefining a *concrete* member and
/// optional when implementing an abstract one, so the keyword cannot be the
/// gate. Structure decides, exactly as in Java, and the recorded keyword is
/// corroborating evidence rather than a condition.
///
/// The relation follows trait-ness, which the Scala declaration walk records
/// on the template itself. That is the same rule `ScalaAnalyzer::relation_kind`
/// applies to *type* relations, so a member relation and the type relation
/// above it agree by construction rather than by coincidence.
pub struct ScalaFamilyRules;

impl NominalFamilyRules for ScalaFamilyRules {
    fn language(&self) -> Language {
        Language::Scala
    }

    fn exclusion(&self, facts: &MemberFacts) -> Option<MemberFamilyReason> {
        // Scala has no `static` modifier. The declaration walk records the
        // flag to mean "member of an `object`", which the call-shape layer
        // needs in order to describe `Service.run()`, but an `object` is a
        // singleton *type* and `object Service extends Runner` implements
        // `Runner.run` exactly as a class would. Applying the default rule
        // here would exclude every object member from every family.
        facts.universal_exclusion()
    }
}

enum AncestorMatch {
    None,
    One {
        target: CodeUnit,
        relation: MethodFamilyRelation,
        structurally_unique: bool,
    },
    Unproven(MemberFamilyReason),
}

/// The one member of `ancestor` that `facts` redefines, if the recorded
/// evidence proves which one it is.
///
/// The candidate set is narrowed structurally first: same terminal identifier,
/// inheritable (not a constructor, not static, not private), and the same
/// recorded [`CallableArity`]. The language's own rule then decides which of
/// those survive -- for C#, that the redeclaration opted in with `override`.
///
/// Arity is not a signature, so every survivor is then compared parameter by
/// parameter (JLS 8.4.2: same types after substituting the route's type
/// arguments and erasing). A candidate whose parameters differ is a sibling
/// overload, not the redefined member, and drops out; the walk then continues
/// past this ancestor as if it declared nothing (#9900). Exactly one agreeing
/// candidate is the edge. With none agreeing, a sole candidate the evidence
/// cannot decide (an unresolved type, an unknown substitution) is an edge that
/// is not structurally unique, so it renders `unproven`; several are
/// [`MemberFamilyReason::OverloadIdentityUnproven`], never a guess.
fn matching_member(
    rules: &dyn NominalFamilyRules,
    analyzer: &dyn IAnalyzer,
    ancestor: &CodeUnit,
    facts: &MemberFacts,
    evidence: &ParameterEvidence<'_>,
) -> AncestorMatch {
    let Some(relation) = rules.relation(analyzer, ancestor) else {
        return AncestorMatch::Unproven(MemberFamilyReason::OwnerKindUnrecorded);
    };
    let mut candidates = Vec::new();
    for candidate in analyzer.direct_children(ancestor) {
        if !candidate.is_function() || candidate.identifier() != facts.identifier {
            continue;
        }
        let Some(candidate_facts) = MemberFacts::read(analyzer, &candidate) else {
            return AncestorMatch::Unproven(MemberFamilyReason::ModifiersUnrecorded);
        };
        // A member the language never inherits cannot be the one this member
        // redefines.
        if rules.exclusion(&candidate_facts).is_some() {
            continue;
        }
        if candidate_facts.arity != facts.arity {
            continue;
        }
        match rules.admits(relation, &candidate_facts, facts) {
            Admission::Yes => candidates.push((candidate, candidate_facts)),
            Admission::No => continue,
            Admission::Unproven(reason) => return AncestorMatch::Unproven(reason),
        }
    }
    let arity_unique = candidates.len() == 1;
    let mut agreeing = Vec::new();
    let mut undecided = Vec::new();
    for (candidate, candidate_facts) in candidates {
        match evidence.agreement(facts, &candidate, &candidate_facts) {
            Agreement::Same => agreeing.push((candidate, true)),
            Agreement::SameSpelling => agreeing.push((candidate, arity_unique)),
            Agreement::Different => {}
            Agreement::Unknown => undecided.push((candidate, false)),
        }
    }
    // The one candidate nothing refutes is a possible edge, as strong as a
    // spelling pick: dropping it would hide a real implementor from dispatch.
    if agreeing.is_empty() && undecided.len() == 1 {
        agreeing = undecided;
    }
    let (target, structurally_unique) = match agreeing.len() {
        0 => return AncestorMatch::None,
        1 => agreeing.remove(0),
        _ => return AncestorMatch::Unproven(MemberFamilyReason::OverloadIdentityUnproven),
    };
    AncestorMatch::One {
        target,
        relation,
        structurally_unique,
    }
}

/// How the walked member's owner sees one ancestor's type parameters, along
/// the route the breadth-first walk took to that ancestor.
#[derive(Debug, Clone)]
enum Substitution {
    /// The owner itself: its type parameters stand for themselves.
    Identity,
    /// Reached through a raw supertype, so every member is erased (JLS 4.8).
    Raw,
    /// The ancestor's type parameters, by index, in the owner's scope.
    Arguments(Vec<MemberFamilyParameterType>),
    Unknown,
}

impl Substitution {
    /// The substitution for a direct supertype that `self`'s type names with
    /// `arguments`, which are written in that type's scope.
    fn through(&self, arguments: MemberFamilySupertypeArguments) -> Self {
        match (self, arguments) {
            (Self::Raw, _) | (_, MemberFamilySupertypeArguments::Raw) => Self::Raw,
            (Self::Unknown, _) | (_, MemberFamilySupertypeArguments::Unknown) => Self::Unknown,
            (_, MemberFamilySupertypeArguments::Arguments(arguments)) => arguments
                .iter()
                .map(|argument| self.apply(argument))
                .collect::<Option<Vec<_>>>()
                .map_or(Self::Unknown, Self::Arguments),
        }
    }

    /// `ty`, written in the scope this substitution maps from, in the owner's
    /// scope. `None` when the route's arguments are unknown.
    fn apply(&self, ty: &MemberFamilyParameterType) -> Option<MemberFamilyParameterType> {
        Some(match ty {
            MemberFamilyParameterType::OwnerTypeParameter { index, erasure } => match self {
                Self::Identity => ty.clone(),
                Self::Raw => (**erasure).clone(),
                Self::Arguments(arguments) => arguments.get(*index)?.clone(),
                Self::Unknown => return None,
            },
            MemberFamilyParameterType::Array(element) => {
                MemberFamilyParameterType::Array(Box::new(self.apply(element)?))
            }
            _ => ty.clone(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Agreement {
    Same,
    /// Equal recorded spellings, without structured types to compare.
    SameSpelling,
    Different,
    Unknown,
}

/// Whether two parameter types, both already in the owner's scope, are the
/// same type after erasure.
fn erased_agreement(
    member: &MemberFamilyParameterType,
    ancestor: &MemberFamilyParameterType,
) -> Agreement {
    fn erased(ty: &MemberFamilyParameterType) -> &MemberFamilyParameterType {
        match ty {
            MemberFamilyParameterType::OwnerTypeParameter { erasure, .. } => {
                debug_assert!(
                    !matches!(
                        **erasure,
                        MemberFamilyParameterType::OwnerTypeParameter { .. }
                    ),
                    "a bound's erasure is never itself a type variable: {erasure:?}"
                );
                erasure
            }
            _ => ty,
        }
    }
    let (mut member, mut ancestor) = (erased(member), erased(ancestor));
    loop {
        return match (member, ancestor) {
            // A type the language could not read at all decides nothing.
            (MemberFamilyParameterType::Unresolved(candidates), _)
            | (_, MemberFamilyParameterType::Unresolved(candidates))
                if candidates.is_empty() =>
            {
                Agreement::Unknown
            }
            (MemberFamilyParameterType::Array(left), MemberFamilyParameterType::Array(right)) => {
                (member, ancestor) = (erased(left), erased(right));
                continue;
            }
            (
                MemberFamilyParameterType::Primitive(left),
                MemberFamilyParameterType::Primitive(right),
            )
            | (
                MemberFamilyParameterType::Nominal(left),
                MemberFamilyParameterType::Nominal(right),
            ) => {
                if left == right {
                    Agreement::Same
                } else {
                    Agreement::Different
                }
            }
            (
                MemberFamilyParameterType::Unresolved(left),
                MemberFamilyParameterType::Unresolved(right),
            ) if left == right => Agreement::Same,
            // An unresolved type is one of its candidates, so two whose
            // candidates are disjoint differ: `String` and `Long` with no
            // indexed JDK. Overlapping candidates decide nothing.
            (
                MemberFamilyParameterType::Unresolved(left),
                MemberFamilyParameterType::Unresolved(right),
            ) => {
                if left.iter().any(|candidate| right.contains(candidate)) {
                    Agreement::Unknown
                } else {
                    Agreement::Different
                }
            }
            (
                MemberFamilyParameterType::Unresolved(candidates),
                MemberFamilyParameterType::Nominal(name),
            )
            | (
                MemberFamilyParameterType::Nominal(name),
                MemberFamilyParameterType::Unresolved(candidates),
            ) => {
                if candidates.contains(name) {
                    Agreement::Unknown
                } else {
                    Agreement::Different
                }
            }
            _ => Agreement::Different,
        };
    }
}

/// The parameter evidence one ancestor's candidates are compared against.
struct ParameterEvidence<'a> {
    hierarchy: &'a dyn TypeHierarchyProvider,
    member_types: Option<&'a [MemberFamilyParameterType]>,
    substitution: &'a Substitution,
}

impl ParameterEvidence<'_> {
    fn agreement(
        &self,
        facts: &MemberFacts,
        candidate: &CodeUnit,
        candidate_facts: &MemberFacts,
    ) -> Agreement {
        if let Some(member_types) = self.member_types
            && let Some(candidate_types) = self.hierarchy.member_family_parameter_types(candidate)
        {
            if member_types.len() != candidate_types.len() {
                return Agreement::Unknown;
            }
            let mut result = Agreement::Same;
            for (member_type, candidate_type) in member_types.iter().zip(&candidate_types) {
                let agreement = match self.substitution.apply(candidate_type) {
                    Some(candidate_type) => erased_agreement(member_type, &candidate_type),
                    None => Agreement::Unknown,
                };
                match agreement {
                    Agreement::Different => return Agreement::Different,
                    Agreement::Unknown => result = Agreement::Unknown,
                    Agreement::Same | Agreement::SameSpelling => {}
                }
            }
            return result;
        }
        // A language without structured parameter types: equal spellings
        // confirm the override, and anything else stays undecided, because a
        // spelling is not resolved (`Int` and `scala.Int`) and not substituted
        // (`T` in a generic supertype).
        match (&facts.parameter_types, &candidate_facts.parameter_types) {
            (Some(left), Some(right)) if left == right => Agreement::SameSpelling,
            _ => Agreement::Unknown,
        }
    }
}

/// The measured capability for one member of a nominal-family language, read
/// from what its own declaration actually recorded.
///
/// The support table states the language's ceiling; this states what *this*
/// declaration reached. A member whose parameter-type spellings were never
/// recorded is [`MemberFamilyCapability::NameAndArity`] even in a language the
/// table calls `parameter_type_spellings`, because the capability published
/// beside an answer must describe the evidence behind that answer.
pub fn nominal_member_family_capability(
    analyzer: &dyn IAnalyzer,
    rules: &dyn NominalFamilyRules,
    member: &CodeUnit,
) -> MemberFamilyCapability {
    let language = language_for_file(member.source());
    if language != rules.language() || !member_family_support(language).is_supported() {
        return MemberFamilyCapability::Unsupported;
    }
    MemberFacts::read(analyzer, member)
        .map(|facts| facts.capability)
        .unwrap_or(MemberFamilyCapability::Unsupported)
}

/// The Java family, in both directions. See [`nominal_member_family`].
pub fn java_member_family(
    analyzer: &dyn IAnalyzer,
    hierarchy: &dyn TypeHierarchyProvider,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
) -> MemberFamilyAnswer {
    nominal_member_family(analyzer, hierarchy, &JavaFamilyRules, member, cancellation)
}

pub fn java_member_family_capability(
    analyzer: &dyn IAnalyzer,
    member: &CodeUnit,
) -> MemberFamilyCapability {
    nominal_member_family_capability(analyzer, &JavaFamilyRules, member)
}

/// The C# family, in both directions. See [`nominal_member_family`].
pub fn csharp_member_family(
    analyzer: &dyn IAnalyzer,
    hierarchy: &dyn TypeHierarchyProvider,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
) -> MemberFamilyAnswer {
    nominal_member_family(
        analyzer,
        hierarchy,
        &CSharpFamilyRules,
        member,
        cancellation,
    )
}

pub fn csharp_member_family_capability(
    analyzer: &dyn IAnalyzer,
    member: &CodeUnit,
) -> MemberFamilyCapability {
    nominal_member_family_capability(analyzer, &CSharpFamilyRules, member)
}

/// The Scala family, in both directions. See [`nominal_member_family`].
pub fn scala_member_family(
    analyzer: &dyn IAnalyzer,
    hierarchy: &dyn TypeHierarchyProvider,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
) -> MemberFamilyAnswer {
    nominal_member_family(analyzer, hierarchy, &ScalaFamilyRules, member, cancellation)
}

pub fn scala_member_family_capability(
    analyzer: &dyn IAnalyzer,
    member: &CodeUnit,
) -> MemberFamilyCapability {
    nominal_member_family_capability(analyzer, &ScalaFamilyRules, member)
}

/// Whether the owner is an interface, from the kind the declaration walk
/// recorded. `None` when nothing recorded anything about the owner, which makes
/// the edge's relation unstatable rather than guessed.
///
/// A `CodeUnit` can carry more than one metadata entry, and an entry that no
/// producer qualified spells the flag `false` because `false` is its default.
/// Reading only the first entry therefore let an unqualified entry outvote a
/// producer that positively recorded `interface_declaration`. This owner-kind
/// property retains its positive-record rule: `false` is the answer only when
/// no entry claims the owner is an interface. Callable visibility separately
/// requires agreement across all recorded alternatives.
fn owner_is_interface(analyzer: &dyn IAnalyzer, owner: &CodeUnit) -> Option<bool> {
    let metadata = analyzer.signature_metadata(owner);
    if metadata.is_empty() {
        return None;
    }
    Some(
        metadata
            .iter()
            .any(brokk_bifrost_core::analyzer::model::SignatureMetadata::class_like_is_interface),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(test)]
    #[test]
    fn nominal_rules_and_the_support_table_agree() {
        let rules: [&dyn NominalFamilyRules; 3] =
            [&JavaFamilyRules, &CSharpFamilyRules, &ScalaFamilyRules];
        for rule in rules {
            assert!(
                member_family_support(rule.language()).is_supported(),
                "{:?} has a nominal family rule but the table calls it unsupported",
                rule.language()
            );
        }
    }
}
