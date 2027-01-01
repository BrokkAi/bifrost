//! Language precedence data and the file-local root-import lowering form.
//!
//! Rules are static. Each lowering works on one file and retains no inventory.

use super::local_identity::ResolutionIdentityCatalogBuilder;
use super::model::{BindingNodeId, BindingOrigin, PrecedenceStep, SemanticId};
#[cfg(test)]
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionNamespace, ResolutionRootImportFact, ResolutionRootImportKind, ResolutionScopeId,
};
use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;

/// Every namespace a declaration can occupy, and so every namespace whose
/// choice points a scope, checkpoint or import rank publishes.
///
/// `Macro` is Rust's alone. A `macro_rules!` item is a source-order binder
/// (textual scope), and rustc resolves a single-segment macro name in textual
/// scope first: a visible `macro_rules!` beats every import, glob or named,
/// of the scope (checked with rustc 1.97), and a macro-expanded definition
/// cannot shadow it (E0659). Without a macro rank on the checkpoint
/// continuation, the binder did not shadow that continuation, so a glob from
/// an unindexed crate kept its open boundary beside the found macro.
pub const EFFECTIVE_NAMESPACES: [ResolutionNamespace; 5] = [
    ResolutionNamespace::Type,
    ResolutionNamespace::Value,
    ResolutionNamespace::Callable,
    ResolutionNamespace::Constructor,
    ResolutionNamespace::Macro,
];

/// The source endpoint where a binding becomes visible, followed by its
/// outward checkpoint and scope-head chain. These values belong to one query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingScopeCoordinate {
    pub endpoint: BindingNodeId,
    pub outward: Vec<BindingNodeId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shadowing {
    Shadows,
    Shadowed,
    Incomparable,
}

/// The source scope of the left binding relative to the right binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingScopeRelation {
    Inner,
    Same,
    Outer,
    Unrelated,
}

impl BindingScopeCoordinate {
    pub fn relative_to(&self, other: &Self) -> BindingScopeRelation {
        if self.endpoint == other.endpoint {
            BindingScopeRelation::Same
        } else if self.outward.contains(&other.endpoint) {
            BindingScopeRelation::Inner
        } else if other.outward.contains(&self.endpoint) {
            BindingScopeRelation::Outer
        } else {
            BindingScopeRelation::Unrelated
        }
    }
}

/// Static language policy for precedence data and root-import lowering.
pub trait PrecedenceRules: Sync {
    /// Compare competing binding origins. The default JVM rule retains the
    /// historical rank-first order; equal ranks leave the semantic choice to
    /// the shared path comparator.
    fn shadows(
        &self,
        left_rank: u32,
        right_rank: u32,
        relation: BindingScopeRelation,
    ) -> Shadowing {
        let _ = relation;
        match left_rank.cmp(&right_rank) {
            std::cmp::Ordering::Less => Shadowing::Shadows,
            std::cmp::Ordering::Greater => Shadowing::Shadowed,
            std::cmp::Ordering::Equal => Shadowing::Incomparable,
        }
    }

    fn shared_choice_shadowing(
        &self,
        _ranks: Option<(u32, u32)>,
        _relation: Option<BindingScopeRelation>,
        left: &PrecedenceStep,
        right: &PrecedenceStep,
    ) -> Option<Shadowing> {
        match (left.tier, left.ordinal).cmp(&(right.tier, right.ordinal)) {
            std::cmp::Ordering::Less => Some(Shadowing::Shadows),
            std::cmp::Ordering::Greater => Some(Shadowing::Shadowed),
            std::cmp::Ordering::Equal => None,
        }
    }

    /// Lower is stronger; path comparison remains shared.
    fn origin_rank(&self, _origin: BindingOrigin) -> Option<u32> {
        None
    }

    /// The precedence of a lexical continuation, for a language whose
    /// continuation is its own form. `activation` says where lookup continues:
    /// `None` is the scope's exit to its parent, and `Some(position)` is the
    /// step back from the activation checkpoint at `position` within the
    /// scope. Shared lowering asks this first at every scope kind, so a
    /// language returning `Some` takes precedence over the TypeBody rule and
    /// the checkpoint fallback. `None` keeps those shared forms.
    fn continuation_precedence(
        &self,
        _identities: &mut ResolutionIdentityCatalogBuilder,
        _scope: ResolutionScopeId,
        _activation: Option<usize>,
    ) -> Option<Vec<PrecedenceStep>> {
        None
    }

    /// The namespaces whose scope choice ranks a scope's own bindings and
    /// imports above its outward continuation (`ScopeChoice`). None keeps the
    /// plain scope fallback.
    fn scope_choice_namespaces(&self) -> Option<&'static [ResolutionNamespace]> {
        None
    }

    /// Whether a route-less lexical root that the producer marks
    /// `owner_continued` is a fall-through: consulted only when the lexical
    /// lookup of the same reference binds nothing, so every lexical
    /// candidate shadows it (Rust's implicit prelude).
    fn root_fall_through_yields_to_lexical(&self) -> bool {
        false
    }

    fn root_import_tier(&self, _kind: ResolutionRootImportKind) -> PrecedenceTier {
        PrecedenceTier::WildcardImport
    }

    fn root_import_steps(
        &self,
        identities: &mut ResolutionIdentityCatalogBuilder,
        _import: &ResolutionRootImportFact,
        kind: ResolutionRootImportKind,
        choice: SemanticId,
        namespace: ResolutionNamespace,
    ) -> Vec<PrecedenceStep> {
        let mut precedence = vec![identities.register_precedence_namespace(
            PrecedenceStep {
                tier: self.root_import_tier(kind),
                ordinal: 0,
                semantic: choice,
            },
            namespace,
        )];
        let origin = if kind == ResolutionRootImportKind::Named {
            BindingOrigin::ExplicitImport
        } else {
            BindingOrigin::WildcardImport
        };
        if let Some(ordinal) = self.origin_rank(origin) {
            precedence.push(identities.register_precedence_namespace(
                PrecedenceStep {
                    tier: PrecedenceTier::CandidateOriginRank,
                    ordinal,
                    semantic: choice,
                },
                namespace,
            ));
        }
        precedence
    }
}

struct JvmPrecedenceRules {
    origin_rank: fn(BindingOrigin) -> Option<u32>,
}
impl PrecedenceRules for JvmPrecedenceRules {
    fn origin_rank(&self, origin: BindingOrigin) -> Option<u32> {
        (self.origin_rank)(origin)
    }
    fn root_import_tier(&self, kind: ResolutionRootImportKind) -> PrecedenceTier {
        match kind {
            ResolutionRootImportKind::Named => PrecedenceTier::ExplicitImport,
            ResolutionRootImportKind::Glob => PrecedenceTier::WildcardImport,
        }
    }
}

struct ScalaPrecedenceRules;
impl PrecedenceRules for ScalaPrecedenceRules {
    fn shared_choice_shadowing(
        &self,
        ranks: Option<(u32, u32)>,
        relation: Option<BindingScopeRelation>,
        left: &PrecedenceStep,
        right: &PrecedenceStep,
    ) -> Option<Shadowing> {
        // A shared reference or outward step says nothing about the binding
        // scopes. Continue to the first choice where the paths diverge.
        if left == right {
            return None;
        }
        if let Some((left_rank, right_rank)) = ranks {
            if let Some(relation) = relation {
                return Some(self.shadows(left_rank, right_rank, relation));
            }
            if (left.tier, left.ordinal) != (right.tier, right.ordinal) {
                return Some(Shadowing::Incomparable);
            }
            return None;
        }
        match (left.tier, left.ordinal).cmp(&(right.tier, right.ordinal)) {
            std::cmp::Ordering::Less => Some(Shadowing::Shadows),
            std::cmp::Ordering::Greater => Some(Shadowing::Shadowed),
            std::cmp::Ordering::Equal => None,
        }
    }

    fn shadows(
        &self,
        left_rank: u32,
        right_rank: u32,
        relation: BindingScopeRelation,
    ) -> Shadowing {
        match relation {
            BindingScopeRelation::Same => match left_rank.cmp(&right_rank) {
                std::cmp::Ordering::Less => Shadowing::Shadows,
                std::cmp::Ordering::Greater => Shadowing::Shadowed,
                std::cmp::Ordering::Equal => Shadowing::Incomparable,
            },
            BindingScopeRelation::Inner if left_rank <= right_rank => Shadowing::Shadows,
            BindingScopeRelation::Outer if right_rank <= left_rank => Shadowing::Shadowed,
            _ => Shadowing::Incomparable,
        }
    }

    fn origin_rank(&self, origin: BindingOrigin) -> Option<u32> {
        scala_binding_origin_rank(origin)
    }
    fn root_import_tier(&self, kind: ResolutionRootImportKind) -> PrecedenceTier {
        match kind {
            ResolutionRootImportKind::Named => PrecedenceTier::ExplicitImport,
            ResolutionRootImportKind::Glob => PrecedenceTier::WildcardImport,
        }
    }
}
pub struct DefaultPrecedenceRules;
impl PrecedenceRules for DefaultPrecedenceRules {}
pub struct GoPrecedenceRules;
impl PrecedenceRules for GoPrecedenceRules {
    /// Go ranks every lexical continuation by spelling, including from a
    /// type body.
    fn continuation_precedence(
        &self,
        identities: &mut ResolutionIdentityCatalogBuilder,
        scope: ResolutionScopeId,
        activation: Option<usize>,
    ) -> Option<Vec<PrecedenceStep>> {
        Some(super::lexical_identity::go_spelling_precedence(
            identities, scope, activation, 1,
        ))
    }

    fn root_import_steps(
        &self,
        identities: &mut ResolutionIdentityCatalogBuilder,
        import: &ResolutionRootImportFact,
        _kind: ResolutionRootImportKind,
        _choice: SemanticId,
        _namespace: ResolutionNamespace,
    ) -> Vec<PrecedenceStep> {
        super::lexical_identity::go_spelling_precedence(identities, import.root_scope, None, 0)
    }
}
pub struct RustPrecedenceRules;
impl PrecedenceRules for RustPrecedenceRules {
    /// Every namespace a Rust declaration can occupy, including `Macro`.
    fn scope_choice_namespaces(&self) -> Option<&'static [ResolutionNamespace]> {
        Some(&EFFECTIVE_NAMESPACES)
    }

    fn root_fall_through_yields_to_lexical(&self) -> bool {
        true
    }

    fn root_import_steps(
        &self,
        identities: &mut ResolutionIdentityCatalogBuilder,
        import: &ResolutionRootImportFact,
        kind: ResolutionRootImportKind,
        choice: SemanticId,
        namespace: ResolutionNamespace,
    ) -> Vec<PrecedenceStep> {
        super::lexical_identity::rust_root_import_precedence(
            identities, import, kind, choice, namespace,
        )
    }
}

pub struct CSharpPrecedenceRules;
impl PrecedenceRules for CSharpPrecedenceRules {
    /// The effective namespaces the C# producer emits; TypeOrValue
    /// references expand to Type and Value during shared lowering.
    fn scope_choice_namespaces(&self) -> Option<&'static [ResolutionNamespace]> {
        Some(&[
            ResolutionNamespace::Type,
            ResolutionNamespace::Value,
            ResolutionNamespace::Callable,
            ResolutionNamespace::Constructor,
        ])
    }

    fn root_import_steps(
        &self,
        identities: &mut ResolutionIdentityCatalogBuilder,
        import: &ResolutionRootImportFact,
        kind: ResolutionRootImportKind,
        choice: SemanticId,
        namespace: ResolutionNamespace,
    ) -> Vec<PrecedenceStep> {
        let import_choice = identities.semantic(super::lexical_identity::import_choice_identity(
            import.root_scope,
            namespace,
        ));
        super::lexical_identity::scope_choice_precedence(
            identities,
            choice,
            &[],
            import_choice,
            namespace,
            match kind {
                ResolutionRootImportKind::Named => ScopeChoice::MemberOrAlias,
                ResolutionRootImportKind::Glob => ScopeChoice::Import,
            },
        )
    }
}

pub static CSHARP_PRECEDENCE_RULES: &dyn PrecedenceRules = &CSharpPrecedenceRules;

/// Language tables are selected by each language's store support.
pub static JAVA_PRECEDENCE_RULES: &dyn PrecedenceRules = &JvmPrecedenceRules {
    origin_rank: java_binding_origin_rank,
};
pub static KOTLIN_PRECEDENCE_RULES: &dyn PrecedenceRules = &JvmPrecedenceRules {
    origin_rank: kotlin_binding_origin_rank,
};
pub static SCALA_PRECEDENCE_RULES: &dyn PrecedenceRules = &ScalaPrecedenceRules;

pub fn rules_for_language(
    language: brokk_bifrost_core::analyzer::Language,
) -> &'static dyn PrecedenceRules {
    crate::resolution::language_hooks::language_hooks_for_hook(language, "precedence_rules")
        .map_or(&DefaultPrecedenceRules as &dyn PrecedenceRules, |support| {
            support.precedence_rules()
        })
}

/// The ordinal at one scope level's import choice: member or alias is 0,
/// use or import is 1, and outward continuation is 2. Languages classify
/// their own binders into these choices; shared lowering assembles the steps.
#[derive(Debug, Clone, Copy)]
pub enum ScopeChoice {
    MemberOrAlias = 0,
    Import = 1,
    Outward = 2,
}

fn java_binding_origin_rank(origin: BindingOrigin) -> Option<u32> {
    use BindingOrigin as Origin;
    match origin {
        Origin::DefaultImport => Some(3),
        Origin::RootPackage => None,
        Origin::LocalOrInherited => Some(0),
        Origin::SingleTypeImport | Origin::ExplicitImport => Some(1),
        Origin::SamePackage
        | Origin::SameCompilationUnitPackage
        | Origin::OtherCompilationUnitPackage => Some(2),
        Origin::OnDemandImport | Origin::WildcardImport | Origin::StarImport => Some(3),
    }
}

fn kotlin_binding_origin_rank(origin: BindingOrigin) -> Option<u32> {
    use BindingOrigin as Origin;
    match origin {
        Origin::DefaultImport | Origin::RootPackage => Some(4),
        Origin::LocalOrInherited => Some(0),
        Origin::ExplicitImport => Some(1),
        Origin::SamePackage | Origin::SameCompilationUnitPackage => Some(2),
        Origin::WildcardImport | Origin::StarImport | Origin::OnDemandImport => Some(3),
        Origin::OtherCompilationUnitPackage | Origin::SingleTypeImport => None,
    }
}

fn scala_binding_origin_rank(origin: BindingOrigin) -> Option<u32> {
    use BindingOrigin as Origin;
    match origin {
        Origin::LocalOrInherited | Origin::SameCompilationUnitPackage => Some(0),
        Origin::ExplicitImport => Some(1),
        Origin::WildcardImport | Origin::StarImport => Some(2),
        Origin::OtherCompilationUnitPackage => Some(3),
        Origin::RootPackage | Origin::DefaultImport => Some(4),
        Origin::SingleTypeImport | Origin::OnDemandImport | Origin::SamePackage => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::resolution_facts::{
        ResolutionImportRouteKind, ResolutionImportSelectorKind,
    };

    #[test]
    fn scala_shadowing_is_a_partial_scope_order() {
        let outer = BindingScopeCoordinate {
            endpoint: BindingNodeId::local(1, 1),
            outward: vec![],
        };
        let inner = BindingScopeCoordinate {
            endpoint: BindingNodeId::local(1, 2),
            outward: vec![outer.endpoint],
        };
        let unrelated = BindingScopeCoordinate {
            endpoint: BindingNodeId::local(2, 2),
            outward: vec![],
        };
        let scala = SCALA_PRECEDENCE_RULES;
        assert_eq!(
            scala.shadows(1, 0, inner.relative_to(&outer)),
            Shadowing::Incomparable
        );
        assert_eq!(
            scala.shadows(0, 1, outer.relative_to(&inner)),
            Shadowing::Incomparable
        );
        assert_eq!(
            scala.shadows(1, 1, inner.relative_to(&outer)),
            Shadowing::Shadows
        );
        assert_eq!(
            scala.shadows(0, 1, inner.relative_to(&outer)),
            Shadowing::Shadows
        );
        assert_eq!(
            scala.shadows(0, 1, inner.relative_to(&inner)),
            Shadowing::Shadows
        );
        assert_eq!(
            scala.shadows(0, 0, inner.relative_to(&inner)),
            Shadowing::Incomparable
        );
        assert_eq!(
            scala.shadows(0, 1, inner.relative_to(&unrelated)),
            Shadowing::Incomparable
        );
        assert_eq!(
            JAVA_PRECEDENCE_RULES.shadows(0, 1, BindingScopeRelation::Unrelated),
            Shadowing::Shadows
        );
        assert_eq!(
            KOTLIN_PRECEDENCE_RULES.shadows(1, 0, BindingScopeRelation::Unrelated),
            Shadowing::Shadowed
        );
    }
}
