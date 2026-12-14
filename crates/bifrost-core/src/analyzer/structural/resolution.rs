//! The lexical-resolution vocabulary: how a name resolves, and why a candidate
//! won or lost (issue #1474).
//!
//! Today a resolver encodes precedence as statement order and discards every
//! losing candidate. These enums are the typed values that ordering and that
//! discard become: a [`PrecedenceTier`] for the strength of a candidate, a
//! [`CandidateOutcome`] carrying a typed [`RejectionReason`] for the losers, a
//! [`BoundaryStatus`] for how far the lookup could see, and a
//! [`HoistingClass`] for the interval a binding is in effect over.
//!
//! Support is declared, never assumed: [`LexicalEnvironmentSupport`] is a total
//! table sized by [`EnvironmentAxis::COUNT`], so an adapter that says nothing
//! says `Unsupported` for every axis, and a query that depends on an axis the
//! adapter cannot model becomes incomplete rather than silently empty. This
//! mirrors [`super::occurrences::OccurrenceRoleSupport`] exactly.

use super::kinds::NormalizedKind;
use super::occurrences::labelled_enum;
use crate::analyzer::Range;
use crate::analyzer::resolution_facts::ResolutionGapKind;
use serde::{Deserialize, Serialize};
use std::fmt;

labelled_enum! {
    /// When a binding starts being in effect, relative to where it is written.
    ///
    /// This is the one input the general binding-of algorithm needs from a
    /// language: everything else (name equality, scope ancestry, nearest scope
    /// wins) is language-neutral.
    ///
    /// - `SourceOrder`: in effect from the adapter's exact source activation
    ///   point to the end of its scope (for example, a Java local starts at
    ///   its own initializer, or at the declarator end when it has none).
    /// - `ScopeWide`: in effect for the whole scope whatever the position (a
    ///   JavaScript `var` or function declaration, a Python function local, a
    ///   Rust item).
    /// - `DeclaredHead`: in effect exactly within a sub-interval the adapter
    ///   states (a match arm, a comprehension clause, a for-header).
    HoistingClass, ALL_HOISTING_CLASSES {
        SourceOrder => "source_order",
        ScopeWide => "scope_wide",
        DeclaredHead => "declared_head",
    }
}

labelled_enum! {
    /// What kind of binder introduced a name into a scope.
    BindingKind, ALL_BINDING_KINDS {
        Local => "local",
        Parameter => "parameter",
        PatternBinder => "pattern_binder",
        LoopVariable => "loop_variable",
        CatchOrResource => "catch_or_resource",
        ImportBinder => "import_binder",
        TypeParameter => "type_parameter",
    }
}

/// How strong a resolution candidate is. The repr ordinal is the persisted
/// vocabulary code; `Ord` is the semantic precedence order. Keeping those
/// orders separate lets a language add a tier without renumbering existing
/// path rows.
///
/// `NameOnlyFallback` remains the weakest resolution tier: it is selected only
/// when a resolver scans a bare-name index after a structured route was
/// available, which the anti-fallback contract forbids. `CandidateOriginRank`
/// sorts after it because it is a marker consumed by the dedicated origin-rank
/// comparison before the ordinary precedence walk, not a resolved tier.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrecedenceTier {
    LexicalBinding,
    OwnMember,
    InheritedMember,
    ExplicitImport,
    PackageOrModule,
    WildcardImport,
    ExternalRoot,
    NameOnlyFallback,
    OtherCompilationUnitPackage,
    DefaultImport,
    /// Candidate origin rank, compared across lexical choice points before
    /// their ordinary precedence traces.
    CandidateOriginRank,
}

/// Values in declaration order, which is the stable persisted code order.
pub const ALL_PRECEDENCE_TIERS: &[PrecedenceTier] = &[
    PrecedenceTier::LexicalBinding,
    PrecedenceTier::OwnMember,
    PrecedenceTier::InheritedMember,
    PrecedenceTier::ExplicitImport,
    PrecedenceTier::PackageOrModule,
    PrecedenceTier::WildcardImport,
    PrecedenceTier::ExternalRoot,
    PrecedenceTier::NameOnlyFallback,
    PrecedenceTier::OtherCompilationUnitPackage,
    PrecedenceTier::DefaultImport,
    PrecedenceTier::CandidateOriginRank,
];

impl PrecedenceTier {
    pub const LABELS: &'static [&'static str] = &[
        "lexical_binding",
        "own_member",
        "inherited_member",
        "explicit_import",
        "package_or_module",
        "wildcard_import",
        "external_root",
        "name_only_fallback",
        "other_compilation_unit_package",
        "default_import",
        "candidate_origin_rank",
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::LexicalBinding => "lexical_binding",
            Self::OwnMember => "own_member",
            Self::InheritedMember => "inherited_member",
            Self::ExplicitImport => "explicit_import",
            Self::PackageOrModule => "package_or_module",
            Self::WildcardImport => "wildcard_import",
            Self::ExternalRoot => "external_root",
            Self::NameOnlyFallback => "name_only_fallback",
            Self::OtherCompilationUnitPackage => "other_compilation_unit_package",
            Self::DefaultImport => "default_import",
            Self::CandidateOriginRank => "candidate_origin_rank",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        ALL_PRECEDENCE_TIERS
            .iter()
            .copied()
            .find(|tier| tier.label() == label)
    }

    const fn precedence_rank(self) -> u8 {
        match self {
            Self::LexicalBinding => 0,
            Self::OwnMember => 1,
            Self::InheritedMember => 2,
            Self::ExplicitImport => 3,
            Self::PackageOrModule => 4,
            Self::WildcardImport => 5,
            Self::OtherCompilationUnitPackage => 6,
            Self::DefaultImport => 7,
            Self::ExternalRoot => 8,
            Self::NameOnlyFallback => 9,
            Self::CandidateOriginRank => 10,
        }
    }
}

impl crate::analyzer::structural::code::VocabularyCode for PrecedenceTier {
    fn code(self) -> u8 {
        self as u8
    }

    fn from_code(code: u8) -> Option<Self> {
        ALL_PRECEDENCE_TIERS.get(code as usize).copied()
    }
}

impl PartialOrd for PrecedenceTier {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PrecedenceTier {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.precedence_rank().cmp(&other.precedence_rank())
    }
}

impl fmt::Display for PrecedenceTier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

labelled_enum! {
    /// Why the resolver discarded a candidate. Each variant names a check a
    /// resolver already performs today and throws away.
    RejectionReason, ALL_REJECTION_REASONS {
        ShadowedByNearer => "shadowed_by_nearer",
        NotInScopeAtPosition => "not_in_scope_at_position",
        WrongNamespace => "wrong_namespace",
        NotVisible => "not_visible",
        WrongDeclarationSpace => "wrong_declaration_space",
        AmbiguousPeer => "ambiguous_peer",
        BoundaryBlocked => "boundary_blocked",
        HiddenByCloserMember => "hidden_by_closer_member",
        CallableApplicabilityDeferred => "callable_applicability_deferred",
    }
}

labelled_enum! {
    /// The language-neutral ordering bucket a member candidate was found in
    /// (#1477). Each language adapter maps its own precedence rules into these
    /// buckets; the bucket never replaces the language's real precedence, it
    /// only makes buckets comparable across languages in one policy.
    ///
    /// Declaration order is precedence order, strongest first, and `Ord` is
    /// derived from it, exactly as for [`PrecedenceTier`].
    MemberDispatchTier, ALL_MEMBER_DISPATCH_TIERS {
        InherentOrDirect => "inherent_or_direct",
        InheritedOrPromoted => "inherited_or_promoted",
        TraitOrInterface => "trait_or_interface",
        Extension => "extension",
        StaticOrCompanion => "static_or_companion",
        DynamicOrOpen => "dynamic_or_open",
    }
}

labelled_enum! {
    /// The kind of one exact hierarchy edge on one candidate's route (#1477).
    ///
    /// `Supertype` is the undifferentiated edge: the hierarchy provider that
    /// recorded it does not distinguish extension from implementation, and the
    /// row must not claim a distinction the provider never made.
    HierarchyRelation, ALL_HIERARCHY_RELATIONS {
        Extends => "extends",
        Implements => "implements",
        Supertype => "supertype",
        Embedded => "embedded",
        TraitImpl => "trait_impl",
    }
}

labelled_enum! {
    /// One typed edge of a canonical method family (#1477 M4).
    ///
    /// `Overrides` and `Implements` are the only edges an analyzer proves
    /// directly: a member redefines a superclass member, or supplies the body
    /// for an interface member. `OverriddenBy` and `ImplementedBy` are their
    /// inverses and are only ever derived by bounded inversion over indexed
    /// forward edges -- never resolved on their own -- so the two directions
    /// cannot disagree.
    MethodFamilyRelation, ALL_METHOD_FAMILY_RELATIONS {
        Overrides => "overrides",
        Implements => "implements",
        OverriddenBy => "overridden_by",
        ImplementedBy => "implemented_by",
    }
}

impl MethodFamilyRelation {
    /// Whether this relation is one an analyzer proves directly from the
    /// member's own declaration and its owner's hierarchy.
    pub const fn is_forward(self) -> bool {
        matches!(self, Self::Overrides | Self::Implements)
    }

    /// The relation that names the same edge from the other end.
    pub const fn inverse(self) -> Self {
        match self {
            Self::Overrides => Self::OverriddenBy,
            Self::Implements => Self::ImplementedBy,
            Self::OverriddenBy => Self::Overrides,
            Self::ImplementedBy => Self::Implements,
        }
    }
}

labelled_enum! {
    /// The per-member result of asking for a method family (#1477 M4).
    ///
    /// `Proven` and `NoFamily` are both complete answers: the first means the
    /// analyzer enumerated the member's family roots, the second means the
    /// member is structurally outside any family (a constructor, a static
    /// method, a private method, or a declaration that is not a method at
    /// all). `Incomplete` and `Unsupported` are the honest failures, and
    /// neither ever carries a family id.
    MemberFamilyOutcome, ALL_MEMBER_FAMILY_OUTCOMES {
        Proven => "proven",
        NoFamily => "no_family",
        Incomplete => "incomplete",
        Unsupported => "unsupported",
    }
}

labelled_enum! {
    /// Why a method-family answer is not `proven` (#1477 M4).
    ///
    /// The first group are proven exclusions that accompany `no_family`: the
    /// language itself says the member participates in no override family, so
    /// zero edges is the complete answer. The second group accompanies
    /// `incomplete` or `unsupported`: the analyzer looked for a fact and did
    /// not find it. No variant is ever reported beside an edge row -- a
    /// not-proven family emits no edges rather than a guessed one.
    MemberFamilyReason, ALL_MEMBER_FAMILY_REASONS {
        NotAMethod => "not_a_method",
        ConstructorExcluded => "constructor_excluded",
        StaticMemberExcluded => "static_member_excluded",
        PrivateMemberExcluded => "private_member_excluded",
        UnsupportedLanguage => "unsupported_language",
        OwnerUnknown => "owner_unknown",
        ModifiersUnrecorded => "modifiers_unrecorded",
        OwnerKindUnrecorded => "owner_kind_unrecorded",
        OverloadIdentityUnproven => "overload_identity_unproven",
        AncestorExternalUnindexed => "ancestor_external_unindexed",
        HierarchyTruncated => "hierarchy_truncated",
        HierarchyAmbiguous => "hierarchy_ambiguous",
        /// Known owner, but selected content or inventory does not close the family.
        CoverageIncomplete => "coverage_incomplete",
        ProviderUnavailable => "provider_unavailable",
        FamilyRootNotCanonical => "family_root_not_canonical",
    }
}

impl MemberFamilyReason {
    /// Whether this reason states a proven exclusion rather than missing
    /// evidence. A proven exclusion is a complete answer with zero edges; the
    /// rest are honest failures.
    pub const fn is_proven_exclusion(self) -> bool {
        matches!(
            self,
            Self::NotAMethod
                | Self::ConstructorExcluded
                | Self::StaticMemberExcluded
                | Self::PrivateMemberExcluded
        )
    }
}

labelled_enum! {
    /// How strong an analyzer's member-identity evidence is when it matches a
    /// member against an ancestor's members (#1477 M4).
    ///
    /// This is a measured property of a language adapter, not an aspiration.
    /// `Unsupported` is the default for every language that states nothing,
    /// which is what keeps the family rollout per-language honest.
    MemberFamilyCapability, ALL_MEMBER_FAMILY_CAPABILITIES {
        Unsupported => "unsupported",
        NameAndArity => "name_and_arity",
        ParameterTypeSpellings => "parameter_type_spellings",
        ErasedParameterTypes => "erased_parameter_types",
    }
}

labelled_enum! {
    /// How far the lookup could see when it produced a candidate.
    ///
    /// `ExternalDeclaredUnindexed` is the case a single "unresolvable import"
    /// bucket cannot express today: the build declares the dependency, so the
    /// name is not unknown, but nothing indexed it, so no answer is possible.
    BoundaryStatus, ALL_BOUNDARY_STATUSES {
        WorkspaceLocal => "workspace_local",
        ExternalIndexed => "external_indexed",
        ExternalDeclaredUnindexed => "external_declared_unindexed",
        ExternalUnknown => "external_unknown",
    }
}

labelled_enum! {
    /// The persisted shape of a partial-path or typed-frontier completion.
    ResolutionCompletionKind, ALL_RESOLUTION_COMPLETION_KINDS {
        Complete => "complete",
        Incomplete => "incomplete",
    }
}

labelled_enum! {
    /// The persisted discriminator for an incomplete resolution reason.
    ResolutionCompletionReasonKind, ALL_RESOLUTION_COMPLETION_REASON_KINDS {
        CyclicExpansion => "cyclic_expansion",
        InconsistentPrecedence => "inconsistent_precedence",
        OpenBoundary => "open_boundary",
        UnsupportedSemantic => "unsupported_semantic",
    }
}

labelled_enum! {
    /// The persisted discriminator for one partial-path witness step.
    ResolutionWitnessKind, ALL_RESOLUTION_WITNESS_KINDS {
        Node => "node",
        Candidate => "candidate",
        Boundary => "boundary",
    }
}

labelled_enum! {
    /// The coarse persisted outcome; a rejected outcome carries its reason separately.
    CandidateOutcomeKind, ALL_CANDIDATE_OUTCOME_KINDS {
        Selected => "selected",
        Rejected => "rejected",
    }
}

labelled_enum! {
    /// The open persisted vocabulary for why structured lowering withheld a claim.
    ResolutionGapOriginKind, ALL_RESOLUTION_GAP_ORIGIN_KINDS {
        UnsupportedTypeSyntax => "unsupported_type_syntax",
        UnsupportedExpression => "unsupported_expression",
        UnsupportedRoute => "unsupported_route",
        UnsupportedScopeOrBinder => "unsupported_scope_or_binder",
        AmbiguousQualifiedType => "ambiguous_qualified_type",
        InferredType => "inferred_type",
        PostfixArrayDimensions => "postfix_array_dimensions",
        AmbiguousNumericLiteral => "ambiguous_numeric_literal",
        ImplicitConstructor => "implicit_constructor",
        UnsupportedHierarchyTraversal => "unsupported_hierarchy_traversal",
        UnsupportedVisibility => "unsupported_visibility",
        UnsupportedImplicitReceiver => "unsupported_implicit_receiver",
        UnsupportedCallApplicability => "unsupported_call_applicability",
        UnsupportedPlacementBoundary => "unsupported_placement_boundary",
        MalformedSyntax => "malformed_syntax",
        QualifiedReference => "qualified_reference",
        UnsupportedActivationSourceOrder => "unsupported_activation_source_order",
        UnsupportedActivationScopeWide => "unsupported_activation_scope_wide",
        UnsupportedActivationDeclaredHead => "unsupported_activation_declared_head",
        MissingBinder => "missing_binder",
        UnsupportedMemberScope => "unsupported_member_scope",
        UnprovenActivation => "unproven_activation",
    /// The lowering modelled every authored site of an item but not the
    /// surface an attribute expansion would generate for it.
        GeneratedItemSurface => "generated_item_surface",
    /// One route head names a crate the build reaches through an implicit
    /// prelude whose source Bifrost never indexes. Lowering claims nothing
    /// about that name, so the candidate inventory at the shared root stays
    /// open for it.
        ExternalPreludeBoundary => "external_prelude_boundary",
    /// A call argument is a macro invocation whose expansion is not replayed
    /// as a value.
        MacroArgument => "macro_argument",
    /// An item-position invocation whose visible definition's expansion no
    /// row holds.
        UnexpandedItemMacro => "unexpanded_item_macro",
    /// An item-position invocation whose visible definition writes only
    /// `impl` blocks no row holds.
        UnexpandedImplMacro => "unexpanded_impl_macro",
    /// Every authored reference below the expression was lowered; only its resulting
    /// type or value remains unknown.
        UnsupportedExpressionType => "unsupported_expression_type",
    /// Structured C# compilation-unit evidence of an unevaluated file program.
        FileProgramEvidence => "file_program_evidence",
        CompilationImportsUnenumerated => "compilation_imports_unenumerated",
        UnsupportedLiteralReceiver => "unsupported_literal_receiver",
        UnknownMacroMeaning => "unknown_macro_meaning",
        UnsuffixedIntegerLiteral => "unsuffixed_integer_literal",
        UnsuffixedFloatLiteral => "unsuffixed_float_literal",
    /// Persisted ordinals are positions in this list: append, never reorder.
        ConventionBoundary => "convention_boundary",
    }
}

/// Why the fact-to-fragment bridge withheld an exact claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionGapOrigin {
    Extracted(ResolutionGapKind),
    QualifiedReference,
    UnsupportedActivation(HoistingClass),
    MissingBinder,
    /// One root route head names a crate that the build reaches through an
    /// implicit language prelude whose source Bifrost never indexes. Unlike
    /// every other origin this is not a producer shortfall: the boundary is a
    /// property of the workspace, and the persisted row states it as an open
    /// boundary with a declared-but-unindexed status.
    ExternalPreludeBoundary,
}

impl ResolutionGapOrigin {
    pub const fn kind(self) -> ResolutionGapOriginKind {
        match self {
            Self::Extracted(kind) => match kind {
                ResolutionGapKind::UnsupportedTypeSyntax => {
                    ResolutionGapOriginKind::UnsupportedTypeSyntax
                }
                ResolutionGapKind::UnsupportedLiteralReceiver => {
                    ResolutionGapOriginKind::UnsupportedLiteralReceiver
                }
                ResolutionGapKind::UnsuffixedIntegerLiteral => {
                    ResolutionGapOriginKind::UnsuffixedIntegerLiteral
                }
                ResolutionGapKind::UnsuffixedFloatLiteral => {
                    ResolutionGapOriginKind::UnsuffixedFloatLiteral
                }
                ResolutionGapKind::UnknownMacroMeaning => {
                    ResolutionGapOriginKind::UnknownMacroMeaning
                }
                ResolutionGapKind::UnsupportedExpression => {
                    ResolutionGapOriginKind::UnsupportedExpression
                }
                ResolutionGapKind::FileProgramEvidence => {
                    ResolutionGapOriginKind::FileProgramEvidence
                }
                ResolutionGapKind::UnsupportedRoute => ResolutionGapOriginKind::UnsupportedRoute,
                ResolutionGapKind::UnprovenActivation => {
                    ResolutionGapOriginKind::UnprovenActivation
                }
                ResolutionGapKind::UnsupportedScopeOrBinder => {
                    ResolutionGapOriginKind::UnsupportedScopeOrBinder
                }
                ResolutionGapKind::AmbiguousQualifiedType => {
                    ResolutionGapOriginKind::AmbiguousQualifiedType
                }
                ResolutionGapKind::InferredType => ResolutionGapOriginKind::InferredType,
                ResolutionGapKind::PostfixArrayDimensions => {
                    ResolutionGapOriginKind::PostfixArrayDimensions
                }
                ResolutionGapKind::AmbiguousNumericLiteral => {
                    ResolutionGapOriginKind::AmbiguousNumericLiteral
                }
                ResolutionGapKind::ImplicitConstructor => {
                    ResolutionGapOriginKind::ImplicitConstructor
                }
                ResolutionGapKind::UnsupportedHierarchyTraversal => {
                    ResolutionGapOriginKind::UnsupportedHierarchyTraversal
                }
                ResolutionGapKind::UnsupportedVisibility => {
                    ResolutionGapOriginKind::UnsupportedVisibility
                }
                ResolutionGapKind::UnsupportedImplicitReceiver => {
                    ResolutionGapOriginKind::UnsupportedImplicitReceiver
                }
                ResolutionGapKind::UnsupportedCallApplicability => {
                    ResolutionGapOriginKind::UnsupportedCallApplicability
                }
                ResolutionGapKind::UnsupportedPlacementBoundary => {
                    ResolutionGapOriginKind::UnsupportedPlacementBoundary
                }
                ResolutionGapKind::MalformedSyntax => ResolutionGapOriginKind::MalformedSyntax,
                ResolutionGapKind::UnsupportedMemberScope => {
                    ResolutionGapOriginKind::UnsupportedMemberScope
                }
                ResolutionGapKind::GeneratedItemSurface => {
                    ResolutionGapOriginKind::GeneratedItemSurface
                }
                ResolutionGapKind::MacroArgument => ResolutionGapOriginKind::MacroArgument,
                ResolutionGapKind::UnexpandedItemMacro => {
                    ResolutionGapOriginKind::UnexpandedItemMacro
                }
                ResolutionGapKind::UnexpandedImplMacro => {
                    ResolutionGapOriginKind::UnexpandedImplMacro
                }
                ResolutionGapKind::CompilationImportsUnenumerated => {
                    ResolutionGapOriginKind::CompilationImportsUnenumerated
                }
                ResolutionGapKind::UnsupportedExpressionType => {
                    ResolutionGapOriginKind::UnsupportedExpressionType
                }
                ResolutionGapKind::ConventionBoundary => {
                    ResolutionGapOriginKind::ConventionBoundary
                }
            },
            Self::QualifiedReference => ResolutionGapOriginKind::QualifiedReference,
            Self::UnsupportedActivation(HoistingClass::SourceOrder) => {
                ResolutionGapOriginKind::UnsupportedActivationSourceOrder
            }
            Self::UnsupportedActivation(HoistingClass::ScopeWide) => {
                ResolutionGapOriginKind::UnsupportedActivationScopeWide
            }
            Self::UnsupportedActivation(HoistingClass::DeclaredHead) => {
                ResolutionGapOriginKind::UnsupportedActivationDeclaredHead
            }
            Self::MissingBinder => ResolutionGapOriginKind::MissingBinder,
            Self::ExternalPreludeBoundary => ResolutionGapOriginKind::ExternalPreludeBoundary,
        }
    }

    pub const fn from_kind(kind: ResolutionGapOriginKind) -> Self {
        match kind {
            ResolutionGapOriginKind::UnsupportedTypeSyntax => {
                Self::Extracted(ResolutionGapKind::UnsupportedTypeSyntax)
            }
            ResolutionGapOriginKind::UnsupportedLiteralReceiver => {
                Self::Extracted(ResolutionGapKind::UnsupportedLiteralReceiver)
            }
            ResolutionGapOriginKind::UnsuffixedIntegerLiteral => {
                Self::Extracted(ResolutionGapKind::UnsuffixedIntegerLiteral)
            }
            ResolutionGapOriginKind::UnsuffixedFloatLiteral => {
                Self::Extracted(ResolutionGapKind::UnsuffixedFloatLiteral)
            }
            ResolutionGapOriginKind::UnknownMacroMeaning => {
                Self::Extracted(ResolutionGapKind::UnknownMacroMeaning)
            }
            ResolutionGapOriginKind::UnsupportedExpression => {
                Self::Extracted(ResolutionGapKind::UnsupportedExpression)
            }
            ResolutionGapOriginKind::UnprovenActivation => {
                Self::Extracted(ResolutionGapKind::UnprovenActivation)
            }
            ResolutionGapOriginKind::FileProgramEvidence => {
                Self::Extracted(ResolutionGapKind::FileProgramEvidence)
            }
            ResolutionGapOriginKind::UnsupportedRoute => {
                Self::Extracted(ResolutionGapKind::UnsupportedRoute)
            }
            ResolutionGapOriginKind::UnsupportedScopeOrBinder => {
                Self::Extracted(ResolutionGapKind::UnsupportedScopeOrBinder)
            }
            ResolutionGapOriginKind::AmbiguousQualifiedType => {
                Self::Extracted(ResolutionGapKind::AmbiguousQualifiedType)
            }
            ResolutionGapOriginKind::InferredType => {
                Self::Extracted(ResolutionGapKind::InferredType)
            }
            ResolutionGapOriginKind::PostfixArrayDimensions => {
                Self::Extracted(ResolutionGapKind::PostfixArrayDimensions)
            }
            ResolutionGapOriginKind::AmbiguousNumericLiteral => {
                Self::Extracted(ResolutionGapKind::AmbiguousNumericLiteral)
            }
            ResolutionGapOriginKind::ImplicitConstructor => {
                Self::Extracted(ResolutionGapKind::ImplicitConstructor)
            }
            ResolutionGapOriginKind::UnsupportedHierarchyTraversal => {
                Self::Extracted(ResolutionGapKind::UnsupportedHierarchyTraversal)
            }
            ResolutionGapOriginKind::UnsupportedVisibility => {
                Self::Extracted(ResolutionGapKind::UnsupportedVisibility)
            }
            ResolutionGapOriginKind::UnsupportedImplicitReceiver => {
                Self::Extracted(ResolutionGapKind::UnsupportedImplicitReceiver)
            }
            ResolutionGapOriginKind::UnsupportedCallApplicability => {
                Self::Extracted(ResolutionGapKind::UnsupportedCallApplicability)
            }
            ResolutionGapOriginKind::UnsupportedPlacementBoundary => {
                Self::Extracted(ResolutionGapKind::UnsupportedPlacementBoundary)
            }
            ResolutionGapOriginKind::MalformedSyntax => {
                Self::Extracted(ResolutionGapKind::MalformedSyntax)
            }
            ResolutionGapOriginKind::UnsupportedMemberScope => {
                Self::Extracted(ResolutionGapKind::UnsupportedMemberScope)
            }
            ResolutionGapOriginKind::GeneratedItemSurface => {
                Self::Extracted(ResolutionGapKind::GeneratedItemSurface)
            }
            ResolutionGapOriginKind::UnexpandedItemMacro => {
                Self::Extracted(ResolutionGapKind::UnexpandedItemMacro)
            }
            ResolutionGapOriginKind::UnexpandedImplMacro => {
                Self::Extracted(ResolutionGapKind::UnexpandedImplMacro)
            }
            ResolutionGapOriginKind::CompilationImportsUnenumerated => {
                Self::Extracted(ResolutionGapKind::CompilationImportsUnenumerated)
            }
            ResolutionGapOriginKind::UnsupportedExpressionType => {
                Self::Extracted(ResolutionGapKind::UnsupportedExpressionType)
            }
            ResolutionGapOriginKind::MacroArgument => {
                Self::Extracted(ResolutionGapKind::MacroArgument)
            }
            ResolutionGapOriginKind::ConventionBoundary => {
                Self::Extracted(ResolutionGapKind::ConventionBoundary)
            }
            ResolutionGapOriginKind::QualifiedReference => Self::QualifiedReference,
            ResolutionGapOriginKind::UnsupportedActivationSourceOrder => {
                Self::UnsupportedActivation(HoistingClass::SourceOrder)
            }
            ResolutionGapOriginKind::UnsupportedActivationScopeWide => {
                Self::UnsupportedActivation(HoistingClass::ScopeWide)
            }
            ResolutionGapOriginKind::UnsupportedActivationDeclaredHead => {
                Self::UnsupportedActivation(HoistingClass::DeclaredHead)
            }
            ResolutionGapOriginKind::MissingBinder => Self::MissingBinder,
            ResolutionGapOriginKind::ExternalPreludeBoundary => Self::ExternalPreludeBoundary,
        }
    }

    /// The persisted completion reason and boundary status this origin states.
    ///
    /// Every producer shortfall persists as an unsupported semantic. An
    /// external prelude boundary is the one origin that states a boundary the
    /// build declares but no mounted source indexes.
    pub const fn completion_reason(
        self,
    ) -> (ResolutionCompletionReasonKind, Option<BoundaryStatus>) {
        match self {
            Self::ExternalPreludeBoundary => (
                ResolutionCompletionReasonKind::OpenBoundary,
                Some(BoundaryStatus::ExternalDeclaredUnindexed),
            ),
            Self::Extracted(_)
            | Self::QualifiedReference
            | Self::UnsupportedActivation(_)
            | Self::MissingBinder => (ResolutionCompletionReasonKind::UnsupportedSemantic, None),
        }
    }
}

/// A gap is content only when no pack, model, index or inventory provider could
/// answer it. Each certified kind has one emitter family in Rust resolution,
/// built only through its private constructor, which proves the source shape or
/// resolved local macro authority. Replay accepts exactly this closed list.
pub const CERTIFIED_GAP_ORIGINS: &[ResolutionGapOrigin] = &[
    ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsupportedLiteralReceiver),
    ResolutionGapOrigin::Extracted(ResolutionGapKind::UnknownMacroMeaning),
    ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsuffixedIntegerLiteral),
    ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsuffixedFloatLiteral),
];

pub const fn gap_origin_is_deterministic(origin: &ResolutionGapOrigin) -> bool {
    match origin {
        ResolutionGapOrigin::Extracted(kind) => match kind {
            ResolutionGapKind::UnsupportedLiteralReceiver
            | ResolutionGapKind::UnknownMacroMeaning
            | ResolutionGapKind::UnsuffixedIntegerLiteral
            | ResolutionGapKind::UnsuffixedFloatLiteral => true,
            ResolutionGapKind::UnsupportedExpression => false,
            ResolutionGapKind::UnsupportedTypeSyntax
            | ResolutionGapKind::UnsupportedRoute
            | ResolutionGapKind::UnsupportedScopeOrBinder
            | ResolutionGapKind::AmbiguousQualifiedType
            | ResolutionGapKind::InferredType
            | ResolutionGapKind::PostfixArrayDimensions
            | ResolutionGapKind::AmbiguousNumericLiteral
            | ResolutionGapKind::ImplicitConstructor
            | ResolutionGapKind::UnsupportedHierarchyTraversal
            | ResolutionGapKind::UnsupportedVisibility
            | ResolutionGapKind::UnsupportedImplicitReceiver
            | ResolutionGapKind::UnsupportedCallApplicability
            | ResolutionGapKind::UnsupportedPlacementBoundary
            | ResolutionGapKind::MalformedSyntax
            | ResolutionGapKind::UnsupportedMemberScope
            | ResolutionGapKind::UnprovenActivation
            | ResolutionGapKind::GeneratedItemSurface
            | ResolutionGapKind::MacroArgument
            | ResolutionGapKind::UnexpandedItemMacro
            | ResolutionGapKind::UnexpandedImplMacro
            | ResolutionGapKind::UnsupportedExpressionType
            | ResolutionGapKind::FileProgramEvidence
            | ResolutionGapKind::ConventionBoundary
            | ResolutionGapKind::CompilationImportsUnenumerated => false,
        },
        ResolutionGapOrigin::QualifiedReference
        | ResolutionGapOrigin::UnsupportedActivation(HoistingClass::SourceOrder)
        | ResolutionGapOrigin::UnsupportedActivation(HoistingClass::ScopeWide)
        | ResolutionGapOrigin::UnsupportedActivation(HoistingClass::DeclaredHead)
        | ResolutionGapOrigin::MissingBinder
        | ResolutionGapOrigin::ExternalPreludeBoundary => false,
    }
}

labelled_enum! {
    /// The visibility a declaration states, as far as an adapter can read it
    /// from source. `Unknown` is never equal to `Public`: an adapter that
    /// cannot read a modifier says so.
    DeclaredVisibility, ALL_DECLARED_VISIBILITIES {
        Public => "public",
        Protected => "protected",
        Internal => "internal",
        PackagePrivate => "package_private",
        Private => "private",
        CrateOrModule => "crate_or_module",
        Unknown => "unknown",
        // Persisted ordinal codes are append-only across all languages.
        ProtectedInternal => "protected_internal",
        PrivateProtected => "private_protected",
    }
}

/// How a fact of a given normalized kind participates in a file's lexical
/// scope tree.
///
/// Two questions travel together because one answer decides both: whether the
/// derivation layer opens a scope row at the fact, and whether the binders
/// written directly inside that scope are lexical bindings at all. A Java or
/// Python class body opens a scope (its members are looked up there) whose
/// direct binders are *members*, resolved at the member tiers rather than by
/// [`BindingActivation`]; a Ruby class body opens a scope whose direct binders
/// are ordinary locals. One three-valued answer states both cases without a
/// second hook that could disagree with the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeFormation {
    /// The kind opens no lexical scope. Binders inside it belong to the
    /// nearest enclosing scope that does.
    NotAScope,
    /// The kind opens a scope whose direct binders declare members of the
    /// declaration rather than lexical bindings.
    MemberScope,
    /// The kind opens a scope whose direct binders are lexical bindings.
    BindingScope,
}

impl ScopeFormation {
    /// Whether a scope row exists for a fact of this kind.
    pub const fn opens_scope(self) -> bool {
        !matches!(self, Self::NotAScope)
    }
}

/// The scope formation an adapter gets unless it states otherwise.
///
/// Callables scope their parameters, classes scope their members and type
/// parameters, loops scope their headers, catch clauses scope their exception
/// parameter, and [`NormalizedKind::Block`] scopes a statement list. This is
/// the C-family answer; a language whose loops and rescue clauses
/// do not open variable scopes, or whose class bodies hold real locals,
/// overrides [`super::spec::StructuralSpec::scope_formation`] instead of
/// bending its kind table to fit.
pub fn default_scope_formation(kind: NormalizedKind) -> ScopeFormation {
    if kind.satisfies(NormalizedKind::Class) {
        ScopeFormation::MemberScope
    } else if kind.satisfies(NormalizedKind::Callable)
        || kind.satisfies(NormalizedKind::Loop)
        || matches!(kind, NormalizedKind::Block | NormalizedKind::Catch)
    {
        ScopeFormation::BindingScope
    } else {
        ScopeFormation::NotAScope
    }
}

/// One ancestor in the shared binding-owner walk. File scope has no AST fact.
#[derive(Debug, Clone, Copy)]
pub enum BindingScopeCandidate<'tree> {
    File { root: tree_sitter::Node<'tree> },
    Syntax(tree_sitter::Node<'tree>),
}

/// The adapter's decision for one binder and one ancestor scope (#5574).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingScopeSelection {
    /// This ancestor owns the binding and supplies its activation range.
    Use,
    /// Ask about the next parent in the existing scope-row chain.
    Continue,
    /// Ownership cannot be proven; do not construct a partial binding row.
    Unknown,
}

/// Everything an adapter states about one binder token: what kind of binding
/// it introduces, when that binding starts being in effect, and the exact byte
/// interval over which it is in effect.
///
/// Together with owner selection this is the per-language input to binding-of.
/// The algorithm itself (name equality, scope ancestry, nearest scope wins,
/// rebinding order) is language-neutral and lives in the derivation layer, so
/// an adapter that can answer this one question gets correct binding-of answers
/// without contributing any resolution logic.
///
/// The kind travels with the interval rather than being classified by the
/// shared layer because deciding "this identifier is a catch parameter, not a
/// local" is grammar knowledge; classifying it centrally would put a
/// per-language node-kind match in the language-neutral producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingActivation {
    pub kind: BindingKind,
    pub hoisting: HoistingClass,
    /// The byte interval in which the binding is in effect. Always contained
    /// in the declaring scope's range.
    pub activation: Range,
}

/// When the local name an import introduces starts being in effect, and over
/// which bytes.
///
/// An import binder's [`BindingKind`] is never in question -- it is always
/// [`BindingKind::ImportBinder`] -- so this states only the two things a
/// language decides. Most languages either hoist an import over the whole
/// scope it is written in or require it at that scope's top, which is why
/// [`Self::scope_wide`] is the trait default. Scala is the exception the shape
/// exists for: an `import` written inside a block is in effect from the import
/// statement to the end of that block, not from the block's first byte
/// (#2925).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportActivation {
    pub hoisting: HoistingClass,
    /// The byte interval in which the imported name is in effect. Always
    /// contained in the declaring scope's range.
    pub activation: Range,
}

impl ImportActivation {
    /// In effect over the whole scope the import is written in, whatever the
    /// position of the reference.
    pub const fn scope_wide(scope: Range) -> Self {
        Self {
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        }
    }

    /// In effect from the end of the import declaration to the end of the
    /// scope it is written in, which is what a block-local import states.
    pub const fn from_declaration(declaration: Range, scope: Range) -> Self {
        Self {
            hoisting: HoistingClass::SourceOrder,
            activation: Range {
                start_byte: declaration.end_byte,
                end_byte: scope.end_byte,
                start_line: declaration.end_line,
                end_line: scope.end_line,
            },
        }
    }
}

/// What happened to one candidate the resolver considered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateOutcome {
    Selected,
    Rejected(RejectionReason),
}

impl CandidateOutcome {
    /// The value domain the `resolution_candidate.outcome` row field publishes
    /// (issue #2515).
    pub const LABELS: &'static [&'static str] = CandidateOutcomeKind::LABELS;

    pub const fn kind(self) -> CandidateOutcomeKind {
        match self {
            CandidateOutcome::Selected => CandidateOutcomeKind::Selected,
            CandidateOutcome::Rejected(_) => CandidateOutcomeKind::Rejected,
        }
    }

    /// The coarse label. The rejection reason is a separate field on every
    /// surface that renders an outcome, so the label stays a two-value
    /// vocabulary a filter can be written against.
    pub const fn label(self) -> &'static str {
        self.kind().label()
    }

    pub const fn is_selected(self) -> bool {
        matches!(self, CandidateOutcome::Selected)
    }

    pub const fn rejection(self) -> Option<RejectionReason> {
        match self {
            CandidateOutcome::Selected => None,
            CandidateOutcome::Rejected(reason) => Some(reason),
        }
    }
}

impl fmt::Display for CandidateOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

macro_rules! environment_axes {
    ($($variant:ident => $label:literal: $description:literal,)+) => {
        /// One independently answerable part of a file's lexical environment.
        /// Support is declared per axis so an adapter that knows its scopes but
        /// not its binding intervals reports exactly that.
        #[repr(u8)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum EnvironmentAxis {
            $($variant,)+
        }

        /// Every axis, in declaration order, for iteration in validation, docs
        /// and tests. Also sizes [`LexicalEnvironmentSupport`].
        pub const ALL_ENVIRONMENT_AXES: &[EnvironmentAxis] = &[
            $(EnvironmentAxis::$variant,)+
        ];

        impl EnvironmentAxis {
            pub const COUNT: usize = ALL_ENVIRONMENT_AXES.len();

            /// Stable slot in the total support table. Matches declaration order.
            pub const fn index(self) -> usize {
                self as usize
            }

            pub const fn label(self) -> &'static str {
                match self {
                    $(EnvironmentAxis::$variant => $label,)+
                }
            }

            pub fn from_label(label: &str) -> Option<EnvironmentAxis> {
                ALL_ENVIRONMENT_AXES
                    .iter()
                    .copied()
                    .find(|axis| axis.label() == label)
            }

            pub const fn signature(self) -> &'static str {
                self.label()
            }

            pub const fn description(self) -> &'static str {
                match self {
                    $(EnvironmentAxis::$variant => $description,)+
                }
            }
        }
    };
}

environment_axes! {
    Scopes => "scopes":
        "Which nodes form lexical scopes in a file and how those scopes nest.",
    BindingIntervals => "binding_intervals":
        "The byte interval each binding is in effect over, with its hoisting class.",
    ImportBinders => "import_binders":
        "The local names an import introduces, with their target segments and activation interval.",
    PackageClause => "package_clause":
        "The package or module a file belongs to.",
    CandidateSelection => "candidate_selection":
        "Which candidate the resolver selected for a reference, and at which precedence tier.",
    CandidateRejection => "candidate_rejection":
        "Which candidates the resolver rejected for a reference, and for which typed reason.",
    CallableApplicability => "callable_applicability":
        "Whether each considered callable candidate accepts the call site's argument shape, and for which typed callable reason it does not.",
}

impl fmt::Display for EnvironmentAxis {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Whether an adapter answers a given environment axis precisely enough for
/// queries and assertions to depend on it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvironmentSupport {
    Supported,
    #[default]
    Unsupported,
}

impl EnvironmentSupport {
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Supported)
    }
}

/// A total environment-axis support table. Every axis an adapter does not name
/// explicitly is explicitly unsupported, so a new axis cannot silently inherit
/// "supported" from an adapter that has never seen it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexicalEnvironmentSupport {
    support: [EnvironmentSupport; EnvironmentAxis::COUNT],
}

impl Default for LexicalEnvironmentSupport {
    fn default() -> Self {
        Self::NONE
    }
}

impl LexicalEnvironmentSupport {
    /// The all-unsupported table. Adapters build their own by chaining
    /// [`LexicalEnvironmentSupport::supported`] off this in a `static`
    /// initializer; the chain is `const` precisely so no adapter needs lazy
    /// storage to declare a table the spec trait hands out by reference.
    pub const NONE: Self = Self {
        support: [EnvironmentSupport::Unsupported; EnvironmentAxis::COUNT],
    };

    pub const fn supported(mut self, axis: EnvironmentAxis) -> Self {
        self.support[axis.index()] = EnvironmentSupport::Supported;
        self
    }

    pub const fn unsupported(mut self, axis: EnvironmentAxis) -> Self {
        self.support[axis.index()] = EnvironmentSupport::Unsupported;
        self
    }

    pub const fn support(&self, axis: EnvironmentAxis) -> EnvironmentSupport {
        self.support[axis.index()]
    }

    pub const fn is_supported(&self, axis: EnvironmentAxis) -> bool {
        self.support(axis).is_supported()
    }

    pub fn is_empty(&self) -> bool {
        super::support_is_empty(self.support.iter().map(|support| support.is_supported()))
    }

    /// Iterate in the stable order declared by [`ALL_ENVIRONMENT_AXES`].
    pub fn iter(
        &self,
    ) -> impl ExactSizeIterator<Item = (EnvironmentAxis, EnvironmentSupport)> + '_ {
        super::support_iter(ALL_ENVIRONMENT_AXES, |axis| self.support(axis))
    }
}

/// The table every adapter that has not yet learned lexical environments
/// returns.
pub static NO_LEXICAL_ENVIRONMENT_SUPPORT: LexicalEnvironmentSupport =
    LexicalEnvironmentSupport::NONE;

/// The table a deep adapter without per-tier resolver tracing returns (Python
/// and JS/TS): it carries the occurrence-role classification the environment
/// layer derives bindings from, and its resolver reaches the shared outcome
/// constructors that report a selected candidate, but no tier of its resolver
/// reports the candidates it discarded.
pub static DEEP_LEXICAL_ENVIRONMENT_SUPPORT: LexicalEnvironmentSupport = DEEP_SELECTION_ONLY;

const DEEP_SELECTION_ONLY: LexicalEnvironmentSupport = LexicalEnvironmentSupport::NONE
    .supported(EnvironmentAxis::Scopes)
    .supported(EnvironmentAxis::BindingIntervals)
    .supported(EnvironmentAxis::ImportBinders)
    .supported(EnvironmentAxis::PackageClause)
    .supported(EnvironmentAxis::CandidateSelection);

/// The table a deep adapter whose resolver reports rejected candidates returns
/// (Java and Rust). It is the table above plus `CandidateRejection`.
///
/// The two tables are separate statics rather than one widened table because
/// the difference between them is the whole point: an adapter that claims
/// `CandidateRejection` has had its resolver tiers instrumented, so an absent
/// rejection row for it means "the resolver did not reject anything there",
/// while for an adapter that does not claim it an absent row means nothing.
pub static DEEP_LEXICAL_ENVIRONMENT_SUPPORT_WITH_REJECTIONS: LexicalEnvironmentSupport =
    DEEP_WITH_REJECTIONS;

const DEEP_WITH_REJECTIONS: LexicalEnvironmentSupport =
    DEEP_SELECTION_ONLY.supported(EnvironmentAxis::CandidateRejection);

/// The table an adapter returns when its resolver reports per-candidate
/// callable applicability and nothing else about the file's lexical
/// environment (#1478).
///
/// Kotlin is the case: its member walk's applicability check is factored so the
/// winners it binds and the per-candidate verdicts come from one function, but
/// the adapter classifies no scopes, no binding intervals, and no occurrence
/// roles. The support table is per axis exactly so that combination can be
/// stated instead of rounded to "nothing" or to "everything".
pub static CALLABLE_APPLICABILITY_ONLY_SUPPORT: LexicalEnvironmentSupport =
    LexicalEnvironmentSupport::NONE.supported(EnvironmentAxis::CallableApplicability);

/// The table a deep adapter returns when its resolver additionally reports, per
/// considered callable candidate, whether that candidate's declared parameter
/// list accepts the call site's argument shape (#1478).
///
/// This is a third table rather than a widening of the one above for the same
/// reason the second exists: the axis is a claim about instrumentation. An
/// adapter reaches it only after its own applicability check has been factored
/// so that the winners the resolver binds and the per-candidate verdicts come
/// from one function. There is no default `supported`; a language that has not
/// been factored keeps the table it had, and its sites honestly report an
/// undecidable overload selection.
pub static DEEP_LEXICAL_ENVIRONMENT_SUPPORT_WITH_CALLABLE_APPLICABILITY: LexicalEnvironmentSupport =
    DEEP_WITH_REJECTIONS.supported(EnvironmentAxis::CallableApplicability);

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Every labelled vocabulary in this registry must have unique labels that
    /// round-trip through both `from_label` and serde, so a JSON surface and a
    /// rendered surface never disagree about a name.
    #[test]
    fn resolution_vocabularies_are_unique_and_round_trip() {
        macro_rules! check {
            ($all:expr, $type:ty) => {{
                let mut labels = HashSet::new();
                for &value in $all {
                    assert!(labels.insert(value.label()), "duplicate label {value:?}");
                    assert_eq!(<$type>::from_label(value.label()), Some(value));
                    let json = serde_json::to_value(value).expect("serialize");
                    assert_eq!(
                        json,
                        serde_json::Value::String(value.label().to_owned()),
                        "serde label diverges from label() for {value:?}"
                    );
                    let back: $type = serde_json::from_value(json).expect("deserialize");
                    assert_eq!(back, value);
                }
                assert_eq!(labels.len(), $all.len());
            }};
        }

        check!(ALL_HOISTING_CLASSES, HoistingClass);
        check!(ALL_BINDING_KINDS, BindingKind);
        check!(ALL_PRECEDENCE_TIERS, PrecedenceTier);
        check!(ALL_REJECTION_REASONS, RejectionReason);
        check!(ALL_MEMBER_DISPATCH_TIERS, MemberDispatchTier);
        check!(ALL_HIERARCHY_RELATIONS, HierarchyRelation);
        check!(ALL_BOUNDARY_STATUSES, BoundaryStatus);
        check!(ALL_RESOLUTION_COMPLETION_KINDS, ResolutionCompletionKind);
        check!(
            ALL_RESOLUTION_COMPLETION_REASON_KINDS,
            ResolutionCompletionReasonKind
        );
        check!(ALL_RESOLUTION_WITNESS_KINDS, ResolutionWitnessKind);
        check!(ALL_CANDIDATE_OUTCOME_KINDS, CandidateOutcomeKind);
        check!(ALL_RESOLUTION_GAP_ORIGIN_KINDS, ResolutionGapOriginKind);
        check!(ALL_DECLARED_VISIBILITIES, DeclaredVisibility);
        check!(ALL_ENVIRONMENT_AXES, EnvironmentAxis);
        check!(ALL_METHOD_FAMILY_RELATIONS, MethodFamilyRelation);
        check!(ALL_MEMBER_FAMILY_OUTCOMES, MemberFamilyOutcome);
        check!(ALL_MEMBER_FAMILY_REASONS, MemberFamilyReason);
        check!(ALL_MEMBER_FAMILY_CAPABILITIES, MemberFamilyCapability);

        assert!(PrecedenceTier::from_label("not_a_tier").is_none());
        assert!(EnvironmentAxis::from_label("not_an_axis").is_none());
    }

    /// A family edge names the same pair from either end, so inversion must be
    /// an involution over forward and inverse relations alike.
    #[test]
    fn family_relations_invert_as_an_involution() {
        for &relation in ALL_METHOD_FAMILY_RELATIONS {
            assert_eq!(relation.inverse().inverse(), relation);
            assert_ne!(relation.inverse(), relation);
            assert_eq!(relation.is_forward(), !relation.inverse().is_forward());
        }
        assert!(MethodFamilyRelation::Overrides.is_forward());
        assert!(MethodFamilyRelation::Implements.is_forward());
        assert_eq!(
            MethodFamilyRelation::Overrides.inverse(),
            MethodFamilyRelation::OverriddenBy
        );
        assert_eq!(
            MethodFamilyRelation::Implements.inverse(),
            MethodFamilyRelation::ImplementedBy
        );
    }

    /// Persisted codes remain append-only while `Ord` follows semantic rank.
    #[test]
    fn precedence_tiers_are_ordered_strongest_first() {
        use crate::analyzer::structural::code::VocabularyCode;

        for (ordinal, &tier) in ALL_PRECEDENCE_TIERS.iter().enumerate() {
            assert_eq!(tier.code(), ordinal as u8);
            assert_eq!(PrecedenceTier::from_code(tier.code()), Some(tier));
        }

        let mut sorted = ALL_PRECEDENCE_TIERS.to_vec();
        sorted.sort();
        assert_eq!(
            sorted,
            [
                PrecedenceTier::LexicalBinding,
                PrecedenceTier::OwnMember,
                PrecedenceTier::InheritedMember,
                PrecedenceTier::ExplicitImport,
                PrecedenceTier::PackageOrModule,
                PrecedenceTier::WildcardImport,
                PrecedenceTier::OtherCompilationUnitPackage,
                PrecedenceTier::DefaultImport,
                PrecedenceTier::ExternalRoot,
                PrecedenceTier::NameOnlyFallback,
                PrecedenceTier::CandidateOriginRank,
            ]
        );

        assert!(PrecedenceTier::LexicalBinding < PrecedenceTier::OwnMember);
        assert!(PrecedenceTier::OwnMember < PrecedenceTier::InheritedMember);
        assert!(PrecedenceTier::ExplicitImport < PrecedenceTier::WildcardImport);
        assert!(PrecedenceTier::WildcardImport < PrecedenceTier::OtherCompilationUnitPackage);
        assert!(PrecedenceTier::WildcardImport < PrecedenceTier::DefaultImport);
        assert!(PrecedenceTier::OtherCompilationUnitPackage < PrecedenceTier::DefaultImport);
        assert!(PrecedenceTier::DefaultImport < PrecedenceTier::ExternalRoot);
        assert!(PrecedenceTier::ExternalRoot < PrecedenceTier::NameOnlyFallback);
        assert!(PrecedenceTier::NameOnlyFallback < PrecedenceTier::CandidateOriginRank);
        assert_eq!(sorted.last(), Some(&PrecedenceTier::CandidateOriginRank));

        let mut dispatch = ALL_MEMBER_DISPATCH_TIERS.to_vec();
        dispatch.sort();
        assert_eq!(dispatch, ALL_MEMBER_DISPATCH_TIERS);
        assert!(MemberDispatchTier::InherentOrDirect < MemberDispatchTier::InheritedOrPromoted);
        assert!(MemberDispatchTier::Extension < MemberDispatchTier::StaticOrCompanion);
        assert_eq!(
            ALL_MEMBER_DISPATCH_TIERS.last(),
            Some(&MemberDispatchTier::DynamicOrOpen)
        );
    }

    #[test]
    fn candidate_outcome_carries_its_reason_and_round_trips() {
        assert!(CandidateOutcome::Selected.is_selected());
        assert_eq!(CandidateOutcome::Selected.rejection(), None);
        assert_eq!(CandidateOutcome::Selected.label(), "selected");

        for &reason in ALL_REJECTION_REASONS {
            let outcome = CandidateOutcome::Rejected(reason);
            assert!(!outcome.is_selected());
            assert_eq!(outcome.rejection(), Some(reason));
            assert_eq!(outcome.label(), "rejected");

            let json = serde_json::to_value(outcome).expect("serialize outcome");
            let back: CandidateOutcome = serde_json::from_value(json).expect("deserialize outcome");
            assert_eq!(back, outcome);
        }
    }

    #[test]
    fn axis_indices_are_dense_and_size_the_support_table() {
        assert_eq!(ALL_ENVIRONMENT_AXES.len(), EnvironmentAxis::COUNT);
        for (slot, &axis) in ALL_ENVIRONMENT_AXES.iter().enumerate() {
            assert_eq!(axis.index(), slot);
        }
        assert_eq!(
            LexicalEnvironmentSupport::NONE.iter().count(),
            EnvironmentAxis::COUNT
        );
    }

    #[test]
    fn support_table_is_total_and_defaults_to_unsupported() {
        let table = LexicalEnvironmentSupport::default();
        assert!(table.is_empty());
        for &axis in ALL_ENVIRONMENT_AXES {
            assert_eq!(table.support(axis), EnvironmentSupport::Unsupported);
            assert!(!table.is_supported(axis));
        }

        let declared = LexicalEnvironmentSupport::NONE
            .supported(EnvironmentAxis::Scopes)
            .supported(EnvironmentAxis::CandidateRejection)
            .unsupported(EnvironmentAxis::CandidateRejection);
        assert!(declared.is_supported(EnvironmentAxis::Scopes));
        assert!(!declared.is_supported(EnvironmentAxis::CandidateRejection));
        assert!(!declared.is_supported(EnvironmentAxis::PackageClause));
        assert!(!declared.is_empty());
        assert!(NO_LEXICAL_ENVIRONMENT_SUPPORT.is_empty());
    }

    /// The three shared deep-adapter tables are the one place the deep adapters
    /// state what they answer, so their contents are asserted once here rather
    /// than eleven times across the adapters. Each table adds exactly one axis
    /// to the one before it, and the axis it adds is the whole difference
    /// between them.
    #[test]
    fn deep_adapter_tables_add_exactly_one_axis_each() {
        for &axis in ALL_ENVIRONMENT_AXES {
            let selection_only = axis != EnvironmentAxis::CandidateRejection
                && axis != EnvironmentAxis::CallableApplicability;
            assert_eq!(
                DEEP_LEXICAL_ENVIRONMENT_SUPPORT.is_supported(axis),
                selection_only,
                "unexpected selection-only deep-adapter support for {axis}"
            );
            assert_eq!(
                DEEP_LEXICAL_ENVIRONMENT_SUPPORT_WITH_REJECTIONS.is_supported(axis),
                axis != EnvironmentAxis::CallableApplicability,
                "unexpected rejection-reporting deep-adapter support for {axis}"
            );
            assert!(
                DEEP_LEXICAL_ENVIRONMENT_SUPPORT_WITH_CALLABLE_APPLICABILITY.is_supported(axis),
                "an applicability-reporting deep adapter must answer {axis}"
            );
        }
    }

    #[test]
    fn every_axis_and_tier_describes_itself() {
        for &axis in ALL_ENVIRONMENT_AXES {
            assert!(!axis.description().is_empty());
            assert_eq!(axis.signature(), axis.label());
        }
    }
}

#[cfg(test)]
#[test]
fn certified_gap_origins_are_exact() {
    assert_eq!(
        CERTIFIED_GAP_ORIGINS,
        &[
            ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsupportedLiteralReceiver),
            ResolutionGapOrigin::Extracted(ResolutionGapKind::UnknownMacroMeaning),
            ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsuffixedIntegerLiteral),
            ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsuffixedFloatLiteral),
        ]
    );
    for kind in ALL_RESOLUTION_GAP_ORIGIN_KINDS {
        let origin = ResolutionGapOrigin::from_kind(*kind);
        assert_eq!(
            gap_origin_is_deterministic(&origin),
            CERTIFIED_GAP_ORIGINS.contains(&origin)
        );
    }
}

#[cfg(test)]
#[test]
fn gap_origin_kind_table_is_pinned() {
    // A gap origin persists as its position in this table. A kind inserted in
    // the middle would silently renumber every stored row, so the whole table
    // is a literal: append new kinds at the end and extend this list.
    let pinned: &[&str] = &[
        "unsupported_type_syntax",
        "unsupported_expression",
        "unsupported_route",
        "unsupported_scope_or_binder",
        "ambiguous_qualified_type",
        "inferred_type",
        "postfix_array_dimensions",
        "ambiguous_numeric_literal",
        "implicit_constructor",
        "unsupported_hierarchy_traversal",
        "unsupported_visibility",
        "unsupported_implicit_receiver",
        "unsupported_call_applicability",
        "unsupported_placement_boundary",
        "malformed_syntax",
        "qualified_reference",
        "unsupported_activation_source_order",
        "unsupported_activation_scope_wide",
        "unsupported_activation_declared_head",
        "missing_binder",
        "unsupported_member_scope",
        "unproven_activation",
        "generated_item_surface",
        "external_prelude_boundary",
        "macro_argument",
        "unexpanded_item_macro",
        "unexpanded_impl_macro",
        "unsupported_expression_type",
        "file_program_evidence",
        "compilation_imports_unenumerated",
        "unsupported_literal_receiver",
        "unknown_macro_meaning",
        "unsuffixed_integer_literal",
        "unsuffixed_float_literal",
        "convention_boundary",
    ];
    let actual = ALL_RESOLUTION_GAP_ORIGIN_KINDS
        .iter()
        .map(|kind| kind.label())
        .collect::<Vec<_>>();
    assert_eq!(actual, pinned);
    assert_eq!(pinned[34], "convention_boundary");
    for &kind in ALL_RESOLUTION_GAP_ORIGIN_KINDS {
        assert_eq!(ResolutionGapOrigin::from_kind(kind).kind(), kind);
    }
}
