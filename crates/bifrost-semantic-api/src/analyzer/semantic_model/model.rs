use crate::analyzer::semantic::ArgumentDomain;
use crate::analyzer::semantic::lexical_definitions::FormalVariadicKind;
use brokk_bifrost_core::analyzer::model::AmbientUseRole;
use schemars::JsonSchema;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

/// Language-neutral source identity for an anonymous callable referenced by a
/// callable-value fact. Language adapters interpret `package_identity` in
/// their own namespace and rebind the anchors and shape against a fresh parse
/// of the exact artifact before using this authored descriptor as evidence.
/// The type nodes retain source provenance; they do not claim resolved
/// semantic type identities.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnonymousCallableIdentity {
    pub id: String,
    pub artifact_sha256: String,
    /// Opaque to the native semantic-model layer. Go's adapter interprets this
    /// as its structured package import path; the existing wire key is retained
    /// for compatibility with schema 10 documents.
    #[serde(rename = "package_import_path")]
    pub package_identity: String,
    pub anchor: SourceAnchor,
    pub lexical_owner_chain: Vec<SourceAnchor>,
    pub signature: SourceCallableShape,
}

/// Half-open UTF-8 byte range in one exact source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceByteRange {
    pub start: usize,
    pub end: usize,
}

/// Syntax declaration category used by a language adapter to rebind a source
/// anchor. The neutral transport preserves distinctions without assigning
/// names or language-specific semantics to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceDeclarationKind {
    Function,
    Method,
    FunctionLiteral,
    Type,
    TypeAlias,
    StructField,
}

/// Exact source file and syntax-node range.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceAnchor {
    pub file: String,
    pub byte_range: SourceByteRange,
    pub kind: SourceDeclarationKind,
}

/// Exact source range for a type node. This is provenance only until a
/// language-aware resolver proves the semantic identity of that type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceTypeNode {
    pub file: String,
    pub byte_range: SourceByteRange,
}

/// One grouped parameter or result entry in a source callable signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceParameterShape {
    pub type_node: SourceTypeNode,
    pub variadic: bool,
    pub arity: usize,
}

/// Full structured syntax provenance for a callable signature. Grouped arity
/// and variadic flags are retained exactly; a declaration chain records source
/// aliases/declarations without asserting that their type identities resolve.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceCallableShape {
    pub function_type: SourceTypeNode,
    pub parameters: Vec<SourceParameterShape>,
    pub results: Vec<SourceParameterShape>,
    pub declaration_chain: Vec<SourceAnchor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameSelector {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeFact {
    /// Structured target over this alias's own parameters. Absence makes no claim.
    /// Rust selected-type readers expand targets through shared type resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_target: Option<TypeRef>,
    pub id: String,
    pub name: String,
    pub type_kind: TypeKind,
    pub visibility: Visibility,
    /// Enumerated Rust tuple-struct slots. Absence is unknown, not zero fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tuple_fields: Option<TupleFieldLayout>,
    /// For enums, true is proven abstract; false means abstractness is not asserted.
    #[serde(default)]
    pub is_abstract: bool,
    #[serde(default)]
    pub is_sealed: bool,
    /// Exact class finality; absence is unknown, never a negative claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_final: Option<bool>,
    /// Every directly declared externally visible callable and direct
    /// hierarchy edge is represented. This positive inventory claim excludes
    /// inherited members, fields, effects and overload applicability. False
    /// means unreviewed, even when the retained declarations look complete.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub callable_surface_complete: bool,
    /// Per-namespace absence coverage asserted by an independently enumerated
    /// JVM provider. Older public-API shards do not imply this stronger claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jvm_inventory: Option<JvmOwnerInventory>,
    /// A non-public JVM declaration retained solely for hierarchy traversal.
    /// The declaring shard and manifest supply its provider identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jvm_hierarchy_only: Option<JvmHierarchyOnly>,
    #[serde(default)]
    pub has_explicit_type_terms: bool,
    #[serde(default)]
    pub type_parameters: Vec<String>,
    /// Names of type parameters in the lexical enclosing scope (schema 51).
    /// Bounds remain on their declarations: no current reader looks them up
    /// through these names, and JMOD erasure reads classfile descriptors.
    /// Producers must prove non-static nesting. A reader cannot verify that
    /// claim across a link for which no static nesting evidence is present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enclosing_type_parameters: Vec<String>,
    /// Rust formal kinds, parallel to type_parameters (lifetimes excluded).
    /// Empty/omitted is Unknown; a name or missing default is not type evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_parameter_kinds: Vec<GenericParameterKind>,
    #[serde(default)]
    pub type_parameter_constraints: Vec<TypeParameterConstraint>,
    /// Reviewed Rust declaration bounds by type parameter. Absent entries and
    /// packs before schema 50 are unknown. A known entry contains every exactly
    /// expressed bound whose subject is that bare parameter, including ?Sized.
    /// Without ?Sized a known parameter has implicit Sized. Bounds are positive
    /// facts: absence of another bound proves nothing. Plain lifetime bounds
    /// (T: 'a) are omitted, while erased lifetime arguments on trait bounds
    /// make the parameter unknown. Predicates on projections or other
    /// non-parameter subjects are omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_type_parameter_bounds: Option<Vec<DeclarationTypeParameterBounds>>,
    /// Empty means unreviewed; otherwise parallel to type_parameters (lifetimes excluded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_parameter_defaults: Vec<Option<GenericParameterDefault>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implemented_traits: Vec<ImplementedTraitFact>,
    /// Exhaustive direct implementations of traits in the same artifact source set.
    /// This excludes compiler-derived auto traits and does not close blanket rules.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub implemented_traits_complete: bool,
    /// Exhaustive generic rules implementing this source-set trait. Absent on
    /// compiler-derived auto traits; false never implies an empty inventory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub generic_trait_impls_complete: bool,
    /// Generic impl rules owned by the implemented trait, never concrete projections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generic_trait_impls: Vec<GenericTraitImplFact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub underlying_type: Option<StructuredTypeExpression>,
    /// Type-wide value-transfer semantics. This is deliberately optional:
    /// absence means that the producer did not review implicit value
    /// operations, rather than that the type has no such operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_semantics: Option<TypeValueSemantics>,
    /// Whether importing this type can consume it without spelling its name.
    /// See [`AmbientUseRole`]; absence means the producer did not review the
    /// declaration, never that the declaration is ordinary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambient_use: Option<AmbientUseRole>,
    #[serde(default)]
    pub embedded_types: Vec<EmbeddedTypeFact>,
    #[serde(default)]
    pub hierarchy: Vec<HierarchyFact>,
    /// Exhaustive ordered direct runtime bases of a Python class. None makes
    /// no claim; Some(empty) positively claims a root. This does not describe
    /// typing inheritance or attest to member inventory completeness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_bases: Option<Vec<TypeRef>>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub extension_surfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<DeclarationGuard>,
    /// Effective regular Rust API stability, certified by the native rustdoc producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_stability: Option<RustStability>,
    pub locator: Locator,
}

/// The public API shape of a Rust tuple struct, including opaque slots that
/// occupy an ordinal but cannot authorize a field projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TupleFieldLayout {
    pub arity: u32,
    #[serde(default)]
    pub fields: Vec<TupleFieldSlot>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub non_exhaustive: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub owner_hidden: bool,
}

impl TupleFieldLayout {
    pub fn is_complete(&self) -> bool {
        !self.non_exhaustive
            && !self.owner_hidden
            && self.fields.len() == self.arity as usize
            && self.fields.iter().enumerate().all(|(index, slot)| {
                slot.ordinal() == index as u32 && matches!(slot, TupleFieldSlot::Public { .. })
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TupleFieldSlot {
    Public {
        ordinal: u32,
        id: String,
        r#type: TypeRef,
    },
    Opaque {
        ordinal: u32,
        visibility: TupleFieldVisibility,
    },
}

/// Why this ordinal cannot be used as an externally visible field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TupleFieldVisibility {
    Private,
    Restricted,
    Hidden,
    Stripped,
}

impl TupleFieldSlot {
    pub fn ordinal(&self) -> u32 {
        match self {
            Self::Public { ordinal, .. } | Self::Opaque { ordinal, .. } => *ordinal,
        }
    }
}

/// Structural Rust generic-parameter evidence. Unknown does not certify a
/// type argument and therefore cannot discharge a dependent type claim.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GenericParameterKind {
    Type,
    Const,
    #[default]
    Unknown,
}

impl TypeFact {
    /// Return the enclosing binder names from either supported carrier.
    /// Validation rejects packs with both carriers populated.
    pub fn effective_enclosing_type_parameters(&self) -> &[String] {
        if !self.enclosing_type_parameters.is_empty() {
            &self.enclosing_type_parameters
        } else {
            self.jvm_inventory.as_ref().map_or(&[], |inventory| {
                inventory.enclosing_type_parameters.as_slice()
            })
        }
    }

    /// Omitted or incomplete producer evidence never guesses from spelling.
    pub fn type_parameter_kind(&self, index: usize) -> GenericParameterKind {
        self.type_parameter_kinds
            .get(index)
            .copied()
            .unwrap_or_default()
    }
}

/// Rustdoc const defaults are compiler-rendered scalar expressions, not parsed source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GenericParameterDefault {
    Type { r#type: TypeRef },
    Const { value: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssociatedTypeBinding {
    pub name: String,
    pub r#type: TypeRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImplementedTraitFact {
    /// Effective stability of this exact Rust implementation, certified by rustdoc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_stability: Option<RustStability>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_negative: bool,
    /// Impl-local binders, separate from the declaration owner's binders.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_parameters: Vec<String>,
    /// The exact impl target, including specializations such as Box<u8>.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_pattern: Option<RustSelfPattern>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bounds: Vec<GenericTraitBound>,
    pub trait_type: TypeRef,
    #[serde(default)]
    pub associated_types: Vec<AssociatedTypeBinding>,
}

/// Rust impl patterns, including blanket parameters and reference mutability.
/// Built-in shapes use a structured TypeRef constructor owner with no arguments.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RustSelfPattern {
    Parameter {
        name: String,
    },
    Reference {
        mutable: bool,
        inner: Box<RustSelfPattern>,
    },
    Constructor {
        owner: TypeRef,
        arguments: Vec<RustSelfPattern>,
    },
}

impl RustSelfPattern {
    /// Bind a structured impl target using the caller's authoritative owner lookup.
    /// True establishes applicability, false proves a mismatch, and None keeps
    /// unknown or conflicting substitutions unproven.
    pub fn bind_type_arguments(
        &self,
        actual: &TypeRef,
        bindings: &mut std::collections::HashMap<String, TypeRef>,
        mut same_owner: impl FnMut(&TypeRef, &TypeRef) -> Option<bool>,
    ) -> Option<bool> {
        let mut pending = vec![(actual, self)];
        let mut unproven = false;
        while let Some((actual, pattern)) = pending.pop() {
            match pattern {
                Self::Parameter { name } => {
                    if let Some(old) = bindings.get(name) {
                        if actual.contains_unknown()
                            || old.contains_unknown()
                            || actual.contains_erased_rust_type_equality()
                            || old.contains_erased_rust_type_equality()
                        {
                            if old != actual && same_owner(actual, old) == Some(false) {
                                return Some(false);
                            }
                            unproven = true;
                        } else if old != actual {
                            if same_owner(actual, old) == Some(false) {
                                return Some(false);
                            }
                            unproven = true;
                        }
                    } else {
                        bindings.insert(name.clone(), actual.clone());
                    }
                }
                Self::Constructor { owner, arguments } => {
                    match same_owner(actual, owner) {
                        Some(false) => return Some(false),
                        None => {
                            unproven = true;
                            continue;
                        }
                        Some(true) => {}
                    }
                    let actual_arguments = match actual {
                        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                            arguments.as_slice()
                        }
                        TypeRef::Slice { element } => std::slice::from_ref(element.as_ref()),
                        _ => {
                            unproven = true;
                            continue;
                        }
                    };
                    if actual_arguments.len() != arguments.len() {
                        return Some(false);
                    }
                    pending.extend(actual_arguments.iter().zip(arguments));
                }
                Self::Reference { .. } => unproven = true,
            }
        }
        (!unproven).then_some(true)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenericTraitBound {
    /// A parameter or an associated projection such as P::Target for Pin<P>.
    pub subject: TypeRef,
    pub bound: ImplementedTraitFact,
    pub maybe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenericTraitImplFact {
    /// Explicit binders; the implicit Self binder denotes self_pattern.
    pub type_parameters: Vec<String>,
    pub self_pattern: RustSelfPattern,
    pub bounds: Vec<GenericTraitBound>,
    pub implementation: ImplementedTraitFact,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RustSelfForm {
    Value,
    Shared,
    Mutable,
    Other { pattern: RustSelfPattern },
}

/// Prove absence using inventories from the same artifact source set. The caller
/// supplies language-specific self-pattern unification and bound evaluation:
/// Some(true) is applicable, Some(false) is impossible, None is unreviewed.
///
/// A complete concrete list alone cannot prove absence: a blanket rule can add
/// an implementation. A complete rule list alone cannot close concrete impls.
/// Both claims are required for inventory-based absence; an applicable explicit
/// negative implementation is independent evidence. Missing coverage, including
/// compiler-derived auto traits, must keep a competing method unknown.
///
/// Absence holds only within the source set. The orphan rule lets a downstream
/// crate implement a source-set trait with type parameters for a source-set
/// type when a local type appears among the trait's arguments (for example
/// `impl AsMut<Local> for Vec<u8>`), so callers must also consult the
/// workspace's own impls before treating a rival trait as inapplicable.
pub fn provably_does_not_implement(
    owner: &TypeFact,
    trait_: &TypeFact,
    mut concrete_applicability: impl FnMut(&ImplementedTraitFact) -> Option<bool>,
    mut rule_applicability: impl FnMut(&GenericTraitImplFact) -> Option<bool>,
) -> bool {
    let targets_trait = |fact: &ImplementedTraitFact| match &fact.trait_type {
        TypeRef::Declared { id, .. } => id == &trait_.id,
        TypeRef::Named { name, .. } => name == &trait_.name || trait_.aliases.contains(name),
        _ => false,
    };
    let mut positive_possible = false;
    for fact in owner
        .implemented_traits
        .iter()
        .filter(|fact| targets_trait(fact))
    {
        let applicable = concrete_applicability(fact);
        if fact.is_negative && applicable == Some(true) {
            return true;
        }
        positive_possible |= !fact.is_negative && applicable != Some(false);
    }
    for rule in &trait_.generic_trait_impls {
        if rule.implementation.trait_type == TypeRef::Unknown {
            positive_possible = true;
            continue;
        }
        let applicable = rule_applicability(rule);
        if rule.implementation.is_negative && applicable == Some(true) {
            return true;
        }
        positive_possible |= !rule.implementation.is_negative && applicable != Some(false);
    }
    owner.implemented_traits_complete
        && trait_.generic_trait_impls_complete
        && !owner
            .implemented_traits
            .iter()
            .any(|fact| fact.trait_type == TypeRef::Unknown)
        && !positive_possible
}

/// Whether an implementation outside the selected artifact evidence may apply.
/// Artifact evidence excludes it only after language coherence rules either
/// forbid workspace implementations or a workspace scan rules them out.
/// A missing scan result stays unknown; macro uncertainty is not absence.
/// Callers supply language rules without introducing a dependency on a parser
/// or workspace analyzer into the model layer.
pub fn additional_implementation_may_apply(
    artifact_excludes: impl FnOnce() -> bool,
    workspace_coherence_allows_impl: impl FnOnce() -> bool,
    workspace_impl_may_apply: impl FnOnce() -> Option<bool>,
) -> Option<bool> {
    if workspace_coherence_allows_impl() && workspace_impl_may_apply()? {
        return Some(true);
    }
    Some(!artifact_excludes())
}

/// Exact identity within the provider that declared a hidden JVM ancestor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JvmHierarchyOnly {
    /// JVM module, when the provider has a named module.
    pub module: Option<String>,
    /// Exact package name; empty denotes the unnamed package.
    pub package: String,
    /// Lexical enclosing declarations, outermost first.
    pub enclosing: Vec<String>,
    /// Provider-local declaration identity.
    pub declaration: String,
}

/// Structured JVM inventory coverage. Missing coverage is deliberately open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JvmOwnerInventory {
    /// Lexically enclosing type parameters, nearest scope first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enclosing_type_parameters: Vec<String>,
    pub callables_complete: bool,
    pub values_complete: bool,
    pub types_complete: bool,
    pub supertypes_complete: bool,
    pub supertypes: Vec<HierarchyFact>,
    pub nested_types: Vec<JvmNestedType>,
    /// Members outside the public API projection, in producer order.
    pub additional_members: Vec<MemberFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JvmNestedType {
    pub name: String,
    pub owner_fqn: String,
    pub visibility: Visibility,
    pub is_static: bool,
}

/// Reviewed value semantics for a declared type. Copy behavior and move
/// invalidation are independent because a type such as `std::string` can have
/// both a copy constructor and an invalidating move. Member references use
/// stable declaration ids, never names or rendered signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeValueSemantics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy: Option<TypeCopySemantics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_semantics: Option<TypeMoveSemantics>,
    /// What dropping a Rust value of this type executes (#9057). Absence
    /// makes no claim, so the value's scope exit stays unproven.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_glue: Option<TypeDropGlue>,
    /// Reviewed library destruction; never a synonym for inert glue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_effects: Option<TypeDropEffects>,
    /// Exact reviewed applicability for either destruction claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_review: Option<TypeDropReview>,
    /// Interior mutability of the guarded value's data through a shared
    /// borrow. Missing or older declarations make no claim. This property
    /// is independent of copyability, drop behavior and binding mutability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interior_mutability: Option<TypeInteriorMutability>,
    /// Storage exclusivity of an owned value of this type (#12805). Missing or
    /// older declarations make no claim and stay Unknown (never Exclusive).
    /// Distinguishes uniquely owned heap containers (`String`, `PathBuf`) from
    /// shared-ownership or aliased handles (`Rc`, `Arc`, `Cow`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_exclusivity: Option<TypeStorageExclusivity>,
}

/// Selected type evidence for exclusive owned storage in branch guards (#12805).
/// A producer may claim `Exclusive` only from an exhaustive transitive field
/// closure without shared/raw handles, or an individually reviewed declaration
/// with evidence. Omission means Unknown and fails closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeStorageExclusivity {
    Exclusive,
    Shared,
    /// Zero-based positions in the owning type's formal type-parameter list.
    /// The set must be nonempty and every selected argument must be known.
    DependsOnTypeArguments {
        which: std::collections::BTreeSet<u32>,
    },
}

/// Selected type evidence for shared-borrow guard stability. A producer may
/// claim absence only from an exhaustive transitive field closure without
/// UnsafeCell, or an individually reviewed declaration with evidence. An
/// incomplete closure omits the claim. Unknown is represented by omission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeInteriorMutability {
    Absent,
    Present,
    /// Zero-based positions in the owning type's formal type-parameter list.
    /// The set must be nonempty and every selected argument must be known.
    DependsOnTypeArguments {
        which: std::collections::BTreeSet<u32>,
    },
}

/// A complete library effect bound; payload and cross-crate fields compose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeDropEffects {
    pub kind: TypeDropEffectKind,
    pub payloads: Vec<TypeRef>,
    pub field_types: Vec<TypeRef>,
    pub internal_field_coverage: TypeDropFieldCoverage,
    pub allocator_assumption: TypeDropAllocatorAssumption,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeDropEffectKind {
    MemoryOrRefcountRelease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeDropFieldCoverage {
    ReviewedTransitive,
}

/// Environment assumption shared with existing standard owned-memory admission.
/// Applies only to consumers for which memory/refcount release is unobservable.
/// A proof relying on this assumption must retain it in its provenance.
/// A complete allocator census will tighten both paths together (#10969).
pub const GLOBAL_ALLOCATOR_RELEASE_ASSUMPTION: &str =
    "global-allocator deallocation performs only memory release and no Q-observable effect";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeDropAllocatorAssumption {
    None,
    // Relies on GLOBAL_ALLOCATOR_RELEASE_ASSUMPTION.
    GlobalMemoryReleaseOnly,
}

/// Review evidence is per crate, never a certificate for a dependency closure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeDropReview {
    pub scope: TypeDropReviewScope,
    pub review: TypeDropReviewProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeDropReviewProvenance {
    pub source: String,
    pub revision: String,
    pub source_digests: Vec<String>,
    /// Required for feature-superset close matching: review included negative cfgs.
    /// An absent attestation permits exact feature matches only.
    #[serde(default)]
    pub cfg_not_features_reviewed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeDropReviewScope {
    Cargo {
        package: String,
        version: String,
        source_sha256: String,
        enabled_features: Vec<String>,
        target: String,
        cfgs: Vec<String>,
    },
    RustStd {
        toolchain: String,
        source_revision: String,
        target: String,
        cfgs: Vec<String>,
    },
}

/// Selection evidence is provided only when package/features/configuration
/// are complete. Missing evidence is passed as None to the admission function.
pub enum DropReviewSelection<'a> {
    Exact {
        scope: &'a TypeDropReviewScope,
        cargo_requirement: Option<&'a str>,
    },
    CargoRequirement {
        package: &'a str,
        requirement: &'a str,
        enabled_features: &'a [String],
        target: &'a str,
        cfgs: &'a [String],
    },
}

/// The result names the chosen candidate; approximation evidence must accompany
/// every consuming discharge, including memo hits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropReviewAdmission {
    Exact {
        candidate: usize,
    },
    Approximate {
        candidate: usize,
        diagnostic: String,
    },
    Unknown,
}

/// One admission and ranking policy for all reviewed destruction facts.
/// Exact locked scope wins; then exact version with reviewed feature coverage;
/// then nearest caret-compatible version. Distance is lexicographic absolute
/// (major, minor, patch) delta; equal deltas prefer the lower SemVer. Without a
/// lock, the caret lower bound is the ranking anchor and is never called exact.
/// Scope admission alone does not establish payload or allocator effects.
pub fn drop_review_scope_admits(
    candidates: &[TypeDropReview],
    selected: Option<DropReviewSelection<'_>>,
) -> DropReviewAdmission {
    let Some(selected) = selected else {
        return DropReviewAdmission::Unknown;
    };
    let (exact, package, requirement, features, target, cfgs) = match selected {
        DropReviewSelection::Exact {
            scope,
            cargo_requirement,
        } => {
            let exact_candidate = candidates
                .iter()
                .enumerate()
                .filter(|(_, candidate)| &candidate.scope == scope)
                .min_by_key(|(_, candidate)| {
                    serde_json::to_string(candidate).expect("review is serializable")
                });
            if let Some((candidate, _)) = exact_candidate {
                return DropReviewAdmission::Exact { candidate };
            }
            let TypeDropReviewScope::Cargo {
                package,
                enabled_features,
                target,
                cfgs,
                ..
            } = scope
            else {
                return DropReviewAdmission::Unknown;
            };
            (
                Some(scope),
                package.as_str(),
                cargo_requirement,
                enabled_features.as_slice(),
                target.as_str(),
                cfgs.as_slice(),
            )
        }
        DropReviewSelection::CargoRequirement {
            package,
            requirement,
            enabled_features,
            target,
            cfgs,
        } => (
            None,
            package,
            Some(requirement),
            enabled_features,
            target,
            cfgs,
        ),
    };
    let range = requirement
        .and_then(|requirement| VersionReq::parse(requirement).ok())
        .filter(|range| {
            range.comparators.len() == 1 && range.comparators[0].op == semver::Op::Caret
        });
    let locked_version = match exact {
        Some(TypeDropReviewScope::Cargo { version, .. }) => Version::parse(version).ok(),
        _ => None,
    };
    let anchor = locked_version.clone().or_else(|| {
        range.as_ref().map(|range| {
            let comparator = &range.comparators[0];
            Version::new(
                comparator.major,
                comparator.minor.unwrap_or(0),
                comparator.patch.unwrap_or(0),
            )
        })
    });
    let Some(anchor) = anchor else {
        return DropReviewAdmission::Unknown;
    };
    let chosen = candidates
        .iter()
        .enumerate()
        .filter_map(|(index, reviewed)| {
            let TypeDropReviewScope::Cargo {
                package: reviewed_package,
                version,
                source_sha256,
                enabled_features: reviewed_features,
                target: reviewed_target,
                cfgs: reviewed_cfgs,
            } = &reviewed.scope
            else {
                return None;
            };
            let version = Version::parse(version).ok()?;
            if package != reviewed_package
                || target != reviewed_target
                || cfgs != reviewed_cfgs
                || (features != reviewed_features && !reviewed.review.cfg_not_features_reviewed)
                || !features
                    .iter()
                    .all(|feature| reviewed_features.contains(feature))
            {
                return None;
            }
            let same_version = locked_version.as_ref() == Some(&version);
            if same_version {
                if let Some(TypeDropReviewScope::Cargo {
                    source_sha256: selected_digest,
                    ..
                }) = exact
                    && selected_digest != source_sha256
                {
                    return None;
                }
            } else if !range.as_ref().is_some_and(|range| range.matches(&version)) {
                return None;
            }
            let rank = (
                u8::from(!same_version),
                anchor.major.abs_diff(version.major),
                anchor.minor.abs_diff(version.minor),
                anchor.patch.abs_diff(version.patch),
                version > anchor,
                version.clone(),
                serde_json::to_string(reviewed).expect("review is serializable"),
            );
            Some((
                rank,
                index,
                version,
                reviewed_features,
                reviewed.review.cfg_not_features_reviewed,
            ))
        })
        .min_by(|left, right| left.0.cmp(&right.0));
    let Some((_, candidate, reviewed_version, reviewed_features, cfg_not_reviewed)) = chosen else {
        return DropReviewAdmission::Unknown;
    };
    DropReviewAdmission::Approximate {
        candidate,
        diagnostic: format!(
            "drop_review_scope_approximate reviewed_version={reviewed_version} selected_version={} requirement={} reviewed_features={reviewed_features:?} selected_features={features:?} cfg_not_features_reviewed={cfg_not_reviewed}",
            locked_version
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "unresolved".into()),
            requirement.unwrap_or("unavailable")
        ),
    }
}

/// Reviewed Rust drop glue for one declared type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeDropGlue {
    /// The type has no `Drop` impl and none of its fields' drop glue runs user
    /// code. A generic application also drops the values of its type
    /// arguments, so it is inert only when every type argument is.
    Inert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeCopySemantics {
    Trivial,
    ViaMember { member: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeMoveSemantics {
    Invalidating,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeKind {
    Class,
    Annotation,
    Delegate,
    Interface,
    Trait,
    Struct,
    Union,
    Enum,
    Record,
    Module,
    TypeAlias,
}

impl TypeKind {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::Class => "class",
            Self::Annotation => "annotation",
            Self::Delegate => "delegate",
            Self::Interface => "interface",
            Self::Trait => "trait",
            Self::Struct => "struct",
            Self::Union => "union",
            Self::Enum => "enum",
            Self::Record => "record",
            Self::Module => "module",
            Self::TypeAlias => "type_alias",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HierarchyFact {
    pub hierarchy_kind: HierarchyKind,
    pub target: TypeRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_ordinal: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HierarchyKind {
    Extends,
    Implements,
    UsesTrait,
    MixinInclude,
    MixinPrepend,
    MixinExtend,
}

/// Evidence emitted only after a producer reads an exact Java final method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NonOverridableEvidence {
    JavaFinalMethod,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemberFact {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implemented_trait: Option<TypeRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_form: Option<RustSelfForm>,
    pub id: String,
    pub owner: String,
    pub name: String,
    pub member_kind: MemberKind,
    pub visibility: Visibility,
    #[serde(default)]
    pub is_static: bool,
    #[serde(default)]
    pub is_abstract: bool,
    #[serde(default)]
    pub is_virtual: bool,
    /// Explicit declaration evidence. An omitted/default virtuality flag is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_overridable: Option<NonOverridableEvidence>,
    /// Reviewed role of this exact member in implicit value operations.
    /// The member's own stable `id` is the operation identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implicit_operation: Option<ImplicitOperation>,
    /// Reviewed role of this exact member in a value operation the call site
    /// spells. The member's own stable `id` is the operation identity.
    ///
    /// Serialized only when reviewed, so adding the field leaves the
    /// canonical bytes and content digest of every member that does not carry
    /// a role unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_operation: Option<ExplicitValueOperation>,
    /// Whether importing this member can consume it without spelling its name.
    /// See [`AmbientUseRole`]; absence means the producer did not review the
    /// declaration, never that the declaration is ordinary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambient_use: Option<AmbientUseRole>,
    /// Declared class of an externally modeled module-level value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<TypeRef>,
    /// Class used for member dispatch when the declared value is a proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxied_type: Option<TypeRef>,
    /// The authored declarations contain every callable with this member's
    /// exact owner, name, receiver form, and declared arity.
    ///
    /// Generic substitutions, conversion implementations, and effects are not covered.
    ///
    /// This is narrower than pack or owner-surface completeness. It permits
    /// an exact external-call binding for this one structural family while a
    /// curated declaration pack remains globally partial. Same-family
    /// duplicates still conflict; a variadic signature retains its fixed
    /// prefix and repeated final parameter in that family identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub callable_family_complete: bool,
    /// The reviewed claim that `callable_family_complete` above holds on
    /// every target the declared toolchain builds for, so an approximate
    /// activation whose only uncertainty is the target may keep it. Authored
    /// packs only: generators cannot construct the value (see
    /// [`TargetIndependentClaim`]) and validation rejects it in generated or
    /// extraction packs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_independent: Option<TargetIndependentClaim>,
    /// The type arguments of the Rust inherent impl block that declares this
    /// member, one per type parameter of the owner and in the owner's order.
    /// `impl<R: Read> ZipArchive<R>` records `[type_parameter R]`;
    /// `impl Partial<u8>` records `[named u8]`. A parameter of the impl block
    /// is a `type_parameter`, whatever its bounds; every other argument is a
    /// specialization. Absence means the producer did not record the impl
    /// block, never that the impl applies to every instantiation.
    ///
    /// Selecting an inherent member of a generic owner also requires proving
    /// its [`Self::inherent_impl_bounds`]; when receiver arguments are unknown,
    /// every same-named inherent member must record pairwise distinct impl
    /// parameters here with no non-`maybe` bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherent_impl_self_arguments: Option<Vec<TypeRef>>,
    /// Generic trait bounds declared on the Rust inherent impl block that
    /// declares this member. `None` means not recorded (unknown); `Some([])`
    /// proves the impl block declares no generic trait bounds; `Some(bounds)`
    /// is the complete list of predicates on the impl header and its `where`
    /// clause, written over the impl parameters bound in
    /// [`Self::inherent_impl_self_arguments`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherent_impl_bounds: Option<Vec<GenericTraitBound>>,
    /// The complete set of runtime classes this callable can return. Each
    /// entry is a class identity, not a return annotation; absence leaves the
    /// runtime class open.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_return_classes: Vec<TypeRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver: Option<ReceiverFact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_receiver: Option<TypeRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_receiver_constraints: Vec<TypeRef>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<DeclarationGuard>,
    /// Effective regular Rust API stability, certified by the native rustdoc producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_stability: Option<RustStability>,
    pub locator: Locator,
}

/// A declaration-level role for an implicit value operation. Conversion
/// operators retain their structured target type; consumers must still bind
/// the member by its exact declaration id and signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ImplicitOperation {
    CopyConstructor,
    MoveConstructor,
    /// Construction creates a distinct object whose relevant logical value is
    /// preserved from one source argument. Consumers must still prove that the
    /// exact member accepts the source expression at the call site.
    ValuePreservingConstructor,
    CopyAssignment,
    MoveAssignment,
    ConversionOperator {
        target: TypeRef,
    },
}

/// A declaration-level role for a value operation the call site writes out.
///
/// [`ImplicitOperation`] describes an operation a language rule selects for an
/// expression nobody spelled. These roles are the opposite case: the source
/// names the member, so a consumer binds it through the receiver's or
/// argument's exact modeled type together with this member's own declaration
/// id, never through a rendered member name.
///
/// Each role states only what the operation does to the values involved. It
/// says nothing about the member's other behavior, and a member whose role
/// the producer did not review carries no role at all rather than a neutral
/// one.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExplicitValueOperation {
    /// The receiver's value becomes the first argument's value. The receiver
    /// object is written, not replaced, so its storage identity is unchanged
    /// and stays distinct from the argument's.
    ReceiverAssign,
    /// The first argument's value is added to what the receiver already holds.
    /// The receiver keeps its previous value as well, so this states added
    /// dependence rather than replacement.
    ReceiverExtend,
    /// The normal result reads the receiver's value out of the receiver's own
    /// storage. The result is a view of that storage rather than an
    /// independent object, so writing through it writes the receiver.
    ReceiverProjection,
    /// The normal result denotes the single argument's own object as an
    /// expiring value. No operation runs and no storage is created; the result
    /// exists so the surrounding context can select the operation it performs
    /// on an expiring operand.
    ArgumentExpiringCast,
}

impl ExplicitValueOperation {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReceiverAssign => "receiver_assign",
            Self::ReceiverExtend => "receiver_extend",
            Self::ReceiverProjection => "receiver_projection",
            Self::ArgumentExpiringCast => "argument_expiring_cast",
        }
    }

    /// Whether the role describes an operation invoked on a receiver.
    pub const fn has_receiver(self) -> bool {
        match self {
            Self::ReceiverAssign | Self::ReceiverExtend | Self::ReceiverProjection => true,
            Self::ArgumentExpiringCast => false,
        }
    }
}

/// The condition under which one activation declares a record.
///
/// A reference surface can spell a declaration inside a conditional block.
/// Typeshed guards `builtins.float.from_number` with
/// `if sys.version_info >= (3, 14):` and `os.startfile` with
/// `if sys.platform == "win32":`. Publishing the union of every branch with no
/// guard makes a published name mean only "some supported toolchain declares
/// this somewhere", which is a false positive for a presence claim (#1899).
///
/// Every recorded constraint is a *necessary* condition for the record to
/// exist. A producer that cannot interpret part of a condition records
/// [`Self::uninterpreted`] and drops that part rather than the declaration, so
/// the guard never claims more than the producer read. Activation may drop a
/// record only when [`Self::excludes`] proves the pinned activation cannot
/// declare it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclarationGuard {
    /// Lowest toolchain version that declares this record, inclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_toolchain_version: Option<GuardVersion>,
    /// Lowest toolchain version that no longer declares this record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_toolchain_version_exclusive: Option<GuardVersion>,
    /// Activation targets that declare this record. Empty places no
    /// requirement on the target.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_targets: Vec<String>,
    /// Activation targets that do not declare this record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_targets: Vec<String>,
    /// The producer read a condition it could not express here. The recorded
    /// constraints stay necessary, but they are not the whole condition, so a
    /// record this flag marks is never dropped for want of a constraint.
    #[serde(default)]
    pub uninterpreted: bool,
}

/// One toolchain-version bound a guard names, padded to three components.
///
/// A source condition can name fewer components than a toolchain version
/// carries, as `sys.version_info >= (3, 14)` does. Padding with zeros keeps
/// one comparable shape, and comparing only the three release components keeps
/// a pre-release toolchain on the same side of a bound as its release.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct GuardVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl GuardVersion {
    pub fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    pub fn of(version: &Version) -> Self {
        Self::new(version.major, version.minor, version.patch)
    }
}

impl DeclarationGuard {
    /// A guard that records only "this producer read a condition it could not
    /// express". It never excludes an activation.
    pub fn uninterpreted() -> Self {
        Self {
            uninterpreted: true,
            ..Self::default()
        }
    }

    /// How many constraints this guard records, ignoring
    /// [`Self::uninterpreted`].
    fn constraint_count(&self) -> usize {
        usize::from(self.min_toolchain_version.is_some())
            + usize::from(self.max_toolchain_version_exclusive.is_some())
            + usize::from(!self.required_targets.is_empty())
            + usize::from(!self.excluded_targets.is_empty())
    }

    /// The guard of a declaration that holds only when both guards hold, as a
    /// declaration nested in two conditional blocks does.
    pub fn and(&self, other: &Self) -> Self {
        let required_targets = if self.required_targets.is_empty() {
            other.required_targets.clone()
        } else if other.required_targets.is_empty() {
            self.required_targets.clone()
        } else {
            self.required_targets
                .iter()
                .filter(|target| other.required_targets.contains(target))
                .cloned()
                .collect::<Vec<_>>()
        };
        // Two disjoint requirements describe a declaration no target
        // declares, which an empty `required_targets` would read as "every
        // target". Record the honest weaker statement instead: something here
        // is not expressible, so nothing here excludes an activation.
        let contradictory = required_targets.is_empty()
            && !self.required_targets.is_empty()
            && !other.required_targets.is_empty();
        let mut excluded_targets = self.excluded_targets.clone();
        excluded_targets.extend(other.excluded_targets.iter().cloned());
        excluded_targets.sort_unstable();
        excluded_targets.dedup();
        Self {
            min_toolchain_version: self.min_toolchain_version.max(other.min_toolchain_version),
            max_toolchain_version_exclusive: match (
                self.max_toolchain_version_exclusive,
                other.max_toolchain_version_exclusive,
            ) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (bound, None) | (None, bound) => bound,
            },
            required_targets,
            excluded_targets,
            uninterpreted: self.uninterpreted || other.uninterpreted || contradictory,
        }
    }

    /// The guard of the branch this guard's condition does not take, when that
    /// branch is expressible.
    ///
    /// Only one recorded constraint negates to one constraint: the complement
    /// of a half-line is a half-line, and the complement of a target set is
    /// its exclusion. A conjunction negates to a disjunction, which this shape
    /// cannot hold, so the caller records [`Self::uninterpreted`] instead.
    pub fn negated(&self) -> Option<Self> {
        if self.uninterpreted || self.constraint_count() != 1 {
            return None;
        }
        if let Some(min) = self.min_toolchain_version {
            return Some(Self {
                max_toolchain_version_exclusive: Some(min),
                ..Self::default()
            });
        }
        if let Some(max) = self.max_toolchain_version_exclusive {
            return Some(Self {
                min_toolchain_version: Some(max),
                ..Self::default()
            });
        }
        if !self.required_targets.is_empty() {
            return Some(Self {
                excluded_targets: self.required_targets.clone(),
                ..Self::default()
            });
        }
        Some(Self {
            required_targets: self.excluded_targets.clone(),
            ..Self::default()
        })
    }

    /// The guard of a declaration that two branches both declare.
    ///
    /// A constraint survives only when both branches state it, so an
    /// unguarded branch makes the declaration unguarded and two different
    /// guards leave nothing necessary behind.
    pub fn union(left: Option<Self>, right: Option<Self>) -> Option<Self> {
        match (left, right) {
            (Some(left), Some(right)) if left == right => Some(left),
            (Some(_), Some(_)) => Some(Self::uninterpreted()),
            _ => None,
        }
    }

    /// Whether this guard proves that an activation pinned to
    /// `toolchain_version` and `target` does not declare the record.
    ///
    /// An unknown coordinate proves nothing, so a missing version or target
    /// never excludes. [`Self::uninterpreted`] does not disable the recorded
    /// constraints: each one stays a necessary condition for the record to
    /// exist, whatever the part the producer could not read says.
    pub fn excludes(&self, toolchain_version: Option<&Version>, target: Option<&str>) -> bool {
        if let Some(version) = toolchain_version {
            let pinned = GuardVersion::of(version);
            if self.min_toolchain_version.is_some_and(|min| pinned < min) {
                return true;
            }
            if self
                .max_toolchain_version_exclusive
                .is_some_and(|max| pinned >= max)
            {
                return true;
            }
        }
        if let Some(target) = target {
            if !self.required_targets.is_empty()
                && !self.required_targets.iter().any(|name| name == target)
            {
                return true;
            }
            if self.excluded_targets.iter().any(|name| name == target) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MemberKind {
    Constructor,
    Method,
    Function,
    Field,
    Property,
    Constant,
    Static,
    Macro,
    Event,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Public,
    Protected,
    Internal,
    ProtectedInternal,
    Package,
    Private,
}

impl Visibility {
    #[doc(hidden)]
    pub const fn is_externally_visible(self) -> bool {
        matches!(
            self,
            Self::Public | Self::Protected | Self::ProtectedInternal
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StructuredTypeExpression {
    pub display: String,
    #[serde(default)]
    pub referenced_types: Vec<TypeRef>,
}

/// Bounds for one declaration parameter; None means that parameter is unknown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclarationTypeParameterBounds {
    pub parameter: String,
    pub bounds: Option<Vec<GenericTraitBound>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeParameterConstraint {
    pub parameter: String,
    pub constraint: StructuredTypeExpression,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmbeddedTypeFact {
    pub target: TypeRef,
    #[serde(default)]
    pub pointer: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReceiverFact {
    #[serde(default)]
    pub pointer: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    /// None means not recorded (UNKNOWN). Some(list) is complete for predicates
    /// declared on this signature. An own parameter with no entry is unbounded:
    /// implicit Object in Java, default Sized in Rust unless maybe is true.
    /// Enclosing class or impl parameters remain on their owner; a Rust where
    /// clause may still bound an enclosing parameter or projection via subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<Vec<GenericTraitBound>>,
    #[serde(default)]
    pub type_parameters: Vec<String>,
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    /// None means the callable declares no results. A producer that cannot
    /// decode a declared result writes TypeRef::Unknown; it never omits
    /// `returns`. Several producers do not conform yet (#7570).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<TypeRef>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct Parameter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub r#type: TypeRef,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub variadic: bool,
    #[serde(default, skip_serializing_if = "ParameterPassingMode::is_default")]
    #[schemars(extend("default" = "positional_or_named"))]
    pub passing_mode: ParameterPassingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<ParameterRole>,
}

impl Parameter {
    /// Return the structured rest domain represented by this parameter.
    ///
    /// A positional-or-named variadic parameter accepts its declared name,
    /// but it is not an arbitrary keyword collector. That distinction is
    /// represented by the formal layout's positional rest kind; only a
    /// named-only variadic parameter is a keyword rest.
    #[doc(hidden)]
    pub const fn variadic_kind(&self) -> Option<FormalVariadicKind> {
        if !self.variadic {
            return None;
        }
        Some(match self.passing_mode {
            ParameterPassingMode::NamedOnly => FormalVariadicKind::Keyword,
            ParameterPassingMode::PositionalOnly | ParameterPassingMode::PositionalOrNamed => {
                FormalVariadicKind::Positional
            }
        })
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ParameterRole {
    Request,
}

/// Which source-level argument forms may bind one formal parameter.
///
/// Most languages permit both positional and named application. Python stubs
/// additionally use `/` and `*` to declare positional-only and named-only
/// regions; preserving that distinction prevents an exact model binding from
/// accepting a call the declared API itself rejects.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ParameterPassingMode {
    PositionalOnly,
    #[default]
    PositionalOrNamed,
    NamedOnly,
}

impl ParameterPassingMode {
    pub const fn accepts_positional(self) -> bool {
        self.argument_domain().accepts_positional()
    }

    pub const fn accepts_named(self) -> bool {
        matches!(self, Self::PositionalOrNamed | Self::NamedOnly)
    }

    const fn argument_domain(self) -> &'static ArgumentDomain {
        match self {
            Self::PositionalOnly => &ArgumentDomain::Positional,
            Self::PositionalOrNamed => &ArgumentDomain::PositionalOrKeyword,
            Self::NamedOnly => &ArgumentDomain::Keyword,
        }
    }

    fn is_default(value: &Self) -> bool {
        *value == Self::default()
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeRef {
    /// Rust associated-type projection, retained without claiming a solved type.
    Projection {
        owner: Box<TypeRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trait_type: Option<Box<TypeRef>>,
        name: String,
        #[serde(default)]
        arguments: Vec<TypeRef>,
    },
    /// The type is not known. This is neither a concrete type nor a claim that
    /// every type is allowed. Callable ports remain present independently.
    Unknown,
    Named {
        name: String,
        #[serde(default)]
        arguments: Vec<TypeRef>,
        #[serde(default)]
        nullable: bool,
    },
    Declared {
        id: String,
        #[serde(default)]
        arguments: Vec<TypeRef>,
        #[serde(default)]
        nullable: bool,
    },
    TypeParameter {
        name: String,
    },
    Array {
        element: Box<TypeRef>,
    },
    ByRef {
        element: Box<TypeRef>,
        /// The reference category, when the source language distinguishes
        /// lvalue and rvalue references. Existing producers omit this field
        /// and therefore retain the historical lvalue-reference meaning.
        #[serde(default, skip_serializing_if = "TypeRefReferenceKind::is_lvalue")]
        #[schemars(extend("default" = "lvalue"))]
        reference_kind: TypeRefReferenceKind,
    },
    Pointer {
        element: Box<TypeRef>,
    },
    Slice {
        element: Box<TypeRef>,
    },
    FixedArray {
        element: Box<TypeRef>,
        length: String,
    },
    Map {
        key: Box<TypeRef>,
        value: Box<TypeRef>,
    },
    Channel {
        element: Box<TypeRef>,
        direction: ChannelDirection,
    },
    Wildcard {
        variance: WildcardVariance,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bound: Option<Box<TypeRef>>,
    },
    Tuple {
        elements: Vec<TypeRef>,
    },
    Function {
        parameters: Vec<Parameter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Box<TypeRef>>,
    },
}

impl TypeRef {
    /// Substitute type variables simultaneously. An unbound variable leaves
    /// the result unknown to the caller.
    pub fn substitute(
        &self,
        bindings: &std::collections::HashMap<String, TypeRef>,
        depth: u8,
    ) -> Option<TypeRef> {
        if depth == 0 {
            return None;
        }
        Some(match self {
            Self::TypeParameter { name } => bindings.get(name)?.clone(),
            Self::Named {
                name,
                arguments,
                nullable,
            } => Self::Named {
                name: name.clone(),
                arguments: arguments
                    .iter()
                    .map(|argument| argument.substitute(bindings, depth - 1))
                    .collect::<Option<_>>()?,
                nullable: *nullable,
            },
            Self::Declared {
                id,
                arguments,
                nullable,
            } => Self::Declared {
                id: id.clone(),
                arguments: arguments
                    .iter()
                    .map(|argument| argument.substitute(bindings, depth - 1))
                    .collect::<Option<_>>()?,
                nullable: *nullable,
            },
            Self::Slice { element } => Self::Slice {
                element: Box::new(element.substitute(bindings, depth - 1)?),
            },
            Self::ByRef {
                element,
                reference_kind,
            } => Self::ByRef {
                element: Box::new(element.substitute(bindings, depth - 1)?),
                reference_kind: *reference_kind,
            },
            Self::Pointer { element } => Self::Pointer {
                element: Box::new(element.substitute(bindings, depth - 1)?),
            },
            Self::FixedArray { element, length } => Self::FixedArray {
                element: Box::new(element.substitute(bindings, depth - 1)?),
                length: length.clone(),
            },
            Self::Tuple { elements } => Self::Tuple {
                elements: elements
                    .iter()
                    .map(|element| element.substitute(bindings, depth - 1))
                    .collect::<Option<_>>()?,
            },
            Self::Array { element } => Self::Array {
                element: Box::new(element.substitute(bindings, depth - 1)?),
            },
            Self::Wildcard { variance, bound } => Self::Wildcard {
                variance: *variance,
                bound: match bound {
                    Some(bound) => Some(Box::new(bound.substitute(bindings, depth - 1)?)),
                    None => None,
                },
            },
            Self::Unknown => Self::Unknown,
            _ => return None,
        })
    }

    #[doc(hidden)]
    pub fn named(name: impl Into<String>) -> Self {
        Self::Named {
            name: name.into(),
            arguments: Vec::new(),
            nullable: false,
        }
    }

    #[doc(hidden)]
    pub fn is_type_parameter(&self, expected: &str) -> bool {
        matches!(self, Self::TypeParameter { name } if name == expected)
    }

    /// Whether any part of this type lacks type knowledge. Representational
    /// equality remains useful for transport; it cannot prove type equality
    /// when this returns true.
    /// Wildcard(Any, None) means any type, which is known; Unknown means the type
    /// could not be determined. A nested wildcard argument is a legitimate
    /// hierarchy target; a bare root wildcard says nothing about the target.
    pub fn contains_unknown(&self) -> bool {
        let mut pending = vec![self];
        while let Some(reference) = pending.pop() {
            match reference {
                Self::Unknown | Self::Projection { .. } => return true,
                Self::Named { arguments, .. } | Self::Declared { arguments, .. } => {
                    pending.extend(arguments);
                }
                Self::TypeParameter { .. } => {}
                Self::Array { element }
                | Self::ByRef { element, .. }
                | Self::Pointer { element }
                | Self::Slice { element }
                | Self::FixedArray { element, .. }
                | Self::Channel { element, .. } => pending.push(element),
                Self::Map { key, value } => {
                    pending.push(key);
                    pending.push(value);
                }
                Self::Wildcard { bound, .. } => pending.extend(bound.as_deref()),
                Self::Tuple { elements } => pending.extend(elements),
                Self::Function { parameters, result } => {
                    pending.extend(parameters.iter().map(|parameter| &parameter.r#type));
                    pending.extend(result.as_deref());
                }
            }
        }
        false
    }

    /// Whether structural `PartialEq` on this `TypeRef` can agree across
    /// distinct Rust types (such as `&T` vs `&mut T` or `*const T` vs `*mut T`).
    pub fn contains_erased_rust_type_equality(&self) -> bool {
        let mut pending = vec![self];
        while let Some(reference) = pending.pop() {
            match reference {
                Self::ByRef { .. }
                | Self::Pointer { .. }
                | Self::Projection { .. }
                | Self::Wildcard { .. }
                | Self::Function { .. }
                | Self::Array { .. } => return true,
                Self::FixedArray { element, length } => {
                    if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
                        return true;
                    }
                    pending.push(element);
                }
                Self::Tuple { elements } => pending.extend(elements),
                Self::Slice { element } | Self::Channel { element, .. } => pending.push(element),
                Self::Named { arguments, .. } | Self::Declared { arguments, .. } => {
                    pending.extend(arguments);
                }
                Self::Map { key, value } => {
                    pending.push(key);
                    pending.push(value);
                }
                Self::Unknown | Self::TypeParameter { .. } => {}
            }
        }
        false
    }
}

impl Signature {
    /// Type-dependent matching requires knowledge of every retained port type.
    /// This does not affect exact callable identity or formal binding shape.
    pub fn contains_unknown_types(&self) -> bool {
        self.parameters
            .iter()
            .any(|parameter| parameter.r#type.contains_unknown())
            || self.returns.as_ref().is_some_and(TypeRef::contains_unknown)
    }
}

/// The source-level category of a by-reference type.
///
/// This is separate from the tagged [`TypeRef`] variant because the outer
/// `kind` field already identifies the type constructor. Keeping the category
/// here lets C++ copy and move overloads retain distinct parameter identities,
/// while producers that do not distinguish categories continue to use the
/// default lvalue form.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TypeRefReferenceKind {
    #[default]
    Lvalue,
    Rvalue,
}

impl TypeRefReferenceKind {
    fn is_lvalue(&self) -> bool {
        matches!(self, Self::Lvalue)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ChannelDirection {
    Bidirectional,
    Receive,
    Send,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WildcardVariance {
    Any,
    Extends,
    Super,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Locator {
    Source {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbol: Option<String>,
    },
    Artifact {
        path: String,
        symbol: String,
    },
    /// The path and local symbol locate the imported declaration. Only the
    /// structured identity carries its portable artifact and ownership key.
    Interchange {
        path: String,
        symbol: String,
        identity: Box<crate::analyzer::semantic_model::csmi::CsmiPortableSymbolIdentity>,
        /// Validated Python profile constraints and noncore facts for the
        /// exact imported artifact. Exactly one declaration owns this carrier;
        /// its digest binds the complete native pack from the interchange.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<serde_json::Value>")]
        profile_evidence: Option<Box<PortableProfileEvidence>>,
        /// Core callable-shape coverage is independent of native callable
        /// family closure, which also claims all fixed-arity alternatives.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<serde_json::Value>")]
        callable_shape_evidence: Option<Box<PortableCallableShapeEvidence>>,
    },
}

impl Locator {
    #[doc(hidden)]
    pub fn artifact(path: impl Into<String>, symbol: impl Into<String>) -> Self {
        Self::Artifact {
            path: path.into(),
            symbol: symbol.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableCallableShapeEvidence {
    pub native_sha256: String,
    pub statement: crate::analyzer::semantic_model::csmi::CsmiCompletenessStatement,
    pub provenance_records: Vec<crate::analyzer::semantic_model::csmi::CsmiProvenanceRecord>,
    pub default_provenance: Option<String>,
    pub evidence_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableProfileEvidence {
    pub native_sha256: String,
    pub vocabulary_uses: Vec<crate::analyzer::semantic_model::csmi::CsmiVocabularyUse>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compatibility_constraints:
        Vec<crate::analyzer::semantic_model::csmi::CsmiCompatibilityConstraint>,
    pub extension_facts: Vec<crate::analyzer::semantic_model::csmi::CsmiExtensionFact>,
    pub completeness_statements:
        Vec<crate::analyzer::semantic_model::csmi::CsmiCompletenessStatement>,
    pub provenance_records: Vec<crate::analyzer::semantic_model::csmi::CsmiProvenanceRecord>,
    pub default_provenance: Option<String>,
}

/// Effective regular API stability; const stability is a separate contract.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RustStability {
    Stable {
        since: GuardVersion,
    },
    /// One sufficient set of feature gates, sorted and deduplicated.
    Unstable {
        #[serde(deserialize_with = "deserialize_stability_features")]
        features: Vec<String>,
    },
    Uncertified,
}

impl RustStability {
    /// Construct a canonical, non-empty sufficient feature set.
    pub fn unstable(features: Vec<String>) -> Self {
        assert!(!features.is_empty());
        assert!(features.windows(2).all(|pair| pair[0] < pair[1]));
        Self::Unstable { features }
    }
}

fn deserialize_stability_features<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let features = Vec::<String>::deserialize(deserializer)?;
    if features.is_empty() || !features.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(serde::de::Error::custom(
            "stability features must be non-empty, sorted and unique",
        ));
    }
    Ok(features)
}

/// First schema carrying native rustdoc effective stability certificates.
pub const RUST_STABILITY_MIN_SCHEMA_VERSION: u32 = 40;

pub use target_independent_claim::TargetIndependentClaim;

mod target_independent_claim {
    use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::borrow::Cow;

    /// The wire value `true` of `MemberFact::target_independent`.
    ///
    /// The type has no constructor outside this module: generators in other
    /// crates, and every in-crate producer, can only write `None`. The only
    /// way to obtain a value is to read it from authored pack bytes, where
    /// validation additionally refuses it in generated and extraction packs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TargetIndependentClaim(());

    impl Serialize for TargetIndependentClaim {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bool(true)
        }
    }

    impl<'de> Deserialize<'de> for TargetIndependentClaim {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            if bool::deserialize(deserializer)? {
                Ok(Self(()))
            } else {
                Err(serde::de::Error::custom(
                    "target_independent is a claim: omit it instead of writing false",
                ))
            }
        }
    }

    impl JsonSchema for TargetIndependentClaim {
        fn schema_name() -> Cow<'static, str> {
            Cow::Borrowed("TargetIndependentClaim")
        }

        fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
            json_schema!({ "type": "boolean", "const": true })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeApplicability {
    #[serde(rename = "runtimeFamily")]
    pub runtime_family: String,
    /// The exact runtime distribution the contract was reviewed against, when
    /// the contract is a property of one build. A contract guaranteed by the
    /// language's own standard-library specification names none, and its
    /// activation selector then carries no artifact evidence either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "runtimeArtifact")]
    pub runtime_artifact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "runtimeArtifactDigest")]
    pub runtime_artifact_digest: Option<String>,
    /// Scope restrictions the engine cannot observe in a workspace. A reviewed
    /// contract that applies on every platform, architecture, or module mode
    /// states none rather than picking one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    pub realm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "moduleMode")]
    pub module_mode: Option<String>,
    #[serde(rename = "initializationBoundary")]
    pub initialization_boundary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(rename = "hostAssumptions")]
    pub host_assumptions: Vec<String>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Partial,
    Fenced,
    Complete,
}

impl Completeness {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Partial => "partial",
            Self::Fenced => "fenced",
            Self::Complete => "complete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredProcedureSummary {
    pub id: String,
    pub target: AuthoredProcedureTarget,
    pub completeness: Completeness,
    /// Reviewed claim that this procedure and its transitive behavior do not
    /// write, publish, or escape ordinary program storage, or invoke an
    /// unaccounted callback. Synchronization bookkeeping named by
    /// `concurrency_effects` is outside this claim.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub ordinary_heap_unchanged: bool,
    /// The author's explicit claim that every implementation of this member
    /// outside the workspace conforms to this summary (#2371).
    ///
    /// This is a statement about the member's *implementations*, not about this
    /// summary's own coverage of its target, so it is deliberately not inherited
    /// from `completeness: complete`. Only a summary carrying it can discharge a
    /// call's residual dynamic-dispatch arm, and only after the workspace
    /// implementors of the same declaring member have been enumerated.
    ///
    /// Serialized only when claimed, so adding the field leaves the content
    /// digest of every summary that does not claim it unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub covers_overrides: bool,
    /// The author's explicit claim that this procedure has no normal
    /// continuation. Omission or `false` makes no claim; only `true` may remove
    /// normal control after exact runtime agreement.
    ///
    /// Serialized only when claimed, so adding the field leaves the content
    /// digest of every existing summary unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub normal_continuation_absent: bool,
    /// Number of normal result ports the target returns. It is required when
    /// `result_contracts`, `result_use_obligations`, or
    /// `conditional_result_refinements` is non-empty so
    /// the compiler can reject invalid ordinals without materializing a source
    /// declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normal_result_count: Option<u32>,
    #[serde(default)]
    pub locations: Vec<AuthoredSummaryLocation>,
    pub transfers: Vec<AuthoredSummaryTransfer>,
    /// Coverage of one source universe into one whole normal-result port.
    /// This never closes effects, exceptions, heap state, or the whole callable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transfer_partitions: Vec<NormalResultTransferPartition>,
    #[serde(default)]
    pub effects: Vec<AuthoredSummaryEffect>,
    /// Reviewed concurrency semantics for this exact callable. These effects
    /// name receiver or parameter ports and are projected at an applicable
    /// call site; they do not add value-flow edges to `effects`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concurrency_effects: Vec<AuthoredConcurrencyEffect>,
    /// Effects performed when a callable returned in this result ordinal is
    /// invoked. The callable is bound only from this exact normal result, and
    /// its effects name ports of this producer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub returned_callables: Vec<AuthoredReturnedCallable>,
    /// Reviewed claim that this procedure neither synchronizes with
    /// caller-visible memory nor retains caller-visible memory for concurrent
    /// work. This is independent of `ordinary_heap_unchanged`: it says nothing
    /// about ordinary synchronous reads or writes by the procedure.
    ///
    /// Only a complete summary with no `concurrency_effects` may make this
    /// claim. Omission or `false` leaves the call boundary unknown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub no_concurrency_effects: bool,
    /// Namespaced effect identifiers the reviewed pack attributes to this exact
    /// procedure identity (#2437), for example `acme.network_io`.
    ///
    /// These are declarations *about* the procedure, not dataflow ports: unlike
    /// `effects`, they carry no input, output, or callee and are never lowered
    /// into the summary's transfer graph. They exist so a policy can ask "does
    /// this call perform this effect?" without new analyzer code.
    ///
    /// Serialized only when non-empty, so adding the field leaves the content
    /// digest of every summary that does not declare an effect unchanged --
    /// the same discipline `covers_overrides` uses above.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_effects: Vec<AuthoredDeclaredEffect>,
    /// Reviewed receiver effects and exhaustive lifecycle claims (#9431).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_effects: Vec<AuthoredSubjectEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycle_coverage: Vec<AuthoredLifecycleCoverage>,
    /// Reviewed predicates required of this exact procedure invocation's
    /// inputs. Omission means operation preconditions were not reviewed; a
    /// present empty list means the procedure was reviewed and requires none.
    ///
    /// Serialized only when reviewed so adding this field leaves every
    /// existing authored summary's canonical bytes and content digest
    /// unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preconditions: Option<Vec<AuthoredOperationPrecondition>>,
    /// Reviewed conditions under which one normal result is valid to consume.
    /// A contract may name a separate condition result, as in a Go
    /// `(resource, error)` API, or state a validity predicate directly on the
    /// protected result. The relation is explicit because return shape alone
    /// does not establish either contract.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_contracts: Vec<AuthoredResultContract>,
    /// Reviewed requirement to use or inspect a normal result. This is
    /// independent of the conditions under which a result is valid to consume.
    /// Omission makes no claim about a discarded result.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_use_obligations: Vec<AuthoredResultUseObligation>,
    /// Reviewed effects that one boolean normal-result outcome has on a
    /// predicate over a parameter. A negative proof effect says only that the
    /// outcome does not prove the named predicate; it does not establish the
    /// opposite runtime value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_result_refinements: Vec<AuthoredConditionalResultRefinement>,
    /// Outcome-sensitive writes through one pointer-like parameter. The
    /// target is deliberately one-step: deeper access paths require explicit
    /// location machinery rather than an encoded path string.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_indirect_writes: Vec<AuthoredConditionalIndirectWrite>,
    /// Reviewed predicates established for parameters whenever this procedure
    /// returns normally. These are path postconditions, not unconditional
    /// claims about the argument at call entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normal_return_refinements: Vec<AuthoredNormalReturnRefinement>,
    /// Reviewed class assertions established for a subject parameter whenever
    /// this procedure returns normally. The class parameter is the argument
    /// whose runtime class the subject is asserted to have.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normal_return_type_refinements: Vec<AuthoredNormalReturnTypeRefinement>,
    /// Reviewed identity of a class decorator or decorator factory.  This is
    /// intentionally optional: omission does not assert anything about the
    /// decorator's behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_decorator_identity: Option<AuthoredClassDecoratorIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NormalResultTransferPartition {
    pub source: TransferPartitionSource,
    pub normal_result: u32,
    pub status: TransferPartitionStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<TransferPartitionLimitation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransferPartitionSource {
    AllInputs,
    InputReceiver,
    InputParameter { ordinal: u32 },
    InputCapture { symbol: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransferPartitionStatus {
    Unknown,
    Partial,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TransferPartitionLimitation {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredConditionalResultRefinement {
    #[schemars(range(max = 65535))]
    pub result_ordinal: u32,
    pub outcome: bool,
    #[schemars(range(max = 65535))]
    pub parameter_ordinal: u32,
    pub predicate: AuthoredResultPredicate,
    pub proof_effect: AuthoredPredicateProofEffect,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredConditionalIndirectWrite {
    #[schemars(range(max = 65535))]
    pub result_ordinal: u32,
    pub outcome: bool,
    #[schemars(range(max = 65535))]
    pub parameter_ordinal: u32,
    pub target: AuthoredIndirectWriteTarget,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredIndirectWriteTarget {
    Pointee,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredPredicateProofEffect {
    Establishes,
    DoesNotEstablish,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredNormalReturnRefinement {
    #[schemars(range(max = 65535))]
    pub parameter_ordinal: u32,
    pub predicate: AuthoredResultPredicate,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredNormalReturnTypeRefinement {
    #[schemars(range(max = 65535))]
    pub parameter_ordinal: u32,
    #[schemars(range(max = 65535))]
    pub class_parameter_ordinal: u32,
    /// Exact receiver members that must remain bound to the modeled owner for
    /// this refinement's normal-return claim to hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_receiver_members: Vec<String>,
}

/// A reviewed claim that one exact decorator preserves the class identity
/// needed by class-set analysis. `direct` describes a decorator applied to
/// the implicit class argument. A present `factory_keywords` list describes
/// a factory call with only the named literal-boolean keyword arguments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredClassDecoratorIdentity {
    pub direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factory_keywords: Option<Vec<AuthoredClassDecoratorKeyword>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredClassDecoratorKeyword {
    pub name: String,
    pub allowed_values: Vec<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredResultContract {
    #[schemars(range(max = 65535))]
    pub result_ordinal: u32,
    /// A separate result whose reviewed predicate establishes that the
    /// protected result is valid. Omit this together with `predicate` when
    /// validity is expressed directly by `result_success_predicate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(max = 65535))]
    pub condition_result_ordinal: Option<u32>,
    /// The predicate required of `condition_result_ordinal`. This field and
    /// the condition ordinal must be present or absent together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicate: Option<AuthoredResultPredicate>,
    /// The reviewed predicate that makes the protected result valid. For a
    /// paired contract, this is an optional correlation that independently
    /// proves the separate condition predicate. For a direct contract, this
    /// is the validity predicate and is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_success_predicate: Option<AuthoredResultPredicate>,
    /// Reviewed member behavior carried by this exact result port. This lets a
    /// pack describe a resource returned by a multi-result API without
    /// attributing the same protocol to the other result ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_contracts: Vec<AuthoredResultMemberContract>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ResultUseObligationKind {
    /// A returned pure transformation value has no effect when discarded.
    PureTransformationValue,
    /// A returned status communicates a fallible outcome that needs inspection.
    FallibleStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredResultUseObligation {
    #[schemars(range(max = 65535))]
    pub result_ordinal: u32,
    pub kind: ResultUseObligationKind,
    /// The reviewed value that reports failure. Required for a fallible
    /// status and absent for a pure transformation result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_predicate: Option<AuthoredResultPredicate>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredResultMemberContract {
    pub member: String,
    #[schemars(range(max = 65535))]
    pub parameter_count: u32,
    pub completeness: Completeness,
    /// Reviewed predicates required of this exact member operation's inputs.
    /// Omission means operation preconditions were not reviewed; a present
    /// empty list means the operation was reviewed and requires none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preconditions: Option<Vec<AuthoredOperationPrecondition>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_effects: Vec<AuthoredDeclaredEffect>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredOperationPrecondition {
    pub input: AuthoredSummaryInput,
    pub predicate: AuthoredResultPredicate,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredResultPredicate {
    Null,
    NonNull,
    True,
    False,
    Eof,
    #[serde(rename = "nonzero")]
    NonZero,
    MinusOne,
}

/// One namespaced effect a reviewed pack attributes to a procedure (#2437).
///
/// `id` is a namespaced identifier (`vendor.effect`); the namespace separator is
/// required so two vendors can ship packs without colliding on bare words like
/// `write`.
/// One reviewed effect of a procedure on its receiver at one exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredSubjectEffect {
    pub id: String,
    pub effect: String,
    pub subject: AuthoredCoverageSubject,
    pub exit: AuthoredSummaryExitKind,
    pub condition: AuthoredCoverageCondition,
    pub timing: DeclaredEffectTiming,
    pub certainty: DeclaredEffectCertainty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredCoverageSubject {
    Receiver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredCoverageCondition {
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredEventSet {
    pub name: String,
    pub version: u32,
    pub effects: Vec<String>,
}

/// Exhaustive reviewed receiver effects from this event set at this exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredLifecycleCoverage {
    pub id: String,
    pub event_set: AuthoredEventSet,
    pub subject: AuthoredCoverageSubject,
    pub exit: AuthoredSummaryExitKind,
    pub witnesses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredDeclaredEffect {
    pub id: String,
    pub timing: DeclaredEffectTiming,
    pub certainty: DeclaredEffectCertainty,
}

/// When the declared effect happens relative to the call that triggers it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DeclaredEffectTiming {
    /// The effect happens before the call returns.
    Immediate,
    /// The call schedules the effect; it happens after the call returns.
    Deferred,
    /// The pack asserts the effect without claiming when it happens.
    Unknown,
}

/// How firmly the reviewed pack claims the effect occurs.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DeclaredEffectCertainty {
    /// Every execution of the procedure performs the effect.
    Definite,
    /// Some execution of the procedure may perform the effect.
    Possible,
}

// `authored_procedure_target_identity` is the one reader of the rule below.
// Every index and match site goes through it instead of splitting `symbol`
// itself, so the authored side and `modeled_procedure_key` agree by
// construction (#2610).
/// The exact declaration one reviewed summary speaks for.
///
/// `symbol` has two authored forms, and they differ in what supplies the
/// procedure's owner. A qualified symbol names its own owner, so `Acme.run` at
/// `path: "src/acme.ts"` keys on owner `Acme` and member `run`; the path is
/// provenance and the artifact locator, and does not enter the identity. A
/// bare symbol is a module-level declaration, which has no owner in its name at
/// all: the module the `path` names is its owner, so `run` at
/// `path: "src/run.ts"` keys on owner `src/run` and member `run`, the path with
/// its extension removed. The bare form is the only one available for a
/// top-level function in a language that qualifies nothing by package, such as
/// JavaScript, TypeScript, or Ruby.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredProcedureTarget {
    pub path: String,
    pub symbol: String,
    #[serde(default)]
    pub has_receiver: bool,
    /// Whether the final formal parameter accepts zero or more actual
    /// arguments. `parameter_count` includes that final variadic formal, so a
    /// variadic target accepts at least `parameter_count - 1` actual arguments.
    /// Semantic claims may currently reference only the fixed prefix: the
    /// validator rejects a port or refinement that names the variadic tail.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub variadic: bool,
    pub parameter_count: u32,
    /// Structured ordinary formals used to bind exact call actuals to this
    /// summary. Empty preserves legacy exact-arity behavior. Non-empty values
    /// must describe every fixed formal in declaration order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formals: Vec<AuthoredProcedureFormal>,
}

/// One structured ordinary formal in an authored procedure-summary target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredProcedureFormal {
    pub name: String,
    /// Whether the formal is bound by a declared default when no actual binds it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub optional: bool,
    /// The formal receives a callable value that the procedure may invoke.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub callable: bool,
    #[serde(default)]
    pub passing_mode: AuthoredProcedureFormalPassingMode,
    /// Which direct actual domain this repeating formal absorbs. Omission
    /// means an ordinary single-value formal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variadic_kind: Option<AuthoredProcedureFormalVariadicKind>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredProcedureFormalPassingMode {
    PositionalOnly,
    #[default]
    PositionalOrNamed,
    NamedOnly,
}

impl AuthoredProcedureFormalPassingMode {
    pub const fn accepts_positional(self) -> bool {
        !matches!(self, Self::NamedOnly)
    }

    pub const fn accepts_named(self) -> bool {
        !matches!(self, Self::PositionalOnly)
    }
}

/// The direct argument domain a structured rest formal accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredProcedureFormalVariadicKind {
    Positional,
    Keyword,
    Both,
}

impl AuthoredProcedureFormalVariadicKind {
    pub const fn accepts_positional(self) -> bool {
        matches!(self, Self::Positional | Self::Both)
    }

    pub const fn accepts_named(self) -> bool {
        matches!(self, Self::Keyword | Self::Both)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredSummaryLocation {
    pub id: String,
    pub location_kind: AuthoredSummaryLocationKind,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredSummaryLocationKind {
    Capture,
    Heap,
}

/// A typed component path shared by authored summary inputs and outputs.
pub type SummaryEndpointPath = Box<[crate::analyzer::semantic::PatternProjectionStep]>;

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredSummaryInput {
    Receiver {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    Parameter {
        #[schemars(range(max = 65535))]
        ordinal: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredSummaryOutput {
    NormalReturn {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    IndexedNormalReturn {
        #[schemars(range(max = 65535))]
        ordinal: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    Receiver {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    Capture {
        location: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    Heap {
        location: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    ExceptionalReturn {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
}

impl AuthoredSummaryInput {
    pub fn path(&self) -> Option<&SummaryEndpointPath> {
        match self {
            Self::Receiver { path } | Self::Parameter { path, .. } => path.as_ref(),
        }
    }
}

impl AuthoredSummaryOutput {
    pub fn path(&self) -> Option<&SummaryEndpointPath> {
        match self {
            Self::NormalReturn { path }
            | Self::IndexedNormalReturn { path, .. }
            | Self::Receiver { path }
            | Self::Capture { path, .. }
            | Self::Heap { path, .. }
            | Self::ExceptionalReturn { path } => path.as_ref(),
        }
    }
}

/// A value identity port on a procedure summary, usable for either an input
/// or a normal result when a concurrency effect names the channel to close.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredSummaryPort {
    Input { input: AuthoredSummaryInput },
    Output { output: AuthoredSummaryOutput },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredReturnedCallable {
    #[schemars(range(max = 65535))]
    pub result_ordinal: u32,
    /// The declared effects occur on the first invocation only. If the
    /// invocation cannot be proved unique, the solver keeps its effect open.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub at_most_once: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concurrency_effects: Vec<AuthoredConcurrencyEffect>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredSummaryTransfer {
    pub input: AuthoredSummaryInput,
    pub exit_kind: AuthoredSummaryExitKind,
    pub output: AuthoredSummaryOutput,
    /// Optional value/identity relationship and selected operation for this
    /// transfer's ports. Omission is unreviewed and supplies taint dependency
    /// only, without object identity. On a receiver-to-normal-return transfer,
    /// Conversion with Identity means the result denotes the receiver object.
    /// Summary transfers are never lowered to IR Transfer edges; the IR rule
    /// that separates storage identity does not apply here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_transfer: Option<SummaryValueTransfer>,
}

/// Typed value/identity semantics attached to one procedure-summary
/// transfer. This is intentionally separate from the core transfer endpoints
/// so a consumer can distinguish value-flow coverage from profile coverage.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SummaryValueTransfer {
    pub kind: SummaryValueTransferKind,
    pub operation: SummaryValueTransferOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SummaryValueTransferKind {
    Copy {},
    AggregateCopy {},
    Move {
        invalidation: SummaryMoveInvalidation,
    },
    Conversion {
        preservation: SummaryValuePreservation,
    },
    Boxing {},
    Unboxing {},
}

impl SummaryValueTransferKind {
    /// Whether member paths are preserved. False means no proof, rather than
    /// proof that contents change; consumers must retain component uncertainty.
    pub const fn preserves_member_contents(&self) -> bool {
        match self {
            Self::Copy {} | Self::AggregateCopy {} | Self::Move { .. } => true,
            Self::Conversion { preservation } => match preservation {
                SummaryValuePreservation::Identity => true,
                SummaryValuePreservation::Preserving
                | SummaryValuePreservation::Changing
                | SummaryValuePreservation::Unknown => false,
            },
            Self::Boxing {} | Self::Unboxing {} => false,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SummaryMoveInvalidation {
    Invalidated,
    Unknown,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SummaryValuePreservation {
    /// On a receiver-to-normal-return summary transfer, the result denotes
    /// the receiver object. Summary transfers are never lowered to IR Transfer
    /// edges, whose storage-separating rule does not apply here.
    Identity,
    Preserving,
    Changing,
    Unknown,
}

/// The selected operation behind one value transfer. An implicit operation
/// names the exact stable member declaration id; it never carries a display
/// name or rendered signature. Unknown operation identity remains typed and
/// carries the reason it could not be established.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SummaryValueTransferOperation {
    None {},
    Implicit {
        member: String,
    },
    Unknown {
        limitation: SummaryValueTransferLimitation,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SummaryValueTransferLimitation {
    pub kind: SummaryValueTransferLimitationKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SummaryValueTransferLimitationKind {
    BudgetExhausted,
    Cancelled,
    Unsupported,
    UnresolvedIdentity,
    AmbiguousIdentity,
    IncompleteInput,
    Other,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredSummaryExitKind {
    Normal,
    Exceptional,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredSummaryEffect {
    Allocation {
        event: String,
        output: AuthoredSummaryOutput,
    },
    Call {
        event: String,
        callee: String,
    },
    Escape {
        event: String,
        input: AuthoredSummaryInput,
    },
    UnknownCall {
        event: String,
        input: AuthoredSummaryInput,
    },
    UnknownCallBoundary {
        event: String,
    },
    AmbiguousCall {
        event: String,
        input: AuthoredSummaryInput,
        candidates: Vec<String>,
    },
    /// Remove the named labels as a tainted value crosses this input-to-output
    /// transfer. This is the shipped-pack mirror of the policy-local
    /// `(sanitize :removes [LABEL...])` effect (#1923). The `input` and `output`
    /// ports identify a declared transfer; the effect neutralizes the named
    /// labels on that modeled flow and leaves every other label flowing.
    Sanitize {
        input: AuthoredSummaryInput,
        output: AuthoredSummaryOutput,
        removes: Vec<String>,
    },
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredConcurrencyEffect {
    Unsupported {
        protocol: String,
    },
    TaskSpawn {
        callable: AuthoredSummaryInput,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group: Option<AuthoredSummaryInput>,
        /// The spawn condition this modeled call establishes itself.
        ///
        /// `None` is the plain spawn (`errgroup.Group.Go`,
        /// `sync.WaitGroup.Go`, `time.AfterFunc`): the callable starts on
        /// every path that reaches the call's continuation. `call_result_true`
        /// is the conditional-spawn contract (`errgroup.Group.TryGo`): the
        /// call starts the callable exactly when its boolean result reports
        /// that it did, and starts nothing otherwise, so the spawned task is
        /// an event on the paths where the call's result is established true
        /// and no event on the paths where it is established false or never
        /// consumed. The task's cardinality is therefore at most one per
        /// call, and a group join covers whatever the call started.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        condition: Option<AuthoredTaskSpawnCondition>,
        /// The timer object this spawn call returns, when the spawned
        /// callback belongs to a cancellable timer (`time.AfterFunc`).
        ///
        /// Only a normal-return port can name it: the timer is the
        /// construction call's own result, and its identity is what a later
        /// `timer_stop` or `timer_reset` on the same object binds against.
        /// Spawns without a timer (`errgroup.Group.Go`,
        /// `sync.WaitGroup.Go`, `errgroup.Group.TryGo`) omit it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timer: Option<AuthoredSummaryOutput>,
    },
    TaskJoin {
        group: AuthoredSummaryInput,
    },
    /// One `sync.Once.Do` call. `once` names the object whose completion
    /// state guards the callable, and `callable` names the callback that runs
    /// at most once per object. The completion of that single execution
    /// synchronizes before the return of every `Do` on the same object,
    /// including a panic exit, which the package documentation treats as a
    /// return.
    OnceDo {
        once: AuthoredSummaryInput,
        callable: AuthoredSummaryInput,
    },
    LockAcquire {
        lock: AuthoredSummaryInput,
        mode: AuthoredLockMode,
        /// The acquisition condition this modeled call establishes itself.
        ///
        /// `None` is the plain blocking acquire (`sync.Mutex.Lock`): the lock is
        /// held on every path that reaches the call's continuation. `call_result_true`
        /// is the try-acquire contract (`sync.Mutex.TryLock`, `sync.RWMutex.TryLock`,
        /// `sync.RWMutex.TryRLock`): the call either acquires the receiver lock in
        /// `mode` and reports `true`, or acquires nothing and reports `false`, so
        /// the acquisition is an event on the paths where the call's boolean
        /// result is established true and no event on the paths where it is
        /// established false or never consumed. Per the Go memory model, the
        /// successful acquire synchronizes with the matching release and the
        /// failed call publishes nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        condition: Option<AuthoredLockCondition>,
    },
    LockRelease {
        lock: AuthoredSummaryInput,
        mode: AuthoredLockMode,
    },
    WaitGroupAdd {
        group: AuthoredSummaryInput,
        delta: AuthoredSummaryInput,
    },
    WaitGroupDone {
        group: AuthoredSummaryInput,
    },
    WaitGroupWait {
        group: AuthoredSummaryInput,
    },
    Atomic {
        location: AuthoredSummaryInput,
        operation: AuthoredAtomicOperation,
    },
    /// Bind one condition variable to the locker it waits on.
    ///
    /// Go's `sync.NewCond(l)` stores `l` in the exported `Cond.L` field for the
    /// lifetime of the condition variable. `Wait` releases exactly that locker,
    /// suspends, and re-acquires it before returning, so the association is
    /// stated once at construction and consumed by every later protocol effect.
    CondBind {
        condition: AuthoredSummaryOutput,
        lock: AuthoredSummaryInput,
    },
    /// `(*sync.Cond).Wait`: release the associated locker, suspend, re-acquire.
    CondWait {
        condition: AuthoredSummaryInput,
    },
    /// `(*sync.Cond).Signal` / `Broadcast`: wake one or every suspended waiter.
    CondNotify {
        condition: AuthoredSummaryInput,
        waiters: AuthoredCondWaiters,
    },
    /// One `sync.Map` entry operation on the (map, key) entry named by the
    /// exact receiver and key inputs (issue #3370).
    ///
    /// The map's own state is internally synchronized and is never an
    /// ordinary access, and a stored value keeps its own identity, so the
    /// model carries the operation's read/write classification instead of an
    /// ordinary-map approximation. Per the package documentation, a write
    /// operation synchronizes before any read operation that observes its
    /// effect; the solver binds the observation through structured guard
    /// facts on the documented boolean results.
    SyncMap {
        map: AuthoredSummaryInput,
        /// The key input naming the entry. `Clear` names no key because it
        /// writes every entry of the map.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<AuthoredSummaryInput>,
        operation: AuthoredSyncMapOperation,
    },
    /// One `(*time.Timer).Stop` call on the `timer` object (issue #3382).
    ///
    /// The cancellation contract is intrinsic to the effect: when the call's
    /// boolean result is established true by a structured guard, the
    /// `time.AfterFunc` callback for that exact timer did not and will not
    /// run, so the guard's true arm never executes concurrently with it. The
    /// false arm, dead paths, and unconsumed results establish nothing, and a
    /// stop on another timer binds nothing. The stop itself orders nothing:
    /// it is neither a join nor a lock, only proof of absence.
    TimerStop {
        timer: AuthoredSummaryInput,
    },
    /// One `(*time.Timer).Reset` call on the `timer` object (issue #3382).
    ///
    /// Reset re-arms the timer: for an `AfterFunc` timer it reschedules the
    /// callback, or schedules it to run again. A reset therefore voids the
    /// `timer_stop` cancellation for every path that passes through it after
    /// the establishing stop. Like the stop, the reset orders nothing by
    /// itself.
    TimerReset {
        timer: AuthoredSummaryInput,
    },
    /// Close the channel identity named by a structured procedure port.
    ChannelClose {
        channel: AuthoredSummaryPort,
        /// The channel identity is unique to this result instance.
        fresh: bool,
    },
    /// Close the channel identity from a runtime task. This carries no
    /// sequencing from the modeled caller into that task; ordering is through
    /// the channel receive only.
    ChannelCloseAsync {
        channel: AuthoredSummaryPort,
        /// The channel identity is unique to this result instance.
        fresh: bool,
    },
    /// When a close reaches `source`, close `target` as part of that same
    /// close operation. This models exact parent-to-derived channel links.
    ChannelClosePropagate {
        source: AuthoredSummaryPort,
        target: AuthoredSummaryPort,
        /// The target channel identity is unique to the derived result.
        target_fresh: bool,
    },
    /// One `testing.T.Run` call (issue #3383). `callable` names the subtest
    /// callback and `group` names the parent test node. The callback runs as
    /// one subtest task on every path that reaches the call; the call joins
    /// that task and its subtest-cleanup subtree exactly when no execution
    /// of the callback calls `Parallel` on its own parameter, and joins
    /// nothing otherwise. Parallel siblings of one parent may run in
    /// parallel with each other and with nothing else of the parent body.
    SubtestRun {
        callable: AuthoredSummaryInput,
        group: AuthoredSummaryInput,
    },
    /// One `testing.T.Parallel` call (issue #3383). `receiver` names the test
    /// node being marked. The call creates no task and orders nothing by
    /// itself; the enclosing `Run` consumes it as classification evidence
    /// for its callback. Only a call on the callback's own parameter marks
    /// the subtest parallel.
    SubtestParallel {
        receiver: AuthoredSummaryInput,
    },
    /// One `testing.T.Cleanup` call (issue #3383). `callable` names the
    /// registered callback and `group` names the test node whose completion
    /// runs it. The callback runs as one deferred task after the test and
    /// all its subtests complete, in last-added-first-called order among the
    /// cleanups of one node, so the call joins the receiver's subtest
    /// subtree before the cleanup body.
    SubtestCleanup {
        callable: AuthoredSummaryInput,
        group: AuthoredSummaryInput,
    },
}

/// Whether summary effects declare execution that is not yet composed.
/// Calls are conservative because their callee summaries are not composed.
/// Escape is not execution: it says the value leaves to a terminal consumer.
/// Heap analysis uses it to close a call gap, and taint treats it as inert.
/// Summaries model routes back into the program with transfers, and callback
/// execution with `partial`, never with `escape`.
pub fn declares_unknown_execution(effects: &[AuthoredSummaryEffect]) -> bool {
    effects.iter().any(|effect| match effect {
        AuthoredSummaryEffect::UnknownCall { .. }
        | AuthoredSummaryEffect::UnknownCallBoundary { .. }
        | AuthoredSummaryEffect::AmbiguousCall { .. }
        | AuthoredSummaryEffect::Call { .. } => true,
        AuthoredSummaryEffect::Escape { .. }
        | AuthoredSummaryEffect::Allocation { .. }
        | AuthoredSummaryEffect::Sanitize { .. } => false,
    })
}

/// Whether a callable formal has no declared invocation role for the whole formal.
/// A role selecting a projected component cannot cover the formal itself.
/// SyncMap Range covers no marked formal: its visitor identity is not encoded,
/// so a marked visitor requires a partial summary or a future visitor input.
pub fn has_uncovered_callable_formal(
    formals: &[AuthoredProcedureFormal],
    effects: &[AuthoredConcurrencyEffect],
) -> bool {
    formals.iter().enumerate().any(|(index, formal)| {
        formal.callable && !effects.iter().any(|effect| match effect {
            AuthoredConcurrencyEffect::TaskSpawn { callable, .. }
            | AuthoredConcurrencyEffect::OnceDo { callable, .. }
            | AuthoredConcurrencyEffect::SubtestRun { callable, .. }
            | AuthoredConcurrencyEffect::SubtestCleanup { callable, .. } => {
                matches!(callable, AuthoredSummaryInput::Parameter { ordinal, path } if *ordinal as usize == index && path.as_ref().is_none_or(|path| path.is_empty()))
            }
            _ => false,
        })
    })
}

/// The documented entry-level classification of one `sync.Map` operation
/// (issue #3370).
///
/// Each variant states when the call writes the entry and when it observes
/// it. An observation is claimed only where the call's documented boolean
/// result is established true by a structured guard (`Load`, `LoadOrStore`,
/// `LoadAndDelete`, `Swap`: ordinal 1; `CompareAndDelete`: ordinal 0), or
/// unconditionally where the operation's comparison reads the entry
/// (`CompareAndSwap`, `CompareAndDelete`). `Range`'s per-entry observation
/// through its callback is deliberately not claimed.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredSyncMapOperation {
    /// `Store(k, v)`: installs `v` at `k`, unconditionally, and observes nothing.
    Store,
    /// `Delete(k)`: removes the entry, unconditionally.
    Delete,
    /// `Clear()`: removes every entry of the map, unconditionally.
    Clear,
    /// `Load(k)`: observes the entry when its ordinal-1 boolean result is
    /// established true; a miss observes nothing.
    Load,
    /// `Range(f)`: visits entries inside `f` without claiming per-entry
    /// observation; the callback's value identity remains an open boundary.
    Range,
    /// `LoadOrStore(k, v)`: observes the entry when the ordinal-1 result is
    /// established true, and installs `v` when it is established false.
    LoadOrStore,
    /// `LoadAndDelete(k)`: removes the entry unconditionally and observes it
    /// when the ordinal-1 result is established true.
    LoadAndDelete,
    /// `Swap(k, v)`: installs `v` unconditionally and observes the entry when
    /// the ordinal-1 result is established true.
    Swap,
    /// `CompareAndSwap(k, old, new)`: the comparison reads the entry
    /// unconditionally, and installs `new` when the ordinal-1 result is
    /// established true.
    CompareAndSwap,
    /// `CompareAndDelete(k, old)`: the comparison reads the entry
    /// unconditionally, and removes it when the ordinal-0 result is
    /// established true.
    CompareAndDelete,
}

/// How many suspended waiters one notification can resume.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredCondWaiters {
    One,
    All,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredLockMode {
    Shared,
    Exclusive,
}

/// The acquisition condition a lock-acquire summary call establishes by its own
/// result (issue #3369).
///
/// The only modeled condition is the try-acquire contract: the call acquires
/// the receiver lock exactly when it reports `true`. Consumers must bind the
/// condition through structured branch facts about the call's result, never
/// through the method spelling, and must keep the failed and unconsumed paths
/// acquisition free.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredLockCondition {
    CallResultTrue,
}

/// The spawn condition a reviewed summary call establishes by its own result
/// (issue #3371).
///
/// The only modeled condition is the conditional-spawn contract: the call
/// starts the callable in a new goroutine exactly when it reports `true`.
/// Consumers must bind the condition through structured branch facts about
/// the call's result, never through the method or import spelling, and must
/// keep the paths that establish the result false free of the spawned task.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredTaskSpawnCondition {
    CallResultTrue,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredAtomicOperation {
    Load,
    Store,
    ReadModifyWrite,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactExtractionKind {
    NpmPackageManifest,
    TypeScriptDeclarationFile,
    JavaSourceJar,
    JavaClassJar,
    ScalaSourceJar,
    KotlinSourceJar,
    JdkSourceZip,
    JdkJmodSet,
    DotNetAssembly,
    RustdocJson,
    RustdocJsonSet,
    TypeScriptLibrarySet,
    GoSourceSet,
    PythonStub,
    PythonSource,
    RubyGemArchive,
    /// One Composer-installed package tree. Composer installs sources rather
    /// than a compiled artifact, so the ecosystem names the input instead of
    /// the language, exactly as `NpmPackageManifest` does.
    ComposerPackageSourceSet,
    /// One tree of plain PHP declaration stubs: PHP source that states the
    /// runtime's classes, interfaces, constants and functions with native
    /// signatures and empty bodies. Distinct from `ComposerPackageSourceSet`,
    /// which is an installed package's real, executable sources.
    PhpDeclarationStub,
    /// One explicit C++ include root containing exact header sources.
    CppHeaderSourceSet,
}

/// Typed provenance asserted by a rustdoc source pin. Assertion is not authority.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RustdocOrigin {
    #[default]
    Dependency,
    ToolchainSysroot {
        provenance: RustSysrootProvenance,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RustToolchainChannel {
    Stable,
    Beta,
    Nightly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RustdocComponent {
    RustDocsJsonPreview,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RustToolchainIdentity {
    /// Exact semver release, including its prerelease (for example 1.100.0-nightly).
    pub release: String,
    pub channel: RustToolchainChannel,
    /// Compiler (build) date. Distribution identity is pinned by archive SHA256
    /// and archive member, rather than by this date.
    pub date: String,
    pub commit: String,
}

impl RustToolchainIdentity {
    /// Check metadata consistency; this does not establish archive provenance.
    pub fn release_channel_is_consistent(&self) -> bool {
        let Ok(version) = semver::Version::parse(&self.release) else {
            return false;
        };
        match self.channel {
            RustToolchainChannel::Stable => version.pre.is_empty(),
            RustToolchainChannel::Nightly => version.pre.as_str() == "nightly",
            RustToolchainChannel::Beta => {
                version
                    .pre
                    .as_str()
                    .strip_prefix("beta.")
                    .is_some_and(|number| {
                        !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
                    })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RustSysrootProvenance {
    pub toolchain: RustToolchainIdentity,
    pub component: RustdocComponent,
    pub target: String,
    pub archive_sha256: String,
    pub archive_member: String,
}

/// A production receipt, retained in manifest identity rather than authored input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifiedSysrootReceipt {
    pub path: String,
    pub provenance: RustSysrootProvenance,
}

/// Artifact authority is carried by the production path, never authored JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArtifactExtraction {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_sysroot: Vec<VerifiedSysrootReceipt>,
    pub kind: ArtifactExtractionKind,
    pub inputs: ArtifactExtractionInputs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArtifactExtractionInputs {
    Single { sha256: String },
    SourceSet { digest: String },
}

impl ArtifactExtraction {
    pub fn single(kind: ArtifactExtractionKind, sha256: &str) -> Self {
        Self {
            kind,
            verified_sysroot: Vec::new(),
            inputs: ArtifactExtractionInputs::Single {
                sha256: sha256.to_owned(),
            },
        }
    }

    pub fn source_set(kind: ArtifactExtractionKind, digest: &str) -> Self {
        Self {
            kind,
            verified_sysroot: Vec::new(),
            inputs: ArtifactExtractionInputs::SourceSet {
                digest: digest.to_owned(),
            },
        }
    }

    pub fn digest(&self) -> &str {
        match &self.inputs {
            ArtifactExtractionInputs::Single { sha256 } => sha256,
            ArtifactExtractionInputs::SourceSet { digest } => digest,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CatalogCoordinate {
    pub name: String,
    pub version: Option<Version>,
}
