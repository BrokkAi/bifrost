//! Immutable declaration and relation vocabulary for lowering and storage.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::resolution_facts::{
    FileResolutionFacts, PositionedIdentifierFact, ResolutionCallArgumentListFact,
    ResolutionCallableParameterListFact, ResolutionCallableParameterSemanticsFact,
    ResolutionDeclaredTypeRelationKind, ResolutionExtensionReceiverFact, ResolutionIdentifierRole,
    ResolutionImportRouteKind, ResolutionImportSelectorFact, ResolutionInvocationRoleFact,
    ResolutionJvmAliasFact, ResolutionJvmAliasId, ResolutionJvmAliasOwnerSegmentFact,
    ResolutionMemberAccess, ResolutionMemberKind, ResolutionMemberQualifierCompatibility,
    ResolutionNameId, ResolutionNameLookupKind, ResolutionNamespace,
    ResolutionPackageObjectExportFact, ResolutionScopeFact, ResolutionScopeId,
    ResolutionSingletonRelationFact, ResolutionSiteFact, ResolutionSiteId,
    ResolutionTypeRelationId,
};
use brokk_bifrost_core::analyzer::structural::resolution::HoistingClass;

use super::local_identity::{ResolutionIdentityCatalogBuilder, ResolutionSemanticIdentity};
use super::model::{BindingNodeId, SemanticId};
use super::package_dto::{LoweredGoPackageImport, LoweredPackageMember, LoweredPackageReference};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredAdditionalDefinitionNamespace {
    pub definition: SemanticId,
    pub namespace: ResolutionNamespace,
    pub hoisting: HoistingClass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredDefinitionUnitCrosswalk {
    pub definition: SemanticId,
    pub unit: CodeUnit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredDeferredMemberOwner {
    pub definition: SemanticId,
    pub owner_frontier: SemanticId,
    hierarchy_frontier: Option<SemanticId>,
    pub lookup: SemanticId,
    pub kind: ResolutionMemberKind,
    pub access: ResolutionMemberAccess,
    pub qualifier_compatibility: ResolutionMemberQualifierCompatibility,
}

pub fn member_hierarchy_frontiers(
    facts: &FileResolutionFacts,
) -> HashMap<ResolutionSiteId, brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeSlotId>
{
    let relations = facts
        .declared_type_relations
        .iter()
        .map(|relation| (relation.id, relation))
        .collect::<HashMap<_, _>>();
    facts
        .relation_members
        .iter()
        .filter_map(|member| {
            let relation = relations[&member.relation];
            relation.target.map(|target| (member.member, target))
        })
        .collect()
}

pub const fn member_lookup_namespace(kind: ResolutionMemberKind) -> ResolutionNamespace {
    match kind {
        ResolutionMemberKind::NestedType | ResolutionMemberKind::AssociatedType => {
            ResolutionNamespace::Type
        }
        ResolutionMemberKind::Method => ResolutionNamespace::Callable,
        ResolutionMemberKind::Constructor => ResolutionNamespace::Constructor,
        ResolutionMemberKind::Field => ResolutionNamespace::Value,
    }
}

impl LoweredDeferredMemberOwner {
    pub const fn new(
        definition: SemanticId,
        owner_frontier: SemanticId,
        lookup: SemanticId,
        kind: ResolutionMemberKind,
        access: ResolutionMemberAccess,
        qualifier_compatibility: ResolutionMemberQualifierCompatibility,
    ) -> Self {
        Self {
            definition,
            owner_frontier,
            hierarchy_frontier: None,
            lookup,
            kind,
            access,
            qualifier_compatibility,
        }
    }

    pub const fn hierarchy_frontier(&self) -> Option<SemanticId> {
        self.hierarchy_frontier
    }

    pub const fn with_hierarchy_frontier(mut self, frontier: Option<SemanticId>) -> Self {
        self.hierarchy_frontier = frontier;
        self
    }

    pub const fn definition(&self) -> SemanticId {
        self.definition
    }

    pub const fn owner_frontier(&self) -> SemanticId {
        self.owner_frontier
    }

    pub const fn lookup(&self) -> SemanticId {
        self.lookup
    }

    pub const fn kind(&self) -> ResolutionMemberKind {
        self.kind
    }

    pub const fn access(&self) -> ResolutionMemberAccess {
        self.access
    }

    pub const fn qualifier_compatibility(&self) -> ResolutionMemberQualifierCompatibility {
        self.qualifier_compatibility
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredDeclaredTypeRelation {
    pub relation: SemanticId,
    pub subject_frontier: SemanticId,
    pub kind: ResolutionDeclaredTypeRelationKind,
    pub target_reference: Option<SemanticId>,
    pub target_frontier: Option<SemanticId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredRelationMember {
    pub relation: SemanticId,
    pub position: u32,
    pub definition: SemanticId,
    pub kind: ResolutionMemberKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredDeclaredRootRoute {
    pub root_scope: BindingNodeId,
    pub position: u32,
    pub segment: SemanticId,
}

/// One package route declared by a source file, keyed by its lexical package
/// scope so nested and braced clauses remain distinct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredPackageRoute {
    pub root_scope: BindingNodeId,
    pub declaration: Option<ResolutionSiteId>,
    pub placement_gap_site: ResolutionSiteId,
    pub segments: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoweredReferenceLookupIdentity {
    /// The reference whose source spelling must remain candidate-visible.
    pub reference: SemanticId,
    /// Its qualified prefix, or the reference itself for a structural binding.
    pub prefix_reference: SemanticId,
    /// The lookup identity of that spelling in its source namespace.
    pub lookup: SemanticId,
}

/// One name that an unresolved Rust source region may mention. Wildcards are
/// represented by `name == None`; ordinary names retain the namespace chosen
/// by the source resolver.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LoweredRustReverseGapCandidate {
    pub site: ResolutionSiteId,
    pub name: Option<String>,
    pub namespace: Option<ResolutionNamespace>,
    /// Macro frontiers need input and transcriber names from Rust source facts.
    /// If those facts are unavailable, publication keeps the wildcard.
    pub macro_frontier: bool,
}

/// One side of an `impl Trait for Type` header, as the path it spells.
///
/// `segments` is the module path written before the head nominal name, in
/// source order and empty for a bare name; `terminal` is that head name. A
/// generic argument list is not part of the head, so `Wrapper<T>` spells
/// `Wrapper`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredImplHeaderPath {
    pub segments: Vec<SemanticId>,
    pub terminal: SemanticId,
}

/// A nonnominal Rust impl, nominated by its written trait name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredRustStructuralTraitImpl {
    pub relation: SemanticId,
    pub trait_terminal: SemanticId,
    pub impl_site: u32,
    pub impl_start_byte: usize,
    pub impl_end_byte: usize,
}

/// One `impl Trait for Type`, in the shape build-time crate derivation reads.
///
/// The relation fact names type slots and reference sites, not spellings, and
/// the spelling is what a crate derivation has to walk: the subject and the
/// trait may be declared in two other blobs of the same crate, so resolving
/// them is a cross-blob question and its inputs are a persisted row. The
/// spellings come from the producer's own route facts and never from source
/// text: a scoped path publishes its module segments as root-reference
/// segments on its terminal reference, and a bare name publishes none, which
/// is the empty module path the derivation walks from the impl's own module.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredTraitImplementation {
    pub relation: SemanticId,
    pub subject: LoweredImplHeaderPath,
    pub implemented_trait: LoweredImplHeaderPath,
    /// The subject type reference's source site: the `Foo` of `impl T for Foo`.
    pub impl_site: u32,
    pub impl_start_byte: usize,
    pub impl_end_byte: usize,
}

/// A subject-only impl header. Missing nominal syntax remains an unresolved
/// input instead of disappearing before crate derivation can record it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredInherentImplementation {
    pub relation: SemanticId,
    pub subject: Option<LoweredImplHeaderPath>,
    pub impl_site: u32,
    pub impl_start_byte: usize,
    pub impl_end_byte: usize,
}

/// Source-owned provenance for an actual emitted import token. The token may
/// be remounted; its source site, interval and structured route kind may not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct LoweredRootImportProvenance {
    #[doc(hidden)]
    pub token: SemanticId,
    #[doc(hidden)]
    pub source_site: ResolutionSiteId,
    #[doc(hidden)]
    pub start_byte: usize,
    #[doc(hidden)]
    pub end_byte: usize,
    #[doc(hidden)]
    pub kind: ResolutionImportRouteKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredJvmAlias {
    pub alias: ResolutionJvmAliasId,
    pub declaration: ResolutionSiteId,
    pub member_name: String,
    pub kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionJvmAliasKind,
    pub is_static: bool,
    pub parameter_count: u32,
    pub status: brokk_bifrost_core::analyzer::resolution_facts::ResolutionJvmAliasStatus,
    pub owner_segments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredCallArgument {
    pub call: ResolutionSiteId,
    pub list_ordinal: u32,
    pub ordinal: u32,
    pub value: SemanticId,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredCallArgumentList {
    pub call: ResolutionSiteId,
    pub list_ordinal: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredNamedArgumentLabel {
    pub call: ResolutionSiteId,
    pub reference: ResolutionSiteId,
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredCallableParameterList {
    pub callable: ResolutionSiteId,
    pub list_ordinal: u32,
    pub contextual: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredCallableParameterSemantics {
    pub callable: ResolutionSiteId,
    pub parameter: ResolutionSiteId,
    pub list_ordinal: u32,
    pub ordinal: u32,
    pub label: String,
    pub has_default: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoweredExtensionReceiver {
    pub callable: ResolutionSiteId,
    pub receiver_type: SemanticId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredImportSelector {
    pub site: ResolutionSiteId,
    pub kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionImportSelectorKind,
    pub source_name: Option<String>,
    pub local_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoweredSingletonRelation {
    pub declaration: ResolutionSiteId,
    pub enclosing_type: Option<ResolutionSiteId>,
    pub kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSingletonRelationKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoweredInvocationRole {
    pub site: ResolutionSiteId,
    pub role: brokk_bifrost_core::analyzer::resolution_facts::ResolutionInvocationRole,
    pub receiver: Option<SemanticId>,
    pub result: Option<SemanticId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct LoweredPackageObjectExport {
    #[doc(hidden)]
    pub package_object: ResolutionSiteId,
    #[doc(hidden)]
    pub package_scope: BindingNodeId,
    #[doc(hidden)]
    pub member: ResolutionSiteId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredImplicitRootCandidate {
    pub definition: ResolutionSiteId,
    pub reference: ResolutionSiteId,
    pub frontier: SemanticId,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct LoweredSharedLanguageFacts {
    pub aliases: Vec<LoweredJvmAlias>,
    pub extern_aliases: Vec<(u32, u32, String)>,
    pub implicit_root_candidates: Vec<LoweredImplicitRootCandidate>,
    pub declaration_modifiers:
        Vec<brokk_bifrost_core::analyzer::resolution_facts::ResolutionDeclarationModifierFact>,
    pub csharp_friend_attributes:
        Vec<brokk_bifrost_core::analyzer::resolution_facts::ResolutionCSharpFriendAttributeFact>,
    pub compilation_imports:
        Vec<brokk_bifrost_core::analyzer::resolution_facts::ResolutionCompilationImportFact>,
    pub call_argument_lists: Vec<LoweredCallArgumentList>,
    pub call_arguments: Vec<LoweredCallArgument>,
    pub named_argument_labels: Vec<LoweredNamedArgumentLabel>,
    pub callable_parameter_lists: Vec<LoweredCallableParameterList>,
    pub callable_parameter_semantics: Vec<LoweredCallableParameterSemantics>,
    pub extension_receivers: Vec<LoweredExtensionReceiver>,
    pub import_selectors: Vec<LoweredImportSelector>,
    pub singleton_relations: Vec<LoweredSingletonRelation>,
    pub invocation_roles: Vec<LoweredInvocationRole>,
    #[doc(hidden)]
    pub package_object_exports: Vec<LoweredPackageObjectExport>,
}

/// Blob-local import syntax, retained independently of observed lookup demands.
/// Native site and scope numbers remain blob-local across mounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredRootImport {
    pub fact: brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportFact,
    pub kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportKind,
    pub bound_name: Option<String>,
    pub segments: Vec<(u32, String)>,
    pub demands: Vec<(
        ResolutionNamespace,
        String,
        Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportDemandTarget>,
        Option<String>,
    )>,
}

pub fn lower_root_imports(
    facts: &FileResolutionFacts,
    names: &BTreeMap<ResolutionNameId, &str>,
) -> Vec<LoweredRootImport> {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportKind;
    let references = facts
        .identifiers
        .iter()
        .filter(|identifier| identifier.role == ResolutionIdentifierRole::Reference)
        .map(|identifier| (identifier.site, identifier))
        .collect::<HashMap<_, _>>();
    let mut kinds = HashMap::new();
    for kind in &facts.root_import_kinds {
        assert!(
            kinds.insert(kind.import_site, kind.kind).is_none(),
            "one kind per import: {kind:?}"
        );
    }
    let mut targets = HashMap::new();
    for target in &facts.root_import_demand_targets {
        assert!(
            targets
                .insert(
                    (target.import_site, target.namespace, target.name),
                    target.target
                )
                .is_none(),
            "at most one target per demand: {target:?}"
        );
    }
    let mut demands_by_site = HashMap::<_, Vec<_>>::new();
    for demand in &facts.root_import_demands {
        demands_by_site
            .entry(demand.import_site)
            .or_default()
            .push(demand);
    }
    let mut segments_by_site = HashMap::<_, Vec<_>>::new();
    for segment in &facts.root_import_segments {
        segments_by_site
            .entry(segment.import_site)
            .or_default()
            .push((segment.position, names[&segment.name].to_owned()));
    }
    let mut routes = facts
        .root_imports
        .iter()
        .map(|fact| {
            let kind = kinds
                .remove(&fact.site)
                .expect("every root import has exactly one kind");
            let mut demands = Vec::new();
            let mut bound_name = None;
            for demand in demands_by_site.remove(&fact.site).unwrap_or_default() {
                let name = names[&demand.name].to_owned();
                if kind == ResolutionRootImportKind::Named {
                    if let Some(previous) = &bound_name {
                        assert_eq!(
                            previous, &name,
                            "named route demands must share a name: {fact:?}"
                        );
                    } else {
                        bound_name = Some(name.clone());
                    }
                }
                let target = targets.remove(&(demand.import_site, demand.namespace, demand.name));
                let target_name = match target {
                    Some(brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportDemandTarget::NamedReference(site)) => {
                        let reference = references.get(&site)
                            .expect("named import target must be a positioned reference in the same file");
                        Some(names[&reference.name].to_owned())
                    }
                    _ => None,
                };
                demands.push((demand.namespace, name, target, target_name));
            }
            demands.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
            let mut segments = segments_by_site.remove(&fact.site).unwrap_or_default();
            segments.sort_by_key(|s| s.0);
            LoweredRootImport {
                fact: *fact,
                kind,
                bound_name,
                segments,
                demands,
            }
        })
        .collect::<Vec<_>>();
    assert!(
        kinds.is_empty(),
        "kinds name unknown root imports: {kinds:?}"
    );
    assert!(
        targets.is_empty(),
        "targets name unknown demands: {targets:?}"
    );
    assert!(
        demands_by_site.is_empty(),
        "demands name unknown root imports: {demands_by_site:?}"
    );
    assert!(
        segments_by_site.is_empty(),
        "segments name unknown root imports: {segments_by_site:?}"
    );
    routes.sort_by_key(|r| r.fact.site);
    routes
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LoweredNameLookup {
    pub lookup: SemanticId,
    pub kind: ResolutionNameLookupKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct LoweredCommonFacts {
    pub root_imports: Vec<LoweredRootImport>,
    pub additional_definition_namespaces: Vec<LoweredAdditionalDefinitionNamespace>,
    pub definition_unit_crosswalks: Vec<LoweredDefinitionUnitCrosswalk>,
    #[doc(hidden)]
    pub deferred_member_owners: Vec<LoweredDeferredMemberOwner>,
    pub name_lookups: Vec<LoweredNameLookup>,
    pub declared_type_relations: Vec<LoweredDeclaredTypeRelation>,
    pub relation_members: Vec<LoweredRelationMember>,
    pub declared_root_routes: Vec<LoweredDeclaredRootRoute>,
    #[doc(hidden)]
    pub root_import_provenance: Vec<LoweredRootImportProvenance>,
    #[doc(hidden)]
    pub package_references: Vec<LoweredPackageReference>,
    #[doc(hidden)]
    pub reference_execution_contexts: Vec<
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionReferenceExecutionContextFact,
    >,
    pub lexical_package_contexts:
        Vec<brokk_bifrost_core::analyzer::resolution_facts::ResolutionLexicalPackageContextFact>,
    #[doc(hidden)]
    pub package_members: Vec<LoweredPackageMember>,
    pub package_routes: Vec<LoweredPackageRoute>,
    #[doc(hidden)]
    pub go_package_imports: Vec<LoweredGoPackageImport>,
    pub reference_lookup_identities: Vec<LoweredReferenceLookupIdentity>,
    pub rust_reverse_gap_candidates: Vec<LoweredRustReverseGapCandidate>,
    pub structural_trait_impls: Vec<LoweredRustStructuralTraitImpl>,
    pub trait_implementations: Vec<LoweredTraitImplementation>,
    pub inherent_implementations: Vec<LoweredInherentImplementation>,
    #[doc(hidden)]
    pub shared_language: LoweredSharedLanguageFacts,
}

impl LoweredCommonFacts {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        root_imports: Vec<LoweredRootImport>,
        mut additional_definition_namespaces: Vec<LoweredAdditionalDefinitionNamespace>,
        mut definition_unit_crosswalks: Vec<LoweredDefinitionUnitCrosswalk>,
        mut deferred_member_owners: Vec<LoweredDeferredMemberOwner>,
        mut name_lookups: Vec<LoweredNameLookup>,
        mut declared_type_relations: Vec<LoweredDeclaredTypeRelation>,
        mut relation_members: Vec<LoweredRelationMember>,
        mut declared_root_routes: Vec<LoweredDeclaredRootRoute>,
        mut root_import_provenance: Vec<LoweredRootImportProvenance>,
        mut package_references: Vec<LoweredPackageReference>,
        reference_execution_contexts: Vec<
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionReferenceExecutionContextFact,
        >,
        lexical_package_contexts: Vec<
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionLexicalPackageContextFact,
        >,
        mut package_members: Vec<LoweredPackageMember>,
        mut package_routes: Vec<LoweredPackageRoute>,
        mut go_package_imports: Vec<LoweredGoPackageImport>,
        mut reference_lookup_identities: Vec<LoweredReferenceLookupIdentity>,
        mut rust_reverse_gap_candidates: Vec<LoweredRustReverseGapCandidate>,
        mut structural_trait_impls: Vec<LoweredRustStructuralTraitImpl>,
        mut trait_implementations: Vec<LoweredTraitImplementation>,
        mut inherent_implementations: Vec<LoweredInherentImplementation>,
        shared_language: LoweredSharedLanguageFacts,
    ) -> Self {
        additional_definition_namespaces.sort_unstable();
        assert!(
            additional_definition_namespaces
                .windows(2)
                .all(|pair| pair[0].definition != pair[1].definition
                    || pair[0].namespace != pair[1].namespace)
        );

        definition_unit_crosswalks.sort_by_key(|row| row.definition);
        assert!(
            definition_unit_crosswalks
                .windows(2)
                .all(|pair| pair[0].definition != pair[1].definition)
        );
        assert_eq!(
            definition_unit_crosswalks
                .iter()
                .map(|row| &row.unit)
                .collect::<BTreeSet<_>>()
                .len(),
            definition_unit_crosswalks.len(),
            "one parsed unit may map to only one resolution definition"
        );

        deferred_member_owners.sort_unstable();
        assert!(
            deferred_member_owners
                .windows(2)
                .all(|pair| pair[0].definition != pair[1].definition)
        );

        name_lookups.sort_unstable();
        name_lookups.dedup();
        declared_type_relations.sort_unstable();
        relation_members.sort_unstable();
        for members in relation_members.chunk_by(|left, right| left.relation == right.relation) {
            assert!(members.iter().enumerate().all(|(position, member)| {
                usize::try_from(member.position).expect("relation member position must fit usize")
                    == position
            }));
        }
        assert_eq!(
            relation_members
                .iter()
                .map(|member| member.definition)
                .collect::<BTreeSet<_>>()
                .len(),
            relation_members.len(),
            "one definition may belong to only one declared type relation"
        );

        declared_root_routes.sort_unstable();
        assert!(
            declared_root_routes
                .windows(2)
                .all(|pair| pair[0] < pair[1]),
            "declared root routes must be unique and canonical"
        );

        reference_lookup_identities.sort_unstable_by_key(|row| row.reference);
        assert!(
            reference_lookup_identities
                .windows(2)
                .all(|pair| pair[0].reference != pair[1].reference),
            "one root lookup identity per source reference is required"
        );

        rust_reverse_gap_candidates.sort_unstable();
        rust_reverse_gap_candidates.dedup();

        structural_trait_impls.sort_unstable();
        trait_implementations.sort_unstable();
        inherent_implementations.sort_unstable();
        assert!(
            inherent_implementations
                .windows(2)
                .all(|pair| pair[0].relation != pair[1].relation),
            "one declared type relation lowers to one inherent implementation"
        );
        assert!(
            trait_implementations
                .windows(2)
                .all(|pair| pair[0].relation != pair[1].relation),
            "one declared type relation lowers to one trait implementation"
        );

        root_import_provenance.sort_unstable();
        assert!(
            root_import_provenance
                .windows(2)
                .all(|pair| pair[0].token != pair[1].token),
            "one source provenance row per actual import token"
        );
        assert!(
            root_import_provenance
                .iter()
                .all(|row| row.start_byte <= row.end_byte)
        );

        package_references.sort_unstable();
        for rows in package_references.windows(2) {
            if rows[0].token == rows[1].token {
                assert_eq!(
                    (
                        rows[0].domain,
                        rows[0].root_scope,
                        rows[0].namespace,
                        rows[0].lookup,
                        rows[0].choice,
                    ),
                    (
                        rows[1].domain,
                        rows[1].root_scope,
                        rows[1].namespace,
                        rows[1].lookup,
                        rows[1].choice,
                    ),
                    "package-reference token must identify one root/namespace/lookup group: {rows:?}"
                );
            }
        }
        let mut package_reference_sites = BTreeSet::new();
        for row in &package_references {
            assert!(
                package_reference_sites.insert((row.reference, row.namespace)),
                "package-reference metadata duplicates one reference namespace: {row:?}"
            );
        }
        package_members.sort_unstable();
        assert!(
            package_members
                .windows(2)
                .all(|rows| (rows[0].token, rows[0].definition)
                    != (rows[1].token, rows[1].definition))
        );
        package_routes.sort_unstable_by_key(|route| route.root_scope);
        assert!(
            package_routes
                .windows(2)
                .all(|pair| pair[0].root_scope != pair[1].root_scope)
        );
        go_package_imports.sort_unstable();
        assert!(
            go_package_imports
                .windows(2)
                .all(|rows| rows[0].definition != rows[1].definition)
        );
        assert!(
            go_package_imports
                .iter()
                .all(|row| row.start_byte <= row.end_byte)
        );
        Self {
            root_imports,
            additional_definition_namespaces,
            definition_unit_crosswalks,
            deferred_member_owners,
            name_lookups,
            declared_type_relations,
            relation_members,
            declared_root_routes,
            root_import_provenance,
            package_references,
            reference_execution_contexts,
            lexical_package_contexts,
            package_members,
            package_routes,
            go_package_imports,
            reference_lookup_identities,
            rust_reverse_gap_candidates,
            structural_trait_impls,
            trait_implementations,
            inherent_implementations,
            shared_language,
        }
    }
}

/// Declaration-value identities can own bodies without inventing lexical names.
pub fn anonymous_callable_declarations(
    facts: &FileResolutionFacts,
    mut has_identifier: impl FnMut(ResolutionSiteId) -> bool,
) -> brokk_bifrost_core::hash::HashSet<ResolutionSiteId> {
    facts.declaration_values.iter().filter(|row| {
        row.kind == brokk_bifrost_core::analyzer::resolution_facts::ResolutionDeclarationValueKind::Callable
            && !has_identifier(row.declaration)
    }).map(|row| row.declaration).collect()
}

pub fn authored_declaration_sites(
    facts: &FileResolutionFacts,
    sites: &BTreeMap<ResolutionSiteId, &ResolutionSiteFact>,
) -> BTreeSet<ResolutionSiteId> {
    let mut declarations = facts
        .identifiers
        .iter()
        .filter(|identifier| identifier.role == ResolutionIdentifierRole::Declaration)
        .map(|identifier| identifier.site)
        .collect::<BTreeSet<_>>();
    for declaration in anonymous_callable_declarations(facts, |site| {
        facts
            .identifiers
            .iter()
            .any(|identifier| identifier.site == site)
    }) {
        assert_eq!(
            sites[&declaration].kind,
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::CallableDeclaration
        );
        declarations.insert(declaration);
    }
    for &declaration in &facts.route_owned_module_declarations {
        assert_eq!(
            sites[&declaration].kind,
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::ModuleDeclaration
        );
        declarations.insert(declaration);
    }
    declarations
}

pub fn validate_scope_forest(
    scopes: &brokk_bifrost_core::hash::HashMap<ResolutionScopeId, ResolutionScopeFact>,
) {
    for scope in scopes.values() {
        if let Some(parent_id) = scope.parent {
            let parent = scopes
                .get(&parent_id)
                .unwrap_or_else(|| panic!("scope {} names unknown parent {parent_id}", scope.id));
            assert!(
                parent.start_byte <= scope.start_byte && scope.end_byte <= parent.end_byte,
                "child scope must be contained by its parent: {scope:?}, {parent:?}"
            );
        }
        let mut cursor = Some(scope.id);
        let mut visited = std::collections::HashSet::new();
        while let Some(id) = cursor {
            assert!(visited.insert(id), "resolution scope parent cycle at {id}");
            cursor = scopes
                .get(&id)
                .unwrap_or_else(|| panic!("unknown resolution scope {id}"))
                .parent;
        }
    }
}

pub fn lookup_scope_parent(
    scope: ResolutionScopeFact,
    continuations: &brokk_bifrost_core::hash::HashMap<ResolutionScopeId, Option<ResolutionScopeId>>,
) -> Option<ResolutionScopeId> {
    if scope.inheritance
        == brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeInheritance::Root
    {
        None
    } else {
        continuations
            .get(&scope.id)
            .copied()
            .unwrap_or(scope.parent)
    }
}

pub fn validate_scope_continuations(
    scopes: &brokk_bifrost_core::hash::HashMap<ResolutionScopeId, ResolutionScopeFact>,
    continuations: &brokk_bifrost_core::hash::HashMap<ResolutionScopeId, Option<ResolutionScopeId>>,
) {
    use brokk_bifrost_core::analyzer::resolution_facts::{
        ResolutionScopeInheritance, find_scope_in_chain,
    };
    for (&scope, &parent) in continuations {
        let source = scopes.get(&scope).expect("continuation scope must exist");
        if let Some(parent) = parent {
            assert!(
                source.inheritance != ResolutionScopeInheritance::Root,
                "root scope cannot continue lookup: {source:?}"
            );
            assert!(
                find_scope_in_chain(source.parent, |id| scopes[&id].parent, |id| id == parent)
                    .is_some(),
                "continuation must name a strict containment ancestor: {source:?}, {parent:?}"
            );
        }
    }
}

/// Check the source proof for canonical slots and exact write attachments.
/// These inputs are consumed in memory; only their ordinary lexical/typed
/// effects are published. Runtime definition projection is a later consumer.
pub fn validate_binding_facts(facts: &FileResolutionFacts) {
    use brokk_bifrost_core::analyzer::resolution_facts::{
        ResolutionBinderKind, ResolutionSiteKind,
    };
    if facts.binding_slots.is_empty()
        && facts.binding_events.is_empty()
        && facts.binding_directives.is_empty()
    {
        return;
    }
    let sites = facts
        .sites
        .iter()
        .map(|site| (site.id, site))
        .collect::<HashMap<_, _>>();
    let identifiers = facts
        .identifiers
        .iter()
        .map(|identifier| (identifier.site, identifier))
        .collect::<HashMap<_, _>>();
    let binders = facts
        .binders
        .iter()
        .map(|binder| (binder.declaration, binder.scope))
        .collect::<HashMap<_, _>>();
    let aliases = facts
        .binders
        .iter()
        .filter_map(|binder| match binder.kind {
            ResolutionBinderKind::Alias { target } => Some((binder.scope, target)),
            _ => None,
        })
        .collect::<std::collections::HashSet<_>>();
    let mut slots = std::collections::HashSet::new();
    let mut keys = std::collections::HashSet::new();
    for slot in &facts.binding_slots {
        assert!(
            slots.insert(slot.declaration),
            "duplicate binding slot: {slot:?}"
        );
        let site = sites[&slot.declaration];
        let identifier = identifiers[&slot.declaration];
        assert_eq!(site.kind, ResolutionSiteKind::BindingSlotDeclaration);
        assert_eq!(identifier.role, ResolutionIdentifierRole::Declaration);
        assert_eq!(identifier.namespace, ResolutionNamespace::Value);
        assert!(
            keys.insert((site.scope, identifier.name, identifier.namespace)),
            "duplicate slot identity: {slot:?}"
        );
        assert_eq!(
            binders.get(&slot.declaration),
            Some(&site.scope),
            "slot needs a canonical binder: {slot:?}"
        );
    }
    for (ordinal, event) in facts.binding_events.iter().enumerate() {
        assert_eq!(
            usize::try_from(event.ordinal).expect("event ordinal fits usize"),
            ordinal
        );
        assert!(
            slots.contains(&event.slot),
            "event must target a canonical slot: {event:?}"
        );
        let slot = sites[&event.slot];
        let target = sites[&event.target];
        let identifier = identifiers[&event.target];
        assert_eq!(target.kind, ResolutionSiteKind::ValueReference);
        assert_eq!(identifier.role, ResolutionIdentifierRole::Reference);
        assert_eq!(identifier.namespace, ResolutionNamespace::Value);
        assert_eq!(identifier.name, identifiers[&event.slot].name);
        if target.scope != slot.scope {
            assert!(
                aliases.contains(&(target.scope, event.slot)),
                "redirected event needs an exact alias proof: {event:?}"
            );
        }
        if let Some(authored) = event.authored_declaration {
            assert_eq!(
                identifiers[&authored].role,
                ResolutionIdentifierRole::Declaration
            );
            assert_eq!(identifiers[&authored].name, identifier.name);
        }
    }
    if !facts.binding_event_timings.is_empty() {
        assert_eq!(
            facts.binding_events.len(),
            facts.binding_event_timings.len()
        );
        for (event, timing) in facts
            .binding_events
            .iter()
            .zip(&facts.binding_event_timings)
        {
            assert_eq!(event.ordinal, timing.event);
            assert!(timing.entry_byte <= timing.commit_byte);
            assert!(
                facts
                    .scopes
                    .iter()
                    .any(|scope| scope.id == timing.execution_scope)
            );
        }
    }
    for observation in &facts.binding_observations {
        assert_eq!(
            identifiers[&observation.reference].role,
            ResolutionIdentifierRole::Reference
        );
        assert_eq!(
            sites[&observation.reference].scope,
            observation.execution_scope
        );
    }
    for directive in &facts.binding_directives {
        let identifier = identifiers[&directive.reference];
        assert_eq!(identifier.role, ResolutionIdentifierRole::Reference);
        if let Some(target) = directive.target {
            assert!(slots.contains(&target));
            assert_eq!(identifiers[&target].name, identifier.name);
        } else {
            assert!(
                facts.gaps.iter().any(|gap| gap.site == directive.reference),
                "unresolved directive needs an explicit frontier: {directive:?}"
            );
        }
    }
}

pub fn assert_declaration_identifier(identifier: &PositionedIdentifierFact) {
    assert_eq!(identifier.role, ResolutionIdentifierRole::Declaration);
}
