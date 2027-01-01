//! Exhaustive, bounded collection of Java invocation candidates.
use super::*;
use brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtractionKind;
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::{
    SemanticModelOverlayDisposition, owner_declaration,
};

// Charge expanded output before invoking TypeRef::substitute, whose variable
// arm clones the whole binding without applying its depth limit to that clone.
// One invocation uses at most five budgets (family, root bindings, conversion
// ancestry, selection, and its candidate helper), so their combined cap is
// 5 * 32,768 charged nodes, including repeated copies.
pub(super) struct ExpansionBudget<'a> {
    remaining: usize,
    limit_reached: bool,
    cancellation: Option<&'a CancellationToken>,
}

impl<'a> ExpansionBudget<'a> {
    pub(super) fn new(cancellation: Option<&'a CancellationToken>) -> Self {
        Self {
            remaining: 32_768,
            limit_reached: false,
            cancellation,
        }
    }

    pub(super) fn charge(
        &mut self,
        term: &TypeRef,
        bindings: Option<&std::collections::HashMap<String, TypeRef>>,
    ) -> Option<()> {
        let mut pending = vec![(term, bindings, 64u8)];
        while let Some((ty, substitutions, depth)) = pending.pop() {
            if depth == 0 || self.remaining == 0 {
                self.limit_reached = true;
                return None;
            }
            if self
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                return None;
            }
            self.remaining -= 1;
            let next = depth - 1;
            match ty {
                TypeRef::TypeParameter { name } if substitutions.is_some() => {
                    // Simultaneous substitution: do not substitute within the value.
                    pending.push((substitutions?.get(name)?, None, next));
                }
                TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                    if arguments.len() > self.remaining.saturating_sub(pending.len()) {
                        self.limit_reached = true;
                        return None;
                    }
                    pending.extend(arguments.iter().map(|arg| (arg, substitutions, next)));
                }
                TypeRef::Array { element }
                | TypeRef::Slice { element }
                | TypeRef::ByRef { element, .. }
                | TypeRef::Pointer { element }
                | TypeRef::FixedArray { element, .. } => {
                    pending.push((element, substitutions, next))
                }
                TypeRef::Wildcard { bound, .. } => {
                    if let Some(bound) = bound {
                        pending.push((bound, substitutions, next));
                    }
                }
                TypeRef::Tuple { elements } => {
                    if elements.len() > self.remaining.saturating_sub(pending.len()) {
                        self.limit_reached = true;
                        return None;
                    }
                    pending.extend(elements.iter().map(|arg| (arg, substitutions, next)))
                }
                TypeRef::TypeParameter { .. } | TypeRef::Unknown => {}
                // substitute rejects these variants; fail before cloning them too.
                _ => return None,
            }
        }
        Some(())
    }

    pub(super) fn substitute(
        &mut self,
        term: &TypeRef,
        bindings: &std::collections::HashMap<String, TypeRef>,
    ) -> Option<TypeRef> {
        self.charge(term, Some(bindings))?;
        term.substitute(bindings, 64)
    }

    pub(super) fn charge_bindings(
        &mut self,
        bindings: &std::collections::HashMap<String, TypeRef>,
    ) -> Option<()> {
        for value in bindings.values() {
            self.charge(value, None)?;
        }
        Some(())
    }
}

// A classfile interface has Object in its superclass slot, but this is not
// a Java superinterface edge. It must not participate in override reachability.
fn is_interface_object_slot(
    owner_kind: JvmExternalTypeKind,
    kind: HierarchyKind,
    name: &str,
) -> bool {
    owner_kind == JvmExternalTypeKind::Interface
        && matches!(kind, HierarchyKind::Extends)
        && name == "java.lang.Object"
}

// Call only after charge(term, None) has bounded its size and depth.
pub(super) fn all_variables_bound(
    term: &TypeRef,
    bindings: &std::collections::HashMap<String, TypeRef>,
) -> bool {
    let mut pending = vec![term];
    while let Some(term) = pending.pop() {
        match term {
            TypeRef::TypeParameter { name } if !bindings.contains_key(name) => return false,
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                pending.extend(arguments)
            }
            TypeRef::Array { element }
            | TypeRef::Slice { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::FixedArray { element, .. } => pending.push(element),
            TypeRef::Wildcard { bound, .. } => pending.extend(bound.as_deref()),
            TypeRef::Tuple { elements } => pending.extend(elements),
            _ => {}
        }
    }
    true
}

// This collector handles method invocations. A constructor may be authored
// under the same short name but cannot be a method candidate or family proof.
fn method_invocation_kind(
    kind: brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbolKind,
) -> bool {
    kind != brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbolKind::Constructor
        && brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::symbol_kind_is_callable(kind)
}

struct Candidate {
    owner: String,
    owner_id: String,
    certified_self_return: bool,
    interface: bool,
    implicit_object: bool,
    shape: JvmExternalCallShape,
}

// Source-produced bounds are usable only when the audited JDK source producer
// certified the owner's hierarchy and every omitted fact. An empty bound list
// then means Object; an empty class-file constraint list never proves that.
fn source_erased_term(
    term: &TypeRef,
    owner: &TypeFact,
    signature: &brokk_bifrost_analysis::analyzer::semantic_model::Signature,
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    depth: usize,
) -> Option<TypeRef> {
    if depth == 0 {
        return None;
    }
    match normalize_jvm_model_type_ref(Some(overlay), term) {
        TypeRef::Named { name, .. } => Some(TypeRef::named(name)),
        TypeRef::Array { element } => Some(TypeRef::Array {
            element: Box::new(source_erased_term(
                &element,
                owner,
                signature,
                overlay,
                depth - 1,
            )?),
        }),
        TypeRef::TypeParameter { name } if signature.type_parameters.contains(&name) => {
            // Source producers certify the complete method-bound list; classfile
            // methods take the descriptor path instead of inferring bounds.
            let bounds = signature.bounds.as_ref()?;
            let mut matching = bounds.iter().filter(|bound| matches!(&bound.subject, TypeRef::TypeParameter { name: subject } if subject == &name));
            let bound = matching.next();
            // Source attachment can disagree with the binary on intersection
            // bounds (#17522). Do not infer an erased descriptor from it.
            if matching.next().is_some() {
                return None;
            }
            match bound {
                Some(bound) => source_erased_term(
                    &bound.bound.trait_type,
                    owner,
                    signature,
                    overlay,
                    depth - 1,
                ),
                None => Some(TypeRef::named("java.lang.Object".to_owned())),
            }
        }
        TypeRef::TypeParameter { name } if owner.type_parameters.contains(&name) => {
            let mut constraints = owner
                .type_parameter_constraints
                .iter()
                .filter(|constraint| constraint.parameter == name);
            let Some(constraint) = constraints.next() else {
                return Some(TypeRef::named("java.lang.Object".to_owned()));
            };
            if constraints.next().is_some() {
                return None;
            }
            let [bound] = constraint.constraint.referenced_types.as_slice() else {
                return None;
            };
            source_erased_term(bound, owner, signature, overlay, depth - 1)
        }
        _ => None,
    }
}

fn certified_source_erasure(
    declaring: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    member: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    owner: &TypeFact,
    signature: &brokk_bifrost_analysis::analyzer::semantic_model::Signature,
) -> bool {
    declaring.provenance.completeness
        == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness::Complete
        && is_exact_jdk_source_archive(
            &declaring.provenance.producer,
            declaring.provenance.extraction.as_ref(),
        )
        && (signature.type_parameters.is_empty()
            || is_exact_jdk_source_archive(
                &member.provenance.producer,
                member.provenance.extraction.as_ref(),
            ))
        && owner
            .jvm_inventory
            .as_ref()
            .map_or(owner.callable_surface_complete, |inventory| {
                inventory.supertypes_complete
            })
}

pub(super) fn same_certified_erasure(
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    selected: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    own: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    ancestor: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    rival: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol;
    let digest = &own.provenance.pack_digest;
    if [selected, ancestor, rival]
        .iter()
        .any(|symbol| &symbol.provenance.pack_digest != digest)
    {
        return false;
    }
    let erased = |ty: &SemanticModelSymbol, method: &SemanticModelSymbol| {
        let fact = owner_declaration(overlay.active_models()?, ty)?;
        certified_erased_descriptor(
            ty,
            method,
            &fact,
            method.structured_signature.as_ref()?,
            overlay,
        )
        .map(|(args, _)| args)
    };
    erased(ancestor, rival).is_some_and(|args| erased(selected, own) == Some(args))
}

fn certified_erased_descriptor(
    declaring: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    member: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    owner: &TypeFact,
    signature: &brokk_bifrost_analysis::analyzer::semantic_model::Signature,
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
) -> Option<(Vec<TypeRef>, Option<TypeRef>)> {
    let extraction = declaring.provenance.extraction.as_ref()?;
    if matches!(
        extraction.kind,
        ArtifactExtractionKind::JdkJmodSet | ArtifactExtractionKind::JavaClassJar
    ) {
        if !matches!(
            declaring.provenance.producer.as_str(),
            "bifrost-jdk-jmods" | "bifrost-java-jar" | "bifrost-jvm-dependency"
        ) {
            return None;
        }
        let locator = Locator::Artifact {
            path: member.locator_path.clone()?,
            symbol: member.locator_symbol.clone()?,
        };
        return crate::analyzer::jvm::java_artifact::erased_class_method_descriptor(&locator, 64);
    }
    if !certified_source_erasure(declaring, member, owner, signature) {
        return None;
    }
    let parameters = signature
        .parameters
        .iter()
        .map(|p| source_erased_term(&p.r#type, owner, signature, overlay, 64))
        .collect::<Option<Vec<_>>>()?;
    let returns = match &signature.returns {
        Some(ty) => Some(source_erased_term(ty, owner, signature, overlay, 64)?),
        None => None,
    };
    Some((parameters, returns))
}

// A Declared ID is meaningful only in its declaring provider. The producer
// emits it after proving that the return references this exact local type.
fn declared_self_return(returns: Option<&TypeRef>, owner_id: &str) -> bool {
    matches!(returns, Some(TypeRef::Declared { id, arguments, .. })
        if id == owner_id && arguments.is_empty())
}

fn scoped_self_covariance(
    graph: &std::collections::HashMap<String, Vec<String>>,
    descendant: &str,
    descendant_id: &str,
    descendant_return: Option<&TypeRef>,
    ancestor: &str,
    ancestor_id: &str,
    ancestor_return: Option<&TypeRef>,
) -> bool {
    reaches(graph, descendant, ancestor)
        && declared_self_return(descendant_return, descendant_id)
        && declared_self_return(ancestor_return, ancestor_id)
}

fn owner_key(
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
) -> String {
    format!("{}\0{}", symbol.provenance.pack_digest, symbol.id)
}

// The collection bound also bounds this walk. The graph must be complete
// before this predicate can prove that one declaration overrides another.
fn reaches(graph: &std::collections::HashMap<String, Vec<String>>, from: &str, to: &str) -> bool {
    let mut pending = graph.get(from).cloned().unwrap_or_default();
    let mut visited = std::collections::HashSet::new();
    while let Some(owner) = pending.pop() {
        if owner == to {
            return true;
        }
        if visited.insert(owner.clone()) {
            pending.extend(graph.get(&owner).into_iter().flatten().cloned());
        }
    }
    false
}

// Only a certified, non-generic reference widening proves covariance. Equal
// returns (including void and primitives) need no hierarchy query.
fn return_substitutable(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    access_package: &str,
    child: Option<&TypeRef>,
    parent: Option<&TypeRef>,
    cancellation: Option<&CancellationToken>,
) -> bool {
    if child.into_iter().chain(parent).any(|term| {
        certify_declared_terms(surface, recorder, access_package, term, cancellation).is_none()
    }) {
        return false;
    }
    if child == parent {
        return true;
    }
    let (Some(child), Some(parent)) = (child, parent) else {
        return false;
    };
    let plain_reference = |ty: &TypeRef| match ty {
        TypeRef::Named {
            name, arguments, ..
        }
        | TypeRef::Declared {
            id: name,
            arguments,
            ..
        } => {
            arguments.is_empty()
                && brokk_bifrost_jvm::java::primitives::primitive_for_name(name).is_none()
        }
        _ => false,
    };
    if !plain_reference(child) || !plain_reference(parent) {
        return false;
    }
    let Some(graph) = certify_conversion_ancestry(
        surface,
        recorder,
        access_package,
        &[child.clone(), parent.clone()],
        cancellation,
    ) else {
        return false;
    };
    surface
        .with_invocation_conversion_graph(graph)
        .java_nominal_widening(child, parent)
        == Ok(true)
}

// Published source JARs are not compiler inputs: processors may add methods
// or even hide an apparent absence. Only the dependency adapter's merged
// source-set with an independently complete binary inventory closes them.
fn source_jar_callable_has_binary_authority(
    extraction: Option<&brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtraction>,
    family_complete: bool,
) -> bool {
    !extraction
        .is_some_and(|extraction| matches!(extraction.kind, ArtifactExtractionKind::JavaSourceJar))
        || family_complete
}

fn source_jar_owner_has_binary_authority(
    producer: &str,
    extraction: Option<&brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtraction>,
    inventory: Option<&brokk_bifrost_analysis::analyzer::semantic_model::JvmOwnerInventory>,
) -> bool {
    let Some(extraction) = extraction else {
        return true;
    };
    if !matches!(extraction.kind, ArtifactExtractionKind::JavaSourceJar) {
        return true;
    }
    producer == "bifrost-jvm-dependency"
        && matches!(
            extraction.inputs,
            brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtractionInputs::SourceSet { .. }
        )
        && inventory
            .is_some_and(|inventory| inventory.callables_complete && inventory.supertypes_complete)
}

// Certify that the normal classpath-selected declaration is the same
// activated provider record that the family traversal is about to consume.
pub(super) fn certified_pack_owner(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    declaring: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    access_package: &str,
) -> Option<()> {
    let selected = surface.certified_hit(recorder, &declaring.qualified_name, access_package)?;
    // The projected package is ambiguous for nested names; only public
    // owners have package-independent accessibility.
    if selected.visibility != JvmVisibility::Public {
        return None;
    }
    let JvmExternalDeclarationSource::SemanticPack {
        pack_id,
        declaration_id,
        jdk,
        ..
    } = &selected.source
    else {
        return None;
    };
    if declaration_id != &declaring.id || pack_id != &declaring.provenance.pack_id {
        return None;
    }
    if declaring
        .provenance
        .extraction
        .as_ref()
        .is_some_and(|extraction| matches!(extraction.kind, ArtifactExtractionKind::JavaSourceJar))
    {
        let active = surface.active_models.as_ref()?;
        let fact = owner_declaration(active, declaring)?;
        if !source_jar_owner_has_binary_authority(
            &declaring.provenance.producer,
            declaring.provenance.extraction.as_ref(),
            fact.jvm_inventory.as_ref(),
        ) {
            return None;
        }
    }
    if *jdk {
        let matched = &declaring.provenance.activation.matched_evidence;
        let exact_publication = surface.selected_jdk_publication_matches(declaring);
        let exact_artifact = surface
            .selected_jdk_identity
            .as_ref()
            .is_some_and(|expected| surface.identity_matches_symbol(expected, declaring));
        if matched.ecosystem != "jdk" || !(exact_publication || exact_artifact) {
            return None;
        }
    }
    Some(())
}

// A dotted model name does not say where the package ends and nesting
// begins. If the access package is a prefix, the owner could be nested in
// that package, so an omitted package-private source member may be visible.
// For the unnamed package every dotted owner could be a nested type: JDK
// source shards do not retain whether the archive used module-prefixed or
// flat layout, so their shard name and source path cannot prove otherwise.
pub(super) fn source_owner_may_share_package(owner: &str, access_package: &str) -> bool {
    access_package.is_empty()
        || owner
            .strip_prefix(access_package)
            .is_some_and(|rest| rest.starts_with('.'))
}

/// Whether a value declaration in `owner_name` can be selected by a caller in
/// `access_package`. Private declarations are never visible outside their
/// declaring class. A package-private declaration is visible only inside its
/// package; the projected owner name may hide where its package ends, so
/// `source_owner_may_share_package` admits a denial only when the caller's
/// package provably differs. Public and protected declarations stay
/// competitors because a subclass may reach them.
fn value_rival_is_accessible(member: &MemberFact, owner_name: &str, access_package: &str) -> bool {
    match member.visibility {
        Visibility::Private => false,
        Visibility::Package => source_owner_may_share_package(owner_name, access_package),
        Visibility::Public
        | Visibility::Protected
        | Visibility::Internal
        | Visibility::ProtectedInternal => true,
    }
}

// The dependency adapter rewrites the producer name after composition. Its
// verified extraction is Single only for one source ZIP; mixed inputs are a
// SourceSet, even when the source pack supplied the retained extraction kind.
pub(super) fn is_exact_jdk_source_archive(
    producer: &str,
    extraction: Option<&brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtraction>,
) -> bool {
    matches!(producer, "bifrost-jdk-source-zip" | "bifrost-jvm-dependency")
        && extraction.is_some_and(|e| {
            matches!(&e.kind, ArtifactExtractionKind::JdkSourceZip)
                && matches!(&e.inputs, brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtractionInputs::Single { .. })
        })
}

fn scoped_source_owner_complete(
    producer: &str,
    extraction: Option<&brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtraction>,
    callable_and_hierarchy_complete: bool,
    declaring_package: &str,
    access_package: &str,
) -> bool {
    is_exact_jdk_source_archive(producer, extraction)
        && callable_and_hierarchy_complete
        && declaring_package != access_package
}

fn owner_accounting_allows_proof(
    complete: bool,
    requires_receipt: bool,
    named_losses: bool,
) -> bool {
    complete && (!requires_receipt || named_losses)
}

// A complete provider must also account for every required loss receipt,
// and no loss may touch this declaration or queried family.
pub(super) fn owner_inventory_intact(
    surface: &JvmExternalDeclarations<'_>,
    declaring: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    member: Option<&str>,
) -> bool {
    owner_records_accounted(surface, declaring, member)
        && declaring.provenance.completeness
            == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness::Complete
}

fn owner_records_accounted(
    surface: &JvmExternalDeclarations<'_>,
    declaring: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    member: Option<&str>,
) -> bool {
    let Some(overlay) = &surface.packs else {
        return false;
    };
    if overlay.gapped(&declaring.qualified_name).is_some()
        || member.is_some_and(|name| {
            overlay
                .gapped_member_surface(&declaring.qualified_name, name)
                .is_some()
        })
    {
        return false;
    }
    owner_accounting_allows_proof(
        true,
        overlay.pack_requires_loss_receipt(&declaring.provenance.pack_digest),
        overlay.pack_names_every_loss(&declaring.provenance.pack_digest),
    )
}

// Public name lookup establishes the root; subsequent hierarchy reads must
// use its exact provider and original record, including redacted edges.
fn public_owner_hierarchy(
    recorder: &QueryGapRecorder<'_>,
    active: &brokk_bifrost_analysis::analyzer::semantic_model::runtime::ResolvedActiveSemanticModels,
    declaring: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
) -> Option<std::sync::Arc<TypeFact>> {
    let provider = jvm_external_provider_id(&declaring.provenance.pack_digest);
    let mut matches = family_read_result(
        recorder,
        brokk_bifrost_analysis::analyzer::store::active_models::provider_hierarchy_owners(
            active,
            &provider,
            &declaring.id,
            "java",
        ),
    )?
    .into_iter();
    let found = matches.next()?;
    if matches.next().is_some()
        || found.record.jvm_hierarchy_only.is_some()
        || found.shard.manifest.semantic_sha256 != declaring.provenance.pack_digest
    {
        return None;
    }
    Some(found.record.clone())
}

// A Declared edge ID is local to the provider containing the edge. A global
// overlay match with the same ID cannot fill a missing provider-local row.
fn local_edge_owner(
    recorder: &QueryGapRecorder<'_>,
    active: &brokk_bifrost_analysis::analyzer::semantic_model::runtime::ResolvedActiveSemanticModels,
    declaring: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    id: &str,
) -> Option<
    brokk_bifrost_analysis::analyzer::store::active_models::ActivatedSemanticModelRecord<TypeFact>,
> {
    let provider = jvm_external_provider_id(&declaring.provenance.pack_digest);
    let mut owners = family_read_result(
        recorder,
        brokk_bifrost_analysis::analyzer::store::active_models::provider_hierarchy_owners(
            active, &provider, id, "java",
        ),
    )?
    .into_iter();
    let owner = owners.next()?;
    if owners.next().is_some()
        || owner.record.id != id
        || owner.shard.manifest.semantic_sha256 != declaring.provenance.pack_digest
        || owner.shard.manifest.language != declaring.language
    {
        return None;
    }
    Some(owner)
}

fn constructor_binary_origin_allowed(
    language: &str,
    schema: u32,
    producer: &str,
    version: &str,
    extraction: Option<&brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtraction>,
) -> bool {
    language == "java"
        && binary_witness_identity(schema, producer, version)
        && extraction.is_some_and(|extraction| {
            matches!(
                extraction.kind,
                ArtifactExtractionKind::JavaClassJar | ArtifactExtractionKind::JdkJmodSet
            )
        })
}

// The fallback barrier must be armed before a provider read can fail or
// produce ambiguous owners; neither outcome proves an ordinary family.
fn unique_constructor_scoped_owner<T>(
    affected: &mut bool,
    recorder: &QueryGapRecorder<'_>,
    read: impl FnOnce() -> Result<Vec<T>, brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen>,
) -> Option<T> {
    *affected = true;
    let [owner] =
        <Vec<T> as TryInto<[T; 1]>>::try_into(family_read_result(recorder, read())?).ok()?;
    Some(owner)
}

/// The selected spellings and caller package one hierarchy value proof asks
/// about.
pub(crate) struct ValueProofRequest<'a> {
    pub(crate) provider: &'a str,
    pub(crate) owner_name: &'a str,
    pub(crate) name: &'a str,
    pub(crate) family_name: &'a str,
    pub(crate) access_package: &'a str,
}

/// Prove that no value with this selected spelling can compete with an
/// owner-local callable. Read the original provider-scoped hierarchy, including
/// redacted owners, and refuse on any open inventory, guard, or unresolved edge.
/// A value the caller cannot access cannot compete with the callable.
pub(super) fn hierarchy_has_no_value(
    active: &brokk_bifrost_analysis::analyzer::semantic_model::runtime::ResolvedActiveSemanticModels,
    recorder: &QueryGapRecorder<'_>,
    request: ValueProofRequest<'_>,
    cancellation: &CancellationToken,
) -> (bool, bool) {
    let ValueProofRequest {
        provider,
        owner_name,
        name,
        family_name,
        access_package,
    } = request;
    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelMatchDisposition;
    let find_named = |name: &str| {
        let found = active.types_named(name);
        if matches!(found.disposition, SemanticModelMatchDisposition::Open(_)) {
            return None;
        }
        let mut records = found.records.into_iter().filter(|record| {
            record.shard.inventory_provider_id() == provider && record.record.name == name
        });
        let record = records.next()?;
        if records.next().is_some() {
            return None;
        }
        let originals = family_read_result(
            recorder,
            brokk_bifrost_analysis::analyzer::store::active_models::provider_hierarchy_owners(
                active,
                provider,
                &record.record.id,
                "java",
            ),
        )?;
        let [original] = <Vec<_> as TryInto<[_; 1]>>::try_into(originals).ok()?;
        Some(original)
    };
    let Some(root) = find_named(owner_name) else {
        return (false, false);
    };
    let root_id = root.record.id.clone();
    let mut pending = vec![root];
    let mut family_complete = true;
    let mut seen = std::collections::HashSet::new();
    let mut found_hidden = false;
    let mut edges_seen = 0usize;
    while let Some(owner) = pending.pop() {
        if cancellation.is_cancelled() {
            return (false, false);
        }
        if !seen.insert(owner.record.id.clone()) {
            continue;
        }
        if seen.len() > MAX_MEMBER_SURFACE_OWNERS {
            record_fixed_limit(recorder);
            return (false, false);
        }
        if owner.shard.inventory_provider_id() != provider
            || owner.shard.manifest.schema_version < 48
            || owner.shard.approximate()
            || !owner
                .shard
                .independently_enumerates_jvm_owner(&owner.record)
            || owner.record.guard.is_some()
        {
            return (false, false);
        }
        let digest = &owner.shard.manifest.semantic_sha256;
        if !owner_accounting_allows_proof(
            owner.shard.completeness()
                == brokk_bifrost_analysis::analyzer::semantic_model::Completeness::Complete,
            active.packs_requiring_loss_receipt.contains(digest),
            active.packs_naming_every_loss.contains(digest),
        ) || active
            .gapped_member_surface(&owner.record.name, name)
            .is_some()
            || active
                .gapped_member_surface(&owner.record.name, family_name)
                .is_some()
        {
            return (false, false);
        }
        let Some(inventory) = owner.record.jvm_inventory.as_ref() else {
            return (false, false);
        };
        if !inventory.values_complete || !inventory.supertypes_complete {
            return (false, false);
        }
        found_hidden |= owner.record.jvm_hierarchy_only.is_some();
        family_complete &= inventory.callables_complete;
        if guard_read_result(recorder, brokk_bifrost_analysis::analyzer::store::active_models::owner_has_guarded_named_member_bounded(
            active, &owner, name, 4096, cancellation,
        )) != Some(false) { return (false, false); }
        if family_name != name && guard_read_result(recorder, brokk_bifrost_analysis::analyzer::store::active_models::owner_has_guarded_named_member_bounded(
            active, &owner, family_name, 4096, cancellation,
        )) != Some(false) { family_complete = false; }
        let Some(members) = bounded_family_read_result(
            recorder,
            brokk_bifrost_analysis::analyzer::store::active_models::owner_provider_members_bounded(
                active, &owner, 4096,
            ),
        ) else {
            return (false, false);
        };
        if members.iter().any(|member| {
            (member.name == name || member.aliases.iter().any(|alias| alias == name))
                && !matches!(
                    member.member_kind,
                    MemberKind::Constructor | MemberKind::Method | MemberKind::Function
                )
                && value_rival_is_accessible(member, &owner.record.name, access_package)
        }) {
            return (false, false);
        }
        // A binding proof requires the complete positive family: exactly one
        // owner-local member of this name and no inherited member of the same
        // name, including aliases. A hidden guard or open callable inventory
        // leaves this proof unavailable without changing the value proof.
        let family: Vec<_> = members
            .iter()
            .filter(|member| {
                member.name == family_name
                    || member.aliases.iter().any(|alias| alias == family_name)
            })
            .collect();
        if owner.record.id == root_id {
            family_complete &= family.len() == 1
                && matches!(
                    family[0].member_kind,
                    MemberKind::Method | MemberKind::Function
                )
                && !family[0].is_static;
        } else {
            family_complete &= family.is_empty();
        }
        for edge in &inventory.supertypes {
            edges_seen += 1;
            if edges_seen > 4096 {
                record_fixed_limit(recorder);
                return (false, false);
            }
            let target = match &edge.target {
                TypeRef::Declared { id, .. } => {
                    let Some(owners) = family_read_result(recorder,
                        brokk_bifrost_analysis::analyzer::store::active_models::provider_hierarchy_owners(active, provider, id, "java")) else { return (false, false); };
                    let Ok([owner]) = <Vec<_> as TryInto<[_; 1]>>::try_into(owners) else {
                        return (false, false);
                    };
                    owner
                }
                TypeRef::Named { name, .. } => {
                    let Some(owner) = find_named(name) else {
                        return (false, false);
                    };
                    owner
                }
                _ => return (false, false),
            };
            pending.push(target);
        }
    }
    (found_hidden, found_hidden && family_complete)
}

/// Certify the declaring owner's constructor family without traversing its
/// parents. Constructors are never inherited; this capability stays local to
/// one selected provider and does not change the public owner inventory.
pub(super) fn local_constructor_invocation(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    owner_name: &str,
    actuals: &[TypeRef],
    type_arguments: Option<&[TypeRef]>,
    cancellation: &CancellationToken,
) -> (bool, Option<JavaCertifiedInvocation>) {
    let mut affected = false;
    let result = local_constructor_invocation_inner(
        surface,
        recorder,
        owner_name,
        actuals,
        type_arguments,
        cancellation,
        &mut affected,
    );
    if cancellation.is_cancelled() {
        recorder.record_reason(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled);
        (true, None)
    } else {
        (affected, result)
    }
}

fn local_constructor_invocation_inner(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    owner_name: &str,
    actuals: &[TypeRef],
    type_arguments: Option<&[TypeRef]>,
    cancellation: &CancellationToken,
    affected: &mut bool,
) -> Option<JavaCertifiedInvocation> {
    if cancellation.is_cancelled() {
        *affected = true;
        return None;
    }
    // Until the selected owner and its public inventory are known, a read
    // failure cannot establish that the redacted-hierarchy route is irrelevant.
    *affected = true;
    let selected = surface.certified_hit(recorder, owner_name, "")?;
    let JvmExternalDeclarationSource::SemanticPack {
        declaration_id,
        pack_id,
        ..
    } = &selected.source
    else {
        *affected = false;
        return None;
    };
    let overlay = surface.packs.as_ref()?;
    let active = surface.active_models.as_ref()?;
    let found = overlay.symbols_with_id(declaration_id);
    if matches!(found.disposition, SemanticModelOverlayDisposition::Open(_)) {
        return None;
    }
    let mut roots = found
        .records
        .into_iter()
        .filter(|root| surface.admits_pack_symbol(root));
    let root = roots.next()?;
    if roots.next().is_some()
        || root.provenance.ambiguous
        || root.qualified_name != owner_name
        || &root.provenance.pack_id != pack_id
    {
        return None;
    }
    if !owner_inventory_intact(surface, &root, Some("<init>")) {
        *affected = true;
        return None;
    }
    // Older schemas cannot contain hierarchy-only records. A selected pack
    // from that schema cannot have had an edge removed by this projection.
    let mut selected_shards = active
        .shards
        .iter()
        .filter(|shard| shard.manifest.semantic_sha256 == root.provenance.pack_digest)
        .peekable();
    if selected_shards.peek().is_some()
        && selected_shards.all(|shard| shard.manifest.schema_version
            < brokk_bifrost_semantic_model::analyzer::semantic_model::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION)
    {
        *affected = false;
        return None;
    }
    let public = owner_declaration(active, &root)?;
    let Some(public_inventory) = public.jvm_inventory.as_ref() else {
        // Source facts can lack the binary inventory. Only their positive
        // callable coverage rules out a redacted or otherwise open hierarchy.
        *affected = !public.callable_surface_complete;
        return None;
    };
    if public_inventory.supertypes_complete {
        *affected = false;
        return None;
    }
    // Until the exact original proves that no hierarchy was redacted, an
    // unavailable provider read cannot safely use the collapsed fast path.
    let provider = jvm_external_provider_id(&root.provenance.pack_digest);
    let owner = unique_constructor_scoped_owner(affected, recorder, || {
        brokk_bifrost_analysis::analyzer::store::active_models::provider_hierarchy_owners(
            active, &provider, &root.id, "java",
        )
    })?;
    let original_inventory = owner.record.jvm_inventory.as_ref()?;
    if original_inventory.supertypes.len() > MAX_MEMBER_SURFACE_OWNERS
        || public_inventory.supertypes.len() > MAX_MEMBER_SURFACE_OWNERS
    {
        *affected = true;
        record_fixed_limit(recorder);
        return None;
    }
    let mut has_removed_edge = false;
    for edge in &original_inventory.supertypes {
        if cancellation.is_cancelled() {
            *affected = true;
            return None;
        }
        if !public_inventory.supertypes.contains(edge) {
            has_removed_edge = true;
            break;
        }
    }
    if !has_removed_edge {
        *affected = false;
        return None;
    }
    certified_pack_owner(surface, recorder, &root, "")?;
    if !owner_inventory_intact(surface, &root, Some("<init>")) {
        return None;
    }
    // This existing witness ties the binary producer, selected artifact and
    // receipt to the classpath-selected public owner.
    certify_binary_named_parent(surface, recorder, &selected, owner_name)?;
    if !original_inventory.callables_complete {
        return None;
    }
    // Metadata-only activation deliberately carries no whole-pack privacy
    // set. Establish redaction by asking the exact selected provider for an
    // omitted direct parent ID, never by loading or scanning the pack.
    let mut redacted_parent = false;
    for edge in &original_inventory.supertypes {
        if cancellation.is_cancelled() {
            return None;
        }
        if public_inventory.supertypes.contains(edge) {
            match &edge.target {
                TypeRef::Named { name, .. } if !name.is_empty() => {}
                TypeRef::Declared { id, .. } => {
                    let targets = family_read_result(recorder, brokk_bifrost_analysis::analyzer::store::active_models::provider_hierarchy_owners(active, &provider, id, "java"))?;
                    let [target] = targets.as_slice() else {
                        return None;
                    };
                    if target.record.jvm_hierarchy_only.is_some()
                        || target.record.guard.is_some()
                        || target.shard.manifest.semantic_sha256 != root.provenance.pack_digest
                    {
                        return None;
                    }
                }
                _ => return None,
            }
            continue;
        }
        let TypeRef::Declared { id, .. } = &edge.target else {
            return None;
        };
        let hidden = family_read_result(
            recorder,
            brokk_bifrost_analysis::analyzer::store::active_models::hierarchy_only_owners(
                active, &provider, id, "java",
            ),
        )?;
        if let [target] = hidden.as_slice()
            && target.record.guard.is_none()
            && target.shard.manifest.semantic_sha256 == root.provenance.pack_digest
        {
            redacted_parent = true;
        } else {
            return None;
        }
    }
    if !redacted_parent {
        return None;
    }
    if owner.record.jvm_hierarchy_only.is_some()
        || owner.record.guard.is_some()
        || !constructor_binary_origin_allowed(
            &owner.shard.manifest.language,
            owner.shard.manifest.schema_version,
            &owner.shard.manifest.producer.name,
            &owner.shard.manifest.producer.version,
            owner.shard.manifest.extraction.as_ref(),
        )
        || owner.record.type_kind != TypeKind::Class
        || owner.record.is_abstract
        || !owner
            .record
            .jvm_inventory
            .as_ref()
            .is_some_and(|inventory| inventory.callables_complete)
        || owner.shard.manifest.semantic_sha256 != root.provenance.pack_digest
    {
        return None;
    }
    if !family_read_result(
        recorder,
        brokk_bifrost_analysis::analyzer::store::active_models::owner_constructor_family_confined(
            active,
            &owner,
            cancellation,
        ),
    )? {
        return None;
    }
    let members = bounded_family_read_result(
        recorder,
        brokk_bifrost_analysis::analyzer::store::active_models::owner_provider_members_bounded(
            active, &owner, 4096,
        ),
    )?;
    let mut ids = std::collections::HashSet::new();
    if members.iter().any(|member| !ids.insert(&member.id)) {
        return None;
    }
    let constructors = members
        .iter()
        .filter(|member| member.member_kind == MemberKind::Constructor)
        .collect::<Vec<_>>();
    if constructors.len() > MAX_MEMBER_SURFACE_OWNERS {
        record_fixed_limit(recorder);
        return None;
    }
    if constructors.is_empty()
        || constructors.iter().any(|member| {
            member.is_static
                || member.visibility != Visibility::Public
                || !member.callable_family_complete
                || member.signature.is_none()
        })
    {
        return None;
    }
    // Binding generic-owner constraints needs the separate type-argument
    // obligation proof; do not discharge it from constructor selection.
    if !owner.record.type_parameters.is_empty()
        || type_arguments.is_some_and(|arguments| !arguments.is_empty())
    {
        return None;
    }
    let bindings = std::collections::HashMap::new();
    let mut signatures = Vec::with_capacity(constructors.len());
    let mut normalized = Vec::with_capacity(constructors.len());
    let mut expansion = ExpansionBudget::new(Some(cancellation));
    for member in &constructors {
        let signature = member.signature.as_ref()?;
        if !signature.type_parameters.is_empty() {
            return None;
        }
        let mut parameters =
            Vec::with_capacity(signature.parameters.len().min(MAX_MEMBER_SURFACE_OWNERS));
        for parameter in &signature.parameters {
            if parameters.len() >= MAX_MEMBER_SURFACE_OWNERS {
                record_fixed_limit(recorder);
                return None;
            }
            certify_declared_terms(surface, recorder, "", &parameter.r#type, Some(cancellation))?;
            let charged = expansion.charge(&parameter.r#type, None);
            constructor_expansion_result(recorder, &expansion, charged)?;
            let term = expansion.substitute(&parameter.r#type, &bindings);
            let term = constructor_expansion_result(recorder, &expansion, term)?;
            parameters.push(normalize_jvm_model_type_ref(Some(overlay), &term));
        }
        signatures.push(signature);
        normalized.push(parameters);
    }
    // Use the same bounded actual/formal and pairwise specificity proof as
    // method selection. The temporary shapes have no public model identity.
    let mut conversion_shapes = Vec::with_capacity(signatures.len());
    for (signature, parameters) in signatures.iter().zip(&normalized) {
        for term in parameters {
            let charged = expansion.charge(term, None);
            constructor_expansion_result(recorder, &expansion, charged)?;
        }
        conversion_shapes.push(JvmExternalCallShape {
            owner_substitutions: None,
            model_record: None,
            inventory_identity: None,
            visibility: JvmVisibility::Public,
            non_overridable: None,
            is_abstract: false,
            parameter_count: u32::try_from(parameters.len()).ok()?,
            parameters: parameters.clone(),
            has_type_parameters: false,
            type_parameters: Vec::new(),
            unbounded_method_variables: Vec::new(),
            is_static: false,
            variadic: signature
                .parameters
                .iter()
                .any(|parameter| parameter.variadic),
            returns: None,
        });
    }
    let conversion_family = JvmExternalMember {
        fqn: format!("{owner_name}.<init>"),
        declaring_package: String::new(),
        visibility: JvmVisibility::Public,
        returns: None,
        is_static: false,
        is_constant: false,
        field_type: None,
        jdk_artifact_sha256: None,
        unshaped_model_records: Vec::new(),
        call_shapes: conversion_shapes,
        call_shapes_incomplete: false,
        inherited_rivals: Vec::new(),
        inherited_rivals_unreadable: false,
        declared_on_receiver: false,
    };
    let graph = surface.certify_invocation_ancestry(
        recorder,
        "",
        &conversion_family,
        actuals,
        None,
        Some(cancellation),
    )?;
    let conversion_surface = surface.with_invocation_conversion_graph(graph);
    if normalized
        .iter()
        .flatten()
        .any(java_parameterized_reference)
        && actuals
            .iter()
            .chain(normalized.iter().flatten())
            .any(java_erased_reference)
    {
        return None;
    }
    let shapes = signatures
        .iter()
        .zip(&normalized)
        .map(|(signature, parameters)| JavaExternalSignature {
            parameters,
            has_type_parameters: !signature.type_parameters.is_empty(),
            unbounded_method_variables: &[],
            variadic: signature
                .parameters
                .iter()
                .any(|parameter| parameter.variadic),
        })
        .collect::<Vec<_>>();
    let (index, phase) = select_java_external_invocation_with_cancel(
        actuals,
        &shapes,
        Some(&conversion_surface),
        &mut || cancellation.is_cancelled(),
    )
    .ok()?;
    let fixed_array_invocation = (phase != JavaExternalInvocationPhase::Variable
        && shapes[index].variadic)
        .then_some(FixedArrayInvocation);
    let member = constructors.get(index)?;
    let identity = family_read_result(
        recorder,
        brokk_bifrost_analysis::analyzer::store::active_models::external_member_identity_of_record(
            active,
            owner_name,
            &root.provenance.pack_digest,
            &member.id,
            "java",
        ),
    )??;
    let (digest, record_id) = family_read_result(
        recorder,
        brokk_bifrost_analysis::analyzer::store::active_models::selected_external_descriptor(
            active, &identity, "java",
        ),
    )??;
    if digest != root.provenance.pack_digest || record_id != member.id {
        return None;
    }
    Some(JavaCertifiedInvocation {
        owner_type_argument_bindings: (!bindings.is_empty()).then_some(bindings),
        parameter_count: u32::try_from(signatures[index].parameters.len()).ok()?,
        identity,
        fixed_array_invocation,
        declaration_is_abstract: false,
        method_type_parameters: signatures[index].type_parameters.clone(),
        non_overridable: true,
        jdk_artifact_sha256: root
            .provenance
            .activation
            .matched_evidence
            .artifact_sha256
            .clone(),
    })
}

// A bytecode edge's dotted name retains the slash-separated binary name,
// not the package/nesting boundary. The selected owner's class entry proves
// that a same-spelled nested declaration did not win the name lookup.
fn binary_named_parent_matches(
    name: &str,
    locator: &Locator,
    kind: ArtifactExtractionKind,
) -> bool {
    if name.contains('$') {
        return false;
    }
    let Locator::Artifact { symbol, .. } = locator else {
        return false;
    };
    let expected = format!("{}.class", name.replace('.', "/"));
    match kind {
        ArtifactExtractionKind::JavaClassJar => symbol == &expected,
        ArtifactExtractionKind::JdkJmodSet => symbol == &format!("classes/{expected}"),
        _ => false,
    }
}

pub(super) fn binary_witness_identity(schema: u32, name: &str, version: &str) -> bool {
    if schema < brokk_bifrost_semantic_model::analyzer::semantic_model::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION {
        return false;
    }
    let adapter = JvmDependencyPackAdapter.producer();
    if name == adapter.name {
        return version == adapter.version;
    }
    matches!(name, "bifrost-jdk-jmods" | "bifrost-java-jar")
        && version == super::super::jvm_pack_producer_version()
}

fn has_binary_inventory(
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    fact: &TypeFact,
) -> bool {
    fact.jvm_inventory.is_some()
        && symbol.provenance.extraction.as_ref().is_some_and(|e| {
            matches!(
                e.kind,
                ArtifactExtractionKind::JavaClassJar
                    | ArtifactExtractionKind::JdkJmodSet
                    | ArtifactExtractionKind::JavaSourceJar
            )
        })
}

fn certify_binary_named_parent(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    external: &JvmExternalType,
    name: &str,
) -> Option<()> {
    let JvmExternalDeclarationSource::SemanticPack {
        pack_id,
        declaration_id,
        ..
    } = &external.source
    else {
        return None;
    };
    if external.fqn != name {
        return None;
    }
    let overlay = surface.packs.as_ref()?;
    let found = overlay.symbols_with_id(declaration_id);
    if matches!(found.disposition, SemanticModelOverlayDisposition::Open(_)) {
        return None;
    }
    let mut records = found
        .records
        .into_iter()
        .filter(|s| surface.admits_pack_symbol(s));
    let selected = records.next()?;
    if records.next().is_some()
        || selected.provenance.ambiguous
        || selected.provenance.pack_id != *pack_id
        || selected.qualified_name != name
        || !matches!(
            selected.provenance.producer.as_str(),
            "bifrost-jvm-dependency" | "bifrost-jdk-jmods" | "bifrost-java-jar"
        )
    {
        return None;
    }
    let active = surface.active_models.as_ref()?;
    let provider = jvm_external_provider_id(&selected.provenance.pack_digest);
    let mut owners = family_read_result(
        recorder,
        brokk_bifrost_analysis::analyzer::store::active_models::provider_hierarchy_owners(
            active,
            &provider,
            &selected.id,
            "java",
        ),
    )?
    .into_iter();
    let owner = owners.next()?;
    let manifest = &owner.shard.manifest;
    let extraction = manifest.extraction.as_ref()?;
    if owners.next().is_some()
        || !binary_witness_identity(
            manifest.schema_version,
            &manifest.producer.name,
            &manifest.producer.version,
        )
        || manifest.producer.name != selected.provenance.producer
        || !matches!(
            extraction.kind,
            ArtifactExtractionKind::JavaClassJar | ArtifactExtractionKind::JdkJmodSet
        )
        || selected.provenance.activation.approximate
        || selected
            .provenance
            .activation
            .matched_evidence
            .artifact_sha256
            .as_deref()
            != Some(extraction.digest())
        || !overlay.pack_requires_loss_receipt(&selected.provenance.pack_digest)
        || !overlay.pack_names_every_loss(&selected.provenance.pack_digest)
        || owner.shard.manifest.semantic_sha256 != selected.provenance.pack_digest
        || owner.record.jvm_hierarchy_only.is_some()
    {
        return None;
    }
    binary_named_parent_matches(name, &owner.record.locator, extraction.kind).then_some(())
}

// The ranker's overlay walk is not JDK-filtered: it tries an ID first and
// then an exact qualified name or alias. Require those reads to have exactly
// the selected result, rather than relying on its class representative choice.
pub(super) fn ranker_lookup_matches_selected(
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    lookup: &str,
    selected: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
) -> bool {
    let same = |record: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol| {
        record.id == selected.id
            && record.qualified_name == selected.qualified_name
            && record.language == selected.language
            && record.kind == selected.kind
            && record.provenance == selected.provenance
    };
    // java_hierarchy_answer reads the source/target ID without language or
    // JDK filtering before choosing an admitted symbol.
    let identity = overlay.symbols_with_id(&selected.id);
    if matches!(
        identity.disposition,
        SemanticModelOverlayDisposition::Open(_)
    ) || identity.records.len() != 1
        || !same(&identity.records[0])
    {
        return false;
    }
    let id = overlay.symbols_with_id_for(lookup, "java");
    if matches!(
        id.disposition,
        SemanticModelOverlayDisposition::Open(_) | SemanticModelOverlayDisposition::Conflict
    ) {
        return false;
    }
    let id_types = id
        .records
        .iter()
        .filter(|r| r.kind.is_type_declaration() && r.owner_id.is_none())
        .collect::<Vec<_>>();
    if !id_types.is_empty() {
        return id_types.len() == 1 && same(id_types[0]);
    }
    let names = overlay.symbols_named_for(lookup, "java");
    if matches!(names.disposition, SemanticModelOverlayDisposition::Open(_)) {
        return false;
    }
    let exact = names
        .records
        .iter()
        .filter(|r| {
            r.kind.is_type_declaration()
                && r.owner_id.is_none()
                && (r.qualified_name == lookup || r.aliases.iter().any(|alias| alias == lookup))
        })
        .collect::<Vec<_>>();
    exact.len() == 1 && same(exact[0])
}

// A declared ID carries provider identity. Validate it against the selected
// classpath before any normalization can erase that identity, including when
// the resulting names compare equal and no widening walk would run.
pub(super) fn certify_declared_terms(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    access_package: &str,
    term: &TypeRef,
    cancellation: Option<&CancellationToken>,
) -> Option<()> {
    certify_declared_terms_in_domain(
        surface,
        recorder,
        access_package,
        term,
        cancellation,
        None,
        None,
    )
}

fn certify_declared_terms_in_domain(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    access_package: &str,
    term: &TypeRef,
    cancellation: Option<&CancellationToken>,
    declaring: Option<&brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol>,
    prevalidated: Option<
        &brokk_bifrost_analysis::analyzer::store::active_models::ActivatedSemanticModelRecord<
            TypeFact,
        >,
    >,
) -> Option<()> {
    certify_declared_terms_in_domain_many(
        surface,
        recorder,
        access_package,
        std::slice::from_ref(term),
        cancellation,
        declaring,
        prevalidated,
    )
}

fn certify_declared_terms_in_domain_many(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    access_package: &str,
    terms: &[TypeRef],
    cancellation: Option<&CancellationToken>,
    declaring: Option<&brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol>,
    prevalidated: Option<
        &brokk_bifrost_analysis::analyzer::store::active_models::ActivatedSemanticModelRecord<
            TypeFact,
        >,
    >,
) -> Option<()> {
    let overlay = surface.packs.as_ref()?;
    let mut budget = ExpansionBudget::new(cancellation);
    for term in terms {
        budget.charge(term, None)?;
    }
    let mut pending = terms.iter().collect::<Vec<_>>();
    let mut seen = std::collections::HashSet::new();
    while let Some(ty) = pending.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        match ty {
            TypeRef::Declared { id, arguments, .. } => {
                let local = if let Some(declaring) = declaring {
                    if !seen.insert(id) {
                        pending.extend(arguments);
                        continue;
                    }
                    if seen.len() > MAX_MEMBER_SURFACE_OWNERS {
                        return None;
                    }
                    let local = match prevalidated.filter(|owner| owner.record.id == *id) {
                        Some(owner) => owner.clone(),
                        None => local_edge_owner(
                            recorder,
                            surface.active_models.as_ref()?,
                            declaring,
                            id,
                        )?,
                    };
                    if local.record.jvm_hierarchy_only.is_some() {
                        return None;
                    }
                    Some(local)
                } else {
                    None
                };
                let found = overlay.symbols_with_id(id);
                if matches!(found.disposition, SemanticModelOverlayDisposition::Open(_))
                    || (declaring.is_some()
                        && matches!(found.disposition, SemanticModelOverlayDisposition::Conflict))
                    || found.records.len() != 1
                {
                    return None;
                }
                let symbol = &found.records[0];
                if symbol.language != "java"
                    || !symbol.kind.is_type_declaration()
                    || symbol.owner_id.is_some()
                    || symbol.provenance.ambiguous
                {
                    return None;
                }
                if let Some(local) = &local
                    && (symbol.provenance.pack_digest != local.shard.manifest.semantic_sha256
                        || symbol.qualified_name != local.record.name)
                {
                    return None;
                }
                certified_pack_owner(surface, recorder, symbol, access_package)?;
                if !ranker_lookup_matches_selected(overlay, id, symbol)
                    || !ranker_lookup_matches_selected(overlay, &symbol.qualified_name, symbol)
                {
                    return None;
                }
                pending.extend(arguments);
            }
            TypeRef::Named { arguments, .. }
            | TypeRef::Tuple {
                elements: arguments,
            } => pending.extend(arguments),
            TypeRef::Array { element }
            | TypeRef::Slice { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::FixedArray { element, .. } => pending.push(element),
            TypeRef::Wildcard { bound, .. } => pending.extend(bound.as_deref()),
            TypeRef::TypeParameter { .. } | TypeRef::Unknown => {}
            _ => return None,
        }
    }
    Some(())
}

// Java source hierarchy facts omit implicit Enum, Record and Annotation
// parents. Only a structured JVM inventory can close these owner kinds.
fn special_owner_missing_implicit_parent(kind: TypeKind, has_inventory: bool) -> bool {
    !has_inventory
        && matches!(
            kind,
            TypeKind::Enum | TypeKind::Record | TypeKind::Annotation
        )
}

// A query-local erased ancestry proof. Only independently selected public
// declarations enter endpoints; hidden IDs remain private graph nodes.
#[derive(Default)]
pub(crate) struct CertifiedConversionGraph {
    endpoints: std::collections::HashMap<String, String>,
    edges: std::collections::HashMap<String, Vec<String>>,
    public_nodes: std::collections::HashSet<String>,
    owner_names: std::collections::HashSet<String>,
    open: std::collections::HashSet<String>,
}

impl CertifiedConversionGraph {
    #[cfg(test)]
    pub(super) fn test_graph(
        endpoints: &[(&str, &str)],
        edges: &[(&str, &[&str])],
        public_nodes: &[&str],
        open: &[&str],
    ) -> Self {
        Self {
            endpoints: endpoints
                .iter()
                .map(|(name, id)| ((*name).into(), (*id).into()))
                .collect(),
            edges: edges
                .iter()
                .map(|(id, parents)| {
                    (
                        (*id).into(),
                        parents.iter().map(|parent| (*parent).into()).collect(),
                    )
                })
                .collect(),
            open: open.iter().map(|id| (*id).into()).collect(),
            public_nodes: public_nodes.iter().map(|id| (*id).into()).collect(),
            owner_names: endpoints.iter().map(|(name, _)| (*name).into()).collect(),
        }
    }

    pub(crate) fn excludes_workspace_name(&self, name: &str) -> Option<bool> {
        (self.open.is_empty() && !self.owner_names.contains(name)).then_some(false)
    }

    pub(super) fn nominal_widening(&self, actual: &TypeRef, formal: &TypeRef) -> Option<bool> {
        let source = self.endpoints.get(java_external_reference_name(actual)?)?;
        let target = self.endpoints.get(java_external_reference_name(formal)?)?;
        if !self.edges.contains_key(source) || !self.edges.contains_key(target) {
            return None;
        }
        self.ancestry_contains(source, |node| node == target)
    }

    // Existing generic projection may read the ordinary overlay only if that
    // entire already-certified closure contains no private intermediary.
    pub(super) fn public_closure_certified(&self, actual: &TypeRef) -> bool {
        let Some(source) =
            java_external_reference_name(actual).and_then(|name| self.endpoints.get(name))
        else {
            return false;
        };
        self.ancestry_contains(source, |node| !self.public_nodes.contains(node)) == Some(false)
    }

    // A witness survives an open branch. Absence requires a closed walk.
    fn ancestry_contains(&self, source: &str, matches: impl Fn(&str) -> bool) -> Option<bool> {
        let mut pending = vec![source];
        let mut seen = std::collections::HashSet::new();
        let mut closed = true;
        while let Some(node) = pending.pop() {
            if !seen.insert(node) {
                continue;
            }
            if matches(node) {
                return Some(true);
            }
            closed &= !self.open.contains(node);
            if let Some(edges) = self.edges.get(node) {
                pending.extend(edges.iter().map(String::as_str));
            } else {
                closed = false;
            }
        }
        closed.then_some(false)
    }
}

// Construct one graph for the exact conversions the invocation
// ranker may ask. Provider-local IDs are the only route into hidden nodes.
pub(super) fn certify_conversion_ancestry(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    access_package: &str,
    roots: &[TypeRef],
    cancellation: Option<&CancellationToken>,
) -> Option<CertifiedConversionGraph> {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        recorder.record_reason(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled);
        return None;
    }
    if roots.is_empty() {
        return Some(CertifiedConversionGraph::default());
    }
    let mut root_budget = ExpansionBudget::new(cancellation);
    for root in roots {
        if root_budget.charge(root, None).is_none() {
            if root_budget.limit_reached {
                record_fixed_limit(recorder);
            } else if cancellation.is_some_and(CancellationToken::is_cancelled) {
                recorder.record_reason(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
                );
            }
            return None;
        }
    }
    let overlay = surface.packs.as_ref()?;
    let active = surface.active_models.as_ref()?;
    type ScopedOwner =
        brokk_bifrost_analysis::analyzer::store::active_models::ActivatedSemanticModelRecord<
            TypeFact,
        >;
    enum Pending {
        Public {
            name: String,
            raw: String,
        },
        Hidden {
            symbol: std::sync::Arc<
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            >,
            owner: ScopedOwner,
        },
    }
    let mut types = roots.iter().collect::<Vec<_>>();
    let mut pending = Vec::<Pending>::new();
    while let Some(ty) = types.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            recorder
                .record_reason(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled);
            return None;
        }
        match ty {
            TypeRef::Named {
                name, arguments, ..
            } => {
                types.extend(arguments);
                if name != "<null>"
                    && brokk_bifrost_jvm::java::primitives::primitive_for_name(name).is_none()
                {
                    pending.push(Pending::Public {
                        name: name.clone(),
                        raw: name.clone(),
                    });
                }
            }
            TypeRef::Declared { id, arguments, .. } => {
                types.extend(arguments);
                let found = overlay.symbols_with_id(id);
                if matches!(found.disposition, SemanticModelOverlayDisposition::Open(_)) {
                    return None;
                }
                let mut symbols = found
                    .records
                    .into_iter()
                    .filter(|symbol| surface.admits_pack_symbol(symbol));
                let symbol = symbols.next()?;
                if symbols.next().is_some()
                    || symbol.provenance.ambiguous
                    || !symbol.kind.is_type_declaration()
                {
                    return None;
                }
                pending.push(Pending::Public {
                    name: symbol.qualified_name.clone(),
                    raw: id.clone(),
                });
            }
            TypeRef::Array { element } => types.push(element),
            _ => return None,
        }
        if pending.len() > MAX_MEMBER_SURFACE_OWNERS {
            record_fixed_limit(recorder);
            return None;
        }
    }
    let mut graph = CertifiedConversionGraph::default();
    let mut seen = std::collections::HashSet::new();
    let mut edge_visits = 0usize;
    while let Some(entry) = pending.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            recorder
                .record_reason(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled);
            return None;
        }
        let (symbol, fact, is_public) = match entry {
            Pending::Public { name, raw } => {
                let selected = surface.certified_hit(recorder, &name, access_package)?;
                let JvmExternalDeclarationSource::SemanticPack { declaration_id, .. } =
                    &selected.source
                else {
                    return None;
                };
                let found = overlay.symbols_with_id(declaration_id);
                if matches!(found.disposition, SemanticModelOverlayDisposition::Open(_)) {
                    return None;
                }
                let mut symbols = found
                    .records
                    .into_iter()
                    .filter(|symbol| surface.admits_pack_symbol(symbol));
                let symbol = symbols.next()?;
                if symbols.next().is_some()
                    || symbol.provenance.ambiguous
                    || symbol.qualified_name != name
                {
                    return None;
                }
                certified_pack_owner(surface, recorder, &symbol, access_package)?;
                if !ranker_lookup_matches_selected(overlay, &raw, &symbol)
                    || !ranker_lookup_matches_selected(overlay, &name, &symbol)
                {
                    return None;
                }
                let key = owner_key(&symbol);
                for spelling in [&name, &raw] {
                    if graph
                        .endpoints
                        .get(spelling)
                        .is_some_and(|existing| existing != &key)
                    {
                        return None;
                    }
                    graph.endpoints.insert(spelling.clone(), key.clone());
                }
                let fact = public_owner_hierarchy(recorder, active, &symbol)?;
                (symbol, fact, true)
            }
            Pending::Hidden { symbol, owner } => {
                if owner.record.jvm_hierarchy_only.is_none()
                    || owner.record.id != symbol.id
                    || owner.shard.manifest.semantic_sha256 != symbol.provenance.pack_digest
                    || !surface.admits_pack_symbol(&symbol)
                    || symbol.provenance.ambiguous
                {
                    return None;
                }
                (symbol, owner.record.clone(), false)
            }
        };
        let key = owner_key(&symbol);
        graph.owner_names.insert(symbol.qualified_name.clone());
        if is_public {
            graph.public_nodes.insert(key.clone());
        }
        if !seen.insert(key.clone()) {
            continue;
        }
        if seen.len() > MAX_MEMBER_SURFACE_OWNERS {
            record_fixed_limit(recorder);
            return None;
        }
        if !owner_records_accounted(surface, &symbol, None) {
            return None;
        }
        if symbol.provenance.completeness
            != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness::Complete
            || special_owner_missing_implicit_parent(fact.type_kind, fact.jvm_inventory.is_some())
        {
            graph.open.insert(key.clone());
        }
        let edges = if let Some(inventory) = &fact.jvm_inventory {
            if !inventory.supertypes_complete {
                return None;
            }
            &inventory.supertypes
        } else {
            let source = matches!(
                symbol.provenance.producer.as_str(),
                "bifrost-java-jar" | "bifrost-jdk-source-zip" | "bifrost-jvm-dependency"
            ) && symbol.provenance.extraction.as_ref().is_some_and(|e| {
                matches!(
                    e.kind,
                    ArtifactExtractionKind::JavaSourceJar | ArtifactExtractionKind::JdkSourceZip
                )
            });
            if !source || !fact.callable_surface_complete {
                return None;
            }
            &fact.hierarchy
        };
        graph.edges.entry(key.clone()).or_default();
        for edge in edges {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                recorder.record_reason(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
                );
                return None;
            }
            edge_visits += 1;
            if edge_visits > MAX_MEMBER_SURFACE_OWNERS {
                record_fixed_limit(recorder);
                return None;
            }
            if !matches!(
                edge.hierarchy_kind,
                HierarchyKind::Extends | HierarchyKind::Implements
            ) {
                return None;
            }
            match &edge.target {
                TypeRef::Declared { id, arguments, .. } => {
                    certify_declared_terms_in_domain_many(
                        surface,
                        recorder,
                        access_package,
                        arguments,
                        cancellation,
                        Some(&symbol),
                        None,
                    )?;
                    let owner = local_edge_owner(recorder, active, &symbol, id)?;
                    let target = std::sync::Arc::new(brokk_bifrost_analysis::analyzer::semantic_model::overlay::type_symbol(
                        &brokk_bifrost_analysis::analyzer::semantic_model::overlay::locations::CarriedSourceLocations,
                        active, &owner.shard, &owner.record, false,
                    ));
                    let target_key = owner_key(&target);
                    graph.edges.get_mut(&key)?.push(target_key);
                    if owner.record.jvm_hierarchy_only.is_some() {
                        pending.push(Pending::Hidden {
                            symbol: target,
                            owner,
                        });
                    } else {
                        // A public Declared edge must agree with the classpath-selected
                        // owner; the queued public read rechecks that exact identity.
                        if !ranker_lookup_matches_selected(overlay, id, &target) {
                            return None;
                        }
                        pending.push(Pending::Public {
                            name: target.qualified_name.clone(),
                            raw: id.clone(),
                        });
                    }
                }
                TypeRef::Named { name, .. } => {
                    certify_declared_terms_in_domain(
                        surface,
                        recorder,
                        access_package,
                        &edge.target,
                        cancellation,
                        Some(&symbol),
                        None,
                    )?;
                    let selected = surface.certified_hit(recorder, name, access_package)?;
                    if has_binary_inventory(&symbol, &fact) {
                        certify_binary_named_parent(surface, recorder, &selected, name)?;
                    }
                    let JvmExternalDeclarationSource::SemanticPack { declaration_id, .. } =
                        &selected.source
                    else {
                        return None;
                    };
                    let found = overlay.symbols_with_id(declaration_id);
                    if matches!(found.disposition, SemanticModelOverlayDisposition::Open(_)) {
                        return None;
                    }
                    let mut targets = found
                        .records
                        .into_iter()
                        .filter(|target| surface.admits_pack_symbol(target));
                    let target = targets.next()?;
                    if targets.next().is_some()
                        || target.provenance.ambiguous
                        || target.qualified_name != *name
                    {
                        return None;
                    }
                    graph.edges.get_mut(&key)?.push(owner_key(&target));
                    pending.push(Pending::Public {
                        name: name.clone(),
                        raw: name.clone(),
                    });
                }
                _ => return None,
            }
        }
    }
    if seen.iter().any(|owner| reaches(&graph.edges, owner, owner)) {
        return None;
    }
    Some(graph)
}

pub(super) fn root_owner_bindings(
    surface: &JvmExternalDeclarations<'_>,
    owner: &ExplicitImportHit,
    arguments: &[TypeRef],
    cancellation: Option<&CancellationToken>,
) -> Option<std::collections::HashMap<String, TypeRef>> {
    let JvmExternalDeclarationSource::SemanticPack { declaration_id, .. } = &owner.source else {
        return None;
    };
    let overlay = surface.packs.as_ref()?;
    let active = surface.active_models.as_ref()?;
    let found = overlay.symbols_with_id(declaration_id);
    if matches!(found.disposition, SemanticModelOverlayDisposition::Open(_)) {
        return None;
    }
    let mut symbols = found
        .records
        .into_iter()
        .filter(|s| surface.admits_pack_symbol(s));
    let root = symbols.next()?;
    if symbols.next().is_some() || root.provenance.ambiguous || root.qualified_name != owner.fqn {
        return None;
    }
    let fact = owner_declaration(active, &root)?;
    if fact.type_parameters.len() != arguments.len() {
        return None;
    }
    let mut budget = ExpansionBudget::new(cancellation);
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    for argument in arguments {
        budget.charge(argument, None)?;
    }
    java_bind_projected_arguments(
        &fact.type_parameters,
        &(0..arguments.len()).collect::<Vec<_>>(),
        arguments,
    )
}

// Operational catalog failures and bounded-family stops cannot be treated as
// ordinary absence: they must reach the enclosing query and its read ledger.
fn family_read_result<T>(
    recorder: &QueryGapRecorder<'_>,
    result: Result<T, brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen>,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(open) => {
            recorder.record_reason(
                brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay::open_read_incompleteness(open),
            );
            None
        }
    }
}

fn constructor_expansion_result<T>(
    recorder: &QueryGapRecorder<'_>,
    budget: &ExpansionBudget<'_>,
    result: Option<T>,
) -> Option<T> {
    if result.is_none() && budget.limit_reached {
        record_fixed_limit(recorder);
    }
    result
}

fn record_fixed_limit(recorder: &QueryGapRecorder<'_>) {
    recorder.record_reason(
        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                "fixed_limit",
            ),
            scope: brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
        },
    );
}

fn bounded_family_read_result<T>(
    recorder: &QueryGapRecorder<'_>,
    result: Result<Option<T>, brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen>,
) -> Option<T> {
    match family_read_result(recorder, result)? {
        Some(value) => Some(value),
        None => {
            record_fixed_limit(recorder);
            None
        }
    }
}

fn guard_read_result(
    recorder: &QueryGapRecorder<'_>,
    result: Result<Option<bool>, brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen>,
) -> Option<bool> {
    bounded_family_read_result(recorder, result)
}

// Resolve the same public root capability used by inherited traversal.
pub(super) fn certified_invocation_root(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    owner: &ExplicitImportHit,
    access_package: &str,
) -> Option<std::sync::Arc<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol>> {
    let JvmExternalDeclarationSource::SemanticPack {
        declaration_id,
        pack_id,
        ..
    } = &owner.source
    else {
        // The retained index does not associate the owner's path with the
        // content digest it indexed. Name equality alone cannot bridge it to
        // an activated provider.
        return None;
    };
    let overlay = surface.packs.as_ref()?;
    let roots = overlay.symbols_with_id(declaration_id);
    if matches!(roots.disposition, SemanticModelOverlayDisposition::Open(_)) {
        return None;
    }
    let mut roots = roots
        .records
        .into_iter()
        .filter(|s| surface.admits_pack_symbol(s));
    let root = roots.next()?;
    if roots.next().is_some()
        || root.provenance.ambiguous
        || root.qualified_name != owner.fqn
        || root.provenance.pack_id != *pack_id
    {
        return None;
    }
    certified_pack_owner(surface, recorder, &root, access_package)?;
    Some(root)
}

pub(super) fn complete_invocation_family(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    owner: &ExplicitImportHit,
    member_name: &str,
    access_package: &str,
    applied_receiver: bool,
    cancellation: Option<&CancellationToken>,
) -> Option<JvmExternalMember> {
    let overlay = surface.packs.as_ref()?;
    let active = surface.active_models.as_ref()?;
    let root = certified_invocation_root(surface, recorder, owner, access_package)?;
    let root_fact = public_owner_hierarchy(recorder, active, &root)?;
    // Raw generic receivers erase even fixed arguments on their parent edges.
    // Do not build a substituted family without an applied receiver proof.
    if !root_fact.type_parameters.is_empty() && !applied_receiver {
        return None;
    }
    let root_bindings = root_fact
        .type_parameters
        .iter()
        .map(|name| (name.clone(), TypeRef::TypeParameter { name: name.clone() }))
        .collect();
    let root_id = owner_key(&root);
    let root_interface = pack_external_type(&root)?.kind == JvmExternalTypeKind::Interface;
    // Hidden owners are capabilities, not names in the public overlay. Keep
    // the activated record that established the provider-local edge with the
    // queue entry, including its shard for member reads.
    type ScopedOwner =
        brokk_bifrost_analysis::analyzer::store::active_models::ActivatedSemanticModelRecord<
            TypeFact,
        >;
    // Carry the already provider-certified record with each queue entry.
    // Re-reading it on dequeue needlessly repeats the same catalog question.
    let mut pending: std::collections::VecDeque<(_, _, _, Option<ScopedOwner>)> =
        std::collections::VecDeque::from([(root, root_bindings, root_fact, None)]);
    let mut seen: std::collections::HashMap<String, std::collections::HashMap<String, TypeRef>> =
        std::collections::HashMap::new();
    let mut graph: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut family: Option<JvmExternalMember> = None;
    let mut candidates = Vec::<Candidate>::new();
    let mut expansion = ExpansionBudget::new(cancellation);
    let mut edge_visits = 0usize;
    let mut member_visits = 0usize;
    while let Some((declaring, bindings, fact, scoped_owner)) = pending.pop_front() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let declaring_key = owner_key(&declaring);
        if let Some(previous) = seen.get(&declaring_key) {
            if previous != &bindings {
                return None;
            }
            continue;
        }
        if seen.len() >= MAX_MEMBER_SURFACE_OWNERS {
            recorder.record_reason(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                        "fixed_limit",
                    ),
                    scope: brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                },
            );
            return None;
        }
        expansion.charge_bindings(&bindings)?;
        seen.insert(declaring_key.clone(), bindings.clone());
        if !surface.admits_pack_symbol(&declaring) || declaring.provenance.ambiguous {
            return None;
        }
        if scoped_owner.is_none() {
            certified_pack_owner(surface, recorder, &declaring, access_package)?;
        }
        if !owner_inventory_intact(surface, &declaring, Some(member_name)) {
            return None;
        }
        // Only the audited v48 JVM producers certify these self-return IDs
        // against the lexical source owner or binary descriptor.
        let certified_self_return = matches!(
            declaring.provenance.producer.as_str(),
            "bifrost-jdk-source-zip"
                | "bifrost-jdk-jmods"
                | "bifrost-java-jar"
                | "bifrost-jvm-dependency"
        ) && declaring.provenance.extraction.as_ref().is_some_and(
            |extraction| {
                matches!(
                    extraction.kind,
                    ArtifactExtractionKind::JdkSourceZip
                        | ArtifactExtractionKind::JdkJmodSet
                        | ArtifactExtractionKind::JavaClassJar
                )
            },
        ) && overlay
            .pack_requires_loss_receipt(&declaring.provenance.pack_digest)
            && overlay.pack_names_every_loss(&declaring.provenance.pack_digest);
        if special_owner_missing_implicit_parent(fact.type_kind, fact.jvm_inventory.is_some()) {
            return None;
        }
        let source = matches!(
            declaring.provenance.producer.as_str(),
            "bifrost-java-jar" | "bifrost-jdk-source-zip" | "bifrost-jvm-dependency"
        ) && declaring.provenance.extraction.as_ref().is_some_and(|e| {
            matches!(
                &e.kind,
                ArtifactExtractionKind::JavaSourceJar | ArtifactExtractionKind::JdkSourceZip
            )
        });
        let members: Vec<(std::sync::Arc<_>, Option<u32>)> = if let Some(scoped) = &scoped_owner {
            // Guard filtering can hide a more specific overload. Check the
            // original confined inventory, even when the guard is active,
            // before admitting the filtered family to overload ranking.
            let uncancelled = CancellationToken::default();
            if guard_read_result(recorder, brokk_bifrost_analysis::analyzer::store::active_models::owner_has_guarded_named_member_bounded(
                active, scoped, member_name, 4096, cancellation.unwrap_or(&uncancelled),
            ))? {
                return None;
            }
            // Ordinals count every member of the owner, including unrelated
            // names. Bound that inventory separately from the much smaller
            // number of candidate methods visited for this invocation.
            let members = bounded_family_read_result(
                recorder,
                brokk_bifrost_analysis::analyzer::store::active_models::owner_provider_members_bounded(
                    active, scoped, 4096,
                ),
            )?;
            let mut ids = std::collections::HashSet::new();
            if members.iter().any(|member| !ids.insert(&member.id)) {
                return None;
            }
            members
                .into_iter()
                .enumerate()
                .filter(|(_, member)| member.name == member_name)
                .map(|(ordinal, member)| (std::sync::Arc::new(
                    brokk_bifrost_analysis::analyzer::semantic_model::overlay::member_symbol(
                        &brokk_bifrost_analysis::analyzer::semantic_model::overlay::locations::CarriedSourceLocations,
                        active, &scoped.shard, &member, Some(&declaring.qualified_name), false,
                    ),
                ), Some(ordinal as u32)))
                .collect()
        } else {
            let found = overlay.members_named_for_provider(
                &declaring.id,
                member_name,
                &declaring.language,
                &declaring.provenance.pack_digest,
            );
            if matches!(found.disposition, SemanticModelOverlayDisposition::Open(_)) {
                return None;
            }
            found
                .records
                .into_iter()
                .map(|symbol| (symbol, None))
                .collect()
        };
        // Public overlay symbols do not retain declaration guards. Bind each
        // structural and contributing member back to its surviving provider
        // record before using the family as an exhaustive ranking witness.
        if scoped_owner.is_none() {
            let mut identities = Vec::new();
            for (symbol, _) in &members {
                if !method_invocation_kind(symbol.kind) {
                    continue;
                }
                for provenance in
                    std::iter::once(&symbol.provenance).chain(symbol.semantic_contributors.iter())
                {
                    if identities.len() >= MAX_MEMBER_SURFACE_OWNERS {
                        let _ = guard_read_result(recorder, Ok(None));
                        return None;
                    }
                    identities.push((
                        provenance.pack_digest.as_str(),
                        provenance.record_id.as_str(),
                    ));
                }
            }
            let uncancelled = CancellationToken::default();
            if guard_read_result(recorder, brokk_bifrost_analysis::analyzer::store::active_models::surviving_provider_members_guarded_bounded(
                active, &identities, MAX_MEMBER_SURFACE_OWNERS,
                cancellation.unwrap_or(&uncancelled),
            ))? {
                return None;
            }
        }
        // The exact JDK source producer only certifies an uncurated named
        // family after parsing the owner's complete direct hierarchy and all
        // declarations of that name. A curated alias may force the bit on
        // without that proof, and an absent family supplies no witness.
        let named = members
            .iter()
            .map(|(symbol, _)| symbol)
            .filter(|symbol| method_invocation_kind(symbol.kind))
            .collect::<Vec<_>>();
        let named_source_complete = is_exact_jdk_source_archive(
            &declaring.provenance.producer,
            declaring.provenance.extraction.as_ref(),
        ) && declaring.jvm_owner_family_enumerated
            && !named.is_empty()
            && named.iter().all(|symbol| {
                surface.admits_pack_symbol(symbol)
                    && !symbol.provenance.ambiguous
                    && symbol.provenance.pack_digest == declaring.provenance.pack_digest
                    && symbol.callable_family_complete
                    && symbol.aliases.is_empty()
            });
        // A named family can close independently of an unrelated method loss.
        // Its producer witness also certifies the direct hierarchy; the loss
        // receipt above must account for every omission and exclude this family.
        // Source omits package-private members, so the packages must differ.
        let source_projection = if let Some(scoped) = &scoped_owner {
            let source_only = fact
                .jvm_inventory
                .as_ref()
                .is_none_or(|inventory| !inventory.callables_complete);
            if source_only
                && !scoped_source_owner_complete(
                    &declaring.provenance.producer,
                    declaring.provenance.extraction.as_ref(),
                    fact.callable_surface_complete || named_source_complete,
                    &scoped.record.jvm_hierarchy_only.as_ref()?.package,
                    access_package,
                )
            {
                return None;
            }
            source_only
        } else {
            false
        };
        let (edges, complete) = match &fact.jvm_inventory {
            Some(inventory) => (
                &inventory.supertypes,
                inventory.supertypes_complete
                    && (inventory.callables_complete || source_projection),
            ),
            None => (
                &fact.hierarchy,
                source && (fact.callable_surface_complete || named_source_complete),
            ),
        };
        if !complete {
            return None;
        }
        if scoped_owner.is_none()
            && let Some(inventory) = &fact.jvm_inventory
        {
            // These members are not in the public overlay. They may affect
            // selection when visible; never certify their absence by omission.
            if inventory.additional_members.iter().any(|m| {
                m.name == member_name
                    && matches!(m.member_kind, MemberKind::Method | MemberKind::Function)
                    && (!matches!(m.visibility, Visibility::Private) || declaring_key == root_id)
            }) {
                return None;
            }
        }
        let mut declaring_type = pack_external_type(&declaring)?;
        if let Some(scoped) = &scoped_owner {
            declaring_type.package_name =
                scoped.record.jvm_hierarchy_only.as_ref()?.package.clone();
        }
        let implicit_object = root_interface && declaring.qualified_name == "java.lang.Object";
        // Source inventory omits package-private members. They can be visible
        // to this use site when it is in the declaring package.
        if source
            && scoped_owner.is_none()
            && source_owner_may_share_package(&declaring.qualified_name, access_package)
        {
            return None;
        }
        for (symbol, ordinal) in members {
            if !method_invocation_kind(symbol.kind) {
                continue;
            }
            if member_visits >= MAX_MEMBER_SURFACE_OWNERS {
                recorder.record_reason(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                        stop:
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                                "fixed_limit",
                            ),
                        scope: brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                    },
                );
                return None;
            }
            member_visits += 1;
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            if symbol.provenance.ambiguous || !surface.admits_pack_symbol(&symbol) {
                return None;
            }
            // A source-only method can remain in a merged pack even when it
            // has no corresponding binary declaration. The source producer
            // clears this bit; the merge restores it only for a matching
            // binary family. Owner inventory alone cannot certify the method.
            if !source_jar_callable_has_binary_authority(
                declaring.provenance.extraction.as_ref(),
                symbol.callable_family_complete,
            ) {
                return None;
            }
            if !symbol.callable_family_complete
                && !(declaring.jvm_owner_family_enumerated
                    && owner_inventory_intact(surface, &declaring, Some(member_name)))
            {
                return None;
            }
            let visibility = semantic_visibility(symbol.visibility);
            // JLS 9.2 contributes only Object's public instance methods to
            // interface members. Their implicit declarations have no model ID.
            if implicit_object && (visibility != JvmVisibility::Public || symbol.is_static) {
                continue;
            }
            let inherited = declaring_key != root_id;
            if inherited && visibility == JvmVisibility::Private {
                continue;
            }
            if inherited
                && symbol.is_static
                && declaring_type.kind == JvmExternalTypeKind::Interface
            {
                continue;
            }
            if visibility == JvmVisibility::Protected
                || visibility == JvmVisibility::PackagePrivate
                || (!inherited && visibility == JvmVisibility::Private)
            {
                return None;
            }
            if !is_visible_from_package(visibility, &declaring_type.package_name, access_package) {
                continue;
            }
            let signature = symbol.structured_signature.as_ref()?;
            // Normalization and the retained model record both clone source terms.
            for parameter in &signature.parameters {
                certify_declared_terms(
                    surface,
                    recorder,
                    access_package,
                    &parameter.r#type,
                    cancellation,
                )?;
                expansion.charge(&parameter.r#type, None)?;
                expansion.charge(&parameter.r#type, None)?;
            }
            if let Some(returns) = &signature.returns {
                if !(scoped_owner.is_some()
                    && certified_self_return
                    && declared_self_return(Some(returns), &declaring.id))
                {
                    certify_declared_terms(
                        surface,
                        recorder,
                        access_package,
                        returns,
                        cancellation,
                    )?;
                }
                expansion.charge(returns, None)?;
            }
            // Method type parameters shadow class parameters; leave their own
            // variables untouched while applying the class path substitution.
            expansion.charge_bindings(&bindings)?;
            let mut substitutions = bindings.clone();
            for name in &signature.type_parameters {
                substitutions.insert(name.clone(), TypeRef::TypeParameter { name: name.clone() });
            }
            let parameters = signature
                .parameters
                .iter()
                .map(|p| {
                    expansion.substitute(
                        &normalize_jvm_model_type_ref(Some(overlay), &p.r#type),
                        &substitutions,
                    )
                })
                .collect::<Option<Vec<_>>>()?;
            let returns = match &signature.returns {
                Some(ty) => Some(expansion.substitute(ty, &substitutions)?),
                None => None,
            };
            let record = ProjectedNativeModelMember::reached(symbol.as_ref().clone(),
                brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelSymbolRef { symbol_id: symbol.id.clone(), provider: brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelProvider::from(&symbol.provenance) },
                brokk_bifrost_resolution::resolution::ExternalOwnerIdentity { provider_id: jvm_external_provider_id(&declaring.provenance.pack_digest).into(), owner_fqn: declaring.qualified_name.clone().into() });
            expansion.charge_bindings(&bindings)?;
            let shape = JvmExternalCallShape {
                owner_substitutions: Some(bindings.clone()),
                model_record: (!implicit_object).then(|| Box::new(record)),
                visibility,
                inventory_identity: match (scoped_owner.as_ref(), ordinal) {
                    (Some(scoped), Some(ordinal)) => Some(brokk_bifrost_resolution::resolution::fact_source::ExternalMemberIdentity {
                        owner: brokk_bifrost_resolution::resolution::fact_source::ExternalOwnerIdentity {
                            provider_id: jvm_external_provider_id(&declaring.provenance.pack_digest).into(),
                            owner_fqn: declaring.qualified_name.clone().into(),
                        },
                        ordinal,
                        hidden_owner_record_id: Some(scoped.record.id.clone().into()),
                        hidden_visible_lookup: None,
                    }),
                    (None, None) => None,
                    _ => return None,
                },
                non_overridable: symbol.non_overridable,
                is_abstract: symbol.declaration_is_abstract,
                parameter_count: u32::try_from(parameters.len()).ok()?,
                parameters,
                has_type_parameters: !signature.type_parameters.is_empty(),
                type_parameters: signature.type_parameters.clone(),
                unbounded_method_variables: java_unbounded_method_variables(signature),
                is_static: symbol.is_static,
                variadic: signature.parameters.iter().any(|p| p.variadic),
                returns,
            };
            if family.is_none() {
                if let Some(returns) = &shape.returns {
                    expansion.charge(returns, None)?;
                }
                family = Some(JvmExternalMember {
                    fqn: symbol.qualified_name.clone(),
                    declaring_package: declaring_type.package_name.clone(),
                    visibility,
                    returns: shape.returns.clone(),
                    is_static: shape.is_static,
                    is_constant: false,
                    field_type: None,
                    jdk_artifact_sha256: (symbol.provenance.activation.matched_evidence.ecosystem
                        == "jdk")
                        .then(|| {
                            symbol
                                .provenance
                                .activation
                                .matched_evidence
                                .artifact_sha256
                                .clone()
                        })
                        .flatten(),
                    unshaped_model_records: Vec::new(),
                    call_shapes: Vec::new(),
                    call_shapes_incomplete: false,
                    inherited_rivals: Vec::new(),
                    inherited_rivals_unreadable: false,
                    declared_on_receiver: false,
                });
            }
            candidates.push(Candidate {
                owner: declaring_key.clone(),
                owner_id: declaring.id.clone(),
                certified_self_return,
                interface: declaring_type.kind == JvmExternalTypeKind::Interface,
                implicit_object,
                shape,
            });
        }
        let mut has_class_parent = false;
        let mut targets = Vec::new();
        for edge in edges {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            if edge_visits >= MAX_MEMBER_SURFACE_OWNERS {
                recorder.record_reason(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                        stop:
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                                "fixed_limit",
                            ),
                        scope: brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                    },
                );
                return None;
            }
            edge_visits += 1;
            if !matches!(
                edge.hierarchy_kind,
                HierarchyKind::Extends | HierarchyKind::Implements
            ) {
                return None;
            }
            // A hidden target may only be reached through the exact ID on an
            // edge from this activated provider. Never resolve it by name.
            let mut local_public = None;
            if let TypeRef::Declared { id, arguments, .. } = &edge.target {
                let target_owner = local_edge_owner(recorder, active, &declaring, id)?;
                if target_owner.record.jvm_hierarchy_only.is_some() {
                    certify_declared_terms_in_domain_many(
                        surface,
                        recorder,
                        access_package,
                        arguments,
                        cancellation,
                        Some(&declaring),
                        None,
                    )?;
                    let mut target_arguments = Vec::with_capacity(arguments.len());
                    for argument in arguments {
                        expansion.charge(argument, None)?;
                        target_arguments.push(expansion.substitute(
                            &normalize_jvm_model_type_ref(Some(overlay), argument),
                            &bindings,
                        )?);
                    }
                    if target_owner.record.type_parameters.len() != target_arguments.len() {
                        return None;
                    }
                    let target = std::sync::Arc::new(
                        brokk_bifrost_analysis::analyzer::semantic_model::overlay::type_symbol(
                            &brokk_bifrost_analysis::analyzer::semantic_model::overlay::locations::CarriedSourceLocations,
                            active, &target_owner.shard, &target_owner.record, false,
                        ),
                    );
                    let target_type = pack_external_type(&target)?;
                    has_class_parent |= target_type.kind != JvmExternalTypeKind::Interface;
                    let target_bindings = target_owner
                        .record
                        .type_parameters
                        .iter()
                        .cloned()
                        .zip(target_arguments)
                        .collect();
                    graph
                        .entry(declaring_key.clone())
                        .or_default()
                        .push(owner_key(&target));
                    let target_fact = target_owner.record.clone();
                    pending.push_back((target, target_bindings, target_fact, Some(target_owner)));
                    continue;
                }
                local_public = Some(target_owner);
            }
            // A Named outer edge remains a classpath lookup. Declared terms
            // within its arguments still belong to this provider.
            certify_declared_terms_in_domain(
                surface,
                recorder,
                access_package,
                &edge.target,
                cancellation,
                Some(&declaring),
                local_public.as_ref(),
            )?;
            expansion.charge(&edge.target, None)?;
            let target = expansion.substitute(
                &normalize_jvm_model_type_ref(Some(overlay), &edge.target),
                &bindings,
            )?;
            let (name, arguments) = match target {
                TypeRef::Named {
                    name, arguments, ..
                } => (name, arguments),
                _ => return None,
            };
            if is_interface_object_slot(declaring_type.kind, edge.hierarchy_kind, &name) {
                if !arguments.is_empty() {
                    return None;
                }
                continue;
            }
            let external = surface.certified_hit(recorder, &name, access_package)?;
            if has_binary_inventory(&declaring, &fact)
                && matches!(&edge.target, TypeRef::Named { .. })
            {
                certify_binary_named_parent(surface, recorder, &external, &name)?;
            }
            has_class_parent |= external.kind != JvmExternalTypeKind::Interface;
            targets.push((external, arguments));
        }
        if (!has_class_parent
            && declaring_type.kind != JvmExternalTypeKind::Interface
            && declaring.qualified_name != "java.lang.Object")
            || (root_interface && declaring_key == root_id)
        {
            targets.push((
                surface.certified_hit(recorder, "java.lang.Object", access_package)?,
                Vec::new(),
            ));
        }
        for (external, arguments) in targets {
            let JvmExternalDeclarationSource::SemanticPack { declaration_id, .. } = external.source
            else {
                return None;
            };
            let result = overlay.symbols_with_id(&declaration_id);
            if matches!(result.disposition, SemanticModelOverlayDisposition::Open(_)) {
                return None;
            }
            let mut matches = result
                .records
                .into_iter()
                .filter(|s| surface.admits_pack_symbol(s));
            let target = matches.next()?;
            if matches.next().is_some() || target.provenance.ambiguous {
                return None;
            }
            let target_fact = public_owner_hierarchy(recorder, active, &target)?;
            if target_fact.type_parameters.len() != arguments.len() {
                return None;
            }
            let target_bindings = target_fact
                .type_parameters
                .iter()
                .cloned()
                .zip(arguments)
                .collect();
            // Object is an implicit interface member source, not a direct
            // supertype of the interface.
            if !(root_interface && target.qualified_name == "java.lang.Object") {
                graph
                    .entry(declaring_key.clone())
                    .or_default()
                    .push(owner_key(&target));
            }
            pending.push_back((target, target_bindings, target_fact, None));
        }
    }
    // Reject malformed cyclic ancestry even if a duplicate visit reached an
    // already-collected owner. Do not infer reachability from traversal order.
    if seen.keys().any(|owner| reaches(&graph, owner, owner)) {
        return None;
    }
    let mut retained = vec![true; candidates.len()];
    for (i, ancestor) in candidates.iter().enumerate() {
        for (j, descendant) in candidates.iter().enumerate() {
            if i == j || ancestor.shape.parameters != descendant.shape.parameters {
                continue;
            }
            let a = &ancestor.shape;
            let d = &descendant.shape;
            let overrides = reaches(&graph, &descendant.owner, &ancestor.owner);
            // The graph carries certified provider-scoped identities. Only
            // exact, non-generic self-return IDs can use it for covariance;
            // names and unresolved declarations never establish an edge.
            let scoped_covariance = !a.is_static
                && !d.is_static
                && ancestor.certified_self_return
                && descendant.certified_self_return
                && scoped_self_covariance(
                    &graph,
                    &descendant.owner,
                    &descendant.owner_id,
                    d.returns.as_ref(),
                    &ancestor.owner,
                    &ancestor.owner_id,
                    a.returns.as_ref(),
                );
            let compatible = a.is_static == d.is_static
                && (scoped_covariance
                    || return_substitutable(
                        surface,
                        recorder,
                        access_package,
                        d.returns.as_ref(),
                        a.returns.as_ref(),
                        cancellation,
                    ))
                && !a.has_type_parameters
                && !d.has_type_parameters
                && !a.parameters.iter().any(TypeRef::contains_unknown)
                && !a.returns.as_ref().is_some_and(TypeRef::contains_unknown)
                && (a.visibility == d.visibility || d.visibility == JvmVisibility::Public);
            let class_precedence = !root_interface
                && ancestor.interface
                && !descendant.interface
                && !d.is_static
                && a.visibility == JvmVisibility::Public
                && d.visibility == JvmVisibility::Public;
            let explicit_interface = ancestor.implicit_object
                && descendant.interface
                && !d.is_static
                && d.visibility == JvmVisibility::Public;
            if compatible
                && ((overrides && a.non_overridable.is_none())
                    || class_precedence
                    || explicit_interface)
            {
                retained[i] = false;
                break;
            }
        }
    }
    // Unrelated or incompatible same-signature declarations are not a proof
    // of one identity. This check runs only after all actual overrides are gone.
    for i in 0..candidates.len() {
        if !retained[i] {
            continue;
        }
        for j in (i + 1)..candidates.len() {
            if retained[j] && candidates[i].shape.parameters == candidates[j].shape.parameters {
                return None;
            }
        }
    }
    let mut family = family?;
    family.call_shapes = candidates
        .into_iter()
        .zip(retained)
        .filter_map(|(candidate, keep)| keep.then_some(candidate.shape))
        .collect();
    if owner.witness().is_some() {
        recorder
            .with_inputs(surface.inputs.as_ref(), surface.model_input.as_ref())
            .non_dependency(&surface.artifacts);
    } else {
        surface.record_hit_gaps(recorder, owner);
    }
    Some(family)
}

struct DispatchCandidate {
    owner: String,
    jdk_artifact_sha256: Option<String>,
    erased_descriptor: Option<(Vec<TypeRef>, Option<TypeRef>)>,
    partial_erased_parameters: Option<Vec<Option<TypeRef>>>,
    shape: JvmExternalCallShape,
}

// Invert only bare receiver variables. More complicated equations need a
// separate proof; a missing binding must never be borrowed from another owner.
fn executed_owner_bindings(
    root_parameters: &[String],
    selected: &JvmExternalCallShape,
    executed: &JvmExternalCallShape,
    target: &brokk_bifrost_analysis::analyzer::semantic::UnmaterializedExternalTarget,
) -> Option<brokk_bifrost_analysis::analyzer::usages::get_definition::ExternalCallTypeBindings> {
    let selected_route = selected.owner_substitutions.as_ref()?;
    let executed_route = executed.owner_substitutions.as_ref()?;
    let supplied = target.type_argument_bindings.as_deref().unwrap_or_default();
    let mut root = std::collections::HashMap::new();
    let empty = std::collections::HashMap::new();
    for (name, route) in selected_route {
        let mut matches = supplied
            .iter()
            .filter(|(parameter, _)| parameter.as_ref() == name.as_str());
        let actual = &matches.next()?.1;
        if matches.next().is_some() {
            return None;
        }
        if actual.contains_unknown() {
            return None;
        }
        match route {
            TypeRef::TypeParameter { name } if root_parameters.contains(name) => {
                if root
                    .insert(name.clone(), actual.clone())
                    .is_some_and(|old| old != *actual)
                {
                    return None;
                }
            }
            term if all_variables_bound(term, &empty) && term == actual => {}
            _ => return None,
        }
    }
    if root_parameters.iter().any(|name| !root.contains_key(name)) {
        return None;
    }
    let mut bindings = executed_route
        .iter()
        .map(|(name, term)| {
            let value = term.substitute(&root, 64)?;
            (!value.contains_unknown()).then_some((name.clone().into_boxed_str(), value))
        })
        .collect::<Option<Vec<_>>>()?;
    bindings.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Some(bindings.into_boxed_slice())
}

struct CollectedInvocationFamily {
    candidates: Vec<DispatchCandidate>,
    graph: std::collections::HashMap<String, Vec<String>>,
    root_id: String,
    root_concrete: bool,
    root_type_parameters: Vec<String>,
    root_fact: std::sync::Arc<TypeFact>,
    root_bounds_certified: bool,
    owners: std::collections::HashMap<String, (String, bool)>,
    pass_over_complete: std::collections::HashMap<String, bool>,
    dispatch_complete: bool,
}

fn collect_invocation_family(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    owner: &ExplicitImportHit,
    member_name: &str,
    access_package: &str,
    target: &brokk_bifrost_analysis::analyzer::semantic::UnmaterializedExternalTarget,
    cancellation: Option<&CancellationToken>,
) -> Option<CollectedInvocationFamily> {
    let overlay = surface.packs.as_ref()?;
    let active = surface.active_models.as_ref()?;
    let root = certified_invocation_root(surface, recorder, owner, access_package)?;
    let root_fact = public_owner_hierarchy(recorder, active, &root)?;
    // Raw generic receivers erase even fixed arguments on their parent edges.
    // Do not build a substituted family without an applied receiver proof.
    let root_bindings = root_fact
        .type_parameters
        .iter()
        .map(|name| (name.clone(), TypeRef::TypeParameter { name: name.clone() }))
        .collect();
    let root_id = owner_key(&root);
    let root_interface = pack_external_type(&root)?.kind == JvmExternalTypeKind::Interface;
    let root_concrete = root_fact.type_kind == TypeKind::Class && !root_fact.is_abstract;
    let root_type_parameters = root_fact.type_parameters.clone();
    let root_bounds_certified = owner_inventory_intact(surface, &root, None)
        && is_exact_jdk_source_archive(
            &root.provenance.producer,
            root.provenance.extraction.as_ref(),
        )
        && root_fact
            .jvm_inventory
            .as_ref()
            .map_or(root_fact.callable_surface_complete, |inventory| {
                inventory.supertypes_complete
            });
    let retained_root_fact = root_fact.clone();
    let mut invocation_complete = true;
    let mut dispatch_complete = true;
    let mut owners = std::collections::HashMap::new();
    let mut pass_over_complete = std::collections::HashMap::new();
    // Hidden owners are capabilities, not names in the public overlay. Keep
    // the activated record that established the provider-local edge with the
    // queue entry, including its shard for member reads.
    type ScopedOwner =
        brokk_bifrost_analysis::analyzer::store::active_models::ActivatedSemanticModelRecord<
            TypeFact,
        >;
    // Carry the already provider-certified record with each queue entry.
    // Re-reading it on dequeue needlessly repeats the same catalog question.
    let mut pending: std::collections::VecDeque<(_, _, _, Option<ScopedOwner>)> =
        std::collections::VecDeque::from([(root, root_bindings, root_fact, None)]);
    let mut seen: std::collections::HashMap<String, std::collections::HashMap<String, TypeRef>> =
        std::collections::HashMap::new();
    let mut graph: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut family: Option<JvmExternalMember> = None;
    let mut candidates = Vec::<DispatchCandidate>::new();
    let mut expansion = ExpansionBudget::new(cancellation);
    let result = (|| {
        let mut edge_visits = 0usize;
        let mut member_visits = 0usize;
        let mut route_seen = std::collections::HashMap::new();
        let mut selected_owners = std::collections::VecDeque::new();
        let mut route_owners = std::collections::HashMap::new();
        while let Some((declaring, bindings, fact, scoped_owner)) = pending.pop_front() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            let declaring_key = owner_key(&declaring);
            if let Some(previous) = route_seen.get(&declaring_key) {
                if previous != &bindings {
                    return None;
                }
                continue;
            }
            if route_seen.len() >= MAX_MEMBER_SURFACE_OWNERS {
                record_fixed_limit(recorder);
                return None;
            }
            expansion.charge_bindings(&bindings)?;
            route_seen.insert(declaring_key.clone(), bindings.clone());
            if !surface.admits_pack_symbol(&declaring) || declaring.provenance.ambiguous {
                return None;
            }
            if scoped_owner.is_none() {
                certified_pack_owner(surface, recorder, &declaring, access_package)?;
            }
            if !owner_inventory_intact(surface, &declaring, None)
                || special_owner_missing_implicit_parent(
                    fact.type_kind,
                    fact.jvm_inventory.is_some(),
                )
            {
                return None;
            }
            let edges = match &fact.jvm_inventory {
                Some(inventory) if inventory.supertypes_complete => &inventory.supertypes,
                None if fact.callable_surface_complete => &fact.hierarchy,
                _ => return None,
            };
            let declaring_type = pack_external_type(&declaring)?;
            owners.insert(
                declaring_key.clone(),
                (
                    declaring.qualified_name.clone(),
                    declaring_type.kind == JvmExternalTypeKind::Interface,
                ),
            );
            route_owners.insert(
                declaring_key.clone(),
                (
                    declaring.clone(),
                    bindings.clone(),
                    fact.clone(),
                    scoped_owner.clone(),
                ),
            );
            let mut has_class_parent = false;
            let mut targets = Vec::new();
            for edge in edges {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return None;
                }
                if edge_visits >= MAX_MEMBER_SURFACE_OWNERS {
                    record_fixed_limit(recorder);
                    return None;
                }
                edge_visits += 1;
                if !matches!(
                    edge.hierarchy_kind,
                    HierarchyKind::Extends | HierarchyKind::Implements
                ) {
                    return None;
                }
                // A hidden target may only be reached through the exact ID on an
                // edge from this activated provider. Never resolve it by name.
                let mut local_public = None;
                if let TypeRef::Declared { id, arguments, .. } = &edge.target {
                    let target_owner = local_edge_owner(recorder, active, &declaring, id)?;
                    if target_owner.record.jvm_hierarchy_only.is_some() {
                        certify_declared_terms_in_domain_many(
                            surface,
                            recorder,
                            access_package,
                            arguments,
                            cancellation,
                            Some(&declaring),
                            None,
                        )?;
                        let mut target_arguments = Vec::with_capacity(arguments.len());
                        for argument in arguments {
                            expansion.charge(argument, None)?;
                            target_arguments.push(expansion.substitute(
                                &normalize_jvm_model_type_ref(Some(overlay), argument),
                                &bindings,
                            )?);
                        }
                        if target_owner.record.type_parameters.len() != target_arguments.len() {
                            return None;
                        }
                        let target = std::sync::Arc::new(
                        brokk_bifrost_analysis::analyzer::semantic_model::overlay::type_symbol(
                            &brokk_bifrost_analysis::analyzer::semantic_model::overlay::locations::CarriedSourceLocations,
                            active, &target_owner.shard, &target_owner.record, false,
                        ),
                    );
                        let target_type = pack_external_type(&target)?;
                        has_class_parent |= target_type.kind != JvmExternalTypeKind::Interface;
                        let target_bindings = target_owner
                            .record
                            .type_parameters
                            .iter()
                            .cloned()
                            .zip(target_arguments)
                            .collect();
                        graph
                            .entry(declaring_key.clone())
                            .or_default()
                            .push(owner_key(&target));
                        let target_fact = target_owner.record.clone();
                        pending.push_back((
                            target,
                            target_bindings,
                            target_fact,
                            Some(target_owner),
                        ));
                        continue;
                    }
                    local_public = Some(target_owner);
                }
                // A Named outer edge remains a classpath lookup. Declared terms
                // within its arguments still belong to this provider.
                certify_declared_terms_in_domain(
                    surface,
                    recorder,
                    access_package,
                    &edge.target,
                    cancellation,
                    Some(&declaring),
                    local_public.as_ref(),
                )?;
                expansion.charge(&edge.target, None)?;
                let target = expansion.substitute(
                    &normalize_jvm_model_type_ref(Some(overlay), &edge.target),
                    &bindings,
                )?;
                let (name, arguments) = match target {
                    TypeRef::Named {
                        name, arguments, ..
                    } => (name, arguments),
                    _ => return None,
                };
                if is_interface_object_slot(declaring_type.kind, edge.hierarchy_kind, &name) {
                    if !arguments.is_empty() {
                        return None;
                    }
                    continue;
                }
                let external = surface.certified_hit(recorder, &name, access_package)?;
                if has_binary_inventory(&declaring, &fact)
                    && matches!(&edge.target, TypeRef::Named { .. })
                {
                    certify_binary_named_parent(surface, recorder, &external, &name)?;
                }
                has_class_parent |= external.kind != JvmExternalTypeKind::Interface;
                targets.push((external, arguments));
            }
            if (!has_class_parent
                && declaring_type.kind != JvmExternalTypeKind::Interface
                && declaring.qualified_name != "java.lang.Object")
                || (root_interface && declaring_key == root_id)
            {
                targets.push((
                    surface.certified_hit(recorder, "java.lang.Object", access_package)?,
                    Vec::new(),
                ));
            }
            for (external, arguments) in targets {
                let JvmExternalDeclarationSource::SemanticPack { declaration_id, .. } =
                    external.source
                else {
                    return None;
                };
                let result = overlay.symbols_with_id(&declaration_id);
                if matches!(result.disposition, SemanticModelOverlayDisposition::Open(_)) {
                    return None;
                }
                let mut matches = result
                    .records
                    .into_iter()
                    .filter(|s| surface.admits_pack_symbol(s));
                let target = matches.next()?;
                if matches.next().is_some() || target.provenance.ambiguous {
                    return None;
                }
                let target_fact = public_owner_hierarchy(recorder, active, &target)?;
                if target_fact.type_parameters.len() != arguments.len() {
                    return None;
                }
                let target_bindings = target_fact
                    .type_parameters
                    .iter()
                    .cloned()
                    .zip(arguments)
                    .collect();
                // Object is an implicit interface member source, not a direct
                // supertype of the interface.
                if !(root_interface && target.qualified_name == "java.lang.Object") {
                    graph
                        .entry(declaring_key.clone())
                        .or_default()
                        .push(owner_key(&target));
                }
                pending.push_back((target, target_bindings, target_fact, None));
            }
        }
        if route_seen.keys().any(|key| reaches(&graph, key, key)) {
            return None;
        }
        // Only actual superclass edges contribute selection owners. A malformed
        // interface edge must not cause a route-only class's members to be read.
        let mut class_key = root_id.clone();
        let mut class_seen = std::collections::HashSet::new();
        loop {
            if !class_seen.insert(class_key.clone()) {
                return None;
            }
            let (name, interface) = owners.get(&class_key)?;
            if *interface {
                return None;
            }
            selected_owners.push_back(route_owners.get(&class_key)?.clone());
            if name == "java.lang.Object" {
                break;
            }
            let parents = graph
                .get(&class_key)
                .into_iter()
                .flatten()
                .filter(|key| owners.get(*key).is_some_and(|(_, interface)| !*interface))
                .collect::<Vec<_>>();
            let [parent] = parents.as_slice() else {
                return None;
            };
            class_key = (*parent).clone();
        }
        // An interface's members are read only here, to identify T itself.
        let target_interfaces = owners
            .iter()
            .filter(|(_, (name, interface))| *interface && name == target.owner_fqn())
            .map(|(key, _)| key)
            .collect::<Vec<_>>();
        if target_interfaces.len() > 1 {
            return None;
        }
        if let Some(key) = target_interfaces.first() {
            selected_owners.push_back(route_owners.get(*key)?.clone());
        }
        while let Some((declaring, bindings, fact, scoped_owner)) = selected_owners.pop_front() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            let declaring_key = owner_key(&declaring);
            if let Some(previous) = seen.get(&declaring_key) {
                if previous != &bindings {
                    return None;
                }
                continue;
            }
            if seen.len() >= MAX_MEMBER_SURFACE_OWNERS {
                record_fixed_limit(recorder);
                return None;
            }
            expansion.charge_bindings(&bindings)?;
            seen.insert(declaring_key.clone(), bindings.clone());
            if !surface.admits_pack_symbol(&declaring) || declaring.provenance.ambiguous {
                return None;
            }
            if scoped_owner.is_none() {
                certified_pack_owner(surface, recorder, &declaring, access_package)?;
            }
            if !owner_inventory_intact(surface, &declaring, Some(member_name)) {
                return None;
            }
            // Only the audited v48 JVM producers certify these self-return IDs
            // against the lexical source owner or binary descriptor.
            let certified_self_return = matches!(
                declaring.provenance.producer.as_str(),
                "bifrost-jdk-source-zip"
                    | "bifrost-jdk-jmods"
                    | "bifrost-java-jar"
                    | "bifrost-jvm-dependency"
            ) && declaring.provenance.extraction.as_ref().is_some_and(
                |extraction| {
                    matches!(
                        extraction.kind,
                        ArtifactExtractionKind::JdkSourceZip
                            | ArtifactExtractionKind::JdkJmodSet
                            | ArtifactExtractionKind::JavaClassJar
                    )
                },
            ) && overlay
                .pack_requires_loss_receipt(&declaring.provenance.pack_digest)
                && overlay.pack_names_every_loss(&declaring.provenance.pack_digest);
            if special_owner_missing_implicit_parent(fact.type_kind, fact.jvm_inventory.is_some()) {
                return None;
            }
            let source = matches!(
                declaring.provenance.producer.as_str(),
                "bifrost-java-jar" | "bifrost-jdk-source-zip" | "bifrost-jvm-dependency"
            ) && declaring.provenance.extraction.as_ref().is_some_and(|e| {
                matches!(
                    &e.kind,
                    ArtifactExtractionKind::JavaSourceJar | ArtifactExtractionKind::JdkSourceZip
                )
            });
            let target_only = declaring.qualified_name == target.owner_fqn()
                && pack_external_type(&declaring)?.kind == JvmExternalTypeKind::Interface;
            let members: Vec<(std::sync::Arc<_>, Option<u32>)> = if target_only
                && target.selected_external_descriptor.is_some()
            {
                let identity = target.selected_external_descriptor.as_ref()?;
                if identity.owner.owner_fqn.as_ref() != declaring.qualified_name
                    || identity.owner.provider_id.as_ref()
                        != jvm_external_provider_id(&declaring.provenance.pack_digest)
                {
                    return None;
                }
                let (digest, id) = family_read_result(recorder,
                    brokk_bifrost_analysis::analyzer::store::active_models::selected_external_descriptor(active, identity, "java"))??;
                if digest != declaring.provenance.pack_digest {
                    return None;
                }
                let found = overlay.symbols_with_id(&id);
                if matches!(found.disposition, SemanticModelOverlayDisposition::Open(_)) {
                    return None;
                }
                let mut records = found.records.into_iter().filter(|symbol| {
                    symbol.provenance.pack_digest == digest && symbol.provenance.record_id == id
                });
                let symbol = records.next()?;
                if records.next().is_some() {
                    return None;
                }
                vec![(symbol, None)]
            } else if let Some(scoped) = &scoped_owner {
                // Guard filtering can hide a more specific overload. Check the
                // original confined inventory, even when the guard is active,
                // before admitting the filtered family to overload ranking.
                let uncancelled = CancellationToken::default();
                if guard_read_result(recorder, brokk_bifrost_analysis::analyzer::store::active_models::owner_has_guarded_named_member_bounded(
                active, scoped, member_name, 4096, cancellation.unwrap_or(&uncancelled),
            ))? {
                return None;
            }
                // Ordinals count every member of the owner, including unrelated
                // names. Bound that inventory separately from the much smaller
                // number of candidate methods visited for this invocation.
                let members = bounded_family_read_result(
                recorder,
                brokk_bifrost_analysis::analyzer::store::active_models::owner_provider_members_bounded(
                    active, scoped, 4096,
                ),
            )?;
                let mut ids = std::collections::HashSet::new();
                if members.iter().any(|member| !ids.insert(&member.id)) {
                    return None;
                }
                members
                .into_iter()
                .enumerate()
                .filter(|(_, member)| member.name == member_name)
                .map(|(ordinal, member)| (std::sync::Arc::new(
                    brokk_bifrost_analysis::analyzer::semantic_model::overlay::member_symbol(
                        &brokk_bifrost_analysis::analyzer::semantic_model::overlay::locations::CarriedSourceLocations,
                        active, &scoped.shard, &member, Some(&declaring.qualified_name), false,
                    ),
                ), Some(ordinal as u32)))
                .collect()
            } else {
                let found = overlay.members_named_for_provider(
                    &declaring.id,
                    member_name,
                    &declaring.language,
                    &declaring.provenance.pack_digest,
                );
                if matches!(found.disposition, SemanticModelOverlayDisposition::Open(_)) {
                    return None;
                }
                found
                    .records
                    .into_iter()
                    .map(|symbol| (symbol, None))
                    .collect()
            };
            // Public overlay symbols do not retain declaration guards. Bind each
            // structural and contributing member back to its surviving provider
            // record before using the family as an exhaustive ranking witness.
            if scoped_owner.is_none() {
                let mut identities = Vec::new();
                for (symbol, _) in &members {
                    if !method_invocation_kind(symbol.kind) {
                        continue;
                    }
                    for provenance in std::iter::once(&symbol.provenance)
                        .chain(symbol.semantic_contributors.iter())
                    {
                        if identities.len() >= MAX_MEMBER_SURFACE_OWNERS {
                            let _ = guard_read_result(recorder, Ok(None));
                            return None;
                        }
                        identities.push((
                            provenance.pack_digest.as_str(),
                            provenance.record_id.as_str(),
                        ));
                    }
                }
                let uncancelled = CancellationToken::default();
                if guard_read_result(recorder, brokk_bifrost_analysis::analyzer::store::active_models::surviving_provider_members_guarded_bounded(
                active, &identities, MAX_MEMBER_SURFACE_OWNERS,
                cancellation.unwrap_or(&uncancelled),
            ))? {
                return None;
            }
            }
            // The exact JDK source producer only certifies an uncurated named
            // family after parsing the owner's complete direct hierarchy and all
            // declarations of that name. A curated alias may force the bit on
            // without that proof, and an absent family supplies no witness.
            let named = members
                .iter()
                .map(|(symbol, _)| symbol)
                .filter(|symbol| method_invocation_kind(symbol.kind))
                .collect::<Vec<_>>();
            let named_source_complete = is_exact_jdk_source_archive(
                &declaring.provenance.producer,
                declaring.provenance.extraction.as_ref(),
            ) && declaring.jvm_owner_family_enumerated
                && !named.is_empty()
                && named.iter().all(|symbol| {
                    surface.admits_pack_symbol(symbol)
                        && !symbol.provenance.ambiguous
                        && symbol.provenance.pack_digest == declaring.provenance.pack_digest
                        && symbol.callable_family_complete
                        && symbol.aliases.is_empty()
                });
            // A named family can close independently of an unrelated method loss.
            // Its producer witness also certifies the direct hierarchy; the loss
            // receipt above must account for every omission and exclude this family.
            // Source omits package-private members, so the packages must differ.
            let source_projection = if let Some(scoped) = &scoped_owner {
                let source_only = fact
                    .jvm_inventory
                    .as_ref()
                    .is_none_or(|inventory| !inventory.callables_complete);
                if source_only
                    && !scoped_source_owner_complete(
                        &declaring.provenance.producer,
                        declaring.provenance.extraction.as_ref(),
                        fact.callable_surface_complete || named_source_complete,
                        &scoped.record.jvm_hierarchy_only.as_ref()?.package,
                        access_package,
                    )
                {
                    return None;
                }
                source_only
            } else {
                false
            };
            let (_edges, complete) = match &fact.jvm_inventory {
                Some(inventory) => (
                    &inventory.supertypes,
                    inventory.supertypes_complete
                        && (inventory.callables_complete || source_projection),
                ),
                None => (
                    &fact.hierarchy,
                    source && (fact.callable_surface_complete || named_source_complete),
                ),
            };
            invocation_complete &= complete;
            // A complete public surface can omit package-private declarations.
            // The compilation unit cannot legally override one across packages.
            let package_differs = if let Some(scoped) = &scoped_owner {
                scoped.record.jvm_hierarchy_only.as_ref()?.package != access_package
            } else {
                !source_owner_may_share_package(&declaring.qualified_name, access_package)
            };
            let projected_complete = fact.callable_surface_complete && package_differs;
            let (hierarchy_complete, callable_complete) = match &fact.jvm_inventory {
                Some(inventory) => (
                    inventory.supertypes_complete,
                    inventory.callables_complete || projected_complete,
                ),
                None => (fact.callable_surface_complete, projected_complete),
            };
            dispatch_complete &= hierarchy_complete;
            pass_over_complete.insert(declaring_key.clone(), callable_complete);
            if !invocation_complete && !dispatch_complete {
                return None;
            }
            if scoped_owner.is_none()
                && !(target_only && target.selected_external_descriptor.is_some())
                && let Some(inventory) = &fact.jvm_inventory
            {
                // These members are not in the public overlay. They may affect
                // selection when visible; never certify their absence by omission.
                if inventory.additional_members.iter().any(|m| {
                    m.name == member_name
                        && matches!(m.member_kind, MemberKind::Method | MemberKind::Function)
                }) {
                    return None;
                }
            }
            let mut declaring_type = pack_external_type(&declaring)?;
            if let Some(scoped) = &scoped_owner {
                declaring_type.package_name =
                    scoped.record.jvm_hierarchy_only.as_ref()?.package.clone();
            }
            owners.insert(
                declaring_key.clone(),
                (
                    declaring.qualified_name.clone(),
                    declaring_type.kind == JvmExternalTypeKind::Interface,
                ),
            );
            let implicit_object = root_interface && declaring.qualified_name == "java.lang.Object";
            // Source inventory omits package-private members. They can be visible
            // to this use site when it is in the declaring package.
            if source
                && scoped_owner.is_none()
                && source_owner_may_share_package(&declaring.qualified_name, access_package)
            {
                return None;
            }
            for (symbol, ordinal) in members {
                if !method_invocation_kind(symbol.kind) {
                    continue;
                }
                if member_visits >= MAX_MEMBER_SURFACE_OWNERS {
                    record_fixed_limit(recorder);
                    return None;
                }
                member_visits += 1;
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return None;
                }
                if symbol.provenance.ambiguous || !surface.admits_pack_symbol(&symbol) {
                    return None;
                }
                // A source-only method can remain in a merged pack even when it
                // has no corresponding binary declaration. The source producer
                // clears this bit; the merge restores it only for a matching
                // binary family. Owner inventory alone cannot certify the method.
                if !source_jar_callable_has_binary_authority(
                    declaring.provenance.extraction.as_ref(),
                    symbol.callable_family_complete,
                ) {
                    return None;
                }
                if !symbol.callable_family_complete
                    && !(declaring.jvm_owner_family_enumerated
                        && owner_inventory_intact(surface, &declaring, Some(member_name)))
                {
                    return None;
                }
                let visibility = semantic_visibility(symbol.visibility);
                // JLS 9.2 contributes only Object's public instance methods to
                // interface members. Their implicit declarations have no model ID.
                if implicit_object && (visibility != JvmVisibility::Public || symbol.is_static) {
                    continue;
                }
                let inherited = declaring_key != root_id;
                if visibility == JvmVisibility::Private {
                    invocation_complete = false;
                }
                if inherited
                    && symbol.is_static
                    && declaring_type.kind == JvmExternalTypeKind::Interface
                {
                    continue;
                }
                if visibility == JvmVisibility::Protected
                    || visibility == JvmVisibility::PackagePrivate
                {
                    invocation_complete = false;
                }
                if visibility != JvmVisibility::Private
                    && visibility != JvmVisibility::PackagePrivate
                    && visibility != JvmVisibility::Protected
                    && !is_visible_from_package(
                        visibility,
                        &declaring_type.package_name,
                        access_package,
                    )
                {
                    continue;
                }
                let signature = symbol.structured_signature.as_ref()?;
                // Normalization and the retained model record both clone source terms.
                for parameter in &signature.parameters {
                    certify_declared_terms(
                        surface,
                        recorder,
                        access_package,
                        &parameter.r#type,
                        cancellation,
                    )?;
                    expansion.charge(&parameter.r#type, None)?;
                    expansion.charge(&parameter.r#type, None)?;
                }
                if let Some(returns) = &signature.returns {
                    if !(scoped_owner.is_some()
                        && certified_self_return
                        && declared_self_return(Some(returns), &declaring.id))
                    {
                        certify_declared_terms(
                            surface,
                            recorder,
                            access_package,
                            returns,
                            cancellation,
                        )?;
                    }
                    expansion.charge(returns, None)?;
                }
                // Method type parameters shadow class parameters; leave their own
                // variables untouched while applying the class path substitution.
                expansion.charge_bindings(&bindings)?;
                let mut substitutions = bindings.clone();
                for name in &signature.type_parameters {
                    substitutions
                        .insert(name.clone(), TypeRef::TypeParameter { name: name.clone() });
                }
                let parameters = signature
                    .parameters
                    .iter()
                    .map(|p| {
                        expansion.substitute(
                            &normalize_jvm_model_type_ref(Some(overlay), &p.r#type),
                            &substitutions,
                        )
                    })
                    .collect::<Option<Vec<_>>>()?;
                let returns = match &signature.returns {
                    Some(ty) => Some(expansion.substitute(ty, &substitutions)?),
                    None => None,
                };
                let record = ProjectedNativeModelMember::reached(symbol.as_ref().clone(),
                brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelSymbolRef { symbol_id: symbol.id.clone(), provider: brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelProvider::from(&symbol.provenance) },
                brokk_bifrost_resolution::resolution::ExternalOwnerIdentity { provider_id: jvm_external_provider_id(&declaring.provenance.pack_digest).into(), owner_fqn: declaring.qualified_name.clone().into() });
                expansion.charge_bindings(&bindings)?;
                let shape = JvmExternalCallShape {
                owner_substitutions: Some(bindings.clone()),
                model_record: (!implicit_object).then(|| Box::new(record)),
                visibility,
                inventory_identity: match (scoped_owner.as_ref(), ordinal) {
                    (Some(scoped), Some(ordinal)) => Some(brokk_bifrost_resolution::resolution::fact_source::ExternalMemberIdentity {
                        owner: brokk_bifrost_resolution::resolution::fact_source::ExternalOwnerIdentity {
                            provider_id: jvm_external_provider_id(&declaring.provenance.pack_digest).into(),
                            owner_fqn: declaring.qualified_name.clone().into(),
                        },
                        ordinal,
                        hidden_owner_record_id: Some(scoped.record.id.clone().into()),
                        hidden_visible_lookup: None,
                    }),
                    (None, None) => None,
                    _ => return None,
                },
                non_overridable: symbol.non_overridable,
                is_abstract: symbol.declaration_is_abstract,
                parameter_count: u32::try_from(parameters.len()).ok()?,
                parameters,
                has_type_parameters: !signature.type_parameters.is_empty(),
                type_parameters: signature.type_parameters.clone(),
                unbounded_method_variables: java_unbounded_method_variables(signature),
                is_static: symbol.is_static,
                variadic: signature.parameters.iter().any(|p| p.variadic),
                returns,
            };
                if family.is_none() {
                    if let Some(returns) = &shape.returns {
                        expansion.charge(returns, None)?;
                    }
                    family = Some(JvmExternalMember {
                        fqn: symbol.qualified_name.clone(),
                        declaring_package: declaring_type.package_name.clone(),
                        visibility,
                        returns: shape.returns.clone(),
                        is_static: shape.is_static,
                        is_constant: false,
                        field_type: None,
                        jdk_artifact_sha256: (symbol
                            .provenance
                            .activation
                            .matched_evidence
                            .ecosystem
                            == "jdk")
                            .then(|| {
                                symbol
                                    .provenance
                                    .activation
                                    .matched_evidence
                                    .artifact_sha256
                                    .clone()
                            })
                            .flatten(),
                        unshaped_model_records: Vec::new(),
                        call_shapes: Vec::new(),
                        call_shapes_incomplete: false,
                        inherited_rivals: Vec::new(),
                        inherited_rivals_unreadable: false,
                        declared_on_receiver: false,
                    });
                }
                let erased_descriptor =
                    certified_erased_descriptor(&declaring, &symbol, &fact, signature, overlay);
                let partial_erased_parameters = (erased_descriptor.is_none()
                    && certified_source_erasure(&declaring, &symbol, &fact, signature))
                .then(|| {
                    signature
                        .parameters
                        .iter()
                        .map(|p| source_erased_term(&p.r#type, &fact, signature, overlay, 64))
                        .collect()
                });
                candidates.push(DispatchCandidate {
                    owner: declaring_key.clone(),
                    jdk_artifact_sha256: (symbol.provenance.activation.matched_evidence.ecosystem
                        == "jdk")
                        .then(|| {
                            symbol
                                .provenance
                                .activation
                                .matched_evidence
                                .artifact_sha256
                                .clone()
                        })
                        .flatten(),
                    erased_descriptor,
                    partial_erased_parameters,
                    shape,
                });
            }
        }
        // Reject malformed cyclic ancestry even if a duplicate visit reached an
        // already-collected owner. Do not infer reachability from traversal order.
        if seen.keys().any(|owner| reaches(&graph, owner, owner)) {
            return None;
        }
        family?;
        Some(CollectedInvocationFamily {
            candidates,
            graph,
            root_id,
            root_concrete,
            root_type_parameters,
            root_fact: retained_root_fact,
            root_bounds_certified,
            owners,
            pass_over_complete,
            dispatch_complete,
        })
    })();
    constructor_expansion_result(recorder, &expansion, result)
}

// Erasure of a projected C0 term. Class-file owner constraints are not
// certified by this model, so variables require audited source bounds.
fn erased_projected_parameter(
    term: &TypeRef,
    root: &TypeFact,
    bounds_certified: bool,
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    depth: usize,
) -> Option<TypeRef> {
    if depth == 0 {
        return None;
    }
    match normalize_jvm_model_type_ref(Some(overlay), term) {
        TypeRef::Named { name, .. } => Some(TypeRef::named(name)),
        TypeRef::Array { element } => Some(TypeRef::Array {
            element: Box::new(erased_projected_parameter(
                &element,
                root,
                bounds_certified,
                overlay,
                depth - 1,
            )?),
        }),
        TypeRef::TypeParameter { name }
            if bounds_certified && root.type_parameters.contains(&name) =>
        {
            let mut bounds = root
                .type_parameter_constraints
                .iter()
                .filter(|bound| bound.parameter == name);
            let Some(bound) = bounds.next() else {
                return Some(TypeRef::named("java.lang.Object".to_owned()));
            };
            if bounds.next().is_some() {
                return None;
            }
            let [bound] = bound.constraint.referenced_types.as_slice() else {
                return None;
            };
            erased_projected_parameter(bound, root, bounds_certified, overlay, depth - 1)
        }
        _ => None,
    }
}

// A method variable or unrecognized shape is undecided. An independently
// known unequal position proves these projected parameter lists differ.
fn projected_parameter_equal(
    left: &TypeRef,
    right: &TypeRef,
    method_parameters: &[String],
    root_parameters: &[String],
) -> Option<bool> {
    match (left, right) {
        (TypeRef::TypeParameter { name }, _) if !root_parameters.contains(name) => None,
        (_, TypeRef::TypeParameter { name }) if !root_parameters.contains(name) => None,
        (TypeRef::TypeParameter { name }, _) if method_parameters.contains(name) => None,
        (_, TypeRef::TypeParameter { name }) if method_parameters.contains(name) => None,
        (TypeRef::TypeParameter { name: a }, TypeRef::TypeParameter { name: b }) => Some(a == b),
        (TypeRef::TypeParameter { .. }, TypeRef::Named { .. })
        | (TypeRef::Named { .. }, TypeRef::TypeParameter { .. }) => Some(false),
        (
            TypeRef::Named {
                name: a,
                arguments: aa,
                ..
            },
            TypeRef::Named {
                name: b,
                arguments: ba,
                ..
            },
        ) => {
            if a != b || aa.len() != ba.len() {
                return Some(false);
            }
            let mut undecided = false;
            for (a, b) in aa.iter().zip(ba) {
                match projected_parameter_equal(a, b, method_parameters, root_parameters) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => undecided = true,
                }
            }
            (!undecided).then_some(true)
        }
        (TypeRef::Array { element: a }, TypeRef::Array { element: b }) => {
            projected_parameter_equal(a, b, method_parameters, root_parameters)
        }
        (TypeRef::Array { .. }, TypeRef::Named { .. } | TypeRef::TypeParameter { .. })
        | (TypeRef::Named { .. } | TypeRef::TypeParameter { .. }, TypeRef::Array { .. }) => {
            Some(false)
        }
        _ => None,
    }
}

/// Select the JVM-executed class member by a certified erased descriptor.
/// Routes certify substitutions without reading route-only owners' members.
/// Target identification separately reads the selected record or its unique
/// complete arity family; only classes provide selection candidates. Shared
/// owner admission is tracked by #17630. A projected match with a different
/// descriptor can indicate an omitted bridge, so the proof refuses.
pub(super) fn executed_member(
    surface: &JvmExternalDeclarations<'_>,
    recorder: &QueryGapRecorder<'_>,
    owner: &ExplicitImportHit,
    target: &brokk_bifrost_analysis::analyzer::semantic::UnmaterializedExternalTarget,
    access_package: &str,
    selected_jdk_artifact: Option<
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationEvidence,
    >,
    cancellation: Option<&CancellationToken>,
) -> Result<
    brokk_bifrost_analysis::analyzer::i_analyzer::ExecutedExternalMember,
    brokk_bifrost_analysis::analyzer::i_analyzer::ExecutedMemberFailure,
> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::{
        ExecutedExternalMember, ExecutedMemberFailure as Failure,
    };
    let collected = collect_invocation_family(
        surface,
        recorder,
        owner,
        target.member(),
        access_package,
        target,
        cancellation,
    )
    .ok_or(Failure::RouteUnproven)?;
    if !collected.root_concrete {
        return Err(Failure::ExactClassNotConcrete);
    }
    if !collected.dispatch_complete {
        return Err(Failure::RouteUnproven);
    }
    let active = surface
        .active_models
        .as_ref()
        .ok_or(Failure::RouteUnproven)?;
    let identity = |candidate: &DispatchCandidate| {
        let shape = &candidate.shape;
        if collected
            .owners
            .get(&candidate.owner)
            .is_some_and(|(name, interface)| *interface && name == target.owner_fqn())
            && let Some(identity) = &target.selected_external_descriptor
        {
            // The target-only lookup already checked this exact provider record.
            return Some(identity.clone());
        }
        if let Some(identity) = &shape.inventory_identity {
            return Some(identity.clone());
        }
        let record = shape.model_record.as_ref()?;
        family_read_result(
            recorder,
            brokk_bifrost_analysis::analyzer::store::active_models::external_member_identity_of_record(
                active,
                record.owner.owner_fqn.as_ref(),
                &record.declaration.provenance.pack_digest,
                &record.declaration.id,
                "java",
            ),
        )?
    };
    let target_candidates = collected
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.shape.parameter_count == target.arity()
                && collected
                    .owners
                    .get(&candidate.owner)
                    .is_some_and(|(name, _)| name == target.owner_fqn())
        })
        .collect::<Vec<_>>();
    let selected = if let Some(descriptor) = &target.selected_external_descriptor {
        let matches = target_candidates
            .iter()
            .copied()
            .filter(|candidate| identity(candidate).as_ref() == Some(descriptor))
            .collect::<Vec<_>>();
        match matches.as_slice() {
            [one] => *one,
            _ => return Err(Failure::StaticTargetUnidentified),
        }
    } else {
        // Java's resolver-owned arity fallback derives the owner from the
        // declaring member's FQN (java_owner_of_external_type, #2371).
        // Synthetic syntax-only targets have no such declaring-owner proof.
        if !target.has_resolver_owned_call_shape() {
            return Err(Failure::StaticTargetUnidentified);
        }
        match target_candidates.as_slice() {
            [one] => *one,
            _ => return Err(Failure::StaticTargetUnidentified),
        }
    };
    if target.selected_external_descriptor.is_none()
        && !collected
            .pass_over_complete
            .get(&selected.owner)
            .copied()
            .unwrap_or(false)
    {
        return Err(Failure::StaticTargetUnidentified);
    }
    let selected_shape = &selected.shape;
    if selected_shape.is_static
        || !matches!(
            selected_shape.visibility,
            JvmVisibility::Public | JvmVisibility::Protected
        )
    {
        return Err(Failure::Unsupported);
    }
    if selected_shape.has_type_parameters
        || selected_shape
            .parameters
            .iter()
            .any(TypeRef::contains_unknown)
    {
        return Err(Failure::MemberSignatureUnknown);
    }
    let selected_descriptor = selected
        .erased_descriptor
        .as_ref()
        .ok_or(Failure::MemberSignatureUnknown)?;
    if !reaches(&collected.graph, &collected.root_id, &selected.owner)
        && collected.root_id != selected.owner
    {
        return Err(Failure::RouteUnproven);
    }
    let mut current = &collected.root_id;
    loop {
        let mut matching = Vec::new();
        for candidate in collected.candidates.iter().filter(|candidate| {
            candidate.owner == *current && candidate.shape.parameter_count == target.arity()
        }) {
            let erased_parameters_differ = match &candidate.erased_descriptor {
                Some(descriptor) if descriptor.0 == selected_descriptor.0 => false,
                Some(_) => true,
                None => {
                    let Some(partial) = &candidate.partial_erased_parameters else {
                        return Err(Failure::MemberSignatureUnknown);
                    };
                    if !partial
                        .iter()
                        .zip(&selected_descriptor.0)
                        .any(|(a, b)| a.as_ref().is_some_and(|a| a != b))
                    {
                        return Err(Failure::MemberSignatureUnknown);
                    }
                    true
                }
            };
            if !erased_parameters_differ {
                let descriptor = candidate
                    .erased_descriptor
                    .as_ref()
                    .expect("equal erasure has a full descriptor");
                if candidate.shape.is_static
                    || matches!(
                        candidate.shape.visibility,
                        JvmVisibility::Private | JvmVisibility::PackagePrivate
                    )
                {
                    return Err(Failure::Unsupported);
                }
                if descriptor.1 != selected_descriptor.1 {
                    return Err(Failure::BridgeUnproven);
                }
                matching.push(candidate);
            } else {
                let candidate_method_parameters = &candidate.shape.type_parameters;
                let comparisons = candidate
                    .shape
                    .parameters
                    .iter()
                    .zip(&selected_shape.parameters)
                    .map(|(candidate, target)| {
                        let projected = projected_parameter_equal(
                            candidate,
                            target,
                            candidate_method_parameters,
                            &collected.root_type_parameters,
                        );
                        let erased = surface
                            .packs
                            .as_ref()
                            .and_then(|overlay| {
                                erased_projected_parameter(
                                    target,
                                    &collected.root_fact,
                                    collected.root_bounds_certified,
                                    overlay,
                                    64,
                                )
                            })
                            .and_then(|erased| {
                                projected_parameter_equal(
                                    candidate,
                                    &erased,
                                    candidate_method_parameters,
                                    &collected.root_type_parameters,
                                )
                            });
                        match (projected, erased) {
                            (Some(false), Some(false)) => Some(false),
                            (Some(true), _) | (_, Some(true)) => Some(true),
                            _ => None,
                        }
                    })
                    .collect::<Vec<_>>();
                if comparisons.contains(&Some(false)) {
                    continue;
                }
                if comparisons.contains(&None) {
                    return Err(Failure::MemberSignatureUnknown);
                }
                return Err(Failure::BridgeUnproven);
            }
        }
        if matching.len() > 1 {
            return Err(Failure::Ambiguous);
        }
        if let Some(candidate) = matching.first() {
            let shape = &candidate.shape;
            if shape.is_static
                || shape.is_abstract
                || (selected_shape.visibility == JvmVisibility::Public
                    && shape.visibility != JvmVisibility::Public)
            {
                return Err(Failure::Unsupported);
            }
            let member_identity = identity(candidate).ok_or(Failure::MemberSignatureUnknown)?;
            return Ok(ExecutedExternalMember {
                owner_fqn: member_identity.owner.owner_fqn.as_ref().into(),
                identity: member_identity,
                owner_bindings: executed_owner_bindings(
                    &collected.root_type_parameters,
                    selected_shape,
                    shape,
                    target,
                ),
                selected_jdk_artifact: selected_jdk_artifact.filter(|artifact| {
                    candidate
                        .jdk_artifact_sha256
                        .as_deref()
                        .is_some_and(|digest| artifact.contains_raw_sha256(digest))
                }),
            });
        }
        let Some((name, _)) = collected.owners.get(current) else {
            return Err(Failure::RouteUnproven);
        };
        if !collected
            .pass_over_complete
            .get(current)
            .copied()
            .unwrap_or(false)
        {
            return Err(Failure::IncompleteInventory);
        }
        if name == "java.lang.Object" {
            break;
        }
        let parents = collected
            .graph
            .get(current)
            .into_iter()
            .flatten()
            .filter(|parent| {
                collected
                    .owners
                    .get(*parent)
                    .is_some_and(|(_, interface)| !interface)
            })
            .collect::<Vec<_>>();
        current = match parents.as_slice() {
            [parent] => parent,
            _ => return Err(Failure::RouteUnproven),
        };
    }
    Err(Failure::NoConcreteClassImplementation)
}

#[cfg(test)]
mod binary_parent_tests {
    use super::*;

    #[test]
    fn scoped_constructor_owner_read_failure_and_ambiguity_bar_fallback() {
        // The closure is the exact provider-bound read used after the public
        // owner was selected. No row, an open read, and duplicate rows must
        // all leave the ordinary constructor fallback barred.
        let reasons = std::cell::RefCell::new(Vec::new());
        let recorder = QueryGapRecorder::collecting(&reasons);
        for rows in [
            Err(brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen::jvm("read failed")),
            Ok(vec![]),
            Ok(vec![1, 2]),
        ] {
            let mut affected = false;
            let selected = unique_constructor_scoped_owner(&mut affected, &recorder, || rows);
            assert!(affected);
            assert!(selected.is_none());
        }
        let mut affected = false;
        assert_eq!(
            unique_constructor_scoped_owner(&mut affected, &recorder, || Ok(vec![1])),
            Some(1)
        );
        assert!(affected);
        let reasons = reasons.borrow();
        assert_eq!(reasons.len(), 1);
        assert!(reasons[0].is_execution_dependent());
    }

    #[test]
    fn conversion_graph_prepass_records_cancellation_and_depth_limit() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        let reasons = std::cell::RefCell::new(Vec::new());
        let recorder = QueryGapRecorder::collecting(&reasons);
        let index = JvmExternalDeclarationIndex::default();
        let surface = JvmExternalDeclarations::new(&index, None);
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        assert!(
            certify_conversion_ancestry(&surface, &recorder, "client", &[], Some(&cancellation))
                .is_none()
        );
        let mut deep = TypeRef::named("api.Leaf");
        for _ in 0..65 {
            deep = TypeRef::Array {
                element: Box::new(deep),
            };
        }
        assert!(
            certify_conversion_ancestry(&surface, &recorder, "client", &[deep], None).is_none()
        );
        let reasons = reasons.borrow();
        assert!(
            reasons
                .iter()
                .any(|reason| matches!(reason, QueryReadIncomplete::Cancelled))
        );
        assert!(reasons.iter().any(|reason| matches!(
            reason,
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                    "fixed_limit"
                ),
                ..
            }
        )));
    }

    #[test]
    fn scoped_conversion_graph_preserves_hidden_reachability_and_endpoint_boundaries() {
        let graph = CertifiedConversionGraph::test_graph(
            &[
                ("api.Child", "a:child"),
                ("api.Marker", "a:marker"),
                ("api.Other", "b:other"),
            ],
            &[
                ("a:child", &["a:hidden"]),
                ("a:hidden", &["a:marker"]),
                ("a:marker", &[]),
                ("b:other", &[]),
            ],
            &["a:child", "a:marker", "b:other"],
            &[],
        );
        let child = TypeRef::named("api.Child");
        let marker = TypeRef::named("api.Marker");
        let other = TypeRef::named("api.Other");
        assert_eq!(graph.nominal_widening(&child, &marker), Some(true));
        assert_eq!(graph.nominal_widening(&child, &other), Some(false));
        assert_eq!(
            graph.nominal_widening(&child, &TypeRef::named("api.Missing")),
            None
        );
        assert_eq!(
            graph.nominal_widening(&child, &TypeRef::named("a:hidden")),
            None
        );
        assert!(!graph.public_closure_certified(&child));
        assert!(graph.public_closure_certified(&marker));
    }

    #[test]
    fn inherited_scoped_read_preserves_absence_and_records_operational_failures() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen;
        let reasons = std::cell::RefCell::new(Vec::new());
        let recorder = QueryGapRecorder::collecting(&reasons);
        // A successful empty provider read is a semantic absence, not a read failure.
        assert!(
            family_read_result(&recorder, Ok::<_, FamilyOpen>(Vec::<usize>::new()))
                .unwrap()
                .is_empty()
        );
        assert!(reasons.borrow().is_empty());
        assert!(
            family_read_result::<Vec<usize>>(
                &recorder,
                Err(FamilyOpen::jvm("provider unavailable"))
            )
            .is_none()
        );
        assert!(
            family_read_result::<Vec<usize>>(&recorder, Err(FamilyOpen::jvm_cancelled())).is_none()
        );
        assert!(bounded_family_read_result::<Vec<usize>>(&recorder, Ok(None)).is_none());
        let reasons = reasons.borrow();
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                QueryReadIncomplete::SemanticEvidenceUnavailable(_)
            ))
        );
        assert!(
            reasons
                .iter()
                .any(|reason| matches!(reason, QueryReadIncomplete::Cancelled))
        );
        assert!(reasons.iter().any(|reason| matches!(
            reason,
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                    "fixed_limit"
                ),
                ..
            }
        )));
    }

    #[test]
    fn constructor_bounded_read_and_expansion_report_limits() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        let reasons = std::cell::RefCell::new(Vec::new());
        let recorder = QueryGapRecorder::collecting(&reasons);
        assert!(bounded_family_read_result::<Vec<usize>>(&recorder, Ok(None)).is_none());
        let mut budget = ExpansionBudget::new(None);
        budget.remaining = 0;
        let charged = budget.charge(&TypeRef::named("example.Type"), None);
        assert!(constructor_expansion_result(&recorder, &budget, charged).is_none());
        assert!(reasons.borrow().iter().any(|reason| matches!(
            reason,
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                    "fixed_limit"
                ),
                ..
            }
        )));
    }

    #[test]
    fn constructor_read_failures_reach_the_active_query() {
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        let root = tempfile::tempdir().unwrap();
        let analyzer = crate::analyzer::java::JavaAnalyzer::from_project(
            brokk_bifrost_core::analyzer::project::TestProject::new(
                root.path(),
                brokk_bifrost_core::analyzer::model::Language::Java,
            ),
        );
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let recorder = QueryGapRecorder::new(&analyzer);
        let mut affected = false;
        let selected = unique_constructor_scoped_owner::<usize>(&mut affected, &recorder, || {
            Err(
                brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen::jvm(
                    "constructor lookup unavailable",
                ),
            )
        });
        assert!(affected && selected.is_none());
        assert!(bounded_family_read_result::<Vec<usize>>(&recorder, Ok(None)).is_none());
        let reasons = scope.captured_read_incompleteness();
        assert!(
            reasons
                .iter()
                .any(QueryReadIncomplete::is_execution_dependent)
        );
        assert!(reasons.iter().any(|reason| matches!(
            reason,
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                    "fixed_limit"
                ),
                ..
            }
        )));
        assert!(scope.read_completion().is_err());
    }

    #[test]
    fn unavailable_constructor_owner_bars_legacy_fallback() {
        let index = JvmExternalDeclarationIndex::default();
        let surface = JvmExternalDeclarations::new(&index, None);
        let reasons = std::cell::RefCell::new(Vec::new());
        let recorder = QueryGapRecorder::collecting(&reasons);
        let (affected, proof) = local_constructor_invocation(
            &surface,
            &recorder,
            "example.Visible",
            &[],
            None,
            &CancellationToken::new(),
        );
        assert!(
            affected,
            "missing selected owner cannot prove the scoped route inapplicable"
        );
        assert!(proof.is_none());
    }

    #[test]
    fn pre_cancelled_constructor_proof_bars_fallback() {
        let index = JvmExternalDeclarationIndex::default();
        let surface = JvmExternalDeclarations::new(&index, None);
        let reasons = std::cell::RefCell::new(Vec::new());
        let recorder = QueryGapRecorder::collecting(&reasons);
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let (affected, proof) = local_constructor_invocation(
            &surface,
            &recorder,
            "example.Visible",
            &[],
            None,
            &cancellation,
        );
        assert!(affected);
        assert!(proof.is_none());
        assert!(reasons.borrow().iter().any(|reason| matches!(
            reason,
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled
        )));
    }

    #[test]
    fn local_constructor_proof_requires_java_binary_producer_origin() {
        use brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtraction;
        let binary =
            ArtifactExtraction::single(ArtifactExtractionKind::JavaClassJar, &"a".repeat(64));
        let version = super::super::super::jvm_pack_producer_version();
        assert!(constructor_binary_origin_allowed(
            "java",
            48,
            "bifrost-java-jar",
            version,
            Some(&binary)
        ));
        assert!(!constructor_binary_origin_allowed(
            "kotlin",
            48,
            "bifrost-java-jar",
            version,
            Some(&binary)
        ));
        assert!(!constructor_binary_origin_allowed(
            "java",
            48,
            "authored",
            version,
            Some(&binary)
        ));
        assert!(!constructor_binary_origin_allowed(
            "java",
            48,
            "bifrost-java-jar",
            version,
            None
        ));
        let source =
            ArtifactExtraction::single(ArtifactExtractionKind::JavaSourceJar, &"b".repeat(64));
        assert!(!constructor_binary_origin_allowed(
            "java",
            48,
            "bifrost-java-jar",
            version,
            Some(&source)
        ));
    }

    fn artifact(symbol: &str) -> Locator {
        Locator::Artifact {
            path: "parent.jar".into(),
            symbol: symbol.into(),
        }
    }

    #[test]
    fn selected_binary_entry_must_match_the_enumerated_flat_parent() {
        assert!(binary_named_parent_matches(
            "missing.Parent",
            &artifact("missing/Parent.class"),
            ArtifactExtractionKind::JavaClassJar
        ));
        assert!(binary_named_parent_matches(
            "missing.Parent",
            &artifact("classes/missing/Parent.class"),
            ArtifactExtractionKind::JdkJmodSet
        ));
        assert!(!binary_named_parent_matches(
            "missing.Parent",
            &artifact("META-INF/versions/17/missing/Parent.class"),
            ArtifactExtractionKind::JavaClassJar
        ));
        assert!(!binary_named_parent_matches(
            "missing.Parent",
            &artifact("classes/missing/Parent.class"),
            ArtifactExtractionKind::JavaClassJar
        ));
        assert!(!binary_named_parent_matches(
            "missing.Outer.Inner",
            &artifact("missing/Outer$Inner.class"),
            ArtifactExtractionKind::JavaClassJar
        ));
        assert!(!binary_named_parent_matches(
            "missing.Outer$Inner",
            &artifact("missing/Outer$Inner.class"),
            ArtifactExtractionKind::JavaClassJar
        ));
        assert!(!binary_named_parent_matches(
            "missing.Parent",
            &Locator::Source {
                path: "Parent.java".into(),
                symbol: None
            },
            ArtifactExtractionKind::JavaClassJar
        ));
    }

    #[test]
    fn old_or_wrong_producer_version_cannot_certify_binary_identity() {
        assert!(binary_witness_identity(
            48,
            "bifrost-jdk-jmods",
            super::super::super::jvm_pack_producer_version()
        ));
        assert!(binary_witness_identity(
            48,
            "bifrost-java-jar",
            super::super::super::jvm_pack_producer_version()
        ));
        assert!(!binary_witness_identity(
            47,
            "bifrost-jdk-jmods",
            super::super::super::jvm_pack_producer_version()
        ));
        assert!(!binary_witness_identity(
            48,
            "bifrost-jdk-jmods",
            "0.0.0+jvm-pack-2"
        ));
    }

    #[test]
    fn missing_enumerated_parent_has_no_selected_binding() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = crate::analyzer::java::JavaAnalyzer::from_project(
            brokk_bifrost_core::analyzer::project::TestProject::new(
                root.path(),
                brokk_bifrost_core::analyzer::model::Language::Java,
            ),
        );
        let index = JvmExternalDeclarationIndex::default();
        let surface = JvmExternalDeclarations::new(&index, None);
        let recorder = QueryGapRecorder::new(&analyzer);
        assert!(
            surface
                .certified_hit(&recorder, "missing.Parent", "client")
                .is_none()
        );
    }
}

#[cfg(test)]
mod package_visibility_tests {
    use super::source_owner_may_share_package;

    #[test]
    fn dotted_owner_does_not_prove_a_nested_type_is_in_a_different_package() {
        assert!(source_owner_may_share_package("p.Outer.Nested", "p"));
        assert!(source_owner_may_share_package("p.Outer", "p"));
        assert!(source_owner_may_share_package("Outer.Nested", ""));
        assert!(source_owner_may_share_package("java.lang.Outer", ""));
        assert!(!source_owner_may_share_package("other.Outer.Nested", "p"));
        assert!(!source_owner_may_share_package("prefix.Outer", "p"));
    }
}

#[cfg(test)]
mod expansion_tests {
    use super::*;

    #[test]
    fn repeated_pair_expansion_stops_before_allocating_unbounded_terms() {
        let variable = TypeRef::TypeParameter { name: "T".into() };
        let pair = TypeRef::Named {
            name: "Pair".into(),
            arguments: vec![variable.clone(), variable],
            nullable: false,
        };
        let mut bindings =
            std::collections::HashMap::from([("T".to_string(), TypeRef::named("Leaf"))]);
        let mut budget = ExpansionBudget::new(None);
        let mut completed = 0;
        while let Some(next) = budget.substitute(&pair, &bindings) {
            bindings.insert("T".into(), next);
            completed += 1;
            assert!(completed < 20);
        }
        assert!(completed > 2);
    }

    #[test]
    fn cancelled_expansion_refuses_even_small_terms() {
        let token = CancellationToken::default();
        token.cancel();
        assert!(
            ExpansionBudget::new(Some(&token))
                .charge(&TypeRef::named("X"), None)
                .is_none()
        );
    }
}

#[cfg(test)]
mod source_archive_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtraction;

    #[test]
    fn jdk_source_family_witness_excludes_composed_inputs() {
        let single =
            ArtifactExtraction::single(ArtifactExtractionKind::JdkSourceZip, &"a".repeat(64));
        let mixed =
            ArtifactExtraction::source_set(ArtifactExtractionKind::JdkSourceZip, &"a".repeat(64));
        let binary =
            ArtifactExtraction::single(ArtifactExtractionKind::JdkJmodSet, &"a".repeat(64));
        assert!(is_exact_jdk_source_archive(
            "bifrost-jdk-source-zip",
            Some(&single)
        ));
        assert!(is_exact_jdk_source_archive(
            "bifrost-jvm-dependency",
            Some(&single)
        ));
        assert!(!is_exact_jdk_source_archive(
            "bifrost-jvm-dependency",
            Some(&mixed)
        ));
        assert!(!is_exact_jdk_source_archive(
            "bifrost-jvm-dependency",
            Some(&binary)
        ));
        assert!(!is_exact_jdk_source_archive("untrusted", Some(&single)));
    }

    #[test]
    fn scoped_jdk_source_accepts_complete_external_package_owner() {
        let source =
            ArtifactExtraction::single(ArtifactExtractionKind::JdkSourceZip, &"a".repeat(64));
        assert!(scoped_source_owner_complete(
            "bifrost-jdk-source-zip",
            Some(&source),
            true,
            "java.lang",
            "client"
        ));
    }

    #[test]
    fn scoped_jdk_source_rejects_incomplete_or_package_visible_owners() {
        let source =
            ArtifactExtraction::single(ArtifactExtractionKind::JdkSourceZip, &"a".repeat(64));
        assert!(!scoped_source_owner_complete(
            "bifrost-jdk-source-zip",
            Some(&source),
            false,
            "java.lang",
            "client"
        ));
        assert!(!scoped_source_owner_complete(
            "bifrost-jdk-source-zip",
            Some(&source),
            true,
            "java.lang",
            "java.lang"
        ));
        assert!(!scoped_source_owner_complete(
            "third-party",
            Some(&source),
            true,
            "java.lang",
            "client"
        ));
    }

    #[test]
    fn generated_complete_owner_requires_exhaustive_receipt() {
        assert!(!owner_accounting_allows_proof(true, true, false));
        assert!(owner_accounting_allows_proof(true, true, true));
        assert!(owner_accounting_allows_proof(true, false, false));
        assert!(!owner_accounting_allows_proof(false, false, false));
        assert!(!owner_accounting_allows_proof(false, true, true));
        assert!(!owner_accounting_allows_proof(false, false, true));
    }
}

#[cfg(test)]
mod method_invocation_kind_tests {
    use super::method_invocation_kind;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbolKind;

    #[test]
    fn constructor_is_neither_method_candidate_nor_family_witness() {
        assert!(!method_invocation_kind(
            SemanticModelSymbolKind::Constructor
        ));
        assert!(method_invocation_kind(SemanticModelSymbolKind::Method));
        assert!(method_invocation_kind(SemanticModelSymbolKind::Function));
        assert!(!method_invocation_kind(SemanticModelSymbolKind::Field));
    }
}

#[cfg(test)]
mod interface_object_slot_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn interface_classfile_object_slot_does_not_create_override_path() {
        let mut graph: HashMap<String, Vec<String>> = HashMap::new();
        for (owner, owner_kind, parent) in [
            ("Class", JvmExternalTypeKind::Class, "java.lang.Object"),
            ("Class", JvmExternalTypeKind::Class, "Interface"),
            (
                "Interface",
                JvmExternalTypeKind::Interface,
                "java.lang.Object",
            ),
        ] {
            if !is_interface_object_slot(owner_kind, HierarchyKind::Extends, parent) {
                graph.entry(owner.into()).or_default().push(parent.into());
            }
        }
        assert!(reaches(&graph, "Class", "java.lang.Object"));
        assert!(reaches(&graph, "Class", "Interface"));
        assert!(!reaches(&graph, "Interface", "java.lang.Object"));
    }
}

#[cfg(test)]
mod scoped_covariance_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn hidden_self_return_requires_certified_ids_and_provider_graph() {
        let public = TypeRef::Declared {
            id: "public".into(),
            arguments: vec![],
            nullable: false,
        };
        let hidden = TypeRef::Declared {
            id: "hidden".into(),
            arguments: vec![],
            nullable: false,
        };
        let graph = HashMap::from([(
            "provider\0public".to_string(),
            vec!["provider\0hidden".to_string()],
        )]);
        let proves = |child: Option<&TypeRef>, parent: Option<&TypeRef>, target: &str| {
            scoped_self_covariance(
                &graph,
                "provider\0public",
                "public",
                child,
                target,
                "hidden",
                parent,
            )
        };
        assert!(proves(Some(&public), Some(&hidden), "provider\0hidden"));
        assert!(!proves(
            Some(&public),
            Some(&TypeRef::named("hidden")),
            "provider\0hidden"
        ));
        assert!(!proves(
            Some(&public),
            Some(&hidden),
            "other-provider\0hidden"
        ));
        assert!(!proves(Some(&hidden), Some(&hidden), "provider\0hidden"));
    }
}

#[cfg(test)]
mod source_jar_authority_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic_model::{ArtifactExtraction, JvmOwnerInventory};

    #[test]
    fn source_only_families_and_absences_remain_open_without_binary_inventory() {
        let single =
            ArtifactExtraction::single(ArtifactExtractionKind::JavaSourceJar, &"a".repeat(64));
        let merged =
            ArtifactExtraction::source_set(ArtifactExtractionKind::JavaSourceJar, &"b".repeat(64));
        let jdk = ArtifactExtraction::single(ArtifactExtractionKind::JdkSourceZip, &"c".repeat(64));
        let mut inventory = JvmOwnerInventory {
            enclosing_type_parameters: Vec::new(),
            callables_complete: true,
            values_complete: false,
            types_complete: false,
            supertypes_complete: true,
            supertypes: Vec::new(),
            nested_types: Vec::new(),
            additional_members: Vec::new(),
        };
        assert!(!source_jar_owner_has_binary_authority(
            "bifrost-jvm-dependency",
            Some(&single),
            None
        ));
        assert!(!source_jar_owner_has_binary_authority(
            "bifrost-jvm-dependency",
            Some(&single),
            Some(&inventory)
        ));
        assert!(!source_jar_owner_has_binary_authority(
            "bifrost-jvm-dependency",
            Some(&merged),
            None
        ));
        assert!(source_jar_owner_has_binary_authority(
            "bifrost-jvm-dependency",
            Some(&merged),
            Some(&inventory)
        ));
        inventory.callables_complete = false;
        assert!(!source_jar_owner_has_binary_authority(
            "bifrost-jvm-dependency",
            Some(&merged),
            Some(&inventory)
        ));
        assert!(source_jar_owner_has_binary_authority(
            "bifrost-jdk-source-zip",
            Some(&jdk),
            None
        ));
        assert!(!source_jar_callable_has_binary_authority(
            Some(&single),
            false
        ));
        assert!(!source_jar_callable_has_binary_authority(
            Some(&merged),
            false
        ));
        assert!(source_jar_callable_has_binary_authority(
            Some(&merged),
            true
        ));
        assert!(source_jar_callable_has_binary_authority(Some(&jdk), false));
    }
}

#[cfg(test)]
mod implicit_source_parent_tests {
    use super::*;

    #[test]
    fn source_special_kinds_need_an_inventory_for_implicit_parents() {
        for kind in [TypeKind::Enum, TypeKind::Record, TypeKind::Annotation] {
            assert!(special_owner_missing_implicit_parent(kind, false));
            assert!(!special_owner_missing_implicit_parent(kind, true));
        }
        assert!(!special_owner_missing_implicit_parent(
            TypeKind::Class,
            false
        ));
        assert!(!special_owner_missing_implicit_parent(
            TypeKind::Interface,
            false
        ));
    }
}
