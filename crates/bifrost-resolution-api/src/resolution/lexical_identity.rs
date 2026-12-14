use brokk_bifrost_core::analyzer::structural::resolution::HoistingClass;
use brokk_bifrost_core::hash::{HashMap, HashSet};

use super::local_identity::*;
use super::lowering_dto::LoweringGapOrigin;
use super::model::*;
use super::precedence::ScopeChoice;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::resolution_facts::*;
use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;

pub fn local_digest(domain: &[u8], fields: &[(&str, &[u8])]) -> [u8; 32] {
    use sha2::Digest;
    fn put(out: &mut Vec<u8>, value: &[u8]) {
        let mut len = value.len();
        while len >= 0x80 {
            out.push((len as u8) | 0x80);
            len >>= 7;
        }
        out.push(len as u8);
        out.extend_from_slice(value);
    }
    let mut bytes = Vec::with_capacity(
        domain.len()
            + fields
                .iter()
                .map(|(_, value)| value.len() + 2)
                .sum::<usize>()
            + 2,
    );
    put(&mut bytes, domain);
    for &(_, value) in fields {
        put(&mut bytes, value);
    }
    sha2::Sha256::digest(&bytes).into()
}

pub fn site_identity_digest(domain: &[u8], field: &str, site: ResolutionSiteId) -> [u8; 32] {
    local_digest(domain, &[(field, &u32_bytes(site.get()))])
}

pub fn site_namespace_digest(
    domain: &[u8],
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> [u8; 32] {
    local_digest(
        domain,
        &[
            ("site", &u32_bytes(site.get())),
            ("namespace", namespace.identity_label().as_bytes()),
        ],
    )
}

pub fn scope_identity_digest(domain: &[u8], field: &str, scope: ResolutionScopeId) -> [u8; 32] {
    local_digest(domain, &[(field, &u32_bytes(scope.get()))])
}

pub fn scope_namespace_digest(
    domain: &[u8],
    scope_field: &str,
    scope: ResolutionScopeId,
    namespace: ResolutionNamespace,
) -> [u8; 32] {
    local_digest(
        domain,
        &[
            (scope_field, &u32_bytes(scope.get())),
            ("namespace", namespace.identity_label().as_bytes()),
        ],
    )
}

pub fn u32_bytes(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

pub fn usize_bytes(value: usize) -> [u8; 8] {
    u64::try_from(value)
        .expect("usize fits u64 on supported targets")
        .to_be_bytes()
}

pub fn reference_semantic(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
) -> SemanticId {
    identities.semantic(reference_semantic_identity(site))
}

/// The semantic of one site, read from the numbering rather than a catalog.
///
/// Site `n`'s semantic occupies catalog position `n`
/// (`ResolutionIdentityCatalogBuilder::finish` reserves it, filler and all),
/// and a local id is its mount's ordinal and its catalog position, so a reader
/// that holds the mount and the site number has the semantic without asking
/// anything. This is what the schema's numbering buys, and it is why a reader
/// outside the lowering no longer needs a mounted-identity helper per role:
/// the site carries one role, which `lower_file_resolution_facts_with_identities`
/// asserts for every language.
pub fn site_semantic(fragment: BindingFragmentId, site: ResolutionSiteId) -> SemanticId {
    SemanticId::local(fragment.ordinal(), site.get())
}

/// Whether one JVM receiver-prefix gap is local to the exact type name being
/// projected. Placement boundaries belong to that compilation unit; implicit
/// receiver gaps belong to the exact reference site that could name a value.
/// A language whose lexical type outranks a package of the same name also
/// retires the prefix site's own ambiguity: once the prefix binds a type, the
/// qualified name cannot be a package path.
pub fn jvm_type_prefix_gap_origin_is_safe(
    language: Language,
    fragment: BindingFragmentId,
    source_site: ResolutionSiteId,
    origin: LoweringGapOrigin,
    reference: SemanticId,
) -> bool {
    let Some(reference_ordinal) = reference.ordinal() else {
        return false;
    };
    if fragment.ordinal() != reference_ordinal {
        return false;
    }
    match origin {
        LoweringGapOrigin::Extracted(ResolutionGapKind::UnsupportedPlacementBoundary) => true,
        LoweringGapOrigin::Extracted(ResolutionGapKind::UnsupportedImplicitReceiver) => {
            site_semantic(fragment, source_site) == reference
        }
        LoweringGapOrigin::Extracted(ResolutionGapKind::AmbiguousQualifiedType) => {
            lexical_type_outranks_package(language)
                && site_semantic(fragment, source_site) == reference
        }
        _ => false,
    }
}

/// A proved Java type obscures a package of the same name (JLS 6.4.2 and
/// 6.5.4.1). Scala likewise ranks a binding in scope above a package member
/// (SLS chapter 2). An unproved prefix retains its other completion reasons.
const fn lexical_type_outranks_package(language: Language) -> bool {
    matches!(language, Language::Java | Language::Scala)
}

/// Java's new terminal type continuation retires only its own name ambiguity.
/// Existing prefix rules for placement or receivers are separate claims.
pub fn jvm_terminal_type_gap_origin_is_safe(
    language: Language,
    fragment: BindingFragmentId,
    source_site: ResolutionSiteId,
    origin: LoweringGapOrigin,
    reference: SemanticId,
) -> bool {
    if language == Language::Java
        && origin != LoweringGapOrigin::Extracted(ResolutionGapKind::AmbiguousQualifiedType)
    {
        return false;
    }
    jvm_type_prefix_gap_origin_is_safe(language, fragment, source_site, origin, reference)
}

pub fn reference_semantic_identity(site: ResolutionSiteId) -> ResolutionSemanticIdentity {
    ResolutionSemanticIdentity::fragment_local(site_identity_digest(
        b"bifrost-resolution-reference-semantic-local:v2",
        "site",
        site,
    ))
}

/// The runtime semantic one mount gives the site numbered `site`.
///
/// `ResolutionIdentityCatalogBuilder::finish` numbers site `n`'s semantic at
/// catalog position `n` and site `n`'s node at node position `n`, for every
/// language, and asserts both. A local identity is the mount ordinal and the
/// catalog position, so a site's semantic and node are a pure function of the
/// mount and the site number again, with no catalog to open. A site that
/// mints neither holds its position with a filler, so the answer is still
/// that site's own number and never another site's.
#[doc(hidden)]
pub fn mounted_site_semantic(fragment: BindingFragmentId, site: ResolutionSiteId) -> SemanticId {
    debug_assert_eq!(site_catalog_position(site), site.get());
    site_semantic(fragment, site)
}

/// The runtime node one mount gives the site numbered `site`. See
/// [`mounted_site_semantic`].
#[doc(hidden)]
pub fn mounted_site_node(fragment: BindingFragmentId, site: ResolutionSiteId) -> BindingNodeId {
    BindingNodeId::local(fragment.ordinal(), site_catalog_position(site))
}

pub fn site_catalog_position(site: ResolutionSiteId) -> u32 {
    u32::try_from(site.index())
        .unwrap_or_else(|_| panic!("a site ordinal is a catalog position and fits u32: {site:?}"))
}

pub fn definition_semantic(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
) -> SemanticId {
    identities.definition_semantic(site)
}

pub fn definition_semantic_identity(site: ResolutionSiteId) -> ResolutionSemanticIdentity {
    ResolutionSemanticIdentity::fragment_local(site_identity_digest(
        b"bifrost-resolution-definition-semantic-local:v2",
        "site",
        site,
    ))
}

pub fn type_slot_semantic(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    slot: ResolutionTypeSlotId,
) -> SemanticId {
    identities.type_slot_semantic(slot)
}

pub fn type_slot_semantic_identity(slot: ResolutionTypeSlotId) -> ResolutionSemanticIdentity {
    ResolutionSemanticIdentity::fragment_local(local_digest(
        b"bifrost-resolution-type-slot-semantic-local:v2",
        &[("slot", &u32_bytes(slot.get()))],
    ))
}

pub fn site_type_frontier_semantic(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
) -> SemanticId {
    identities.semantic(site_type_frontier_semantic_identity(site))
}

pub fn site_type_frontier_semantic_identity(site: ResolutionSiteId) -> ResolutionSemanticIdentity {
    ResolutionSemanticIdentity::fragment_local(local_digest(
        b"bifrost-resolution-site-type-frontier-semantic-local:v2",
        &[("site", &u32_bytes(site.get()))],
    ))
}

#[doc(hidden)]
pub fn lookup_semantic(
    names: &dyn super::local_identity::SharedNameInterner,
    language: Language,
    namespace: ResolutionNamespace,
    spelling: &str,
) -> SemanticId {
    ResolutionLookupSemanticRecipe::new(language, namespace, spelling).semantic(names)
}

pub fn root_import_token(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> SemanticId {
    identities.semantic(root_import_token_identity(site, namespace))
}

pub fn root_import_anchor_semantic(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    anchor: ResolutionRootImportAnchor,
) -> SemanticId {
    identities.semantic(root_import_anchor_semantic_identity(anchor))
}

#[doc(hidden)]
pub fn root_import_anchor_semantic_identity(
    anchor: ResolutionRootImportAnchor,
) -> ResolutionSemanticIdentity {
    let label = match anchor {
        ResolutionRootImportAnchor::Lexical => b"lexical".as_slice(),
        ResolutionRootImportAnchor::Absolute => b"absolute".as_slice(),
        ResolutionRootImportAnchor::AliasQualified => b"alias_qualified".as_slice(),
    };
    let mut hasher = CanonicalHasher::new(b"bifrost-resolution-root-import-anchor-local:v1");
    hasher.field("anchor", label);
    ResolutionSemanticIdentity::fragment_local(hasher.finish())
}

pub fn root_import_anchor_for_identity(
    identity: &ResolutionSemanticIdentity,
) -> Option<ResolutionRootImportAnchor> {
    [
        ResolutionRootImportAnchor::Lexical,
        ResolutionRootImportAnchor::Absolute,
        ResolutionRootImportAnchor::AliasQualified,
    ]
    .into_iter()
    .find(|anchor| root_import_anchor_semantic_identity(*anchor) == *identity)
}

#[doc(hidden)]
pub fn root_import_token_identity(
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> ResolutionSemanticIdentity {
    assert_ne!(
        namespace,
        ResolutionNamespace::TypeOrValue,
        "a root-import token needs an effective namespace"
    );
    ResolutionSemanticIdentity::fragment_local(site_namespace_digest(
        b"bifrost-resolution-root-import-token-local:v1",
        site,
        namespace,
    ))
}

pub fn root_reference_token(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> SemanticId {
    identities.semantic(root_reference_token_identity(site, namespace))
}

pub fn root_reference_token_identity(
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> ResolutionSemanticIdentity {
    assert_ne!(
        namespace,
        ResolutionNamespace::TypeOrValue,
        "a root-reference token needs an effective namespace"
    );
    ResolutionSemanticIdentity::fragment_local(site_namespace_digest(
        b"bifrost-resolution-root-reference-token-local:v1",
        site,
        namespace,
    ))
}

pub fn root_export_token(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    root_scope: ResolutionScopeId,
    namespace: ResolutionNamespace,
) -> SemanticId {
    identities.semantic(root_export_token_identity(root_scope, namespace))
}

#[doc(hidden)]
pub fn root_export_token_identity(
    root_scope: ResolutionScopeId,
    namespace: ResolutionNamespace,
) -> ResolutionSemanticIdentity {
    assert_ne!(
        namespace,
        ResolutionNamespace::TypeOrValue,
        "a root-export token needs an effective namespace"
    );
    ResolutionSemanticIdentity::fragment_local(scope_namespace_digest(
        b"bifrost-resolution-root-export-token-local:v1",
        "root_scope",
        root_scope,
        namespace,
    ))
}

pub fn scope_choice(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    scope: ResolutionScopeId,
    namespace: ResolutionNamespace,
) -> SemanticId {
    identities.semantic(scope_choice_identity(scope, namespace))
}

pub fn scope_choice_identity(
    scope: ResolutionScopeId,
    namespace: ResolutionNamespace,
) -> ResolutionSemanticIdentity {
    ResolutionSemanticIdentity::fragment_local(scope_namespace_digest(
        b"bifrost-resolution-scope-choice-local:v3",
        "scope",
        scope,
        namespace,
    ))
}

pub fn checkpoint_choice(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    scope: ResolutionScopeId,
    position: usize,
    namespace: ResolutionNamespace,
) -> SemanticId {
    identities.semantic(checkpoint_choice_identity(scope, position, namespace))
}

pub fn checkpoint_choice_identity(
    scope: ResolutionScopeId,
    position: usize,
    namespace: ResolutionNamespace,
) -> ResolutionSemanticIdentity {
    ResolutionSemanticIdentity::fragment_local(local_digest(
        b"bifrost-resolution-checkpoint-choice-local:v3",
        &[
            ("scope", &u32_bytes(scope.get())),
            ("position", &usize_bytes(position)),
            ("namespace", namespace.identity_label().as_bytes()),
        ],
    ))
}

pub fn hierarchy_choice(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    scope: ResolutionScopeId,
    namespace: ResolutionNamespace,
) -> SemanticId {
    identities.semantic(hierarchy_choice_identity(scope, namespace))
}

pub fn hierarchy_choice_identity(
    scope: ResolutionScopeId,
    namespace: ResolutionNamespace,
) -> ResolutionSemanticIdentity {
    ResolutionSemanticIdentity::fragment_local(scope_namespace_digest(
        b"bifrost-resolution-hierarchy-choice-local:v2",
        "scope",
        scope,
        namespace,
    ))
}

pub fn reference_node(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
) -> BindingNodeId {
    identities.node(reference_node_identity(site))
}

pub fn reference_node_identity(site: ResolutionSiteId) -> ResolutionNodeIdentity {
    ResolutionNodeIdentity::new(site_identity_digest(
        b"bifrost-resolution-reference-node-local:v1",
        "site",
        site,
    ))
}

pub fn definition_node(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
) -> BindingNodeId {
    identities.node(definition_node_identity(site))
}

pub fn definition_node_identity(site: ResolutionSiteId) -> ResolutionNodeIdentity {
    ResolutionNodeIdentity::new(site_identity_digest(
        b"bifrost-resolution-definition-node-local:v1",
        "site",
        site,
    ))
}

/// The semantic that holds the catalog position of a site that mints none.
///
/// Site `n`, its semantic and its node carry one number, so catalog position
/// `n` belongs to site `n` whether or not the site has a semantic. Sites without
/// a positioned identifier mint no semantic or node; fillers keep their catalog
/// positions occupied so every other site retains its number.
pub fn site_filler_semantic_identity(site: ResolutionSiteId) -> ResolutionSemanticIdentity {
    ResolutionSemanticIdentity::fragment_local(local_digest(
        b"bifrost-resolution-site-filler-semantic-local:v1",
        &[("site", &u32_bytes(site.get()))],
    ))
}

/// The node that holds the catalog position of a site that mints none. See
/// [`site_filler_semantic_identity`].
pub fn site_filler_node_identity(site: ResolutionSiteId) -> ResolutionNodeIdentity {
    ResolutionNodeIdentity::new(local_digest(
        b"bifrost-resolution-site-filler-node-local:v1",
        &[("site", &u32_bytes(site.get()))],
    ))
}

pub fn scope_head_node(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    scope: ResolutionScopeId,
) -> BindingNodeId {
    identities.node(scope_head_node_identity(scope))
}

#[doc(hidden)]
pub fn scope_head_node_identity(scope: ResolutionScopeId) -> ResolutionNodeIdentity {
    ResolutionNodeIdentity::new(scope_identity_digest(
        b"bifrost-resolution-scope-head-node-local:v1",
        "scope",
        scope,
    ))
}

pub fn checkpoint_node(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    scope: ResolutionScopeId,
    position: usize,
) -> BindingNodeId {
    identities.node(checkpoint_node_identity(scope, position))
}

pub fn checkpoint_node_identity(
    scope: ResolutionScopeId,
    position: usize,
) -> ResolutionNodeIdentity {
    ResolutionNodeIdentity::new(local_digest(
        b"bifrost-resolution-checkpoint-node-local:v1",
        &[
            ("scope", &u32_bytes(scope.get())),
            ("position", &usize_bytes(position)),
        ],
    ))
}

pub fn gap_sink_node(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    role: &[u8],
) -> BindingNodeId {
    identities.node(gap_sink_node_identity(site, role))
}

pub fn hierarchy_terminal_node_identity(site: ResolutionSiteId) -> ResolutionNodeIdentity {
    gap_sink_node_identity(site, b"hierarchy-terminal")
}

/// Identity of the terminal used for an unsupported module placement.
pub fn placement_terminal_node_identity(site: ResolutionSiteId) -> ResolutionNodeIdentity {
    gap_sink_node_identity(site, b"placement-terminal")
}

pub fn gap_sink_node_identity(site: ResolutionSiteId, role: &[u8]) -> ResolutionNodeIdentity {
    ResolutionNodeIdentity::new(local_digest(
        b"bifrost-resolution-gap-sink-node-local:v1",
        &[("site", &u32_bytes(site.get())), ("role", role)],
    ))
}

pub fn structured_import_gap_sink_node(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> BindingNodeId {
    identities.node(structured_import_gap_sink_node_identity(site, namespace))
}

pub fn structured_import_gap_sink_node_identity(
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> ResolutionNodeIdentity {
    ResolutionNodeIdentity::new(local_digest(
        b"bifrost-resolution-structured-import-gap-sink-local:v1",
        &[
            ("site", &u32_bytes(site.get())),
            ("namespace", namespace.identity_label().as_bytes()),
        ],
    ))
}

pub fn timeline_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    scope: ResolutionScopeId,
    position: usize,
) -> PartialPathId {
    identities.path(timeline_path_identity(scope, position))
}

pub fn timeline_path_identity(scope: ResolutionScopeId, position: usize) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(local_digest(
        b"bifrost-resolution-timeline-path-local:v2",
        &[
            ("scope", &u32_bytes(scope.get())),
            ("position", &usize_bytes(position)),
        ],
    ))
}

pub fn parent_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    scope: ResolutionScopeId,
) -> PartialPathId {
    identities.path(parent_path_identity(scope))
}

pub fn parent_path_identity(scope: ResolutionScopeId) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(scope_identity_digest(
        b"bifrost-resolution-parent-path-local:v2",
        "scope",
        scope,
    ))
}

pub fn reference_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> PartialPathId {
    identities.path(reference_path_identity(site, namespace))
}

pub fn reference_path_identity(
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(site_namespace_digest(
        b"bifrost-resolution-reference-path-local:v1",
        site,
        namespace,
    ))
}

pub fn reference_gap_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
) -> PartialPathId {
    identities.path(reference_gap_path_identity(site))
}

pub fn reference_gap_path_identity(site: ResolutionSiteId) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(local_digest(
        b"bifrost-resolution-reference-gap-path-local:v1",
        &[("site", &u32_bytes(site.get()))],
    ))
}

pub fn binder_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
) -> PartialPathId {
    identities.path(binder_path_identity(site))
}

pub fn activation_replay_path_identity(
    identity: ResolutionPathIdentity,
    position: usize,
) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(local_digest(
        b"bifrost-resolution-activation-replay-path:v1",
        &[
            ("path", &identity.digest()),
            ("snapshot", &usize_bytes(position)),
        ],
    ))
}

pub fn binder_path_identity(site: ResolutionSiteId) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(local_digest(
        b"bifrost-resolution-binder-path-local:v2",
        &[("site", &u32_bytes(site.get()))],
    ))
}

pub fn additional_binder_path_identity(
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> ResolutionPathIdentity {
    assert_ne!(
        namespace,
        ResolutionNamespace::TypeOrValue,
        "an additional binder path needs an effective namespace"
    );
    ResolutionPathIdentity::new(site_namespace_digest(
        b"bifrost-resolution-additional-binder-path-local:v1",
        site,
        namespace,
    ))
}

pub fn root_import_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
    name: ResolutionNameId,
) -> PartialPathId {
    identities.path(root_import_path_identity(site, namespace, name))
}

pub fn root_import_path_identity(
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
    name: ResolutionNameId,
) -> ResolutionPathIdentity {
    assert_ne!(
        namespace,
        ResolutionNamespace::TypeOrValue,
        "a root-import path needs an effective namespace"
    );
    ResolutionPathIdentity::new(local_digest(
        b"bifrost-resolution-root-import-path-local:v1",
        &[
            ("site", &u32_bytes(site.get())),
            ("namespace", namespace.identity_label().as_bytes()),
            ("name", &u32_bytes(name.get())),
        ],
    ))
}

pub fn root_reference_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> PartialPathId {
    identities.path(root_reference_path_identity(site, namespace))
}

#[doc(hidden)]
pub fn root_reference_path_identity(
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> ResolutionPathIdentity {
    assert_ne!(
        namespace,
        ResolutionNamespace::TypeOrValue,
        "a root-reference path needs an effective namespace"
    );
    ResolutionPathIdentity::new(site_namespace_digest(
        b"bifrost-resolution-root-reference-path-local:v1",
        site,
        namespace,
    ))
}

pub fn root_export_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    root_scope: ResolutionScopeId,
    declaration: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> PartialPathId {
    identities.path(root_export_path_identity(
        root_scope,
        declaration,
        namespace,
    ))
}

pub fn root_export_path_identity(
    root_scope: ResolutionScopeId,
    declaration: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> ResolutionPathIdentity {
    assert_ne!(
        namespace,
        ResolutionNamespace::TypeOrValue,
        "a root-export path needs an effective namespace"
    );
    ResolutionPathIdentity::new(local_digest(
        b"bifrost-resolution-root-export-path-local:v1",
        &[
            ("root_scope", &u32_bytes(root_scope.get())),
            ("declaration", &u32_bytes(declaration.get())),
            ("namespace", namespace.identity_label().as_bytes()),
        ],
    ))
}

pub fn placement_gap_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    scope: ResolutionScopeId,
) -> PartialPathId {
    identities.path(placement_gap_path_identity(site, scope))
}

pub fn placement_gap_path_identity(
    site: ResolutionSiteId,
    scope: ResolutionScopeId,
) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(local_digest(
        b"bifrost-resolution-placement-gap-path-local:v1",
        &[
            ("site", &u32_bytes(site.get())),
            ("scope", &u32_bytes(scope.get())),
        ],
    ))
}

pub fn structured_import_gap_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> PartialPathId {
    identities.path(structured_import_gap_path_identity(site, namespace))
}

pub fn structured_import_gap_path_identity(
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(site_namespace_digest(
        b"bifrost-resolution-structured-import-gap-path-local:v2",
        site,
        namespace,
    ))
}

pub fn hierarchy_gap_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    owner: ResolutionSiteId,
) -> PartialPathId {
    identities.path(hierarchy_gap_path_identity(site, owner))
}

pub fn implicit_object_hierarchy_path_identity(
    site: ResolutionSiteId,
    owner: ResolutionSiteId,
    name: &str,
) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(local_digest(
        b"bifrost-resolution-implicit-object-hierarchy-path-local:v1",
        &[
            ("site", &u32_bytes(site.get())),
            ("owner", &u32_bytes(owner.get())),
            ("name", name.as_bytes()),
        ],
    ))
}

pub fn hierarchy_gap_path_identity(
    site: ResolutionSiteId,
    owner: ResolutionSiteId,
) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(local_digest(
        b"bifrost-resolution-hierarchy-gap-path-local:v1",
        &[
            ("site", &u32_bytes(site.get())),
            ("owner", &u32_bytes(owner.get())),
        ],
    ))
}

pub fn missing_binder_path_id(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
) -> PartialPathId {
    identities.path(missing_binder_path_identity(site))
}

pub fn missing_binder_path_identity(site: ResolutionSiteId) -> ResolutionPathIdentity {
    ResolutionPathIdentity::new(local_digest(
        b"bifrost-resolution-missing-binder-path-local:v1",
        &[("site", &u32_bytes(site.get()))],
    ))
}

pub fn passthrough_variable(
    identities: &mut ResolutionIdentityCatalogBuilder,
    path: PartialPathId,
) -> StackVariableId {
    let path_identity = identities
        .path_identity(path)
        .expect("passthrough variable path must be registered first");
    identities.stack_variable(ResolutionStackVariableIdentity::new(local_digest(
        b"bifrost-resolution-timeline-stack-variable-local:v2",
        &[("path", &path_identity.digest())],
    )))
}

#[doc(hidden)]
pub fn gap_reason_semantic(
    identities: &mut ResolutionIdentityCatalogBuilder<'_>,
    site: ResolutionSiteId,
    origin: LoweringGapOrigin,
) -> SemanticId {
    identities.gap_reason(site, origin)
}

pub fn gap_reason_semantic_identity(
    site: ResolutionSiteId,
    origin: LoweringGapOrigin,
) -> ResolutionSemanticIdentity {
    ResolutionSemanticIdentity::gap_reason(local_digest(
        b"bifrost-resolution-lowering-gap-reason-local:v2",
        &[
            ("site", &u32_bytes(site.get())),
            ("origin", gap_origin_label(origin)),
        ],
    ))
}

pub fn rust_root_import_precedence(
    identities: &mut ResolutionIdentityCatalogBuilder,
    import: &ResolutionRootImportFact,
    kind: ResolutionRootImportKind,
    choice: SemanticId,
    namespace: ResolutionNamespace,
) -> Vec<PrecedenceStep> {
    let import_choice = identities.semantic(import_choice_identity(import.root_scope, namespace));
    let import_token = identities.semantic(root_import_token_identity(import.site, namespace));
    // Rust's source-token guard lets selected cfg activation qualify the
    // following import-choice rank under the reference site's premise.
    let guard = precedence_step(import_token, 0);
    scope_choice_precedence(
        identities,
        choice,
        &[guard],
        import_choice,
        namespace,
        match kind {
            ResolutionRootImportKind::Named => ScopeChoice::MemberOrAlias,
            ResolutionRootImportKind::Glob => ScopeChoice::Import,
        },
    )
}

/// Assemble one scope level: the scope choice at ordinal 1, then the
/// language-supplied guard steps, then the import choice at ordinal 0 for a
/// member or alias, 1 for a use or import, or 2 for outward continuation.
/// Languages classify their bindings; named/glob choices use 0/1 respectively.
/// Inner scopes precede outer scopes on the path, so depth precedes origin.
pub fn scope_choice_precedence(
    identities: &mut ResolutionIdentityCatalogBuilder,
    choice: SemanticId,
    guards: &[PrecedenceStep],
    import_choice: SemanticId,
    namespace: ResolutionNamespace,
    binding: ScopeChoice,
) -> Vec<PrecedenceStep> {
    let mut steps = Vec::with_capacity(guards.len() + 2);
    steps.push(registered_precedence_step(identities, choice, 1, namespace));
    steps.extend(
        guards
            .iter()
            .map(|&step| identities.register_precedence_namespace(step, namespace)),
    );
    steps.push(registered_precedence_step(
        identities,
        import_choice,
        binding as u32,
        namespace,
    ));
    steps
}

/// A scope level's outward continuation: scope fallback precedes the last
/// import-choice rank, below the level's own bindings. The language supplies
/// the namespaces participating in that scope level.
pub fn scope_choice_outward_precedence(
    identities: &mut ResolutionIdentityCatalogBuilder,
    scope: ResolutionScopeId,
    namespaces: &[ResolutionNamespace],
) -> Vec<PrecedenceStep> {
    let mut steps = scope_fallback_precedence_for_namespaces(identities, scope, namespaces);
    for &namespace in namespaces {
        let semantic = identities.semantic(import_choice_identity(scope, namespace));
        steps.push(registered_precedence_step(
            identities,
            semantic,
            ScopeChoice::Outward as u32,
            namespace,
        ));
    }
    steps
}

/// The choice point shared by Rust and C# for members/aliases, imports
/// (including Rust item-macro fallback) and outward continuation, after they
/// tie on the scope choice. Its domain remains fragment-local.
pub fn import_choice_identity(
    scope: ResolutionScopeId,
    namespace: ResolutionNamespace,
) -> ResolutionSemanticIdentity {
    ResolutionSemanticIdentity::fragment_local(scope_namespace_digest(
        b"bifrost-resolution-import-choice-local:v1",
        "scope",
        scope,
        namespace,
    ))
}

pub fn precedence_step(semantic: SemanticId, ordinal: u32) -> PrecedenceStep {
    PrecedenceStep {
        tier: PrecedenceTier::LexicalBinding,
        ordinal,
        semantic,
    }
}

pub fn registered_precedence_step(
    identities: &mut ResolutionIdentityCatalogBuilder,
    semantic: SemanticId,
    ordinal: u32,
    namespace: ResolutionNamespace,
) -> PrecedenceStep {
    identities.register_precedence_namespace(precedence_step(semantic, ordinal), namespace)
}

pub fn go_spelling_precedence(
    identities: &mut ResolutionIdentityCatalogBuilder,
    scope: ResolutionScopeId,
    activation_start: Option<usize>,
    ordinal: u32,
) -> Vec<PrecedenceStep> {
    use super::local_identity::GoSpellingChoiceAuthority;
    let authority = GoSpellingChoiceAuthority {
        scope,
        activation_start,
    };
    let identity = go_spelling_choice_identity(scope, activation_start);
    let semantic = identities.semantic(identity);
    vec![identities.register_go_spelling_choice(precedence_step(semantic, ordinal), authority)]
}

#[doc(hidden)]
pub fn go_spelling_choice_identity(
    scope: ResolutionScopeId,
    activation_start: Option<usize>,
) -> ResolutionSemanticIdentity {
    match activation_start {
        None => ResolutionSemanticIdentity::fragment_local(local_digest(
            b"bifrost-go-spelling-scope-choice:v1",
            &[("scope", &u32_bytes(scope.get()))],
        )),
        Some(position) => ResolutionSemanticIdentity::fragment_local(local_digest(
            b"bifrost-go-spelling-checkpoint-choice:v1",
            &[
                ("scope", &u32_bytes(scope.get())),
                ("position", &usize_bytes(position)),
            ],
        )),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod fixture_names {
    use super::super::local_identity::ResolutionIdentityCatalog;
    use super::*;
    use brokk_bifrost_core::hash::HashMap;
    use std::cell::RefCell;

    std::thread_local! {
        static CATALOGS: RefCell<HashMap<u32, std::sync::Arc<ResolutionIdentityCatalog>>> =
            RefCell::new(HashMap::default());
        static SELECTED_CONTENT: RefCell<HashMap<u32, [u8; 32]>> = RefCell::new(HashMap::default());
    }

    #[doc(hidden)]
    pub fn record_selected(catalog: &ResolutionIdentityCatalog, content: [u8; 32]) {
        record(catalog);
        SELECTED_CONTENT.with(|contents| {
            contents
                .borrow_mut()
                .insert(catalog.fragment().ordinal(), content);
        });
    }

    fn fragment_content(ordinal: u32) -> Option<[u8; 32]> {
        SELECTED_CONTENT
            .with(|contents| contents.borrow().get(&ordinal).copied())
            .or_else(|| super::super::model::fixture_label_digest(u64::from(ordinal)))
    }

    #[doc(hidden)]
    pub fn record(catalog: &ResolutionIdentityCatalog) {
        SELECTED_CONTENT.with(|contents| {
            contents.borrow_mut().remove(&catalog.fragment().ordinal());
        });
        CATALOGS.with(|catalogs| {
            catalogs.borrow_mut().insert(
                catalog.fragment().ordinal(),
                std::sync::Arc::new(catalog.clone()),
            );
        });
    }

    fn catalog(fragment: BindingFragmentId) -> std::sync::Arc<ResolutionIdentityCatalog> {
        CATALOGS
            .with(|catalogs| catalogs.borrow().get(&fragment.ordinal()).cloned())
            .unwrap_or_else(|| {
                panic!("no fixture lowered {fragment}, so nothing numbered its identities")
            })
    }

    pub fn identity_content_digest(
        key: super::super::ResolutionIdentityDigestKey,
    ) -> Option<[u8; 32]> {
        use super::super::model::fixture_label_digest;
        use super::super::{
            ResolutionIdentityDigestKey as Key, SharedNameInterner, mounted_identity_digest,
        };
        let (ordinal, kind, digest) = match key {
            Key::Fragment(fragment) => return fragment_content(fragment.ordinal()),
            Key::Semantic(semantic) => {
                if let Some(name) = semantic.shared_name_id() {
                    return CATALOGS
                        .with(|catalogs| {
                            catalogs.borrow().values().find_map(|catalog| {
                                catalog
                                    .semantic_coordinate(semantic)
                                    .map(|(_, identity)| catalog.identity_hash_bytes(identity))
                            })
                        })
                        .or_else(|| {
                            super::super::local_identity::test_shared_names().digest_for_id(name)
                        });
                }
                if let Some(number) = semantic.operation_local_number() {
                    return fixture_label_digest(
                        number & !super::super::model::FIXTURE_OPERATION_BASE,
                    );
                }
                let ordinal = semantic.ordinal()?;
                let catalog = CATALOGS.with(|catalogs| catalogs.borrow().get(&ordinal).cloned())?;
                let (_, identity) = catalog.semantic_coordinate(semantic)?;
                (
                    ordinal,
                    b"semantic".as_slice(),
                    identity.fragment_local_digest(),
                )
            }
            Key::Node(node) => {
                if node == BindingNodeId::universal_root() {
                    return Some(
                        brokk_bifrost_core::analyzer::canonical_hash::hash_domain_bytes(
                            b"bifrost-resolution-universal-root:v1",
                            &[],
                        ),
                    );
                }
                if let Some(number) = node.operation_local_number() {
                    return fixture_label_digest(
                        number & !super::super::model::FIXTURE_OPERATION_BASE,
                    );
                }
                let ordinal = node.ordinal()?;
                let catalog = CATALOGS.with(|catalogs| catalogs.borrow().get(&ordinal).cloned())?;
                let (_, identity) = catalog.node_coordinate(node)?;
                (ordinal, b"node".as_slice(), identity.digest())
            }
            Key::Path(path) => {
                if let Some(number) = path.operation_local_number() {
                    return fixture_label_digest(
                        number & !super::super::model::FIXTURE_OPERATION_BASE,
                    );
                }
                let ordinal = path.ordinal()?;
                let catalog = CATALOGS.with(|catalogs| catalogs.borrow().get(&ordinal).cloned())?;
                let (_, identity) = catalog
                    .paths()
                    .iter()
                    .find(|(runtime, _)| *runtime == path)?;
                (
                    ordinal,
                    b"path".as_slice(),
                    if i64::from(path.local_key()?)
                        < super::super::local_identity::SUPPLEMENTAL_LOCAL_KEY_BASE
                    {
                        brokk_bifrost_core::analyzer::canonical_hash::hash_domain_bytes(
                            b"bifrost-resolution-published-path-position:v1",
                            &path.local_key()?.to_be_bytes(),
                        )
                    } else {
                        identity.digest()
                    },
                )
            }
        };
        Some(mounted_identity_digest(
            kind,
            fragment_content(ordinal)?,
            digest,
        ))
    }

    fn semantic_of(
        fragment: BindingFragmentId,
        identity: ResolutionSemanticIdentity,
    ) -> SemanticId {
        catalog_semantic(&catalog(fragment), identity)
    }

    fn node_of(fragment: BindingFragmentId, identity: ResolutionNodeIdentity) -> BindingNodeId {
        catalog_node(&catalog(fragment), identity)
    }

    fn path_of(fragment: BindingFragmentId, identity: ResolutionPathIdentity) -> PartialPathId {
        catalog(fragment)
            .path_for_identity(identity)
            .unwrap_or_else(|| panic!("the fixture's catalog has no position for {identity:?}"))
    }

    /// The anchors of everything a fixture lowered.
    ///
    /// A fixture that hands a preloaded source to the root-half reader needs
    /// the same question answered that a selection answers from the mount's
    /// catalog. Every artifact the fixture built came through
    /// [`super::lower_for_test`], so every catalog it needs is in the table
    /// above, indexed by the mount the identity names itself.
    #[doc(hidden)]
    pub struct FixtureRootImportAnchors;

    impl super::super::selected_context::SelectedRootImportAnchors for FixtureRootImportAnchors {
        fn anchor_of(
            &self,
            semantic: SemanticId,
            _cancellation: &brokk_bifrost_core::CancellationToken,
        ) -> brokk_bifrost_store_api::error::Result<
            Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor>,
        > {
            use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor;
            let Some(ordinal) = semantic.ordinal() else {
                return Ok(None);
            };
            let Some(catalog) = CATALOGS.with(|catalogs| catalogs.borrow().get(&ordinal).cloned())
            else {
                return Ok(None);
            };
            let Some(identity) = catalog.semantic_identity(semantic) else {
                return Ok(None);
            };
            Ok(super::root_import_anchor_for_identity(&identity))
        }
    }

    /// A site's semantic and node are its own number in both catalogs, so
    /// these need nothing recorded.
    pub fn definition_semantic(fragment: BindingFragmentId, site: ResolutionSiteId) -> SemanticId {
        mounted_site_semantic(fragment, site)
    }

    #[doc(hidden)]
    pub fn reference_semantic(fragment: BindingFragmentId, site: ResolutionSiteId) -> SemanticId {
        mounted_site_semantic(fragment, site)
    }

    #[doc(hidden)]
    pub fn definition_node(fragment: BindingFragmentId, site: ResolutionSiteId) -> BindingNodeId {
        mounted_site_node(fragment, site)
    }

    #[doc(hidden)]
    pub fn reference_node(fragment: BindingFragmentId, site: ResolutionSiteId) -> BindingNodeId {
        mounted_site_node(fragment, site)
    }

    macro_rules! fixture_name {
        ($visibility:vis $name:ident, $identity:path, $of:ident, $result:ty $(, $argument:ident : $type:ty)*) => {
            #[doc(hidden)]
            $visibility fn $name(
                fragment: BindingFragmentId
                $(, $argument: $type)*
            ) -> $result {
                $of(fragment, $identity($($argument),*))
            }
        };
    }

    fixture_name!(pub scope_head_node, scope_head_node_identity, node_of, BindingNodeId,
        scope: ResolutionScopeId);
    fixture_name!(pub checkpoint_node, super::checkpoint_node_identity, node_of, BindingNodeId,
        scope: ResolutionScopeId, position: usize);
    fixture_name!(pub gap_sink_node, super::gap_sink_node_identity, node_of, BindingNodeId,
        site: ResolutionSiteId, role: &[u8]);
    fixture_name!(pub structured_import_gap_sink_node, super::structured_import_gap_sink_node_identity,
        node_of, BindingNodeId, site: ResolutionSiteId, namespace: ResolutionNamespace);

    fixture_name!(pub type_slot_semantic, super::type_slot_semantic_identity, semantic_of, SemanticId,
        slot: brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeSlotId);
    fixture_name!(pub site_type_frontier_semantic, super::site_type_frontier_semantic_identity,
        semantic_of, SemanticId, site: ResolutionSiteId);
    fixture_name!(pub gap_reason_semantic, super::gap_reason_semantic_identity, semantic_of, SemanticId,
        site: ResolutionSiteId, origin: LoweringGapOrigin);
    fixture_name!(pub root_export_token, root_export_token_identity, semantic_of, SemanticId,
        scope: ResolutionScopeId, namespace: ResolutionNamespace);
    fixture_name!(pub root_import_token, root_import_token_identity, semantic_of, SemanticId,
        site: ResolutionSiteId, namespace: ResolutionNamespace);
    fixture_name!(pub root_reference_token, root_reference_token_identity, semantic_of, SemanticId,
        site: ResolutionSiteId, namespace: ResolutionNamespace);
    fixture_name!(pub root_import_anchor_semantic, root_import_anchor_semantic_identity, semantic_of,
        SemanticId,
        anchor: brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor);
    fixture_name!(pub scope_choice, super::scope_choice_identity, semantic_of, SemanticId,
        scope: ResolutionScopeId, namespace: ResolutionNamespace);
    fixture_name!(pub hierarchy_choice, super::hierarchy_choice_identity, semantic_of, SemanticId,
        scope: ResolutionScopeId, namespace: ResolutionNamespace);
    fixture_name!(pub checkpoint_choice, super::checkpoint_choice_identity, semantic_of, SemanticId,
        scope: ResolutionScopeId, position: usize, namespace: ResolutionNamespace);

    fixture_name!(pub binder_path_id, super::binder_path_identity, path_of, PartialPathId,
        site: ResolutionSiteId);
    fixture_name!(pub hierarchy_gap_path_id, super::hierarchy_gap_path_identity, path_of,
        PartialPathId, site: ResolutionSiteId, owner: ResolutionSiteId);
    fixture_name!(pub additional_binder_path_id, super::additional_binder_path_identity, path_of,
        PartialPathId, site: ResolutionSiteId, namespace: ResolutionNamespace);
    fixture_name!(pub placement_gap_path_id, super::placement_gap_path_identity, path_of,
        PartialPathId, site: ResolutionSiteId, scope: ResolutionScopeId);
    fixture_name!(pub root_export_path_id, super::root_export_path_identity, path_of, PartialPathId,
        scope: ResolutionScopeId, declaration: ResolutionSiteId, namespace: ResolutionNamespace);
    fixture_name!(pub root_import_path_id, super::root_import_path_identity, path_of, PartialPathId,
        site: ResolutionSiteId, namespace: ResolutionNamespace,
        name: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNameId);
    fixture_name!(pub root_reference_path_id, super::root_reference_path_identity, path_of,
        PartialPathId, site: ResolutionSiteId, namespace: ResolutionNamespace);
    fixture_name!(pub parent_path_id, super::parent_path_identity, path_of, PartialPathId,
        scope: ResolutionScopeId);
    fixture_name!(pub missing_binder_path_id, super::missing_binder_path_identity, path_of,
        PartialPathId, site: ResolutionSiteId);
    fixture_name!(pub reference_path_id, super::reference_path_identity, path_of, PartialPathId,
        site: ResolutionSiteId, namespace: ResolutionNamespace);
}

/// The runtime semantic one fixture's catalog gives a producer identity.
///
/// A fixture used to write `type_slot_semantic(fragment, slot)` and compare;
/// the position that answers is the catalog's, so the fixture asks the catalog
/// it lowered with.
#[cfg(any(test, feature = "test-support"))]
pub fn catalog_semantic(
    catalog: &super::local_identity::ResolutionIdentityCatalog,
    identity: ResolutionSemanticIdentity,
) -> SemanticId {
    require_catalog_position(catalog.semantic_for_identity(identity), identity)
}

/// The runtime node one fixture's catalog gives a producer identity. See
/// [`catalog_semantic`].
#[cfg(any(test, feature = "test-support"))]
pub fn catalog_node(
    catalog: &super::local_identity::ResolutionIdentityCatalog,
    identity: ResolutionNodeIdentity,
) -> BindingNodeId {
    require_catalog_position(catalog.node_for_identity(identity), identity)
}

fn require_catalog_position<T>(position: Option<T>, identity: impl std::fmt::Debug) -> T {
    position.unwrap_or_else(|| panic!("the fixture's catalog has no position for {identity:?}"))
}

pub fn gap_origin_label(origin: LoweringGapOrigin) -> &'static [u8] {
    match origin {
        LoweringGapOrigin::Extracted(kind) => match kind {
            ResolutionGapKind::UnsupportedTypeSyntax => b"extracted:unsupported-type-syntax",
            ResolutionGapKind::UnsupportedExpression => b"extracted:unsupported-expression",
            ResolutionGapKind::UnsupportedLiteralReceiver => {
                b"extracted:unsupported-literal-receiver"
            }
            ResolutionGapKind::UnknownMacroMeaning => b"extracted:unknown-macro-meaning",
            ResolutionGapKind::UnsuffixedIntegerLiteral => b"extracted:unsuffixed-integer-literal",
            ResolutionGapKind::UnsuffixedFloatLiteral => b"extracted:unsuffixed-float-literal",
            ResolutionGapKind::UnsupportedRoute => b"extracted:unsupported-route",
            ResolutionGapKind::UnprovenActivation => b"extracted:unproven-activation",
            ResolutionGapKind::UnsupportedScopeOrBinder => b"extracted:unsupported-scope-or-binder",
            ResolutionGapKind::AmbiguousQualifiedType => b"extracted:ambiguous-qualified-type",
            ResolutionGapKind::InferredType => b"extracted:inferred-type",
            ResolutionGapKind::PostfixArrayDimensions => b"extracted:postfix-array-dimensions",
            ResolutionGapKind::AmbiguousNumericLiteral => b"extracted:ambiguous-numeric-literal",
            ResolutionGapKind::ImplicitConstructor => b"extracted:implicit-constructor",
            ResolutionGapKind::UnsupportedHierarchyTraversal => {
                b"extracted:unsupported-hierarchy-traversal"
            }
            ResolutionGapKind::UnsupportedVisibility => b"extracted:unsupported-visibility",
            ResolutionGapKind::UnsupportedImplicitReceiver => {
                b"extracted:unsupported-implicit-receiver"
            }
            ResolutionGapKind::UnsupportedCallApplicability => {
                b"extracted:unsupported-call-applicability"
            }
            ResolutionGapKind::UnsupportedPlacementBoundary => {
                b"extracted:unsupported-placement-boundary"
            }
            ResolutionGapKind::FileProgramEvidence => b"extracted:file-program-evidence",
            ResolutionGapKind::MalformedSyntax => b"extracted:malformed-syntax",
            ResolutionGapKind::UnsupportedMemberScope => b"extracted:unsupported-member-scope",
            ResolutionGapKind::GeneratedItemSurface => b"extracted:generated-item-surface",
            ResolutionGapKind::MacroArgument => b"extracted:macro-argument",
            ResolutionGapKind::UnexpandedItemMacro => b"extracted:unexpanded-item-macro",
            ResolutionGapKind::UnexpandedImplMacro => b"extracted:unexpanded-impl-macro",
            ResolutionGapKind::CompilationImportsUnenumerated => {
                b"extracted:compilation-imports-unenumerated"
            }
            ResolutionGapKind::UnsupportedExpressionType => {
                b"extracted:unsupported-expression-type"
            }
            ResolutionGapKind::ConventionBoundary => b"extracted:convention-boundary",
        },
        LoweringGapOrigin::QualifiedReference => b"lowering:qualified-reference",
        LoweringGapOrigin::UnsupportedActivation(hoisting) => match hoisting {
            HoistingClass::SourceOrder => b"lowering:activation:source-order",
            HoistingClass::ScopeWide => b"lowering:activation:scope-wide",
            HoistingClass::DeclaredHead => b"lowering:activation:declared-head",
        },
        LoweringGapOrigin::MissingBinder => b"lowering:missing-binder",
        LoweringGapOrigin::ExternalPreludeBoundary => b"lowering:external-prelude-boundary",
    }
}

pub fn call_target_lookup_routes(
    language: Language,
    is_call_target: bool,
) -> Option<&'static [(u32, ResolutionNamespace)]> {
    is_call_target.then_some(())?;
    brokk_bifrost_semantic::analyzer::semantic::languages::language_knowledge(language)?
        .call_target_lookup_routes()
}

pub fn applicability_independent_result_slots(
    language: Language,
    facts: &FileResolutionFacts,
) -> HashSet<ResolutionTypeSlotId> {
    if !brokk_bifrost_semantic::analyzer::semantic::languages::language_knowledge(language)
        .is_some_and(|support| support.callable_result_is_applicability_independent())
    {
        return HashSet::default();
    }
    facts
        .callable_signatures
        .iter()
        .flat_map(|signature| {
            signature
                .result_types
                .iter()
                .map(|result| result.value_type)
        })
        .collect()
}

/// Select the value frontier of a callable whose language separates function
/// objects from their result types. Other languages keep site-wide gaps.
pub fn callable_value_type_gap_outputs(
    language: Language,
    facts: &FileResolutionFacts,
) -> HashMap<ResolutionSiteId, ResolutionTypeSlotId> {
    if !brokk_bifrost_semantic::analyzer::semantic::languages::language_knowledge(language)
        .is_some_and(|support| support.callable_expression_type_gap_is_value_only())
    {
        return HashMap::default();
    }
    facts
        .declaration_values
        .iter()
        .filter(|row| row.kind == ResolutionDeclarationValueKind::Callable)
        .map(|row| (row.declaration, row.output))
        .collect()
}

pub fn scope_fallback_precedence_for_namespaces(
    identities: &mut ResolutionIdentityCatalogBuilder,
    scope: ResolutionScopeId,
    namespaces: &[ResolutionNamespace],
) -> Vec<PrecedenceStep> {
    namespaces
        .iter()
        .map(|&namespace| {
            let semantic = identities.semantic(scope_choice_identity(scope, namespace));
            registered_precedence_step(identities, semantic, 1, namespace)
        })
        .collect()
}
