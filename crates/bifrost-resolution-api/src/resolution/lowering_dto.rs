//! Immutable lexical lowering rows and their validated constructors.

use super::batch_contracts::FactReferenceSiteMetadata;
use super::closed_endpoint;
#[cfg(any(test, feature = "test-support"))]
use super::model::StackPattern;
use super::model::{
    BindingFragmentId, BindingNodeId, BindingNodeKind, EndpointSignature, PartialPath,
    PartialPathId, ResolutionCompletion, SemanticId, WitnessStep,
};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionCallableReceiverOrigin, ResolutionGapKind, ResolutionNamespace, ResolutionSiteId,
    ResolutionSiteKind,
};
use brokk_bifrost_core::hash::HashSet;

/// The direction whose candidate inventory is known to be incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoweredCandidateDirection {
    Forward,
    Reverse,
}

/// One normalized read frontier contaminated by a lowering gap.
///
/// Fragment and enumeration rows affect broad negative answers. Reference,
/// candidate, and type rows stay local to the semantic dependency that the
/// producer could not model; a point query for an unrelated reference remains
/// exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoweringCoverageFrontier {
    Fragment,
    Enumeration,
    /// The producer may have omitted an endpoint in this direction entirely,
    /// so no endpoint-keyed candidate row can carry the gap. This remains
    /// separate from `Fragment`: reverse inventory can be incomplete without
    /// poisoning an unrelated point lookup whose reference node is present.
    CandidateInventory {
        direction: LoweredCandidateDirection,
    },
    Reference {
        semantic: SemanticId,
        node: BindingNodeId,
    },
    Candidate {
        direction: LoweredCandidateDirection,
        endpoint: BindingNodeId,
        /// Exact first lookup symbol whose inventory is incomplete. `None`
        /// applies to every symbol state at the endpoint. A source must apply
        /// keyed gaps conservatively to an open variable-only symbol stack,
        /// because its eventual first symbol is not known yet.
        lookup: Option<SemanticId>,
    },
    /// One actual type slot or stable site-property frontier. Site-property
    /// frontiers let a later projection evaluator attach conditional evidence
    /// (for example an implicit constructor) to the resolved declaration that
    /// owns it without poisoning unrelated type work.
    Type {
        frontier: SemanticId,
    },
}

pub use brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOrigin as LoweringGapOrigin;

/// One stable normalized gap row.
///
/// A gap is not a catalog semantic. `digest` is its content identity inside
/// one lowering: it decides deduplication and gives the fragment's gaps one
/// context-independent order. A gap's runtime identity is its position in that
/// order (`LoweredResolutionFragment::gap_id`), a key space of its own that
/// shares no positions with the semantic catalog (#3737: one catalog row per
/// gap was 36,014 of 83,742 rows for one Go file).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredCoverageGap {
    digest: [u8; 32],
    reason_semantic: SemanticId,
    site: ResolutionSiteId,
    origin: LoweringGapOrigin,
    frontier: LoweringCoverageFrontier,
}

impl LoweredCoverageGap {
    pub const fn new(
        digest: [u8; 32],
        reason_semantic: SemanticId,
        site: ResolutionSiteId,
        origin: LoweringGapOrigin,
        frontier: LoweringCoverageFrontier,
    ) -> Self {
        Self {
            digest,
            reason_semantic,
            site,
            origin,
            frontier,
        }
    }

    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub const fn reason_semantic(&self) -> SemanticId {
        self.reason_semantic
    }

    pub const fn site(&self) -> ResolutionSiteId {
        self.site
    }

    pub const fn origin(&self) -> LoweringGapOrigin {
        self.origin
    }

    pub const fn frontier(&self) -> LoweringCoverageFrontier {
        self.frontier
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoweredSemanticRole {
    Reference,
    Definition,
}

/// Stable correspondence between a file-local site and an engine identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoweredSemanticSite {
    site: ResolutionSiteId,
    namespace: ResolutionNamespace,
    role: LoweredSemanticRole,
    semantic: SemanticId,
    node: BindingNodeId,
    site_metadata: Option<FactReferenceSiteMetadata>,
    prefix_reference: Option<Option<SemanticId>>,
    go_definition_namespaces: Option<super::model::GoDefinitionNamespaces>,
}

impl LoweredSemanticSite {
    pub const fn new(
        site: ResolutionSiteId,
        namespace: ResolutionNamespace,
        role: LoweredSemanticRole,
        semantic: SemanticId,
        node: BindingNodeId,
        site_metadata: Option<FactReferenceSiteMetadata>,
    ) -> Self {
        Self {
            site,
            namespace,
            role,
            semantic,
            node,
            site_metadata,
            prefix_reference: None,
            go_definition_namespaces: None,
        }
    }

    pub const fn go_definition_namespaces(&self) -> Option<super::model::GoDefinitionNamespaces> {
        self.go_definition_namespaces
    }

    pub const fn with_go_definition_namespaces(
        mut self,
        namespaces: Option<super::model::GoDefinitionNamespaces>,
    ) -> Self {
        assert!(namespaces.is_none() || matches!(self.role, LoweredSemanticRole::Definition));
        self.go_definition_namespaces = namespaces;
        self
    }

    pub const fn site(&self) -> ResolutionSiteId {
        self.site
    }

    pub const fn namespace(&self) -> ResolutionNamespace {
        self.namespace
    }

    pub const fn role(&self) -> LoweredSemanticRole {
        self.role
    }

    pub const fn semantic(&self) -> SemanticId {
        self.semantic
    }

    pub const fn node(&self) -> BindingNodeId {
        self.node
    }

    pub const fn site_metadata(&self) -> Option<FactReferenceSiteMetadata> {
        self.site_metadata
    }

    pub const fn prefix_reference(&self) -> Option<Option<SemanticId>> {
        self.prefix_reference
    }

    pub const fn with_prefix_reference(
        mut self,
        prefix_reference: Option<Option<SemanticId>>,
    ) -> Self {
        self.prefix_reference = prefix_reference;
        self
    }

    /// The site metadata a reference publishes to readers. A synthetic
    /// reference is the producer's own device, not a reference a user wrote,
    /// so it publishes no kind or range and no point or usage row stands for
    /// it. Persisted rows and the preloaded source both read through this.
    pub fn published_site_metadata(&self) -> Option<FactReferenceSiteMetadata> {
        self.site_metadata
            .filter(|metadata| metadata.site_kind() != ResolutionSiteKind::SyntheticReference)
    }

    /// The source declaration containing this reference occurrence.
    ///
    /// This is independent of the lexical lookup scope. The outer option is
    /// `None` for a definition row or a partial producer that did not publish
    /// ownership. `Some(None)` explicitly means a reference outside any
    /// declaration, and `Some(Some(_))` names its containing definition.
    pub const fn reference_owner(&self) -> Option<Option<SemanticId>> {
        match self.site_metadata {
            Some(metadata) => metadata.reference_owner(),
            None => None,
        }
    }

    /// The producer's receiver identity, including value member references.
    pub const fn receiver_origin(&self) -> Option<ResolutionCallableReceiverOrigin> {
        match self.site_metadata {
            Some(metadata) => metadata.receiver_origin(),
            None => None,
        }
    }

    /// The source-syntax route that supplied a callable receiver.
    ///
    /// A partial producer may omit this metadata. The fact does not classify
    /// an explicit expression as a type or runtime receiver; that requires
    /// selected binding and type information.
    pub const fn callable_receiver_origin(&self) -> Option<ResolutionCallableReceiverOrigin> {
        match self.site_metadata {
            Some(metadata) => metadata.callable_receiver_origin(),
            None => None,
        }
    }
}

/// Immutable output of one file-local lowering operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredResolutionFragment {
    fragment: BindingFragmentId,
    language: Language,
    nodes: Vec<(BindingNodeId, BindingNodeKind)>,
    #[doc(hidden)]
    pub paths: Vec<(PartialPathId, PartialPath)>,
    semantics: Vec<LoweredSemanticSite>,
    gaps: Vec<LoweredCoverageGap>,
    #[cfg(any(test, feature = "test-support"))]
    hierarchy_terminals: Vec<(SemanticId, BindingNodeId)>,
}

pub type LoweredResolutionFragmentParts = (
    BindingFragmentId,
    Language,
    Vec<(BindingNodeId, BindingNodeKind)>,
    Vec<(PartialPathId, PartialPath)>,
    Vec<LoweredSemanticSite>,
    Vec<LoweredCoverageGap>,
);

impl LoweredResolutionFragment {
    #[doc(hidden)]
    pub fn selected_include_binding(
        fragment: BindingFragmentId,
        scope: BindingNodeId,
        boundary: BindingNodeId,
        path: PartialPathId,
        original: &PartialPath,
    ) -> Self {
        let start = original.start();
        Self::new(
            fragment,
            Language::Rust,
            vec![(scope, BindingNodeKind::Scope)],
            vec![(
                path,
                PartialPath::new(
                    EndpointSignature::new_scoped(
                        scope,
                        start.symbols().clone(),
                        start.scopes().clone(),
                    ),
                    EndpointSignature::new_scoped(
                        boundary,
                        start.symbols().clone(),
                        start.scopes().clone(),
                    ),
                    Vec::new(),
                    Vec::new(),
                    ResolutionCompletion::Complete,
                ),
            )],
            Vec::new(),
            Vec::new(),
        )
    }

    #[doc(hidden)]
    pub fn selected_include_continuation(
        fragment: BindingFragmentId,
        boundary: BindingNodeId,
        path: PartialPathId,
        end_kind: BindingNodeKind,
        original: &PartialPath,
    ) -> Self {
        let start = original.start();
        let nodes = if original.end().node() == BindingNodeId::universal_root() {
            Vec::new()
        } else {
            vec![(original.end().node(), end_kind)]
        };
        Self::new(
            fragment,
            Language::Rust,
            nodes,
            vec![(
                path,
                PartialPath::new(
                    EndpointSignature::new_scoped(
                        boundary,
                        start.symbols().clone(),
                        start.scopes().clone(),
                    ),
                    original.end().clone(),
                    original.precedence().to_vec(),
                    std::iter::once(WitnessStep::Node(boundary))
                        .chain(original.witness().iter().copied())
                        .collect::<Vec<_>>(),
                    original.completion().clone(),
                ),
            )],
            Vec::new(),
            Vec::new(),
        )
    }

    #[doc(hidden)]
    pub fn selected_macro_head_gap(
        fragment: BindingFragmentId,
        reference: SemanticId,
        node: BindingNodeId,
        reason: SemanticId,
        site: ResolutionSiteId,
        digest: [u8; 32],
    ) -> Self {
        Self::new(
            fragment,
            Language::Rust,
            // Stage gap completion is joined through its reference seed.
            vec![(node, BindingNodeKind::Reference(reference))],
            Vec::new(),
            Vec::new(),
            vec![LoweredCoverageGap::new(
                digest,
                reason,
                site,
                LoweringGapOrigin::Extracted(ResolutionGapKind::UnprovenActivation),
                LoweringCoverageFrontier::Reference {
                    semantic: reference,
                    node,
                },
            )],
        )
    }

    #[doc(hidden)]
    pub fn selected_macro_head_bridge(
        fragment: BindingFragmentId,
        reference: SemanticId,
        node: BindingNodeId,
        definition: BindingNodeId,
        path: PartialPathId,
    ) -> Self {
        Self::new(
            fragment,
            Language::Rust,
            vec![(node, BindingNodeKind::Reference(reference))],
            vec![(
                path,
                PartialPath::new(
                    closed_endpoint(node, Vec::new()),
                    closed_endpoint(definition, Vec::new()),
                    Vec::new(),
                    vec![WitnessStep::Node(definition)],
                    ResolutionCompletion::Complete,
                ),
            )],
            Vec::new(),
            Vec::new(),
        )
    }

    #[doc(hidden)]
    pub fn selected_macro_head_definition(
        fragment: BindingFragmentId,
        definition: SemanticId,
        node: BindingNodeId,
        boundary: BindingNodeId,
        path: PartialPathId,
    ) -> Self {
        Self::new(
            fragment,
            Language::Rust,
            vec![(node, BindingNodeKind::Definition(definition))],
            vec![(
                path,
                PartialPath::new(
                    closed_endpoint(boundary, Vec::new()),
                    closed_endpoint(node, Vec::new()),
                    Vec::new(),
                    vec![WitnessStep::Node(node)],
                    ResolutionCompletion::Complete,
                ),
            )],
            Vec::new(),
            Vec::new(),
        )
    }

    pub fn attach_macro_module_witnesses(
        &mut self,
        anchors: &dyn super::selected_context::SelectedRootImportAnchors,
        module: BindingNodeId,
    ) -> Option<()> {
        // The capture's lexical root is the invocation checkpoint. A root route
        // separately witnesses the enclosing module that owns crate/self paths.
        if self.nodes.iter().all(|(node, _)| *node != module) {
            self.nodes.push((module, BindingNodeKind::Scope));
        }
        let uncancelled = brokk_bifrost_core::CancellationToken::default();
        for (id, path) in &mut self.paths {
            let half = super::selected_context::classify_selected_root_path_half(
                anchors,
                super::batch_contracts::CandidatePathIdentity::new(self.fragment, *id),
                path,
                &uncancelled,
            )
            .ok()?;
            if !matches!(
                half,
                Some(super::selected_context::SelectedRootPathHalf::Reference { .. })
            ) {
                continue;
            }
            let mut witness = path.witness().to_vec();
            let module_index = witness.len() - 2;
            witness[module_index] = WitnessStep::Node(module);
            *path = PartialPath::new(
                path.start().clone(),
                path.end().clone(),
                path.precedence().to_vec(),
                witness,
                path.completion().clone(),
            )
            .with_root_import_activation(path.root_import_activation());
        }
        let known = self
            .nodes
            .iter()
            .map(|(node, _)| *node)
            .collect::<HashSet<_>>();
        for (id, path) in &self.paths {
            for endpoint in [path.start().node(), path.end().node()] {
                assert!(
                    endpoint == BindingNodeId::universal_root() || known.contains(&endpoint),
                    "macro path {id} has unknown local endpoint {endpoint}; module={module}"
                );
            }
            for step in path.witness() {
                if let WitnessStep::Node(node) = step {
                    assert!(
                        *node == BindingNodeId::universal_root() || known.contains(node),
                        "macro path {id} has unknown witness node {node}; module={module}"
                    );
                }
            }
        }
        Some(())
    }

    pub fn append_selected_macro_fragment(&mut self, added: Self) {
        assert_eq!(
            (self.fragment, self.language),
            (added.fragment, added.language)
        );
        self.nodes.extend(added.nodes);
        self.nodes.sort_unstable();
        self.nodes.dedup();
        assert!(
            self.nodes.windows(2).all(|pair| pair[0].0 != pair[1].0),
            "selected macro graft has conflicting node kinds"
        );
        self.paths.extend(added.paths);
        self.paths.sort_unstable_by_key(|(id, _)| *id);
        assert!(
            self.paths.windows(2).all(|pair| pair[0].0 != pair[1].0),
            "selected macro paths must have distinct identities"
        );
        self.semantics.extend(added.semantics);
        self.semantics.sort_unstable();
        self.gaps.extend(added.gaps);
        self.gaps.sort_unstable();
        self.gaps.dedup();
    }

    pub fn new(
        fragment: BindingFragmentId,
        language: Language,
        mut nodes: Vec<(BindingNodeId, BindingNodeKind)>,
        mut paths: Vec<(PartialPathId, PartialPath)>,
        mut semantics: Vec<LoweredSemanticSite>,
        mut gaps: Vec<LoweredCoverageGap>,
    ) -> Self {
        assert_ne!(
            language,
            Language::None,
            "resolution fragment needs a language"
        );
        gaps.sort_unstable();
        gaps.dedup();
        nodes.sort_unstable_by_key(|(id, _)| *id);
        assert!(
            nodes.windows(2).all(|pair| pair[0].0 != pair[1].0),
            "lowering emitted duplicate binding nodes"
        );
        paths.sort_unstable_by_key(|(id, _)| *id);
        assert!(
            paths.windows(2).all(|pair| pair[0].0 != pair[1].0),
            "lowering emitted duplicate partial paths"
        );
        semantics.sort_unstable();
        Self {
            fragment,
            language,
            nodes,
            paths,
            semantics,
            gaps,
            #[cfg(any(test, feature = "test-support"))]
            hierarchy_terminals: Vec::new(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new_for_test(
        fragment: BindingFragmentId,
        language: Language,
        nodes: Vec<(BindingNodeId, BindingNodeKind)>,
        paths: Vec<(PartialPathId, PartialPath)>,
    ) -> Self {
        Self {
            fragment,
            language,
            nodes,
            paths,
            semantics: Vec::new(),
            gaps: Vec::new(),
            #[cfg(any(test, feature = "test-support"))]
            hierarchy_terminals: Vec::new(),
        }
    }

    pub const fn fragment(&self) -> BindingFragmentId {
        self.fragment
    }

    /// The language that produced this fragment's effective lookup keys.
    ///
    /// Consumers that derive a secondary lookup index must use this value
    /// rather than infer a language from a selected path or file extension.
    pub const fn language(&self) -> Language {
        self.language
    }

    pub fn nodes(&self) -> &[(BindingNodeId, BindingNodeKind)] {
        &self.nodes
    }

    pub fn paths(&self) -> &[(PartialPathId, PartialPath)] {
        &self.paths
    }

    pub fn semantics(&self) -> &[LoweredSemanticSite] {
        &self.semantics
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn hierarchy_terminals(&self) -> &[(SemanticId, BindingNodeId)] {
        &self.hierarchy_terminals
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_hierarchy_terminals(
        mut self,
        mut terminals: Vec<(SemanticId, BindingNodeId)>,
    ) -> Self {
        assert!(self.hierarchy_terminals.is_empty());
        terminals.sort_unstable();
        assert!(terminals.windows(2).all(|pair| pair[0].0 != pair[1].0));
        self.hierarchy_terminals = terminals;
        self
    }

    /// The fragment's gaps in their one canonical order: by content digest.
    pub fn gaps(&self) -> &[LoweredCoverageGap] {
        &self.gaps
    }

    /// The runtime identity of the gap at `ordinal` in [`Self::gaps`].
    ///
    /// Gaps have a key space of their own: the position in the digest-ordered
    /// gap list, which is what a persisted `resolution_gaps.gap` holds for the
    /// same content. It shares no positions with the semantic catalog.
    pub fn gap_id(&self, ordinal: usize) -> SemanticId {
        assert!(
            ordinal < self.gaps.len(),
            "gap ordinal {ordinal} is outside the fragment's {} gaps",
            self.gaps.len()
        );
        SemanticId::local(
            self.fragment.ordinal(),
            u32::try_from(ordinal).expect("a blob's gap ordinal fits u32"),
        )
    }

    pub fn into_parts(self) -> LoweredResolutionFragmentParts {
        (
            self.fragment,
            self.language,
            self.nodes,
            self.paths,
            self.semantics,
            self.gaps,
        )
    }
}

use super::common_lowering_dto;
use super::local_identity::{self, ResolutionIdentityCatalog, ResolutionSemanticIdentitySpace};
use super::typed_facts::LoweredTypedFragment;
/// One source-lowered resolution artifact and the complete content identity
/// catalog needed to persist its mounted in-memory IDs as local recipes.
#[derive(Debug)]
#[doc(hidden)]
pub struct LoweredResolutionFactsWithIdentityCatalog {
    #[doc(hidden)]
    pub lexical: LoweredResolutionFragment,
    #[doc(hidden)]
    pub typed: LoweredTypedFragment,
    #[doc(hidden)]
    pub common: common_lowering_dto::LoweredCommonFacts,
    #[doc(hidden)]
    pub identities: Box<ResolutionIdentityCatalog>,
    pub rust_gap_scan_work: crate::span_index::SpanScanWork,
}

#[cfg(any(test, feature = "test-support"))]
impl LoweredResolutionFactsWithIdentityCatalog {
    #[doc(hidden)]
    pub fn clone_for_stage_admission_test(&self) -> Self {
        Self {
            lexical: LoweredResolutionFragment::new(
                self.lexical.fragment(),
                self.lexical.language(),
                self.lexical.nodes().to_vec(),
                self.lexical.paths().to_vec(),
                self.lexical.semantics().to_vec(),
                self.lexical.gaps().to_vec(),
            ),
            typed: self.typed.clone(),
            common: self.common.clone(),
            identities: self.identities.clone(),
            rust_gap_scan_work: self.rust_gap_scan_work,
        }
    }

    /// Constructor extension of a real capsule, before publication. The parsed
    /// macro itself need not emit a stack variable.
    #[doc(hidden)]
    pub fn with_open_variable_for_publication_test(mut self) -> Self {
        let variable = self.identities.register_variable_for_publication_test();
        let selected = self
            .identities
            .paths()
            .iter()
            .min_by_key(|(_, identity)| *identity)
            .unwrap()
            .0;
        let mut paths = self.lexical.paths().to_vec();
        let (_, path) = paths
            .iter_mut()
            .find(|(identity, _)| *identity == selected)
            .unwrap();
        let endpoint = |value: &EndpointSignature| {
            EndpointSignature::new_scoped(
                value.node(),
                super::model::StackPattern::open(value.symbols().fixed().to_vec(), variable),
                value.scopes().clone(),
            )
        };
        *path = PartialPath::new(
            endpoint(path.start()),
            endpoint(path.end()),
            path.precedence().to_vec(),
            path.witness().to_vec(),
            path.completion().clone(),
        );
        self.lexical = LoweredResolutionFragment::new(
            self.lexical.fragment(),
            self.lexical.language(),
            self.lexical.nodes().to_vec(),
            paths,
            self.lexical.semantics().to_vec(),
            self.lexical.gaps().to_vec(),
        );
        self.rekey_dense()
    }

    #[doc(hidden)]
    pub fn with_changed_reference_end_for_publication_test(&self) -> Self {
        let mut semantics = self.lexical.semantics().to_vec();
        let index = semantics
            .iter()
            .position(|site| site.site_metadata().is_some())
            .expect("fixture has an actual reference");
        let site = &semantics[index];
        let metadata = site.site_metadata().unwrap();
        let changed = FactReferenceSiteMetadata::new(
            metadata.site(),
            metadata.namespace(),
            metadata.site_kind(),
            metadata.start_byte(),
            metadata.end_byte() + 1,
            metadata.unqualified(),
            metadata.reference_owner(),
            metadata.receiver_origin(),
        )
        .with_go_spelling_namespace(metadata.go_spelling_namespace())
        .with_go_package_qualifier(metadata.go_package_qualifier());
        semantics[index] = LoweredSemanticSite::new(
            site.site(),
            site.namespace(),
            site.role(),
            site.semantic(),
            site.node(),
            Some(changed),
        )
        .with_prefix_reference(site.prefix_reference())
        .with_go_definition_namespaces(site.go_definition_namespaces());
        let lexical = LoweredResolutionFragment::new(
            self.lexical.fragment(),
            self.lexical.language(),
            self.lexical.nodes().to_vec(),
            self.lexical.paths().to_vec(),
            semantics,
            self.lexical.gaps().to_vec(),
        );
        Self {
            lexical,
            typed: self.typed.clone(),
            common: self.common.clone(),
            identities: self.identities.clone(),
            rust_gap_scan_work: self.rust_gap_scan_work,
        }
        .rekey_dense()
    }

    #[doc(hidden)]
    pub fn with_generic_node_payloads_for_publication_test(mut self) -> Self {
        let local = self
            .identities
            .semantics()
            .iter()
            .find(|(_, identity)| identity.shared_name().is_none())
            .unwrap()
            .0;
        let shared = self
            .identities
            .semantics()
            .iter()
            .find(|(_, identity)| identity.shared_name().is_some())
            .unwrap()
            .0;
        let scope = self.identities.register_node_for_publication_test(0);
        let catalog_only = self.identities.register_node_for_publication_test(1);
        let mut nodes = self.lexical.nodes().to_vec();
        nodes.push((scope, BindingNodeKind::Scope));
        let kinds = [
            BindingNodeKind::PushSymbol(local),
            BindingNodeKind::PopSymbol(local),
            BindingNodeKind::PushScopedSymbol(local),
            BindingNodeKind::PopScopedSymbol(local),
            BindingNodeKind::PushSymbol(shared),
            BindingNodeKind::PopSymbol(shared),
            BindingNodeKind::PushScopedSymbol(shared),
            BindingNodeKind::PopScopedSymbol(shared),
            BindingNodeKind::DropScopes,
            BindingNodeKind::JumpToScope(scope),
            BindingNodeKind::JumpToScope(catalog_only),
            BindingNodeKind::JumpToScope(BindingNodeId::universal_root()),
        ];
        for (index, kind) in kinds.into_iter().enumerate() {
            nodes.push((
                self.identities
                    .register_node_for_publication_test(u8::try_from(index + 2).unwrap()),
                kind,
            ));
        }
        self.lexical = LoweredResolutionFragment::new(
            self.lexical.fragment(),
            self.lexical.language(),
            nodes,
            self.lexical.paths().to_vec(),
            self.lexical.semantics().to_vec(),
            self.lexical.gaps().to_vec(),
        );
        self.rekey_dense()
    }
}

impl LoweredResolutionFactsWithIdentityCatalog {
    /// One lexical-only artifact for a fixture, dense-rekeyed like any other.
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_lexical_for_test(
        lexical: LoweredResolutionFragment,
        common: common_lowering_dto::LoweredCommonFacts,
        identities: local_identity::ResolutionIdentityCatalog,
        language: brokk_bifrost_core::analyzer::Language,
    ) -> Self {
        let fragment = lexical.fragment();
        Self {
            lexical,
            typed: LoweredTypedFragment::empty(fragment, language),
            common,
            identities: Box::new(identities),
            rust_gap_scan_work: crate::span_index::SpanScanWork::default(),
        }
        .rekey_dense()
    }

    #[doc(hidden)]
    pub const fn lexical(&self) -> &LoweredResolutionFragment {
        &self.lexical
    }

    #[doc(hidden)]
    pub const fn typed(&self) -> &LoweredTypedFragment {
        &self.typed
    }

    #[doc(hidden)]
    pub const fn common(&self) -> &common_lowering_dto::LoweredCommonFacts {
        &self.common
    }

    #[doc(hidden)]
    pub const fn identities(&self) -> &ResolutionIdentityCatalog {
        &self.identities
    }

    pub fn into_parts(
        self,
    ) -> (
        LoweredResolutionFragment,
        LoweredTypedFragment,
        Box<ResolutionIdentityCatalog>,
    ) {
        (self.lexical, self.typed, self.identities)
    }
}

pub fn assert_lookup_recipes_reach_emitted_artifact(
    lexical: &LoweredResolutionFragment,
    typed: &LoweredTypedFragment,
    common: &common_lowering_dto::LoweredCommonFacts,
    identities: &ResolutionIdentityCatalog,
) {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
    let mut emitted = HashSet::default();
    for (_, path) in lexical.paths() {
        for endpoint in [path.start(), path.end()] {
            emitted.extend(
                endpoint
                    .symbols()
                    .fixed()
                    .iter()
                    .map(|symbol| symbol.symbol()),
            );
        }
    }
    for gap in lexical.gaps() {
        if let LoweringCoverageFrontier::Candidate {
            lookup: Some(lookup),
            ..
        } = gap.frontier()
        {
            emitted.insert(lookup);
        }
    }
    for route in typed.qualified_routes() {
        emitted.extend([route.lookup(), route.source_lookup()]);
        let member = identities
            .lookup_recipe(route.lookup())
            .expect("member lookup recipe");
        let source = identities
            .lookup_recipe(route.source_lookup())
            .expect("source lookup recipe");
        assert_eq!(member.namespace(), route.namespace());
        assert_eq!(member.identity_domain(), source.identity_domain());
        assert_eq!(member.spelling(), source.spelling());
        assert!(
            source.namespace() == member.namespace()
                || (source.namespace() == ResolutionNamespace::Value
                    && member.namespace() == ResolutionNamespace::Callable),
            "source and member lookup recipes must retain an admitted namespace pair: {source:?}, {member:?}"
        );
    }
    emitted.extend(
        common
            .deferred_member_owners
            .iter()
            .map(|owner| owner.lookup),
    );
    emitted.extend(
        common
            .declared_root_routes
            .iter()
            .map(|route| route.segment),
    );
    emitted.extend(
        common
            .reference_lookup_identities
            .iter()
            .map(|row| row.lookup),
    );
    // The spelled impl-header paths crate derivation walks. A bare `Self`
    // subject has no lexical route, so its lookup is emitted only here.
    for implementation in &common.structural_trait_impls {
        emitted.insert(implementation.trait_terminal);
    }
    for implementation in &common.trait_implementations {
        for path in [&implementation.subject, &implementation.implemented_trait] {
            emitted.extend(path.segments.iter().copied());
            emitted.insert(path.terminal);
        }
    }
    // Protected package stack markers are shared structural identities, not
    // lookup spellings. Their explicit metadata is the only exemption from
    // exact lookup-recipe coverage below.
    let package_domains = common
        .package_references
        .iter()
        .map(|row| row.domain)
        .chain(common.package_members.iter().map(|row| row.domain))
        .collect::<HashSet<_>>();
    for &domain in &package_domains {
        assert!(
            emitted.contains(&domain),
            "package domain must reach an emitted path"
        );
        assert_eq!(
            identities
                .semantic_identity(domain)
                .map(|identity| identity.space()),
            Some(ResolutionSemanticIdentitySpace::Shared)
        );
        assert!(
            identities.lookup_recipe(domain).is_none(),
            "package domains are not lookup spellings"
        );
    }
    let mut emitted_shared = HashSet::default();
    for semantic in emitted {
        let identity = identities
            .semantic_identity(semantic)
            .unwrap_or_else(|| panic!("emitted semantic lacks an identity: {semantic}"));
        if identity.space() == ResolutionSemanticIdentitySpace::Shared
            && !package_domains.contains(&semantic)
        {
            assert!(
                identities.lookup_recipe(semantic).is_some(),
                "emitted Shared semantic lacks a lookup recipe: {semantic}"
            );
            emitted_shared.insert(semantic);
        }
    }
    let registered = identities
        .lookup_recipes()
        .iter()
        .map(|(semantic, _)| *semantic)
        .collect::<HashSet<_>>();
    assert_eq!(
        registered, emitted_shared,
        "lookup recipe catalog must exactly cover every emitted Shared lookup position"
    );
}

pub fn assert_precedence_namespaces_reach_emitted_artifact(
    lexical: &LoweredResolutionFragment,
    identities: &ResolutionIdentityCatalog,
) {
    let emitted = lexical
        .paths()
        .iter()
        .flat_map(|(_, path)| path.precedence().iter().copied())
        .collect::<HashSet<_>>();
    let registered = identities
        .precedence_namespaces()
        .keys()
        .chain(identities.go_spelling_choices().keys())
        .copied()
        .collect::<HashSet<_>>();
    assert_eq!(
        registered, emitted,
        "precedence namespace catalog must exactly cover every emitted precedence step"
    );
}

use super::lexical_identity::{
    passthrough_variable, root_import_anchor_semantic_identity, scope_choice_identity,
};
use super::local_identity::{
    ResolutionIdentityCatalogBuilder, ResolutionLookupSemanticRecipe, ResolutionPathIdentity,
    ResolutionSemanticIdentity,
};
use super::model::PrecedenceStep;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor;
use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
impl LoweredResolutionFragment {
    #[doc(hidden)]
    pub fn selected_include_glob(
        fragment: BindingFragmentId,
        names: &dyn super::local_identity::SharedNameInterner,
        import: &brokk_bifrost_core::analyzer::rust_facts::RustImportTargetFact,
        demand: &ResolutionLookupSemanticRecipe,
    ) -> (Self, super::local_identity::ResolutionIdentityCatalog) {
        assert!(import.is_glob);
        let scope = import
            .native_scope
            .expect("selected glob has native scope authority");
        let import_id = import
            .source_import_id
            .expect("selected glob has canonical import identity");
        let namespace = demand.namespace();
        let mut identities = ResolutionIdentityCatalogBuilder::new(fragment, names);
        let mut hash = CanonicalHasher::new(b"bifrost-selected-include-glob-token:v1");
        hash.field("import", &import_id.get().to_le_bytes());
        hash.field("namespace", namespace.identity_label().as_bytes());
        let token_digest = hash.finish();
        let token = identities.semantic(ResolutionSemanticIdentity::fragment_local(token_digest));
        let mut hash = CanonicalHasher::new(b"bifrost-selected-include-glob-path:v1");
        hash.field("import", &token_digest);
        hash.field("name", demand.spelling().as_bytes());
        let path = identities.path(ResolutionPathIdentity::new(hash.finish()));
        let tail = passthrough_variable(&mut identities, path);
        let lookup = identities.lookup_semantic(Language::Rust, namespace, demand.spelling());
        let anchor = if import.leading_absolute {
            ResolutionRootImportAnchor::Absolute
        } else {
            ResolutionRootImportAnchor::Lexical
        };
        let mut symbols = vec![identities.semantic(root_import_anchor_semantic_identity(anchor))];
        symbols.extend(
            import
                .module_path
                .iter()
                .map(|name| identities.lookup_semantic(Language::Rust, namespace, name)),
        );
        symbols.extend([token, lookup]);
        let choice = identities.semantic(scope_choice_identity(scope, namespace));
        let scope = identities.source_scope_node(scope);
        let row = PartialPath::new(
            super::open_endpoint(scope, [lookup], tail),
            super::open_endpoint(BindingNodeId::universal_root(), symbols, tail),
            [identities.register_precedence_namespace(
                PrecedenceStep {
                    tier: PrecedenceTier::WildcardImport,
                    ordinal: 0,
                    semantic: choice,
                },
                namespace,
            )],
            [WitnessStep::Node(BindingNodeId::universal_root())],
            ResolutionCompletion::Complete,
        );
        (
            Self::new(
                fragment,
                Language::Rust,
                vec![(scope, BindingNodeKind::Scope)],
                vec![(path, row)],
                Vec::new(),
                Vec::new(),
            ),
            identities.finish(),
        )
    }
}
