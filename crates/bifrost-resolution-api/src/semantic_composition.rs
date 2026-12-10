//! Immutable composition values retained by the shared store cache.

use super::active_models::ActiveSemanticModelShard;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_core::retention_budget::RetainedBytes;
use brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::*;
use brokk_bifrost_semantic_model::analyzer::semantic_model::*;
use brokk_bifrost_store_api::cache_budget::RetainedHeap;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceRecordIdentity {
    pack_digest: String,
    record_kind: String,
    record_id: String,
}

impl SourceRecordIdentity {
    pub fn new(shard: &ActiveSemanticModelShard, record_kind: &str, record_id: &str) -> Self {
        Self {
            pack_digest: shard.manifest.semantic_sha256.clone(),
            record_kind: record_kind.to_owned(),
            record_id: record_id.to_owned(),
        }
    }
}

/// Authored locations for Source locators, partitioned by row owner. The
/// activation part is charged with overlay inputs; request anchors use the
/// shared store cache budget.
#[derive(Debug, Default, Clone)]
pub struct SourceAnchors {
    anchors: HashMap<SourceRecordIdentity, SemanticModelAuthoredAnchor>,
}

impl SourceAnchors {
    pub fn retained_bytes_lower_bound(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.anchors.capacity().saturating_mul(std::mem::size_of::<(
                    SourceRecordIdentity,
                    SemanticModelAuthoredAnchor,
                )>()),
            ))
            .saturating_add(self.anchors.iter().fold(0usize, |bytes, (key, anchor)| {
                bytes
                    .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                        key.pack_digest.capacity(),
                    ))
                    .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                        key.record_kind.capacity(),
                    ))
                    .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                        key.record_id.capacity(),
                    ))
                    .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                        anchor.path.capacity(),
                    ))
                    .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                        anchor.symbol.capacity(),
                    ))
            }))
    }

    pub fn digest(&self) -> String {
        let mut entries = self.anchors.iter().collect::<Vec<_>>();
        entries.sort_unstable_by(|(a, _), (b, _)| {
            (&a.pack_digest, &a.record_kind, &a.record_id).cmp(&(
                &b.pack_digest,
                &b.record_kind,
                &b.record_id,
            ))
        });
        let mut digest = brokk_bifrost_semantic::analyzer::semantic::LengthDelimitedDigest::new(
            b"semantic-source-anchors-v1",
        );
        for (key, anchor) in entries {
            digest.push(format!("{key:?}:{anchor:?}").as_bytes());
        }
        digest.finish().to_string()
    }

    pub fn get(
        &self,
        shard: &ActiveSemanticModelShard,
        record_kind: &str,
        record_id: &str,
    ) -> Option<&SemanticModelAuthoredAnchor> {
        self.anchors
            .get(&SourceRecordIdentity::new(shard, record_kind, record_id))
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.anchors
            .keys()
            .any(|key| other.anchors.contains_key(key))
    }

    /// The source-input owner uses the original ranges to distinguish a
    /// workspace binding from a carried-source fallback's zero range.
    pub fn authored_anchors(&self) -> impl Iterator<Item = &SemanticModelAuthoredAnchor> {
        self.anchors.values()
    }

    /// Every authored path these anchors name. Complete: a prefix or
    /// containment question scans all of them, and the caller owns the bound.
    pub fn authored_paths(&self) -> impl Iterator<Item = &str> {
        self.authored_anchors().map(|anchor| anchor.path.as_str())
    }

    pub fn ids_at_path(&self, path: &str) -> Vec<String> {
        self.anchors
            .iter()
            .filter(|(_, anchor)| anchor.path == path)
            .map(|(key, _)| key.record_id.clone())
            .collect()
    }

    pub fn insert_symbol(&mut self, record_kind: &'static str, symbol: SemanticModelSymbol) {
        if let SemanticModelLocation::Authored(anchor) = symbol.location {
            self.anchors.insert(
                SourceRecordIdentity {
                    pack_digest: symbol.provenance.pack_digest,
                    record_kind: record_kind.to_owned(),
                    record_id: symbol.id,
                },
                anchor,
            );
        }
    }
}

impl RetainedBytes for SourceAnchors {
    fn retained_bytes(&self) -> usize {
        self.retained_bytes_lower_bound()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SemanticModelCompositionDiagnostic {
    pub pack_id: String,
    pub declaration_id: String,
    pub artifact_id: String,
    pub conflicting_artifact_id: Option<String>,
    pub field: &'static str,
}

/// Alias-closure identity: exact language, module/type namespace, and the
/// lexicographically smallest canonical or alias spelling in the closure.
/// Generated owners participate in the same closure as catalog owners.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CompositionGroupKey {
    pub language: String,
    pub module_namespace: bool,
    pub identity: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepresentativeIdentity {
    pub representative_id: Option<String>,
    /// Owner replacements only; curated member correspondence never renames IDs.
    pub replacements: Vec<(String, String)>,
    pub composed: bool,
    pub disagreement: bool,
}

/// Extra group evidence is allocated only when composition needs it. The
/// single-provider path retains the existing empty Vec with no sidecar heap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupSidecar {
    Diagnostic(SemanticModelCompositionDiagnostic),
    JoinedOwner(Box<JoinedOwnerSidecar>),
}

/// Marks the published symbol produced by an authored owner join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedOwnerSidecar {
    pub symbol_index: usize,
}

impl RetainedBytes for JoinedOwnerSidecar {
    fn retained_bytes(&self) -> usize {
        let mut heap = RetainedHeap::allocated();
        heap.add(heap.allocation_bytes(std::mem::size_of::<Self>()));
        heap.total()
    }
}

impl GroupSidecar {
    /// Only actual diagnostic entries may reach user-facing renderers.
    pub fn diagnostic(&self) -> Option<&SemanticModelCompositionDiagnostic> {
        match self {
            Self::Diagnostic(diagnostic) => Some(diagnostic),
            Self::JoinedOwner(_) => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ComposedGroup {
    pub symbols: Vec<SemanticModelSymbol>,
    pub source_indices: Vec<usize>,
    pub relations: Vec<(usize, SemanticModelRelation)>,
    pub sidecar: Vec<GroupSidecar>,
    pub representative: RepresentativeIdentity,
}

impl ComposedGroup {
    pub fn diagnostics(&self) -> impl Iterator<Item = &SemanticModelCompositionDiagnostic> {
        self.sidecar.iter().filter_map(GroupSidecar::diagnostic)
    }
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16490: joined-owner evidence is internal and must not render as a diagnostic"
)]
fn joined_owner_sidecar_is_not_a_rendered_diagnostic() {
    let diagnostic = SemanticModelCompositionDiagnostic {
        pack_id: "fixture.pack".into(),
        declaration_id: "declaration".into(),
        artifact_id: "artifact".into(),
        conflicting_artifact_id: None,
        field: "locator",
    };
    let group = ComposedGroup {
        symbols: Vec::new(),
        source_indices: Vec::new(),
        relations: Vec::new(),
        sidecar: vec![
            GroupSidecar::Diagnostic(diagnostic.clone()),
            GroupSidecar::JoinedOwner(Box::new(JoinedOwnerSidecar { symbol_index: 0 })),
        ],
        representative: RepresentativeIdentity {
            representative_id: None,
            replacements: Vec::new(),
            composed: false,
            disagreement: false,
        },
    };
    assert_eq!(group.diagnostics().collect::<Vec<_>>(), vec![&diagnostic]);
    // A vacant sidecar keeps exactly the previous group layout. Only a
    // multi-provider group allocates and is charged for the joined marker.
    #[allow(dead_code)]
    struct PreviousGroupLayout {
        symbols: Vec<SemanticModelSymbol>,
        source_indices: Vec<usize>,
        relations: Vec<(usize, SemanticModelRelation)>,
        diagnostics: Vec<SemanticModelCompositionDiagnostic>,
        representative: RepresentativeIdentity,
    }
    assert_eq!(
        std::mem::size_of::<ComposedGroup>(),
        std::mem::size_of::<PreviousGroupLayout>(),
    );
    let mut without_proof = group.clone();
    without_proof.sidecar.pop();
    assert!(group.retained_bytes() > without_proof.retained_bytes());
}

/// Valid exactly while the selected active set, ordered shard publication
/// metadata (manifest content identity, descriptor, selectors, source identity,
/// presence, ranks and activation evidence), projected activation provenance
/// (including explanation reason), generated symbols and relations (including
/// non-serialized scope/signature/order fields), and workspace-derived authored
/// Source anchors remain the inputs of this build.
/// Composition reads no analyzer configuration or other workspace rows after
/// these inputs have been captured. This identity is shared by group and
/// discovery entries; eviction can only cause the same questions to be reread.
pub use brokk_bifrost_store_api::semantic_composition::SemanticOverlayBuildIdentity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestSourceAnchorsKey {
    pub build: SemanticOverlayBuildIdentity,
    pub binding: super::model_catalog::ReaderBinding,
}

impl RetainedBytes for RequestSourceAnchorsKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

pub use brokk_bifrost_store_api::semantic_composition::SearchCandidateKey;

/// Analyzer-owned dependency evidence for a composed search fill. The store
/// retains the opaque receipt; analysis downcasts and replays it before use.
/// Implementations account for the full retained receipt allocation.
pub trait SearchInputReceipt: std::any::Any + Send + Sync + RetainedBytes {
    fn as_any(&self) -> &dyn std::any::Any;
}

/// Pattern-independent inputs for one frozen overlay and request binding.
/// They hold symbols only: search reads nothing else, and a relation lookup
/// reads its owners' rows instead of this fill.
/// Process-local only: persistence would also require the engine build identity
/// in SearchCandidateKey.
pub struct ComposedSearchInputs {
    pub anchors: SourceAnchors,
    pub stream: SearchCandidateStream,
    pub records: Vec<SemanticModelSymbol>,
    /// The composed symbols of each multi-contributor group.
    pub groups: Vec<Vec<SemanticModelSymbol>>,
    pub receipt: Box<dyn SearchInputReceipt>,
    pub index: SearchSymbolIndex,
}

/// Slots reference the existing record and group arenas. The sentinel group
/// selects the standalone records arena; no symbol is duplicated.
#[derive(Default)]
pub struct SearchSymbolIndex {
    slots: Vec<(u32, u32)>,
    ids: HashMap<String, Vec<u32>>,
    names: HashMap<String, Vec<u32>>,
    owners: HashMap<String, Vec<u32>>,
}

impl SearchSymbolIndex {
    pub fn build(records: &[SemanticModelSymbol], groups: &[Vec<SemanticModelSymbol>]) -> Self {
        let mut index = Self::default();
        for (group, symbols) in std::iter::once((u32::MAX, records)).chain(
            groups.iter().enumerate().map(|(i, symbols)| {
                (
                    u32::try_from(i).expect("group slot fits u32"),
                    symbols.as_slice(),
                )
            }),
        ) {
            for (record, symbol) in symbols.iter().enumerate() {
                let slot = u32::try_from(index.slots.len()).expect("symbol slot fits u32");
                index
                    .slots
                    .push((group, u32::try_from(record).expect("record slot fits u32")));
                let mut ids = std::iter::once(symbol.id.as_str())
                    .chain(
                        symbol
                            .semantic_contributors
                            .iter()
                            .map(|c| c.record_id.as_str()),
                    )
                    .collect::<Vec<_>>();
                ids.sort_unstable();
                ids.dedup();
                for id in ids {
                    index.ids.entry(id.to_owned()).or_default().push(slot);
                }
                let mut names = std::iter::once(&symbol.name)
                    .chain(std::iter::once(&symbol.qualified_name))
                    .chain(&symbol.aliases)
                    .collect::<Vec<_>>();
                names.sort_unstable();
                names.dedup();
                for name in names {
                    index.names.entry(name.clone()).or_default().push(slot);
                }
                if let Some(owner) = &symbol.owner_id {
                    index.owners.entry(owner.clone()).or_default().push(slot);
                }
            }
        }
        // Stable posting order matches the former lookup-time source sort,
        // including ties in arena insertion order. Compute each key once.
        let keys = index
            .slots
            .iter()
            .map(|&(group, record)| {
                let symbol = if group == u32::MAX {
                    &records[record as usize]
                } else {
                    &groups[group as usize][record as usize]
                };
                semantic_symbol_source_key(symbol)
            })
            .collect::<Vec<_>>();
        for map in [&mut index.ids, &mut index.names, &mut index.owners] {
            for slots in map.values_mut() {
                slots.sort_by_key(|slot| keys[*slot as usize]);
            }
        }
        let mut order = (0..index.slots.len()).collect::<Vec<_>>();
        order.sort_by_key(|&slot| keys[slot]);
        let mut remap = vec![0; order.len()];
        for (new, &old) in order.iter().enumerate() {
            remap[old] = u32::try_from(new).expect("symbol slot fits u32");
        }
        for map in [&mut index.ids, &mut index.names, &mut index.owners] {
            for slots in map.values_mut() {
                for slot in slots {
                    *slot = remap[*slot as usize];
                }
            }
        }
        index.slots = order.into_iter().map(|slot| index.slots[slot]).collect();
        index
    }

    pub fn retained_bytes(&self) -> usize {
        let mut heap = RetainedHeap::default();
        heap.vec(&self.slots);
        for map in [&self.ids, &self.names, &self.owners] {
            heap.map(map);
            for (key, slots) in map {
                heap.add(key.capacity());
                heap.vec(slots);
            }
        }
        heap.total()
    }
}

impl ComposedSearchInputs {
    /// Visit the resident arena in stable source order without cloning symbols.
    pub fn ordered_symbols(&self) -> impl Iterator<Item = &SemanticModelSymbol> {
        self.index.slots.iter().map(|&(group, record)| {
            if group == u32::MAX {
                &self.records[record as usize]
            } else {
                &self.groups[group as usize][record as usize]
            }
        })
    }

    pub fn indexed_symbols(&self, lookup: &CompositionLookup) -> Option<Vec<&SemanticModelSymbol>> {
        let slots = match lookup {
            CompositionLookup::RecordId(id) => self.index.ids.get(id),
            CompositionLookup::Name(name) => self.index.names.get(name),
            CompositionLookup::MembersOf(owner) => self.index.owners.get(owner),
            _ => return None,
        };
        let result = slots
            .into_iter()
            .flatten()
            .map(|slot| {
                let (group, record) = self.index.slots[*slot as usize];
                if group == u32::MAX {
                    &self.records[record as usize]
                } else {
                    &self.groups[group as usize][record as usize]
                }
            })
            .collect::<Vec<_>>();
        Some(result)
    }
}

impl RetainedBytes for ComposedSearchInputs {
    fn retained_bytes(&self) -> usize {
        let mut heap = RetainedHeap::default();
        heap.add(std::mem::size_of::<Self>());
        // The stream's inline storage is already part of Self.
        heap.add(
            self.stream
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<SearchCandidateStream>()),
        );
        heap.vec(&self.records);
        for record in &self.records {
            charge_symbol(record, &mut heap);
        }
        heap.vec(&self.groups);
        for group in &self.groups {
            heap.vec(group);
            for symbol in group {
                charge_symbol(symbol, &mut heap);
            }
        }
        heap.add(
            self.anchors
                .retained_bytes_lower_bound()
                .saturating_sub(std::mem::size_of::<SourceAnchors>()),
        );
        heap.add(self.receipt.retained_bytes());
        heap.add(self.index.retained_bytes());
        heap.total()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ComposedGroupCacheKey {
    pub jvm_binding: Option<super::model_catalog::ReaderBinding>,
    pub build: SemanticOverlayBuildIdentity,
    pub selection_digest: Option<[u8; 32]>,
    pub group: CompositionGroupKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CompositionLookup {
    RecordId(String),
    SelectedId { language: String, id: String },
    SelectedName { language: String, name: String },
    FoldedTypeName { language: String, name: String },
    OwnerIdentity(CompositionGroupKey),
    Name(String),
    MembersOf(String),
    Uri(String),
    AuthoredPath(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CompositionDiscoveryCacheKey {
    pub jvm_binding: Option<super::model_catalog::ReaderBinding>,
    pub build: SemanticOverlayBuildIdentity,
    pub selection_digest: Option<[u8; 32]>,
    /// The language family a scoped lookup read, whose discovery is a subset
    /// of the unscoped one; None for an unscoped lookup.
    pub realm: Option<String>,
    pub lookup: CompositionLookup,
}

impl RetainedBytes for ComposedGroupCacheKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self) + group_owned_bytes(&self.group)
    }
}
impl RetainedBytes for CompositionDiscoveryCacheKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + self.realm.as_ref().map_or(0, |value| {
                brokk_bifrost_core::allocation_size::allocation_size(value.capacity())
            })
            + match &self.lookup {
                CompositionLookup::SelectedId { language, id } => {
                    brokk_bifrost_core::allocation_size::allocation_size(language.capacity())
                        + brokk_bifrost_core::allocation_size::allocation_size(id.capacity())
                }
                CompositionLookup::SelectedName { language, name }
                | CompositionLookup::FoldedTypeName { language, name } => {
                    brokk_bifrost_core::allocation_size::allocation_size(language.capacity())
                        + brokk_bifrost_core::allocation_size::allocation_size(name.capacity())
                }
                CompositionLookup::OwnerIdentity(key) => group_owned_bytes(key),
                CompositionLookup::RecordId(s)
                | CompositionLookup::Name(s)
                | CompositionLookup::MembersOf(s)
                | CompositionLookup::Uri(s)
                | CompositionLookup::AuthoredPath(s) => {
                    brokk_bifrost_core::allocation_size::allocation_size(s.capacity())
                }
            }
    }
}
fn group_owned_bytes(key: &CompositionGroupKey) -> usize {
    brokk_bifrost_core::allocation_size::allocation_size(key.language.capacity())
        + brokk_bifrost_core::allocation_size::allocation_size(key.identity.capacity())
}
impl RetainedBytes for CompositionGroupKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self) + group_owned_bytes(self)
    }
}
impl RetainedBytes for ComposedGroup {
    fn retained_bytes(&self) -> usize {
        let mut heap = RetainedHeap::allocated();
        heap.add(std::mem::size_of_val(self));
        heap.vec(&self.symbols);
        heap.vec(&self.source_indices);
        heap.vec(&self.relations);
        heap.vec(&self.sidecar);
        for symbol in &self.symbols {
            charge_symbol(symbol, &mut heap);
        }
        for (_, relation) in &self.relations {
            for s in [&relation.id, &relation.kind, &relation.from, &relation.to] {
                heap.add(heap.allocation_bytes(s.capacity()));
            }
            if let Some((from, to)) = &relation.pre_composition_endpoints {
                heap.add(
                    heap.allocation_bytes(from.capacity()) + heap.allocation_bytes(to.capacity()),
                );
            }
            charge_provenance(&relation.provenance, &mut heap);
        }
        for entry in &self.sidecar {
            match entry {
                GroupSidecar::Diagnostic(d) => {
                    heap.add(
                        heap.allocation_bytes(d.pack_id.capacity())
                            + heap.allocation_bytes(d.declaration_id.capacity())
                            + heap.allocation_bytes(d.artifact_id.capacity()),
                    );
                    heap.add(
                        d.conflicting_artifact_id
                            .as_ref()
                            .map_or(0, |value| heap.allocation_bytes(value.capacity())),
                    );
                }
                GroupSidecar::JoinedOwner(owner) => heap.add(owner.retained_bytes()),
            }
        }
        heap.add(
            self.representative
                .representative_id
                .as_ref()
                .map_or(0, |value| heap.allocation_bytes(value.capacity())),
        );
        heap.vec(&self.representative.replacements);
        for (from, to) in &self.representative.replacements {
            heap.add(heap.allocation_bytes(from.capacity()) + heap.allocation_bytes(to.capacity()));
        }
        heap.total()
    }
}

fn charge_strings(values: &Vec<String>, heap: &mut RetainedHeap) {
    heap.vec(values);
    for value in values {
        heap.add(heap.allocation_bytes(value.capacity()));
    }
}
fn charge_provenance(p: &SemanticModelProvenance, heap: &mut RetainedHeap) {
    for s in [
        &p.active_model_set_hash,
        &p.pack_digest,
        &p.pack_id,
        &p.pack_version,
        &p.producer,
        &p.producer_version,
        &p.record_id,
    ] {
        heap.add(heap.allocation_bytes(s.capacity()));
    }
    heap.add(
        p.rule_id
            .as_ref()
            .map_or(0, |value| heap.allocation_bytes(value.capacity())),
    );
    if let Some(extraction) = &p.extraction {
        heap.add(match &extraction.inputs {
            ArtifactExtractionInputs::Single { sha256 } => heap.allocation_bytes(sha256.capacity()),
            ArtifactExtractionInputs::SourceSet { digest } => {
                heap.allocation_bytes(digest.capacity())
            }
        });
    }
    let a = &p.activation;
    for s in [&a.status, &a.reason, &a.source_kind, &a.source_id] {
        heap.add(heap.allocation_bytes(s.capacity()));
    }
    let e = &a.matched_evidence;
    heap.add(
        heap.allocation_bytes(e.language.capacity())
            + heap.allocation_bytes(e.ecosystem.capacity()),
    );
    for c in [&e.package, &e.module, &e.toolchain].into_iter().flatten() {
        heap.add(
            heap.allocation_bytes(c.name.capacity())
                + c.version
                    .as_ref()
                    .map_or(0, |value| heap.allocation_bytes(value.capacity())),
        );
    }
    for s in [&e.target, &e.configuration, &e.artifact_sha256]
        .into_iter()
        .flatten()
    {
        heap.add(heap.allocation_bytes(s.capacity()));
    }
}
#[doc(hidden)]
pub fn charge_symbol(s: &SemanticModelSymbol, heap: &mut RetainedHeap) {
    if let Some(mark) = &s.promoted_from {
        heap.add(heap.allocation_bytes(mark.declaring_member_id.capacity()));
    }
    for v in [&s.id, &s.name, &s.qualified_name, &s.language] {
        heap.add(heap.allocation_bytes(v.capacity()));
    }
    for v in [
        &s.pre_composition_qualified_name,
        &s.owner_id,
        &s.signature,
        &s.callable_shape,
        &s.locator_path,
        &s.locator_symbol,
    ]
    .into_iter()
    .flatten()
    {
        heap.add(heap.allocation_bytes(v.capacity()));
    }
    heap.vec(&s.semantic_contributors);
    for p in &s.semantic_contributors {
        charge_provenance(p, heap);
    }
    charge_provenance(&s.provenance, heap);
    if let Some(scope) = &s.rust_generated_scope {
        heap.add(
            heap.allocation_bytes(std::mem::size_of_val(&**scope))
                + heap.allocation_bytes(scope.file.capacity())
                + heap.allocation_bytes(scope.module.capacity()),
        );
    }
    charge_strings(&s.aliases, heap);
    let mut types = Vec::new();
    if let Some(ImplicitOperation::ConversionOperator { target }) = &s.implicit_operation {
        types.push(target);
    }
    heap.vec(&s.exact_return_classes);
    types.extend(&s.exact_return_classes);
    heap.vec(&s.extension_receiver_constraints);
    types.extend(&s.extension_receiver_constraints);
    types.extend(s.value_type.as_ref());
    types.extend(s.proxied_type.as_ref());
    types.extend(s.extension_receiver.as_ref());
    heap.vec(&s.type_parameter_constraints);
    for c in &s.type_parameter_constraints {
        heap.add(
            heap.allocation_bytes(c.parameter.capacity())
                + heap.allocation_bytes(c.constraint.display.capacity()),
        );
        heap.vec(&c.constraint.referenced_types);
        types.extend(&c.constraint.referenced_types);
    }
    if let Some(entries) = &s.declaration_type_parameter_bounds {
        heap.vec(entries);
        for entry in entries {
            heap.add(heap.allocation_bytes(entry.parameter.capacity()));
            if let Some(bounds) = &entry.bounds {
                heap.vec(bounds);
                for bound in bounds {
                    types.push(&bound.subject);
                    types.push(&bound.bound.trait_type);
                    heap.vec(&bound.bound.associated_types);
                    for binding in &bound.bound.associated_types {
                        heap.add(heap.allocation_bytes(binding.name.capacity()));
                        types.push(&binding.r#type);
                    }
                }
            }
        }
    }
    if let Some(t) = &s.underlying_type {
        heap.add(heap.allocation_bytes(t.display.capacity()));
        heap.vec(&t.referenced_types);
        types.extend(&t.referenced_types);
    }
    heap.vec(&s.embedded_types);
    types.extend(s.embedded_types.iter().map(|e| &e.target));
    if let Some(TypeCopySemantics::ViaMember { member }) =
        s.value_semantics.as_ref().and_then(|v| v.copy.as_ref())
    {
        heap.add(heap.allocation_bytes(member.capacity()));
    }
    if let Some(signature) = &s.structured_signature {
        charge_strings(&signature.type_parameters, heap);
        charge_parameters(&signature.parameters, heap, &mut types);
        types.extend(signature.returns.as_ref());
    }
    match &s.location {
        SemanticModelLocation::Authored(a) => heap.add(
            heap.allocation_bytes(a.path.capacity()) + heap.allocation_bytes(a.symbol.capacity()),
        ),
        SemanticModelLocation::Model(m) => heap.add(heap.allocation_bytes(m.uri.capacity())),
    }
    charge_type_refs(types, heap);
}

/// Charge the heap that type trees own below the given roots. The roots'
/// inline size belongs to their owner and is not charged here.
#[doc(hidden)]
pub fn charge_type_refs(mut types: Vec<&TypeRef>, heap: &mut RetainedHeap) {
    while let Some(t) = types.pop() {
        match t {
            TypeRef::Unknown => {}
            TypeRef::TypeParameter { name } => heap.add(heap.allocation_bytes(name.capacity())),
            TypeRef::Named {
                name, arguments, ..
            }
            | TypeRef::Declared {
                id: name,
                arguments,
                ..
            } => {
                heap.add(heap.allocation_bytes(name.capacity()));
                heap.vec(arguments);
                types.extend(arguments);
            }
            TypeRef::Projection {
                owner,
                trait_type,
                name,
                arguments,
            } => {
                heap.add_allocation(std::mem::size_of_val(&**owner));
                heap.add(heap.allocation_bytes(name.capacity()));
                types.push(owner);
                if let Some(t) = trait_type {
                    heap.add_allocation(std::mem::size_of_val(&**t));
                    types.push(t);
                }
                heap.vec(arguments);
                types.extend(arguments);
            }
            TypeRef::Array { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::Slice { element }
            | TypeRef::Channel { element, .. } => {
                heap.add_allocation(std::mem::size_of_val(&**element));
                types.push(element);
            }
            TypeRef::FixedArray { element, length } => {
                heap.add_allocation(std::mem::size_of_val(&**element));
                heap.add(heap.allocation_bytes(length.capacity()));
                types.push(element);
            }
            TypeRef::Map { key, value } => {
                heap.add_allocation(std::mem::size_of_val(&**key));
                heap.add_allocation(std::mem::size_of_val(&**value));
                types.extend([&**key, &**value]);
            }
            TypeRef::Wildcard { bound, .. } => {
                if let Some(t) = bound {
                    heap.add_allocation(std::mem::size_of_val(&**t));
                    types.push(t);
                }
            }
            TypeRef::Tuple { elements } => {
                heap.vec(elements);
                types.extend(elements);
            }
            TypeRef::Function { parameters, result } => {
                charge_parameters(parameters, heap, &mut types);
                if let Some(t) = result {
                    heap.add_allocation(std::mem::size_of_val(&**t));
                    types.push(t);
                }
            }
        }
    }
}
fn charge_parameters<'a>(
    parameters: &'a Vec<Parameter>,
    heap: &mut RetainedHeap,
    types: &mut Vec<&'a TypeRef>,
) {
    heap.vec(parameters);
    for p in parameters {
        heap.add(
            p.name
                .as_ref()
                .map_or(0, |value| heap.allocation_bytes(value.capacity())),
        );
        types.push(&p.r#type);
    }
}

pub type SearchCandidate = (
    String,
    Option<String>,
    String,
    String,
    i64,
    i64,
    String,
    String,
    String,
    String,
    String,
);

#[derive(Debug)]
pub struct SearchGroup {
    pub key: CompositionGroupKey,
    pub identities: HashSet<String>,
    pub standalone: HashSet<String>,
    pub members: HashSet<String>,
}

impl SearchGroup {
    pub fn spellings(&self) -> impl Iterator<Item = std::borrow::Cow<'_, str>> {
        self.standalone
            .iter()
            .map(|s| std::borrow::Cow::Borrowed(s.as_str()))
            .chain(self.identities.iter().flat_map(|identity| {
                self.members
                    .iter()
                    .map(move |member| std::borrow::Cow::Owned(format!("{identity}.{member}")))
            }))
    }
}

/// Query-independent scalar spellings and their conservative alias closures.
/// Contains no decoded records or record JSON. Products stay factored, and
/// candidate tuples retain the original publication and source-order scalars.
#[derive(Debug)]
pub struct SearchCandidateStream {
    pub candidates: Vec<SearchCandidate>,
    pub groups: Vec<SearchGroup>,
    pub seeds_by_group: Vec<Vec<(String, String)>>,
    /// The sole owner's pack digest, or None for multiple/generated facets.
    pub single_contributors: Vec<Option<String>>,
    /// Some(name) is the unique, unguarded raw owner. None requires the shared
    /// ranked/guarded qualification read, without composing its group.
    pub owner_qualifications: HashMap<(String, String), Option<String>>,
    pub orphans: Vec<((String, String), Vec<String>)>,
}
impl RetainedBytes for SearchCandidateStream {
    fn retained_bytes(&self) -> usize {
        let mut heap = RetainedHeap::allocated();
        heap.add(std::mem::size_of_val(self));
        heap.vec(&self.candidates);
        for c in &self.candidates {
            for s in [&c.0, &c.2, &c.3, &c.6, &c.7, &c.8, &c.9, &c.10] {
                heap.add(heap.allocation_bytes(s.capacity()));
            }
            heap.add(
                c.1.as_ref()
                    .map_or(0, |value| heap.allocation_bytes(value.capacity())),
            );
        }
        heap.vec(&self.groups);
        for group in &self.groups {
            heap.add(group_owned_bytes(&group.key));
            for set in [&group.identities, &group.standalone, &group.members] {
                heap.hash_set(set);
                for s in set {
                    heap.add(heap.allocation_bytes(s.capacity()));
                }
            }
        }
        heap.vec(&self.seeds_by_group);
        for seeds in &self.seeds_by_group {
            heap.vec(seeds);
            for (language, owner) in seeds {
                heap.add(
                    heap.allocation_bytes(language.capacity())
                        + heap.allocation_bytes(owner.capacity()),
                );
            }
        }
        heap.vec(&self.single_contributors);
        for digest in self.single_contributors.iter().flatten() {
            heap.add(heap.allocation_bytes(digest.capacity()));
        }
        heap.map(&self.owner_qualifications);
        for ((realm, id), name) in &self.owner_qualifications {
            heap.add(
                heap.allocation_bytes(realm.capacity())
                    + heap.allocation_bytes(id.capacity())
                    + name
                        .as_ref()
                        .map_or(0, |value| heap.allocation_bytes(value.capacity())),
            );
        }
        heap.vec(&self.orphans);
        for ((language, owner), spellings) in &self.orphans {
            heap.add(
                heap.allocation_bytes(language.capacity())
                    + heap.allocation_bytes(owner.capacity()),
            );
            heap.vec(spellings);
            for s in spellings {
                heap.add(heap.allocation_bytes(s.capacity()));
            }
        }
        heap.total()
    }
}
