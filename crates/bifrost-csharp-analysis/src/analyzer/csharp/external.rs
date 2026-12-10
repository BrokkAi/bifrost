use crate::analyzer::csharp::dependency_discovery::{
    MAX_PROJECT_OUTPUT_DEPTH, MAX_PROJECT_OUTPUTS, TraversalEvent, TraversalStatus,
    project_assets_files,
};
mod targeting_packs;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::semantic_model::ActivationSelector;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ArtifactProducerLimits;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ArtifactProduction;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ArtifactProductionRequest;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredSemanticModelPack;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredShard;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::BoundedProducerDiagnostics;

use brokk_bifrost_analysis::analyzer::semantic_model::CatalogCoordinate;

use brokk_bifrost_analysis::analyzer::semantic_model::Compatibility;

use brokk_bifrost_analysis::analyzer::semantic_model::Completeness;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyArtifactRole;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryProfile;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackAdapter;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic;
use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackProduction;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyProvenance;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ExactArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::ExactDependencyArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ExternalArtifactKind;

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::producer::ExternalArtifactPackProducer;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyFact;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Locator;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberFact;

use brokk_bifrost_analysis::analyzer::semantic_model::identity::MemberIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberKind;

use brokk_bifrost_analysis::analyzer::semantic_model::NameSelector;

use brokk_bifrost_analysis::analyzer::semantic_model::Parameter;

use brokk_bifrost_analysis::analyzer::semantic_model::Producer;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ProducerDiagnostic;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ProducerDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::Provenance;

use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependency;

use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependencyArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::Safety;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationEvidence;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCallableKey;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Signature;

use brokk_bifrost_analysis::analyzer::semantic_model::SuppressedDiagnostics;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeFact;

use brokk_bifrost_analysis::analyzer::semantic_model::identity::TypeIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeKind;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeRefReferenceKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Visibility;

use brokk_bifrost_analysis::analyzer::semantic_model::identity::member_declaration_id;

use brokk_bifrost_analysis::analyzer::semantic_model::normalize_artifact_locator_paths;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::read_exact_artifact_while;

use brokk_bifrost_analysis::analyzer::semantic_model::identity::type_declaration_id;
use brokk_bifrost_analysis::analyzer::topology::DependencyScope;

use brokk_bifrost_core::analyzer::config::CSharpAnalyzerConfig;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_semantic_model::analyzer::semantic_model::{AssemblyReference, TypeForwardFact};
use goblin::pe::PE;
use semver::Version;
use serde_json::Value;
use sha1::{Digest, Sha1};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use walkdir::WalkDir;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct ExternalIndexKey {
    pub dependency: brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    pub artifact: brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    pub producer: &'static str,
}

type SharedIndexRegion = brokk_bifrost_core::retention_budget::BudgetRegion<
    brokk_bifrost_analysis::analyzer::common::BudgetedKey<ExternalIndexKey>,
    brokk_bifrost_core::retention_budget::SharedAllocation<CSharpExternalDeclarationIndex>,
>;

pub(super) struct SharedExternalIndexes {
    owner: u64,
    region: SharedIndexRegion,
    build_lock: std::sync::Mutex<()>,
}

fn shared_index_registry()
-> &'static std::sync::Mutex<std::collections::HashMap<u64, std::sync::Weak<SharedExternalIndexes>>>
{
    static REGISTRY: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<u64, std::sync::Weak<SharedExternalIndexes>>>,
    > = std::sync::OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

impl SharedExternalIndexes {
    pub fn for_budget(budget: &brokk_bifrost_core::retention_budget::RetentionBudget) -> Arc<Self> {
        let mut registry = shared_index_registry()
            .lock()
            .expect("C# external index registry poisoned");
        if let Some(existing) = registry
            .get(&budget.owner_id())
            .and_then(std::sync::Weak::upgrade)
        {
            return existing;
        }
        let shared = Arc::new(Self {
            owner: budget.owner_id(),
            region: budget.region_with_byte_cap("csharp.external_index.shared", 64 * 1024 * 1024),
            build_lock: std::sync::Mutex::new(()),
        });
        registry.insert(shared.owner, Arc::downgrade(&shared));
        shared
    }

    pub fn lock_build(&self) -> std::sync::MutexGuard<'_, ()> {
        self.build_lock
            .lock()
            .expect("C# external index build lock poisoned")
    }

    pub fn get(&self, key: &ExternalIndexKey) -> Option<Arc<CSharpExternalDeclarationIndex>> {
        let key = brokk_bifrost_analysis::analyzer::common::BudgetedKey::lookup(key.clone());
        self.region
            .get(&key)
            .or_else(|| self.region.revive(&key))
            .map(|value| Arc::clone(value.arc()))
    }

    pub fn insert(&self, key: ExternalIndexKey, index: Arc<CSharpExternalDeclarationIndex>) {
        use brokk_bifrost_core::retention_budget::SelfCharged;
        if index.allocation_charge().is_charged() {
            let key = brokk_bifrost_analysis::analyzer::common::BudgetedKey::new(
                key,
                std::mem::size_of::<ExternalIndexKey>(),
            );
            drop(self.region.insert_shared(
                key,
                brokk_bifrost_core::retention_budget::SharedAllocation::new(index),
            ));
        }
    }

    #[cfg(test)]
    pub fn evict_all(&self) {
        self.region.invalidate_all();
    }
}

impl Drop for SharedExternalIndexes {
    fn drop(&mut self) {
        self.region.invalidate_all();
        let mut registry = shared_index_registry()
            .lock()
            .expect("C# external index registry poisoned");
        if registry
            .get(&self.owner)
            .is_some_and(|value| value.strong_count() == 0)
        {
            registry.remove(&self.owner);
        }
    }
}

const CSHARP_PACK_PRODUCER_VERSION: u32 = 1;

pub(super) fn csharp_pack_producer_version() -> &'static str {
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VERSION.get_or_init(|| {
        format!(
            "{}+csharp-pack-{CSHARP_PACK_PRODUCER_VERSION}",
            env!("CARGO_PKG_VERSION")
        )
    })
}

use brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint;

pub(super) const MAX_ASSEMBLY_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ASSETS_BYTES: u64 = 8 * 1024 * 1024;
const MAX_METADATA_ROWS: u32 = 100_000;
const MAX_METADATA_TOTAL_ROWS: u32 = 250_000;
const MAX_SIGNATURE_DEPTH: usize = 64;
const MAX_SIGNATURE_PARAMETERS: usize = 4_096;
const MAX_ARRAY_RANK: usize = 64;
const MAX_DECODED_METADATA_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CSharpExternalTypeKind {
    Class,
    Interface,
    Struct,
    Enum,
    Delegate,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CSharpVisibility {
    Private,
    Internal,
    ProtectedAndInternal,
    Protected,
    ProtectedOrInternal,
    Public,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CSharpExternalMemberKind {
    Constructor,
    Method,
    Field,
    Property,
    Event,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CSharpExternalDeclarationSource {
    Assembly { path: PathBuf, metadata_token: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DecodedType {
    Void,
    Named {
        name: String,
        arguments: Vec<DecodedType>,
    },
    TypeParameter {
        method: bool,
        index: usize,
    },
    Array {
        element: Box<DecodedType>,
        rank: usize,
    },
    Pointer(Box<DecodedType>),
    ByRef(Box<DecodedType>),
}

impl DecodedType {
    fn legacy_name(&self) -> String {
        match self {
            Self::Void => "void".to_owned(),
            Self::Named { name, arguments } => {
                let name = csharp_alias(name);
                if arguments.is_empty() {
                    name.to_owned()
                } else {
                    format!(
                        "{name}<{}>",
                        arguments
                            .iter()
                            .map(Self::legacy_name)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            Self::TypeParameter { method, index } => {
                format!("{}{index}", if *method { "!!" } else { "!" })
            }
            Self::Array { element, rank } => format!(
                "{}[{}]",
                element.legacy_name(),
                ",".repeat(rank.saturating_sub(1))
            ),
            Self::Pointer(inner) => format!("{}*", inner.legacy_name()),
            Self::ByRef(inner) => format!("{}&", inner.legacy_name()),
        }
    }

    fn type_ref(
        &self,
        owner_type_parameters: &[String],
        member_type_parameters: &[String],
    ) -> Result<TypeRef, &'static str> {
        match self {
            Self::Void => Err("void is not a value type"),
            Self::Named { name, arguments } => Ok(TypeRef::Named {
                name: name.clone(),
                arguments: arguments
                    .iter()
                    .map(|argument| {
                        argument.type_ref(owner_type_parameters, member_type_parameters)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                nullable: false,
            }),
            Self::TypeParameter { method, index } => {
                let parameters = if *method {
                    member_type_parameters
                } else {
                    owner_type_parameters
                };
                parameters
                    .get(*index)
                    .cloned()
                    .map(|name| TypeRef::TypeParameter { name })
                    .ok_or("generic parameter name is unavailable")
            }
            Self::Array { element, rank: 1 } => Ok(TypeRef::Array {
                element: Box::new(element.type_ref(owner_type_parameters, member_type_parameters)?),
            }),
            Self::Array { .. } => Err("multidimensional array types are not representable"),
            Self::Pointer(inner) => Ok(TypeRef::Pointer {
                element: Box::new(if matches!(inner.as_ref(), Self::Void) {
                    TypeRef::named("System.Void")
                } else {
                    inner.type_ref(owner_type_parameters, member_type_parameters)?
                }),
            }),
            Self::ByRef(inner) => Ok(TypeRef::ByRef {
                element: Box::new(inner.type_ref(owner_type_parameters, member_type_parameters)?),
                reference_kind: TypeRefReferenceKind::Lvalue,
            }),
        }
    }
}

fn csharp_alias(name: &str) -> &str {
    match name {
        "System.Void" => "void",
        "System.Boolean" => "bool",
        "System.Char" => "char",
        "System.SByte" => "sbyte",
        "System.Byte" => "byte",
        "System.Int16" => "short",
        "System.UInt16" => "ushort",
        "System.Int32" => "int",
        "System.UInt32" => "uint",
        "System.Int64" => "long",
        "System.UInt64" => "ulong",
        "System.Single" => "float",
        "System.Double" => "double",
        "System.String" => "string",
        "System.Object" => "object",
        other => other,
    }
}

#[derive(Debug, Clone)]
pub struct CSharpExternalMember {
    owner_fqn: String,
    name: String,
    kind: CSharpExternalMemberKind,
    visibility: CSharpVisibility,
    is_static: bool,
    is_abstract: bool,
    is_virtual: bool,
    implements_slot: bool,
    generic_arity: usize,
    type_parameters: Vec<String>,
    return_type: Option<String>,
    parameter_types: Vec<String>,
    return_type_ref: Option<DecodedType>,
    parameter_type_refs: Vec<DecodedType>,
    source: CSharpExternalDeclarationSource,
}
impl CSharpExternalMember {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn kind(&self) -> CSharpExternalMemberKind {
        self.kind
    }
    pub fn owner_fqn(&self) -> &str {
        &self.owner_fqn
    }
    pub fn return_type(&self) -> Option<&str> {
        self.return_type.as_deref()
    }
    pub fn parameter_types(&self) -> &[String] {
        &self.parameter_types
    }
    pub fn visibility(&self) -> CSharpVisibility {
        self.visibility
    }
    pub fn is_static(&self) -> bool {
        self.is_static
    }
    pub fn is_abstract(&self) -> bool {
        self.is_abstract
    }
    pub fn is_virtual(&self) -> bool {
        self.is_virtual
    }
    pub fn generic_arity(&self) -> usize {
        self.generic_arity
    }
    pub fn source(&self) -> &CSharpExternalDeclarationSource {
        &self.source
    }
    fn externally_visible(&self) -> bool {
        semantic_visibility(self.visibility).is_externally_visible() || self.implements_slot
    }
}

#[derive(Debug, Clone)]
pub struct CSharpExternalType {
    fqn: String,
    namespace: String,
    short_name: String,
    kind: CSharpExternalTypeKind,
    visibility: CSharpVisibility,
    is_abstract: bool,
    is_sealed: bool,
    generic_arity: usize,
    type_parameters: Vec<String>,
    base: Option<DecodedType>,
    interfaces: Vec<String>,
    interface_refs: Vec<DecodedType>,
    supertypes_complete: bool,
    nested_owner: Option<String>,
    omitted_members: Vec<(String, CSharpExternalMemberKind, CSharpVisibility)>,
    source: CSharpExternalDeclarationSource,
    members: Vec<CSharpExternalMember>,
    is_effectively_visible: bool,
}
impl CSharpExternalType {
    pub fn fqn(&self) -> &str {
        &self.fqn
    }
    pub fn members(&self) -> &[CSharpExternalMember] {
        &self.members
    }
    pub fn kind(&self) -> CSharpExternalTypeKind {
        self.kind
    }
    pub fn visibility(&self) -> CSharpVisibility {
        self.visibility
    }
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
    pub fn short_name(&self) -> &str {
        &self.short_name
    }
    pub fn generic_arity(&self) -> usize {
        self.generic_arity
    }
    pub fn is_sealed(&self) -> bool {
        self.is_sealed
    }
    pub fn interfaces(&self) -> &[String] {
        &self.interfaces
    }
    /// The metadata names of this type's immediate supertypes: its base type
    /// and each interface it declares.
    ///
    /// A member-absence claim walks this to the root of the chain, because the
    /// owner's own [`Self::members`] is only part of its surface and an
    /// ancestor the index cannot resolve leaves the rest of that surface
    /// unknown.
    ///
    /// These are the raw decoded identities, which key [`Self::fqn`] and so
    /// key [`CSharpExternalDeclarationIndex::types_named`]. That is what makes
    /// them usable for a chain walk, and what separates them from
    /// [`Self::interfaces`], whose display spelling aliases `System.Int32` to
    /// `int` and writes generics out in source form. Only a
    /// [`DecodedType::Named`] supertype names a type; arrays, pointers and
    /// generic parameters cannot appear in a supertype position, so they
    /// contribute nothing rather than a synthesized string.
    pub fn supertype_names(&self) -> Vec<&str> {
        self.base
            .iter()
            .chain(self.interface_refs.iter())
            .filter_map(|decoded| match decoded {
                DecodedType::Named { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect()
    }
    pub fn source(&self) -> &CSharpExternalDeclarationSource {
        &self.source
    }
    fn externally_visible(&self) -> bool {
        self.is_effectively_visible
    }
}

#[derive(Debug, Clone)]
pub struct CSharpExternalDeclarationIndex {
    retention_charge: brokk_bifrost_core::retention_budget::LazyRetentionCharge,
    types: HashMap<String, Vec<CSharpExternalType>>,
    /// Every namespace the indexed assemblies declare an externally visible
    /// type in. A `using` directive naming a namespace absent from here
    /// reached nothing this index reads.
    namespaces: HashSet<String>,
    /// Externally visible static method names, keyed by the namespace of the
    /// type declaring them.
    ///
    /// An extension method is a static method, and the metadata this index
    /// decodes carries no `[Extension]` attribute, so the two are not
    /// distinguishable here. A proof-gated instance-member lookup reads this
    /// to find out whether a namespace the file has in scope could supply an
    /// extension method of that name, which makes the miss unprovable.
    static_methods_by_namespace: HashMap<String, HashSet<String>>,
    /// How much of the compilation's external surface this index read.
    surface: ExternalSurface,
    production_diagnostics: Vec<ProducerDiagnostic>,
    /// Constant-time no-reader guard; forward names live only in catalog rows.
    has_type_forwards: bool,
    /// Pack-level provenance for the no-reader diagnostic, never a name index.
    forwarding_packs: Vec<brokk_bifrost_analysis::analyzer::semantic_model::AssemblyReference>,
}

/// How much of a compilation's external surface a
/// [`CSharpExternalDeclarationIndex`] covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExternalSurface {
    /// The project declared no dependency input: no configured assembly path
    /// and no `project.assets.json` under the project root. Discovery over an
    /// empty input set completes vacuously, but zero inputs is the absence of
    /// evidence, not proof that the compilation references nothing. Reading
    /// it as "the external surface is empty" would turn every `using System;`
    /// in a loose `.cs` file into an error.
    NoInputs,
    /// Some input was not discovered or not decoded whole, so the index holds
    /// an unknown remainder.
    Partial,
    /// Every declared input was discovered and decoded whole. Only this state
    /// can prove that the external surface lacks a name.
    Complete,
}

impl Default for CSharpExternalDeclarationIndex {
    fn default() -> Self {
        Self {
            retention_charge: Default::default(),
            types: HashMap::default(),
            namespaces: HashSet::default(),
            static_methods_by_namespace: HashMap::default(),
            surface: ExternalSurface::NoInputs,
            production_diagnostics: Vec::new(),
            has_type_forwards: false,
            forwarding_packs: Vec::new(),
        }
    }
}

impl CSharpExternalDeclarationIndex {
    pub(super) fn ensure_retention_charge(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> bool {
        self.retention_charge.ensure_charged(budget.owner_id(), || {
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                budget,
                self.estimated_retained_bytes(),
            )
        })
    }
    /// Allocated storage retained by this immutable index, including its Arc.
    pub fn estimated_retained_bytes(&self) -> usize {
        use brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap;
        fn string(heap: &mut RetainedHeap, value: &str) {
            heap.add_allocation(value.len());
        }
        fn strings(heap: &mut RetainedHeap, values: &Vec<String>) {
            heap.vec(values);
            for value in values {
                heap.add_allocation(value.capacity());
            }
        }
        fn decoded(heap: &mut RetainedHeap, value: &DecodedType) {
            match value {
                DecodedType::Named { name, arguments } => {
                    heap.add_allocation(name.capacity());
                    heap.vec(arguments);
                    for argument in arguments {
                        decoded(heap, argument);
                    }
                }
                DecodedType::Array { element, .. }
                | DecodedType::Pointer(element)
                | DecodedType::ByRef(element) => {
                    heap.add_allocation(std::mem::size_of::<DecodedType>());
                    decoded(heap, element);
                }
                DecodedType::Void | DecodedType::TypeParameter { .. } => {}
            }
        }
        fn source(heap: &mut RetainedHeap, value: &CSharpExternalDeclarationSource) {
            let CSharpExternalDeclarationSource::Assembly { path, .. } = value;
            heap.add_allocation(path.capacity());
        }
        let mut heap = RetainedHeap::allocated();
        heap.add_allocation(std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>());
        heap.map(&self.types);
        for (name, types) in &self.types {
            heap.add_allocation(name.capacity());
            heap.vec(types);
            for ty in types {
                heap.add_allocation(ty.fqn.capacity());
                heap.add_allocation(ty.namespace.capacity());
                heap.add_allocation(ty.short_name.capacity());
                strings(&mut heap, &ty.type_parameters);
                strings(&mut heap, &ty.interfaces);
                if let Some(base) = &ty.base {
                    decoded(&mut heap, base);
                }
                heap.vec(&ty.interface_refs);
                for value in &ty.interface_refs {
                    decoded(&mut heap, value);
                }
                if let Some(value) = &ty.nested_owner {
                    heap.add_allocation(value.capacity());
                }
                heap.vec(&ty.omitted_members);
                for (name, _, _) in &ty.omitted_members {
                    heap.add_allocation(name.capacity());
                }
                source(&mut heap, &ty.source);
                heap.vec(&ty.members);
                for member in &ty.members {
                    heap.add_allocation(member.owner_fqn.capacity());
                    heap.add_allocation(member.name.capacity());
                    strings(&mut heap, &member.type_parameters);
                    strings(&mut heap, &member.parameter_types);
                    if let Some(value) = &member.return_type {
                        heap.add_allocation(value.capacity());
                    }
                    if let Some(value) = &member.return_type_ref {
                        decoded(&mut heap, value);
                    }
                    heap.vec(&member.parameter_type_refs);
                    for value in &member.parameter_type_refs {
                        decoded(&mut heap, value);
                    }
                    source(&mut heap, &member.source);
                }
            }
        }
        heap.hash_set(&self.namespaces);
        for value in &self.namespaces {
            heap.add_allocation(value.capacity());
        }
        heap.map(&self.static_methods_by_namespace);
        for (namespace, methods) in &self.static_methods_by_namespace {
            heap.add_allocation(namespace.capacity());
            heap.hash_set(methods);
            for value in methods {
                heap.add_allocation(value.capacity());
            }
        }
        heap.vec(&self.production_diagnostics);
        for diagnostic in &self.production_diagnostics {
            heap.add_allocation(diagnostic.code.capacity());
            heap.add_allocation(diagnostic.message.capacity());
            if let Some(value) = &diagnostic.location {
                heap.add_allocation(value.capacity());
            }
            if let Some(value) = &diagnostic.source_entry {
                string(&mut heap, value);
            }
            if let Some(value) = &diagnostic.declaration {
                heap.add_allocation(value.capacity());
            }
        }
        heap.vec(&self.forwarding_packs);
        for pack in &self.forwarding_packs {
            heap.add_allocation(pack.name.capacity());
            heap.add_allocation(pack.version.capacity());
            if let Some(value) = &pack.culture {
                heap.add_allocation(value.capacity());
            }
            if let Some(value) = &pack.public_key_token {
                heap.add_allocation(value.capacity());
            }
        }
        heap.total()
    }

    pub fn build_for_project(config: &CSharpAnalyzerConfig, project: &dyn Project) -> Self {
        Self::build_from_discovery(Self::discover(config, project))
    }

    /// The one discovery pass of an index build: the asset walk, the explicit
    /// assembly paths and the project-output walks. The carry sample and the
    /// build both read this outcome, so neither enumerates the inputs again.
    pub(crate) fn discover(
        config: &CSharpAnalyzerConfig,
        project: &dyn Project,
    ) -> DependencyDiscoveryOutcome {
        let _timing = brokk_bifrost_core::profiling::scope("csharp_external_index.discovery");
        resolve_csharp_semantic_pack_dependencies(
            config,
            project,
            &DependencyPackLimits::default(),
            None,
        )
    }

    pub(crate) fn build_from_discovery(discovery: DependencyDiscoveryOutcome) -> Self {
        Self::build_discovery(discovery, |index, path, module| {
            index.index_assembly(path, module)
        })
    }

    pub(super) fn build_from_sample(sample: &mut super::input_identity::Sample) -> (Self, bool) {
        let mut exact = true;
        let index = Self::build_discovery(sample.discovery.clone(), |index, path, module| {
            let expected = sample
                .artifacts
                .binary_search_by(|input| {
                    (input.path.as_path(), input.module.as_deref()).cmp(&(path, module))
                })
                .ok()
                .map(|at| &mut sample.artifacts[at]);
            let (expected_digest, retained) = match expected {
                Some(input) => (Some(input.digest), input.exact.take()),
                None => (None, None),
            };
            let mut inspected = false;
            index.index_assembly_inspected(
                path,
                module,
                |limits| match retained {
                    Some(artifact) => Ok(artifact),
                    None => read_exact_artifact_while(path, limits, || false),
                },
                |artifact| {
                    inspected = true;
                    let digest = brokk_bifrost_core::analyzer::canonical_hash::parse_lower_sha256(
                        artifact.sha256(),
                    )
                    .expect("exact artifact SHA-256");
                    exact &= expected_digest == Some(digest);
                },
            );
            exact &= inspected;
        });
        (index, exact)
    }

    fn build_discovery(
        discovery: DependencyDiscoveryOutcome,
        mut index_artifact: impl FnMut(&mut Self, &Path, Option<&str>),
    ) -> Self {
        let artifacts = discovered_artifacts(&discovery);
        let _timing =
            brokk_bifrost_core::profiling::scope("csharp_external_index.build_from_artifacts");
        let mut index = Self {
            surface: if !discovery.complete {
                ExternalSurface::Partial
            } else if discovery.profile.metadata_inputs_considered > 0 {
                ExternalSurface::Complete
            } else {
                ExternalSurface::NoInputs
            },
            ..Self::default()
        };
        for (path, declared_assembly) in artifacts {
            index_artifact(&mut index, &path, declared_assembly.as_deref());
        }
        index
            .production_diagnostics
            .extend(
                discovery
                    .diagnostics
                    .into_iter()
                    .map(|diagnostic| ProducerDiagnostic {
                        severity: match diagnostic.severity {
                            DependencyPackDiagnosticSeverity::Warning => {
                                ProducerDiagnosticSeverity::Warning
                            }
                            DependencyPackDiagnosticSeverity::Error => {
                                ProducerDiagnosticSeverity::Error
                            }
                        },
                        code: diagnostic.code,
                        location: diagnostic.location,
                        source_entry: None,
                        declaration: None,
                        message: diagnostic.message,
                    }),
            );
        index
    }
    pub fn resolve_in_file(
        &self,
        reference: &str,
        namespace: &str,
        usings: &[String],
        aliases: &HashMap<String, String>,
    ) -> Vec<&CSharpExternalType> {
        csharp_type_reference_keys(reference, namespace, usings, aliases)
            .into_iter()
            .flat_map(|key| self.types.get(&key).into_iter().flatten())
            .filter(|ty| ty.externally_visible())
            .collect()
    }
    pub fn members_named(&self, owner: &str, name: &str) -> Vec<&CSharpExternalMember> {
        self.types
            .get(owner)
            .into_iter()
            .flatten()
            .filter(|ty| ty.externally_visible())
            .flat_map(|ty| ty.members.iter())
            .filter(|m| m.externally_visible())
            .filter(|m| m.name == name)
            .collect()
    }
    pub fn is_empty(&self) -> bool {
        self.types.is_empty()
    }
    /// Types recorded under the exact metadata identity `fqn`.
    ///
    /// [`Self::resolve_in_file`] answers a *reference as a file spells it*;
    /// this answers an identity the index itself produced, which is what
    /// walking a base-type chain needs.
    pub fn types_named(&self, fqn: &str) -> &[CSharpExternalType] {
        self.types.get(fqn).map_or(&[], Vec::as_slice)
    }
    /// Whether any indexed assembly declares an externally visible type in
    /// `namespace`.
    pub fn declares_namespace(&self, namespace: &str) -> bool {
        self.namespaces.contains(namespace)
    }
    /// Whether an indexed static method named `name` sits in any of
    /// `namespaces`.
    ///
    /// The caller passes the namespaces a file has in scope. A hit means an
    /// instance-member miss could be an extension method, so it is not proof
    /// of absence.
    pub fn declares_static_method_in(&self, namespaces: &[String], name: &str) -> bool {
        namespaces.iter().any(|namespace| {
            self.static_methods_by_namespace
                .get(namespace)
                .is_some_and(|names| names.contains(name))
        })
    }
    /// Whether every declared dependency input was discovered and decoded
    /// whole. An index with no inputs read all of them, vacuously.
    ///
    /// A partial index holds an unknown remainder, so a miss against it is
    /// never proof of absence.
    pub fn is_complete(&self) -> bool {
        self.surface != ExternalSurface::Partial
    }
    /// Whether a miss against this index proves that the compilation's
    /// external surface lacks the name: every input was read whole, and there
    /// was at least one.
    pub fn proves_absence(&self) -> bool {
        self.surface == ExternalSurface::Complete
    }
    pub(crate) fn forwarding_packs(
        &self,
    ) -> &[brokk_bifrost_analysis::analyzer::semantic_model::AssemblyReference] {
        &self.forwarding_packs
    }
    pub(crate) fn unreadable_type_forwards(&self) -> Option<String> {
        self.has_type_forwards.then(|| format!(
            "forward rows are unreadable without an activated semantic-pack catalog; forwarding packs: {:?}", self.forwarding_packs))
    }
    pub fn production_diagnostics(&self) -> &[ProducerDiagnostic] {
        &self.production_diagnostics
    }
    fn index_assembly(&mut self, path: &Path, declared_assembly: Option<&str>) {
        self.index_assembly_inspected(
            path,
            declared_assembly,
            |limits| read_exact_artifact_while(path, limits, || false),
            |_| {},
        );
    }

    fn index_assembly_inspected(
        &mut self,
        path: &Path,
        declared_assembly: Option<&str>,
        load: impl FnOnce(&ArtifactProducerLimits) -> Result<ExactArtifact, ProducerDiagnostic>,
        inspect: impl FnOnce(&ExactArtifact),
    ) {
        let request = ArtifactProductionRequest {
            path: path.to_path_buf(),
            artifact_kind: ExternalArtifactKind::DotNetAssembly,
            pack_id: "bifrost.external.csharp".to_owned(),
            pack_version: env!("CARGO_PKG_VERSION").to_owned(),
            ecosystem: "nuget".to_owned(),
            compatibility: Compatibility {
                bifrost: None,
                toolchains: Vec::new(),
            },
            activation: vec![ActivationSelector {
                production_input_digest: None,
                package: None,
                module: None,
                toolchain: Some(NameSelector {
                    name: "dotnet".to_owned(),
                    version: None,
                }),
                targets: Vec::new(),
                configurations: Vec::new(),
                artifact_sha256: None,
            }],
            provenance: Provenance {
                rust_artifact_approximation: None,
                source: "local dependency artifact".to_owned(),
                revision: None,
            },
            license: "NOASSERTION".to_owned(),
            safety: Safety {
                generated_code_only: false,
                review_required: false,
            },
        };
        let limits = ArtifactProducerLimits::default();
        let read_limits = ArtifactProducerLimits {
            max_artifact_bytes: limits.max_artifact_bytes.min(MAX_ASSEMBLY_BYTES),
            ..limits
        };
        let checked = load(&read_limits).and_then(|artifact| {
            inspect(&artifact);
            match declared_assembly
                .and_then(|declared| assembly_identity_mismatch(&artifact, declared))
            {
                Some(diagnostic) => Err(diagnostic),
                None => Ok(artifact),
            }
        });
        let production = match checked {
            Ok(artifact) => CSharpAssemblyPackProducer
                .produce_loaded_artifact(&request, &limits, None, &artifact),
            Err(diagnostic) => ArtifactProduction::failed(diagnostic, &limits),
        };
        self.production_diagnostics
            .extend(production.diagnostics.iter().cloned());
        if production.completeness != Completeness::Complete {
            self.surface = ExternalSurface::Partial;
        }
        let Some(pack) = production.pack.as_ref() else {
            return;
        };
        for shard in &pack.shards {
            if let AuthoredPayload::DeclarationFacts {
                assembly_identity,
                type_forwards,
                ..
            } = &shard.payload
                && !type_forwards.is_empty()
            {
                self.has_type_forwards = true;
                self.forwarding_packs.push(
                    assembly_identity
                        .as_ref()
                        .expect("C# packs publish AssemblyDef identity")
                        .clone(),
                );
            }
        }
        self.forwarding_packs.sort_by(|left, right| {
            (
                &left.name,
                &left.version,
                &left.culture,
                &left.public_key_token,
            )
                .cmp(&(
                    &right.name,
                    &right.version,
                    &right.culture,
                    &right.public_key_token,
                ))
        });
        self.forwarding_packs.dedup();
        for ty in project_pack_types(path, pack) {
            if ty.externally_visible() {
                self.namespaces.insert(ty.namespace.clone());
                let static_methods = ty
                    .members
                    .iter()
                    .filter(|member| member.is_static)
                    .filter(|member| member.kind == CSharpExternalMemberKind::Method)
                    .filter(|member| member.externally_visible())
                    .map(|member| member.name.clone());
                self.static_methods_by_namespace
                    .entry(ty.namespace.clone())
                    .or_default()
                    .extend(static_methods);
            }
            self.types.entry(ty.fqn.clone()).or_default().push(ty);
        }
    }
}

impl brokk_bifrost_core::retention_budget::SelfCharged for CSharpExternalDeclarationIndex {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        self.retention_charge.allocation_charge()
    }
}

/// The external declaration surface one C# reference reads: the
/// assembly-derived index first, then the declaration facts the activated
/// semantic packs publish (#3461).
///
/// Both halves answer the same question -- does an external declaration spell
/// this type, and does it declare this member -- so they are one lookup with
/// one precedence, not two indexes with two vocabularies. The artifact half
/// wins a tie: an assembly on disk is the reference set the build actually
/// resolved, while a pack is a published claim about one. This is the same
/// split `JvmExternalDeclarations` applies for the JVM realm (#1893, #1900).
///
/// The pack half is read live rather than folded into
/// [`CSharpExternalDeclarationIndex`], which is memoized in an analyzer
/// `OnceLock` that outlives an activation transaction. Folding pack facts into
/// that cell would answer from a pack set the host has since replaced.
///
/// A miss is never a proof of absence. A caller that finds nothing keeps the
/// boundary it already had, so a type whose pack declares no members and a type
/// no assembly indexed are both exactly as unknown as they were before.
pub(crate) struct CSharpExternalDeclarations<'a> {
    artifacts:
        brokk_bifrost_analysis::analyzer::common::IndexOwner<'a, CSharpExternalDeclarationIndex>,
    packs: Option<
        Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
    >,
}

/// One exact external C# type identity and the direct base types its
/// declaration publishes. Interfaces are intentionally not included: they do
/// not make a caught class a `System.Exception` subtype.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CSharpExternalTypeCandidate {
    pub(crate) fqn: String,
    pub(crate) base_types: Vec<String>,
    pub(crate) hierarchy_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CSharpExternalTypeLookup {
    Absent,
    Unique(CSharpExternalTypeCandidate),
    Ambiguous,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConstructorLookup {
    Absent,
    Unique(String),
    Ambiguous,
}

impl<'a> CSharpExternalDeclarations<'a> {
    pub(crate) fn new(
        artifacts: impl Into<
            brokk_bifrost_analysis::analyzer::common::IndexOwner<
                'a,
                CSharpExternalDeclarationIndex,
            >,
        >,
        packs: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
    ) -> Self {
        Self {
            artifacts: artifacts.into(),
            packs,
        }
    }

    pub(crate) fn forward_boundary_in_file(
        &self,
        reference: &str,
        namespace: &str,
        usings: &[String],
        aliases: &HashMap<String, String>,
    ) -> Option<String> {
        let packs = self.packs.as_ref()?;
        let reasons: Vec<_> = csharp_type_reference_keys(reference, namespace, usings, aliases)
            .into_iter()
            .flat_map(|name| packs.type_forward_boundaries(&name))
            .collect();
        (!reasons.is_empty()).then(|| reasons.join("; "))
    }

    /// Whether no surface can answer anything, so a caller may skip the ladder.
    pub(crate) fn is_empty(&self) -> bool {
        self.artifacts.is_empty() && self.packs.is_none()
    }

    /// Resolve one C# type spelling against the assembly index and the active
    /// semantic-model overlay. The same file namespace, using namespaces and
    /// aliases feed both halves, so a model cannot answer a spelling that the
    /// C# name ladder would not produce.
    ///
    /// Artifact declarations win a tie for one qualified identity. Multiple
    /// distinct identities, or competing model declarations of one identity,
    /// stay ambiguous rather than selecting one by insertion order.
    pub(crate) fn resolve_type_in_file(
        &self,
        reference: &str,
        namespace: &str,
        usings: &[String],
        aliases: &HashMap<String, String>,
    ) -> CSharpExternalTypeLookup {
        let mut candidates = Vec::new();
        for key in csharp_type_reference_keys(reference, namespace, usings, aliases) {
            let artifacts = self
                .artifacts
                .types_named(&key)
                .iter()
                .filter(|ty| ty.externally_visible())
                .collect::<Vec<_>>();
            if !artifacts.is_empty() {
                candidates.extend(artifacts.into_iter().map(|ty| {
                    CSharpExternalTypeCandidate {
                        fqn: ty.fqn.clone(),
                        base_types: ty
                            .base
                            .iter()
                            .filter_map(|base| match base {
                                DecodedType::Named { name, .. } => Some(name.clone()),
                                _ => None,
                            })
                            .collect(),
                        hierarchy_complete: true,
                    }
                }));
                continue;
            }
            candidates.extend(self.pack_types_named(&key));
        }
        collapse_external_type_candidates(candidates)
    }

    /// Whether an indexed assembly or an activated pack declares the exact
    /// type identity `fqn`, including a nested type spelled with dots.
    pub(crate) fn declares_type(&self, fqn: &str) -> bool {
        !matches!(
            self.resolve_type_in_file(fqn, "", &[], &HashMap::default()),
            CSharpExternalTypeLookup::Absent
        )
    }

    fn pack_types_named(&self, fqn: &str) -> Vec<CSharpExternalTypeCandidate> {
        let Some(overlay) = self.packs.as_ref() else {
            return Vec::new();
        };
        let named = overlay.symbols_named_for(fqn, Language::CSharp.config_label());
        if matches!(named.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return Vec::new();
        }
        let mut declarations = named
            .records
            .into_iter()
            .filter(|symbol| {
                symbol.owner_id.is_none()
                    && symbol.language == Language::CSharp.config_label()
                    && csharp_pack_type_kind(symbol.kind)
                    && symbol.externally_visible()
                    && symbol.provenance.completeness == SemanticModelCompleteness::Complete
                    && !symbol.provenance.ambiguous
                    && (symbol.qualified_name == fqn
                        || symbol.aliases.iter().any(|alias| alias == fqn))
            })
            .collect::<Vec<_>>();
        declarations.sort_by(|left, right| left.id.cmp(&right.id));
        declarations.dedup_by(|left, right| left.id == right.id);
        declarations
            .into_iter()
            .map(|symbol| {
                let mut base_types = Vec::new();
                let mut hierarchy_complete = true;
                let relations = overlay.relations_from_for(&symbol.id, "csharp");
                // An open read may have hidden a base, so the hierarchy is not whole.
                if matches!(
                    relations.disposition,
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
                ) {
                    hierarchy_complete = false;
                }
                let mut extends = relations
                    .records
                    .into_iter()
                    .filter(|relation| relation.kind == "extends")
                    .collect::<Vec<_>>();
                extends.sort_by(|left, right| left.id.cmp(&right.id));
                extends.dedup_by(|left, right| left.id == right.id);
                for relation in extends {
                    if relation.provenance.completeness != SemanticModelCompleteness::Complete
                        || relation.provenance.ambiguous
                    {
                        hierarchy_complete = false;
                    }
                    let target = overlay.symbols_with_id_for(&relation.to, "csharp");
                    // An open lookup proves neither the base's identity nor its
                    // absence, so the hierarchy is not whole either way.
                    if matches!(target.disposition, SemanticModelOverlayDisposition::Open(_)) {
                        hierarchy_complete = false;
                    }
                    match target.records.as_slice() {
                        [target]
                            if target.owner_id.is_none()
                                && target.language == Language::CSharp.config_label()
                                && !target.provenance.ambiguous
                                && target.provenance.completeness
                                    == SemanticModelCompleteness::Complete =>
                        {
                            base_types.push(target.qualified_name.clone());
                        }
                        [] => base_types.push(relation.to.clone()),
                        _ => hierarchy_complete = false,
                    }
                }
                base_types.sort();
                base_types.dedup();
                CSharpExternalTypeCandidate {
                    fqn: symbol.qualified_name.clone(),
                    base_types,
                    hierarchy_complete,
                }
            })
            .collect()
    }

    /// The external type identity that declares `member`, when this surface
    /// says `owner` names one.
    ///
    /// `owner` is a type name a C# reference ladder produced -- a `using`
    /// expansion, an alias, or a written qualified name -- so it is reduced to
    /// the metadata identity both halves are keyed by before either is asked,
    /// and that reduced identity is what the answer carries. Returning it
    /// rather than the written spelling is what makes a generic receiver name
    /// the declaration a summary targets (`List`1`) instead of the
    /// instantiation the source wrote (`List<int>`).
    pub(crate) fn declaring_owner(&self, owner: &str, member: &str) -> Option<String> {
        let owner = metadata_type_identity(owner);
        (self.artifact_declares_member(&owner, member) || self.pack_declares_member(&owner, member))
            .then_some(owner)
    }

    /// Select one externally visible constructor on one exact owner, retaining
    /// the authored member name because assembly metadata uses `.ctor` while
    /// source-authored model facts commonly use the type name.
    pub(crate) fn constructor(
        &self,
        owner: &str,
        parameter_count: u32,
    ) -> Option<(String, String)> {
        let owner = metadata_type_identity(owner);
        match self.artifact_constructor(&owner, parameter_count) {
            ConstructorLookup::Unique(member) => return Some((owner, member)),
            ConstructorLookup::Ambiguous => return None,
            ConstructorLookup::Absent => {}
        }
        self.pack_constructor(&owner, parameter_count)
    }

    /// Whether the one exact external member identity is static.
    ///
    /// C# syntax records a type qualifier as a receiver-shaped member access,
    /// including for a static method such as `int.TryParse`. The dispatch
    /// boundary must normalize that shape from the declaration fact rather
    /// than from the spelling, because the same spelling can also name an
    /// instance receiver or a user declaration. A disagreement across the
    /// active external surfaces is not a proof and stays open.
    pub(crate) fn member_is_static(&self, owner: &str, member: &str) -> Option<bool> {
        let owner = metadata_type_identity(owner);
        let artifact_members = self
            .artifacts
            .members_named(&owner, member)
            .into_iter()
            .map(CSharpExternalMember::is_static)
            .collect::<Vec<_>>();
        if !artifact_members.is_empty() {
            let [first, rest @ ..] = artifact_members.as_slice() else {
                unreachable!("non-empty artifact member list has a first element");
            };
            return rest
                .iter()
                .all(|candidate| candidate == first)
                .then_some(*first);
        }

        let overlay = self.packs.as_ref()?;
        let named = overlay.symbols_named_for(&owner, Language::CSharp.config_label());
        if matches!(named.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return None;
        }
        let declarations = named
            .records
            .into_iter()
            .filter(|symbol| {
                symbol.language == Language::CSharp.config_label()
                    && csharp_pack_type_kind(symbol.kind)
                    && (symbol.qualified_name == owner
                        || symbol.aliases.iter().any(|alias| alias == &owner))
            })
            .collect::<Vec<_>>();
        let [declared] = declarations.as_slice() else {
            return None;
        };
        let family =
            overlay.members_named_for(&declared.id, member, Language::CSharp.config_label());
        if matches!(family.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return None;
        }
        let matched = overlay.member_target_on_owner(&declared.id, member);
        if matched.records.is_empty()
            || !matches!(
                matched.disposition,
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMemberTargetDisposition::Unique
                    | brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMemberTargetDisposition::Conflict
            )
        {
            return None;
        }
        let [first, rest @ ..] = matched.records.as_slice() else {
            unreachable!("non-empty semantic model member match has a first element");
        };
        rest.iter()
            .all(|candidate| candidate.is_static() == first.is_static())
            .then_some(first.is_static())
    }

    /// Whether the one exact external type identity is sealed.
    ///
    /// A sealed C# owner has no workspace-derived override family. This fact
    /// is consumed only by dispatch coverage; it does not turn an unresolved
    /// member into a declaration or bypass the member summary lookup.
    pub(crate) fn type_is_sealed(&self, owner: &str) -> Option<bool> {
        let owner = metadata_type_identity(owner);
        let artifact_types = self
            .artifacts
            .types_named(&owner)
            .iter()
            .filter(|ty| ty.externally_visible())
            .map(CSharpExternalType::is_sealed)
            .collect::<Vec<_>>();
        if !artifact_types.is_empty() {
            let [first, rest @ ..] = artifact_types.as_slice() else {
                unreachable!("non-empty artifact type list has a first element");
            };
            return rest
                .iter()
                .all(|candidate| candidate == first)
                .then_some(*first);
        }

        let overlay = self.packs.as_ref()?;
        let named = overlay.symbols_named_for(&owner, Language::CSharp.config_label());
        if matches!(named.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return None;
        }
        let declarations = named
            .records
            .into_iter()
            .filter(|symbol| {
                symbol.language == Language::CSharp.config_label()
                    && csharp_pack_type_kind(symbol.kind)
                    && (symbol.qualified_name == owner
                        || symbol.aliases.iter().any(|alias| alias == &owner))
            })
            .collect::<Vec<_>>();
        let [declared] = declarations.as_slice() else {
            return None;
        };
        (declared.provenance.completeness
            == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness::Complete
            && !declared.provenance.ambiguous)
            .then_some(declared.declaration_is_sealed())
    }

    /// The named type a value of the external member `owner.member` holds:
    /// the declared type of a field or property when `arity` is `None`, or
    /// the return type of the method of that arity otherwise (#8299).
    ///
    /// This is what lets a receiver chain (`Options.Standard.WithSecurity(..)`,
    /// `mvc.Formatters.Add(..)`) cross a member that only an external surface
    /// declares. Every matching declaration must name the same type; a type
    /// parameter, an array, a disagreement, or an open pack read answers
    /// nothing, so the receiver stays as unknown as it was.
    pub(crate) fn member_value_type(
        &self,
        owner: &str,
        member: &str,
        arity: Option<usize>,
    ) -> Option<String> {
        let owner = metadata_type_identity(owner);
        let artifact_types = self
            .artifacts
            .members_named(&owner, member)
            .into_iter()
            .filter(|candidate| match arity {
                None => matches!(
                    candidate.kind,
                    CSharpExternalMemberKind::Field | CSharpExternalMemberKind::Property
                ),
                Some(arity) => {
                    candidate.kind == CSharpExternalMemberKind::Method
                        && candidate.parameter_types.len() == arity
                }
            })
            .map(|candidate| match candidate.return_type_ref.as_ref() {
                Some(DecodedType::Named { name, .. }) => Some(name.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if !artifact_types.is_empty() {
            return unique_value_type(artifact_types);
        }

        let overlay = self.packs.as_ref()?;
        let named = overlay.symbols_named_for(&owner, Language::CSharp.config_label());
        if matches!(named.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return None;
        }
        let declarations = named
            .records
            .into_iter()
            .filter(|symbol| {
                symbol.language == Language::CSharp.config_label()
                    && csharp_pack_type_kind(symbol.kind)
                    && (symbol.qualified_name == owner
                        || symbol.aliases.iter().any(|alias| alias == &owner))
            })
            .collect::<Vec<_>>();
        let [declared] = declarations.as_slice() else {
            return None;
        };
        let matched = overlay.member_target_on_owner(&declared.id, member);
        if !matches!(
            matched.disposition,
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMemberTargetDisposition::Unique
                | brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMemberTargetDisposition::Conflict
        ) {
            return None;
        }
        use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind as Kind;
        let pack_types = matched
            .records
            .iter()
            .filter(|candidate| match arity {
                None => matches!(
                    candidate.kind,
                    Kind::Field | Kind::Property | Kind::Constant
                ),
                Some(arity) => {
                    candidate.kind == Kind::Method
                        && candidate
                            .structured_signature
                            .as_ref()
                            .is_some_and(|signature| signature.parameters.len() == arity)
                }
            })
            .map(|candidate| {
                match candidate
                    .structured_signature
                    .as_ref()
                    .and_then(|signature| signature.returns.as_ref())
                    .or(candidate.value_type.as_ref())
                {
                    Some(TypeRef::Named { name, .. }) => Some(name.clone()),
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        unique_value_type(pack_types)
    }

    /// Whether an indexed assembly declares the owner type and an externally
    /// visible member of that name on it.
    fn artifact_declares_member(&self, owner: &str, member: &str) -> bool {
        !self.artifacts.types_named(owner).is_empty()
            && !self.artifacts.members_named(owner, member).is_empty()
    }

    fn artifact_constructor(&self, owner: &str, parameter_count: u32) -> ConstructorLookup {
        let Some(parameter_count) = usize::try_from(parameter_count).ok() else {
            return ConstructorLookup::Absent;
        };
        let mut matches = self
            .artifacts
            .types_named(owner)
            .iter()
            .filter(|ty| ty.externally_visible())
            .flat_map(|ty| ty.members.iter())
            .filter(|member| {
                member.externally_visible()
                    && member.kind == CSharpExternalMemberKind::Constructor
                    && !member.is_static
                    && member.parameter_types.len() == parameter_count
            })
            .map(|member| {
                if member.name == ".ctor" {
                    owner.rsplit('.').next().unwrap_or(owner).to_owned()
                } else {
                    member.name.clone()
                }
            })
            .collect::<Vec<_>>();
        matches.sort();
        matches.dedup();
        match matches.as_slice() {
            [] => ConstructorLookup::Absent,
            [member] => ConstructorLookup::Unique(member.clone()),
            _ => ConstructorLookup::Ambiguous,
        }
    }

    fn pack_constructor(&self, owner: &str, parameter_count: u32) -> Option<(String, String)> {
        let overlay = self.packs.as_ref()?;
        let parameter_count = usize::try_from(parameter_count).ok()?;
        let named = overlay.symbols_named_for(owner, Language::CSharp.config_label());
        if matches!(named.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return None;
        }
        let mut declarations = named.records.into_iter().filter(|symbol| {
            symbol.language == Language::CSharp.config_label()
                && csharp_pack_type_kind(symbol.kind)
                && (symbol.qualified_name == owner
                    || symbol.aliases.iter().any(|alias| alias == owner))
        });
        let declared = declarations.next()?;
        if declarations.next().is_some() {
            return None;
        }
        let members = overlay.constructors_for(&declared.id, Language::CSharp.config_label());
        if matches!(
            members.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            return None;
        }
        let matching = members
            .records
            .into_iter()
            .filter(|symbol| {
                symbol.language == Language::CSharp.config_label()
                    && symbol.kind == SemanticModelSymbolKind::Constructor
                    && symbol.externally_visible()
                    && !symbol.has_receiver()
                    && symbol.structured_signature().is_some_and(|signature| {
                        signature.parameters.len() == parameter_count
                            && signature
                                .parameters
                                .iter()
                                .all(|parameter| !parameter.variadic)
                    })
            })
            .collect::<Vec<_>>();
        let mut member_names = matching
            .iter()
            .map(|symbol| symbol.name.as_str())
            .collect::<Vec<_>>();
        member_names.sort_unstable();
        member_names.dedup();
        let [member] = member_names.as_slice() else {
            return None;
        };
        let key = SemanticModelCallableKey::new(
            Language::CSharp.config_label(),
            owner,
            member,
            false,
            u32::try_from(parameter_count).expect("constructor arity came from a u32"),
        );
        overlay.callable_family_id_for_target(key)?;
        Some((owner.to_owned(), (*member).to_owned()))
    }

    /// Whether the activated packs declare `member` on the one C# type they
    /// publish under `owner`.
    ///
    /// `symbols_named` also posts every symbol under its simple name, so only
    /// the qualified postings count: the caller has already walked its own
    /// using tiers to produce a qualified spelling, and a dependency type that
    /// happens to share a short name must not answer for it. Two activated
    /// packs claiming one qualified name is ambiguity rather than a
    /// declaration, so neither answers. The member is then decided by
    /// `member_present_on_owner`, which walks the owner's whole published
    /// surface and refuses a partial or competing record.
    fn pack_declares_member(&self, owner: &str, member: &str) -> bool {
        let Some(overlay) = self.packs.as_ref() else {
            return false;
        };
        let named = overlay.symbols_named_for(owner, Language::CSharp.config_label());
        if matches!(named.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return false;
        }
        let mut declarations = named.records.into_iter().filter(|symbol| {
            symbol.language == Language::CSharp.config_label()
                && csharp_pack_type_kind(symbol.kind)
                && (symbol.qualified_name == owner
                    || symbol.aliases.iter().any(|alias| alias == owner))
        });
        let Some(declared) = declarations.next() else {
            return false;
        };
        if declarations.next().is_some() {
            return false;
        }
        overlay.member_present_on_owner(&declared.id, member)
    }
}

impl CSharpExternalDeclarations<'_> {
    /// Whether this surface proves that no type in `receiver`'s hierarchy
    /// declares a member named `member`. C# considers extension methods only
    /// then, since an instance member of that name takes precedence. A type
    /// or base that the surface does not declare completely proves nothing.
    pub(crate) fn hierarchy_lacks_member(&self, receiver: &str, member: &str) -> bool {
        let mut pending = vec![receiver.to_owned()];
        let mut seen = HashSet::default();
        while let Some(name) = pending.pop() {
            if !seen.insert(name.clone()) {
                continue;
            }
            let CSharpExternalTypeLookup::Unique(declared) =
                self.resolve_type_in_file(&name, "", &[], &HashMap::default())
            else {
                return false;
            };
            if !declared.hierarchy_complete || self.declaring_owner(&declared.fqn, member).is_some()
            {
                return false;
            }
            pending.extend(declared.base_types);
        }
        true
    }

    /// The static extension methods named `member` that the active packs
    /// declare (#8297). Assembly declarations carry no extension receiver,
    /// so only packs answer. A same-named extension whose owner, receiver or
    /// signature the packs leave undecided may be the applicable one, so it
    /// leaves the lookup open rather than disappearing.
    pub(crate) fn pack_extension_methods(
        &self,
        member: &str,
    ) -> brokk_bifrost_csharp::graph::resolver::CSharpModelExtensionMethods {
        use brokk_bifrost_csharp::graph::resolver::{
            CSharpExtensionReceiver, CSharpModelExtensionMethod, CSharpModelExtensionMethods,
        };
        const UNDECIDED: &str =
            "csharp model extension method has an undecided owner, receiver or signature";
        let mut result = CSharpModelExtensionMethods::default();
        let Some(overlay) = self.packs.as_ref() else {
            return result;
        };
        let language = Language::CSharp.config_label();
        let named = overlay.symbols_named_for(member, language);
        if let SemanticModelOverlayDisposition::Open(open) = named.disposition {
            result.open = Some(open.reason);
            return result;
        }
        // The id of a declaration the packs name exactly once.
        let unique_type_name = |id: &str| {
            let declared = overlay.symbols_with_id_for(id, language);
            if matches!(
                declared.disposition,
                SemanticModelOverlayDisposition::Open(_)
            ) {
                return None;
            }
            match declared.records.as_slice() {
                [declared]
                    if declared.owner_id.is_none() && csharp_pack_type_kind(declared.kind) =>
                {
                    Some(declared.qualified_name.clone())
                }
                _ => None,
            }
        };
        for symbol in named.records {
            let Some(receiver) = symbol.extension_receiver.as_ref() else {
                continue;
            };
            if symbol.name != member
                || symbol.language != language
                || symbol.kind
                    != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Method
                || !symbol.is_static
                || !symbol.externally_visible()
            {
                continue;
            }
            let receiver = match receiver {
                TypeRef::Named { name, .. } => Some(CSharpExtensionReceiver::Exact(name.clone())),
                TypeRef::Declared { id, .. } => {
                    unique_type_name(id).map(CSharpExtensionReceiver::Exact)
                }
                TypeRef::TypeParameter { .. }
                    if symbol.extension_receiver_constraints.is_empty() =>
                {
                    Some(CSharpExtensionReceiver::Any)
                }
                _ => None,
            };
            let owner_fqn = symbol.owner_id.as_deref().and_then(unique_type_name);
            let (Some(receiver), Some(owner_fqn), Some(signature)) =
                (receiver, owner_fqn, symbol.structured_signature())
            else {
                result.open.get_or_insert(UNDECIDED);
                continue;
            };
            // A partial pack still declares this member; partiality bounds
            // what its absence proves, not whether it exists.
            if symbol.provenance.ambiguous || signature.parameters.is_empty() {
                result.open.get_or_insert(UNDECIDED);
                continue;
            }
            let variadic = signature
                .parameters
                .last()
                .is_some_and(|parameter| parameter.variadic);
            result.methods.push(CSharpModelExtensionMethod {
                owner_fqn,
                receiver,
                required_parameters: signature
                    .parameters
                    .iter()
                    .filter(|parameter| !parameter.optional && !parameter.variadic)
                    .count(),
                max_parameters: (!variadic).then_some(signature.parameters.len()),
                generic_arity: signature.type_parameters.len(),
            });
        }
        result
    }
}

/// The one named type every candidate declaration agrees on. An empty list,
/// an unnamed candidate or a disagreement answers nothing.
fn unique_value_type(mut candidates: Vec<Option<String>>) -> Option<String> {
    candidates.sort();
    candidates.dedup();
    match candidates.as_slice() {
        [Some(name)] => Some(name.clone()),
        _ => None,
    }
}

/// Whether a pack symbol kind is a C# type a member can be declared on.
///
/// A member kind is deliberately excluded: nothing may resolve an owner
/// spelling to a method or a field, which is what keeps `Owner.member` from
/// naming a member of a member.
const fn csharp_pack_type_kind(
    kind: brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind,
) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind as Kind;
    matches!(
        kind,
        Kind::Class | Kind::Interface | Kind::Struct | Kind::Enum | Kind::Record | Kind::Delegate
    )
}

fn project_pack_types(path: &Path, pack: &AuthoredSemanticModelPack) -> Vec<CSharpExternalType> {
    let mut result = Vec::new();
    let mut type_indexes = HashMap::default();
    for shard in &pack.shards {
        let AuthoredPayload::DeclarationFacts { types, .. } = &shard.payload else {
            continue;
        };
        for fact in types {
            let (namespace, short_name) = fact
                .name
                .rsplit_once('.')
                .map_or(("", fact.name.as_str()), |(namespace, name)| {
                    (namespace, name)
                });
            let base = fact
                .hierarchy
                .iter()
                .find(|relation| relation.hierarchy_kind == HierarchyKind::Extends)
                .and_then(|relation| {
                    decoded_type_from_semantic(&relation.target, &fact.type_parameters, &[])
                });
            let interface_refs = fact
                .hierarchy
                .iter()
                .filter(|relation| relation.hierarchy_kind == HierarchyKind::Implements)
                .filter_map(|relation| {
                    decoded_type_from_semantic(&relation.target, &fact.type_parameters, &[])
                })
                .collect::<Vec<_>>();
            let source = CSharpExternalDeclarationSource::Assembly {
                path: path.to_path_buf(),
                metadata_token: locator_metadata_token(&fact.locator),
            };
            type_indexes.insert(fact.id.clone(), result.len());
            result.push(CSharpExternalType {
                fqn: fact.name.clone(),
                namespace: namespace.to_owned(),
                short_name: short_name.to_owned(),
                kind: external_type_kind(fact.type_kind),
                visibility: external_visibility(fact.visibility),
                is_abstract: fact.is_abstract,
                is_sealed: fact.is_sealed,
                generic_arity: fact.type_parameters.len(),
                type_parameters: fact.type_parameters.clone(),
                base,
                interfaces: interface_refs
                    .iter()
                    .map(DecodedType::legacy_name)
                    .collect(),
                interface_refs,
                supertypes_complete: false,
                nested_owner: None,
                omitted_members: Vec::new(),
                source,
                members: Vec::new(),
                is_effectively_visible: true,
            });
        }
    }
    for shard in &pack.shards {
        let AuthoredPayload::DeclarationFacts { members, .. } = &shard.payload else {
            continue;
        };
        for fact in members {
            let Some(owner_index) = type_indexes.get(&fact.owner).copied() else {
                continue;
            };
            let owner = &result[owner_index];
            let signature = fact.signature.as_ref();
            let member_parameters = signature
                .map(|signature| signature.type_parameters.as_slice())
                .unwrap_or_default();
            let parameter_type_refs = signature
                .into_iter()
                .flat_map(|signature| &signature.parameters)
                .filter_map(|parameter| {
                    decoded_type_from_semantic(
                        &parameter.r#type,
                        &owner.type_parameters,
                        member_parameters,
                    )
                })
                .collect::<Vec<_>>();
            let return_type_ref = signature.and_then(|signature| {
                signature.returns.as_ref().and_then(|returns| {
                    decoded_type_from_semantic(returns, &owner.type_parameters, member_parameters)
                })
            });
            let member = CSharpExternalMember {
                name: fact.name.clone(),
                kind: external_member_kind(fact.member_kind),
                owner_fqn: owner.fqn.clone(),
                visibility: external_visibility(fact.visibility),
                is_static: fact.is_static,
                is_abstract: fact.is_abstract,
                is_virtual: fact.is_virtual,
                implements_slot: false,
                generic_arity: member_parameters.len(),
                type_parameters: member_parameters.to_vec(),
                return_type: return_type_ref.as_ref().map(DecodedType::legacy_name),
                parameter_types: parameter_type_refs
                    .iter()
                    .map(DecodedType::legacy_name)
                    .collect(),
                return_type_ref,
                parameter_type_refs,
                source: CSharpExternalDeclarationSource::Assembly {
                    path: path.to_path_buf(),
                    metadata_token: locator_metadata_token(&fact.locator),
                },
            };
            result[owner_index].members.push(member);
        }
    }
    result
}

fn locator_metadata_token(locator: &Locator) -> u32 {
    let Locator::Artifact { symbol, .. } = locator else {
        return 0;
    };
    u32::from_str_radix(symbol.strip_prefix("0x").unwrap_or(symbol), 16).unwrap_or(0)
}

fn decoded_type_from_semantic(
    value: &TypeRef,
    owner_parameters: &[String],
    member_parameters: &[String],
) -> Option<DecodedType> {
    match value {
        TypeRef::Named {
            name, arguments, ..
        } => Some(DecodedType::Named {
            name: name.clone(),
            arguments: arguments
                .iter()
                .map(|argument| {
                    decoded_type_from_semantic(argument, owner_parameters, member_parameters)
                })
                .collect::<Option<Vec<_>>>()?,
        }),
        TypeRef::TypeParameter { name } => member_parameters
            .iter()
            .position(|parameter| parameter == name)
            .map(|index| DecodedType::TypeParameter {
                method: true,
                index,
            })
            .or_else(|| {
                owner_parameters
                    .iter()
                    .position(|parameter| parameter == name)
                    .map(|index| DecodedType::TypeParameter {
                        method: false,
                        index,
                    })
            }),
        TypeRef::Array { element } => Some(DecodedType::Array {
            element: Box::new(decoded_type_from_semantic(
                element,
                owner_parameters,
                member_parameters,
            )?),
            rank: 1,
        }),
        TypeRef::ByRef { element, .. } => Some(DecodedType::ByRef(Box::new(
            decoded_type_from_semantic(element, owner_parameters, member_parameters)?,
        ))),
        TypeRef::Pointer { element } => Some(DecodedType::Pointer(Box::new(
            if matches!(element.as_ref(), TypeRef::Named { name, arguments, .. } if name == "System.Void" && arguments.is_empty())
            {
                DecodedType::Void
            } else {
                decoded_type_from_semantic(element, owner_parameters, member_parameters)?
            },
        ))),
        TypeRef::Projection { .. }
        | TypeRef::Unknown
        | TypeRef::Declared { .. }
        | TypeRef::Slice { .. }
        | TypeRef::FixedArray { .. }
        | TypeRef::Map { .. }
        | TypeRef::Channel { .. }
        | TypeRef::Wildcard { .. }
        | TypeRef::Tuple { .. }
        | TypeRef::Function { .. } => None,
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CSharpAssemblyPackProducer;

struct CSharpPackCompletenessEvidence<'a> {
    diagnostics: &'a [ProducerDiagnostic],
    suppressed: usize,
    member_omitted: bool,
    base_edge_omitted: bool,
    record_limit_reported: bool,
    export_omitted: bool,
}

impl CSharpPackCompletenessEvidence<'_> {
    fn classify(&self) -> Completeness {
        let fenced_diagnostics_only = self.diagnostics.iter().all(|diagnostic| {
            matches!(
                diagnostic.code.as_str(),
                "csharp.signature.omitted"
                    | "csharp.member.unsupported_parameter_type"
                    | "csharp.member.unsupported_return_type"
            )
        });
        if self.diagnostics.is_empty()
            && self.suppressed == 0
            && !self.member_omitted
            && !self.base_edge_omitted
        {
            Completeness::Complete
        } else if !self.record_limit_reported
            && !self.export_omitted
            && !self.base_edge_omitted
            && self.suppressed == 0
            && fenced_diagnostics_only
            && self.member_omitted
        {
            Completeness::Fenced
        } else {
            Completeness::Partial
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CSharpDependencyPackAdapter;

/// The assemblies an index build decodes, from one discovery outcome.
pub(super) fn discovered_artifacts(
    discovery: &DependencyDiscoveryOutcome,
) -> Vec<(PathBuf, Option<String>)> {
    let mut artifacts: Vec<_> = discovery
        .dependencies
        .iter()
        .flat_map(|dependency| dependency.artifacts.iter())
        .map(|artifact| (artifact.path().to_owned(), artifact.module.clone()))
        .collect();
    artifacts.sort();
    artifacts.dedup();
    artifacts
}

pub fn resolve_csharp_semantic_pack_dependencies(
    config: &CSharpAnalyzerConfig,
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
) -> DependencyDiscoveryOutcome {
    use brokk_bifrost_analysis::analyzer::dependency_support::{
        host_external_root, refuse_external_discovery_reads, report_external_discovery_read,
        resolve_host_external_path,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        ExternalDiscoveryRead, UnverifiableDiscoveryRead,
    };
    // The asset census walks the workspace and package resolution walks NuGet roots.
    report_external_discovery_read(ExternalDiscoveryRead::Unverifiable(
        UnverifiableDiscoveryRead::ExternalCacheWalk,
    ));
    refuse_external_discovery_reads();
    for name in [
        "NUGET_PACKAGES",
        "HOME",
        "DOTNET_ROOT",
        "ProgramFiles",
        "ProgramFiles(x86)",
    ] {
        report_external_discovery_read(ExternalDiscoveryRead::Environment {
            name: name.into(),
            value: std::env::var_os(name),
            working_directory: None,
        });
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return csharp_cancelled_discovery();
    }
    let host_root = host_external_root(project);
    let mut assemblies: Vec<_> = config
        .assembly_paths
        .iter()
        .filter_map(|path| {
            Some(ResolvedCSharpAssembly {
                path: resolve_host_external_path(project, path)?,
                package_name: None,
                package_version: None,
                target: None,
                configuration: None,
                role: DotNetAssetRole::Explicit,
                project_reference: false,
                assembly_name: None,
                framework_reference: None,
            })
        })
        .collect();
    let (assets_files, traversal) = host_root.map(project_assets_files).unwrap_or_default();
    let sdk_roots = targeting_packs::approved_sdk_roots(host_root);
    let metadata_inputs_considered = config
        .assembly_paths
        .len()
        .saturating_add(assets_files.len());
    let mut diagnostic_messages: Vec<_> = host_root
        .and_then(|root| traversal.diagnostic(root))
        .into_iter()
        .collect();
    if host_root.is_none() {
        diagnostic_messages.push(
            "Workspace .NET dependency inputs are unavailable without a host root".to_owned(),
        );
    }
    for assets in assets_files {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return csharp_cancelled_discovery();
        }
        let workspace_override = project.host_external_context().and(host_root);
        let resolution = assemblies_from_assets(&assets, &sdk_roots, workspace_override);
        assemblies.extend(resolution.assemblies);
        diagnostic_messages.extend(resolution.diagnostics);
    }
    assemblies.sort_by(|left, right| {
        (
            &left.path,
            &left.package_name,
            &left.package_version,
            &left.target,
            &left.configuration,
            left.role,
        )
            .cmp(&(
                &right.path,
                &right.package_name,
                &right.package_version,
                &right.target,
                &right.configuration,
                right.role,
            ))
    });
    assemblies.dedup();
    let mut dependencies: Vec<_> = assemblies
        .into_iter()
        .map(resolved_csharp_dependency)
        .collect();
    let mut suppressed_diagnostics = SuppressedDiagnostics::default();
    if dependencies.len() > limits.max_dependencies {
        // Dropped dependencies are not diagnostics; the breach itself is
        // reported as an error diagnostic below.
        suppressed_diagnostics.warnings = dependencies.len() - limits.max_dependencies;
        dependencies.truncate(limits.max_dependencies);
        diagnostic_messages.push(format!(
            ".NET dependency discovery exceeded the configured limit {}",
            limits.max_dependencies
        ));
    }
    let mut diagnostics: Vec<_> = diagnostic_messages
        .into_iter()
        .map(|message| {
            DependencyPackDiagnostic::new(DependencyPackDiagnosticFields {
                severity: DependencyPackDiagnosticSeverity::Error,
                code: "csharp.dependency_unresolved".to_owned(),
                dependency_id: None,
                location: None,
                message,
            })
        })
        .collect();
    if diagnostics.len() > limits.max_diagnostics {
        // Every discovery diagnostic here is error severity.
        suppressed_diagnostics.errors = suppressed_diagnostics
            .errors
            .saturating_add(diagnostics.len() - limits.max_diagnostics);
        diagnostics.truncate(limits.max_diagnostics);
    }
    DependencyDiscoveryOutcome {
        incomplete_reason: None,
        profile: DependencyDiscoveryProfile {
            metadata_inputs_considered,
            dependencies_resolved: dependencies.len(),
            informational_evidence: Vec::new(),
        },
        dependencies,
        complete: diagnostics.is_empty() && suppressed_diagnostics.total() == 0,
        diagnostics,
        suppressed_diagnostics,
        cancelled: false,
    }
}

fn csharp_cancelled_discovery() -> DependencyDiscoveryOutcome {
    DependencyDiscoveryOutcome::cancelled_with_message(".NET dependency discovery was cancelled")
}

impl DependencyPackAdapter for CSharpDependencyPackAdapter {
    fn adapter_name(&self) -> &str {
        "bifrost-csharp-dependency"
    }

    fn adapter_version(&self) -> &str {
        csharp_pack_producer_version()
    }

    fn producer(&self) -> Producer {
        (Producer {
            name: "bifrost-csharp-assembly".to_owned(),
            version: csharp_pack_producer_version().to_owned(),
        })
        .with_dependency_revision()
    }

    fn production_schema_version(&self) -> u32 {
        brokk_bifrost_semantic_model::analyzer::semantic_model::FENCED_COMPLETENESS_MIN_SCHEMA_VERSION
    }

    fn produce(
        &self,
        dependency: &ResolvedDependency,
        artifacts: &[ExactDependencyArtifact],
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> DependencyPackProduction {
        let Some(artifact) = artifacts.first().filter(|_| artifacts.len() == 1) else {
            return DependencyPackProduction {
                loss_report: Default::default(),
                pack: None,
                diagnostics: vec![ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.count".to_owned(),
                    location: None,
                    declaration: None,
                    message: ".NET dependency production requires exactly one assembly".to_owned(),
                }],
                suppressed_diagnostics: SuppressedDiagnostics::default(),
            };
        };
        if let Some(diagnostic) = artifact
            .module()
            .and_then(|declared| assembly_identity_mismatch(artifact.exact(), declared))
        {
            return DependencyPackProduction {
                loss_report: Default::default(),
                pack: None,
                diagnostics: vec![diagnostic],
                suppressed_diagnostics: SuppressedDiagnostics::default(),
            };
        }
        let mut request = csharp_dependency_production_request(dependency);
        request.path = artifact.path().to_owned();
        let mut production = CSharpAssemblyPackProducer.produce_loaded_artifact(
            &request,
            limits,
            cancellation,
            artifact.exact(),
        );
        debug_assert_eq!(
            production.artifact_sha256.as_deref(),
            Some(artifact.sha256())
        );
        if let Some(pack) = production.pack.as_mut() {
            normalize_artifact_locator_paths(
                pack,
                &format!("sha256-{}.artifact", artifact.sha256()),
            );
        }
        if let Some(pack) = production.pack.as_mut() {
            pack.producer = self.producer();
        }
        DependencyPackProduction {
            loss_report: Default::default(),
            pack: production.pack,
            diagnostics: production.diagnostics,
            suppressed_diagnostics: production.suppressed_diagnostics,
        }
    }
}

brokk_bifrost_semantic_model::implement_external_artifact_pack_producer!(
    CSharpAssemblyPackProducer,
    produce
);

impl CSharpAssemblyPackProducer {
    fn produce(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::DotNetAssembly {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.kind".to_owned(),
                    location: None,
                    declaration: None,
                    message: "C# producer requires a .NET assembly artifact".to_owned(),
                },
                limits,
            );
        }
        let read_limits = ArtifactProducerLimits {
            max_artifact_bytes: limits.max_artifact_bytes.min(MAX_ASSEMBLY_BYTES),
            ..*limits
        };
        let artifact = match read_exact_artifact_while(&request.path, &read_limits, || {
            cancellation.is_some_and(CancellationToken::is_cancelled)
        }) {
            Ok(artifact) => artifact,
            Err(diagnostic) => return ArtifactProduction::failed(diagnostic, limits),
        };
        self.produce_loaded_artifact(request, limits, cancellation, &artifact)
    }

    pub fn produce_loaded_artifact(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
    ) -> ArtifactProduction {
        if artifact.bytes().len() as u64 > limits.max_artifact_bytes.min(MAX_ASSEMBLY_BYTES) {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.size".to_owned(),
                    location: Some(artifact.path().to_string_lossy().into_owned()),
                    declaration: None,
                    message: "exact assembly exceeds the configured byte limit".to_owned(),
                },
                limits,
            );
        }
        let decoded = parse_assembly_bounded(
            artifact.path(),
            artifact.bytes(),
            limits.max_signature_depth.min(MAX_SIGNATURE_DEPTH),
            cancellation,
        )
        .and_then(|(types, omitted)| {
            parse_assembly_exports(artifact.bytes(), cancellation)
                .map(|exports| (types, omitted, exports))
        });
        let (external_types, omitted_signatures, mut exports) = match decoded {
            Ok(decoded) => decoded,
            Err(failure) => {
                return ArtifactProduction::failed(failure.diagnostic(), limits);
            }
        };
        let Some(locator_path) = artifact
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
        else {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.path_encoding".to_owned(),
                    location: None,
                    declaration: None,
                    message: "artifact filename is not valid UTF-8".to_owned(),
                },
                limits,
            );
        };

        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        if omitted_signatures > 0 {
            diagnostics.warning(
                "csharp.signature.omitted",
                None,
                format!(
                    "omitted {omitted_signatures} members whose signatures were malformed, unsupported, or exceeded the configured depth"
                ),
            );
        }
        if exports.omitted > 0 {
            diagnostics.warning("csharp.metadata.export_omitted",None,
                format!("omitted {} exported types with unreadable metadata or no assembly forward root",exports.omitted));
        }
        exports.forwards.sort_by(|left, right| {
            left.name
                .len()
                .cmp(&right.name.len())
                .then_with(|| left.name.cmp(&right.name))
        });
        if exports.forwards.len() > limits.max_records {
            exports.forwards.truncate(limits.max_records);
            // A truncated nested export must not retain a link to an omitted outer.
            let admitted: HashSet<_> = exports
                .forwards
                .iter()
                .map(|forward| forward.name.clone())
                .collect();
            exports.forwards.retain(|forward| {
                forward
                    .outer
                    .as_ref()
                    .is_none_or(|outer| admitted.contains(outer))
            });
            diagnostics.warning(
                "limit.records",
                None,
                "assembly forwards exceed the configured record limit",
            );
        }
        let mut type_ids = HashMap::default();
        for ty in external_types.iter().filter(|ty| ty.externally_visible()) {
            type_ids.insert(
                ty.fqn.clone(),
                type_declaration_id(TypeIdentity {
                    ecosystem: "cli",
                    name: &ty.fqn,
                }),
            );
        }

        let mut nested_types_by_owner = HashMap::<&str, Vec<&CSharpExternalType>>::default();
        for nested in external_types.iter().filter(|ty| ty.externally_visible()) {
            if let Some(owner) = nested.nested_owner.as_deref() {
                nested_types_by_owner.entry(owner).or_default().push(nested);
            }
        }
        let mut types = Vec::new();
        let mut members = Vec::new();
        let mut record_limit_reported = false;
        let mut member_omitted = external_types
            .iter()
            .any(|ty| ty.externally_visible() && !ty.omitted_members.is_empty());
        let mut base_edge_omitted = false;
        for ty in external_types.iter().filter(|ty| ty.externally_visible()) {
            if types
                .len()
                .saturating_add(members.len())
                .saturating_add(exports.forwards.len())
                >= limits.max_records
            {
                if !record_limit_reported {
                    diagnostics.warning(
                        "limit.records",
                        None,
                        format!(
                            "producer stopped after {} declaration records",
                            limits.max_records
                        ),
                    );
                    record_limit_reported = true;
                }
                break;
            }
            let type_id = type_ids
                .get(&ty.fqn)
                .expect("visible types receive stable ids")
                .clone();
            let mut omitted_members = ty.omitted_members.clone();
            let mut hierarchy = Vec::new();
            let mut supertypes = Vec::new();
            let mut supertypes_complete = ty.supertypes_complete;
            if let Some(base) = &ty.base {
                match base.type_ref(&ty.type_parameters, &[]) {
                    Ok(target) => supertypes.push(HierarchyFact {
                        hierarchy_kind: HierarchyKind::Extends,
                        target,
                        declaration_ordinal: None,
                    }),
                    Err(_) => supertypes_complete = false,
                }
                let base_name = base.legacy_name();
                if !matches!(
                    base_name.as_str(),
                    "System.Object"
                        | "System.ValueType"
                        | "System.Enum"
                        | "System.MulticastDelegate"
                ) {
                    match base.type_ref(&ty.type_parameters, &[]) {
                        Ok(target) => hierarchy.push(HierarchyFact {
                            hierarchy_kind: HierarchyKind::Extends,
                            target,
                            declaration_ordinal: None,
                        }),
                        Err(message) => diagnostics.warning(
                            "csharp.type.unsupported_base",
                            Some(metadata_location(ty.source())),
                            message,
                        ),
                    }
                }
            }
            for interface in &ty.interface_refs {
                match interface.type_ref(&ty.type_parameters, &[]) {
                    Ok(target) => {
                        let fact = HierarchyFact {
                            hierarchy_kind: HierarchyKind::Implements,
                            target,
                            declaration_ordinal: None,
                        };
                        supertypes.push(fact.clone());
                        hierarchy.push(fact);
                    }
                    Err(message) => {
                        supertypes_complete = false;
                        diagnostics.warning(
                            "csharp.type.unsupported_interface",
                            Some(metadata_location(ty.source())),
                            message,
                        );
                    }
                }
            }
            base_edge_omitted |= !supertypes_complete;
            types.push(TypeFact {
                type_parameter_kinds: Vec::new(),
                alias_target: None,
                tuple_fields: None,
                implemented_traits_complete: false,
                generic_trait_impls_complete: false,
                jvm_hierarchy_only: None,
                jvm_inventory: Some(
                    brokk_bifrost_analysis::analyzer::semantic_model::JvmOwnerInventory {
                        enclosing_type_parameters: Vec::new(),
                        supertypes,
                        supertypes_complete,
                        nested_types: nested_types_by_owner
                            .get(ty.fqn.as_str())
                            .into_iter()
                            .flatten()
                            .map(|nested| {
                                brokk_bifrost_analysis::analyzer::semantic_model::JvmNestedType {
                                    name: nested.short_name.clone(),
                                    owner_fqn: nested.fqn.clone(),
                                    visibility: semantic_visibility(nested.visibility),
                                    // The JVM sense: no enclosing instance is
                                    // needed, which holds for every C# nested type.
                                    is_static: true,
                                }
                            })
                            .collect(),
                        types_complete: true,
                        callables_complete: false,
                        values_complete: false,
                        additional_members: Vec::new(),
                    },
                ),
                type_parameter_defaults: Vec::new(),
                implemented_traits: Vec::new(),
                generic_trait_impls: Vec::new(),
                runtime_bases: None,
                ambient_use: None,
                id: type_id.clone(),
                name: ty.fqn.clone(),
                type_kind: semantic_type_kind(ty.kind),
                visibility: semantic_visibility(ty.visibility),
                is_abstract: ty.is_abstract,
                is_final: None,
                is_sealed: ty.is_sealed,
                callable_surface_complete: false,
                has_explicit_type_terms: false,
                type_parameters: ty.type_parameters.clone(),
                type_parameter_constraints: Vec::new(),
                enclosing_type_parameters: Vec::new(),
                declaration_type_parameter_bounds: None,
                underlying_type: None,
                value_semantics: None,
                embedded_types: Vec::new(),
                hierarchy,
                aliases: Vec::new(),
                extension_surfaces: Vec::new(),
                rust_stability: None,
                guard: None,
                locator: Locator::Artifact {
                    path: locator_path.clone(),
                    symbol: metadata_location(ty.source()),
                },
            });

            for member in ty
                .members
                .iter()
                .filter(|member| member.externally_visible())
            {
                if types
                    .len()
                    .saturating_add(members.len())
                    .saturating_add(exports.forwards.len())
                    >= limits.max_records
                {
                    if !record_limit_reported {
                        diagnostics.warning(
                            "limit.records",
                            None,
                            format!(
                                "producer stopped after {} declaration records",
                                limits.max_records
                            ),
                        );
                        record_limit_reported = true;
                    }
                    break;
                }
                let parameter_types = match member
                    .parameter_type_refs
                    .iter()
                    .map(|value| value.type_ref(&ty.type_parameters, &member.type_parameters))
                    .collect::<Result<Vec<_>, _>>()
                {
                    Ok(types) => types,
                    Err(message) => {
                        diagnostics.warning(
                            "csharp.member.unsupported_parameter_type",
                            Some(metadata_location(member.source())),
                            message,
                        );
                        omitted_members.push((member.name.clone(), member.kind, member.visibility));
                        member_omitted = true;
                        continue;
                    }
                };
                let returns = match member.return_type_ref.as_ref() {
                    None | Some(DecodedType::Void) => None,
                    Some(value) => {
                        match value.type_ref(&ty.type_parameters, &member.type_parameters) {
                            Ok(value) => Some(value),
                            Err(message) => {
                                diagnostics.warning(
                                    "csharp.member.unsupported_return_type",
                                    Some(metadata_location(member.source())),
                                    message,
                                );
                                omitted_members.push((
                                    member.name.clone(),
                                    member.kind,
                                    member.visibility,
                                ));
                                member_omitted = true;
                                continue;
                            }
                        }
                    }
                };
                if member.generic_arity != member.type_parameters.len() {
                    diagnostics.warning(
                        "csharp.member.missing_generic_parameter_names",
                        Some(metadata_location(member.source())),
                        format!(
                            "signature declares {} generic parameters but metadata names {}",
                            member.generic_arity,
                            member.type_parameters.len()
                        ),
                    );
                }
                let member_kind = semantic_member_kind(member.kind);
                let id = member_declaration_id(MemberIdentity {
                    owner_id: &type_id,
                    kind: member_kind,
                    is_static: member.is_static,
                    parameter_arity: parameter_types.len(),
                    name: &member.name,
                    generic_arity: member.generic_arity,
                    parameter_types: &parameter_types,
                    parameter_variadics: &[],
                    extension_receiver: None,
                    method_type_parameters: &[],
                    type_parameter_bounds: &[],
                    return_type: returns.as_ref(),
                });
                members.push(MemberFact {
                    target_independent: None,
                    inherent_impl_self_arguments: None,
                    inherent_impl_bounds: None,
                    implemented_trait: None,
                    self_form: None,
                    non_overridable: None,
                    ambient_use: None,
                    value_type: None,
                    proxied_type: None,
                    id,
                    owner: type_id.clone(),
                    name: member.name.clone(),
                    member_kind,
                    visibility: semantic_visibility(member.visibility),
                    is_static: member.is_static,
                    is_abstract: member.is_abstract,
                    is_virtual: member.is_virtual,
                    implicit_operation: None,
                    explicit_operation: None,
                    callable_family_complete: false,
                    exact_return_classes: Vec::new(),
                    signature: Some(Signature {
                        bounds: None,
                        type_parameters: member.type_parameters.clone(),
                        parameters: parameter_types
                            .into_iter()
                            .map(|r#type| Parameter {
                                name: None,
                                r#type,
                                optional: false,
                                variadic: false,
                                role: None,
                                passing_mode: Default::default(),
                            })
                            .collect(),
                        returns,
                    }),
                    receiver: None,
                    extension_receiver: None,
                    extension_receiver_constraints: Vec::new(),
                    aliases: Vec::new(),
                    rust_stability: None,
                    guard: None,
                    locator: Locator::Artifact {
                        path: locator_path.clone(),
                        symbol: metadata_location(member.source()),
                    },
                });
            }
            let visible_omissions = omitted_members
                .iter()
                .filter(|(_, _, visibility)| {
                    semantic_visibility(*visibility).is_externally_visible()
                })
                .collect::<Vec<_>>();
            // A family is keyed by owner and name only, deliberately coarser than a
            // consumer's (owner, name, receiver form, declared arity): a member whose
            // signature could not be decoded has no known arity, so it can hold only
            // the coarse family open, and certifying that family proves the finer ones.
            for member in members
                .iter_mut()
                .rev()
                .take_while(|member| member.owner == type_id)
            {
                member.callable_family_complete = matches!(
                    member.member_kind,
                    MemberKind::Constructor | MemberKind::Method | MemberKind::Function
                ) && !visible_omissions
                    .iter()
                    .any(|(name, _, _)| *name == member.name);
            }
            let owner = types.last_mut().expect("emitted owner");
            owner.callable_surface_complete = visible_omissions.is_empty();
            let inventory = owner.jvm_inventory.as_mut().expect("C# owner inventory");
            inventory.callables_complete = !visible_omissions.iter().any(|(_, kind, _)| {
                matches!(
                    kind,
                    CSharpExternalMemberKind::Method | CSharpExternalMemberKind::Constructor
                )
            });
            inventory.values_complete = !visible_omissions.iter().any(|(_, kind, _)| {
                matches!(
                    kind,
                    CSharpExternalMemberKind::Field
                        | CSharpExternalMemberKind::Property
                        | CSharpExternalMemberKind::Event
                )
            });
        }
        // A cut may omit later overloads or nested types of any emitted owner.
        if record_limit_reported {
            for member in &mut members {
                member.callable_family_complete = false;
            }
            for owner in &mut types {
                owner.callable_surface_complete = false;
                let inventory = owner.jvm_inventory.as_mut().expect("C# owner inventory");
                inventory.callables_complete = false;
                inventory.values_complete = false;
                inventory.types_complete = false;
            }
        }

        if types.is_empty() && exports.forwards.is_empty() {
            diagnostics.error(
                "csharp.metadata.no_external_declarations",
                None,
                "assembly contains no externally visible declarations",
            );
            let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
            return ArtifactProduction {
                loss_report: Default::default(),
                artifact_sha256: Some(artifact.sha256().to_owned()),
                pack: None,
                completeness: Completeness::Partial,
                diagnostics,
                suppressed_diagnostics,
            };
        }

        exports
            .forwards
            .sort_by(|left, right| left.name.cmp(&right.name));
        let mut activation = request.activation.clone();
        for selector in &mut activation {
            selector.artifact_sha256 = Some(artifact.sha256().to_owned());
        }
        let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
        let completeness = CSharpPackCompletenessEvidence {
            diagnostics: &diagnostics,
            suppressed: suppressed_diagnostics.total(),
            member_omitted,
            base_edge_omitted,
            record_limit_reported,
            export_omitted: exports.omitted != 0,
        }
        .classify();
        let pack = AuthoredSemanticModelPack {
            extraction: Some(
                <brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction as brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionExt>::from_artifact(
                    request.artifact_kind,
                    artifact,
                ),
            ),
            schema_version: if completeness == Completeness::Fenced {
                brokk_bifrost_semantic_model::analyzer::semantic_model::FENCED_COMPLETENESS_MIN_SCHEMA_VERSION
            } else {
                brokk_bifrost_analysis::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION
            },
            pack_id: request.pack_id.clone(),
            version: request.pack_version.clone(),
            producer: Producer {
                name: "bifrost-csharp-assembly".to_owned(),
                version: csharp_pack_producer_version().to_owned(),
            },
            language: "csharp".to_owned(),
            ecosystem: request.ecosystem.clone(),
            compatibility: request.compatibility.clone(),
            provenance: request.provenance.clone(),
            license: request.license.clone(),
            completeness,
            safety: request.safety.clone(),
            carried_sources: Vec::new(),
            cpp_portability: None,
            python_correspondence: None,
            rust_external_reexports: Vec::new(),
            rust_external_reexports_truncated: false,
            rust_external_reexports_glob_incomplete: false,
            shards: vec![AuthoredShard {
                id: "declarations.external".to_owned(),
                activation,
                payload: AuthoredPayload::DeclarationFacts {
                    assembly_identity: Some(exports.identity),
                    type_forwards: exports.forwards,
                    types,
                    members,
                    relations: Vec::new(),
                },
                runtime_values: None,
                runtime_contracts: None,
                collection_flows: None,
                deferred_yields: None,
                conditional_type_refinements: None,
                callable_values: None,
                macro_effects: None,
            }],
        };
        ArtifactProduction {
            loss_report: Default::default(),
            artifact_sha256: Some(artifact.sha256().to_owned()),
            pack: Some(pack),
            completeness,
            diagnostics,
            suppressed_diagnostics,
        }
    }
}

fn metadata_location(source: &CSharpExternalDeclarationSource) -> String {
    match source {
        CSharpExternalDeclarationSource::Assembly { metadata_token, .. } => {
            format!("0x{metadata_token:08x}")
        }
    }
}

fn semantic_type_kind(kind: CSharpExternalTypeKind) -> TypeKind {
    match kind {
        CSharpExternalTypeKind::Class => TypeKind::Class,
        CSharpExternalTypeKind::Interface => TypeKind::Interface,
        CSharpExternalTypeKind::Struct => TypeKind::Struct,
        CSharpExternalTypeKind::Enum => TypeKind::Enum,
        CSharpExternalTypeKind::Delegate => TypeKind::Delegate,
    }
}

fn semantic_member_kind(kind: CSharpExternalMemberKind) -> MemberKind {
    match kind {
        CSharpExternalMemberKind::Constructor => MemberKind::Constructor,
        CSharpExternalMemberKind::Method => MemberKind::Method,
        CSharpExternalMemberKind::Field => MemberKind::Field,
        CSharpExternalMemberKind::Property => MemberKind::Property,
        CSharpExternalMemberKind::Event => MemberKind::Event,
    }
}

fn semantic_visibility(visibility: CSharpVisibility) -> Visibility {
    match visibility {
        CSharpVisibility::Private => Visibility::Private,
        CSharpVisibility::Internal => Visibility::Internal,
        CSharpVisibility::ProtectedAndInternal => Visibility::Internal,
        CSharpVisibility::Protected => Visibility::Protected,
        CSharpVisibility::ProtectedOrInternal => Visibility::ProtectedInternal,
        CSharpVisibility::Public => Visibility::Public,
    }
}

fn external_type_kind(kind: TypeKind) -> CSharpExternalTypeKind {
    match kind {
        TypeKind::Interface | TypeKind::Trait => CSharpExternalTypeKind::Interface,
        TypeKind::Struct | TypeKind::Union | TypeKind::Record => CSharpExternalTypeKind::Struct,
        TypeKind::Enum => CSharpExternalTypeKind::Enum,
        TypeKind::Delegate => CSharpExternalTypeKind::Delegate,
        TypeKind::Class | TypeKind::Annotation | TypeKind::Module | TypeKind::TypeAlias => {
            CSharpExternalTypeKind::Class
        }
    }
}

fn external_member_kind(kind: MemberKind) -> CSharpExternalMemberKind {
    match kind {
        MemberKind::Constructor => CSharpExternalMemberKind::Constructor,
        MemberKind::Field | MemberKind::Constant | MemberKind::Static => {
            CSharpExternalMemberKind::Field
        }
        MemberKind::Property => CSharpExternalMemberKind::Property,
        MemberKind::Event => CSharpExternalMemberKind::Event,
        MemberKind::Method | MemberKind::Function | MemberKind::Macro => {
            CSharpExternalMemberKind::Method
        }
    }
}

fn external_visibility(visibility: Visibility) -> CSharpVisibility {
    match visibility {
        Visibility::Public => CSharpVisibility::Public,
        Visibility::Protected => CSharpVisibility::Protected,
        Visibility::Internal | Visibility::Package => CSharpVisibility::Internal,
        Visibility::ProtectedInternal => CSharpVisibility::ProtectedOrInternal,
        Visibility::Private => CSharpVisibility::Private,
    }
}

fn metadata_type_identity(reference: &str) -> String {
    let reference = reference.trim().trim_end_matches("[]");
    let Some(open) = reference.find('<') else {
        return reference.to_string();
    };
    let Some(close) = reference.rfind('>') else {
        return reference[..open].trim().to_string();
    };
    if close < open {
        return reference[..open].trim().to_string();
    }
    let mut depth = 0usize;
    let mut arity = 1usize;
    for character in reference[open + 1..close].chars() {
        match character {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => arity += 1,
            _ => {}
        }
    }
    format!("{}`{arity}", reference[..open].trim())
}

pub(super) fn csharp_type_reference_keys(
    reference: &str,
    namespace: &str,
    usings: &[String],
    aliases: &HashMap<String, String>,
) -> Vec<String> {
    let mut name = reference.trim().trim_end_matches('?').to_string();
    if let Some((alias, suffix)) = name.split_once("::") {
        name = if alias == "global" {
            suffix.to_string()
        } else {
            aliases
                .get(alias)
                .map(|prefix| {
                    if suffix.is_empty() {
                        prefix.clone()
                    } else {
                        format!("{prefix}.{suffix}")
                    }
                })
                .unwrap_or(name)
        };
    }
    let name = metadata_type_identity(&name);
    let mut keys = Vec::new();
    if name.contains('.') {
        keys.push(name);
    } else {
        if !namespace.is_empty() {
            keys.push(format!("{namespace}.{name}"));
        }
        keys.extend(usings.iter().map(|using| format!("{using}.{name}")));
        keys.push(name);
    }
    keys
}

fn collapse_external_type_candidates(
    mut candidates: Vec<CSharpExternalTypeCandidate>,
) -> CSharpExternalTypeLookup {
    candidates.sort_by(|left, right| {
        left.fqn
            .cmp(&right.fqn)
            .then_with(|| left.base_types.cmp(&right.base_types))
            .then_with(|| left.hierarchy_complete.cmp(&right.hierarchy_complete))
    });
    candidates.dedup();
    let Some(first) = candidates.first() else {
        return CSharpExternalTypeLookup::Absent;
    };
    if candidates.len() == 1 {
        return CSharpExternalTypeLookup::Unique(first.clone());
    }
    if candidates
        .iter()
        .all(|candidate| candidate.fqn == first.fqn)
    {
        return CSharpExternalTypeLookup::Ambiguous;
    }
    CSharpExternalTypeLookup::Ambiguous
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DotNetAssetRole {
    Reference,
    Compile,
    Runtime,
    ProjectOutput,
    Explicit,
}

impl DotNetAssetRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Reference => "reference",
            Self::Compile => "compile",
            Self::Runtime => "runtime",
            Self::ProjectOutput => "project_output",
            Self::Explicit => "explicit",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedCSharpAssembly {
    path: PathBuf,
    package_name: Option<String>,
    package_version: Option<String>,
    target: Option<String>,
    configuration: Option<String>,
    role: DotNetAssetRole,
    project_reference: bool,
    /// The assembly name a targeting pack's file list declares for this
    /// file. Production requires the metadata to carry the same name.
    assembly_name: Option<String>,
    /// The `FrameworkReference` whose targeting pack supplied this file.
    framework_reference: Option<String>,
}

fn resolved_csharp_dependency(assembly: ResolvedCSharpAssembly) -> ResolvedDependency {
    let assembly_name = assembly.assembly_name.clone().unwrap_or_else(|| {
        assembly
            .path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    });
    let id = match (&assembly.package_name, &assembly.package_version) {
        (Some(name), Some(version)) => format!("{name}/{version}:{assembly_name}"),
        _ => format!("explicit:{assembly_name}"),
    };
    let package = assembly
        .package_name
        .as_ref()
        .map(|name| CatalogCoordinate {
            name: name.clone(),
            version: assembly
                .package_version
                .as_deref()
                .and_then(|version| Version::parse(version).ok()),
        });
    let mut provenance = vec![
        DependencyProvenance {
            key: "asset_role".to_owned(),
            value: assembly.role.as_str().to_owned(),
        },
        DependencyProvenance {
            key: "project_reference".to_owned(),
            value: assembly.project_reference.to_string(),
        },
    ];
    for (key, value) in [
        ("package", assembly.package_name.as_ref()),
        ("version", assembly.package_version.as_ref()),
        ("target", assembly.target.as_ref()),
        ("configuration", assembly.configuration.as_ref()),
        ("framework_reference", assembly.framework_reference.as_ref()),
    ] {
        if let Some(value) = value {
            provenance.push(DependencyProvenance {
                key: key.to_owned(),
                value: value.clone(),
            });
        }
    }
    let artifact_role = match assembly.role {
        DotNetAssetRole::Reference | DotNetAssetRole::Compile => DependencyArtifactRole::Reference,
        DotNetAssetRole::Runtime | DotNetAssetRole::ProjectOutput | DotNetAssetRole::Explicit => {
            DependencyArtifactRole::Runtime
        }
    };
    // Package/reference assets use the assembly name as their structural
    // identity so the activated BCL/reference model can select them. An
    // explicitly supplied local assembly remains path-independent: callers
    // may rename the same bytes without changing the generated dependency
    // manifest or its cache key.
    let module_name = if assembly.package_name.is_some()
        || matches!(
            assembly.role,
            DotNetAssetRole::Reference | DotNetAssetRole::Compile
        ) {
        assembly_name.clone()
    } else {
        "local-dotnet-assembly".to_owned()
    };
    // A declared assembly name binds the artifact to it, so production
    // rejects bytes whose metadata names another assembly.
    let artifact = match assembly.assembly_name {
        Some(declared) => ResolvedDependencyArtifact::module_file(
            artifact_role,
            ExternalArtifactKind::DotNetAssembly,
            declared,
            assembly.path,
        ),
        None => ResolvedDependencyArtifact::file(
            artifact_role,
            ExternalArtifactKind::DotNetAssembly,
            assembly.path,
        ),
    };
    ResolvedDependency {
        id,
        evidence: SemanticModelActivationEvidence {
            authored_block: None,
            language: "csharp".to_owned(),
            ecosystem: if package.is_some() { "nuget" } else { "dotnet" }.to_owned(),
            package,
            module: Some(CatalogCoordinate {
                name: module_name,
                version: None,
            }),
            toolchain: None,
            target: assembly.target,
            configuration: assembly.configuration,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        },
        provenance,
        artifacts: vec![artifact],
        scope: DependencyScope::Unknown,
        declared_by: None,
    }
}

fn csharp_dependency_production_request(
    dependency: &ResolvedDependency,
) -> ArtifactProductionRequest {
    ArtifactProductionRequest {
        path: PathBuf::new(),
        artifact_kind: ExternalArtifactKind::DotNetAssembly,
        pack_id: "bifrost.external.csharp".to_owned(),
        pack_version: env!("CARGO_PKG_VERSION").to_owned(),
        ecosystem: dependency.evidence.ecosystem.clone(),
        compatibility: Compatibility {
            bifrost: None,
            toolchains: Vec::new(),
        },
        activation: vec![ActivationSelector {
            production_input_digest: None,
            package: dependency
                .evidence
                .package
                .as_ref()
                .map(|coordinate| NameSelector {
                    name: coordinate.name.clone(),
                    version: coordinate
                        .version
                        .as_ref()
                        .map(|version| format!("={version}")),
                }),
            module: dependency
                .evidence
                .module
                .as_ref()
                .map(|coordinate| NameSelector {
                    name: coordinate.name.clone(),
                    version: None,
                }),
            toolchain: None,
            targets: dependency.evidence.target.clone().into_iter().collect(),
            configurations: dependency
                .evidence
                .configuration
                .clone()
                .into_iter()
                .collect(),
            artifact_sha256: None,
        }],
        provenance: Provenance {
            rust_artifact_approximation: None,
            source: "exact local .NET dependency".to_owned(),
            revision: None,
        },
        license: "NOASSERTION".to_owned(),
        safety: Safety {
            generated_code_only: false,
            review_required: false,
        },
    }
}

#[derive(Default)]
struct CSharpAssetsResolution {
    assemblies: Vec<ResolvedCSharpAssembly>,
    diagnostics: Vec<String>,
}

fn assemblies_from_assets(
    path: &Path,
    sdk_roots: &[PathBuf],
    workspace_override: Option<&Path>,
) -> CSharpAssetsResolution {
    let Ok(meta) = fs::metadata(path) else {
        return CSharpAssetsResolution {
            diagnostics: vec![format!("could not inspect {}", path.display())],
            ..CSharpAssetsResolution::default()
        };
    };
    if meta.len() > MAX_ASSETS_BYTES {
        return CSharpAssetsResolution {
            diagnostics: vec![format!(
                "{} exceeds the {} byte project.assets.json limit",
                path.display(),
                MAX_ASSETS_BYTES
            )],
            ..CSharpAssetsResolution::default()
        };
    };
    let Ok(text) = fs::read_to_string(path) else {
        return CSharpAssetsResolution {
            diagnostics: vec![format!("could not read {}", path.display())],
            ..CSharpAssetsResolution::default()
        };
    };
    super::input_identity::content(path, text.as_bytes());
    let Ok(root): Result<Value, _> = serde_json::from_str(&text) else {
        return CSharpAssetsResolution {
            diagnostics: vec![format!("could not parse {}", path.display())],
            ..CSharpAssetsResolution::default()
        };
    };
    let workspace_root = workspace_override
        .or_else(|| path.parent().and_then(Path::parent))
        .and_then(|root| super::input_identity::canonicalize(root).ok());
    let approved_package_roots = approved_package_roots(workspace_root.as_deref());
    let folders = root
        .get("packageFolders")
        .and_then(Value::as_object)
        .map(|o| {
            o.keys()
                .filter_map(|folder| super::input_identity::canonicalize(Path::new(folder)).ok())
                .filter(|folder| approved_package_roots.contains(folder))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut diagnostics = Vec::new();
    for (target_name, target) in root
        .get("targets")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|targets| targets.iter())
        .filter_map(|(name, target)| target.as_object().map(|target| (name, target)))
    {
        for (library, entry) in target {
            let (package_name, package_version) = library
                .rsplit_once('/')
                .map(|(name, version)| (name.to_owned(), version.to_owned()))
                .unwrap_or_else(|| (library.clone(), String::new()));
            let library_entry = root
                .get("libraries")
                .and_then(Value::as_object)
                .and_then(|libraries| libraries.get(library));
            let Some(library_entry) = library_entry else {
                diagnostics.push(format!("library {library} has no libraries entry"));
                continue;
            };
            let Some(library_type) = library_entry.get("type").and_then(Value::as_str) else {
                diagnostics.push(format!("library {library} has no string libraries type"));
                continue;
            };
            // NuGet installs a package under the folder `libraries[key].path`
            // records (lower case), not under the targets key's declared case.
            let (package_path, project_path) = match library_type {
                "package" => match library_entry
                    .get("path")
                    .and_then(Value::as_str)
                    .and_then(safe_relative_path)
                {
                    Some(package_path) => (Some(package_path), None),
                    None => {
                        diagnostics.push(format!(
                            "package library {library} has no usable libraries path (missing, non-string, or unsafe relative path)"
                        ));
                        continue;
                    }
                },
                "project" => (None, library_entry.get("path").and_then(Value::as_str)),
                kind => {
                    diagnostics.push(format!("library {library} has unsupported type {kind}"));
                    continue;
                }
            };
            for (section, role) in [
                ("ref", DotNetAssetRole::Reference),
                ("compile", DotNetAssetRole::Compile),
                ("runtime", DotNetAssetRole::Runtime),
            ] {
                for relative in entry
                    .get(section)
                    .and_then(Value::as_object)
                    .into_iter()
                    .flat_map(|o| o.keys())
                {
                    if !relative.ends_with(".dll") && !relative.ends_with(".exe") {
                        continue;
                    }
                    let Some(relative) = safe_relative_path(relative) else {
                        continue;
                    };
                    let out_start = out.len();
                    if let Some(package_path) = package_path {
                        for folder in &folders {
                            let candidate = folder.join(package_path).join(relative);
                            if let Ok(candidate) = super::input_identity::canonicalize(&candidate)
                                && candidate.starts_with(folder)
                                && candidate.is_file()
                            {
                                out.push(ResolvedCSharpAssembly {
                                    path: candidate,
                                    package_name: Some(package_name.clone()),
                                    package_version: (!package_version.is_empty())
                                        .then(|| package_version.clone()),
                                    target: Some(target_name.clone()),
                                    configuration: None,
                                    role,
                                    project_reference: false,
                                    assembly_name: None,
                                    framework_reference: None,
                                });
                            }
                        }
                    }
                    if let (Some(root), Some(project_path)) =
                        (workspace_root.as_ref(), project_path)
                    {
                        let project_path = path
                            .parent()
                            .and_then(Path::parent)
                            .unwrap_or(root)
                            .join(project_path);
                        if let Ok(project_path) = super::input_identity::canonicalize(&project_path)
                            && project_path.starts_with(root)
                        {
                            let project_root = if project_path.is_dir() {
                                project_path
                            } else {
                                project_path
                                    .parent()
                                    .map(Path::to_path_buf)
                                    .unwrap_or_default()
                            };
                            let (outputs, traversal) = project_output_candidates(
                                &project_root,
                                relative.file_name(),
                                root,
                                target_name,
                            );
                            diagnostics.extend(traversal.diagnostic(&project_root.join("bin")));
                            out.extend(outputs.into_iter().map(|(path, configuration)| {
                                ResolvedCSharpAssembly {
                                    path,
                                    package_name: Some(package_name.clone()),
                                    package_version: (!package_version.is_empty())
                                        .then(|| package_version.clone()),
                                    target: Some(target_name.clone()),
                                    configuration,
                                    role: DotNetAssetRole::ProjectOutput,
                                    project_reference: true,
                                    assembly_name: None,
                                    framework_reference: None,
                                }
                            }));
                        }
                    }
                    if out.len() == out_start {
                        diagnostics.push(format!(
                            "restored assembly {} for {} target {} was not found under an approved root",
                            relative.display(),
                            library,
                            target_name
                        ));
                    }
                }
            }
        }
    }
    let framework_references =
        targeting_packs::framework_reference_assemblies(path, &root, &folders, sdk_roots);
    out.extend(framework_references.assemblies);
    diagnostics.extend(framework_references.diagnostics);
    out.sort_by(|left, right| {
        (
            &left.target,
            &left.package_name,
            &left.package_version,
            &left.configuration,
            left.path.file_name(),
            left.role,
            &left.path,
        )
            .cmp(&(
                &right.target,
                &right.package_name,
                &right.package_version,
                &right.configuration,
                right.path.file_name(),
                right.role,
                &right.path,
            ))
    });
    let mut seen = brokk_bifrost_core::hash::HashSet::default();
    out.retain(|assembly| {
        seen.insert((
            assembly.target.clone(),
            assembly.package_name.clone(),
            assembly.package_version.clone(),
            assembly.configuration.clone(),
            assembly.path.file_name().map(std::ffi::OsStr::to_owned),
        ))
    });
    CSharpAssetsResolution {
        assemblies: out,
        diagnostics,
    }
}

fn approved_package_roots(workspace_root: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(path) = std::env::var_os("NUGET_PACKAGES").map(PathBuf::from) {
        roots.push(path);
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        roots.push(home.join(".nuget/packages"));
    }
    if let Some(root) = workspace_root {
        roots.push(root.join(".nuget/packages"));
    }
    roots
        .into_iter()
        .filter_map(|root| super::input_identity::canonicalize(&root).ok())
        .collect()
}

fn project_output_candidates(
    project_root: &Path,
    filename: Option<&std::ffi::OsStr>,
    workspace_root: &Path,
    target: &str,
) -> (Vec<(PathBuf, Option<String>)>, TraversalStatus) {
    let Some(filename) = filename else {
        return (Vec::new(), TraversalStatus::default());
    };
    let bin = project_root.join("bin");
    // Follow the caller's chosen bin root, then retain canonical containment
    // checks for selected outputs. Only links below that root are omissions.
    match super::input_identity::metadata(&bin) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return (Vec::new(), TraversalStatus::default()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (Vec::new(), TraversalStatus::default());
        }
        Err(error) => {
            return (
                Vec::new(),
                TraversalStatus::incomplete(TraversalEvent::IoError {
                    path: bin,
                    error: error.to_string(),
                }),
            );
        }
    }
    let bin = match super::input_identity::canonicalize(&bin) {
        Ok(bin) => bin,
        Err(error) => {
            return (
                Vec::new(),
                TraversalStatus::incomplete(TraversalEvent::IoError {
                    path: bin,
                    error: error.to_string(),
                }),
            );
        }
    };
    let workspace_root = match super::input_identity::canonicalize(workspace_root) {
        Ok(root) => root,
        Err(error) => {
            return (
                Vec::new(),
                TraversalStatus::incomplete(TraversalEvent::IoError {
                    path: workspace_root.to_owned(),
                    error: error.to_string(),
                }),
            );
        }
    };
    let entries = WalkDir::new(&bin)
        .follow_links(false)
        .follow_root_links(true)
        .sort_by_file_name()
        .max_depth(MAX_PROJECT_OUTPUT_DEPTH)
        .into_iter()
        .filter_entry(|entry| {
            (!entry.file_type().is_dir() && !entry.file_type().is_symlink())
                || project_output_entry_selected(
                    &bin,
                    entry.path(),
                    entry.file_type(),
                    filename,
                    &workspace_root,
                    target,
                )
        })
        .map(|entry| entry.map_err(|error| TraversalEvent::walk_error(error, &bin)));
    project_outputs_from_entries(&bin, filename, &workspace_root, target, entries)
}

fn project_outputs_from_entries(
    bin: &Path,
    filename: &std::ffi::OsStr,
    workspace_root: &Path,
    target: &str,
    entries: impl IntoIterator<Item = Result<walkdir::DirEntry, TraversalEvent>>,
) -> (Vec<(PathBuf, Option<String>)>, TraversalStatus) {
    let mut candidates = Vec::new();
    let mut status = TraversalStatus::default();
    let selected = |path: &Path, file_type| {
        project_output_entry_selected(bin, path, file_type, filename, workspace_root, target)
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                status.record(error);
                continue;
            }
        };
        if !selected(entry.path(), entry.file_type()) {
            continue;
        }
        if entry.depth() > 0 && status.skip_symlink(&entry, selected) {
            continue;
        }
        // Conservatively refuse a directory at the depth frontier: its contents
        // have not been inspected, even when it happens to be empty.
        if entry.depth() == MAX_PROJECT_OUTPUT_DEPTH && entry.file_type().is_dir() {
            status.record(TraversalEvent::DepthLimit {
                path: entry.path().to_owned(),
            });
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let candidate = match super::input_identity::canonicalize(entry.path()) {
            Ok(candidate) => candidate,
            Err(error) => {
                status.record(TraversalEvent::IoError {
                    path: entry.into_path(),
                    error: error.to_string(),
                });
                continue;
            }
        };
        if !selected(&candidate, entry.file_type()) {
            continue;
        }
        let configuration = candidate
            .strip_prefix(bin)
            .ok()
            .and_then(|relative| relative.components().next())
            .and_then(|component| match component {
                std::path::Component::Normal(value) => Some(value.to_string_lossy().into_owned()),
                _ => None,
            });
        candidates.push((candidate, configuration));
        // Exact-at-cap is conservatively incomplete, as for the assets cap.
        if candidates.len() == MAX_PROJECT_OUTPUTS {
            status.record(TraversalEvent::OutputLimit);
            break;
        }
    }
    candidates.sort();
    status.sort(bin);
    (candidates, status)
}

fn project_output_entry_selected(
    bin: &Path,
    path: &Path,
    file_type: std::fs::FileType,
    filename: &std::ffi::OsStr,
    workspace_root: &Path,
    target: &str,
) -> bool {
    if file_type.is_dir() || file_type.is_symlink() {
        project_output_target_match(bin, path, target) != OutputTargetMatch::Mismatch
    } else {
        file_type.is_file()
            && path.file_name() == Some(filename)
            && path.starts_with(workspace_root)
            && project_output_matches_target(bin, path, target)
    }
}

#[derive(PartialEq, Eq)]
enum OutputTargetMatch {
    Mismatch,
    Prefix,
    Match,
}

fn project_output_target_match(bin: &Path, path: &Path, target: &str) -> OutputTargetMatch {
    let Ok(relative) = path.strip_prefix(bin) else {
        return OutputTargetMatch::Mismatch;
    };
    let mut components = relative.components();
    // Configuration is unconstrained. Framework and optional runtime must
    // agree once present; an unfinished compatible path can still contain it.
    match components.next() {
        None => return OutputTargetMatch::Prefix,
        Some(std::path::Component::Normal(_)) => {}
        Some(_) => return OutputTargetMatch::Mismatch,
    }
    for required in target.split('/').take(2) {
        match components.next() {
            None => return OutputTargetMatch::Prefix,
            Some(std::path::Component::Normal(value)) if value == required => {}
            Some(_) => return OutputTargetMatch::Mismatch,
        }
    }
    OutputTargetMatch::Match
}

fn project_output_matches_target(bin: &Path, candidate: &Path, target: &str) -> bool {
    project_output_target_match(bin, candidate, target) == OutputTargetMatch::Match
}

fn safe_relative_path(value: &str) -> Option<&Path> {
    let path = Path::new(value);
    (!path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_))))
    .then_some(path)
}

#[derive(Clone)]
struct TypeRow {
    flags: u32,
    name: String,
    namespace: String,
    extends: u32,
    field_start: u32,
    method_start: u32,
}
#[derive(Clone)]
struct TypeRefRow {
    scope: u32,
    name: String,
    namespace: String,
}
#[derive(Clone)]
struct TypeSpecRow {
    sig: Vec<u8>,
}
#[derive(Clone)]
struct FieldRow {
    flags: u16,
    name: String,
    sig: Vec<u8>,
}
#[derive(Clone)]
struct MethodRow {
    flags: u16,
    name: String,
    sig: Vec<u8>,
}
#[derive(Clone)]
struct PropertyRow {
    flags: u16,
    name: String,
    sig: Vec<u8>,
}
#[derive(Clone)]
struct EventRow {
    flags: u16,
    name: String,
    event_type: u32,
}

/// A diagnostic when `artifact`'s Assembly metadata row does not name
/// `declared`, the identity discovery bound the file to.
fn assembly_identity_mismatch(
    artifact: &ExactArtifact,
    declared: &str,
) -> Option<ProducerDiagnostic> {
    let name = match assembly_definition_identity(artifact.bytes()) {
        Ok(identity) => Some(identity.name),
        Err(MetadataDecodeFailure::Invalid) => None,
        Err(failure) => return Some(failure.diagnostic()),
    };
    (name.as_deref() != Some(declared)).then(|| ProducerDiagnostic {
        severity: ProducerDiagnosticSeverity::Error,
        source_entry: None,
        code: "csharp.assembly_identity".to_owned(),
        location: Some(artifact.path().to_string_lossy().into_owned()),
        declaration: None,
        message: format!(
            "assembly metadata names {name:?}, but discovery selected this file as {declared:?}"
        ),
    })
}

/// The strong identity in the single Assembly (0x20) metadata row.
fn assembly_definition_identity(bytes: &[u8]) -> Result<AssemblyReference, MetadataDecodeFailure> {
    let mut budget = MetadataDecodeBudget::default();
    let decoded = assembly_definition_identity_bounded(bytes, &mut budget);
    budget.finish(decoded, None)
}

fn assembly_definition_identity_bounded(
    bytes: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<AssemblyReference> {
    let pe = PE::parse(bytes).ok()?;
    let streams = Streams::parse(metadata_bytes(&pe, bytes)?)?;
    let layout = TableLayout::parse(streams.tables?)?;
    if layout.rows(32) != 1 {
        return None;
    }
    let mut p = 4; // AssemblyDef HashAlgId precedes the common identity fields.
    read_assembly_identity_fields(
        layout.row(32, 1)?,
        &mut p,
        &layout,
        streams.strings?,
        streams.blobs?,
        budget,
    )
}

fn read_assembly_identity_fields(
    row: &[u8],
    p: &mut usize,
    layout: &TableLayout<'_>,
    strings: &[u8],
    blobs: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<AssemblyReference> {
    let version = format!(
        "{}.{}.{}.{}",
        u16at(row, p)?,
        u16at(row, p)?,
        u16at(row, p)?,
        u16at(row, p)?
    );
    let flags = u32at(row, p)?;
    let key = blob_index(row, p, layout.heap, blobs, budget)?;
    let name = str_index(row, p, layout.heap, strings, budget)?;
    let culture = str_index(row, p, layout.heap, strings, budget)?;
    let public_key_token = if key.is_empty() {
        None
    } else {
        let token = if flags & 1 != 0 {
            // ECMA-335 II.6.2.1: low eight SHA-1 bytes, in reverse order.
            Sha1::digest(&key)[12..]
                .iter()
                .rev()
                .copied()
                .collect::<Vec<_>>()
        } else {
            if key.len() != 8 {
                return None;
            }
            key
        };
        Some(token.iter().map(|byte| format!("{byte:02x}")).collect())
    };
    Some(AssemblyReference {
        name,
        version,
        culture: (!culture.is_empty()).then_some(culture),
        public_key_token,
    })
}

struct AssemblyExports {
    identity: AssemblyReference,
    forwards: Vec<TypeForwardFact>,
    omitted: usize,
}

fn parse_assembly_exports(
    bytes: &[u8],
    cancellation: Option<&CancellationToken>,
) -> Result<AssemblyExports, MetadataDecodeFailure> {
    let mut budget = MetadataDecodeBudget::default();
    let decoded = parse_assembly_exports_rows(bytes, cancellation, &mut budget);
    budget.finish(decoded, cancellation)
}

fn parse_assembly_exports_rows(
    bytes: &[u8],
    cancellation: Option<&CancellationToken>,
    budget: &mut MetadataDecodeBudget,
) -> Option<AssemblyExports> {
    let identity = match assembly_definition_identity(bytes) {
        Ok(identity) => identity,
        Err(failure) => {
            budget.failure = Some(failure);
            return None;
        }
    };
    let pe = PE::parse(bytes).ok()?;
    let streams = Streams::parse(metadata_bytes(&pe, bytes)?)?;
    let layout = TableLayout::parse(streams.tables?)?;
    let strings = streams.strings?;
    let blobs = streams.blobs?;
    if layout.rows.iter().any(|count| *count > MAX_METADATA_ROWS)
        || layout
            .rows
            .iter()
            .try_fold(0u32, |total, count| total.checked_add(*count))?
            > MAX_METADATA_TOTAL_ROWS
        || strings.len() > MAX_ASSETS_BYTES as usize
        || blobs.len() > MAX_ASSETS_BYTES as usize
    {
        budget.failure = Some(MetadataDecodeFailure::BudgetExhausted);
        return None;
    }
    let references = collect_metadata_rows(layout.rows(35), cancellation, |i| {
        let mut p = 0;
        Some(read_assembly_identity_fields(
            layout.row(35, i)?,
            &mut p,
            &layout,
            strings,
            blobs,
            budget,
        ))
    })?;
    struct ExportRow {
        flags: u32,
        name: String,
        namespace: String,
        implementation: u32,
    }
    let exports = collect_metadata_rows(layout.rows(39), cancellation, |i| {
        let mut read = || {
            let row = layout.row(39, i)?;
            let mut p = 0;
            let flags = u32at(row, &mut p)?;
            u32at(row, &mut p)?; // TypeDefId is a hint, never an identity.
            let name = str_index(row, &mut p, layout.heap, strings, budget)?;
            let namespace = str_index(row, &mut p, layout.heap, strings, budget)?;
            let implementation = index(row, &mut p, coded_size(&layout.rows, &[38, 35, 39], 2))?;
            Some(ExportRow {
                flags,
                name,
                namespace,
                implementation,
            })
        };
        Some(read())
    })?;
    let mut forwards = Vec::new();
    let mut omitted = 0;
    for ordinal in 0..exports.len() {
        if !cancellation_checkpoint(cancellation, ordinal) {
            return None;
        }
        let mut chain = Vec::new();
        let mut visited = HashSet::default();
        let mut current = ordinal;
        let target = loop {
            if !visited.insert(current) {
                break None;
            }
            let Some(Some(export)) = exports.get(current) else {
                break None;
            };
            chain.push(export);
            match export.implementation & 3 {
                1 if export.flags & 0x0020_0000 != 0 => {
                    let Some(reference) = (export.implementation >> 2).checked_sub(1) else {
                        break None;
                    };
                    break references.get(reference as usize).cloned().flatten();
                }
                2 => {
                    let Some(parent) = (export.implementation >> 2).checked_sub(1) else {
                        break None;
                    };
                    current = parent as usize;
                }
                _ => break None, // File exports and malformed/unrooted chains stay omissions.
            }
        };
        let Some(target) = target else {
            omitted += 1;
            continue;
        };
        let root = chain.pop().expect("a forward root was read");
        let mut name = if root.namespace.is_empty() {
            root.name.clone()
        } else {
            format!("{}.{}", root.namespace, root.name)
        };
        let mut outer = None;
        while let Some(nested) = chain.pop() {
            if chain.is_empty() {
                outer = Some(name.clone());
            }
            name.push('.');
            name.push_str(&nested.name);
        }
        // Account for repeated full names as well as raw heap strings.
        budget.consume(
            name.len()
                + root.namespace.len()
                + outer.as_ref().map_or(0, String::len)
                + target.name.len()
                + target.version.len()
                + target.culture.as_ref().map_or(0, String::len)
                + target.public_key_token.as_ref().map_or(0, String::len),
        )?;
        forwards.push(TypeForwardFact {
            name,
            namespace: root.namespace.clone(),
            outer,
            target,
        });
    }
    Some(AssemblyExports {
        identity,
        forwards,
        omitted,
    })
}

fn parse_assembly_bounded(
    path: &Path,
    bytes: &[u8],
    max_signature_depth: usize,
    cancellation: Option<&CancellationToken>,
) -> Result<(Vec<CSharpExternalType>, usize), MetadataDecodeFailure> {
    let mut decode_budget = MetadataDecodeBudget::default();
    let decoded = parse_assembly_bounded_rows(
        path,
        bytes,
        max_signature_depth,
        cancellation,
        &mut decode_budget,
    );
    decode_budget.finish(decoded, cancellation)
}

fn parse_assembly_bounded_rows(
    path: &Path,
    bytes: &[u8],
    max_signature_depth: usize,
    cancellation: Option<&CancellationToken>,
    decode_budget: &mut MetadataDecodeBudget,
) -> Option<(Vec<CSharpExternalType>, usize)> {
    let pe = PE::parse(bytes).ok()?;
    let metadata = metadata_bytes(&pe, bytes)?;
    let streams = Streams::parse(metadata)?;
    let tables = streams.tables?;
    let strings = streams.strings.unwrap_or(&[]);
    let blobs = streams.blobs.unwrap_or(&[]);
    let layout = TableLayout::parse(tables)?;
    if layout.rows.iter().any(|rows| *rows > MAX_METADATA_ROWS)
        || layout
            .rows
            .iter()
            .try_fold(0u32, |total, rows| total.checked_add(*rows))?
            > MAX_METADATA_TOTAL_ROWS
        || strings.len() > MAX_ASSETS_BYTES as usize
        || blobs.len() > MAX_ASSETS_BYTES as usize
    {
        decode_budget.failure = Some(MetadataDecodeFailure::BudgetExhausted);
        return None;
    }
    let types = collect_metadata_rows(layout.rows(2), cancellation, |i| {
        read_typedef(&layout, i, strings, decode_budget)
    })?;
    let type_refs = collect_metadata_rows(layout.rows(1), cancellation, |i| {
        read_typeref(&layout, i, strings, decode_budget)
    })?;
    let type_specs = collect_metadata_rows(layout.rows(27), cancellation, |i| {
        read_typespec(&layout, i, blobs, decode_budget)
    })?;
    let fields = collect_metadata_rows(layout.rows(4), cancellation, |i| {
        read_field(&layout, i, strings, blobs, decode_budget)
    })?;
    let methods = collect_metadata_rows(layout.rows(6), cancellation, |i| {
        read_method(&layout, i, strings, blobs, decode_budget)
    })?;
    // MethodImpl identifies method bodies that implement interface slots even
    // when their metadata accessibility is private.
    let explicit_bodies = collect_metadata_rows(layout.rows(25), cancellation, |i| {
        let row = layout.row(25, i)?;
        let mut p = 0;
        let owner = index(row, &mut p, index_size(layout.rows[2]))?;
        let body = index(row, &mut p, coded_size(&layout.rows, &[6, 10], 1))?;
        let _declaration = index(row, &mut p, coded_size(&layout.rows, &[6, 10], 1))?;
        Some((owner, body))
    })?;
    if explicit_bodies.iter().any(|(owner, body)| {
        if body & 1 != 0 || body >> 1 == 0 {
            return true;
        }
        let method = body >> 1;
        let Some(index) = owner.checked_sub(1).map(|index| index as usize) else {
            return true;
        };
        let Some(ty) = types.get(index) else {
            return true;
        };
        let end = types
            .get(index + 1)
            .map(|next| next.method_start)
            .unwrap_or(methods.len() as u32 + 1);
        method < ty.method_start || method >= end
    }) {
        // A MethodRef body cannot be assigned to a local owner member.
        // Refuse the assembly rather than certify a surface we cannot inspect.
        return None;
    }
    let explicit_bodies: HashSet<(u32, u32)> = explicit_bodies
        .into_iter()
        .map(|row| {
            let (owner, body) = row;
            (owner, body >> 1)
        })
        .collect();
    let properties = collect_metadata_rows(layout.rows(23), cancellation, |i| {
        read_property(&layout, i, strings, blobs, decode_budget)
    })?;
    let events = collect_metadata_rows(layout.rows(20), cancellation, |i| {
        read_event(&layout, i, strings, decode_budget)
    })?;
    let nested = nested_map(&layout);
    let property_owners = property_owners(&layout, types.len() as u32, properties.len() as u32);
    let property_accessors = property_accessors(&layout, &methods);
    let event_owners = event_owners(&layout, types.len() as u32, events.len() as u32);
    let event_accessors = association_accessors(&layout, &methods, 0);
    let mut explicit_associations = HashSet::default();
    let explicit_methods: HashSet<u32> = explicit_bodies.iter().map(|(_, body)| *body).collect();
    for i in 1..=layout.rows(24) {
        let row = layout.row(24, i)?;
        let mut p = 0;
        u16at(row, &mut p)?;
        let method = index(row, &mut p, index_size(methods.len() as u32))?;
        let association = index(row, &mut p, coded_size(&layout.rows, &[20, 23], 1))?;
        if explicit_methods.contains(&method) {
            explicit_associations.insert((association & 1, association >> 1));
        }
    }
    let generic = generic_parameters(&layout, strings, decode_budget);
    let (interfaces, incomplete_interfaces) =
        interfaces_for(&layout, &types, &type_refs, &type_specs);
    let mut names = Vec::new();
    for (idx, row) in types.iter().enumerate() {
        if !cancellation_checkpoint(cancellation, idx) {
            return None;
        }
        names.push(full_type_name((idx + 1) as u32, row, &types, &nested));
    }
    let mut result = Vec::new();
    let mut omitted_signatures = 0usize;
    for (idx, row) in types.iter().enumerate() {
        if !cancellation_checkpoint(cancellation, idx) {
            return None;
        }
        let token = 0x0200_0000 | ((idx + 1) as u32);
        let fqn = names[idx].clone();
        let end_field = types
            .get(idx + 1)
            .map(|r| r.field_start)
            .unwrap_or(fields.len() as u32 + 1);
        let end_method = types
            .get(idx + 1)
            .map(|r| r.method_start)
            .unwrap_or(methods.len() as u32 + 1);
        let mut members = Vec::new();
        let mut omitted_members = Vec::new();
        for (field_index, f) in fields
            .iter()
            .enumerate()
            .skip(row.field_start.saturating_sub(1) as usize)
            .take(end_field.saturating_sub(row.field_start) as usize)
        {
            if let Some(member) = member(
                path,
                0x0400_0000 | (field_index as u32 + 1),
                &fqn,
                &f.name,
                CSharpExternalMemberKind::Field,
                f.flags,
                false,
                Vec::new(),
                &f.sig,
                &types,
                &type_refs,
                &type_specs,
                max_signature_depth,
            ) {
                members.push(member);
            } else {
                omitted_signatures = omitted_signatures.saturating_add(1);
                omitted_members.push((
                    f.name.clone(),
                    CSharpExternalMemberKind::Field,
                    member_visibility(f.flags),
                ));
            }
        }
        for (method_index, m) in methods
            .iter()
            .enumerate()
            .skip(row.method_start.saturating_sub(1) as usize)
            .take(end_method.saturating_sub(row.method_start) as usize)
        {
            let kind = if m.name == ".ctor" || m.name == ".cctor" {
                CSharpExternalMemberKind::Constructor
            } else {
                CSharpExternalMemberKind::Method
            };
            let implements_slot =
                explicit_bodies.contains(&((idx + 1) as u32, method_index as u32 + 1));
            if let Some(member) = member(
                path,
                0x0600_0000 | (method_index as u32 + 1),
                &fqn,
                &m.name,
                kind,
                m.flags,
                true,
                generic
                    .methods
                    .get(&(method_index as u32 + 1))
                    .cloned()
                    .unwrap_or_default(),
                &m.sig,
                &types,
                &type_refs,
                &type_specs,
                max_signature_depth,
            ) {
                members.push(CSharpExternalMember {
                    implements_slot,
                    ..member
                });
            } else {
                omitted_signatures = omitted_signatures.saturating_add(1);
                omitted_members.push((
                    m.name.clone(),
                    kind,
                    if implements_slot || m.flags & 0x40 != 0 {
                        CSharpVisibility::Public
                    } else {
                        member_visibility(m.flags)
                    },
                ));
            }
        }
        for (pidx, p) in properties
            .iter()
            .enumerate()
            .filter(|(pidx, _)| property_owners.get(&(*pidx as u32 + 1)) == Some(&(idx as u32 + 1)))
        {
            let flags = property_accessors
                .get(&(pidx as u32 + 1))
                .copied()
                .unwrap_or(p.flags);
            if explicit_associations.contains(&(1, pidx as u32 + 1))
                && !semantic_visibility(member_visibility(flags)).is_externally_visible()
            {
                omitted_members.push((
                    p.name.clone(),
                    CSharpExternalMemberKind::Property,
                    CSharpVisibility::Public,
                ));
                continue;
            }
            if let Some(member) = member(
                path,
                0x1700_0000 | (pidx as u32 + 1),
                &fqn,
                &p.name,
                CSharpExternalMemberKind::Property,
                flags,
                false,
                Vec::new(),
                &p.sig,
                &types,
                &type_refs,
                &type_specs,
                max_signature_depth,
            ) {
                members.push(member);
            } else {
                omitted_signatures = omitted_signatures.saturating_add(1);
                omitted_members.push((
                    p.name.clone(),
                    CSharpExternalMemberKind::Property,
                    member_visibility(flags),
                ));
            }
        }
        for (event_index, event) in events.iter().enumerate().filter(|(event_index, _)| {
            event_owners.get(&(*event_index as u32 + 1)) == Some(&(idx as u32 + 1))
        }) {
            let flags = event_accessors
                .get(&(event_index as u32 + 1))
                .copied()
                .unwrap_or(event.flags);
            if explicit_associations.contains(&(0, event_index as u32 + 1))
                && !semantic_visibility(member_visibility(flags)).is_externally_visible()
            {
                omitted_members.push((
                    event.name.clone(),
                    CSharpExternalMemberKind::Event,
                    CSharpVisibility::Public,
                ));
                continue;
            }
            let Some(event_type) = resolve_typedef_or_ref_type_at_depth(
                event.event_type,
                &types,
                &type_refs,
                &type_specs,
                max_signature_depth,
                0,
            ) else {
                omitted_signatures = omitted_signatures.saturating_add(1);
                omitted_members.push((
                    event.name.clone(),
                    CSharpExternalMemberKind::Event,
                    member_visibility(flags),
                ));
                continue;
            };
            members.push(CSharpExternalMember {
                owner_fqn: fqn.clone(),
                name: event.name.clone(),
                kind: CSharpExternalMemberKind::Event,
                visibility: member_visibility(flags),
                is_static: flags & 0x10 != 0,
                is_abstract: flags & 0x400 != 0,
                is_virtual: flags & 0x40 != 0,
                implements_slot: false,
                generic_arity: 0,
                type_parameters: Vec::new(),
                return_type: Some(event_type.legacy_name()),
                parameter_types: Vec::new(),
                return_type_ref: Some(event_type),
                parameter_type_refs: Vec::new(),
                source: CSharpExternalDeclarationSource::Assembly {
                    path: path.to_path_buf(),
                    metadata_token: 0x1400_0000 | (event_index as u32 + 1),
                },
            });
        }
        let namespace = fqn
            .rsplit_once('.')
            .map(|(ns, _)| ns.to_string())
            .unwrap_or_default();
        let short_name = fqn.rsplit('.').next().unwrap_or(&fqn).to_string();
        let base = resolve_typedef_or_ref_type(row.extends, &types, &type_refs, &type_specs);
        let base_name = base
            .as_ref()
            .map(DecodedType::legacy_name)
            .unwrap_or_default();
        let kind = if row.flags & 0x20 != 0 {
            CSharpExternalTypeKind::Interface
        } else if base_name.ends_with("System.Enum") {
            CSharpExternalTypeKind::Enum
        } else if base_name.ends_with("System.ValueType") {
            CSharpExternalTypeKind::Struct
        } else if base_name.ends_with("System.MulticastDelegate") {
            CSharpExternalTypeKind::Delegate
        } else {
            CSharpExternalTypeKind::Class
        };
        result.push(CSharpExternalType {
            fqn,
            namespace,
            short_name,
            kind,
            visibility: type_visibility(row.flags),
            is_abstract: row.flags & 0x80 != 0,
            is_sealed: row.flags & 0x100 != 0,
            generic_arity: generic
                .types
                .get(&((idx + 1) as u32))
                .map(Vec::len)
                .unwrap_or(0),
            type_parameters: generic
                .types
                .get(&((idx + 1) as u32))
                .cloned()
                .unwrap_or_default(),
            supertypes_complete: (row.extends == 0
                || matches!(&base, Some(DecodedType::Named { name, .. }) if !name.is_empty()))
                && !incomplete_interfaces.contains(&((idx + 1) as u32)),
            nested_owner: nested
                .get(&((idx + 1) as u32))
                .and_then(|owner| names.get(owner.saturating_sub(1) as usize))
                .cloned(),
            omitted_members,
            base,
            interfaces: interfaces
                .get(&((idx + 1) as u32))
                .into_iter()
                .flatten()
                .map(DecodedType::legacy_name)
                .collect(),
            interface_refs: interfaces
                .get(&((idx + 1) as u32))
                .cloned()
                .unwrap_or_default(),
            source: CSharpExternalDeclarationSource::Assembly {
                path: path.to_path_buf(),
                metadata_token: token,
            },
            members,
            is_effectively_visible: false,
        });
    }
    for index in 0..result.len() {
        result[index].is_effectively_visible =
            effective_type_visibility((index + 1) as u32, &result, &nested);
    }
    Some((result, omitted_signatures))
}

fn collect_metadata_rows<T>(
    count: u32,
    cancellation: Option<&CancellationToken>,
    mut read: impl FnMut(u32) -> Option<T>,
) -> Option<Vec<T>> {
    let mut rows = Vec::with_capacity(count as usize);
    for index in 1..=count {
        if !cancellation_checkpoint(cancellation, index as usize) {
            return None;
        }
        rows.push(read(index)?);
    }
    Some(rows)
}

fn cancellation_checkpoint(cancellation: Option<&CancellationToken>, index: usize) -> bool {
    !is_cancelled_at_checkpoint(cancellation, index)
}

fn effective_type_visibility(
    mut index: u32,
    types: &[CSharpExternalType],
    nested: &HashMap<u32, u32>,
) -> bool {
    for _ in 0..types.len() {
        let Some(ty) = types.get(index.saturating_sub(1) as usize) else {
            return false;
        };
        if !matches!(
            ty.visibility,
            CSharpVisibility::Public
                | CSharpVisibility::Protected
                | CSharpVisibility::ProtectedOrInternal
        ) {
            return false;
        }
        let Some(owner) = nested.get(&index).copied() else {
            return true;
        };
        index = owner;
    }
    false
}

fn metadata_bytes<'a>(pe: &PE<'_>, bytes: &'a [u8]) -> Option<&'a [u8]> {
    let clr = pe.clr_data?;
    let rva = clr.cor20_header.metadata.virtual_address;
    let size = clr.cor20_header.metadata.size as usize;
    let section = pe.sections.iter().find(|section| {
        rva >= section.virtual_address
            && rva
                < section
                    .virtual_address
                    .saturating_add(section.virtual_size.max(1))
    })?;
    let offset =
        section.pointer_to_raw_data as usize + rva.checked_sub(section.virtual_address)? as usize;
    bytes.get(offset..offset.checked_add(size)?)
}

#[allow(clippy::too_many_arguments)] // Metadata tables are distinct, borrowed inputs in a hot decode path.
fn member(
    path: &Path,
    token: u32,
    owner: &str,
    name: &str,
    kind: CSharpExternalMemberKind,
    flags: u16,
    method: bool,
    type_parameters: Vec<String>,
    sig: &[u8],
    types: &[TypeRow],
    type_refs: &[TypeRefRow],
    type_specs: &[TypeSpecRow],
    max_signature_depth: usize,
) -> Option<CSharpExternalMember> {
    let (return_type_ref, parameter_type_refs, generic_arity) = decode_signature(
        sig,
        method,
        types,
        type_refs,
        type_specs,
        max_signature_depth,
    )?;
    Some(CSharpExternalMember {
        owner_fqn: owner.to_string(),
        name: name.to_string(),
        kind,
        visibility: member_visibility(flags),
        is_static: flags & 0x10 != 0,
        is_abstract: flags & 0x400 != 0,
        is_virtual: flags & 0x40 != 0,
        implements_slot: false,
        generic_arity,
        type_parameters,
        return_type: return_type_ref.as_ref().map(DecodedType::legacy_name),
        parameter_types: parameter_type_refs
            .iter()
            .map(DecodedType::legacy_name)
            .collect(),
        return_type_ref,
        parameter_type_refs,
        source: CSharpExternalDeclarationSource::Assembly {
            path: path.to_path_buf(),
            metadata_token: token,
        },
    })
}

struct Streams<'a> {
    tables: Option<&'a [u8]>,
    strings: Option<&'a [u8]>,
    blobs: Option<&'a [u8]>,
}
impl<'a> Streams<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let mut p = 0;
        take(bytes, &mut p, 4)?;
        take(bytes, &mut p, 2)?;
        take(bytes, &mut p, 2)?;
        take(bytes, &mut p, 4)?;
        let len = u32at(bytes, &mut p)? as usize;
        take(bytes, &mut p, len)?;
        p = (p + 3) & !3;
        take(bytes, &mut p, 2)?;
        let count = u16at(bytes, &mut p)?;
        let mut out = Self {
            tables: None,
            strings: None,
            blobs: None,
        };
        for _ in 0..count {
            let off = u32at(bytes, &mut p)? as usize;
            let size = u32at(bytes, &mut p)? as usize;
            let start = p;
            while *bytes.get(p)? != 0 {
                p += 1;
            }
            let name = std::str::from_utf8(&bytes[start..p]).ok()?;
            p = (p + 4) & !3;
            let Some(end) = off.checked_add(size) else {
                continue;
            };
            let Some(data) = bytes.get(off..end) else {
                continue;
            };
            match name {
                "#~" | "#-" => out.tables = Some(data),
                "#Strings" => out.strings = Some(data),
                "#Blob" => out.blobs = Some(data),
                _ => {}
            }
        }
        Some(out)
    }
}
struct TableLayout<'a> {
    data: &'a [u8],
    rows: [u32; 45],
    starts: [usize; 45],
    heap: u8,
}
impl<'a> TableLayout<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        let mut p = 0;
        take(data, &mut p, 4)?;
        take(data, &mut p, 1)?;
        take(data, &mut p, 1)?;
        let heap = *take(data, &mut p, 1)?.first()?;
        take(data, &mut p, 1)?;
        let valid = u64at(data, &mut p)?;
        take(data, &mut p, 8)?;
        let mut rows = [0; 45];
        for (i, row_count) in rows.iter_mut().enumerate() {
            if valid & (1 << i) != 0 {
                *row_count = u32at(data, &mut p)?;
            }
        }
        let mut starts = [0; 45];
        for i in 0..45 {
            if rows[i] > 0 {
                starts[i] = p;
                p = p.checked_add(rows[i] as usize * row_size(i, &rows, heap)?)?;
                if p > data.len() {
                    return None;
                }
            }
        }
        Some(Self {
            data,
            rows,
            starts,
            heap,
        })
    }
    fn rows(&self, n: usize) -> u32 {
        self.rows[n]
    }
    fn row(&self, t: usize, index: u32) -> Option<&[u8]> {
        let size = row_size(t, &self.rows, self.heap)?;
        let start = self.starts[t].checked_add(index.checked_sub(1)? as usize * size)?;
        self.data.get(start..start + size)
    }
}
fn read_typedef(
    l: &TableLayout<'_>,
    i: u32,
    s: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<TypeRow> {
    let mut p = 0;
    let r = l.row(2, i)?;
    let flags = u32at(r, &mut p)?;
    let name = str_index(r, &mut p, l.heap, s, budget)?;
    let namespace = str_index(r, &mut p, l.heap, s, budget)?;
    let extends = index(r, &mut p, coded_size(&l.rows, &[2, 1, 27], 2))?;
    let field_start = index(r, &mut p, index_size(l.rows(4)))?;
    let method_start = index(r, &mut p, index_size(l.rows(6)))?;
    Some(TypeRow {
        flags,
        name,
        namespace,
        extends,
        field_start,
        method_start,
    })
}
fn read_typeref(
    l: &TableLayout<'_>,
    i: u32,
    s: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<TypeRefRow> {
    let mut p = 0;
    let r = l.row(1, i)?;
    let scope = index(r, &mut p, coded_size(&l.rows, &[0, 26, 35, 1], 2))?;
    let name = str_index(r, &mut p, l.heap, s, budget)?;
    let namespace = str_index(r, &mut p, l.heap, s, budget)?;
    Some(TypeRefRow {
        scope,
        name,
        namespace,
    })
}
fn read_typespec(
    l: &TableLayout<'_>,
    i: u32,
    blobs: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<TypeSpecRow> {
    let mut p = 0;
    let sig = blob_index(l.row(27, i)?, &mut p, l.heap, blobs, budget)?;
    Some(TypeSpecRow { sig })
}
fn read_field(
    l: &TableLayout<'_>,
    i: u32,
    s: &[u8],
    b: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<FieldRow> {
    let mut p = 0;
    let r = l.row(4, i)?;
    let flags = u16at(r, &mut p)?;
    let name = str_index(r, &mut p, l.heap, s, budget)?;
    let sig = blob_index(r, &mut p, l.heap, b, budget)?;
    Some(FieldRow { flags, name, sig })
}
fn read_method(
    l: &TableLayout<'_>,
    i: u32,
    s: &[u8],
    b: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<MethodRow> {
    let mut p = 0;
    let r = l.row(6, i)?;
    take(r, &mut p, 4)?;
    take(r, &mut p, 2)?;
    let flags = u16at(r, &mut p)?;
    let name = str_index(r, &mut p, l.heap, s, budget)?;
    let sig = blob_index(r, &mut p, l.heap, b, budget)?;
    Some(MethodRow { flags, name, sig })
}
fn read_property(
    l: &TableLayout<'_>,
    i: u32,
    s: &[u8],
    b: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<PropertyRow> {
    let mut p = 0;
    let r = l.row(23, i)?;
    let flags = u16at(r, &mut p)?;
    let name = str_index(r, &mut p, l.heap, s, budget)?;
    let sig = blob_index(r, &mut p, l.heap, b, budget)?;
    Some(PropertyRow { flags, name, sig })
}

fn read_event(
    layout: &TableLayout<'_>,
    event_index: u32,
    strings: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<EventRow> {
    let mut cursor = 0;
    let row = layout.row(20, event_index)?;
    let flags = u16at(row, &mut cursor)?;
    let name = str_index(row, &mut cursor, layout.heap, strings, budget)?;
    let event_type = index(row, &mut cursor, coded_size(&layout.rows, &[2, 1, 27], 2))?;
    Some(EventRow {
        flags,
        name,
        event_type,
    })
}

fn nested_map(l: &TableLayout<'_>) -> HashMap<u32, u32> {
    let mut out = HashMap::default();
    for i in 1..=l.rows(41) {
        let Some(r) = l.row(41, i) else { continue };
        let mut p = 0;
        let Some(nested) = index(r, &mut p, index_size(l.rows(2))) else {
            continue;
        };
        let Some(owner) = index(r, &mut p, index_size(l.rows(2))) else {
            continue;
        };
        out.insert(nested, owner);
    }
    out
}
fn property_owners(l: &TableLayout<'_>, type_count: u32, prop_count: u32) -> HashMap<u32, u32> {
    let mut maps = Vec::new();
    for i in 1..=l.rows(21) {
        let Some(r) = l.row(21, i) else { continue };
        let mut p = 0;
        let Some(owner) = index(r, &mut p, index_size(type_count)) else {
            continue;
        };
        let Some(start) = index(r, &mut p, index_size(prop_count)) else {
            continue;
        };
        if owner > 0 && owner <= type_count && start > 0 && start <= prop_count.saturating_add(1) {
            maps.push((owner, start));
        }
    }
    maps.sort();
    let mut out = HashMap::default();
    for (idx, (owner, start)) in maps.iter().enumerate() {
        let end = maps
            .get(idx + 1)
            .map(|(_, start)| *start)
            .unwrap_or(prop_count + 1);
        if end < *start || end > prop_count.saturating_add(1) {
            continue;
        }
        for p in *start..end {
            out.insert(p, *owner);
        }
    }
    out
}
fn event_owners(l: &TableLayout<'_>, type_count: u32, event_count: u32) -> HashMap<u32, u32> {
    let mut maps = Vec::new();
    for i in 1..=l.rows(18) {
        let Some(row) = l.row(18, i) else {
            continue;
        };
        let mut cursor = 0;
        let Some(owner) = index(row, &mut cursor, index_size(type_count)) else {
            continue;
        };
        let Some(start) = index(row, &mut cursor, index_size(event_count)) else {
            continue;
        };
        if owner > 0 && owner <= type_count && start > 0 && start <= event_count.saturating_add(1) {
            maps.push((owner, start));
        }
    }
    maps.sort();
    let mut owners = HashMap::default();
    for (map_index, (owner, start)) in maps.iter().enumerate() {
        let end = maps
            .get(map_index + 1)
            .map(|(_, next_start)| *next_start)
            .unwrap_or(event_count + 1);
        if end < *start || end > event_count.saturating_add(1) {
            continue;
        }
        for event in *start..end {
            owners.insert(event, *owner);
        }
    }
    owners
}
fn property_accessors(l: &TableLayout<'_>, methods: &[MethodRow]) -> HashMap<u32, u16> {
    association_accessors(l, methods, 1)
}
fn association_accessors(
    l: &TableLayout<'_>,
    methods: &[MethodRow],
    association_tag: u32,
) -> HashMap<u32, u16> {
    let mut out = HashMap::default();
    for i in 1..=l.rows(24) {
        let Some(row) = l.row(24, i) else {
            continue;
        };
        let mut p = 0;
        let Some(_) = u16at(row, &mut p) else {
            continue;
        };
        let Some(method) = index(row, &mut p, index_size(methods.len() as u32)) else {
            continue;
        };
        let Some(association) = index(row, &mut p, coded_size(&l.rows, &[20, 23], 1)) else {
            continue;
        };
        if association & 1 != association_tag {
            continue;
        }
        let Some(method) = methods.get(method.saturating_sub(1) as usize) else {
            continue;
        };
        let associated_row = association >> 1;
        out.entry(associated_row)
            .and_modify(|flags| {
                if method.flags & 7 > *flags & 7 {
                    *flags = method.flags;
                }
            })
            .or_insert(method.flags);
    }
    out
}
struct GenericParameters {
    types: HashMap<u32, Vec<String>>,
    methods: HashMap<u32, Vec<String>>,
}

fn generic_parameters(
    l: &TableLayout<'_>,
    strings: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> GenericParameters {
    let mut types: HashMap<u32, Vec<(u16, String)>> = HashMap::default();
    let mut methods: HashMap<u32, Vec<(u16, String)>> = HashMap::default();
    for i in 1..=l.rows(42) {
        let Some(r) = l.row(42, i) else { continue };
        let mut p = 0;
        let Some(number) = u16at(r, &mut p) else {
            continue;
        };
        let _ = u16at(r, &mut p);
        let Some(owner) = index(r, &mut p, coded_size(&l.rows, &[2, 6], 1)) else {
            continue;
        };
        let Some(name) = str_index(r, &mut p, l.heap, strings, budget) else {
            continue;
        };
        if owner == 0 || name.is_empty() {
            continue;
        }
        if owner & 1 == 0 {
            types.entry(owner >> 1).or_default().push((number, name));
        } else {
            methods.entry(owner >> 1).or_default().push((number, name));
        }
    }
    let finish = |mut input: HashMap<u32, Vec<(u16, String)>>| {
        input
            .drain()
            .map(|(owner, mut values)| {
                values.sort_by_key(|(number, _)| *number);
                (owner, values.into_iter().map(|(_, name)| name).collect())
            })
            .collect()
    };
    GenericParameters {
        types: finish(types),
        methods: finish(methods),
    }
}
fn interfaces_for(
    l: &TableLayout<'_>,
    types: &[TypeRow],
    type_refs: &[TypeRefRow],
    type_specs: &[TypeSpecRow],
) -> (HashMap<u32, Vec<DecodedType>>, HashSet<u32>) {
    let mut out = HashMap::default();
    let mut incomplete = HashSet::default();
    for i in 1..=l.rows(9) {
        let Some(r) = l.row(9, i) else { continue };
        let mut p = 0;
        let Some(owner) = index(r, &mut p, index_size(types.len() as u32)) else {
            continue;
        };
        let Some(interface) = index(r, &mut p, coded_size(&l.rows, &[2, 1, 27], 2)) else {
            incomplete.insert(owner);
            continue;
        };
        if let Some(value) = resolve_typedef_or_ref_type(interface, types, type_refs, type_specs) {
            if !matches!(&value, DecodedType::Named { name, .. } if !name.is_empty()) {
                incomplete.insert(owner);
            }
            out.entry(owner).or_insert_with(Vec::new).push(value);
        } else {
            incomplete.insert(owner);
        }
    }
    (out, incomplete)
}
fn full_type_name(
    index: u32,
    row: &TypeRow,
    all: &[TypeRow],
    nested: &HashMap<u32, u32>,
) -> String {
    let mut parts = vec![row.name.clone()];
    let mut namespace = row.namespace.clone();
    let mut current = index;
    for _ in 0..64 {
        let Some(owner) = nested.get(&current).copied() else {
            break;
        };
        let Some(owner_row) = all.get(owner.saturating_sub(1) as usize) else {
            return String::new();
        };
        parts.push(owner_row.name.clone());
        namespace = owner_row.namespace.clone();
        current = owner;
    }
    if nested.contains_key(&current) {
        return String::new();
    }
    parts.reverse();
    if namespace.is_empty() {
        parts.join(".")
    } else {
        format!("{}.{}", namespace, parts.join("."))
    }
}
fn resolve_typedef_or_ref_type(
    value: u32,
    types: &[TypeRow],
    type_refs: &[TypeRefRow],
    type_specs: &[TypeSpecRow],
) -> Option<DecodedType> {
    resolve_typedef_or_ref_type_at_depth(
        value,
        types,
        type_refs,
        type_specs,
        MAX_SIGNATURE_DEPTH,
        0,
    )
}
fn resolve_typedef_or_ref_type_at_depth(
    value: u32,
    types: &[TypeRow],
    type_refs: &[TypeRefRow],
    type_specs: &[TypeSpecRow],
    max_signature_depth: usize,
    depth: usize,
) -> Option<DecodedType> {
    if depth >= max_signature_depth {
        return None;
    }
    let tag = value & 3;
    let index = (value >> 2) as usize;
    // ECMA-335 II.24.2.6: every TypeDefOrRef row index is 1-based, so index 0
    // is the nil token and means "no type here". An interface's `Extends` and
    // `System.Object`'s own are both nil. Without this guard `saturating_sub`
    // folds the nil token onto row 1, which is the `<Module>` pseudo-type that
    // holds an assembly's global functions -- so every interface appeared to
    // extend `<Module>`, and a supertype walk chased a link that does not
    // exist.
    if index == 0 {
        return None;
    }
    match tag {
        0 => types
            .get(index.saturating_sub(1))
            .map(|r| DecodedType::Named {
                name: if r.namespace.is_empty() {
                    r.name.clone()
                } else {
                    format!("{}.{}", r.namespace, r.name)
                },
                arguments: Vec::new(),
            }),
        1 => {
            let name = type_ref_name(index, type_refs);
            (!name.is_empty()).then(|| DecodedType::Named {
                name,
                arguments: Vec::new(),
            })
        }
        2 => {
            let spec = type_specs.get(index.saturating_sub(1))?;
            let mut cursor = 0;
            decode_type_at_depth(
                &spec.sig,
                &mut cursor,
                types,
                type_refs,
                type_specs,
                max_signature_depth,
                depth + 1,
            )
        }
        _ => None,
    }
}
fn type_ref_name(index: usize, type_refs: &[TypeRefRow]) -> String {
    let mut current = index;
    let mut names = Vec::new();
    for _ in 0..type_refs.len() {
        let Some(row) = type_refs.get(current.saturating_sub(1)) else {
            return String::new();
        };
        names.push(row.name.clone());
        if row.scope & 3 != 3 {
            names.reverse();
            return if row.namespace.is_empty() {
                names.join(".")
            } else {
                format!("{}.{}", row.namespace, names.join("."))
            };
        }
        current = (row.scope >> 2) as usize;
    }
    String::new()
}
fn type_visibility(flags: u32) -> CSharpVisibility {
    match flags & 7 {
        1 | 2 => CSharpVisibility::Public,
        3 => CSharpVisibility::Private,
        4 => CSharpVisibility::Protected,
        5 => CSharpVisibility::Internal,
        6 => CSharpVisibility::ProtectedAndInternal,
        7 => CSharpVisibility::ProtectedOrInternal,
        _ => CSharpVisibility::Internal,
    }
}
fn member_visibility(flags: u16) -> CSharpVisibility {
    match flags & 7 {
        1 => CSharpVisibility::Private,
        2 => CSharpVisibility::ProtectedAndInternal,
        3 => CSharpVisibility::Internal,
        4 => CSharpVisibility::Protected,
        5 => CSharpVisibility::ProtectedOrInternal,
        6 => CSharpVisibility::Public,
        _ => CSharpVisibility::Private,
    }
}
fn decode_signature(
    blob: &[u8],
    method: bool,
    types: &[TypeRow],
    type_refs: &[TypeRefRow],
    type_specs: &[TypeSpecRow],
    max_signature_depth: usize,
) -> Option<(Option<DecodedType>, Vec<DecodedType>, usize)> {
    let mut p = 0;
    let header = blob.get(p).copied()?;
    p += 1;
    let generic = if header & 0x10 != 0 {
        compressed(blob, &mut p)? as usize
    } else {
        0
    };
    let count = if method || header & 0x0f == 0x08 {
        compressed(blob, &mut p)? as usize
    } else {
        0
    };
    if count > MAX_SIGNATURE_PARAMETERS || count > blob.len().saturating_sub(p) {
        return None;
    }
    let ret = Some(decode_type(
        blob,
        &mut p,
        types,
        type_refs,
        type_specs,
        max_signature_depth,
    )?);
    let mut params = Vec::new();
    for _ in 0..count {
        params.push(decode_type(
            blob,
            &mut p,
            types,
            type_refs,
            type_specs,
            max_signature_depth,
        )?);
    }
    Some((ret, params, generic))
}
fn decode_type(
    blob: &[u8],
    p: &mut usize,
    types: &[TypeRow],
    type_refs: &[TypeRefRow],
    type_specs: &[TypeSpecRow],
    max_signature_depth: usize,
) -> Option<DecodedType> {
    decode_type_at_depth(
        blob,
        p,
        types,
        type_refs,
        type_specs,
        max_signature_depth,
        0,
    )
}
fn decode_type_at_depth(
    blob: &[u8],
    p: &mut usize,
    types: &[TypeRow],
    type_refs: &[TypeRefRow],
    type_specs: &[TypeSpecRow],
    max_signature_depth: usize,
    depth: usize,
) -> Option<DecodedType> {
    if depth >= max_signature_depth {
        return None;
    }
    let element = *blob.get(*p)?;
    *p += 1;
    let primitive = match element {
        0x01 => return Some(DecodedType::Void),
        0x02 => "System.Boolean",
        0x03 => "System.Char",
        0x04 => "System.SByte",
        0x05 => "System.Byte",
        0x06 => "System.Int16",
        0x07 => "System.UInt16",
        0x08 => "System.Int32",
        0x09 => "System.UInt32",
        0x0a => "System.Int64",
        0x0b => "System.UInt64",
        0x0c => "System.Single",
        0x0d => "System.Double",
        0x0e => "System.String",
        0x18 => "System.IntPtr",
        0x19 => "System.UIntPtr",
        0x1c => "System.Object",
        _ => "",
    };
    if !primitive.is_empty() {
        return Some(DecodedType::Named {
            name: primitive.to_owned(),
            arguments: Vec::new(),
        });
    }
    match element {
        0x0f => decode_type_at_depth(
            blob,
            p,
            types,
            type_refs,
            type_specs,
            max_signature_depth,
            depth + 1,
        )
        .map(Box::new)
        .map(DecodedType::Pointer),
        0x10 => decode_type_at_depth(
            blob,
            p,
            types,
            type_refs,
            type_specs,
            max_signature_depth,
            depth + 1,
        )
        .map(Box::new)
        .map(DecodedType::ByRef),
        0x1d => decode_type_at_depth(
            blob,
            p,
            types,
            type_refs,
            type_specs,
            max_signature_depth,
            depth + 1,
        )
        .map(Box::new)
        .map(|element| DecodedType::Array { element, rank: 1 }),
        0x11 | 0x12 => resolve_typedef_or_ref_type_at_depth(
            compressed(blob, p)?,
            types,
            type_refs,
            type_specs,
            max_signature_depth,
            depth + 1,
        ),
        0x13 => compressed(blob, p).map(|index| DecodedType::TypeParameter {
            method: false,
            index: index as usize,
        }),
        0x1e => compressed(blob, p).map(|index| DecodedType::TypeParameter {
            method: true,
            index: index as usize,
        }),
        0x14 => {
            let inner = decode_type_at_depth(
                blob,
                p,
                types,
                type_refs,
                type_specs,
                max_signature_depth,
                depth + 1,
            )?;
            let rank = compressed(blob, p)?;
            if rank as usize > MAX_ARRAY_RANK {
                return None;
            }
            let sizes = compressed(blob, p)?;
            if sizes as usize > MAX_ARRAY_RANK {
                return None;
            }
            for _ in 0..sizes {
                compressed(blob, p)?;
            }
            let lowers = compressed(blob, p)?;
            if lowers as usize > MAX_ARRAY_RANK {
                return None;
            }
            for _ in 0..lowers {
                compressed(blob, p)?;
            }
            Some(DecodedType::Array {
                element: Box::new(inner),
                rank: rank as usize,
            })
        }
        0x15 => {
            let _ = blob.get(*p)?;
            *p += 1;
            let base = resolve_typedef_or_ref_type_at_depth(
                compressed(blob, p)?,
                types,
                type_refs,
                type_specs,
                max_signature_depth,
                depth + 1,
            )?;
            let count = compressed(blob, p)?;
            let mut arguments = Vec::new();
            for _ in 0..count {
                arguments.push(decode_type_at_depth(
                    blob,
                    p,
                    types,
                    type_refs,
                    type_specs,
                    max_signature_depth,
                    depth + 1,
                )?);
            }
            let DecodedType::Named { name, .. } = base else {
                return None;
            };
            Some(DecodedType::Named { name, arguments })
        }
        0x1f | 0x20 => {
            compressed(blob, p)?;
            decode_type_at_depth(
                blob,
                p,
                types,
                type_refs,
                type_specs,
                max_signature_depth,
                depth + 1,
            )
        }
        _ => None,
    }
}
fn compressed(bytes: &[u8], p: &mut usize) -> Option<u32> {
    let first = *bytes.get(*p)?;
    *p += 1;
    if first & 0x80 == 0 {
        return Some(first as u32);
    }
    if first & 0xc0 == 0x80 {
        let second = *bytes.get(*p)?;
        *p += 1;
        return Some((((first & 0x3f) as u32) << 8) | second as u32);
    }
    if first & 0xe0 == 0xc0 {
        let rest = take(bytes, p, 3)?;
        return Some(
            (((first & 0x1f) as u32) << 24)
                | ((rest[0] as u32) << 16)
                | ((rest[1] as u32) << 8)
                | rest[2] as u32,
        );
    }
    None
}
fn row_size(table: usize, rows: &[u32; 45], heap: u8) -> Option<usize> {
    let s = if heap & 1 != 0 { 4 } else { 2 };
    let g = if heap & 2 != 0 { 4 } else { 2 };
    let b = if heap & 4 != 0 { 4 } else { 2 };
    let ix = |t| index_size(rows[t]);
    let c = |tables: &[usize], bits| coded_size(rows, tables, bits);
    Some(match table {
        0 => 2 + s + g * 3,
        1 => c(&[0, 26, 35, 1], 2) + s * 2,
        2 => 4 + s * 2 + c(&[2, 1, 27], 2) + ix(4) + ix(6),
        3 => ix(4),
        4 => 2 + s + b,
        5 => ix(6),
        6 => 8 + s + b + ix(8),
        7 => ix(8),
        8 => 4 + s,
        9 => ix(2) + c(&[2, 1, 27], 2),
        10 => c(&[2, 1, 26, 6, 27], 3) + s + b,
        11 => 2 + c(&[4, 8, 23], 2) + b,
        12 => {
            c(
                &[
                    6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43,
                ],
                5,
            ) + c(&[6, 10], 3)
                + b
        }
        13 => c(&[4, 8], 1) + b,
        14 => 2 + c(&[2, 6, 32], 2) + b,
        15 => 2 + 4 + ix(2),
        16 => 4 + ix(4),
        17 => b,
        18 => ix(2) + ix(20),
        19 => ix(20),
        20 => 2 + s + c(&[2, 1, 27], 2),
        21 => ix(2) + ix(23),
        22 => ix(23),
        23 => 2 + s + b,
        24 => 2 + ix(6) + c(&[20, 23], 1),
        25 => ix(2) + c(&[6, 10], 1) * 2,
        26 => s,
        27 => b,
        28 => 2 + c(&[4, 6], 1) + s + ix(26),
        29 => 4 + ix(4),
        30 => 8,
        31 => 4,
        32 => 16 + b + s * 2,
        33 => 4,
        34 => 12,
        35 => 12 + b + s * 2 + b,
        36 => 4 + ix(35),
        37 => 12 + ix(35),
        38 => 4 + s + b,
        39 => 8 + s * 2 + c(&[38, 35, 39], 2),
        40 => 8 + s + c(&[38, 35, 39], 2),
        41 => ix(2) * 2,
        42 => 4 + c(&[2, 6], 1) + s,
        43 => c(&[6, 10], 1) + b,
        44 => ix(42) + c(&[2, 1, 27], 2),
        _ => return None,
    })
}
fn index_size(rows: u32) -> usize {
    if rows < 0x10000 { 2 } else { 4 }
}
fn coded_size(rows: &[u32; 45], tables: &[usize], bits: u32) -> usize {
    if tables.iter().any(|&t| rows[t] >= (1 << (16 - bits))) {
        4
    } else {
        2
    }
}
fn take<'a>(bytes: &'a [u8], p: &mut usize, n: usize) -> Option<&'a [u8]> {
    let out = bytes.get(*p..p.checked_add(n)?)?;
    *p += n;
    Some(out)
}
fn u16at(b: &[u8], p: &mut usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        brokk_bifrost_analysis::analyzer::common::take_little_endian_array::<2>(b, p)?,
    ))
}
fn u32at(b: &[u8], p: &mut usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        brokk_bifrost_analysis::analyzer::common::take_little_endian_array::<4>(b, p)?,
    ))
}
fn u64at(b: &[u8], p: &mut usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        brokk_bifrost_analysis::analyzer::common::take_little_endian_array::<8>(b, p)?,
    ))
}
fn index(b: &[u8], p: &mut usize, size: usize) -> Option<u32> {
    if size == 2 {
        u16at(b, p).map(u32::from)
    } else {
        u32at(b, p)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MetadataDecodeFailure {
    Invalid,
    BudgetExhausted,
    Cancelled,
}

impl MetadataDecodeFailure {
    fn diagnostic(self) -> ProducerDiagnostic {
        let (code, message) = match self {
            Self::Invalid => (
                "csharp.metadata.invalid",
                "artifact does not contain supported bounded CLI metadata",
            ),
            Self::BudgetExhausted => (
                "csharp.metadata.budget",
                ".NET assembly metadata decoding exceeded its row or heap budget",
            ),
            Self::Cancelled => (
                "artifact.cancelled",
                ".NET assembly production was cancelled",
            ),
        };
        ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Error,
            source_entry: None,
            code: code.to_owned(),
            location: None,
            declaration: None,
            message: message.to_owned(),
        }
    }
}

struct MetadataDecodeBudget {
    remaining_bytes: usize,
    failure: Option<MetadataDecodeFailure>,
}

impl Default for MetadataDecodeBudget {
    fn default() -> Self {
        Self {
            remaining_bytes: MAX_DECODED_METADATA_BYTES,
            failure: None,
        }
    }
}

impl MetadataDecodeBudget {
    fn consume(&mut self, bytes: usize) -> Option<()> {
        let Some(remaining) = self.remaining_bytes.checked_sub(bytes) else {
            self.failure = Some(MetadataDecodeFailure::BudgetExhausted);
            return None;
        };
        self.remaining_bytes = remaining;
        Some(())
    }

    fn finish<T>(
        self,
        decoded: Option<T>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<T, MetadataDecodeFailure> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(MetadataDecodeFailure::Cancelled);
        }
        // Optional malformed rows may be omitted, but a resource failure must
        // survive even when the surrounding decoder otherwise succeeds.
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        decoded.ok_or(MetadataDecodeFailure::Invalid)
    }
}

fn str_index(
    b: &[u8],
    p: &mut usize,
    heap: u8,
    strings: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<String> {
    let idx = index(b, p, if heap & 1 != 0 { 4 } else { 2 })? as usize;
    if idx == 0 {
        return Some(String::new());
    }
    let end = strings.get(idx..)?.iter().position(|v| *v == 0)? + idx;
    budget.consume(end.saturating_sub(idx))?;
    std::str::from_utf8(strings.get(idx..end)?)
        .ok()
        .map(str::to_string)
}
fn blob_index(
    b: &[u8],
    p: &mut usize,
    heap: u8,
    blobs: &[u8],
    budget: &mut MetadataDecodeBudget,
) -> Option<Vec<u8>> {
    let idx = index(b, p, if heap & 4 != 0 { 4 } else { 2 })? as usize;
    if idx == 0 {
        return Some(Vec::new());
    }
    let mut start = idx;
    let len = compressed(blobs, &mut start)? as usize;
    budget.consume(len)?;
    blobs
        .get(start..start.checked_add(len)?)
        .map(ToOwned::to_owned)
}

/// Owns the index while handing out the selected type borrows.
pub struct CSharpTypeCandidates {
    index: Arc<CSharpExternalDeclarationIndex>,
    reference: String,
    namespace: String,
    usings: Vec<String>,
    aliases: Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, String>>>,
}
impl CSharpTypeCandidates {
    pub(crate) fn index(&self) -> &CSharpExternalDeclarationIndex {
        &self.index
    }

    pub(crate) fn new(
        index: Arc<CSharpExternalDeclarationIndex>,
        reference: String,
        namespace: String,
        usings: Vec<String>,
        aliases: Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, String>>>,
    ) -> Self {
        Self {
            index,
            reference,
            namespace,
            usings,
            aliases,
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = &CSharpExternalType> {
        self.index
            .resolve_in_file(
                &self.reference,
                &self.namespace,
                &self.usings,
                &self.aliases,
            )
            .into_iter()
    }
}

/// Owns the index while handing out the selected member borrows.
pub struct CSharpMemberCandidates {
    index: Arc<CSharpExternalDeclarationIndex>,
    owner: String,
    name: String,
}
impl CSharpMemberCandidates {
    pub(crate) fn new(
        index: Arc<CSharpExternalDeclarationIndex>,
        owner: String,
        name: String,
    ) -> Self {
        Self { index, owner, name }
    }
    pub fn iter(&self) -> impl Iterator<Item = &CSharpExternalMember> {
        self.index
            .members_named(&self.owner, &self.name)
            .into_iter()
    }
}
