//! Internal project topology (#2448): the build structure a workspace's own
//! build files declare.
//!
//! Bifrost had no model of a workspace's internal structure at all. Ownership
//! was a path prefix and a "source set" was a string window over `src/main`
//! and `src/test` path segments (`brokk_bifrost_core::analyzer::test_paths`).
//! Those heuristics remain, and they remain what they are: ranking inputs. A
//! topology row is different in kind. It is a statement about what the build
//! declares, so every entity and every edge here names the build files that
//! justify it, and a file whose owner no build file names is an explicit
//! [`FileOwnershipState::Unknown`] row rather than a guess from its path.
//! For Composer, the manifest establishes a project-scope dependency root:
//! the nearest enclosing manifest scopes PHP files without a compiler unit.
//!
//! Three things live here:
//!
//! - The vocabulary: [`TopologyEntity`], [`TopologyEdge`], [`FileOwnership`],
//!   and the provenance and completeness markers all three carry.
//! - The declared-support table ([`TopologySupport`]), which is the
//!   `X_Support`-sized-by-`Axis::COUNT` pattern from
//!   `brokk_bifrost_core::analyzer::structural::materialization`: an axis a
//!   provider does not name is explicitly unsupported, and an unsupported axis
//!   produces an incomplete topology rather than an empty one.
//! - The fold ([`WorkspaceTopology::fold`]) that combines what every applicable
//!   build model declares into one workspace answer.
//!
//! The `BuildModelProvider` seam one build ecosystem implements, and the
//! `workspace_topology` entry point that runs every provider, are assembly in
//! `crate::analyzer::languages`: a provider reads the analyzer's stored rows,
//! and this module sits below the analyzer in the crate layering (#4452). The
//! providers themselves live with their ecosystem (the Maven reader is
//! `crate::analyzer::jvm::topology`, the Cargo reader
//! `crate::analyzer::rust::topology`).

use crate::hash::HashMap;
use std::path::{Path, PathBuf};

use crate::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};

const TOPOLOGY_EDGE_DOMAIN: &[u8] = b"bifrost.topology.edge.v2";

/// Stable identity of a build-model entity, distinct from its display name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TopologyEntityId(String);

impl TopologyEntityId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for TopologyEntityId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The build system whose semantics define an entity's coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TopologyBuildSystem {
    Maven,
    Gradle,
    Sbt,
    Cargo,
    Composer,
    NuGet,
    Go,
    Npm,
    Python,
    RubyGems,
}

impl TopologyBuildSystem {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Maven => "maven",
            Self::Gradle => "gradle",
            Self::Sbt => "sbt",
            Self::Cargo => "cargo",
            Self::Composer => "composer",
            Self::NuGet => "nuget",
            Self::Go => "go",
            Self::Npm => "npm",
            Self::Python => "python",
            Self::RubyGems => "rubygems",
        }
    }

    /// Directory-owned projects keep their identity when build or lock files change.
    /// NuGet needs the project file to distinguish projects in the same directory.
    pub const fn includes_manifest_in_identity(self) -> bool {
        match self {
            Self::NuGet => true,
            Self::Maven
            | Self::Gradle
            | Self::Sbt
            | Self::Cargo
            | Self::Composer
            | Self::Go
            | Self::Npm
            | Self::Python
            | Self::RubyGems => false,
        }
    }
}

/// A normalized relative path; missing and the workspace root are distinct.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CanonicalRelPath {
    Missing,
    WorkspaceRoot,
    Components(Vec<String>),
}

impl CanonicalRelPath {
    /// Reject paths whose spelling cannot be carried without losing identity.
    pub fn new(path: Option<&Path>) -> Option<Self> {
        let Some(path) = path else {
            return Some(Self::Missing);
        };
        let mut components = Vec::new();
        for component in path.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(name) => components.push(name.to_str()?.to_owned()),
                _ => return None,
            }
        }
        Some(if components.is_empty() {
            Self::WorkspaceRoot
        } else {
            Self::Components(components)
        })
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Missing | Self::WorkspaceRoot => true,
            Self::Components(parts) => {
                !parts.is_empty()
                    && parts.iter().all(|part| {
                        let mut components = Path::new(part).components();
                        matches!(components.next(), Some(std::path::Component::Normal(name)) if name == part.as_str())
                            && components.next().is_none()
                    })
            }
        }
    }

    fn hash_into(&self, hash: &mut CanonicalHasher) {
        match self {
            Self::Missing => hash.field("path-kind", b"missing"),
            Self::WorkspaceRoot => hash.field("path-kind", b"workspace-root"),
            Self::Components(components) => {
                hash.field("path-kind", b"components");
                hash.sequence("components", components, |hash, part| {
                    hash.value(part.as_bytes())
                });
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetKindTag {
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TopologyDefiningLocation {
    Project {
        root: CanonicalRelPath,
        manifest: Option<CanonicalRelPath>,
    },
    Target {
        project_id: TopologyEntityId,
        target_kind: TargetKindTag,
    },
    SourceSet {
        target_id: TopologyEntityId,
        source_root: CanonicalRelPath,
    },
}

/// Produce the same ID at every topology and dependency-evidence construction site.
pub fn topology_entity_id(
    system: TopologyBuildSystem,
    kind: TopologyEntityKind,
    location: &TopologyDefiningLocation,
    name: &str,
) -> Option<TopologyEntityId> {
    let mut hash = CanonicalHasher::new(b"bifrost.topology.entity.v2");
    hash.field("system", system.tag().as_bytes());
    hash.field("kind", kind.label().as_bytes());
    match location {
        TopologyDefiningLocation::Project { root, manifest } => {
            if (matches!(
                system,
                TopologyBuildSystem::Cargo
                    | TopologyBuildSystem::Composer
                    | TopologyBuildSystem::RubyGems
                    | TopologyBuildSystem::NuGet
            ) && !name.is_empty())
                || (system == TopologyBuildSystem::Go
                    && kind == TopologyEntityKind::Workspace
                    && !name.is_empty())
                || manifest.is_some() != system.includes_manifest_in_identity()
                || !root.is_valid()
                || manifest.as_ref().is_some_and(|path| {
                    !path.is_valid()
                        || matches!(
                            path,
                            CanonicalRelPath::Missing | CanonicalRelPath::WorkspaceRoot
                        )
                })
                || !matches!(
                    kind,
                    TopologyEntityKind::Workspace | TopologyEntityKind::BuildProject
                )
            {
                return None;
            }
            hash.field("location", b"project");
            root.hash_into(&mut hash);
            if let Some(manifest) = manifest {
                hash.field("manifest", b"present");
                manifest.hash_into(&mut hash);
            } else {
                hash.field("manifest", b"absent");
            }
        }
        TopologyDefiningLocation::Target {
            project_id,
            target_kind,
        } => {
            if kind != TopologyEntityKind::Target
                || matches!(target_kind, TargetKindTag::Default) && !name.is_empty()
            {
                return None;
            }
            hash.field("location", b"target");
            hash.field("project", project_id.as_str().as_bytes());
            hash.field(
                "target-kind",
                match target_kind {
                    TargetKindTag::Default => b"default",
                },
            );
        }
        TopologyDefiningLocation::SourceSet {
            target_id,
            source_root,
        } => {
            if kind != TopologyEntityKind::SourceSet || !source_root.is_valid() {
                return None;
            }
            hash.field("location", b"source-set");
            hash.field("target", target_id.as_str().as_bytes());
            source_root.hash_into(&mut hash);
        }
    }
    hash.field("name", name.as_bytes());
    Some(TopologyEntityId(lower_hex_string(&hash.finish())))
}

/// What kind of build-model object one topology entity is.
///
/// The vocabulary is the union the supported ecosystems need, not one
/// ecosystem's spelling: a Maven reactor project and a Gradle subproject are
/// both [`TopologyEntityKind::BuildProject`], and the artifact each produces is
/// a [`TopologyEntityKind::Target`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TopologyEntityKind {
    /// The whole workspace: the root the build system is invoked at.
    Workspace,
    /// One project the build system evaluates (a Maven reactor project, a
    /// Gradle subproject).
    BuildProject,
    /// One artifact a build project produces, and the unit an architecture
    /// policy names.
    Target,
    /// A grouping a build system exposes above targets and below the
    /// workspace, where it has one.
    Module,
    /// One compilation input set of a target (Maven's `src/main` and
    /// `src/test`, a Gradle source set).
    SourceSet,
    /// One named resolution scope of a build project (a Gradle configuration).
    Configuration,
}

impl TopologyEntityKind {
    /// The published value domain of the `kind` row field (#2515).
    pub const LABELS: &'static [&'static str] = &[
        "workspace",
        "build_project",
        "target",
        "module",
        "source_set",
        "configuration",
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::BuildProject => "build_project",
            Self::Target => "target",
            Self::Module => "module",
            Self::SourceSet => "source_set",
            Self::Configuration => "configuration",
        }
    }
}

/// Why one build file justifies an entity or an edge.
///
/// Every variant names a statement a build file actually makes. There is no
/// variant for "the path looked like it": a producer that cannot attribute a
/// fact to a build file must not record the fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TopologyProvenanceKind {
    /// The build file exists and declares this project's own coordinate.
    ProjectDeclaration,
    /// The build file lists this project as one of its children.
    ModuleList,
    /// The build file declares this dependency.
    DependencyDeclaration,
    /// The build model this build file selects fixes this directory's role.
    /// Maven's default lifecycle compiles `src/main/java` and tests
    /// `src/test/java`; recording the pom that selects that lifecycle is what
    /// separates this from reading the same two segments off an arbitrary
    /// path.
    BuildModelLayout,
}

impl TopologyProvenanceKind {
    pub const LABELS: &'static [&'static str] = &[
        "project_declaration",
        "module_list",
        "dependency_declaration",
        "build_model_layout",
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::ProjectDeclaration => "project_declaration",
            Self::ModuleList => "module_list",
            Self::DependencyDeclaration => "dependency_declaration",
            Self::BuildModelLayout => "build_model_layout",
        }
    }
}

/// One build file, and the statement it makes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TopologyProvenance {
    /// Workspace-relative path of the build file.
    pub build_file: PathBuf,
    pub kind: TopologyProvenanceKind,
}

impl TopologyProvenance {
    pub fn new(build_file: impl Into<PathBuf>, kind: TopologyProvenanceKind) -> Self {
        let build_file = build_file.into();
        debug_assert!(
            build_file.is_relative(),
            "topology provenance must name a workspace-relative build file: {}",
            build_file.display()
        );
        Self { build_file, kind }
    }
}

/// Whether the build evidence behind a row was read in full.
///
/// `Incomplete` is the honest answer whenever a producer could not read a build
/// file it knows exists, an axis is unsupported for the workspace's ecosystem,
/// or no build file was found at all. A policy that concludes from the absence
/// of an edge must consult this, which is the whole reason it travels on the
/// row instead of on the run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TopologyCompleteness {
    Complete,
    #[default]
    Incomplete,
}

impl TopologyCompleteness {
    pub const LABELS: &'static [&'static str] = &["complete", "incomplete"];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
        }
    }

    pub const fn is_complete(self) -> bool {
        matches!(self, Self::Complete)
    }

    /// The meet of two completeness markers: incomplete wins.
    pub const fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Complete, Self::Complete) => Self::Complete,
            _ => Self::Incomplete,
        }
    }
}

/// One object the build declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyEntity {
    id: TopologyEntityId,
    pub kind: TopologyEntityKind,
    /// The display name the build declares; names can repeat across projects.
    pub name: String,
    /// The entity that owns this one, where the build model gives it one: the
    /// target a source set compiles into, the build project a target belongs
    /// to.
    pub owner_id: Option<TopologyEntityId>,
    /// Workspace-relative root directory, where the build model gives the
    /// entity one.
    pub root: Option<PathBuf>,
    pub provenance: Vec<TopologyProvenance>,
    pub completeness: TopologyCompleteness,
}

/// Public attributes supplied to the checked entity constructor.
#[derive(Debug, Clone)]
pub struct TopologyEntityAttributes {
    pub kind: TopologyEntityKind,
    pub name: String,
    pub owner_id: Option<TopologyEntityId>,
    pub root: Option<PathBuf>,
    pub provenance: Vec<TopologyProvenance>,
    pub completeness: TopologyCompleteness,
}

impl TopologyEntity {
    /// Construct the identity and its links together; reject a mismatched owner.
    pub fn new(
        system: TopologyBuildSystem,
        location: &TopologyDefiningLocation,
        identity_name: &str,
        attributes: TopologyEntityAttributes,
    ) -> Option<Self> {
        if matches!(location, TopologyDefiningLocation::Project { .. })
            && matches!(
                system,
                TopologyBuildSystem::Maven | TopologyBuildSystem::Gradle | TopologyBuildSystem::Sbt
            )
            && identity_name != attributes.name
        {
            return None;
        }
        let id = topology_entity_id(system, attributes.kind, location, identity_name)?;
        let root = CanonicalRelPath::new(attributes.root.as_deref())?;
        match location {
            TopologyDefiningLocation::Project { root: expected, .. }
            | TopologyDefiningLocation::SourceSet {
                source_root: expected,
                ..
            } if &root != expected => return None,
            _ => {}
        }
        let expected_owner = match location {
            TopologyDefiningLocation::Target { project_id, .. } => Some(project_id),
            TopologyDefiningLocation::SourceSet { target_id, .. } => Some(target_id),
            TopologyDefiningLocation::Project { .. } => attributes.owner_id.as_ref(),
        };
        if attributes.owner_id.as_ref() != expected_owner {
            return None;
        }
        Some(Self {
            id,
            kind: attributes.kind,
            name: attributes.name,
            owner_id: attributes.owner_id,
            root: attributes.root,
            provenance: attributes.provenance,
            completeness: attributes.completeness,
        })
    }

    pub fn id(&self) -> &TopologyEntityId {
        &self.id
    }

    /// Construct a project or workspace from its project-relative location.
    pub fn project(
        system: TopologyBuildSystem,
        manifest: Option<&Path>,
        identity_name: &str,
        attributes: TopologyEntityAttributes,
    ) -> Option<Self> {
        let location = TopologyDefiningLocation::Project {
            root: CanonicalRelPath::new(attributes.root.as_deref())?,
            manifest: match manifest {
                Some(path) => Some(CanonicalRelPath::new(Some(path))?),
                None => None,
            },
        };
        Self::new(system, &location, identity_name, attributes)
    }
}

pub use crate::analyzer::semantic::topology::DependencyScope;

/// One declared dependency between two entities of the same workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyEdge {
    pub from_id: TopologyEntityId,
    pub to_id: TopologyEntityId,
    /// Name of the depending entity.
    pub from: String,
    /// Name of the depended-on entity.
    pub to: String,
    pub kind: DependencyScope,
    pub provenance: Vec<TopologyProvenance>,
    pub completeness: TopologyCompleteness,
}

impl TopologyEdge {
    /// The stable identity of this edge, including the build file that
    /// declares it: two build files declaring the same dependency are two
    /// pieces of evidence, and a finding anchors on one of them.
    pub fn id(&self) -> String {
        let mut hasher = CanonicalHasher::new(TOPOLOGY_EDGE_DOMAIN);
        hasher.field("from", self.from_id.as_str().as_bytes());
        hasher.field("to", self.to_id.as_str().as_bytes());
        hasher.field("kind", self.kind.label().as_bytes());
        hasher.sequence("provenance", &self.provenance, |hasher, entry| {
            hasher.field("build_file", entry.build_file.to_string_lossy().as_bytes());
            hasher.field("kind", entry.kind.label().as_bytes());
        });
        lower_hex_string(&hasher.finish())
    }

    /// The build file a finding on this edge anchors to.
    pub fn anchor(&self) -> Option<&Path> {
        self.provenance
            .first()
            .map(|entry| entry.build_file.as_path())
    }
}

/// What the build says about which source set and target one file belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileOwnershipState {
    /// Exactly one source set of one target claims the file.
    Owned,
    /// More than one declared source set claims the file, and the build model
    /// does not say which compiles it.
    Ambiguous,
    /// No build file this producer read claims the file. This is a statement
    /// about the evidence, never a fallback derived from the path.
    Unknown,
    /// The producer knows the file is a source of its ecosystem but cannot say
    /// which build project compiles it: a Rust file outside every Cargo
    /// target, for one. Unlike [`FileOwnershipState::Unknown`] in a complete
    /// topology, this is never a proven absence.
    Unresolved,
}

impl FileOwnershipState {
    pub const LABELS: &'static [&'static str] = &["owned", "ambiguous", "unknown", "unresolved"];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Owned => "owned",
            Self::Ambiguous => "ambiguous",
            Self::Unknown => "unknown",
            Self::Unresolved => "unresolved",
        }
    }
}

/// The `file -> source set -> target` relation for one workspace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOwnership {
    /// Workspace-relative path.
    pub file: PathBuf,
    pub source_set: Option<String>,
    pub target: Option<String>,
    pub source_set_id: Option<TopologyEntityId>,
    pub target_id: Option<TopologyEntityId>,
    pub state: FileOwnershipState,
}

/// The build-model provider responsible for a topology contribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TopologyProvider {
    Composer,
    Cargo,
    Jvm,
}

impl TopologyProvider {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Composer => "Composer",
            Self::Cargo => "Cargo",
            Self::Jvm => "JVM",
        }
    }
}

/// A provider's original claims and the completeness of their evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyProviderContribution {
    pub provider: TopologyProvider,
    pub support: TopologySupport,
    pub completeness: TopologyCompleteness,
    pub provider_failed: bool,
    pub has_identity_collision: bool,
}

impl FileOwnership {
    /// The row for a file no build file claims. Its own state says so; there is
    /// no path-shaped guess behind it.
    pub fn unknown(file: impl Into<PathBuf>) -> Self {
        Self::unowned(file, FileOwnershipState::Unknown)
    }

    /// The row for a file with no single owner, in the given non-owned state.
    pub fn unowned(file: impl Into<PathBuf>, state: FileOwnershipState) -> Self {
        debug_assert_ne!(state, FileOwnershipState::Owned);
        Self {
            file: file.into(),
            source_set: None,
            target: None,
            source_set_id: None,
            target_id: None,
            state,
        }
    }
}

macro_rules! topology_axes {
    ($($variant:ident => $label:literal: $description:literal),+ $(,)?) => {
        /// One axis of the build model a provider either answers from build
        /// evidence or declares unsupported.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum TopologyAxis {
            $($variant,)+
        }

        pub const ALL_TOPOLOGY_AXES: &[TopologyAxis] = &[$(TopologyAxis::$variant,)+];

        impl TopologyAxis {
            pub const COUNT: usize = ALL_TOPOLOGY_AXES.len();

            pub const LABELS: &'static [&'static str] = &[$($label,)+];

            pub const fn index(self) -> usize {
                self as usize
            }

            pub const fn label(self) -> &'static str {
                match self {
                    $(TopologyAxis::$variant => $label,)+
                }
            }

            pub const fn description(self) -> &'static str {
                match self {
                    $(TopologyAxis::$variant => $description,)+
                }
            }
        }
    };
}

topology_axes! {
    BuildProjects => "build_projects":
        "The projects the build evaluates, each justified by its own build file.",
    Targets => "targets":
        "The artifacts the build projects produce.",
    SourceSets => "source_sets":
        "The compilation input sets of each target.",
    TargetDependencies => "target_dependencies":
        "The declared dependencies between targets of this workspace, with their scope.",
    FileOwnership => "file_ownership":
        "Which source set, and so which target, compiles each workspace file.",
    Configurations => "configurations":
        "The named resolution scopes of each build project.",
}

/// Whether a provider answers one topology axis from build evidence.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AxisSupport {
    Supported,
    #[default]
    Unsupported,
}

impl AxisSupport {
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Supported)
    }
}

/// A total topology-axis support table. Every axis a provider does not name
/// explicitly is explicitly unsupported, so a new axis cannot silently inherit
/// "supported" from a provider that has never seen it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologySupport {
    support: [AxisSupport; TopologyAxis::COUNT],
}

impl Default for TopologySupport {
    fn default() -> Self {
        Self::NONE
    }
}

impl TopologySupport {
    /// The all-unsupported table. Providers build their own by chaining
    /// [`TopologySupport::supported`] off this in a `const` initializer.
    pub const NONE: Self = Self {
        support: [AxisSupport::Unsupported; TopologyAxis::COUNT],
    };

    pub const fn supported(mut self, axis: TopologyAxis) -> Self {
        self.support[axis.index()] = AxisSupport::Supported;
        self
    }

    pub const fn support(&self, axis: TopologyAxis) -> AxisSupport {
        self.support[axis.index()]
    }

    pub const fn is_supported(&self, axis: TopologyAxis) -> bool {
        self.support(axis).is_supported()
    }

    /// Iterate in the stable order declared by [`ALL_TOPOLOGY_AXES`].
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (TopologyAxis, AxisSupport)> + '_ {
        ALL_TOPOLOGY_AXES
            .iter()
            .map(|&axis| (axis, self.support(axis)))
    }
}

/// A reason topology rows were withheld instead of choosing a conflicting identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopologyDiagnostic {
    CollidingIdentity(TopologyEntityId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProviderOwnershipStorage {
    Unattributed,
    SingleProvider(usize),
    MultiProvider {
        row_owners: Vec<Option<usize>>,
        overlaps: Vec<(usize, FileOwnership)>,
    },
}

/// The build structure of one workspace, as one build ecosystem's build files
/// declare it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceTopology {
    entities: Vec<TopologyEntity>,
    entity_support: Vec<TopologySupport>,
    edges: Vec<TopologyEdge>,
    ownership: Vec<FileOwnership>,
    support: TopologySupport,
    completeness: TopologyCompleteness,
    provider_failed: bool,
    identity_collisions: Vec<TopologyEntityId>,
    diagnostics: Vec<TopologyDiagnostic>,
    provider_contributions: Vec<TopologyProviderContribution>,
    provider_ownership: ProviderOwnershipStorage,
}

impl WorkspaceTopology {
    pub fn new(
        entities: Vec<TopologyEntity>,
        edges: Vec<TopologyEdge>,
        ownership: Vec<FileOwnership>,
        support: TopologySupport,
        completeness: TopologyCompleteness,
    ) -> Self {
        let mut topology = Self {
            entity_support: vec![support.clone(); entities.len()],
            entities,
            edges,
            ownership,
            support,
            completeness,
            provider_failed: false,
            identity_collisions: Vec::new(),
            diagnostics: Vec::new(),
            provider_contributions: Vec::new(),
            provider_ownership: ProviderOwnershipStorage::Unattributed,
        };
        topology.enforce_identity_collisions(&[]);
        topology
    }

    pub fn mark_provider_failed(&mut self) {
        self.provider_failed = true;
        self.completeness = TopologyCompleteness::Incomplete;
    }

    pub fn provider_failed(&self) -> bool {
        self.provider_failed
    }

    /// The answer for a workspace this provider has no build evidence for: no
    /// rows, and incomplete. An empty topology is never clean, because "no
    /// declared dependency" and "no build file read" are different answers and
    /// only one of them lets a policy conclude from absence.
    pub fn incomplete(support: TopologySupport) -> Self {
        Self {
            entities: Vec::new(),
            entity_support: Vec::new(),
            edges: Vec::new(),
            ownership: Vec::new(),
            support,
            completeness: TopologyCompleteness::Incomplete,
            provider_failed: false,
            identity_collisions: Vec::new(),
            diagnostics: Vec::new(),
            provider_contributions: Vec::new(),
            provider_ownership: ProviderOwnershipStorage::Unattributed,
        }
    }

    /// The topology of a workspace as every build model that applies to it
    /// declares it, given each applicable provider's support table and answer.
    ///
    /// Providers are folded rather than selected: a polyglot workspace can
    /// carry two build models, and the union of what they declare is the
    /// workspace's structure. Completeness is the meet over the providers that
    /// apply, so one provider that found sources of its ecosystem but no build
    /// file it understands leaves the whole answer incomplete -- which is the
    /// point, because the missing model is exactly the evidence a policy would
    /// have concluded from. A provider with nothing of its ecosystem in the
    /// workspace does not apply and is not passed here, so a Cargo workspace is
    /// not incomplete for lacking a pom. A workspace no provider applies to is
    /// incomplete: nothing was read.
    /// Across providers, unknown rows yield to claims, identical claims collapse,
    /// and distinct claims become ambiguous. A single provider's rows remain
    /// unchanged. File order follows the first occurrence.
    pub fn fold<'a>(
        applied: impl IntoIterator<Item = (&'a TopologySupport, WorkspaceTopology)>,
    ) -> Self {
        Self::fold_inner(
            applied
                .into_iter()
                .map(|(support, topology)| (None, support, topology)),
        )
    }

    pub fn fold_providers<'a>(
        applied: impl IntoIterator<Item = (TopologyProvider, &'a TopologySupport, WorkspaceTopology)>,
    ) -> Self {
        Self::fold_inner(
            applied
                .into_iter()
                .map(|(provider, support, topology)| (Some(provider), support, topology)),
        )
    }

    fn fold_inner<'a>(
        applied: impl IntoIterator<
            Item = (
                Option<TopologyProvider>,
                &'a TopologySupport,
                WorkspaceTopology,
            ),
        >,
    ) -> Self {
        let mut iter = applied.into_iter();
        let Some(first) = iter.next() else {
            return Self::incomplete(TopologySupport::NONE);
        };
        let second = iter.next();
        if second.is_none() {
            let (provider, support, mut topology) = first;
            topology.entity_support = vec![support.clone(); topology.entities.len()];
            topology.support = support.clone();
            topology.provider_contributions.clear();
            topology.provider_ownership = if let Some(provider) = provider {
                topology
                    .provider_contributions
                    .push(TopologyProviderContribution {
                        provider,
                        support: support.clone(),
                        completeness: topology.completeness,
                        provider_failed: topology.provider_failed,
                        has_identity_collision: !topology.identity_collisions.is_empty(),
                    });
                ProviderOwnershipStorage::SingleProvider(0)
            } else {
                ProviderOwnershipStorage::Unattributed
            };
            let entity_provider = vec![provider.map(|_| 0); topology.entities.len()];
            topology.enforce_identity_collisions(&entity_provider);
            return topology;
        }
        let mut entities = Vec::new();
        let mut entity_support = Vec::new();
        let mut edges = Vec::new();
        let mut ownership_groups: Vec<Vec<(usize, Option<usize>, FileOwnership)>> = Vec::new();
        let mut ownership_index = HashMap::default();
        let mut support = TopologySupport::NONE;
        let mut completeness = TopologyCompleteness::Complete;
        let mut provider_failed = false;
        let mut identity_collisions = Vec::new();
        let mut provider_contributions = Vec::new();
        let mut entity_provider = Vec::new();
        for (provider_index, (provider, provider_support, topology)) in
            std::iter::once(first).chain(second).chain(iter).enumerate()
        {
            let contribution_index = provider.map(|_| provider_contributions.len());
            if let Some(provider) = provider {
                provider_contributions.push(TopologyProviderContribution {
                    provider,
                    support: provider_support.clone(),
                    completeness: topology.completeness,
                    provider_failed: topology.provider_failed,
                    has_identity_collision: !topology.identity_collisions.is_empty(),
                });
            }
            completeness = completeness.meet(topology.completeness);
            provider_failed |= topology.provider_failed;
            identity_collisions.extend(topology.identity_collisions);
            for (axis, axis_support) in provider_support.iter() {
                if axis_support.is_supported() {
                    support = support.supported(axis);
                }
            }
            entity_support.extend(std::iter::repeat_n(
                provider_support.clone(),
                topology.entities.len(),
            ));
            entity_provider.extend(std::iter::repeat_n(
                contribution_index,
                topology.entities.len(),
            ));
            entities.extend(topology.entities);
            edges.extend(topology.edges);
            for row in topology.ownership {
                let index = *ownership_index.entry(row.file.clone()).or_insert_with(|| {
                    ownership_groups.push(Vec::new());
                    ownership_groups.len() - 1
                });
                ownership_groups[index].push((provider_index, contribution_index, row));
            }
        }
        let mut ownership = Vec::new();
        let mut row_owners = Vec::new();
        let mut overlaps = Vec::new();
        for mut group in ownership_groups {
            if group.iter().all(|(provider, _, _)| *provider == group[0].0) {
                for (_, contribution, row) in group {
                    ownership.push(row);
                    row_owners.push(contribution);
                }
                continue;
            }
            let has_claim = group
                .iter()
                .any(|(_, _, row)| row.state != FileOwnershipState::Unknown);
            if has_claim {
                group.retain(|(_, _, row)| row.state != FileOwnershipState::Unknown);
            }
            if group.iter().all(|(provider, _, _)| *provider == group[0].0) {
                for (_, contribution, row) in group {
                    ownership.push(row);
                    row_owners.push(contribution);
                }
                continue;
            }
            if !has_claim {
                ownership.push(FileOwnership::unknown(group[0].2.file.clone()));
                row_owners.push(None);
                continue;
            }
            // Only a reconciled row identical to a claim needs a clone.
            let first_row = &group[0].2;
            let reconciled = if group.iter().all(|(_, _, row)| {
                matches!(
                    row.state,
                    FileOwnershipState::Unknown | FileOwnershipState::Unresolved
                )
            }) {
                FileOwnership::unowned(first_row.file.clone(), FileOwnershipState::Unresolved)
            } else if group.iter().all(|(_, _, row)| row == first_row) {
                first_row.clone()
            } else {
                FileOwnership::unowned(first_row.file.clone(), FileOwnershipState::Ambiguous)
            };
            ownership.push(reconciled);
            for (_, contribution, row) in group {
                if let Some(contribution) = contribution {
                    overlaps.push((contribution, row));
                }
            }
            row_owners.push(None);
        }
        let mut topology = Self {
            entities,
            entity_support,
            edges,
            ownership,
            support,
            completeness,
            provider_failed,
            identity_collisions,
            diagnostics: Vec::new(),
            provider_contributions,
            provider_ownership: ProviderOwnershipStorage::MultiProvider {
                row_owners,
                overlaps,
            },
        };
        topology.enforce_identity_collisions(&entity_provider);
        topology
    }

    /// Remove conflicting identities and relations that depend on them.
    fn enforce_identity_collisions(&mut self, entity_provider: &[Option<usize>]) {
        use std::collections::HashSet;
        let mut first: HashMap<TopologyEntityId, usize> = HashMap::default();
        let mut rejected: HashSet<TopologyEntityId> =
            self.identity_collisions.iter().cloned().collect();
        let mut duplicates = HashSet::new();
        for (index, entity) in self.entities.iter().enumerate() {
            if let Some(&previous) = first.get(entity.id()) {
                if self.entities[previous] == *entity {
                    duplicates.insert(index);
                } else {
                    rejected.insert(entity.id().clone());
                }
            } else {
                first.insert(entity.id().clone(), index);
            }
        }
        let collisions = rejected.clone();
        if !rejected.is_empty() {
            self.completeness = TopologyCompleteness::Incomplete;
            // An entity whose owner was withheld cannot establish an exact claim.
            loop {
                let before = rejected.len();
                for entity in &self.entities {
                    if entity
                        .owner_id
                        .as_ref()
                        .is_some_and(|owner| rejected.contains(owner))
                    {
                        rejected.insert(entity.id().clone());
                    }
                }
                if rejected.len() == before {
                    break;
                }
            }
        }
        let keep: Vec<bool> = self
            .entities
            .iter()
            .enumerate()
            .map(|(index, entity)| !duplicates.contains(&index) && !rejected.contains(entity.id()))
            .collect();
        for (entity, provider) in self.entities.iter().zip(entity_provider) {
            if rejected.contains(entity.id())
                && let Some(provider) = provider
            {
                self.provider_contributions[*provider].has_identity_collision = true;
                self.provider_contributions[*provider].completeness =
                    TopologyCompleteness::Incomplete;
            }
        }
        let mut index = 0usize;
        self.entities.retain(|_| {
            let keep = keep[index];
            index += 1;
            keep
        });
        let mut index = 0usize;
        self.entity_support.retain(|_| {
            let keep = keep[index];
            index += 1;
            keep
        });
        self.edges
            .retain(|edge| !rejected.contains(&edge.from_id) && !rejected.contains(&edge.to_id));
        let row_is_kept = |row: &FileOwnership| {
            !row.target_id
                .as_ref()
                .is_some_and(|id| rejected.contains(id))
                && !row
                    .source_set_id
                    .as_ref()
                    .is_some_and(|id| rejected.contains(id))
        };
        let mut mark = |provider: usize| {
            self.provider_contributions[provider].completeness = TopologyCompleteness::Incomplete;
            self.provider_contributions[provider].has_identity_collision = true;
        };
        match &mut self.provider_ownership {
            ProviderOwnershipStorage::Unattributed => self.ownership.retain(row_is_kept),
            ProviderOwnershipStorage::SingleProvider(provider) => self.ownership.retain(|row| {
                let keep = row_is_kept(row);
                if !keep {
                    mark(*provider);
                }
                keep
            }),
            ProviderOwnershipStorage::MultiProvider {
                row_owners,
                overlaps,
            } => {
                let keep_rows: Vec<bool> = self.ownership.iter().map(&row_is_kept).collect();
                let mut i = 0;
                self.ownership.retain(|row| {
                    let keep = row_is_kept(row);
                    if !keep && let Some(provider) = row_owners[i] {
                        mark(provider);
                    }
                    i += 1;
                    keep
                });
                let mut i = 0;
                row_owners.retain(|_| {
                    let keep = keep_rows[i];
                    i += 1;
                    keep
                });
                overlaps.retain(|(provider, row)| {
                    let keep = row_is_kept(row);
                    if !keep {
                        mark(*provider);
                    }
                    keep
                });
            }
        }
        self.identity_collisions = collisions.into_iter().collect();
        self.identity_collisions.sort_unstable();
        self.diagnostics = self
            .identity_collisions
            .iter()
            .cloned()
            .map(TopologyDiagnostic::CollidingIdentity)
            .collect();
    }

    /// Identities withheld because the evidence for them conflicts.
    pub fn identity_collisions(&self) -> &[TopologyEntityId] {
        &self.identity_collisions
    }

    pub fn diagnostics(&self) -> &[TopologyDiagnostic] {
        &self.diagnostics
    }

    pub fn entities(&self) -> &[TopologyEntity] {
        &self.entities
    }

    /// Axis support of the provider that emitted this entity. Unlike the
    /// workspace union, this cannot borrow support from another ecosystem.
    pub fn entity_support(&self, index: usize) -> &TopologySupport {
        &self.entity_support[index]
    }

    pub fn edges(&self) -> &[TopologyEdge] {
        &self.edges
    }

    pub fn ownership(&self) -> &[FileOwnership] {
        &self.ownership
    }

    pub fn provider_ownership_claim_count(&self) -> usize {
        match &self.provider_ownership {
            ProviderOwnershipStorage::Unattributed => 0,
            ProviderOwnershipStorage::SingleProvider(_) => self.ownership.len(),
            ProviderOwnershipStorage::MultiProvider {
                row_owners,
                overlaps,
            } => row_owners.iter().filter(|p| p.is_some()).count() + overlaps.len(),
        }
    }

    pub fn push_provider_ownership_claim_indices(&self, out: &mut Vec<usize>) {
        match &self.provider_ownership {
            ProviderOwnershipStorage::Unattributed => {}
            ProviderOwnershipStorage::SingleProvider(_) => out.extend(0..self.ownership.len()),
            ProviderOwnershipStorage::MultiProvider {
                row_owners,
                overlaps,
            } => {
                out.extend(
                    row_owners
                        .iter()
                        .enumerate()
                        .filter_map(|(i, p)| p.map(|_| i)),
                );
                out.extend(self.ownership.len()..self.ownership.len() + overlaps.len());
            }
        }
    }

    pub fn provider_ownership_claim(&self, index: usize) -> Option<(usize, &FileOwnership)> {
        match &self.provider_ownership {
            ProviderOwnershipStorage::Unattributed => None,
            ProviderOwnershipStorage::SingleProvider(provider) => {
                self.ownership.get(index).map(|row| (*provider, row))
            }
            ProviderOwnershipStorage::MultiProvider {
                row_owners,
                overlaps,
            } => {
                if index < self.ownership.len() {
                    row_owners
                        .get(index)
                        .copied()
                        .flatten()
                        .map(|p| (p, &self.ownership[index]))
                } else {
                    overlaps
                        .get(index - self.ownership.len())
                        .map(|(p, row)| (*p, row))
                }
            }
        }
    }

    pub fn provider_contributions(&self) -> &[TopologyProviderContribution] {
        &self.provider_contributions
    }

    pub fn support(&self) -> &TopologySupport {
        &self.support
    }

    pub fn completeness(&self) -> TopologyCompleteness {
        self.completeness
    }

    pub fn entities_of_kind(
        &self,
        kind: TopologyEntityKind,
    ) -> impl Iterator<Item = &TopologyEntity> {
        self.entities
            .iter()
            .filter(move |entity| entity.kind == kind)
    }

    pub fn entity_by_id(&self, id: &TopologyEntityId) -> Option<&TopologyEntity> {
        self.entities.iter().find(|entity| entity.id() == id)
    }

    /// What the build says about `file`. A file no read build file claims gets
    /// an explicit [`FileOwnershipState::Unknown`] row rather than no row, so a
    /// caller cannot mistake "unclaimed" for "not asked".
    pub fn ownership_of(&self, file: &Path) -> FileOwnership {
        self.ownership
            .iter()
            .find(|entry| entry.file == file)
            .cloned()
            .unwrap_or_else(|| FileOwnership::unknown(file))
    }

    /// Whether this workspace declares any edge from `from` to `to`, and the
    /// completeness of the evidence that answer rests on.
    pub fn declares_dependency(
        &self,
        from: &TopologyEntityId,
        to: &TopologyEntityId,
    ) -> (bool, TopologyCompleteness) {
        let matched: Vec<_> = self
            .edges
            .iter()
            .filter(|edge| &edge.from_id == from && &edge.to_id == to)
            .collect();
        let completeness = matched
            .iter()
            .fold(self.completeness, |completeness, edge| {
                completeness.meet(edge.completeness)
            });
        (!matched.is_empty(), completeness)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21011: provider incompleteness must not erase another provider's claims"
    )]
    fn provider_contributions_keep_ownership_and_completeness_separate() {
        let support = TopologySupport::NONE.supported(TopologyAxis::FileOwnership);
        let claim = FileOwnership {
            file: "src/a.php".into(),
            source_set: None,
            target: Some("app".into()),
            source_set_id: None,
            target_id: None,
            state: FileOwnershipState::Owned,
        };
        let composer = WorkspaceTopology::new(
            vec![],
            vec![],
            vec![claim.clone()],
            support.clone(),
            TopologyCompleteness::Complete,
        );
        let jvm = WorkspaceTopology::incomplete(support.clone());
        let topology = WorkspaceTopology::fold_providers([
            (TopologyProvider::Composer, &support, composer),
            (TopologyProvider::Jvm, &support, jvm),
        ]);
        assert_eq!(topology.ownership_of(Path::new("src/a.php")), claim);
        assert_eq!(topology.provider_ownership_claim_count(), 1);
        assert_eq!(topology.provider_ownership_claim(0), Some((0, &claim)));
        assert!(
            topology.provider_contributions()[0]
                .completeness
                .is_complete()
        );
        assert!(
            !topology.provider_contributions()[1]
                .completeness
                .is_complete()
        );
        assert!(!topology.completeness().is_complete());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21011: single provider retains its ownership allocation and all claims"
    )]
    fn single_provider_reuses_ownership_allocation() {
        let support = TopologySupport::NONE.supported(TopologyAxis::FileOwnership);
        let mut second = FileOwnership::unknown("src/a.php");
        second.state = FileOwnershipState::Unresolved;
        let source = WorkspaceTopology::new(
            vec![],
            vec![],
            vec![FileOwnership::unknown("src/a.php"), second],
            support.clone(),
            TopologyCompleteness::Complete,
        );
        let pointer = source.ownership.as_ptr();
        let folded =
            WorkspaceTopology::fold_providers([(TopologyProvider::Composer, &support, source)]);
        assert_eq!(folded.ownership.as_ptr(), pointer);
        assert_eq!(folded.provider_ownership_claim_count(), 2);
        assert!(matches!(
            folded.provider_ownership,
            ProviderOwnershipStorage::SingleProvider(0)
        ));
    }

    fn test_entity(name: &str) -> TopologyEntity {
        TopologyEntity::project(
            TopologyBuildSystem::Maven,
            None,
            name,
            TopologyEntityAttributes {
                kind: TopologyEntityKind::BuildProject,
                name: name.to_owned(),
                owner_id: None,
                root: Some(PathBuf::from(name)),
                provenance: vec![],
                completeness: TopologyCompleteness::Complete,
            },
        )
        .unwrap()
    }

    fn test_id(name: &str) -> TopologyEntityId {
        test_entity(name).id().clone()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: colliding entity identities must never select the first row"
    )]
    fn colliding_identities_are_withheld_with_their_relations() {
        let make_project = |parent: &str| {
            TopologyEntity::project(
                TopologyBuildSystem::Maven,
                None,
                "common",
                TopologyEntityAttributes {
                    kind: TopologyEntityKind::BuildProject,
                    name: "common".into(),
                    owner_id: Some(test_id(parent)),
                    root: Some(PathBuf::from("common")),
                    provenance: vec![],
                    completeness: TopologyCompleteness::Complete,
                },
            )
            .unwrap()
        };
        let first = make_project("parent-a");
        let conflicting = make_project("parent-b");
        let id = first.id().clone();
        let location = TopologyDefiningLocation::Target {
            project_id: id.clone(),
            target_kind: TargetKindTag::Default,
        };
        let target = TopologyEntity::new(
            TopologyBuildSystem::Maven,
            &location,
            "",
            TopologyEntityAttributes {
                kind: TopologyEntityKind::Target,
                name: "common".into(),
                owner_id: Some(id.clone()),
                root: Some(PathBuf::from("common")),
                provenance: vec![],
                completeness: TopologyCompleteness::Complete,
            },
        )
        .unwrap();
        let target_id = target.id().clone();
        let ownership = FileOwnership {
            file: "a.java".into(),
            source_set: None,
            target: Some("common".into()),
            source_set_id: None,
            target_id: Some(target_id.clone()),
            state: FileOwnershipState::Owned,
        };
        let edge = TopologyEdge {
            from_id: target_id,
            to_id: test_id("elsewhere"),
            from: "common".into(),
            to: "elsewhere".into(),
            kind: DependencyScope::Compile,
            provenance: vec![],
            completeness: TopologyCompleteness::Complete,
        };
        let make = |entities, edges, ownership| {
            WorkspaceTopology::new(
                entities,
                edges,
                ownership,
                TopologySupport::NONE,
                TopologyCompleteness::Complete,
            )
        };
        let intra = make(
            vec![first.clone(), conflicting.clone(), target.clone()],
            vec![edge.clone()],
            vec![ownership.clone()],
        );
        assert!(intra.entities().is_empty());
        assert!(intra.ownership().is_empty());
        assert!(intra.edges().is_empty());
        assert_eq!(intra.identity_collisions(), std::slice::from_ref(&id));
        assert_eq!(intra.completeness(), TopologyCompleteness::Incomplete);
        let equal = make(vec![first.clone(), first.clone()], vec![], vec![]);
        assert_eq!(equal.entities().len(), 1);
        assert!(equal.diagnostics().is_empty());
        let first_provider = make(vec![first, target], vec![edge], vec![ownership]);
        let second_provider = make(vec![conflicting], vec![], vec![]);
        let folded = WorkspaceTopology::fold([
            (&TopologySupport::NONE, first_provider),
            (&TopologySupport::NONE, second_provider),
        ]);
        assert!(folded.entities().is_empty());
        assert!(folded.ownership().is_empty());
        assert!(folded.edges().is_empty());
        assert_eq!(folded.identity_collisions(), &[id]);
        assert_eq!(folded.completeness(), TopologyCompleteness::Incomplete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: build-system and path coordinates must distinguish same-name projects"
    )]
    fn topology_identity_coordinates_distinguish_system_and_root() {
        let systems = [
            TopologyBuildSystem::Maven,
            TopologyBuildSystem::Gradle,
            TopologyBuildSystem::Sbt,
            TopologyBuildSystem::Cargo,
            TopologyBuildSystem::Composer,
            TopologyBuildSystem::NuGet,
            TopologyBuildSystem::Go,
            TopologyBuildSystem::Npm,
            TopologyBuildSystem::Python,
            TopologyBuildSystem::RubyGems,
        ];
        let mut ids = std::collections::BTreeSet::new();
        for system in systems {
            let location = TopologyDefiningLocation::Project {
                root: CanonicalRelPath::WorkspaceRoot,
                manifest: system
                    .includes_manifest_in_identity()
                    .then(|| CanonicalRelPath::new(Some(Path::new("a.csproj"))).unwrap()),
            };
            assert!(
                ids.insert(
                    topology_entity_id(
                        system,
                        TopologyEntityKind::BuildProject,
                        &location,
                        if matches!(
                            system,
                            TopologyBuildSystem::Cargo
                                | TopologyBuildSystem::Composer
                                | TopologyBuildSystem::RubyGems
                                | TopologyBuildSystem::NuGet
                        ) {
                            ""
                        } else {
                            "app"
                        }
                    )
                    .unwrap()
                )
            );
        }
        assert_eq!(ids.len(), 10);
        assert_eq!(
            systems
                .into_iter()
                .filter(|system| system.includes_manifest_in_identity())
                .collect::<Vec<_>>(),
            vec![TopologyBuildSystem::NuGet]
        );
        let csharp = |manifest: &str| {
            topology_entity_id(
                TopologyBuildSystem::NuGet,
                TopologyEntityKind::BuildProject,
                &TopologyDefiningLocation::Project {
                    root: CanonicalRelPath::WorkspaceRoot,
                    manifest: CanonicalRelPath::new(Some(Path::new(manifest))),
                },
                "",
            )
            .unwrap()
        };
        assert_ne!(csharp("first.csproj"), csharp("second.csproj"));
        let sbt_project = |name| {
            topology_entity_id(
                TopologyBuildSystem::Sbt,
                TopologyEntityKind::BuildProject,
                &TopologyDefiningLocation::Project {
                    root: CanonicalRelPath::WorkspaceRoot,
                    manifest: None,
                },
                name,
            )
            .unwrap()
        };
        assert_ne!(sbt_project("first"), sbt_project("second"));
        let cargo_project = TopologyDefiningLocation::Project {
            root: CanonicalRelPath::WorkspaceRoot,
            manifest: None,
        };
        assert!(
            topology_entity_id(
                TopologyBuildSystem::Cargo,
                TopologyEntityKind::BuildProject,
                &cargo_project,
                "Cargo.toml"
            )
            .is_none()
        );

        let invalid_manifest = TopologyDefiningLocation::Project {
            root: CanonicalRelPath::WorkspaceRoot,
            manifest: None,
        };
        assert!(
            topology_entity_id(
                TopologyBuildSystem::NuGet,
                TopologyEntityKind::BuildProject,
                &invalid_manifest,
                "app"
            )
            .is_none()
        );
        let invalid_path = TopologyDefiningLocation::Project {
            root: CanonicalRelPath::Components(vec!["../outside".to_owned()]),
            manifest: None,
        };
        assert!(
            topology_entity_id(
                TopologyBuildSystem::Maven,
                TopologyEntityKind::BuildProject,
                &invalid_path,
                "app"
            )
            .is_none()
        );
        assert_eq!(CanonicalRelPath::new(None), Some(CanonicalRelPath::Missing));
        assert_eq!(
            CanonicalRelPath::new(Some(Path::new(""))),
            Some(CanonicalRelPath::WorkspaceRoot)
        );
        assert!(CanonicalRelPath::new(Some(Path::new("../outside"))).is_none());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert_ne!(
                CanonicalRelPath::new(Some(Path::new(r"a\b"))),
                CanonicalRelPath::new(Some(Path::new("a/b")))
            );
            assert!(
                CanonicalRelPath::new(Some(Path::new(std::ffi::OsStr::from_bytes(b"\xff"))))
                    .is_none()
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: source roots shared by distinct targets cannot merge and missing roots must collide loudly"
    )]
    fn source_set_owner_and_missing_root_are_identity_coordinates() {
        let first = test_id("first");
        let second = test_id("second");
        let target = |project_id| {
            topology_entity_id(
                TopologyBuildSystem::Maven,
                TopologyEntityKind::Target,
                &TopologyDefiningLocation::Target {
                    project_id,
                    target_kind: TargetKindTag::Default,
                },
                "",
            )
            .unwrap()
        };
        let first_target = target(first);
        let second_target = target(second);
        let source = |target_id, role| {
            topology_entity_id(
                TopologyBuildSystem::Maven,
                TopologyEntityKind::SourceSet,
                &TopologyDefiningLocation::SourceSet {
                    target_id,
                    source_root: CanonicalRelPath::new(Some(Path::new("shared/src"))).unwrap(),
                },
                role,
            )
            .unwrap()
        };
        assert_ne!(
            source(first_target.clone(), "main"),
            source(second_target, "main")
        );
        assert_ne!(
            source(first_target.clone(), "main"),
            source(first_target, "test")
        );
        let missing = |root| {
            TopologyEntity::project(
                TopologyBuildSystem::Maven,
                None,
                "same",
                TopologyEntityAttributes {
                    kind: TopologyEntityKind::BuildProject,
                    name: "same".to_owned(),
                    owner_id: None,
                    root,
                    provenance: Vec::new(),
                    completeness: TopologyCompleteness::Complete,
                },
            )
            .unwrap()
        };
        let first = missing(None);
        assert_ne!(first.id(), missing(Some(PathBuf::new())).id());
        let mut second = first.clone();
        second.provenance.push(TopologyProvenance::new(
            "synthetic",
            TopologyProvenanceKind::ProjectDeclaration,
        ));
        let topology = WorkspaceTopology::new(
            vec![first, second],
            vec![],
            vec![],
            TopologySupport::NONE,
            TopologyCompleteness::Complete,
        );
        assert!(topology.entities().is_empty());
        assert!(matches!(
            topology.diagnostics(),
            [TopologyDiagnostic::CollidingIdentity(_)]
        ));
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
    }

    #[test]
    fn topology_fold_reconciles_provider_claims_per_file() {
        let owned = |file: &str, target: &str| FileOwnership {
            file: file.into(),
            source_set: None,
            target: Some(target.into()),
            target_id: None,
            source_set_id: None,
            state: FileOwnershipState::Owned,
        };
        let first = WorkspaceTopology::new(
            vec![],
            vec![],
            vec![
                owned("overlap.php", "jvm"),
                FileOwnership::unknown("unknown.php"),
                FileOwnership::unowned("unresolved.php", FileOwnershipState::Unresolved),
                owned("owned-unresolved.php", "jvm"),
            ],
            TopologySupport::NONE,
            TopologyCompleteness::Complete,
        );
        let mut unresolved =
            FileOwnership::unowned("unresolved.php", FileOwnershipState::Unresolved);
        unresolved.target = Some("not-a-claim".into());
        let second = WorkspaceTopology::new(
            vec![],
            vec![],
            vec![
                owned("overlap.php", "composer"),
                owned("unknown.php", "composer"),
                unresolved,
                FileOwnership::unowned("owned-unresolved.php", FileOwnershipState::Unresolved),
                owned("plain.php", "composer"),
            ],
            TopologySupport::NONE,
            TopologyCompleteness::Complete,
        );
        let topology = WorkspaceTopology::fold([
            (&TopologySupport::NONE, first),
            (&TopologySupport::NONE, second),
        ]);
        assert_eq!(
            topology.ownership_of(Path::new("overlap.php")).state,
            FileOwnershipState::Ambiguous
        );
        assert_eq!(
            topology
                .ownership_of(Path::new("owned-unresolved.php"))
                .state,
            FileOwnershipState::Ambiguous
        );
        assert_eq!(
            topology.ownership_of(Path::new("unresolved.php")).state,
            FileOwnershipState::Unresolved
        );
        assert_eq!(
            topology
                .ownership_of(Path::new("unknown.php"))
                .target
                .as_deref(),
            Some("composer")
        );
        assert_eq!(
            topology
                .ownership_of(Path::new("plain.php"))
                .target
                .as_deref(),
            Some("composer")
        );
        assert_eq!(topology.completeness(), TopologyCompleteness::Complete);
        assert!(!topology.provider_failed());
    }

    /// A workspace with no build evidence answers incomplete, and a file it
    /// was never told about gets an explicit unknown-ownership row rather than
    /// nothing.
    #[test]
    fn a_topology_without_build_evidence_is_incomplete_not_clean() {
        let topology = WorkspaceTopology::incomplete(TopologySupport::NONE);
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
        assert!(topology.edges().is_empty());
        let ownership = topology.ownership_of(Path::new("domain/src/main/java/App.java"));
        assert_eq!(ownership.state, FileOwnershipState::Unknown);
        assert_eq!(ownership.target, None);
        let (declared, completeness) =
            topology.declares_dependency(&test_id("domain"), &test_id("persistence"));
        assert!(!declared);
        assert_eq!(completeness, TopologyCompleteness::Incomplete);
    }

    #[test]
    fn topology_coordinates_and_queries_are_exact() {
        let base = test_entity("app");
        let other = test_entity("other");
        assert_ne!(base.id(), other.id());
        let edge = |from: &str, to: &str| TopologyEdge {
            from_id: test_id(from),
            to_id: test_id(to),
            from: from.to_owned(),
            to: to.to_owned(),
            kind: DependencyScope::Compile,
            provenance: vec![],
            completeness: TopologyCompleteness::Complete,
        };
        let a = edge("a", "b");
        let c = edge("a", "c");
        let mut other_scope = a.clone();
        other_scope.kind = DependencyScope::Test;
        assert_ne!(a.id(), other_scope.id());
        let topology = WorkspaceTopology::new(
            vec![],
            vec![c, edge("d", "b")],
            vec![FileOwnership {
                file: PathBuf::from("src/main/A.java"),
                source_set: Some("main".into()),
                target: Some("app".into()),
                target_id: Some(test_id("app")),
                source_set_id: None,
                state: FileOwnershipState::Owned,
            }],
            TopologySupport::NONE,
            TopologyCompleteness::Complete,
        );
        for path in ["src", "src/main/A.java/child", "src/main/A.javax"] {
            assert_eq!(
                topology.ownership_of(Path::new(path)).state,
                FileOwnershipState::Unknown
            );
        }
        assert_eq!(
            topology.ownership_of(Path::new("src/main/A.java")).state,
            FileOwnershipState::Owned
        );
        assert!(!topology.declares_dependency(&test_id("a"), &test_id("b")).0);
    }

    /// Entity identity is a function of the entity's coordinates only, so the
    /// same target keeps its id when a second build file starts justifying it,
    /// while an edge's identity includes the build file that declares it.
    #[test]
    fn entity_identity_ignores_provenance_and_edge_identity_does_not() {
        let mut entity = test_entity("domain");
        entity.provenance = vec![TopologyProvenance::new(
            PathBuf::from("domain/pom.xml"),
            TopologyProvenanceKind::ProjectDeclaration,
        )];
        let mut restated = entity.clone();
        restated.provenance.push(TopologyProvenance::new(
            PathBuf::from("pom.xml"),
            TopologyProvenanceKind::ModuleList,
        ));
        assert_eq!(entity.id(), restated.id());

        let edge = TopologyEdge {
            from_id: test_id("domain"),
            to_id: test_id("persistence"),
            from: "domain".to_owned(),
            to: "persistence".to_owned(),
            kind: DependencyScope::Compile,
            provenance: vec![TopologyProvenance::new(
                PathBuf::from("domain/pom.xml"),
                TopologyProvenanceKind::DependencyDeclaration,
            )],
            completeness: TopologyCompleteness::Complete,
        };
        let mut elsewhere = edge.clone();
        elsewhere.provenance = vec![TopologyProvenance::new(
            PathBuf::from("other/pom.xml"),
            TopologyProvenanceKind::DependencyDeclaration,
        )];
        assert_ne!(edge.id(), elsewhere.id());
        assert_eq!(edge.anchor(), Some(Path::new("domain/pom.xml")));
    }
}
