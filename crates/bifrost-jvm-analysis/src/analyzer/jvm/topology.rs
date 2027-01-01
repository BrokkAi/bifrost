//! The JVM build model as project topology (#2448 slice 1, #9325).
//!
//! Reads checked-in build definitions only: the reactor's `pom.xml` files,
//! Gradle Kotlin DSL settings and build scripts, and `build.sbt`. No build
//! tool runs here, unlike `JvmDependencyDiscoveryMode::OfflineBuildTools` in
//! `super::dependency_discovery`, and nothing is inferred from a path that a
//! build file does not justify.
//!
//! What the readers emit, and what justifies it:
//!
//! - One `BuildProject` and one `Target` per project: a pom's coordinate
//!   declaration, a Gradle project the settings file includes (or a lone
//!   build script), or an sbt `project` definition. The parent pom's
//!   `<modules>` entry, the Gradle `include` and the sbt build file are
//!   recorded as the module list.
//! - `main` and `test` `SourceSet`s per target, justified by the build file
//!   that selects the build model's default layout: Maven's default
//!   lifecycle, a Gradle JVM plugin (`java`, `java-library`, `application`,
//!   Kotlin JVM, `scala`, `groovy`), or sbt's default project layout. The
//!   build file is the evidence; the two path segments alone would not be.
//! - One edge per declared dependency on another target of this same
//!   workspace: a Maven coordinate, a Gradle `project(":x")` or an sbt
//!   `dependsOn`, with the scope as its kind.
//!
//! Gradle's Groovy DSL has no grammar here, so a Groovy build or settings
//! file leaves the topology incomplete rather than read by string scanning.
//! Source visibility domains below are separate path and package evidence.

use brokk_bifrost_analysis::analyzer::store::maven_xml::MAX_BUILD_METADATA_BYTES;
use std::path::{Path, PathBuf};

use crate::analyzer::jvm::build_scripts::{
    GradleTarget, read_gradle_build, read_gradle_settings, read_sbt_build,
};

use brokk_bifrost_core::analyzer::common::language_for_file;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::{Project, ProjectSourceSnapshot};

use brokk_bifrost_analysis::analyzer::IAnalyzer;

use brokk_bifrost_analysis::analyzer::languages::BuildModelProvider;

use brokk_bifrost_analysis::analyzer::topology::DependencyScope;

use brokk_bifrost_analysis::analyzer::topology::FileOwnership;

use brokk_bifrost_analysis::analyzer::topology::FileOwnershipState;

use brokk_bifrost_analysis::analyzer::topology::TopologyAxis;

use brokk_bifrost_analysis::analyzer::topology::TopologyCompleteness;

use brokk_bifrost_analysis::analyzer::topology::TopologyEdge;

use brokk_bifrost_analysis::analyzer::topology::TopologyEntity;

use brokk_bifrost_analysis::analyzer::topology::TopologyEntityKind;

use brokk_bifrost_analysis::analyzer::topology::TopologyProvenance;

use brokk_bifrost_analysis::analyzer::topology::TopologyProvenanceKind;

use brokk_bifrost_analysis::analyzer::topology::TopologySupport;

use brokk_bifrost_analysis::analyzer::topology::WorkspaceTopology;
use brokk_bifrost_analysis::analyzer::topology::{
    CanonicalRelPath, TargetKindTag, TopologyBuildSystem, TopologyDefiningLocation,
    TopologyEntityAttributes, TopologyEntityId, topology_entity_id,
};

use brokk_bifrost_core::hash::HashMap;

/// The axes the readers answer. `Configurations` stays unsupported: scope is
/// published as the edge kind, and Gradle's and sbt's named configurations
/// are not enumerated.
static JVM_TOPOLOGY_SUPPORT: TopologySupport = TopologySupport::NONE
    .supported(TopologyAxis::BuildProjects)
    .supported(TopologyAxis::Targets)
    .supported(TopologyAxis::SourceSets)
    .supported(TopologyAxis::TargetDependencies)
    .supported(TopologyAxis::FileOwnership);

pub(crate) struct JvmBuildModel;

pub(crate) static JVM_BUILD_MODEL: JvmBuildModel = JvmBuildModel;

impl BuildModelProvider for JvmBuildModel {
    fn provider(&self) -> brokk_bifrost_analysis::analyzer::topology::TopologyProvider {
        brokk_bifrost_analysis::analyzer::topology::TopologyProvider::Jvm
    }
    fn support(&self) -> &'static TopologySupport {
        &JVM_TOPOLOGY_SUPPORT
    }

    fn topology(&self, analyzer: &dyn IAnalyzer) -> Option<WorkspaceTopology> {
        jvm_topology(analyzer.project())
    }
}

/// The build systems whose files define projects, by file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BuildSystem {
    Maven,
    Gradle,
    Sbt,
}

const GRADLE_SETTINGS: [&str; 2] = ["settings.gradle.kts", "settings.gradle"];
const GRADLE_BUILDS: [&str; 2] = ["build.gradle.kts", "build.gradle"];

fn is_exact_maven_version(version: &str) -> bool {
    brokk_bifrost_jvm::version::MavenVersion::parse(version).is_ok()
        && !matches!(version.trim(), "LATEST" | "RELEASE")
}

// Settings that can change project locations cannot establish workspace owners.
fn gradle_settings_may_remap_projects(source: &str) -> bool {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .expect("pinned Kotlin grammar loads");
    let Some(tree) = parser.parse(source, None) else {
        return true;
    };
    if tree.root_node().has_error() {
        return true;
    }
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "simple_identifier"
            && matches!(
                brokk_bifrost_jvm::kotlin::declarations::kotlin_identifier_text(node, source),
                "projectDir"
                    | "setProjectDir"
                    | "includeFlat"
                    | "buildFileName"
                    | "setBuildFileName"
            )
        {
            return true;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}
fn gradle_settings_is_unsafe(path: &Path, text: &str) -> bool {
    path.extension().is_none_or(|ext| ext != "kts")
        || gradle_settings_may_remap_projects(text)
        || read_gradle_settings(text).is_none_or(|settings| !settings.unread.is_empty())
}

/// Gradle plugins that select the JVM `src/main` and `src/test` layout.
const GRADLE_JVM_PLUGINS: [&str; 7] = [
    "java",
    "java-library",
    "application",
    "org.jetbrains.kotlin.jvm",
    "scala",
    "groovy",
    "war",
];

/// Whether `path` is a file that defines JVM build projects.
pub(crate) fn build_definition_system(path: &Path) -> Option<BuildSystem> {
    let name = path.file_name()?.to_str()?;
    match name {
        "pom.xml" => Some(BuildSystem::Maven),
        "build.sbt" => Some(BuildSystem::Sbt),
        _ if GRADLE_SETTINGS.contains(&name) || GRADLE_BUILDS.contains(&name) => {
            Some(BuildSystem::Gradle)
        }
        _ => None,
    }
}

/// One build project of any build system, before assembly.
struct BuildUnit {
    system: BuildSystem,
    /// The build file that declares the project.
    declaration: PathBuf,
    /// Workspace-relative directory the project governs.
    directory: PathBuf,
    name: String,
    /// The project that lists this one, and the file that lists it.
    parent: Option<(String, PathBuf)>,
    /// Names of workspace targets this project depends on, with scope.
    dependencies: Vec<BuildDependency>,
    /// Maven's group identifies candidates that share an artifact name.
    maven_group: Option<String>,
    maven_version: Option<MavenValue>,
    /// Default-layout roles, empty when no build model fixes the layout.
    source_roots: Vec<(&'static str, PathBuf)>,
}

#[derive(Clone)]
struct BuildDependency {
    name: String,
    maven_group: Option<String>,
    maven_version: Option<MavenValue>,
    kind: DependencyScope,
}

impl BuildUnit {
    fn system_tag(&self) -> TopologyBuildSystem {
        match self.system {
            BuildSystem::Maven => TopologyBuildSystem::Maven,
            BuildSystem::Gradle => TopologyBuildSystem::Gradle,
            BuildSystem::Sbt => TopologyBuildSystem::Sbt,
        }
    }

    /// The same project coordinate feeds topology and dependency evidence.
    fn project_entity(
        &self,
        kind: TopologyEntityKind,
        owner_id: Option<TopologyEntityId>,
        provenance: Vec<TopologyProvenance>,
        completeness: TopologyCompleteness,
    ) -> Option<TopologyEntity> {
        TopologyEntity::project(
            self.system_tag(),
            None,
            &self.name,
            TopologyEntityAttributes {
                kind,
                name: self.name.clone(),
                owner_id,
                root: Some(self.directory.clone()),
                provenance,
                completeness,
            },
        )
    }

    fn target_id(&self) -> Option<TopologyEntityId> {
        let project = self.project_entity(
            TopologyEntityKind::BuildProject,
            None,
            Vec::new(),
            TopologyCompleteness::Complete,
        )?;
        topology_entity_id(
            self.system_tag(),
            TopologyEntityKind::Target,
            &TopologyDefiningLocation::Target {
                project_id: project.id().clone(),
                target_kind: TargetKindTag::Default,
            },
            "",
        )
    }

    fn default_layout(directory: &Path) -> Vec<(&'static str, PathBuf)> {
        MAVEN_SOURCE_SETS
            .iter()
            .map(|(role, relative)| (*role, directory.join(relative)))
            .collect()
    }
}

fn unit_provenance(unit: &BuildUnit) -> Vec<TopologyProvenance> {
    let mut provenance = vec![TopologyProvenance::new(
        unit.declaration.clone(),
        TopologyProvenanceKind::ProjectDeclaration,
    )];
    if let Some((_, listing)) = &unit.parent
        && *listing != unit.declaration
    {
        provenance.push(TopologyProvenance::new(
            listing.clone(),
            TopologyProvenanceKind::ModuleList,
        ));
    }
    provenance
}

fn resolve_unit_owner_id(
    units: &[BuildUnit],
    unit: &BuildUnit,
) -> (Option<TopologyEntityId>, bool) {
    let Some((parent, listing)) = &unit.parent else {
        return (None, true);
    };
    let mut ids = Vec::new();
    for candidate in units.iter().filter(|candidate| {
        candidate.system == unit.system
            && candidate.name == *parent
            && match unit.system {
                BuildSystem::Maven | BuildSystem::Sbt => candidate.declaration == *listing,
                BuildSystem::Gradle => {
                    candidate
                        .parent
                        .as_ref()
                        .is_some_and(|(_, path)| path == listing)
                        || (candidate.parent.is_none()
                            && candidate.directory == listing.parent().unwrap_or(Path::new("")))
                }
            }
    }) {
        let Some(entity) = candidate.project_entity(
            TopologyEntityKind::BuildProject,
            None,
            Vec::new(),
            TopologyCompleteness::Complete,
        ) else {
            return (None, false);
        };
        ids.push(entity.id().clone());
    }
    ids.sort_unstable();
    ids.dedup();
    match ids.as_slice() {
        [id] => (Some(id.clone()), true),
        _ => (None, false),
    }
}

/// `None` when the workspace holds no build file and no JVM source: the JVM
/// build model then has nothing to own.
fn jvm_topology(project: &dyn Project) -> Option<WorkspaceTopology> {
    let Ok(files) = project.all_files() else {
        let mut topology = WorkspaceTopology::incomplete(JVM_TOPOLOGY_SUPPORT.clone());
        topology.mark_provider_failed();
        return Some(topology);
    };
    if !files.iter().any(|file| {
        build_definition_system(file.rel_path()).is_some()
            || matches!(
                language_for_file(file),
                Language::Java | Language::Kotlin | Language::Scala
            )
    }) {
        return None;
    }
    let configurations: Vec<_> = files
        .iter()
        .filter(|file| build_definition_system(file.rel_path()).is_some())
        .map(|file| {
            let is_settings = file
                .rel_path()
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| GRADLE_SETTINGS.contains(&n));
            let snapshot = project
                .read_source_snapshot_limited(file, MAX_BUILD_METADATA_BYTES)
                .ok()
                .flatten()
                .filter(|snapshot| {
                    !is_settings
                        || snapshot.oid() == ProjectSourceSnapshot::disk(snapshot.source()).oid()
                });
            (file.rel_path(), snapshot)
        })
        .collect();
    Some(jvm_topology_from_inputs(
        files.iter().map(|file| file.rel_path()),
        configurations.iter().map(|(path, source)| {
            (
                *path,
                source.as_ref().map(|source| source.source().as_bytes()),
            )
        }),
    ))
}

/// Interpret one selected inventory without reading current project files.
///
/// `files` must enumerate the selected workspace paths, and `configurations`
/// must include every selected build definition file, with `None` for
/// unavailable bytes. Omission means absence, not a request to load a
/// current file. Both inputs belong to the same selection; the result is
/// owned by this topology query only. Configuration identities and
/// external/JDK inventories remain the caller's authority. Only each build
/// model's default source layout is modelled.
pub(crate) fn jvm_topology_from_inputs<'a>(
    files: impl IntoIterator<Item = &'a Path> + Clone,
    configurations: impl IntoIterator<Item = (&'a Path, Option<&'a [u8]>)>,
) -> WorkspaceTopology {
    let mut complete = TopologyCompleteness::Complete;
    let mut provider_failed = false;
    let mut sources = Vec::new();
    let mut unavailable = Vec::new();
    let mut maven_reactor_incomplete = false;
    let mut unavailable_gradle_settings = false;
    for (path, source) in configurations {
        let Some(system) = build_definition_system(path) else {
            continue;
        };
        provider_failed |= source.is_none_or(|source| source.len() > MAX_BUILD_METADATA_BYTES);
        let text = source
            .filter(|source| source.len() <= MAX_BUILD_METADATA_BYTES)
            .and_then(|source| std::str::from_utf8(source).ok());
        match text {
            Some(text) => {
                let name = path.file_name().and_then(|name| name.to_str());
                let unreadable = match system {
                    BuildSystem::Sbt => read_sbt_build(text).is_none(),
                    BuildSystem::Gradle
                        if name.is_some_and(|name| GRADLE_SETTINGS.contains(&name)) =>
                    {
                        gradle_settings_is_unsafe(path, text)
                    }
                    BuildSystem::Gradle => {
                        path.extension().is_none_or(|ext| ext != "kts")
                            || read_gradle_build(text).is_none()
                    }
                    BuildSystem::Maven => false,
                };
                if unreadable {
                    unavailable.push((system, path));
                }
                sources.push((system, path, text));
            }
            None => {
                complete = TopologyCompleteness::Incomplete;
                maven_reactor_incomplete |= system == BuildSystem::Maven;
                unavailable_gradle_settings |= system == BuildSystem::Gradle
                    && path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| GRADLE_SETTINGS.contains(&name));
                unavailable.push((system, path));
            }
        }
    }
    let mut units = Vec::new();
    let (maven_complete, incomplete_reactor) = maven_units(&sources, &mut units);
    maven_reactor_incomplete |= incomplete_reactor;
    if !maven_complete || maven_reactor_incomplete {
        complete = TopologyCompleteness::Incomplete;
    }
    if !gradle_units(&sources, &mut units, unavailable_gradle_settings).0 {
        complete = TopologyCompleteness::Incomplete;
    }
    if !sbt_units(&sources, &mut units) {
        complete = TopologyCompleteness::Incomplete;
    }
    if units.is_empty() {
        let mut topology = WorkspaceTopology::incomplete(JVM_TOPOLOGY_SUPPORT.clone());
        if provider_failed {
            topology.mark_provider_failed();
        }
        return topology;
    }

    let mut entities = Vec::new();
    let roots: Vec<&BuildUnit> = units.iter().filter(|unit| unit.parent.is_none()).collect();
    match roots.as_slice() {
        [root] => {
            if let Some(workspace) = root.project_entity(
                TopologyEntityKind::Workspace,
                None,
                vec![TopologyProvenance::new(
                    root.declaration.clone(),
                    TopologyProvenanceKind::ProjectDeclaration,
                )],
                complete,
            ) {
                entities.push(workspace);
            } else {
                complete = TopologyCompleteness::Incomplete;
            }
        }
        _ => complete = TopologyCompleteness::Incomplete,
    }

    let mut ownership = Vec::new();
    for unit in &units {
        let provenance = unit_provenance(unit);
        let (owner_id, owner_complete) = resolve_unit_owner_id(&units, unit);
        if !owner_complete {
            complete = TopologyCompleteness::Incomplete;
        }
        let Some(project) = unit.project_entity(
            TopologyEntityKind::BuildProject,
            owner_id,
            provenance.clone(),
            TopologyCompleteness::Complete,
        ) else {
            complete = TopologyCompleteness::Incomplete;
            continue;
        };
        let project_id = project.id().clone();
        let target_location = TopologyDefiningLocation::Target {
            project_id: project_id.clone(),
            target_kind: TargetKindTag::Default,
        };
        let Some(target) = TopologyEntity::new(
            unit.system_tag(),
            &target_location,
            "",
            TopologyEntityAttributes {
                kind: TopologyEntityKind::Target,
                name: unit.name.clone(),
                owner_id: Some(project_id),
                root: Some(unit.directory.clone()),
                provenance: provenance.clone(),
                completeness: TopologyCompleteness::Complete,
            },
        ) else {
            complete = TopologyCompleteness::Incomplete;
            continue;
        };
        let target_id = target.id().clone();
        entities.push(project);
        entities.push(target);
        for (role, root) in &unit.source_roots {
            let owned: Vec<PathBuf> = files
                .clone()
                .into_iter()
                .map(Path::to_path_buf)
                .filter(|path| path.starts_with(root))
                .collect();
            if owned.is_empty() {
                continue;
            }
            let name = source_set_name(&unit.name, role);
            let Some(source_root) = CanonicalRelPath::new(Some(root)) else {
                complete = TopologyCompleteness::Incomplete;
                continue;
            };
            let location = TopologyDefiningLocation::SourceSet {
                target_id: target_id.clone(),
                source_root,
            };
            let Some(source_set) = TopologyEntity::new(
                unit.system_tag(),
                &location,
                role,
                TopologyEntityAttributes {
                    kind: TopologyEntityKind::SourceSet,
                    name: name.clone(),
                    owner_id: Some(target_id.clone()),
                    root: Some(root.clone()),
                    provenance: vec![TopologyProvenance::new(
                        unit.declaration.clone(),
                        TopologyProvenanceKind::BuildModelLayout,
                    )],
                    completeness: TopologyCompleteness::Complete,
                },
            ) else {
                complete = TopologyCompleteness::Incomplete;
                continue;
            };
            let source_set_id = source_set.id().clone();
            entities.push(source_set);
            for path in owned {
                ownership.push(FileOwnership {
                    file: path,
                    source_set: Some(name.clone()),
                    target: Some(unit.name.clone()),
                    source_set_id: Some(source_set_id.clone()),
                    target_id: Some(target_id.clone()),
                    state: FileOwnershipState::Owned,
                });
            }
        }
    }
    collapse_ambiguous_ownership(&mut ownership);

    let mut edges = Vec::new();
    for unit in &units {
        if unit.dependencies.is_empty() {
            continue;
        }
        let mut roots = units
            .iter()
            .filter(|root| root.system == unit.system && root.parent.is_none());
        let Some(root) = roots.next() else {
            complete = TopologyCompleteness::Incomplete;
            continue;
        };
        // Until PR B establishes per-build scope, a singleton name is safe only
        // when the workspace contains one known build of this system.
        if roots.next().is_some()
            || (unit.system == BuildSystem::Maven && maven_reactor_incomplete)
            || (unit.system != BuildSystem::Maven
                && unavailable.iter().any(|(system, path)| {
                    *system == unit.system
                        && (!path
                            .parent()
                            .unwrap_or(Path::new(""))
                            .starts_with(&root.directory)
                            || (unit.system == BuildSystem::Gradle
                                && path
                                    .file_name()
                                    .and_then(|name| name.to_str())
                                    .is_some_and(|name| GRADLE_SETTINGS.contains(&name))))
                }))
        {
            complete = TopologyCompleteness::Incomplete;
            continue;
        }
        for dependency in &unit.dependencies {
            let candidates: Vec<_> = units
                .iter()
                .filter(|candidate| {
                    candidate.system == unit.system
                        && candidate.name == dependency.name
                        && dependency
                            .maven_group
                            .as_ref()
                            .is_none_or(|group| candidate.maven_group.as_ref() == Some(group))
                })
                .collect();
            let target = if unit.system == BuildSystem::Maven {
                if candidates.is_empty() {
                    continue;
                }
                let Some(MavenValue::Resolved(requested)) = &dependency.maven_version else {
                    complete = TopologyCompleteness::Incomplete;
                    continue;
                };
                if !is_exact_maven_version(requested) || candidates.iter().any(|candidate| !matches!(&candidate.maven_version, Some(MavenValue::Resolved(actual)) if is_exact_maven_version(actual))) {
                    complete = TopologyCompleteness::Incomplete; continue;
                }
                let matched: Vec<_> = candidates.into_iter().filter(|candidate| matches!(&candidate.maven_version, Some(MavenValue::Resolved(actual)) if actual == requested)).collect();
                match matched.as_slice() {
                    [target] => *target,
                    [] => continue,
                    _ => {
                        complete = TopologyCompleteness::Incomplete;
                        continue;
                    }
                }
            } else {
                match candidates.as_slice() {
                    [target] => *target,
                    _ => {
                        complete = TopologyCompleteness::Incomplete;
                        continue;
                    }
                }
            };
            let (Some(from_id), Some(to_id)) = (unit.target_id(), target.target_id()) else {
                complete = TopologyCompleteness::Incomplete;
                continue;
            };
            edges.push(TopologyEdge {
                from_id,
                to_id,
                from: unit.name.clone(),
                to: dependency.name.clone(),
                kind: dependency.kind,
                provenance: vec![TopologyProvenance::new(
                    unit.declaration.clone(),
                    TopologyProvenanceKind::DependencyDeclaration,
                )],
                completeness: TopologyCompleteness::Complete,
            });
        }
    }

    entities.sort_by(|left, right| {
        (left.kind, &left.name, &left.owner_id, left.id()).cmp(&(
            right.kind,
            &right.name,
            &right.owner_id,
            right.id(),
        ))
    });
    entities.dedup();
    edges.sort_by(|left, right| {
        (
            &left.from,
            &left.to,
            left.kind,
            &left.provenance,
            &left.from_id,
            &left.to_id,
        )
            .cmp(&(
                &right.from,
                &right.to,
                right.kind,
                &right.provenance,
                &right.from_id,
                &right.to_id,
            ))
    });
    edges.dedup();
    ownership.sort_by(|left, right| left.file.cmp(&right.file));

    let mut topology = WorkspaceTopology::new(
        entities,
        edges,
        ownership,
        JVM_TOPOLOGY_SUPPORT.clone(),
        complete,
    );
    if provider_failed {
        topology.mark_provider_failed();
    }
    topology
}

/// The BuildProject each build definition declares, with its identity, for
/// readers that name an owner in `declared_by`.
pub(crate) struct DeclaredBuildProject {
    pub(crate) system: BuildSystem,
    pub(crate) declaration: PathBuf,
    pub(crate) directory: PathBuf,
    pub(crate) id: String,
    pub(crate) name: String,
}

pub(crate) fn declared_build_projects<'a>(
    configurations: impl IntoIterator<Item = (&'a Path, &'a str)>,
) -> (Vec<DeclaredBuildProject>, bool) {
    let sources = configurations
        .into_iter()
        .filter_map(|(path, text)| Some((build_definition_system(path)?, path, text)))
        .collect::<Vec<_>>();
    let mut units = Vec::new();
    maven_units(&sources, &mut units);
    let (_, gradle_ownership_complete) = gradle_units(&sources, &mut units, false);
    sbt_units(&sources, &mut units);
    let mut entities = Vec::new();
    let mut projects = Vec::new();
    let mut complete = gradle_ownership_complete;
    for unit in &units {
        let (owner_id, owner_complete) = resolve_unit_owner_id(&units, unit);
        complete &= owner_complete;
        let Some(entity) = unit.project_entity(
            TopologyEntityKind::BuildProject,
            owner_id,
            unit_provenance(unit),
            TopologyCompleteness::Complete,
        ) else {
            complete = false;
            continue;
        };
        let id = entity.id().to_string();
        entities.push(entity);
        projects.push(DeclaredBuildProject {
            system: unit.system,
            id,
            name: unit.name.clone(),
            declaration: unit.declaration.clone(),
            directory: unit.directory.clone(),
        });
    }
    let topology = WorkspaceTopology::new(
        entities,
        Vec::new(),
        Vec::new(),
        JVM_TOPOLOGY_SUPPORT.clone(),
        TopologyCompleteness::Complete,
    );
    complete &= topology.completeness().is_complete();
    let surviving: std::collections::HashSet<_> = topology
        .entities_of_kind(TopologyEntityKind::BuildProject)
        .map(|entity| entity.id().as_str())
        .collect();
    projects.retain(|project| surviving.contains(project.id.as_str()));
    projects.sort_by(|left, right| left.id.cmp(&right.id));
    projects.dedup_by(|left, right| left.id == right.id);
    (projects, complete)
}

/// Maven projects of the selected poms. Returns whether every pom parsed and
/// every listed module's pom is present.
fn maven_units(sources: &[(BuildSystem, &Path, &str)], units: &mut Vec<BuildUnit>) -> (bool, bool) {
    let mut complete = true;
    let mut reactor_incomplete = false;
    let mut projects = Vec::new();
    for (system, path, text) in sources {
        if *system != BuildSystem::Maven {
            continue;
        }
        match read_maven_project(path, text) {
            Some(parsed) => {
                complete &= parsed.dependencies_complete;
                reactor_incomplete |= parsed.has_profiles;
                projects.push(parsed);
            }
            None => {
                complete = false;
                reactor_incomplete = true;
            }
        }
    }
    let mut parent_of: HashMap<&Path, Vec<&MavenProject>> = HashMap::default();
    for parent in &projects {
        for module in &parent.modules {
            parent_of.entry(module.as_path()).or_default().push(parent);
        }
    }
    // A listed module with no pom in the workspace is a reactor this reader
    // cannot see the whole of.
    if projects
        .iter()
        .flat_map(|parsed| &parsed.modules)
        .any(|module| !projects.iter().any(|parsed| parsed.pom == *module))
    {
        complete = false;
        reactor_incomplete = true;
    }
    for parsed in &projects {
        let dependencies: Vec<_> = parsed
            .dependencies
            .iter()
            .map(|dependency| BuildDependency {
                name: dependency.artifact_id.clone(),
                maven_group: Some(dependency.group_id.clone()),
                maven_version: Some(dependency.version.clone()),
                kind: dependency.kind,
            })
            .collect();
        let parents = parent_of.get(parsed.pom.as_path());
        let parents: Vec<_> = parents.map_or_else(
            || vec![None],
            |parents| parents.iter().map(|parent| Some(*parent)).collect(),
        );
        for parent in parents {
            units.push(BuildUnit {
                system: BuildSystem::Maven,
                maven_group: Some(parsed.group_id.clone()),
                maven_version: Some(parsed.version.clone()),
                declaration: parsed.pom.clone(),
                directory: parsed.directory.clone(),
                name: parsed.artifact_id.clone(),
                parent: parent.map(|parent| (parent.artifact_id.clone(), parent.pom.clone())),
                dependencies: dependencies.clone(),
                source_roots: parsed.source_roots.to_vec(),
            });
        }
    }
    (complete, reactor_incomplete)
}

/// Gradle projects: each settings file's root and includes, and each build
/// script outside every settings file as a single-project build. Returns
/// whether every file was read.
fn gradle_units(
    sources: &[(BuildSystem, &Path, &str)],
    units: &mut Vec<BuildUnit>,
    unavailable_settings: bool,
) -> (bool, bool) {
    if unavailable_settings {
        return (false, false);
    }
    let mut settings_dirs = std::collections::HashSet::new();
    for (system, path, text) in sources {
        if *system != BuildSystem::Gradle
            || !path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| GRADLE_SETTINGS.contains(&n))
        {
            continue;
        }
        if !settings_dirs.insert(path.parent().unwrap_or(Path::new("")))
            || gradle_settings_is_unsafe(path, text)
        {
            return (false, false);
        }
    }
    let mut complete = true;
    let gradle = sources
        .iter()
        .filter(|(system, _, _)| *system == BuildSystem::Gradle)
        .collect::<Vec<_>>();
    let named = |directory: &Path, names: &[&str]| {
        let mut candidates = gradle.iter().filter(|(_, path, _)| {
            path.parent().unwrap_or(Path::new("")) == directory
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| names.contains(&name))
        });
        let result = candidates.next().map(|(_, path, text)| (*path, *text));
        if candidates.next().is_some() {
            None
        } else {
            result
        }
    };
    let mut checked_directories = std::collections::HashSet::new();
    for (_, path, _) in &gradle {
        let directory = path.parent().unwrap_or(Path::new(""));
        if checked_directories.insert(directory) {
            for names in [GRADLE_SETTINGS, GRADLE_BUILDS] {
                let count = gradle
                    .iter()
                    .filter(|(_, path, _)| {
                        path.parent().unwrap_or(Path::new("")) == directory
                            && path
                                .file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|name| names.contains(&name))
                    })
                    .count();
                if count > 1 {
                    complete = false;
                }
            }
        }
    }
    let settings_directories = gradle
        .iter()
        .filter(|(_, path, _)| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| GRADLE_SETTINGS.contains(&name))
        })
        .map(|(_, path, _)| path.parent().unwrap_or(Path::new("")))
        .collect::<Vec<_>>();
    // (directory, name, parent name and listing settings file) per project.
    type GradleProject = (PathBuf, String, Option<(String, PathBuf)>);
    let mut projects: Vec<GradleProject> = Vec::new();
    for directory in &settings_directories {
        let Some((settings_path, settings_text)) = named(directory, &GRADLE_SETTINGS) else {
            complete = false;
            continue;
        };
        let settings = if settings_path.extension().is_some_and(|ext| ext == "kts") {
            read_gradle_settings(settings_text)
        } else {
            None
        };
        let Some(settings) = settings else {
            complete = false;
            continue;
        };
        complete &= settings.unread.is_empty();
        let root_name = settings.root_name.clone().unwrap_or_else(|| {
            directory
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| ":".to_owned())
        });
        projects.push((directory.to_path_buf(), root_name.clone(), None));
        for (include, _) in &settings.includes {
            // `include("a:b")` also creates `:a`; each project's parent is
            // the one path segment above it, the root for a top-level one.
            let segments = include
                .trim_start_matches(':')
                .split(':')
                .filter(|segment| !segment.is_empty())
                .collect::<Vec<_>>();
            for depth in 1..=segments.len() {
                let parent = if depth == 1 {
                    root_name.clone()
                } else {
                    format!(":{}", segments[..depth - 1].join(":"))
                };
                projects.push((
                    directory.join(segments[..depth].iter().collect::<PathBuf>()),
                    format!(":{}", segments[..depth].join(":")),
                    Some((parent, settings_path.to_path_buf())),
                ));
            }
        }
    }
    // A build script under no settings file is a single-project build.
    for (_, path, _) in &gradle {
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !GRADLE_BUILDS.contains(&name) {
            continue;
        }
        let directory = path.parent().unwrap_or(Path::new(""));
        if settings_directories
            .iter()
            .any(|settings| directory.starts_with(settings))
        {
            continue;
        }
        // A Groovy script declares a project this reader cannot see into,
        // so it names none.
        if path.extension().is_none_or(|ext| ext != "kts") {
            complete = false;
            continue;
        }
        let name = directory
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| ":".to_owned());
        projects.push((directory.to_path_buf(), name, None));
    }
    projects.sort();
    projects.dedup();
    for (directory, name, parent) in &projects {
        let listing = parent.as_ref().map(|(_, listing)| listing.clone());
        let build = named(directory, &GRADLE_BUILDS);
        let Some(declaration) = build
            .map(|(path, _)| path.to_path_buf())
            .or_else(|| listing.clone())
            .or_else(|| named(directory, &GRADLE_SETTINGS).map(|(path, _)| path.to_path_buf()))
        else {
            complete = false;
            continue;
        };
        let read = build.and_then(|(path, text)| {
            path.extension()
                .is_some_and(|ext| ext == "kts")
                .then(|| read_gradle_build(text))
                .flatten()
        });
        if build.is_some() && read.is_none() {
            complete = false;
        }
        let (source_roots, dependencies) = match &read {
            Some(script) => {
                complete &= script.unread.is_empty();
                let roots = if script
                    .plugins
                    .iter()
                    .any(|plugin| GRADLE_JVM_PLUGINS.contains(&plugin.as_str()))
                {
                    BuildUnit::default_layout(directory)
                } else {
                    Vec::new()
                };
                let dependencies = script
                    .declarations
                    .iter()
                    .filter_map(|declaration| match &declaration.target {
                        GradleTarget::Project(path) => Some(BuildDependency {
                            name: format!(":{}", path.trim_start_matches(':')),
                            maven_group: None,
                            maven_version: None,
                            kind: gradle_configuration_scope(&declaration.configuration),
                        }),
                        _ => None,
                    })
                    .collect();
                (roots, dependencies)
            }
            None => (Vec::new(), Vec::new()),
        };
        units.push(BuildUnit {
            system: BuildSystem::Gradle,
            maven_group: None,
            maven_version: None,
            declaration,
            directory: directory.clone(),
            name: name.clone(),
            parent: parent.clone(),
            dependencies,
            source_roots,
        });
    }
    (complete, true)
}

/// The scope a Gradle configuration name implies.
pub(crate) fn gradle_configuration_scope(configuration: &str) -> DependencyScope {
    match configuration {
        "implementation" | "api" | "compile" => DependencyScope::Compile,
        "compileOnly" | "compileOnlyApi" | "annotationProcessor" | "kapt" | "ksp" => {
            DependencyScope::Provided
        }
        "runtimeOnly" | "runtime" => DependencyScope::Runtime,
        name if name.starts_with("test") => DependencyScope::Test,
        _ => DependencyScope::Unknown,
    }
}

/// sbt projects of each outermost `build.sbt`: its `project` definitions,
/// and the root project sbt synthesizes at the build directory when none is
/// defined there. Returns whether every build file was read.
fn sbt_units(sources: &[(BuildSystem, &Path, &str)], units: &mut Vec<BuildUnit>) -> bool {
    let mut complete = true;
    let builds = sources
        .iter()
        .filter(|(system, _, _)| *system == BuildSystem::Sbt)
        .collect::<Vec<_>>();
    for (_, path, text) in &builds {
        let directory = path.parent().unwrap_or(Path::new(""));
        // A nested build.sbt adds settings to the project based there.
        if builds.iter().any(|(_, other, _)| {
            let other = other.parent().unwrap_or(Path::new(""));
            other != directory && directory.starts_with(other)
        }) {
            continue;
        }
        let Some(build) = read_sbt_build(text) else {
            complete = false;
            continue;
        };
        complete &= build.unread.is_empty();
        let base = |relative: &str| normalize_relative_path_from(directory, Path::new(relative));
        let roots = build
            .projects
            .iter()
            .filter(|project| base(&project.directory).as_deref() == Some(directory))
            .collect::<Vec<_>>();
        let root = match roots.as_slice() {
            [] => Some("root".to_owned()),
            [project] => Some(project.id.clone()),
            _ => {
                complete = false;
                None
            }
        };
        if roots.is_empty() {
            units.push(BuildUnit {
                system: BuildSystem::Sbt,
                maven_group: None,
                maven_version: None,
                declaration: path.to_path_buf(),
                directory: directory.to_path_buf(),
                name: "root".to_owned(),
                parent: None,
                dependencies: Vec::new(),
                source_roots: BuildUnit::default_layout(directory),
            });
        }
        for project in &build.projects {
            let Some(project_directory) = base(&project.directory) else {
                complete = false;
                continue;
            };
            units.push(BuildUnit {
                system: BuildSystem::Sbt,
                maven_group: None,
                maven_version: None,
                declaration: path.to_path_buf(),
                directory: project_directory.clone(),
                name: project.id.clone(),
                parent: root.as_ref().and_then(|root| {
                    (project.id != *root).then(|| (root.clone(), path.to_path_buf()))
                }),
                dependencies: project
                    .depends_on
                    .iter()
                    .map(|(name, scope)| BuildDependency {
                        name: name.clone(),
                        maven_group: None,
                        maven_version: None,
                        kind: *scope,
                    })
                    .collect(),
                source_roots: BuildUnit::default_layout(&project_directory),
            });
        }
    }
    complete
}

use brokk_bifrost_core::path_utils::normalize_relative_path_from;

/// One pom, read.
struct MavenProject {
    has_profiles: bool,
    /// Workspace-relative path of the pom itself.
    pom: PathBuf,
    /// Workspace-relative directory the pom governs.
    directory: PathBuf,
    group_id: String,
    artifact_id: String,
    version: MavenValue,
    /// Workspace-relative pom paths of the modules this pom lists.
    modules: Vec<PathBuf>,
    dependencies: Vec<MavenDependency>,
    dependencies_complete: bool,
    source_roots: [(&'static str, PathBuf); 2],
}

struct MavenDependency {
    group_id: String,
    artifact_id: String,
    version: MavenValue,
    kind: DependencyScope,
}

fn source_set_name(artifact_id: &str, role: &str) -> String {
    format!("{artifact_id}:{role}")
}

/// A file two declared source sets both claim is ambiguous, not owned by
/// whichever the walk reached first.
fn collapse_ambiguous_ownership(ownership: &mut Vec<FileOwnership>) {
    ownership.sort_by(|left, right| {
        (&left.file, &left.source_set).cmp(&(&right.file, &right.source_set))
    });
    let mut collapsed: Vec<FileOwnership> = Vec::with_capacity(ownership.len());
    for entry in ownership.drain(..) {
        match collapsed.last_mut() {
            Some(previous) if previous.file == entry.file => {
                if previous.source_set_id != entry.source_set_id
                    || previous.target_id != entry.target_id
                {
                    previous.source_set = None;
                    previous.target = None;
                    previous.source_set_id = None;
                    previous.target_id = None;
                    previous.state = FileOwnershipState::Ambiguous;
                }
            }
            _ => collapsed.push(entry),
        }
    }
    *ownership = collapsed;
}

fn read_maven_project(path: &Path, source: &str) -> Option<MavenProject> {
    let facts = maven_configuration_from_bytes(path, source.as_bytes())?;
    let has_profiles = facts.limitations.contains(&MavenModelLimitation::Profiles);
    let source_roots = facts.default_source_roots();
    let modules = facts
        .modules
        .into_iter()
        .map(|module| {
            let MavenValue::Resolved(module) = module else {
                return None;
            };
            Some(
                normalize_relative_path_from(&facts.directory, Path::new(&module))?.join("pom.xml"),
            )
        })
        .collect::<Option<Vec<_>>>()?;
    let mut dependencies_complete = true;
    let dependencies = facts
        .dependencies
        .into_iter()
        .filter_map(|dependency| {
            let MavenValue::Resolved(group_id) = dependency.group_id else {
                dependencies_complete = false;
                return None;
            };
            let MavenValue::Resolved(artifact_id) = dependency.artifact_id else {
                dependencies_complete = false;
                return None;
            };
            if group_id.is_empty() || artifact_id.is_empty() {
                dependencies_complete = false;
                return None;
            }
            Some(MavenDependency {
                group_id,
                artifact_id,
                version: dependency.version,
                kind: dependency.topology_kind,
            })
        })
        .collect();
    Some(MavenProject {
        has_profiles,
        pom: path.to_path_buf(),
        directory: facts.directory,
        group_id: facts.group_id,
        artifact_id: facts.artifact_id,
        version: facts.version,
        modules,
        dependencies,
        dependencies_complete,
        source_roots,
    })
}

// Preserve the engine paths while store consumers use the lower owner.
#[allow(unused_imports)]
pub use brokk_bifrost_analysis::analyzer::store::maven::{
    JvmSourceDomain, MAVEN_SOURCE_SETS, MavenConfigurationFacts, MavenDependencyFacts,
    MavenModelLimitation, MavenValue, maven_configuration_from_bytes, maven_scope_edge_kind,
    maven_value, read_maven_configuration, source_set, source_set_sees,
};

#[cfg(test)]
mod tests {

    use crate::analyzer::jvm::topology::*;

    use brokk_bifrost_analysis::analyzer::topology::AxisSupport;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::project::TestProject;

    fn named<'a>(
        topology: &'a WorkspaceTopology,
        kind: TopologyEntityKind,
        name: &str,
    ) -> Option<&'a TopologyEntity> {
        let mut rows = topology
            .entities_of_kind(kind)
            .filter(|row| row.name == name);
        let row = rows.next();
        assert!(rows.next().is_none(), "test expected a unique name");
        row
    }

    fn test_target_id(topology: &WorkspaceTopology, name: &str) -> TopologyEntityId {
        if let Some(target) = named(topology, TopologyEntityKind::Target, name) {
            return target.id().clone();
        }
        let root = CanonicalRelPath::new(Some(Path::new(name))).unwrap();
        let project = topology_entity_id(
            TopologyBuildSystem::Maven,
            TopologyEntityKind::BuildProject,
            &TopologyDefiningLocation::Project {
                root,
                manifest: None,
            },
            name,
        )
        .unwrap();
        topology_entity_id(
            TopologyBuildSystem::Maven,
            TopologyEntityKind::Target,
            &TopologyDefiningLocation::Target {
                project_id: project,
                target_kind: TargetKindTag::Default,
            },
            "",
        )
        .unwrap()
    }

    /// The analysis crate cannot reach the `test-support` inline harness --
    /// that harness depends on this crate -- so this mirrors the sibling
    /// `dependency_discovery` tests' setup.
    fn topology_of(files: &[(&str, &str)]) -> WorkspaceTopology {
        let root = tempfile::tempdir().unwrap().keep();
        for (path, source) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let project = TestProject::new(root, Language::Java);
        jvm_topology(&project).expect("a fixture with a pom applies the Maven model")
    }

    fn selected_topology(inputs: &[(&str, Option<&str>)]) -> WorkspaceTopology {
        jvm_topology_from_inputs(
            inputs.iter().map(|(path, _)| Path::new(path)),
            inputs
                .iter()
                .map(|(path, text)| (Path::new(path), text.map(str::as_bytes))),
        )
    }

    const PROOF_ROOT: &str = r#"<project><groupId>g</groupId><artifactId>root</artifactId><version>1</version><modules><module>app</module><module>lib</module></modules></project>"#;
    const PROOF_LIB: &str = r#"<project><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version></project>"#;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: malformed settings still consume the bounded evidence file budget"
    )]
    fn malformed_gradle_settings_consume_file_budget() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyEvidenceGapKind, DependencyFileEvidenceLimits,
        };
        use brokk_bifrost_analysis::analyzer::store::{
            WorkspaceConfigurationInput, WorkspaceId, WorkspaceSnapshots,
            dependency_file_evidence::NonQueryEvidenceReadRecorder,
        };
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        let max = DependencyFileEvidenceLimits::default().max_files;
        let configs: Vec<_> = (0..=max)
            .map(|i| {
                WorkspaceConfigurationInput::new(
                    format!("sub{i:03}/settings.gradle.kts"),
                    vec![0xff].into(),
                )
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&dir.path().join("evidence.db")).unwrap();
        let workspace = WorkspaceId("e".repeat(64));
        let generation = store
            .ensure_language_epoch_value("java", "21267-budget")
            .unwrap();
        let snapshot = store
            .sync_workspace_inputs_for_workspace(
                &workspace,
                "java",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &configs,
                &[],
                &[],
            )
            .unwrap();
        let evidence = store
            .dependency_file_evidence(
                &WorkspaceSnapshots::from_iter([("java".into(), snapshot)]),
                Language::Java,
                &NonQueryEvidenceReadRecorder,
            )
            .unwrap();
        assert_eq!(
            evidence
                .gaps
                .iter()
                .filter(|g| g.kind == DependencyEvidenceGapKind::Malformed)
                .count(),
            max
        );
        assert!(
            evidence
                .gaps
                .iter()
                .any(|g| g.kind == DependencyEvidenceGapKind::Limit)
        );
        assert!(
            evidence
                .gaps
                .iter()
                .any(|g| g.kind == DependencyEvidenceGapKind::Unresolved
                    && g.message.contains("Gradle project ownership withheld"))
        );
        assert!(evidence.rows.is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: a later acquisition limit only withholds Gradle owners when settings remain unread"
    )]
    fn acquisition_limit_checks_remaining_gradle_settings() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyEvidenceGapKind, DependencyEvidenceKind, DependencyFileEvidenceLimits,
        };
        use brokk_bifrost_analysis::analyzer::store::{
            WorkspaceConfigurationInput, WorkspaceId, WorkspaceSnapshots,
            dependency_file_evidence::NonQueryEvidenceReadRecorder,
        };
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        let oversized = || vec![b'x'; DependencyFileEvidenceLimits::default().max_file_bytes + 1];
        for after in [false, true] {
            let inputs = if after {
                vec![
                    (
                        "a/build.gradle.kts",
                        b"dependencies { implementation(\"g:root:1.0\") }".to_vec(),
                    ),
                    ("m/pom.xml", oversized()),
                    (
                        "z/settings.gradle.kts",
                        b"rootProject.name = \"root\"".to_vec(),
                    ),
                ]
            } else {
                vec![
                    (
                        "build.gradle.kts",
                        b"dependencies { implementation(\"g:root:1.0\") }".to_vec(),
                    ),
                    ("gradle.lockfile", b"g:root:1.0=compileClasspath\n".to_vec()),
                    (
                        "settings.gradle.kts",
                        b"rootProject.name = \"root\"".to_vec(),
                    ),
                    ("z/pom.xml", oversized()),
                ]
            };
            let configs: Vec<_> = inputs
                .into_iter()
                .map(|(p, b)| WorkspaceConfigurationInput::new(p.into(), b.into()))
                .collect();
            let dir = tempfile::tempdir().unwrap();
            let store = AnalyzerStore::open_persistent(&dir.path().join("evidence.db")).unwrap();
            let workspace = WorkspaceId("d".repeat(64));
            let generation = store
                .ensure_language_epoch_value("java", "21267-limit-tail")
                .unwrap();
            let snapshot = store
                .sync_workspace_inputs_for_workspace(
                    &workspace,
                    "java",
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &configs,
                    &[],
                    &[],
                )
                .unwrap();
            let evidence = store
                .dependency_file_evidence(
                    &WorkspaceSnapshots::from_iter([("java".into(), snapshot)]),
                    Language::Java,
                    &NonQueryEvidenceReadRecorder,
                )
                .unwrap();
            let limit = if after { "m/pom.xml" } else { "z/pom.xml" };
            assert!(
                evidence
                    .gaps
                    .iter()
                    .any(|g| g.kind == DependencyEvidenceGapKind::Limit
                        && g.build_file == Path::new(limit)),
                "{:?}",
                evidence.gaps
            );
            let gap = evidence.gaps.iter().find(|g| {
                g.kind == DependencyEvidenceGapKind::Unresolved
                    && g.message.contains("Gradle project ownership withheld")
            });
            if after {
                assert_eq!(gap.unwrap().build_file, Path::new("z/settings.gradle.kts"));
                assert!(!evidence.rows.iter().any(|r| r.package == "g:root"));
            } else {
                assert!(gap.is_none(), "{:?}", evidence.gaps);
                for kind in [
                    DependencyEvidenceKind::Declared,
                    DependencyEvidenceKind::Locked,
                ] {
                    assert!(
                        evidence.rows.iter().any(|r| r.package == "g:root"
                            && r.kind == kind
                            && r.declared_by.is_some()),
                        "{:?}",
                        evidence.rows
                    );
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: live Gradle settings must not accept lossy UTF-8 decoding"
    )]
    fn live_gradle_settings_reject_lossy_decoding() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        std::fs::create_dir_all(root.join("app")).unwrap();
        std::fs::write(root.join("pom.xml"), "<project><groupId>g</groupId><artifactId>maven</artifactId><version>1</version></project>").unwrap();
        std::fs::write(
            root.join("build.gradle.kts"),
            "dependencies { implementation(project(\":app\")) }",
        )
        .unwrap();
        std::fs::write(root.join("app/build.gradle.kts"), "plugins { java }").unwrap();
        for (settings, valid) in [
            (b"// \xff\ninclude(\":app\")\n".as_slice(), false),
            ("// caf\u{e9}\ninclude(\":app\")\n".as_bytes(), true),
        ] {
            std::fs::write(root.join("settings.gradle.kts"), settings).unwrap();
            let project = TestProject::new(root.clone(), Language::Java);
            let topology = jvm_topology(&project).unwrap();
            assert!(
                topology
                    .entities_of_kind(TopologyEntityKind::BuildProject)
                    .any(|e| e.name == "maven")
            );
            let app = topology
                .entities_of_kind(TopologyEntityKind::Target)
                .any(|e| e.name == ":app");
            assert_eq!(app, valid);
            assert_eq!(topology.edges().len(), usize::from(valid));
            if !valid {
                assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
                assert_eq!(
                    topology
                        .entities_of_kind(TopologyEntityKind::Target)
                        .count(),
                    1
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: acquisition gap on the first Gradle settings still reports unresolved ownership"
    )]
    fn first_settings_acquisition_gap_is_unresolved() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyEvidenceGapKind, DependencyFileEvidenceLimits,
        };
        use brokk_bifrost_analysis::analyzer::store::{
            WorkspaceConfigurationInput, WorkspaceId, WorkspaceSnapshots,
            dependency_file_evidence::NonQueryEvidenceReadRecorder,
        };
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        let too_big = || vec![b'x'; DependencyFileEvidenceLimits::default().max_file_bytes + 1];
        for (inputs, expected, unresolved) in [
            (
                vec![("settings.gradle.kts", vec![0xff])],
                DependencyEvidenceGapKind::Malformed,
                true,
            ),
            (
                vec![
                    ("settings.gradle.kts", too_big()),
                    ("z/build.gradle.kts", b"plugins { java }".to_vec()),
                ],
                DependencyEvidenceGapKind::Limit,
                true,
            ),
            (
                vec![("pom.xml", too_big())],
                DependencyEvidenceGapKind::Limit,
                false,
            ),
        ] {
            let configs: Vec<_> = inputs
                .into_iter()
                .map(|(p, b)| WorkspaceConfigurationInput::new(p.into(), b.into()))
                .collect();
            let dir = tempfile::tempdir().unwrap();
            let store = AnalyzerStore::open_persistent(&dir.path().join("evidence.db")).unwrap();
            let workspace = WorkspaceId("c".repeat(64));
            let generation = store
                .ensure_language_epoch_value("java", "21267-first-settings")
                .unwrap();
            let snapshot = store
                .sync_workspace_inputs_for_workspace(
                    &workspace,
                    "java",
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &configs,
                    &[],
                    &[],
                )
                .unwrap();
            let evidence = store
                .dependency_file_evidence(
                    &WorkspaceSnapshots::from_iter([("java".into(), snapshot)]),
                    Language::Java,
                    &NonQueryEvidenceReadRecorder,
                )
                .unwrap();
            assert!(
                evidence.gaps.iter().any(|g| g.kind == expected),
                "{:?}",
                evidence.gaps
            );
            assert_eq!(
                evidence
                    .gaps
                    .iter()
                    .any(|g| g.kind == DependencyEvidenceGapKind::Unresolved
                        && g.message.contains("Gradle project ownership withheld")),
                unresolved,
                "{:?}",
                evidence.gaps
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: unknown Gradle project locations withhold workspace owners and evidence"
    )]
    fn unsafe_gradle_settings_withhold_all_gradle_owners() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyEvidenceGapKind, DependencyFileEvidenceLimits,
        };
        use brokk_bifrost_core::analyzer::{model::ProjectFile, project::ProjectSourceSnapshot};
        let root = tempfile::tempdir().unwrap();
        let pom = "<project><groupId>g</groupId><artifactId>m</artifactId><version>1</version><modules><module>lib</module></modules><dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1</version></dependency></dependencies></project>";
        let lib = "<project><groupId>g</groupId><artifactId>lib</artifactId><version>1</version></project>";
        assert!(!gradle_settings_may_remap_projects(
            "// includeFlat projectDir\nval note = \"setProjectDir\""
        ));
        for settings in [
            "project(\":app\").projectDir = file(\"x\")",
            "project(\":app\").setProjectDir(file(\"x\"))",
            "includeFlat(\"app\")",
            "buildFileName = \"other\"",
            "setBuildFileName(\"other\")",
            "include(subprojects)",
            "rootProject.name = dynamicName",
            "includeBuild(\"../other\")",
            "if (",
        ] {
            let inputs = [
                ("pom.xml", pom),
                ("lib/pom.xml", lib),
                ("one/settings.gradle.kts", "rootProject.name = \"one\""),
                ("two/settings.gradle.kts", settings),
            ];
            let (projects, complete) =
                declared_build_projects(inputs.iter().map(|(p, s)| (Path::new(p), *s)));
            assert!(!complete, "{settings}");
            assert!(projects.iter().all(|p| p.system == BuildSystem::Maven));
            assert_eq!(projects.len(), 2);
            let topology = topology_of(&inputs);
            assert_eq!(topology.edges().len(), 1);
            assert!(
                topology
                    .entities_of_kind(TopologyEntityKind::Target)
                    .any(|t| t.name == "lib")
            );
            let selected: Vec<_> = inputs
                .iter()
                .map(|(p, s)| {
                    (
                        ProjectFile::new(root.path(), p),
                        ProjectSourceSnapshot::disk(*s),
                    )
                })
                .collect();
            let evidence = super::super::dependency_evidence::collect_jvm_dependency_evidence(
                &selected,
                &DependencyFileEvidenceLimits::default(),
            );
            assert!(
                evidence
                    .gaps
                    .iter()
                    .any(|g| g.kind == DependencyEvidenceGapKind::Unresolved),
                "{settings}"
            );
        }
        for settings in [
            [("one/settings.gradle.kts", ""), ("two/settings.gradle", "")],
            [("one/settings.gradle.kts", ""), ("one/settings.gradle", "")],
        ] {
            let (projects, complete) =
                declared_build_projects(settings.iter().map(|(p, s)| (Path::new(p), *s)));
            assert!(!complete);
            assert!(projects.is_empty());
        }
    }

    fn stored_java_evidence(
        inputs: Vec<(&str, Vec<u8>)>,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence {
        use brokk_bifrost_analysis::analyzer::store::{
            WorkspaceConfigurationInput, WorkspaceId, WorkspaceSnapshots,
            dependency_file_evidence::NonQueryEvidenceReadRecorder,
        };
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        let configs: Vec<_> = inputs
            .into_iter()
            .map(|(p, b)| WorkspaceConfigurationInput::new(p.into(), b.into()))
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&dir.path().join("evidence.db")).unwrap();
        let workspace = WorkspaceId("b".repeat(64));
        let generation = store
            .ensure_language_epoch_value("java", "21267-acquisition")
            .unwrap();
        let snapshot = store
            .sync_workspace_inputs_for_workspace(
                &workspace,
                "java",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &configs,
                &[],
                &[],
            )
            .unwrap();
        store
            .dependency_file_evidence(
                &WorkspaceSnapshots::from_iter([("java".into(), snapshot)]),
                Language::Java,
                &NonQueryEvidenceReadRecorder,
            )
            .unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22530: unavailable Gradle settings dropped unowned catalog rows when a build survived"
    )]
    fn unavailable_gradle_settings_preserve_catalog_rows_across_store_and_direct_reads() {
        use super::super::dependency_evidence::collect_jvm_dependency_evidence_with_unavailable;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyEvidenceGapKind, DependencyEvidenceKind, DependencyFileEvidenceLimits,
        };
        use brokk_bifrost_analysis::analyzer::store::SelectedUnavailableDependencyInputs;
        use brokk_bifrost_core::analyzer::{model::ProjectFile, project::ProjectSourceSnapshot};

        let root = tempfile::tempdir().unwrap();
        let limits = DependencyFileEvidenceLimits::default();
        let catalog = "gradle/libs.versions.toml";
        let readable = [
            (
                "app/build.gradle.kts",
                r#"dependencies { implementation("g:app:1") }"#,
            ),
            (catalog, "[libraries]\ncat = \"g:cat:1.0\"\n"),
        ];
        let configs = || {
            readable
                .into_iter()
                .map(|(path, text)| (path, text.as_bytes().to_vec()))
                .collect::<Vec<_>>()
        };
        let snapshot = |(path, text): (&str, &str)| {
            (
                ProjectFile::new(root.path(), path),
                ProjectSourceSnapshot::disk(text),
            )
        };
        let mut inputs = configs();
        inputs.push(("settings.gradle.kts", vec![0xff]));
        let stored = stored_java_evidence(inputs);
        assert!(
            stored
                .gaps
                .iter()
                .any(|g| g.kind == DependencyEvidenceGapKind::Malformed)
        );
        let direct = collect_jvm_dependency_evidence_with_unavailable(
            &readable.map(snapshot),
            SelectedUnavailableDependencyInputs {
                paths: &[(
                    "settings.gradle.kts".into(),
                    DependencyEvidenceGapKind::Malformed,
                )],
                truncated: false,
            },
            &limits,
        );

        // No settings here. The readable build and catalog sort before enough
        // lockfiles to overflow both the selection and the unavailable path list.
        let locks: Vec<_> = (0..2 * limits.max_files)
            .map(|i| format!("z{i:06}/gradle.lockfile"))
            .collect();
        let mut inputs = configs();
        inputs.extend(locks.iter().map(|path| (path.as_str(), Vec::new())));
        let capped = stored_java_evidence(inputs);
        let admitted = limits.max_files - readable.len();
        assert!(
            capped
                .gaps
                .iter()
                .any(|g| g.kind == DependencyEvidenceGapKind::Limit
                    && g.build_file == Path::new(&locks[admitted]))
        );
        let mut selected = readable.map(snapshot).to_vec();
        selected.extend(
            locks[..admitted]
                .iter()
                .map(|path| snapshot((path.as_str(), ""))),
        );
        let unavailable: Vec<_> = locks[admitted..]
            .iter()
            .take(limits.max_files)
            .map(|path| (PathBuf::from(path), DependencyEvidenceGapKind::Limit))
            .collect();
        let truncated = collect_jvm_dependency_evidence_with_unavailable(
            &selected,
            SelectedUnavailableDependencyInputs {
                paths: &unavailable,
                truncated: true,
            },
            &limits,
        );

        assert_eq!(
            [&direct.rows, &capped.rows, &truncated.rows],
            [&stored.rows; 3],
            "direct settings, store truncated, direct truncated vs store settings"
        );
        for (label, evidence) in [
            ("store settings", &stored),
            ("direct settings", &direct),
            ("store truncated", &capped),
            ("direct truncated", &truncated),
        ] {
            assert!(
                evidence.rows.iter().all(|row| row.declared_by.is_none()),
                "{label}: {:?}",
                evidence.rows
            );
            assert!(
                evidence
                    .rows
                    .iter()
                    .any(|row| row.build_file == Path::new(catalog)
                        && row.package == "g:cat"
                        && row.kind == DependencyEvidenceKind::Constraint),
                "{label}: {:?}",
                evidence.rows
            );
            assert!(
                evidence
                    .gaps
                    .iter()
                    .any(|gap| gap.kind == DependencyEvidenceGapKind::Unresolved
                        && gap.build_file == Path::new(catalog)),
                "{label}: {:?}",
                evidence.gaps
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: settings acquisition gaps cannot retain Gradle ownership in stored evidence"
    )]
    fn settings_acquisition_gaps_withhold_stored_gradle_owners() {
        use brokk_bifrost_analysis::analyzer::semantic_model::DependencyEvidenceKind;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyEvidenceGapKind, DependencyFileEvidenceLimits,
        };
        for case in 0..3 {
            let mut inputs = vec![
                ("a/settings.gradle.kts", b"rootProject.name = \"a\"".to_vec()),
                ("a/build.gradle.kts", b"dependencies { implementation(\"g:root:1\") }".to_vec()),
                ("a/gradle.lockfile", b"g:root:1=compileClasspath\n".to_vec()),
                ("a/.java-version", b"21\n".to_vec()),
                ("a/gradle/libs.versions.toml", b"[libraries]\ncat = \"g:cat:1.0\"\n".to_vec()),
                ("pom.xml", b"<project><groupId>g</groupId><artifactId>m</artifactId><version>1</version><dependencies><dependency><groupId>g</groupId><artifactId>mav</artifactId><version>1</version></dependency></dependencies></project>".to_vec()),
            ];
            if case != 0 {
                inputs.push((
                    "z/settings.gradle.kts",
                    if case == 1 {
                        vec![0xff]
                    } else {
                        vec![b'x'; DependencyFileEvidenceLimits::default().max_file_bytes + 1]
                    },
                ));
            }
            let evidence = stored_java_evidence(inputs);
            assert!(
                evidence
                    .rows
                    .iter()
                    .any(|r| r.package == "g:mav" && r.declared_by.is_some()),
                "{:?}",
                evidence.rows
            );
            if case == 0 {
                for kind in [
                    DependencyEvidenceKind::Declared,
                    DependencyEvidenceKind::Locked,
                ] {
                    assert!(
                        evidence.rows.iter().any(|r| r.package == "g:root"
                            && r.kind == kind
                            && r.declared_by.is_some()),
                        "{:?}",
                        evidence.rows
                    );
                }
                assert!(
                    evidence
                        .rows
                        .iter()
                        .any(|r| r.build_file == Path::new("a/.java-version")
                            && r.declared_by.is_some()),
                    "{:?}",
                    evidence.rows
                );
                assert!(
                    evidence
                        .rows
                        .iter()
                        .any(|r| r.package == "g:cat" && r.declared_by.is_some()),
                    "{:?}",
                    evidence.rows
                );
            } else {
                assert!(!evidence.rows.iter().any(|r| r.package == "g:root"));
                assert!(
                    !evidence
                        .rows
                        .iter()
                        .any(|r| r.build_file.starts_with("a") && r.declared_by.is_some())
                );
                assert!(
                    evidence
                        .rows
                        .iter()
                        .any(|r| r.package == "g:cat" && r.declared_by.is_none()),
                    "{:?}",
                    evidence.rows
                );
                assert!(
                    evidence
                        .gaps
                        .iter()
                        .any(|g| g.kind == DependencyEvidenceGapKind::Unresolved)
                );
                let expected = if case == 1 {
                    DependencyEvidenceGapKind::Malformed
                } else {
                    DependencyEvidenceGapKind::Limit
                };
                assert!(
                    evidence.gaps.iter().any(|g| g.kind == expected),
                    "{:?}",
                    evidence.gaps
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: Maven version ranges and meta-versions cannot prove local edges"
    )]
    fn maven_ranges_and_meta_versions_are_incomplete() {
        for version in ["[1.0]", "[1.0,2.0)", "LATEST", "RELEASE"] {
            let app = format!(
                r#"<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>{version}</version></dependency></dependencies></project>"#
            );
            let topology = topology_of(&[
                ("pom.xml", PROOF_ROOT),
                ("app/pom.xml", &app),
                ("lib/pom.xml", PROOF_LIB),
            ]);
            assert!(named(&topology, TopologyEntityKind::Target, "lib").is_some());
            assert!(topology.edges().is_empty(), "{version}");
            assert_eq!(
                topology.completeness(),
                TopologyCompleteness::Incomplete,
                "{version}"
            );
        }
        let app = r#"<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1.0.0</version></dependency></dependencies></project>"#;
        let lib = PROOF_LIB.replace("<version>1.0</version>", "<version>1</version>");
        let topology = topology_of(&[
            ("pom.xml", PROOF_ROOT),
            ("app/pom.xml", app),
            ("lib/pom.xml", &lib),
        ]);
        assert!(topology.edges().is_empty());
        assert_eq!(topology.completeness(), TopologyCompleteness::Complete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: an incomplete Maven reactor cannot prove local dependency edges"
    )]
    fn missing_or_unreadable_maven_module_withholds_edges() {
        let root = PROOF_ROOT.replace("</modules>", "<module>third</module></modules>");
        let app = r#"<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>"#;
        for third in [None, Some(Some("<project>")), Some(None)] {
            let mut inputs = vec![
                ("pom.xml", Some(root.as_str())),
                ("app/pom.xml", Some(app)),
                ("lib/pom.xml", Some(PROOF_LIB)),
            ];
            if let Some(third) = third {
                inputs.push(("third/pom.xml", third));
            }
            let topology = selected_topology(&inputs);
            assert!(named(&topology, TopologyEntityKind::Target, "app").is_some());
            assert!(named(&topology, TopologyEntityKind::Target, "lib").is_some());
            assert!(topology.edges().is_empty());
            assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: Maven profiles can override versions or add dependencies"
    )]
    fn maven_profiles_withhold_dependency_proofs() {
        for app in [
            r#"<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version><properties><lib.version>2</lib.version></properties><dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>${lib.version}</version></dependency></dependencies><profiles><profile><id>default</id><activation><activeByDefault>true</activeByDefault></activation><properties><lib.version>1</lib.version></properties></profile></profiles></project>"#,
            r#"<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version><profiles><profile><id>default</id><dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></profile></profiles></project>"#,
        ] {
            let topology = topology_of(&[
                ("pom.xml", PROOF_ROOT),
                ("app/pom.xml", app),
                ("lib/pom.xml", PROOF_LIB),
            ]);
            assert!(named(&topology, TopologyEntityKind::Target, "app").is_some());
            assert!(topology.edges().is_empty());
            assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: Gradle custom projectDir cannot select a decoy default directory"
    )]
    fn gradle_custom_project_directory_does_not_select_decoy() {
        let topology = topology_of(&[
            (
                "settings.gradle.kts",
                "include(\":app\", \":consumer\")\nproject(\":app\").projectDir = file(\"real-app\")",
            ),
            ("app/build.gradle.kts", "plugins { `java-library` }"),
            ("real-app/build.gradle.kts", "plugins { `java-library` }"),
            (
                "consumer/build.gradle.kts",
                "dependencies { implementation(project(\":app\")) }",
            ),
        ]);
        assert!(topology.edges().is_empty());
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
        assert!(named(&topology, TopologyEntityKind::Target, ":app").is_none());

        let mixed = topology_of(&[
            (
                "pom.xml",
                r#"<project><groupId>g</groupId><artifactId>maven</artifactId><version>1</version></project>"#,
            ),
            (
                "gradle/settings.gradle.kts",
                "include(\":app\")\nproject(\":app\").projectDir = file(\"real-app\")",
            ),
            ("gradle/app/build.gradle.kts", "plugins { `java-library` }"),
        ]);
        assert!(named(&mixed, TopologyEntityKind::Target, "maven").is_some());
        assert_eq!(mixed.completeness(), TopologyCompleteness::Incomplete);
        assert!(mixed.edges().is_empty());

        let nested = topology_of(&[
            (
                "settings.gradle.kts",
                "include(\":app\", \":consumer\")\nproject(\":app\").apply { projectDir = file(\"real-app\") }",
            ),
            ("app/build.gradle.kts", "plugins { `java-library` }"),
            ("real-app/build.gradle.kts", "plugins { `java-library` }"),
            (
                "consumer/build.gradle.kts",
                "dependencies { implementation(project(\":app\")) }",
            ),
        ]);
        assert_eq!(nested.completeness(), TopologyCompleteness::Incomplete);
        assert!(nested.edges().is_empty());
        assert!(named(&nested, TopologyEntityKind::Target, ":app").is_none());
    }

    #[test]
    fn maven_configuration_preserves_direct_dependency_values_and_limits() {
        let source = br#"<project>
            <parent><groupId>parent</groupId><artifactId>base</artifactId><version>1</version></parent>
            <groupId>example</groupId><artifactId>app</artifactId><version>${revision}</version>
            <properties><revision>21</revision><optionalFlag>true</optionalFlag></properties>
            <modules><module>child</module><module>${missingModule}</module></modules>
            <dependencies>
                <dependency><groupId>example</groupId><artifactId>lib</artifactId>
                    <scope>test</scope><optional>${optionalFlag}</optional><type>test-jar</type><classifier>tests</classifier>
                </dependency>
                <dependency><groupId>${missingGroup}</groupId><version>${managedVersion}</version></dependency>
            </dependencies>
            <profiles/><dependencyManagement/>
            <build><sourceDirectory>custom</sourceDirectory><plugins/></build>
        </project>"#;
        let facts = maven_configuration_from_bytes(Path::new("module/pom.xml"), source).unwrap();
        assert_eq!(facts.group_id, "example");
        assert_eq!(facts.artifact_id, "app");
        assert_eq!(facts.version, MavenValue::Resolved("21".to_owned()));
        assert_eq!(
            facts.modules,
            vec![
                MavenValue::Resolved("child".to_owned()),
                MavenValue::Unresolved
            ]
        );
        assert_eq!(facts.dependencies.len(), 2);
        let dependency = &facts.dependencies[0];
        assert_eq!(dependency.ordinal, 0);
        assert_eq!(
            dependency.group_id,
            MavenValue::Resolved("example".to_owned())
        );
        assert_eq!(
            dependency.artifact_id,
            MavenValue::Resolved("lib".to_owned())
        );
        assert_eq!(dependency.version, MavenValue::Missing);
        assert_eq!(dependency.scope, MavenValue::Resolved("test".to_owned()));
        assert_eq!(dependency.optional, MavenValue::Resolved("true".to_owned()));
        assert_eq!(
            dependency.artifact_type,
            MavenValue::Resolved("test-jar".to_owned())
        );
        assert_eq!(
            dependency.classifier,
            MavenValue::Resolved("tests".to_owned())
        );
        // Current display topology treats only literal true as optional.
        assert_eq!(dependency.topology_kind, DependencyScope::Test);
        let unresolved = &facts.dependencies[1];
        assert_eq!(unresolved.ordinal, 1);
        assert_eq!(unresolved.group_id, MavenValue::Unresolved);
        assert_eq!(unresolved.artifact_id, MavenValue::Missing);
        assert_eq!(unresolved.version, MavenValue::Unresolved);
        assert_eq!(
            facts.limitations,
            vec![
                MavenModelLimitation::ParentModel,
                MavenModelLimitation::Profiles,
                MavenModelLimitation::DependencyManagement,
                MavenModelLimitation::CustomSourceRoots,
                MavenModelLimitation::BuildPlugins
            ]
        );
        assert_eq!(
            facts.default_source_roots(),
            [
                ("main", PathBuf::from("module/src/main")),
                ("test", PathBuf::from("module/src/test"))
            ]
        );
    }

    #[test]
    fn equal_maven_display_names_retain_distinct_configuration_directories() {
        let source =
            br#"<project><groupId>example</groupId><artifactId>same</artifactId></project>"#;
        let first = maven_configuration_from_bytes(Path::new("first/pom.xml"), source).unwrap();
        let second = maven_configuration_from_bytes(Path::new("second/pom.xml"), source).unwrap();
        assert_eq!(first.artifact_id, second.artifact_id);
        assert_ne!(first.directory, second.directory);
        assert_ne!(first.default_source_roots(), second.default_source_roots());
        assert_eq!(first.version, MavenValue::Missing);
        assert!(first.limitations.is_empty());
    }

    #[test]
    fn selected_bytes_and_paths_control_topology_without_project_reads() {
        let domain = domain_pom("");
        let paths = [Path::new("domain/src/main/java/Order.java")];
        let configurations = [
            (Path::new("pom.xml"), Some(ROOT_POM.as_bytes())),
            (Path::new("domain/pom.xml"), Some(domain.as_bytes())),
            (
                Path::new("persistence/pom.xml"),
                Some(PERSISTENCE_POM.as_bytes()),
            ),
        ];
        let before = jvm_topology_from_inputs(paths, configurations);
        assert_eq!(before.completeness(), TopologyCompleteness::Complete);
        assert_eq!(
            before.ownership_of(paths[0]).target.as_deref(),
            Some("domain")
        );

        let replacement = domain.replace(
            "<artifactId>domain</artifactId>",
            "<artifactId>renamed</artifactId>",
        );
        let after = jvm_topology_from_inputs(
            paths,
            [
                configurations[0],
                (Path::new("domain/pom.xml"), Some(replacement.as_bytes())),
                configurations[2],
            ],
        );
        assert_eq!(
            after.ownership_of(paths[0]).target.as_deref(),
            Some("renamed")
        );
        assert!(named(&after, TopologyEntityKind::Target, "domain").is_none());
        assert_eq!(
            before.ownership_of(paths[0]).target.as_deref(),
            Some("domain")
        );

        let removed = jvm_topology_from_inputs(paths, [configurations[0], configurations[2]]);
        assert_eq!(removed.completeness(), TopologyCompleteness::Incomplete);
        assert_eq!(
            removed.ownership_of(paths[0]).state,
            FileOwnershipState::Unknown
        );
        let no_sources = jvm_topology_from_inputs([], configurations);
        assert_eq!(
            no_sources
                .entities_of_kind(TopologyEntityKind::SourceSet)
                .count(),
            0
        );
    }

    #[test]
    fn selected_unavailable_invalid_and_oversized_poms_keep_topology_open() {
        let mut oversized = domain_pom("").into_bytes();
        oversized.resize(MAX_BUILD_METADATA_BYTES + 1, b' ');
        for source in [
            None,
            Some(&b"<invalid/>"[..]),
            Some(&b"\xff"[..]),
            Some(oversized.as_slice()),
        ] {
            let topology = jvm_topology_from_inputs(
                [],
                [
                    (Path::new("pom.xml"), Some(ROOT_POM.as_bytes())),
                    (Path::new("domain/pom.xml"), source),
                    (
                        Path::new("persistence/pom.xml"),
                        Some(PERSISTENCE_POM.as_bytes()),
                    ),
                ],
            );
            assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
            assert!(named(&topology, TopologyEntityKind::Target, "domain").is_none());
        }
        let gradle = jvm_topology_from_inputs(
            [Path::new("src/main/java/App.java")],
            [(
                Path::new("build.gradle"),
                Some(&b"plugins { id 'java' }"[..]),
            )],
        );
        assert_eq!(gradle.completeness(), TopologyCompleteness::Incomplete);
        assert_eq!(
            gradle
                .ownership_of(Path::new("src/main/java/App.java"))
                .state,
            FileOwnershipState::Unknown
        );
    }

    const ROOT_POM: &str = r#"<project>
          <groupId>com.example</groupId>
          <artifactId>app</artifactId>
          <version>1.0</version>
          <modules><module>domain</module><module>persistence</module></modules>
        </project>"#;

    const PERSISTENCE_POM: &str = r#"<project>
          <parent><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0</version></parent>
          <artifactId>persistence</artifactId>
        </project>"#;

    fn domain_pom(dependency: &str) -> String {
        format!(
            r#"<project>
              <parent><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0</version></parent>
              <artifactId>domain</artifactId>
              <dependencies>{dependency}</dependencies>
            </project>"#
        )
    }

    /// The reader names the reactor's projects, targets, and source sets, and
    /// every one of them carries the build file that justifies it.
    #[test]
    fn maven_reactor_becomes_targets_and_source_sets_with_build_file_provenance() {
        let domain = domain_pom("");
        let topology = topology_of(&[
            ("pom.xml", ROOT_POM),
            ("domain/pom.xml", &domain),
            ("domain/src/main/java/Order.java", "class Order {}"),
            ("domain/src/test/java/OrderTest.java", "class OrderTest {}"),
            ("persistence/pom.xml", PERSISTENCE_POM),
            ("persistence/src/main/java/Rows.java", "class Rows {}"),
        ]);

        assert_eq!(topology.completeness(), TopologyCompleteness::Complete);
        assert_eq!(
            topology
                .entities_of_kind(TopologyEntityKind::Target)
                .map(|entity| entity.name.as_str())
                .collect::<Vec<_>>(),
            vec!["app", "domain", "persistence"]
        );
        let domain_target = named(&topology, TopologyEntityKind::Target, "domain")
            .expect("the reactor declares a domain target");
        assert_eq!(
            domain_target.owner_id.as_ref(),
            named(&topology, TopologyEntityKind::BuildProject, "domain")
                .map(|project| project.id())
        );
        assert_eq!(
            domain_target
                .provenance
                .iter()
                .map(|entry| (entry.build_file.clone(), entry.kind))
                .collect::<Vec<_>>(),
            vec![
                (
                    PathBuf::from("domain/pom.xml"),
                    TopologyProvenanceKind::ProjectDeclaration
                ),
                (PathBuf::from("pom.xml"), TopologyProvenanceKind::ModuleList),
            ]
        );

        assert_eq!(
            topology
                .entities_of_kind(TopologyEntityKind::SourceSet)
                .map(|entity| entity.name.as_str())
                .collect::<Vec<_>>(),
            vec!["domain:main", "domain:test", "persistence:main"]
        );
        let ownership = topology.ownership_of(Path::new("domain/src/test/java/OrderTest.java"));
        assert_eq!(ownership.state, FileOwnershipState::Owned);
        assert_eq!(ownership.source_set.as_deref(), Some("domain:test"));
        assert_eq!(ownership.target.as_deref(), Some("domain"));
    }

    /// A file no declared source set claims is explicitly unknown. The reader
    /// has the same `src/main` segments available for it and still refuses to
    /// guess, because no pom declares that directory.
    #[test]
    fn a_file_outside_every_declared_source_set_is_unknown_not_guessed() {
        let domain = domain_pom("");
        let topology = topology_of(&[
            ("pom.xml", ROOT_POM),
            ("domain/pom.xml", &domain),
            ("domain/src/main/java/Order.java", "class Order {}"),
            ("persistence/pom.xml", PERSISTENCE_POM),
            ("scratch/src/main/java/Loose.java", "class Loose {}"),
        ]);
        let ownership = topology.ownership_of(Path::new("scratch/src/main/java/Loose.java"));
        assert_eq!(ownership.state, FileOwnershipState::Unknown);
        assert_eq!(ownership.source_set, None);
        assert_eq!(ownership.target, None);
    }

    /// A declared dependency between two targets of the reactor becomes an
    /// edge carrying the Maven scope and the pom that declares it. An external
    /// coordinate does not.
    #[test]
    fn declared_module_dependencies_become_scoped_edges_anchored_on_their_pom() {
        let domain = domain_pom(
            r#"<dependency><groupId>com.example</groupId><artifactId>persistence</artifactId><version>1.0</version></dependency>
               <dependency><groupId>org.external</groupId><artifactId>library</artifactId><version>2.0</version></dependency>"#,
        );
        let topology = topology_of(&[
            ("pom.xml", ROOT_POM),
            ("domain/pom.xml", &domain),
            ("domain/src/main/java/Order.java", "class Order {}"),
            ("persistence/pom.xml", PERSISTENCE_POM),
            ("persistence/src/main/java/Rows.java", "class Rows {}"),
        ]);

        assert_eq!(topology.edges().len(), 1);
        let edge = &topology.edges()[0];
        assert_eq!(edge.from, "domain");
        assert_eq!(edge.to, "persistence");
        assert_eq!(edge.kind, DependencyScope::Compile);
        assert_eq!(edge.anchor(), Some(Path::new("domain/pom.xml")));
        assert_eq!(
            topology.declares_dependency(
                &test_target_id(&topology, "domain"),
                &test_target_id(&topology, "persistence")
            ),
            (true, TopologyCompleteness::Complete)
        );
        assert_eq!(
            topology.declares_dependency(
                &test_target_id(&topology, "persistence"),
                &test_target_id(&topology, "domain")
            ),
            (false, TopologyCompleteness::Complete)
        );
    }

    /// A test-scoped dependency is a different edge from a compile-scoped one,
    /// so an architecture rule can forbid one and permit the other.
    #[test]
    fn maven_scopes_reach_the_edge_kind() {
        let domain = domain_pom(
            r#"<dependency><groupId>com.example</groupId><artifactId>persistence</artifactId><version>1.0</version><scope>test</scope></dependency>"#,
        );
        let topology = topology_of(&[
            ("pom.xml", ROOT_POM),
            ("domain/pom.xml", &domain),
            ("domain/src/main/java/Order.java", "class Order {}"),
            ("persistence/pom.xml", PERSISTENCE_POM),
            ("persistence/src/main/java/Rows.java", "class Rows {}"),
        ]);
        assert_eq!(topology.edges().len(), 1);
        assert_eq!(topology.edges()[0].kind, DependencyScope::Test);
        assert_eq!(
            maven_scope_edge_kind(Some("import")),
            DependencyScope::Unknown
        );
    }

    /// A workspace whose build files this reader cannot see is incomplete, not
    /// clean: the missing-evidence answer a policy must not read as "no
    /// dependency declared".
    #[test]
    fn a_workspace_without_maven_metadata_is_incomplete() {
        let topology = topology_of(&[
            ("build.gradle", "plugins { id 'java' }"),
            ("domain/src/main/java/Order.java", "class Order {}"),
        ]);
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
        assert!(topology.entities().is_empty());
        assert_eq!(
            topology.declares_dependency(
                &test_target_id(&topology, "domain"),
                &test_target_id(&topology, "persistence")
            ),
            (false, TopologyCompleteness::Incomplete)
        );
        assert_eq!(
            topology.support().support(TopologyAxis::Configurations),
            AxisSupport::Unsupported
        );
    }

    /// A reactor that lists a module whose pom is missing produces the rows it
    /// could read, and reports the whole topology incomplete.
    #[test]
    fn a_module_whose_pom_is_missing_makes_the_topology_incomplete() {
        let topology = topology_of(&[
            ("pom.xml", ROOT_POM),
            ("domain/pom.xml", &domain_pom("")),
            ("domain/src/main/java/Order.java", "class Order {}"),
        ]);
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
        assert!(named(&topology, TopologyEntityKind::Target, "domain").is_some());
        assert!(named(&topology, TopologyEntityKind::Target, "persistence").is_none());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: same-name Maven projects must retain exact ownership and dependency endpoints"
    )]
    fn repeated_maven_artifact_names_keep_exact_target_ownership() {
        let root = r#"<project><groupId>root</groupId><artifactId>root</artifactId><version>1</version><modules><module>one/common</module><module>two/common</module><module>client</module></modules></project>"#;
        let one = r#"<project><groupId>one</groupId><artifactId>common</artifactId><version>1</version></project>"#;
        let two = r#"<project><groupId>two</groupId><artifactId>common</artifactId><version>1</version></project>"#;
        let client = r#"<project><groupId>root</groupId><artifactId>client</artifactId><version>1</version><dependencies><dependency><groupId>two</groupId><artifactId>common</artifactId><version>1</version></dependency></dependencies></project>"#;
        let topology = topology_of(&[
            ("pom.xml", root),
            ("one/common/pom.xml", one),
            ("two/common/pom.xml", two),
            ("client/pom.xml", client),
            ("one/common/src/main/java/One.java", "class One {}"),
            ("two/common/src/main/java/Two.java", "class Two {}"),
            ("client/src/main/java/Client.java", "class Client {}"),
        ]);
        let first = topology.ownership_of(Path::new("one/common/src/main/java/One.java"));
        let second = topology.ownership_of(Path::new("two/common/src/main/java/Two.java"));
        assert_eq!(first.state, FileOwnershipState::Owned);
        assert_eq!(second.state, FileOwnershipState::Owned);
        assert_ne!(first.target_id, second.target_id);
        assert_ne!(first.source_set_id, second.source_set_id);
        let first_target = topology
            .entity_by_id(first.target_id.as_ref().unwrap())
            .unwrap();
        let second_target = topology
            .entity_by_id(second.target_id.as_ref().unwrap())
            .unwrap();
        assert_ne!(first_target.owner_id, second_target.owner_id);
        assert_eq!(topology.edges().len(), 1);
        assert_eq!(topology.edges()[0].to_id, *second_target.id());
        assert_ne!(topology.edges()[0].to_id, *first_target.id());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: duplicate Gradle project names across builds cannot cross-link"
    )]
    fn repeated_gradle_project_names_refuse_ambiguous_dependency() {
        let settings1 = "rootProject.name = \"one\"\ninclude(\":app\", \":consumer\")";
        let settings2 = "rootProject.name = \"two\"\ninclude(\":app\")";
        let build = "plugins { `java-library` }";
        let consumer =
            "plugins { `java-library` }\ndependencies { implementation(project(\":app\")) }";
        let topology = topology_of(&[
            ("one/settings.gradle.kts", settings1),
            ("two/settings.gradle.kts", settings2),
            ("one/app/build.gradle.kts", build),
            ("two/app/build.gradle.kts", build),
            ("one/consumer/build.gradle.kts", consumer),
            (
                "one/consumer/src/main/java/Consumer.java",
                "class Consumer {}",
            ),
            ("one/app/src/main/java/One.java", "class One {}"),
            ("two/app/src/main/java/Two.java", "class Two {}"),
        ]);
        let first = topology.ownership_of(Path::new("one/app/src/main/java/One.java"));
        let second = topology.ownership_of(Path::new("two/app/src/main/java/Two.java"));
        assert_eq!(first.state, FileOwnershipState::Owned);
        assert_eq!(second.state, FileOwnershipState::Owned);
        assert_ne!(first.target_id, second.target_id);
        assert_ne!(
            topology
                .entity_by_id(first.target_id.as_ref().unwrap())
                .unwrap()
                .owner_id,
            topology
                .entity_by_id(second.target_id.as_ref().unwrap())
                .unwrap()
                .owner_id
        );
        assert!(topology.edges().is_empty());
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: same-named Gradle and sbt parents must stay within their declaring build"
    )]
    fn repeated_gradle_and_sbt_parent_names_are_build_scoped() {
        let settings = "rootProject.name = \"same\"\ninclude(\":lib:child\")";
        let sbt = "lazy val app = (project in file(\"app\"))";
        for (files, pairs) in [
            (
                vec![
                    ("one/settings.gradle.kts", settings),
                    ("two/settings.gradle.kts", settings),
                ],
                vec![
                    ("one/lib", "one"),
                    ("one/lib/child", "one/lib"),
                    ("two/lib", "two"),
                    ("two/lib/child", "two/lib"),
                ],
            ),
            (
                vec![("one/build.sbt", sbt), ("two/build.sbt", sbt)],
                vec![("one/app", "one"), ("two/app", "two")],
            ),
        ] {
            let topology = topology_of(&files);
            for (child, parent) in pairs {
                let by_root = |path: &str| {
                    topology
                        .entities_of_kind(TopologyEntityKind::BuildProject)
                        .find(|entity| entity.root.as_deref() == Some(Path::new(path)))
                        .unwrap()
                };
                let child = by_root(child);
                let parent = by_root(parent);
                assert_eq!(child.owner_id.as_ref(), Some(parent.id()));
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: Maven duplicate coordinates are resolved by proven versions"
    )]
    fn maven_duplicate_coordinates_use_exact_version() {
        let root = r#"<project><groupId>g</groupId><artifactId>root</artifactId><version>1</version><modules><module>one</module><module>two</module><module>app</module></modules></project>"#;
        let one = r#"<project><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version></project>"#;
        let two = r#"<project><groupId>g</groupId><artifactId>lib</artifactId><version>2.0</version></project>"#;
        let app = r#"<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>2.0</version></dependency></dependencies></project>"#;
        let topology = topology_of(&[
            ("pom.xml", root),
            ("one/pom.xml", one),
            ("two/pom.xml", two),
            ("app/pom.xml", app),
        ]);
        let target = topology
            .entities_of_kind(TopologyEntityKind::Target)
            .find(|entity| entity.root.as_deref() == Some(Path::new("two")))
            .unwrap();
        assert_eq!(topology.completeness(), TopologyCompleteness::Complete);
        assert_eq!(topology.edges().len(), 1);
        assert_eq!(&topology.edges()[0].to_id, target.id());
        let unresolved = one.replace("1.0", "${missing}");
        let topology = topology_of(&[
            ("pom.xml", root),
            ("one/pom.xml", &unresolved),
            ("two/pom.xml", two),
            ("app/pom.xml", app),
        ]);
        assert!(topology.edges().is_empty());
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: colliding Maven project owners must withhold descendants in topology and evidence"
    )]
    fn colliding_maven_parent_withholds_transitive_descendants() {
        let agg1 = r#"<project><groupId>g</groupId><artifactId>agg1</artifactId><version>1</version><modules><module>../shared</module></modules></project>"#;
        let agg2 = r#"<project><groupId>g</groupId><artifactId>agg2</artifactId><version>1</version><modules><module>../shared</module></modules></project>"#;
        let shared = r#"<project><groupId>g</groupId><artifactId>shared</artifactId><version>1</version><modules><module>child</module></modules></project>"#;
        let child = r#"<project><groupId>g</groupId><artifactId>child</artifactId><version>1</version></project>"#;
        let inputs = [
            ("agg1/pom.xml", agg1),
            ("agg2/pom.xml", agg2),
            ("shared/pom.xml", shared),
            ("shared/child/pom.xml", child),
        ];
        let topology = topology_of(&inputs);
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
        assert!(named(&topology, TopologyEntityKind::BuildProject, "agg1").is_some());
        for name in ["shared", "child"] {
            assert!(
                named(&topology, TopologyEntityKind::BuildProject, name).is_none(),
                "{name}"
            );
        }
        let (projects, complete) =
            declared_build_projects(inputs.iter().map(|(path, text)| (Path::new(path), *text)));
        assert!(!complete);
        assert!(projects.iter().any(|project| project.name == "agg1"));
        for name in ["shared", "child"] {
            assert!(
                !projects.iter().any(|project| project.name == name),
                "{name}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: a singleton Gradle project in another build is not a local dependency"
    )]
    fn gradle_singleton_in_another_build_is_not_a_dependency() {
        let topology = topology_of(&[
            (
                "one/settings.gradle.kts",
                "rootProject.name = \"one\"\ninclude(\":consumer\")",
            ),
            (
                "one/consumer/build.gradle.kts",
                "dependencies { implementation(project(\":app\")) }",
            ),
            (
                "two/settings.gradle.kts",
                "rootProject.name = \"two\"\ninclude(\":app\")",
            ),
            ("two/app/build.gradle.kts", "plugins { `java-library` }"),
        ]);
        assert!(named(&topology, TopologyEntityKind::Target, ":consumer").is_some());
        assert!(named(&topology, TopologyEntityKind::Target, ":app").is_some());
        assert!(topology.edges().is_empty());
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: a singleton sbt project in another build is not a local dependency"
    )]
    fn sbt_singleton_in_another_build_is_not_a_dependency() {
        let topology = topology_of(&[
            (
                "one/build.sbt",
                "lazy val consumer = (project in file(\"consumer\")).dependsOn(app)",
            ),
            ("two/build.sbt", "lazy val app = (project in file(\"app\"))"),
        ]);
        assert!(named(&topology, TopologyEntityKind::Target, "consumer").is_some());
        assert!(named(&topology, TopologyEntityKind::Target, "app").is_some());
        assert!(topology.edges().is_empty());
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: an unreadable second build cannot establish a common project scope"
    )]
    fn unreadable_second_gradle_or_sbt_build_withholds_edges() {
        for (sources, unavailable) in [
            (
                vec![
                    (
                        "one/settings.gradle.kts",
                        "rootProject.name = \"one\"\ninclude(\":consumer\", \":app\")",
                    ),
                    (
                        "one/consumer/build.gradle.kts",
                        "dependencies { implementation(project(\":app\")) }",
                    ),
                    ("one/app/build.gradle.kts", "plugins { `java-library` }"),
                ],
                "two/settings.gradle.kts",
            ),
            (
                vec![(
                    "one/build.sbt",
                    "lazy val consumer = (project in file(\"consumer\")).dependsOn(app)\nlazy val app = (project in file(\"app\"))",
                )],
                "two/build.sbt",
            ),
        ] {
            let inputs: Vec<_> = sources
                .iter()
                .map(|(path, source)| (Path::new(path), Some(source.as_bytes())))
                .chain(std::iter::once((Path::new(unavailable), None)))
                .collect();
            let topology = jvm_topology_from_inputs(
                inputs.iter().map(|(path, _)| *path),
                inputs.iter().copied(),
            );
            let targets = topology
                .entities_of_kind(TopologyEntityKind::Target)
                .count();
            if unavailable.ends_with("settings.gradle.kts") {
                assert_eq!(targets, 0);
            } else {
                assert!(targets >= 2);
            }
            assert!(topology.edges().is_empty());
            assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: Maven dependency versions must match the local reactor target"
    )]
    fn maven_local_dependency_with_different_version_is_not_an_edge() {
        let root = r#"<project><groupId>root</groupId><artifactId>root</artifactId><version>1</version><modules><module>client</module><module>two/common</module></modules></project>"#;
        let common = r#"<project><groupId>two</groupId><artifactId>common</artifactId><version>1</version></project>"#;
        let client = r#"<project><groupId>root</groupId><artifactId>client</artifactId><version>1</version><dependencies><dependency><groupId>two</groupId><artifactId>common</artifactId><version>2</version></dependency></dependencies></project>"#;
        let topology = topology_of(&[
            ("pom.xml", root),
            ("client/pom.xml", client),
            ("two/common/pom.xml", common),
        ]);
        assert!(named(&topology, TopologyEntityKind::Target, "client").is_some());
        assert!(named(&topology, TopologyEntityKind::Target, "common").is_some());
        assert!(topology.edges().is_empty());
        assert_eq!(topology.completeness(), TopologyCompleteness::Complete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: unproven Maven dependency versions cannot justify local edges"
    )]
    fn maven_local_dependency_with_unproven_version_is_incomplete() {
        let root = r#"<project><groupId>root</groupId><artifactId>root</artifactId><version>1</version><modules><module>client</module><module>two/common</module></modules></project>"#;
        let common = r#"<project><groupId>two</groupId><artifactId>common</artifactId><version>1</version></project>"#;
        let client = r#"<project><groupId>root</groupId><artifactId>client</artifactId><version>1</version><dependencies><dependency><groupId>two</groupId><artifactId>common</artifactId></dependency></dependencies></project>"#;
        let topology = topology_of(&[
            ("pom.xml", root),
            ("client/pom.xml", client),
            ("two/common/pom.xml", common),
        ]);
        assert!(named(&topology, TopologyEntityKind::Target, "client").is_some());
        assert!(named(&topology, TopologyEntityKind::Target, "common").is_some());
        assert!(topology.edges().is_empty());
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: unresolved Maven coordinates cannot silently disappear from discovery"
    )]
    fn maven_unresolved_dependency_coordinate_is_incomplete() {
        let pom = r#"<project><groupId>root</groupId><artifactId>root</artifactId><version>1</version><dependencies><dependency><groupId>${missing}</groupId><artifactId>common</artifactId><version>1</version></dependency></dependencies></project>"#;
        let topology = topology_of(&[("pom.xml", pom)]);
        assert!(named(&topology, TopologyEntityKind::Target, "root").is_some());
        assert!(topology.edges().is_empty());
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: an escaping sbt project path cannot become the workspace root"
    )]
    fn sbt_escaping_project_path_is_not_assigned_to_root() {
        let topology = topology_of(&[
            (
                "build.sbt",
                "lazy val escape = (project in file(\"../../outside\"))",
            ),
            ("src/main/scala/App.scala", "class App"),
        ]);
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
        assert!(named(&topology, TopologyEntityKind::BuildProject, "escape").is_none());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: one Maven project included by two parents must be withheld"
    )]
    fn repeated_maven_module_under_two_parents_withholds_the_project() {
        let root = "<project><groupId>x</groupId><artifactId>root</artifactId><version>1</version><modules><module>a</module><module>b</module></modules></project>";
        let parent_a = "<project><groupId>x</groupId><artifactId>a</artifactId><version>1</version><modules><module>../shared</module></modules></project>";
        let parent_b = "<project><groupId>x</groupId><artifactId>b</artifactId><version>1</version><modules><module>../shared</module></modules></project>";
        let shared = "<project><groupId>x</groupId><artifactId>shared</artifactId><version>1</version></project>";
        let topology = topology_of(&[
            ("pom.xml", root),
            ("a/pom.xml", parent_a),
            ("b/pom.xml", parent_b),
            ("shared/pom.xml", shared),
            ("shared/src/main/java/Shared.java", "class Shared {}"),
        ]);
        assert_eq!(topology.completeness(), TopologyCompleteness::Incomplete);
        assert!(!topology.identity_collisions().is_empty(), "{topology:?}");
        assert!(named(&topology, TopologyEntityKind::BuildProject, "shared").is_none());
        assert!(named(&topology, TopologyEntityKind::Target, "shared").is_none());
        assert_ne!(
            topology
                .ownership_of(Path::new("shared/src/main/java/Shared.java"))
                .state,
            FileOwnershipState::Owned
        );
    }
}
