//! Files-only Maven, Gradle, sbt and JDK evidence projected into the shared
//! #2442 dependency contract (#9325). Gradle and sbt rows are produced in
//! `super::gradle_sbt_evidence`; this module owns Maven, the JDK and the
//! shared row helpers.
//!
//! Java, Kotlin and Scala publish the same rows from the same retained
//! configuration snapshots; the multi-language reader deduplicates them by
//! row identity. Nothing here runs Maven, reads `~/.m2` or contacts a
//! repository. Every row of a pom names that pom's BuildProject, the identity
//! the Maven topology publishes, in `declared_by`:
//!
//! - each `<dependencies>` entry is a `declared` `maven` row whose requirement
//!   is the version after property interpolation, with Maven's scope, type,
//!   classifier and `optional` as conditions;
//! - when that version is a plain version rather than a range, it is also a
//!   `locked` row: Maven's nearest-wins mediation always selects a direct
//!   declaration, so `maven.selection=direct` says why the version is exact.
//!   A version supplied by `dependencyManagement`, in this pom or a parent
//!   pom of the workspace, is exact the same way and names its manager;
//! - each `dependencyManagement` entry is a `constraint`, a BOM import
//!   (`<scope>import</scope>`) included, and a `<parent>` is a `declared`
//!   row with `maven.parent`;
//! - the JDK is the `jvm-toolchain` ecosystem, package `java`: a compiler
//!   `release`, `source` or `target` is a `constraint`, an exact
//!   `.java-version`, `.sdkmanrc` or `.tool-versions` pin found from the
//!   project upward is `locked`, and a project with neither has a
//!   `java.runtime_evidence=none` constraint. None of these is the JDK that
//!   runs the program, which `java.runtime_override=unobserved` says.
//!
//! An unresolved property, a parent or BOM outside the workspace, a version
//! range, profiles, a Groovy Gradle file, and a workspace with no build at
//! all are typed gaps, so missing evidence is never a complete empty answer
//! (#8357). A Gradle or sbt project's JDK rows follow the same rules, with a
//! Gradle `jvmToolchain`/`JavaLanguageVersion.of` request as a constraint.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};

use brokk_bifrost_analysis::analyzer::semantic_model::{
    DependencyCondition, DependencyEvidence, DependencyEvidenceGap, DependencyEvidenceGapKind,
    DependencyEvidenceKind, DependencyFileEvidence, DependencyFileEvidenceLimits,
};
use brokk_bifrost_analysis::analyzer::store::maven::maven_scope_edge_kind;
use brokk_bifrost_analysis::analyzer::store::maven_xml::{
    MavenValueToken, XmlNode, expand_maven_value, maven_project_properties, maven_value_tokens,
    parse_xml,
};
use brokk_bifrost_analysis::analyzer::topology::DependencyScope;
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot;
use brokk_bifrost_core::path_utils::normalize_relative_path_from;

use super::topology::{BuildSystem, build_definition_system, declared_build_projects};

pub use brokk_bifrost_jvm::version::{
    JVM_TOOLCHAIN_ECOSYSTEM, MAVEN_ECOSYSTEM, MavenVersion, MavenVersionRange,
};

const POM: &str = "pom.xml";
pub(super) const JAVA: &str = "java";
/// Version-manager pins, nearest first: jenv, SDKMAN! and asdf/mise.
const RUNTIME_FILES: [&str; 3] = [".java-version", ".sdkmanrc", ".tool-versions"];
/// Bounds the parent and BOM walks; Maven itself rejects cycles.
const MAX_MODEL_DEPTH: usize = 32;

/// Whether `path` is a JDK version-manager pin this producer reads.
pub(crate) fn is_jvm_runtime_pin(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| RUNTIME_FILES.contains(&name))
}

/// Retain the runtime pins that apply to each selected pom: version managers
/// read the nearest file upward, and a listing may omit dotfiles.
pub(crate) fn include_runtime_pins(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    inputs: &mut BTreeSet<ProjectFile>,
) -> std::io::Result<()> {
    use brokk_bifrost_analysis::analyzer::store::workspace_inputs::metadata_ancestor_directories;
    let directories = metadata_ancestor_directories(
        inputs
            .iter()
            .filter(|file| build_definition_system(file.rel_path()).is_some()),
    );
    for directory in directories {
        for name in RUNTIME_FILES {
            brokk_bifrost_analysis::analyzer::store::workspace_inputs::admit_optional_metadata_rel(
                project,
                &directory.join(name),
                inputs,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn include_runtime_pins_capturing_unavailable(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    inputs: &mut BTreeSet<ProjectFile>,
    unavailable: &mut std::collections::BTreeMap<
        ProjectFile,
        brokk_bifrost_analysis::analyzer::store::UnavailableConfigurationCause,
    >,
) {
    use brokk_bifrost_analysis::analyzer::store::workspace_inputs::{
        OptionalMetadata, classify_optional_metadata_rel, metadata_ancestor_directories,
    };
    let directories = metadata_ancestor_directories(
        inputs
            .iter()
            .chain(unavailable.keys())
            .filter(|file| build_definition_system(file.rel_path()).is_some()),
    );
    for directory in directories {
        for name in RUNTIME_FILES {
            let file = ProjectFile::new(project.root(), directory.join(name));
            if unavailable.contains_key(&file) {
                inputs.remove(&file);
                continue;
            }
            match classify_optional_metadata_rel(project, file.rel_path()) {
                OptionalMetadata::Present(file) => {
                    inputs.insert(file);
                }
                OptionalMetadata::Absent => {}
                OptionalMetadata::Unavailable(cause) => {
                    inputs.remove(&file);
                    unavailable.insert(file, cause);
                }
            }
        }
    }
}

pub(super) struct Input<'a> {
    pub(super) path: &'a Path,
    pub(super) source: &'a str,
    /// The source's blob digest, which evidence rows cite. Dependency
    /// discovery builds no rows and leaves it out.
    pub(super) digest: Option<String>,
}

/// One parsed pom with the coordinates it declares itself.
struct Pom<'a> {
    input: &'a Input<'a>,
    node: XmlNode,
    /// The pom's own properties and `project.*` values, before inheritance.
    properties: brokk_bifrost_core::hash::HashMap<String, String>,
    group_id: Option<String>,
    artifact_id: Option<String>,
    version: Option<String>,
}

/// The pom `input` holds, or `None` when it is not a well-formed Maven project.
fn parse_pom<'a>(input: &'a Input<'a>) -> Option<Pom<'a>> {
    let node = parse_xml(input.source).filter(|node| node.name == "project")?;
    let properties = maven_project_properties(&node);
    let parent = node.child("parent");
    let own = |name: &'static str| {
        node.child_text(name)
            .or_else(|| parent.and_then(|parent| parent.child_text(name)))
            .and_then(|value| expand_maven_value(value, &properties))
    };
    let group_id = own("groupId");
    let version = own("version");
    let artifact_id = node
        .child_text("artifactId")
        .and_then(|value| expand_maven_value(value, &properties));
    Some(Pom {
        input,
        properties,
        group_id,
        artifact_id,
        version,
        node,
    })
}

impl Pom<'_> {
    fn directory(&self) -> &Path {
        self.input.path.parent().unwrap_or(Path::new(""))
    }

    fn coordinates(&self) -> Option<(&str, &str)> {
        Some((self.group_id.as_deref()?, self.artifact_id.as_deref()?))
    }
}

pub(super) fn condition(kind: &str, value: impl Into<String>) -> DependencyCondition {
    DependencyCondition {
        kind: kind.to_owned(),
        value: value.into(),
    }
}

pub(super) fn gap(
    kind: DependencyEvidenceGapKind,
    path: &Path,
    range: Range<usize>,
    message: impl Into<String>,
) -> DependencyEvidenceGap {
    DependencyEvidenceGap {
        kind,
        build_file: path.to_path_buf(),
        byte_range: range,
        message: message.into(),
    }
}

/// A complete row with no requirement, version or condition, for the caller
/// to fill in.
pub(super) fn row(
    input: &Input<'_>,
    owner: Option<&str>,
    ecosystem: &str,
    package: &str,
    kind: DependencyEvidenceKind,
    scope: DependencyScope,
    range: Range<usize>,
) -> DependencyEvidence {
    DependencyEvidence {
        ecosystem: ecosystem.to_owned(),
        package: package.to_owned(),
        kind,
        version_requirement: None,
        exact_version: None,
        source: None,
        locator: None,
        declared_by: owner.map(str::to_owned),
        scope,
        conditions: Vec::new(),
        build_file: input.path.to_path_buf(),
        source_digest: input
            .digest
            .clone()
            .expect("evidence inputs carry their source digest"),
        byte_range: range,
        complete: true,
    }
}

/// Acquire Maven and JDK rows from the selected configuration snapshots of
/// one JVM language revision. Nothing survives the return but the rows.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn collect_jvm_dependency_evidence(
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
    limits: &DependencyFileEvidenceLimits,
) -> DependencyFileEvidence {
    collect_jvm_dependency_evidence_with_unavailable(selected, Default::default(), limits)
}

pub(crate) fn collect_jvm_dependency_evidence_with_unavailable(
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
    unavailable: brokk_bifrost_analysis::analyzer::store::SelectedUnavailableDependencyInputs<'_>,
    limits: &DependencyFileEvidenceLimits,
) -> DependencyFileEvidence {
    let unavailable = UnavailableEvidenceInputs::new(unavailable);
    let mut result = DependencyFileEvidence::default();
    let inputs = selected
        .iter()
        .filter(|(file, _)| is_dependency_evidence_input(file.rel_path()))
        .map(|(file, source)| Input {
            path: file.rel_path(),
            source: source.source(),
            digest: Some(source.oid().to_string()),
        })
        .collect::<Vec<_>>();
    result.files_read = inputs.len();
    result.bytes_read = inputs.iter().map(|input| input.source.len()).sum();
    for input in &inputs {
        if input
            .path
            .file_name()
            .is_some_and(|name| name == "build.gradle" || name == "settings.gradle")
        {
            result.gaps.push(gap(
                DependencyEvidenceGapKind::Unsupported,
                input.path,
                0..0,
                "Gradle's Groovy DSL has no grammar here, so the projects and dependencies this file declares are unknown",
            ));
        }
    }

    let mut poms = Vec::new();
    for input in inputs
        .iter()
        .filter(|input| input.path.file_name().is_some_and(|name| name == POM))
    {
        match parse_pom(input) {
            Some(pom) => poms.push(pom),
            None => result.gaps.push(gap(
                DependencyEvidenceGapKind::Malformed,
                input.path,
                0..0,
                "the pom.xml is not a well-formed Maven project, so its dependencies are unknown",
            )),
        }
    }
    let (projects, identities_complete) = declared_build_projects(
        inputs
            .iter()
            .filter(|input| build_definition_system(input.path).is_some())
            .map(|input| (input.path, input.source)),
    );
    if !identities_complete {
        result.gaps.push(gap(
            DependencyEvidenceGapKind::Unresolved,
            Path::new(""),
            0..0,
            "build-project identities collide or cannot be represented; ownership is incomplete",
        ));
    }
    let runtime_pins = inputs
        .iter()
        .filter(|input| is_jvm_runtime_pin(input.path))
        .map(|input| (input.path, input))
        .collect::<BTreeMap<_, _>>();

    let mut rows = Vec::new();
    for (index, pom) in poms.iter().enumerate() {
        let owner = projects
            .iter()
            .find(|project| {
                project.system == BuildSystem::Maven && project.declaration == pom.input.path
            })
            .map(|project| project.id.as_str());
        let model =
            EffectiveModel::new_with_unavailable(&poms, index, &unavailable, &mut result.gaps);
        pom_rows(pom, owner, &model, &poms, &mut rows, &mut result.gaps);
        toolchain_rows(
            pom,
            owner,
            &model,
            &poms,
            &runtime_pins,
            &unavailable,
            &mut rows,
        );
    }
    super::gradle_sbt_evidence::gradle_rows(
        &inputs,
        &projects,
        &runtime_pins,
        &unavailable,
        &mut rows,
        &mut result.gaps,
    );
    super::gradle_sbt_evidence::sbt_rows(
        &inputs,
        &projects,
        &runtime_pins,
        &unavailable,
        &mut rows,
        &mut result.gaps,
    );
    if poms.is_empty()
        && projects.is_empty()
        && !unavailable.has_any_build_definition()
        && !unavailable.truncated()
    {
        result.gaps.push(gap(
            DependencyEvidenceGapKind::Missing,
            Path::new(POM),
            0..0,
            "no pom.xml, Gradle build or build.sbt was supplied, so the libraries a JVM program loads are unknown",
        ));
    }
    for row in rows {
        if result.rows.len() >= limits.max_rows {
            result.gaps.push(gap(
                DependencyEvidenceGapKind::Limit,
                &row.build_file,
                row.byte_range,
                "JVM dependency evidence row limit",
            ));
            break;
        }
        result.rows.push(row);
    }
    result
}

/// Whether this producer reads `path`: a build definition, a Gradle lockfile
/// or version catalog, an sbt lock, or a JDK pin.
pub(crate) fn is_dependency_evidence_input(path: &Path) -> bool {
    build_definition_system(path).is_some()
        || is_jvm_runtime_pin(path)
        || path.file_name().is_some_and(|name| {
            name == "gradle.lockfile" || name == "libs.versions.toml" || name == "build.sbt.lock"
        })
}

#[derive(Default)]
pub(super) struct UnavailableEvidenceInputs<'a> {
    paths: BTreeMap<&'a Path, DependencyEvidenceGapKind>,
    truncated: bool,
}

impl<'a> UnavailableEvidenceInputs<'a> {
    fn new(
        unavailable: brokk_bifrost_analysis::analyzer::store::SelectedUnavailableDependencyInputs<
            'a,
        >,
    ) -> Self {
        Self {
            paths: unavailable
                .paths
                .iter()
                .map(|(path, kind)| (path.as_path(), *kind))
                .collect(),
            truncated: unavailable.truncated,
        }
    }

    pub(super) fn kind(&self, path: &Path) -> Option<DependencyEvidenceGapKind> {
        self.paths.get(path).copied()
    }

    pub(super) fn is_unavailable(&self, path: &Path) -> bool {
        self.kind(path).is_some()
    }

    pub(super) fn truncated(&self) -> bool {
        self.truncated
    }

    fn has_any_build_definition(&self) -> bool {
        self.paths
            .keys()
            .any(|path| build_definition_system(path).is_some())
    }

    pub(super) fn has_any_gradle_settings(&self) -> bool {
        self.paths.keys().any(|path| {
            path.file_name()
                .is_some_and(|name| name == "settings.gradle.kts" || name == "settings.gradle")
        })
    }
}

/// What Maven keys a managed version by: `groupId`, `artifactId`, `type`
/// and `classifier`. A `test-jar` entry does not manage the plain jar.
type ManagedKey = (String, String, String, String);

/// The managed-version key of a `<dependency>` element whose coordinates
/// expanded to `group` and `artifact`, with `type` and `classifier`
/// interpolated by `expand`. `None` when one of them does not expand.
fn managed_key(
    group: String,
    artifact: String,
    entry: &XmlNode,
    expand: impl Fn(&str) -> Option<String>,
) -> Option<ManagedKey> {
    let (kind, classifier) = artifact_kind(entry, expand)?;
    Some((group, artifact, kind, classifier))
}

/// A managed entry's `<scope>`.
#[derive(Clone)]
enum ManagedScope {
    Absent,
    Declared(String),
    /// The scope interpolates a property no pom of the model defines.
    Unknown,
}

/// The `type` and `classifier` of a `<dependency>` element, interpolated by
/// `expand`; `None` when either does not expand.
fn artifact_kind(
    entry: &XmlNode,
    expand: impl Fn(&str) -> Option<String>,
) -> Option<(String, String)> {
    let field = |name, default: &str| match entry.child_text(name).map(str::trim) {
        None | Some("") => Some(default.to_owned()),
        Some(raw) => expand(raw),
    };
    Some((field("type", "jar")?, field("classifier", "")?))
}

/// What `dependencyManagement` says about one key for one pom.
enum ManagedLookup<'m, 'a> {
    /// The managed entry Maven applies.
    Exact(&'m Managed<'a>),
    /// Some manager may manage the key, but the model cannot say how.
    Unknown,
    /// No manager can manage the key.
    Unmanaged,
}

/// A managed version and the pom whose `dependencyManagement` declares it.
struct Managed<'a> {
    version: String,
    /// The managed `<scope>`, which Maven applies to a dependency that
    /// declares none.
    scope: ManagedScope,
    /// A profile of the chain may redefine a property the version uses.
    profile_may_override: bool,
    manager: &'a Path,
    /// The declaring manager's position in precedence order: the poms of
    /// the chain first, nearest first, then the BOMs they import.
    rank: usize,
    /// Another imported BOM gives this key a different or unknown version.
    /// Imported BOMs are not ranked against each other (see
    /// [`EffectiveModel::exact_managed`]), so such a version is not exact.
    contested: bool,
}

/// What inheritance supplies to one pom: the parent chain inside the
/// workspace, merged properties, and the managed versions of the chain and
/// of the BOMs it imports from the workspace.
struct EffectiveModel<'a> {
    /// This pom, then each parent the workspace holds.
    chain: Vec<usize>,
    properties: brokk_bifrost_core::hash::HashMap<String, String>,
    managed: BTreeMap<ManagedKey, Managed<'a>>,
    /// Why some inherited value may be missing: a parent or BOM outside the
    /// workspace.
    unseen: Vec<String>,
    /// The parent outside the workspace, the only place an undefined
    /// property may come from; BOMs supply managed versions only.
    unseen_parent: Option<String>,
    unseen_local_parent_unavailable: bool,
    /// Properties some profile of the chain redefines.
    profile_properties: BTreeSet<String>,
    /// The first precedence rank at which a pom of the chain could manage
    /// any artifact the model cannot see: a parent outside the workspace, or
    /// a chain entry whose coordinates do not expand.
    opaque_rank: Option<usize>,
    /// Some imported BOM could manage an artifact the model cannot see: a
    /// BOM outside the workspace, a workspace BOM with a parent of its own
    /// (its inherited entries are not read), or a BOM entry whose
    /// coordinates do not expand.
    opaque_bom: bool,
    /// Per artifact, the first rank of an entry whose version does not expand.
    unknown_managed: BTreeMap<ManagedKey, usize>,
}

/// The workspace-relative pom that Maven loads for a pom's `<parent>` from its
/// `<relativePath>`, which defaults to `../pom.xml`. `None` when the element is
/// empty (Maven then does not look locally) or the path leaves the workspace.
fn local_parent_pom_path(directory: &Path, parent: &XmlNode) -> Option<PathBuf> {
    let relative = match parent.child("relativePath") {
        Some(element) => element.text.trim(),
        None => "../pom.xml",
    };
    (!relative.is_empty())
        .then(|| normalize_relative_path_from(directory, Path::new(relative)))
        .flatten()
        .map(|path| {
            if path.file_name().is_some_and(|name| name == POM) {
                path
            } else {
                path.join(POM)
            }
        })
}

/// The local parent pom each of `inputs` names, for those that parse as Maven
/// projects and name one.
pub(super) fn local_parent_pom_paths(inputs: &[Input<'_>]) -> Vec<PathBuf> {
    inputs
        .iter()
        .filter_map(parse_pom)
        .filter_map(|pom| local_parent_pom_path(pom.directory(), pom.node.child("parent")?))
        .collect()
}

impl<'a> EffectiveModel<'a> {
    fn new(poms: &'a [Pom<'a>], index: usize, gaps: &mut Vec<DependencyEvidenceGap>) -> Self {
        Self::new_with_unavailable(poms, index, &UnavailableEvidenceInputs::default(), gaps)
    }

    fn new_with_unavailable(
        poms: &'a [Pom<'a>],
        index: usize,
        unavailable: &UnavailableEvidenceInputs<'_>,
        gaps: &mut Vec<DependencyEvidenceGap>,
    ) -> Self {
        let mut chain = vec![index];
        let mut unseen = Vec::new();
        let mut unseen_local_parent_unavailable = false;
        while let Some(parent) = poms[*chain.last().expect("nonempty")].node.child("parent") {
            let child = &poms[*chain.last().expect("nonempty")];
            let text = |name: &'static str| parent.child_text(name).unwrap_or("");
            let coordinates = format!(
                "{}:{}:{}",
                text("groupId"),
                text("artifactId"),
                text("version")
            );
            let located = local_parent_pom_path(child.directory(), parent).and_then(|path| {
                poms.iter().position(|candidate| {
                    candidate.input.path == path
                        && candidate.coordinates() == Some((text("groupId"), text("artifactId")))
                })
            });
            match located {
                Some(found) if chain.contains(&found) || chain.len() >= MAX_MODEL_DEPTH => {
                    gaps.push(gap(
                        DependencyEvidenceGapKind::Cycle,
                        child.input.path,
                        parent.range.clone(),
                        format!("the parent chain through {coordinates} does not end"),
                    ));
                    break;
                }
                Some(found) => chain.push(found),
                None => {
                    let local_path = local_parent_pom_path(child.directory(), parent);
                    if let Some((path, kind)) = local_path
                        .as_ref()
                        .and_then(|path| unavailable.kind(path).map(|kind| (path, kind)))
                    {
                        unseen_local_parent_unavailable = true;
                        gaps.push(gap(
                            kind,
                            child.input.path,
                            parent.range.clone(),
                            format!(
                                concat!(
                                    "the parent {coordinates} at {} is unavailable, so the ",
                                    "dependencies, managed versions and ",
                                    "properties it supplies are unknown"
                                ),
                                path.display(),
                                coordinates = coordinates
                            ),
                        ));
                    } else if local_path.is_some() && unavailable.truncated() {
                        unseen_local_parent_unavailable = true;
                        gaps.push(gap(
                            DependencyEvidenceGapKind::Unresolved,
                            child.input.path,
                            parent.range.clone(),
                            format!(
                                concat!(
                                    "the parent {coordinates} is unavailable or not in the ",
                                    "workspace (unavailable inputs truncated), so the ",
                                    "dependencies, managed versions and ",
                                    "properties it supplies are unknown"
                                ),
                                coordinates = coordinates
                            ),
                        ));
                    } else {
                        gaps.push(gap(
                            DependencyEvidenceGapKind::Unresolved,
                            child.input.path,
                            parent.range.clone(),
                            format!(
                                concat!(
                                    "the parent {coordinates} is not in the workspace, so the ",
                                    "dependencies, managed versions and ",
                                    "properties it supplies are unknown"
                                ),
                                coordinates = coordinates
                            ),
                        ));
                    }
                    unseen.push(format!("parent {coordinates}"));
                    break;
                }
            }
        }
        let mut properties = brokk_bifrost_core::hash::HashMap::default();
        for &pom in chain.iter().rev() {
            properties.extend(
                poms[pom]
                    .properties
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone())),
            );
        }
        let profile_properties = chain
            .iter()
            .flat_map(|&pom| profile_property_names(&poms[pom].node))
            .collect();
        let mut model = Self {
            chain: chain.clone(),
            properties,
            managed: BTreeMap::new(),
            // An unseen parent's own entries rank after every pom of the
            // chain and before the BOMs the chain imports.
            opaque_rank: (!unseen.is_empty()).then_some(chain.len()),
            unseen_parent: unseen.first().cloned(),
            unseen_local_parent_unavailable,
            unseen,
            profile_properties,
            unknown_managed: BTreeMap::new(),
            opaque_bom: false,
        };
        // Nearest manager wins among the poms of the chain, and a chain entry
        // outranks every imported BOM: Maven merges inherited entries before
        // it imports, and an import adds only keys still unmanaged. BOMs
        // follow in a breadth-first walk of the imports.
        let chain_len = chain.len();
        let mut managers = chain
            .iter()
            .map(|&pom| Some((pom, 0_usize)))
            .collect::<Vec<_>>();
        let mut visited = BTreeSet::new();
        let mut next = 0;
        while next < managers.len() {
            let rank = next;
            next += 1;
            let Some((pom, depth)) = managers[rank] else {
                model.opaque_bom = true;
                continue;
            };
            if !visited.insert(pom) {
                continue;
            }
            // A BOM's entries interpolate the BOM's own properties, not the
            // importer's. Its parent's properties and entries are not read,
            // so a BOM with a parent is opaque.
            if depth > 0 && poms[pom].node.child("parent").is_some() {
                model.opaque_bom = true;
                continue;
            }
            // Profiles are not evaluated, so one that manages dependencies may
            // manage any key at this pom's rank. A BOM's profile properties
            // are not tracked either, so a BOM with any profile is opaque.
            let mut profiles = poms[pom]
                .node
                .child("profiles")
                .into_iter()
                .flat_map(|profiles| profiles.children_named("profile"));
            let profile_manages = if depth == 0 {
                profiles.any(|profile| profile.child("dependencyManagement").is_some())
            } else {
                profiles.next().is_some()
            };
            if profile_manages {
                if depth == 0 {
                    model.opaque_rank = Some(model.opaque_rank.map_or(rank, |r| r.min(rank)));
                } else {
                    model.opaque_bom = true;
                }
            }
            let properties = if depth == 0 {
                &model.properties
            } else {
                &poms[pom].properties
            };
            for entry in management_entries(&poms[pom].node) {
                let value = |name: &'static str| {
                    expand_maven_value(entry.child_text(name)?, properties)
                        .filter(|value| !value.is_empty())
                };
                let (Some(group), Some(artifact)) = (value("groupId"), value("artifactId")) else {
                    if depth == 0 {
                        model.opaque_rank = Some(model.opaque_rank.map_or(rank, |r| r.min(rank)));
                    } else {
                        model.opaque_bom = true;
                    }
                    continue;
                };
                if entry.child_text("scope") == Some("import") {
                    let version = value("version").unwrap_or_default();
                    // An import version a profile may redefine may name a
                    // BOM the workspace does not hold.
                    let profile_bom = depth == 0
                        && !version.is_empty()
                        && entry
                            .child_text("version")
                            .is_some_and(|raw| model.profile_may_override(raw));
                    match (!profile_bom)
                        .then(|| {
                            poms.iter().position(|candidate| {
                                candidate.coordinates() == Some((group.as_str(), artifact.as_str()))
                                    && candidate.version.as_deref() == Some(version.as_str())
                            })
                        })
                        .flatten()
                    {
                        Some(bom) if depth < MAX_MODEL_DEPTH => {
                            managers.push(Some((bom, depth + 1)));
                        }
                        _ => {
                            model
                                .unseen
                                .push(format!("BOM {group}:{artifact}:{version}"));
                            managers.push(None);
                        }
                    }
                    continue;
                }
                let Some(key) = managed_key(group, artifact, entry, |raw| {
                    expand_maven_value(raw, properties)
                }) else {
                    if depth == 0 {
                        model.opaque_rank = Some(model.opaque_rank.map_or(rank, |r| r.min(rank)));
                    } else {
                        model.opaque_bom = true;
                    }
                    continue;
                };
                let from_bom = rank >= chain_len;
                let scope = match entry.child_text("scope").map(str::trim) {
                    None | Some("") => ManagedScope::Absent,
                    // Only an expandable value may reach `profile_may_override`.
                    Some(raw) => match value("scope") {
                        Some(_) if depth == 0 && model.profile_may_override(raw) => {
                            ManagedScope::Unknown
                        }
                        Some(scope) => ManagedScope::Declared(scope),
                        None => ManagedScope::Unknown,
                    },
                };
                // A BOM with profiles is opaque above, so only the chain's
                // profiles can redefine a property here.
                let profile_may_override = depth == 0
                    && value("version").is_some()
                    && entry
                        .child_text("version")
                        .is_some_and(|raw| model.profile_may_override(raw));
                match value("version") {
                    Some(version) => match model.managed.entry(key) {
                        std::collections::btree_map::Entry::Vacant(slot) => {
                            slot.insert(Managed {
                                version,
                                scope,
                                profile_may_override,
                                manager: poms[pom].input.path,
                                rank,
                                contested: false,
                            });
                        }
                        std::collections::btree_map::Entry::Occupied(mut slot) => {
                            let existing = slot.get_mut();
                            if from_bom && existing.rank >= chain_len && existing.version != version
                            {
                                existing.contested = true;
                            }
                        }
                    },
                    None => {
                        if from_bom && let Some(existing) = model.managed.get_mut(&key) {
                            existing.contested |= existing.rank >= chain_len;
                        }
                        model.unknown_managed.entry(key).or_insert(rank);
                    }
                }
            }
        }
        model
    }

    fn expand(&self, value: Option<&str>) -> Option<String> {
        expand_maven_value(value?, &self.properties).filter(|value| !value.is_empty())
    }

    /// The managed version of `key`, only when no manager that may outrank
    /// its declaration is unreadable or leaves the version unknown.
    ///
    /// A chain entry is ranked exactly. Imported BOMs are not ranked against
    /// each other, because Maven's order for nested imports is not modelled
    /// here: a BOM's version is exact only when every BOM is readable and
    /// no other BOM gives the key a different or unknown version.
    fn exact_managed(&self, key: &ManagedKey) -> Option<&Managed<'a>> {
        let managed = self.managed.get(key)?;
        let barrier = self
            .opaque_rank
            .into_iter()
            .chain(self.unknown_managed.get(key).copied())
            .min();
        let from_bom = managed.rank >= self.chain.len();
        let exact = barrier.is_none_or(|barrier| managed.rank < barrier)
            && !(from_bom && (self.opaque_bom || managed.contested));
        exact.then_some(managed)
    }

    fn lookup_managed(&self, key: &ManagedKey) -> ManagedLookup<'_, 'a> {
        match self.exact_managed(key) {
            Some(managed) => ManagedLookup::Exact(managed),
            None if self.managed.contains_key(key)
                || self.unknown_managed.contains_key(key)
                || self.opaque_rank.is_some()
                || self.opaque_bom =>
            {
                ManagedLookup::Unknown
            }
            None => ManagedLookup::Unmanaged,
        }
    }

    /// The scope Maven gives a `<dependency>` element with managed-version
    /// key `key`: its own `<scope>`, else the managed one, else `compile`.
    /// `None` when it is unknown: a property does not expand or a profile
    /// may redefine it, or a manager the model cannot read may supply it.
    fn effective_scope(&self, entry: &XmlNode, key: &ManagedKey) -> Option<String> {
        match entry.child_text("scope").map(str::trim) {
            Some(raw) if !raw.is_empty() => self
                .expand(Some(raw))
                .filter(|_| !self.profile_may_override(raw)),
            _ => match self.lookup_managed(key) {
                ManagedLookup::Exact(managed) => match &managed.scope {
                    ManagedScope::Absent => Some("compile".to_owned()),
                    ManagedScope::Declared(scope) => Some(scope.clone()),
                    ManagedScope::Unknown => None,
                },
                ManagedLookup::Unmanaged => Some("compile".to_owned()),
                ManagedLookup::Unknown => None,
            },
        }
    }

    /// Whether a profile may redefine a property `value` interpolates,
    /// directly or through another property. Only an expandable value
    /// reaches here, so the references are acyclic and bounded.
    fn profile_may_override(&self, value: &str) -> bool {
        if self.profile_properties.is_empty() {
            return false;
        }
        let Some(tokens) = maven_value_tokens(value) else {
            return true;
        };
        tokens.iter().any(|token| match token {
            MavenValueToken::Property(name) => {
                self.profile_properties.contains(name)
                    || self
                        .properties
                        .get(name)
                        .is_some_and(|inner| self.profile_may_override(inner))
            }
            MavenValueToken::Text(_) => false,
        })
    }
}

fn management_entries(project: &XmlNode) -> impl Iterator<Item = &XmlNode> {
    project
        .child("dependencyManagement")
        .and_then(|management| management.child("dependencies"))
        .into_iter()
        .flat_map(|dependencies| dependencies.children_named("dependency"))
}

fn profile_property_names(project: &XmlNode) -> Vec<String> {
    project
        .child("profiles")
        .into_iter()
        .flat_map(|profiles| profiles.children_named("profile"))
        .filter_map(|profile| profile.child("properties"))
        .flat_map(|properties| properties.children.iter().map(|child| child.name.clone()))
        .collect()
}

/// Maven's range syntax; a plain version is a soft requirement that a direct
/// declaration always selects.
fn is_maven_range(version: &str) -> bool {
    version.starts_with(['[', '('])
}

fn pom_rows(
    pom: &Pom<'_>,
    owner: Option<&str>,
    model: &EffectiveModel<'_>,
    poms: &[Pom<'_>],
    rows: &mut Vec<DependencyEvidence>,
    gaps: &mut Vec<DependencyEvidenceGap>,
) {
    let path = pom.input.path;
    if pom.node.child("profiles").is_some() {
        gaps.push(gap(
            DependencyEvidenceGapKind::Unsupported,
            path,
            pom.node.child("profiles").expect("present").range.clone(),
            "Maven profiles are not evaluated, so an active profile's dependencies and property overrides are unknown",
        ));
    }
    if let Some(parent) = pom.node.child("parent") {
        let value = |name: &'static str| model.expand(parent.child_text(name));
        if let (Some(group), Some(artifact)) = (value("groupId"), value("artifactId")) {
            let mut parent_row = row(
                pom.input,
                owner,
                MAVEN_ECOSYSTEM,
                &format!("{group}:{artifact}"),
                DependencyEvidenceKind::Declared,
                DependencyScope::Unknown,
                parent.range.clone(),
            );
            parent_row.version_requirement = value("version");
            parent_row
                .conditions
                .push(condition("maven.parent", "true"));
            rows.push(parent_row);
        }
    }
    for entry in management_entries(&pom.node) {
        let Some((package, version)) =
            coordinates_of(pom, entry, model, gaps, "managed dependency")
        else {
            continue;
        };
        let scope = entry.child_text("scope");
        let mut managed = row(
            pom.input,
            owner,
            MAVEN_ECOSYSTEM,
            &package,
            DependencyEvidenceKind::Constraint,
            scope_of(scope),
            entry.range.clone(),
        );
        managed.version_requirement = version.requirement();
        managed.complete = version.complete();
        managed
            .conditions
            .push(condition("maven.dependency_management", "true"));
        if scope == Some("import") {
            managed.conditions.push(condition("maven.bom", "import"));
            let imported = poms.iter().any(|candidate| {
                candidate
                    .coordinates()
                    .is_some_and(|(group, artifact)| format!("{group}:{artifact}") == package)
                    && candidate.version == managed.version_requirement
            });
            if !imported {
                gaps.push(gap(
                    DependencyEvidenceGapKind::Unresolved,
                    path,
                    entry.range.clone(),
                    format!(
                        "the BOM {package} is not in the workspace, so the versions it manages are unknown"
                    ),
                ));
            }
        }
        managed.conditions.extend(artifact_conditions(entry, model));
        rows.push(managed);
    }
    let Some(dependencies) = pom.node.child("dependencies") else {
        return;
    };
    for entry in dependencies.children_named("dependency") {
        let Some((package, version)) = coordinates_of(pom, entry, model, gaps, "dependency") else {
            continue;
        };
        let (group, artifact) = package
            .split_once(':')
            .expect("coordinates_of joins groupId and artifactId with ':'");
        // Maven applies a managed scope to a dependency that declares none.
        let scope = managed_key(group.to_owned(), artifact.to_owned(), entry, |raw| {
            model.expand(Some(raw))
        })
        .and_then(|key| model.effective_scope(entry, &key))
        .map_or(DependencyScope::Unknown, |scope| scope_of(Some(&scope)));
        let conditions = artifact_conditions(entry, model);
        let mut declared = row(
            pom.input,
            owner,
            MAVEN_ECOSYSTEM,
            &package,
            DependencyEvidenceKind::Declared,
            scope,
            entry.range.clone(),
        );
        declared.version_requirement = version.requirement();
        declared.complete = version.complete();
        declared.conditions = conditions.clone();
        rows.push(declared);
        let selected = match selected_version(path, entry, &package, version, model) {
            Ok(selected) => selected,
            Err(reason) => {
                gaps.extend(reason);
                continue;
            }
        };
        let manager = selected.manager;
        let mut locked = row(
            pom.input,
            owner,
            MAVEN_ECOSYSTEM,
            &package,
            DependencyEvidenceKind::Locked,
            scope,
            entry.range.clone(),
        );
        locked.exact_version = Some(selected.version);
        // A version a profile may redefine is still the default selection,
        // so it stays a row whose version predicate is unknown.
        locked.complete = !selected.profile_may_override;
        locked.conditions = conditions;
        locked
            .conditions
            .push(condition("maven.selection", "direct"));
        if let Some(manager) = manager {
            locked.conditions.push(condition(
                "maven.managed_by",
                manager.to_string_lossy().replace('\\', "/"),
            ));
        }
        rows.push(locked);
    }
}

/// The exact version Maven selects for a direct `<dependency>` entry of the
/// pom at `path`, and the pom whose `dependencyManagement` supplies it when
/// the entry has no version of its own. A direct declaration always wins
/// Maven's nearest-wins mediation, so a plain version is exact.
///
/// `Err` carries the gap that explains why no exact version is known, or
/// `None` when `coordinates_of` already reported an unresolved property.
fn selected_version<'m>(
    path: &Path,
    entry: &XmlNode,
    package: &str,
    version: DeclaredVersion,
    model: &EffectiveModel<'m>,
) -> Result<Selected<'m>, Option<DependencyEvidenceGap>> {
    let missing = |kind, message: String| Err(Some(gap(kind, path, entry.range.clone(), message)));
    let (selected, manager, profile_may_override) = match version {
        DeclaredVersion::Unresolved(_) => return Err(None),
        DeclaredVersion::Expanded {
            value,
            profile_may_override,
        } => (value, None, profile_may_override),
        DeclaredVersion::Absent => {
            let (group, artifact) = package
                .split_once(':')
                .expect("coordinates_of joins groupId and artifactId with ':'");
            let Some(key) = managed_key(group.to_owned(), artifact.to_owned(), entry, |raw| {
                model.expand(Some(raw))
            }) else {
                return missing(
                    DependencyEvidenceGapKind::Unresolved,
                    format!("{package} has a type or classifier that does not expand"),
                );
            };
            match model.lookup_managed(&key) {
                ManagedLookup::Exact(managed) => (
                    managed.version.clone(),
                    Some(managed.manager),
                    managed.profile_may_override,
                ),
                ManagedLookup::Unknown if !model.unseen.is_empty() => {
                    return missing(
                        DependencyEvidenceGapKind::Unresolved,
                        format!(
                            "{package} has no version of its own; it may be managed by {:?}, which the workspace does not hold",
                            model.unseen
                        ),
                    );
                }
                ManagedLookup::Unknown
                    if model
                        .managed
                        .get(&key)
                        .is_some_and(|managed| managed.contested) =>
                {
                    return missing(
                        DependencyEvidenceGapKind::Unresolved,
                        format!(
                            "{package} has no version of its own, and the BOMs it imports manage different versions of it"
                        ),
                    );
                }
                ManagedLookup::Unknown => {
                    return missing(
                        DependencyEvidenceGapKind::Unresolved,
                        format!(
                            "{package} has no version of its own, and a dependencyManagement entry that may manage it cannot be read"
                        ),
                    );
                }
                ManagedLookup::Unmanaged => {
                    return missing(
                        DependencyEvidenceGapKind::Malformed,
                        format!(
                            "{package} has no version and no dependencyManagement entry supplies one"
                        ),
                    );
                }
            }
        }
    };
    if is_maven_range(&selected) {
        return missing(
            DependencyEvidenceGapKind::Unresolved,
            format!(
                "{package} requests the range {selected}, which Maven resolves against repository metadata"
            ),
        );
    }
    Ok(Selected {
        version: selected,
        manager,
        profile_may_override,
    })
}

/// The version Maven selects for one dependency entry.
struct Selected<'m> {
    version: String,
    /// The pom whose `dependencyManagement` supplies it, when the entry has
    /// no version of its own.
    manager: Option<&'m Path>,
    /// A profile may redefine a property the version uses, so it is the
    /// default selection only.
    profile_may_override: bool,
}

/// One pom as JVM dependency discovery reads it: the jar dependencies whose
/// exact version the workspace's effective model selects, and whether any
/// jar dependency's coordinate is unknown or only a profile's default.
pub(super) struct DiscoveredPom {
    /// The pom's own `artifactId`: the target that declares every dependency.
    pub(super) declaring_target: Option<String>,
    pub(super) dependencies: Vec<DiscoveredMavenDependency>,
    /// Some jar dependency's coordinate is unknown: a property no pom of the
    /// workspace defines, a version nothing manages, or a range.
    pub(super) partial: bool,
}

pub(super) struct DiscoveredMavenDependency {
    pub(super) group_id: String,
    pub(super) artifact_id: String,
    pub(super) version: String,
    /// The effective `<scope>`: the entry's own, else the managed one, else
    /// `compile`. `None` when a manager the model cannot read may supply it.
    pub(super) scope: Option<String>,
}

/// Each of `inputs` read the way dependency discovery reads a pom, aligned
/// with `inputs`: `None` for one that is not a well-formed Maven project.
///
/// Versions resolve through the same effective model as the evidence rows:
/// the workspace parent chain, its merged properties, and the managed
/// versions of the chain and the BOMs it imports from the workspace. Only
/// `jar` dependencies without a classifier in the `compile`, `runtime`,
/// `provided` and `test` scopes are discovered; a `system` dependency names
/// a file outside the repository.
pub(super) fn discovered_maven_poms(inputs: &[Input<'_>]) -> Vec<Option<DiscoveredPom>> {
    let parsed = inputs.iter().map(parse_pom).collect::<Vec<_>>();
    let positions = parsed
        .iter()
        .enumerate()
        .filter_map(|(input, pom)| pom.as_ref().map(|_| input))
        .collect::<Vec<_>>();
    let poms = parsed.into_iter().flatten().collect::<Vec<_>>();
    let mut discovered = (0..inputs.len()).map(|_| None).collect::<Vec<_>>();
    for (index, pom) in poms.iter().enumerate() {
        // The model's and the entries' gaps are evidence diagnostics; here
        // only whether a coordinate is unknown matters, which `partial` says.
        let mut gaps = Vec::new();
        let model = EffectiveModel::new(&poms, index, &mut gaps);
        let mut result = DiscoveredPom {
            declaring_target: pom.artifact_id.clone(),
            dependencies: Vec::new(),
            partial: false,
        };
        let entries = pom
            .node
            .child("dependencies")
            .into_iter()
            .flat_map(|dependencies| dependencies.children_named("dependency"));
        for entry in entries {
            let expand = |raw: &str| model.expand(Some(raw));
            match artifact_kind(entry, expand) {
                Some((kind, classifier)) if kind != "jar" || !classifier.is_empty() => continue,
                Some(_) => {}
                None => {
                    result.partial = true;
                    continue;
                }
            }
            let Some((package, version)) =
                coordinates_of(pom, entry, &model, &mut gaps, "dependency")
            else {
                result.partial = true;
                continue;
            };
            let field = |name| {
                model
                    .expand(entry.child_text(name))
                    .expect("coordinates_of expanded this field")
            };
            let (group_id, artifact_id) = (field("groupId"), field("artifactId"));
            let key = managed_key(group_id.clone(), artifact_id.clone(), entry, expand)
                .expect("artifact_kind expanded type and classifier");
            let scope = model.effective_scope(entry, &key);
            if scope
                .as_deref()
                .is_some_and(|scope| !matches!(scope, "compile" | "runtime" | "provided" | "test"))
            {
                continue;
            }
            // A version a profile may redefine is only the default
            // selection; discovery reports exact coordinates only.
            let Some(selected) = selected_version(pom.input.path, entry, &package, version, &model)
                .ok()
                .filter(|selected| !selected.profile_may_override)
            else {
                result.partial = true;
                continue;
            };
            result.dependencies.push(DiscoveredMavenDependency {
                group_id,
                artifact_id,
                version: selected.version,
                scope,
            });
        }
        discovered[positions[index]] = Some(result);
    }
    discovered
}

/// What one entry's `<version>` says after interpolation.
enum DeclaredVersion {
    Absent,
    /// The interpolated value, and whether an active profile may redefine a
    /// property it uses.
    Expanded {
        value: String,
        profile_may_override: bool,
    },
    /// The raw text of a version that interpolates an undefined property.
    Unresolved(String),
}

impl DeclaredVersion {
    fn requirement(&self) -> Option<String> {
        match self {
            Self::Absent => None,
            Self::Expanded { value, .. } | Self::Unresolved(value) => Some(value.clone()),
        }
    }

    fn complete(&self) -> bool {
        match self {
            Self::Absent => true,
            Self::Expanded {
                profile_may_override,
                ..
            } => !profile_may_override,
            Self::Unresolved(_) => false,
        }
    }
}

/// `groupId:artifactId` and the interpolated version. Unresolved
/// coordinates are a gap.
fn coordinates_of(
    pom: &Pom<'_>,
    entry: &XmlNode,
    model: &EffectiveModel<'_>,
    gaps: &mut Vec<DependencyEvidenceGap>,
    what: &str,
) -> Option<(String, DeclaredVersion)> {
    let path = pom.input.path;
    let unresolved = |gaps: &mut Vec<DependencyEvidenceGap>, field: &str, raw: &str| {
        gaps.push(gap(
            DependencyEvidenceGapKind::Unresolved,
            path,
            entry.range.clone(),
            format!(
                "the {what} {field} {raw:?} interpolates a property the workspace does not define{}",
                match &model.unseen_parent {
                    Some(parent) => format!("; it may come from the {parent}"),
                    None => String::new(),
                }
            ),
        ));
    };
    let mut coordinates = Vec::new();
    for field in ["groupId", "artifactId"] {
        let Some(raw) = entry.child_text(field) else {
            gaps.push(gap(
                DependencyEvidenceGapKind::Malformed,
                path,
                entry.range.clone(),
                format!("a {what} has no {field}"),
            ));
            return None;
        };
        match model.expand(Some(raw)) {
            Some(value) => coordinates.push(value),
            None => {
                unresolved(gaps, field, raw);
                return None;
            }
        }
    }
    let package = coordinates.join(":");
    let Some(raw) = entry.child_text("version") else {
        return Some((package, DeclaredVersion::Absent));
    };
    let version = match model.expand(Some(raw)) {
        Some(value) => DeclaredVersion::Expanded {
            value,
            profile_may_override: model.profile_may_override(raw),
        },
        None => {
            unresolved(gaps, "version", raw);
            DeclaredVersion::Unresolved(raw.to_owned())
        }
    };
    Some((package, version))
}

fn scope_of(scope: Option<&str>) -> DependencyScope {
    match scope {
        Some("import") => DependencyScope::Unknown,
        scope => maven_scope_edge_kind(scope),
    }
}

/// The artifact selectors and flags Maven records beside a coordinate.
fn artifact_conditions(entry: &XmlNode, model: &EffectiveModel<'_>) -> Vec<DependencyCondition> {
    ["scope", "type", "classifier", "optional"]
        .into_iter()
        .filter_map(|field| {
            let raw = entry.child_text(field)?;
            Some(condition(
                &format!("maven.{field}"),
                model.expand(Some(raw)).unwrap_or_else(|| raw.to_owned()),
            ))
        })
        .collect()
}

/// The JDK a Maven project compiles for and the runtime its directory pins.
fn toolchain_rows(
    pom: &Pom<'_>,
    owner: Option<&str>,
    model: &EffectiveModel<'_>,
    poms: &[Pom<'_>],
    runtime_pins: &BTreeMap<&Path, &Input<'_>>,
    unavailable: &UnavailableEvidenceInputs<'_>,
    rows: &mut Vec<DependencyEvidence>,
) {
    let mut runtime = false;
    for name in [
        "maven.compiler.release",
        "maven.compiler.source",
        "maven.compiler.target",
    ] {
        // The nearest pom of the chain that defines the property cites it.
        let Some((defining, property)) = model.chain.iter().find_map(|&index| {
            let property = poms[index].node.child("properties")?.child(name)?;
            Some((&poms[index], property))
        }) else {
            continue;
        };
        let Some(version) = model.expand(Some(property.text.trim())) else {
            continue;
        };
        runtime = true;
        let mut target = row(
            defining.input,
            owner,
            JVM_TOOLCHAIN_ECOSYSTEM,
            JAVA,
            DependencyEvidenceKind::Constraint,
            DependencyScope::Unknown,
            property.range.clone(),
        );
        target.version_requirement = Some(version);
        target.conditions = vec![
            condition("java.runtime_evidence", name),
            condition("java.runtime_override", "unobserved"),
        ];
        rows.push(target);
    }
    let compiler = pom
        .node
        .child("build")
        .and_then(|build| build.child("plugins"))
        .into_iter()
        .flat_map(|plugins| plugins.children_named("plugin"))
        .filter(|plugin| plugin.child_text("artifactId") == Some("maven-compiler-plugin"))
        .filter_map(|plugin| plugin.child("configuration"));
    for configuration in compiler {
        for option in ["release", "source", "target"] {
            let Some(element) = configuration.child(option) else {
                continue;
            };
            let Some(version) = model.expand(Some(element.text.trim())) else {
                continue;
            };
            runtime = true;
            let mut target = row(
                pom.input,
                owner,
                JVM_TOOLCHAIN_ECOSYSTEM,
                JAVA,
                DependencyEvidenceKind::Constraint,
                DependencyScope::Unknown,
                element.range.clone(),
            );
            target.version_requirement = Some(version);
            target.conditions = vec![
                condition(
                    "java.runtime_evidence",
                    format!("maven-compiler-plugin.{option}"),
                ),
                condition("java.runtime_override", "unobserved"),
            ];
            rows.push(target);
        }
    }
    runtime_rows(
        pom.input,
        owner,
        runtime || model.unseen_local_parent_unavailable,
        runtime_pins,
        unavailable,
        rows,
    );
}

/// The nearest runtime pin from `project`'s declaring directory upward, else,
/// when the project also requests no JDK (`requested`), a
/// `java.runtime_evidence=none` constraint citing `project`.
pub(super) fn runtime_rows(
    project: &Input<'_>,
    owner: Option<&str>,
    requested: bool,
    runtime_pins: &BTreeMap<&Path, &Input<'_>>,
    unavailable: &UnavailableEvidenceInputs<'_>,
    rows: &mut Vec<DependencyEvidence>,
) {
    let directory = project.path.parent().unwrap_or(Path::new(""));
    'search: for level in directory.ancestors() {
        for name in RUNTIME_FILES {
            let candidate = level.join(name);
            if unavailable.is_unavailable(&candidate) {
                return;
            }
            if let Some(input) = runtime_pins.get(candidate.as_path()) {
                if unavailable.truncated() && (level != directory || name != RUNTIME_FILES[0]) {
                    return;
                }
                if let Some(pin_row) = runtime_pin_row(input, owner) {
                    rows.push(pin_row);
                    return;
                }
                break 'search;
            }
        }
    }
    if !requested && !unavailable.truncated() {
        let mut none = row(
            project,
            owner,
            JVM_TOOLCHAIN_ECOSYSTEM,
            JAVA,
            DependencyEvidenceKind::Constraint,
            DependencyScope::Unknown,
            0..0,
        );
        none.conditions = vec![condition("java.runtime_evidence", "none")];
        rows.push(none);
    }
}

/// The JDK a version-manager file selects. `.java-version` holds the
/// version, `.sdkmanrc` a `java=` line and `.tool-versions` a `java` line;
/// a distribution name before or after the version (`temurin-17.0.2`,
/// `17.0.2-tem`) is kept as a condition. A pin with fewer than three numeric
/// parts names a release line, not one JDK, so it is a constraint.
fn runtime_pin_row(input: &Input<'_>, owner: Option<&str>) -> Option<DependencyEvidence> {
    let name = input.path.file_name()?.to_str()?;
    let value = input.source.lines().find_map(|line| {
        let trimmed = line.trim();
        let value = match name {
            ".sdkmanrc" => trimmed.strip_prefix("java=")?.trim(),
            ".tool-versions" => {
                let mut fields = trimmed.split_whitespace();
                (fields.next()? == JAVA).then_some(())?;
                fields.next()?
            }
            _ => trimmed,
        };
        (!value.is_empty() && !trimmed.starts_with('#')).then_some(value)
    })?;
    // `value` is a slice of the source, so its offset is exact.
    let start = value.as_ptr() as usize - input.source.as_ptr() as usize;
    let (version, distribution) = match value.split_once('-') {
        Some((head, tail)) if head.starts_with(|c: char| c.is_ascii_digit()) => (head, Some(tail)),
        Some((head, tail)) => (tail, Some(head)),
        None => (value, None),
    };
    if !version.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let exact = version.split('.').filter(|part| !part.is_empty()).count() >= 3;
    let mut pin = row(
        input,
        owner,
        JVM_TOOLCHAIN_ECOSYSTEM,
        JAVA,
        if exact {
            DependencyEvidenceKind::Locked
        } else {
            DependencyEvidenceKind::Constraint
        },
        DependencyScope::Unknown,
        start..start + value.len(),
    );
    if exact {
        pin.exact_version = Some(version.to_owned());
    } else {
        pin.version_requirement = Some(version.to_owned());
    }
    pin.conditions = vec![
        condition("java.runtime_evidence", name),
        condition("java.runtime_override", "unobserved"),
    ];
    if let Some(distribution) = distribution {
        pin.conditions
            .push(condition("java.distribution", distribution));
    }
    Some(pin)
}

/// Whether one complete locked or installed Maven or JDK row's exact version
/// is in `range`. Other rows have no exact version to test and stay unknown.
pub fn maven_dependency_version_matches(
    row: &DependencyEvidence,
    range: &MavenVersionRange,
) -> Result<Option<bool>, String> {
    if !MavenVersionRange::is_maven_ecosystem(&row.ecosystem)
        || !row.complete
        || !matches!(
            row.kind,
            DependencyEvidenceKind::Locked | DependencyEvidenceKind::Installed
        )
    {
        return Ok(None);
    }
    row.exact_version
        .as_deref()
        .map(|version| range.matches_exact(version))
        .transpose()
}

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14869: refused runtime metadata was dropped by the JVM hook"
    )]
    fn runtime_pin_hook_propagates_unowned_metadata_refusal() {
        use brokk_bifrost_core::analyzer::project::MultiRootProject;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("child")).unwrap();
        std::fs::write(root.join(".java-version"), "21").unwrap();
        let project =
            MultiRootProject::with_common_anchor(root.clone(), [root.join("child")]).unwrap();
        let mut inputs =
            std::collections::BTreeSet::from([brokk_bifrost_core::analyzer::ProjectFile::new(
                &root,
                "child/pom.xml",
            )]);
        let error = super::include_runtime_pins(&project, &mut inputs).unwrap_err();
        assert!(
            brokk_bifrost_core::contained_read::refusal(&error).is_some(),
            "{error:?}"
        );
    }

    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21267: JVM dependency evidence must name the exact topology project"
    )]
    fn jvm_dependency_evidence_declared_by_matches_topology_project() {
        let source = "<project><groupId>example</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>1</version></dependency></dependencies></project>";
        let temp = tempfile::tempdir().unwrap();
        let selected = [(
            ProjectFile::new(temp.path(), "pom.xml"),
            ProjectSourceSnapshot::disk(source),
        )];
        let evidence =
            collect_jvm_dependency_evidence(&selected, &DependencyFileEvidenceLimits::default());
        let topology = super::super::topology::jvm_topology_from_inputs(
            [Path::new("src/main/java/App.java")],
            [(Path::new("pom.xml"), Some(source.as_bytes()))],
        );
        let ids: BTreeSet<_> = topology
            .entities_of_kind(
                brokk_bifrost_analysis::analyzer::topology::TopologyEntityKind::BuildProject,
            )
            .map(|entity| entity.id().as_str())
            .collect();
        assert!(!ids.is_empty());
        let owners: Vec<_> = evidence
            .rows
            .iter()
            .filter_map(|row| row.declared_by.as_deref())
            .collect();
        assert!(!owners.is_empty(), "{:?}", evidence.rows);
        assert!(
            owners.iter().all(|owner| ids.contains(owner)),
            "{owners:?} {ids:?}"
        );
    }

    /// Maven's own `ComparableVersionTest` orderings, an oracle independent
    /// of this port.
    #[test]
    fn maven_version_order_matches_comparable_version() {
        let qualifiers = [
            "1-alpha2snapshot",
            "1-alpha2",
            "1-alpha-123",
            "1-beta-2",
            "1-beta123",
            "1-m2",
            "1-m11",
            "1-rc",
            "1-cr2",
            "1-rc123",
            "1-SNAPSHOT",
            "1",
            "1-sp",
            "1-sp2",
            "1-sp123",
            "1-abc",
            "1-def",
            "1-pom-1",
            "1-1-snapshot",
            "1-1",
            "1-2",
            "1-123",
        ];
        let numbers = [
            "2.0", "2.0.a", "2-1", "2.0.2", "2.0.123", "2.1.0", "2.1-a", "2.1b", "2.1-c", "2.1-1",
            "2.1.0.1", "2.2", "2.123", "11.a2", "11.a11", "11.b2", "11.b11", "11.m2", "11.m11",
            "11", "11.a", "11b", "11c", "11m",
        ];
        for ordered in [&qualifiers[..], &numbers[..]] {
            for (index, left) in ordered.iter().enumerate() {
                for right in &ordered[index + 1..] {
                    let (low, high) = (
                        MavenVersion::parse(left).unwrap(),
                        MavenVersion::parse(right).unwrap(),
                    );
                    assert!(low < high, "{left} < {right}");
                }
            }
        }
        for (left, right) in [
            ("1", "1.0.0"),
            ("1-ga", "1"),
            ("1.0-final", "1.0"),
            ("1-cr1", "1-rc1"),
            ("1a1", "1-alpha-1"),
            ("1.0.RELEASE", "1.0"),
        ] {
            assert_eq!(
                MavenVersion::parse(left).unwrap(),
                MavenVersion::parse(right).unwrap(),
                "{left} = {right}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20698: an explicit root sbt project plus top-level settings emitted the scalaVersion row twice, so publication hit UNIQUE constraint failed: dependency_file_evidence.set_id, dependency_file_evidence.id"
    )]
    fn sbt_explicit_root_project_emits_scala_version_row_once() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let selected = [
            (
                ProjectFile::new(&root, "build.sbt"),
                ProjectSourceSnapshot::disk_bytes(
                    b"ThisBuild / scalaVersion := \"2.13.16\"\n\nlazy val root = (project in file(\".\"))\n  .settings(name := \"demo\")\n".to_vec(),
                )
                .unwrap(),
            ),
            (
                ProjectFile::new(&root, "project/build.properties"),
                ProjectSourceSnapshot::disk_bytes(b"sbt.version=1.10.7\n".to_vec()).unwrap(),
            ),
        ];
        let evidence =
            collect_jvm_dependency_evidence(&selected, &DependencyFileEvidenceLimits::default());
        let scala_rows: Vec<_> = evidence
            .rows
            .iter()
            .filter(|row| row.package == "org.scala-lang:scala-library")
            .collect();
        assert_eq!(scala_rows.len(), 1, "rows: {:?}", evidence.rows);
        assert_eq!(
            scala_rows[0].version_requirement.as_deref(),
            Some("2.13.16")
        );
        let ids: BTreeSet<_> = evidence.rows.iter().map(|row| row.id()).collect();
        assert_eq!(
            ids.len(),
            evidence.rows.len(),
            "duplicate dependency evidence ids: {:?}",
            evidence.rows
        );

        // Top-level settings belong to the root project too, so both the
        // explicit project and the top-level pseudo-project keep emitting
        // their own dependencies; only the scalaVersion row dedupes.
        let with_dependencies = [(
            ProjectFile::new(&root, "build.sbt"),
            ProjectSourceSnapshot::disk_bytes(
                b"ThisBuild / scalaVersion := \"2.13.16\"\nlibraryDependencies += \"org.example\" % \"top-level\" % \"1.0\"\nlazy val root = (project in file(\".\")).settings(name := \"demo\", libraryDependencies += \"org.example\" % \"explicit\" % \"2.0\")\n".to_vec(),
            )
            .unwrap(),
        )];
        let evidence = collect_jvm_dependency_evidence(
            &with_dependencies,
            &DependencyFileEvidenceLimits::default(),
        );
        for package in [
            "org.scala-lang:scala-library",
            "org.example:top-level",
            "org.example:explicit",
        ] {
            let count = evidence
                .rows
                .iter()
                .filter(|row| row.package == package)
                .count();
            assert_eq!(count, 1, "{package} rows: {:?}", evidence.rows);
        }
        let ids: BTreeSet<_> = evidence.rows.iter().map(|row| row.id()).collect();
        assert_eq!(
            ids.len(),
            evidence.rows.len(),
            "duplicate dependency evidence ids: {:?}",
            evidence.rows
        );
    }

    #[test]
    fn maven_ranges_accept_interval_unions_and_comparators() {
        let cases = [
            ("[1.0,2.0)", "1.5", true),
            ("[1.0,2.0)", "2.0", false),
            ("[1.0,2.0)", "2.0-rc1", true),
            ("(,1.0],[1.2,)", "1.1", false),
            ("(,1.0],[1.2,)", "1.2.1", true),
            ("[1.2.3]", "1.2.3.0", true),
            ("<10.2.10", "10.2.9", true),
            ("<10.2.10", "10.2.10", false),
            (">=2.0 <2.17.1 || [2.3.0]", "2.3", true),
        ];
        for (range, version, expected) in cases {
            let parsed = MavenVersionRange::parse(MAVEN_ECOSYSTEM, range).unwrap();
            assert_eq!(
                parsed.matches(&MavenVersion::parse(version).unwrap()),
                expected,
                "{version} in {range}"
            );
        }
        for invalid in [
            "1.0",
            "[1.0,2.0",
            "[1.0][2.0]",
            "[1.0],",
            "(1.0)",
            "[2.0,1.0]",
            "",
        ] {
            assert!(
                MavenVersionRange::parse(MAVEN_ECOSYSTEM, invalid).is_err(),
                "{invalid}"
            );
        }
    }

    fn selected_inputs(
        root: &Path,
        entries: &[(&str, &str)],
    ) -> Vec<(ProjectFile, ProjectSourceSnapshot)> {
        entries
            .iter()
            .map(|(path, source)| {
                (
                    ProjectFile::new(root, path),
                    ProjectSourceSnapshot::disk(*source),
                )
            })
            .collect()
    }

    fn evidence_with_unavailable(
        selected: &[(ProjectFile, ProjectSourceSnapshot)],
        paths: &[(&str, DependencyEvidenceGapKind)],
        truncated: bool,
    ) -> DependencyFileEvidence {
        let paths = paths
            .iter()
            .map(|(path, kind)| (PathBuf::from(path), *kind))
            .collect::<Vec<_>>();
        collect_jvm_dependency_evidence_with_unavailable(
            selected,
            brokk_bifrost_analysis::analyzer::store::SelectedUnavailableDependencyInputs {
                paths: &paths,
                truncated,
            },
            &DependencyFileEvidenceLimits::default(),
        )
    }

    fn runtime_conditions(evidence: &DependencyFileEvidence) -> Vec<String> {
        evidence
            .rows
            .iter()
            .flat_map(|row| row.conditions.iter())
            .filter(|condition| condition.kind == "java.runtime_evidence")
            .map(|condition| condition.value.clone())
            .collect()
    }

    fn subproject_owner(selected: &[(ProjectFile, ProjectSourceSnapshot)]) -> String {
        let (projects, _) = declared_build_projects(
            selected
                .iter()
                .filter(|(file, _)| build_definition_system(file.rel_path()).is_some())
                .map(|(file, source)| (file.rel_path(), source.source())),
        );
        projects
            .into_iter()
            .find(|project| project.directory == Path::new("sub"))
            .expect("fixture must declare a `sub` build project")
            .id
    }

    fn owner_runtime_conditions(evidence: &DependencyFileEvidence, owner: &str) -> Vec<String> {
        evidence
            .rows
            .iter()
            .filter(|row| row.declared_by.as_deref() == Some(owner))
            .flat_map(|row| row.conditions.iter())
            .filter(|condition| condition.kind == "java.runtime_evidence")
            .map(|condition| condition.value.clone())
            .collect()
    }

    const SIMPLE_POM: &str = concat!(
        "<project><groupId>example</groupId><artifactId>sub</artifactId>",
        "<version>1</version></project>"
    );

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: an unavailable nearer runtime pin allowed fallback pins and runtime_evidence=none"
    )]
    fn unavailable_runtime_pin_blocks_fallbacks_for_all_builds() {
        let root = Path::new("/fixture");
        let sub_pins = [
            ("sub/.sdkmanrc", "java=17.0.1\n"),
            (".java-version", "21.0.1\n"),
        ];
        for build in [
            ("sub/pom.xml", SIMPLE_POM),
            ("settings.gradle.kts", "include(\":sub\")\n"),
        ] {
            let selected = selected_inputs(
                root,
                &[build, ("sub/build.gradle.kts", "")]
                    .into_iter()
                    .chain(sub_pins)
                    .collect::<Vec<_>>(),
            );
            let sub = subproject_owner(&selected);
            let healthy = evidence_with_unavailable(&selected, &[], false);
            assert_eq!(
                owner_runtime_conditions(&healthy, &sub),
                [".sdkmanrc".to_owned()],
                "positive control {}: {:?}",
                build.0,
                healthy.rows
            );
            let evidence = evidence_with_unavailable(
                &selected,
                &[("sub/.java-version", DependencyEvidenceGapKind::Limit)],
                false,
            );
            assert!(
                owner_runtime_conditions(&evidence, &sub).is_empty(),
                "{}: {:?} {:?}",
                build.0,
                evidence.rows,
                evidence.gaps
            );
        }

        // sbt subprojects declare from the outer `build.sbt`, so an
        // unavailable pin at the build root blocks fallback pins there.
        let sbt_selected = selected_inputs(
            root,
            &[
                ("build.sbt", "lazy val sub = project\n"),
                (".sdkmanrc", "java=17.0.1\n"),
            ],
        );
        let sbt_sub = subproject_owner(&sbt_selected);
        let sbt_healthy = evidence_with_unavailable(&sbt_selected, &[], false);
        assert_eq!(
            owner_runtime_conditions(&sbt_healthy, &sbt_sub),
            [".sdkmanrc".to_owned()],
            "sbt positive control: {:?}",
            sbt_healthy.rows
        );
        let sbt_evidence = evidence_with_unavailable(
            &sbt_selected,
            &[(".java-version", DependencyEvidenceGapKind::Limit)],
            false,
        );
        assert!(
            runtime_conditions(&sbt_evidence).is_empty(),
            "sbt: {:?} {:?}",
            sbt_evidence.rows,
            sbt_evidence.gaps
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: truncated unavailable evidence allowed ancestor and lower-priority runtime pins"
    )]
    fn truncated_runtime_pins_allow_only_the_exact_java_version() {
        let selected = selected_inputs(
            Path::new("/fixture"),
            &[
                ("sub/pom.xml", SIMPLE_POM),
                ("sub/.java-version", "17.0.1\n"),
                ("sub/.sdkmanrc", "java=17.0.1\n"),
                (".java-version", "21.0.1\n"),
            ],
        );
        let evidence = evidence_with_unavailable(&selected, &[], true);
        assert_eq!(runtime_conditions(&evidence), [".java-version".to_owned()]);

        let selected = selected_inputs(
            Path::new("/fixture"),
            &[
                ("sub/pom.xml", SIMPLE_POM),
                ("sub/.sdkmanrc", "java=17.0.1\n"),
                (".java-version", "21.0.1\n"),
            ],
        );
        let evidence = evidence_with_unavailable(&selected, &[], true);
        assert!(runtime_conditions(&evidence).is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable Gradle catalogs, build scripts and lockfiles produced contradictory \
         gaps"
    )]
    fn unavailable_gradle_catalog_build_and_lockfiles_do_not_fall_through() {
        let selected = selected_inputs(
            Path::new("/fixture"),
            &[
                ("settings.gradle.kts", "include(\":sub\")\n"),
                (
                    "sub/build.gradle.kts",
                    "dependencies { implementation(libs.foo) }\n",
                ),
                (
                    "gradle/libs.versions.toml",
                    "[libraries]\nfoo = \"org.example:foo:1.0\"\n",
                ),
                ("sub/.sdkmanrc", "java=17.0.1\n"),
            ],
        );
        let evidence = evidence_with_unavailable(
            &selected,
            &[
                (
                    "sub/gradle/libs.versions.toml",
                    DependencyEvidenceGapKind::Unresolved,
                ),
                ("sub/gradle.lockfile", DependencyEvidenceGapKind::Limit),
            ],
            false,
        );
        assert!(
            evidence.gaps.iter().any(|gap| {
                gap.message.contains("version catalog") && gap.message.contains("unavailable")
            }),
            "{:?}",
            evidence.gaps
        );
        assert!(
            evidence.gaps.iter().all(|gap| {
                !gap.message.contains("names no library")
                    && !gap.message.contains("no gradle.lockfile")
            }),
            "{:?}",
            evidence.gaps
        );

        let selected_without_script = selected_inputs(
            Path::new("/fixture"),
            &[
                ("settings.gradle.kts", "include(\":sub\")\n"),
                (".java-version", "21.0.1\n"),
            ],
        );
        let sub = subproject_owner(&selected_without_script);
        let healthy = evidence_with_unavailable(&selected_without_script, &[], false);
        assert_eq!(
            owner_runtime_conditions(&healthy, &sub),
            [".java-version".to_owned()],
            "positive control: {:?}",
            healthy.rows
        );
        let evidence = evidence_with_unavailable(
            &selected_without_script,
            &[(
                "sub/build.gradle.kts",
                DependencyEvidenceGapKind::Unresolved,
            )],
            false,
        );
        assert!(
            owner_runtime_conditions(&evidence, &sub).is_empty(),
            "{:?}",
            evidence.rows
        );

        let selected = selected_inputs(
            Path::new("/fixture"),
            &[(
                "build.sbt",
                "libraryDependencies += \"org.example\" % \"foo\" % \"1.0\"\n",
            )],
        );
        let evidence = evidence_with_unavailable(
            &selected,
            &[("build.sbt.lock", DependencyEvidenceGapKind::Limit)],
            false,
        );
        assert!(
            evidence
                .gaps
                .iter()
                .all(|gap| !gap.message.contains("no build.sbt.lock")),
            "{:?}",
            evidence.gaps
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable local parents and builds were reported as absent"
    )]
    fn unavailable_local_parent_and_empty_build_do_not_emit_absence_gaps() {
        let selected = selected_inputs(
            Path::new("/fixture"),
            &[(
                "sub/pom.xml",
                concat!(
                    "<project><groupId>example</groupId><artifactId>sub</artifactId>",
                    "<version>1</version><parent><groupId>example</groupId>",
                    "<artifactId>parent</artifactId><version>1</version></parent></project>"
                ),
            )],
        );
        let evidence = evidence_with_unavailable(
            &selected,
            &[("pom.xml", DependencyEvidenceGapKind::Unresolved)],
            false,
        );
        assert!(
            evidence.gaps.iter().any(|gap| {
                gap.message.contains("at pom.xml is unavailable")
                    && !gap.message.contains("not in the workspace")
            }),
            "{:?}",
            evidence.gaps
        );
        let sub = subproject_owner(&selected);
        assert!(
            owner_runtime_conditions(&evidence, &sub).is_empty(),
            "{:?}",
            evidence.rows
        );

        let evidence = evidence_with_unavailable(
            &[],
            &[("bad/pom.xml", DependencyEvidenceGapKind::Unresolved)],
            false,
        );
        assert!(
            evidence.gaps.iter().all(|gap| {
                !gap.message
                    .contains("no pom.xml, Gradle build or build.sbt was supplied")
            }),
            "{:?}",
            evidence.gaps
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: settings-only Gradle and sbt subprojects must keep declaring-directory pins"
    )]
    fn settings_only_gradle_and_sbt_subprojects_keep_declaring_directory_runtime_pins() {
        let root = Path::new("/fixture");
        let pins = [
            (".java-version", "21.0.1\n"),
            ("sub/.java-version", "17.0.1\n"),
        ];
        for build in [
            ("settings.gradle.kts", "include(\":sub\")\n"),
            ("build.sbt", "lazy val sub = project\n"),
        ] {
            let selected =
                selected_inputs(root, &[build].into_iter().chain(pins).collect::<Vec<_>>());
            let sub = subproject_owner(&selected);
            let evidence = evidence_with_unavailable(&selected, &[], false);
            let sub_pins = evidence
                .rows
                .iter()
                .filter(|row| {
                    row.declared_by.as_deref() == Some(sub.as_str()) && row.package == JAVA
                })
                .map(|row| (row.build_file.clone(), row.exact_version.clone()))
                .collect::<Vec<_>>();
            assert_eq!(
                sub_pins,
                vec![(PathBuf::from(".java-version"), Some("21.0.1".to_owned()))],
                "{}: {:?}",
                build.0,
                evidence.rows
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: nested build.sbt certified an invented owner across an unavailable outer build.sbt"
    )]
    fn nested_sbt_build_withholds_rows_across_unavailable_or_truncated_outer_build() {
        let root = Path::new("/fixture");
        let nested_sbt = concat!(
            "scalaVersion := \"2.13.16\"\n",
            "libraryDependencies += \"org.example\" % \"foo\" % \"1.0\"\n"
        );
        let lock = concat!(
            "{\"dependencies\":[{\"org\":\"org.example\",",
            "\"name\":\"foo\",\"version\":\"1.0\",\"configurations\":[\"compile\"]}]}"
        );
        let selected = selected_inputs(
            root,
            &[
                ("sub/build.sbt", nested_sbt),
                ("sub/build.sbt.lock", lock),
                ("sub/.java-version", "17.0.1\n"),
            ],
        );

        let unavailable_outer = evidence_with_unavailable(
            &selected,
            &[("build.sbt", DependencyEvidenceGapKind::Unresolved)],
            false,
        );
        assert!(
            unavailable_outer.rows.is_empty(),
            "{:?}",
            unavailable_outer.rows
        );
        assert!(
            unavailable_outer.gaps.iter().any(|gap| {
                gap.kind == DependencyEvidenceGapKind::Unresolved
                    && gap.build_file == Path::new("sub/build.sbt")
            }),
            "{:?}",
            unavailable_outer.gaps
        );

        let truncated_outer = evidence_with_unavailable(&selected, &[], true);
        assert!(
            truncated_outer.rows.is_empty(),
            "{:?}",
            truncated_outer.rows
        );
        assert!(
            truncated_outer.gaps.iter().any(|gap| {
                gap.kind == DependencyEvidenceGapKind::Unresolved
                    && gap.build_file == Path::new("sub/build.sbt")
            }),
            "{:?}",
            truncated_outer.gaps
        );

        let healthy = evidence_with_unavailable(
            &selected_inputs(
                root,
                &[
                    ("build.sbt", "lazy val sub = project\n"),
                    ("sub/build.sbt", nested_sbt),
                    ("sub/build.sbt.lock", lock),
                ],
            ),
            &[],
            false,
        );
        assert!(
            healthy
                .rows
                .iter()
                .any(|row| row.package == "org.example:foo"),
            "{:?}",
            healthy.rows
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable or truncated Gradle settings invented standalone subproject owners"
    )]
    fn unavailable_or_truncated_gradle_settings_withholds_nested_gradle_rows() {
        let root = Path::new("/fixture");
        let build_script = concat!(
            "dependencies { implementation(\"org.example:foo:1.0\") }\n",
            "java { toolchain { languageVersion.set(JavaLanguageVersion.of(17)) } }\n"
        );
        let selected = selected_inputs(
            root,
            &[
                ("app/build.gradle.kts", build_script),
                (
                    "app/gradle.lockfile",
                    "org.example:foo:1.0=compileClasspath\n",
                ),
                ("app/.java-version", "21.0.1\n"),
            ],
        );

        for (label, unavailable, truncated) in [
            (
                "root settings.gradle.kts",
                &[("settings.gradle.kts", DependencyEvidenceGapKind::Limit)][..],
                false,
            ),
            (
                "sibling settings.gradle",
                &[(
                    "other/settings.gradle",
                    DependencyEvidenceGapKind::Unresolved,
                )][..],
                false,
            ),
            ("truncated", &[][..], true),
        ] {
            let evidence = evidence_with_unavailable(&selected, unavailable, truncated);
            assert!(evidence.rows.is_empty(), "{label}: {:?}", evidence.rows);
            assert!(
                evidence.gaps.iter().any(|gap| {
                    gap.kind == DependencyEvidenceGapKind::Unresolved
                        && gap.build_file == Path::new("app/build.gradle.kts")
                }),
                "{label}: {:?}",
                evidence.gaps
            );
        }

        let healthy = evidence_with_unavailable(&selected, &[], false);
        assert!(
            healthy
                .rows
                .iter()
                .any(|row| row.package == "org.example:foo"),
            "{:?}",
            healthy.rows
        );
        assert!(
            healthy.rows.iter().any(|row| row.package == JAVA),
            "{:?}",
            healthy.rows
        );
    }
}
