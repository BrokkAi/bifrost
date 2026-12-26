use brokk_bifrost_analysis::analyzer::topology::DependencyScope;

use brokk_bifrost_core::analyzer::config::JvmDependencyDiscoveryConfig;

use brokk_bifrost_core::analyzer::config::JvmExternalArtifact;

use brokk_bifrost_core::analyzer::config::JvmExternalDependencies;

use brokk_bifrost_core::analyzer::config::JvmMavenCoordinate;

use brokk_bifrost_core::analyzer::project::{Project, SharedWorkspaceFileListing};

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use brokk_bifrost_core::process::BoundedProcessRequest;

use brokk_bifrost_core::process::read_limited;

use brokk_bifrost_core::process::run_bounded_process;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::File;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// The workspace inputs dependency discovery reads: the file listing and each manifest's bounded source.
/// The live implementation selects build inventory while retaining original-view bytes;
/// the per-request fill (#9559) supplies a captured, validated set instead.
pub(crate) trait DiscoveryInputs {
    fn files(&self) -> std::io::Result<Arc<BTreeSet<ProjectFile>>>;
    fn files_with_omissions(&self) -> std::io::Result<SharedWorkspaceFileListing> {
        Ok(SharedWorkspaceFileListing::new(
            self.files()?,
            Arc::new(vec![
                brokk_bifrost_core::analyzer::project::WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: PathBuf::new(),
                    reason:
                        brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason::Unknown,
                    bounded: None,
                },
            ]),
        ))
    }
    fn bounded_source(&self, file: &ProjectFile, max_bytes: usize) -> Option<String>;
}

/// Where a request's discovery reads the workspace listing from.
#[derive(Clone)]
pub(crate) enum ListingSource {
    /// List the workspace afresh: the project's own listing for the first
    /// read, and an authoritative one when the capture is validated.
    Walk,
    /// The listing that the Manual `update_paths` which built the request's
    /// pinned generation enumerated from the disk. It describes the disk as of
    /// the last `update_paths`, and every `update_paths` call re-lists the
    /// workspace, so both reads of a request take this pair and nothing walks.
    /// Never an empty set standing for "unknown": that is `Walk`.
    Retained(SharedWorkspaceFileListing),
}

/// One decision point for build inventory scope. Bytes stay on the original
/// view; the original stamp still brackets selection.
pub(crate) fn manifest_scope<'a>(
    project: &'a dyn Project,
    config: &brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig,
) -> LiveDiscoveryInputs<'a> {
    manifest_scope_from(project, config, &ListingSource::Walk)
}

/// [`manifest_scope`] reading its listing from `listing`. The live project
/// stays the scope's project, so the view stamp, every manifest read and every
/// absence probe still observe the disk. A retained listing applies only to a
/// project without a live build delegate or a missing revision: those keep
/// their walks.
pub(crate) fn manifest_scope_from<'a>(
    project: &'a dyn Project,
    config: &brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig,
    listing: &ListingSource,
) -> LiveDiscoveryInputs<'a> {
    use brokk_bifrost_core::analyzer::project::ProjectBuildAuthority;
    let authority = project.build_authority();
    let missing_revision = matches!(authority, ProjectBuildAuthority::MissingRevision);
    let full = match authority {
        ProjectBuildAuthority::Full { project, inventory } if !config.without_project_build => {
            Some(ProjectBuildInputs { project, inventory })
        }
        _ => None,
    };
    let retained = match listing {
        ListingSource::Retained(pair) if full.is_none() && !missing_revision => Some(pair.clone()),
        _ => None,
    };
    LiveDiscoveryInputs {
        project,
        full,
        missing_revision,
        retained,
    }
}

#[derive(Clone, Copy)]
struct ProjectBuildInputs<'a> {
    project: &'a dyn Project,
    inventory: Option<&'a BTreeSet<ProjectFile>>,
}

/// Query-borrowed scope; no inventory or manifest map survives the request.
pub(crate) struct LiveDiscoveryInputs<'a> {
    pub(crate) project: &'a dyn Project,
    full: Option<ProjectBuildInputs<'a>>,
    pub(crate) missing_revision: bool,
    /// The pinned generation's Manual listing, when this scope reads it.
    retained: Option<SharedWorkspaceFileListing>,
}

impl LiveDiscoveryInputs<'_> {
    /// Whether both listing reads come from the retained pair, so a file set
    /// or omission comparison could only compare the pair with itself.
    pub(crate) fn reads_retained_listing(&self) -> bool {
        self.retained.is_some()
    }

    pub(crate) fn uses_project_build(&self) -> bool {
        self.full.is_some()
    }

    /// Full-build reads belong to ExternalSelection, never to source facts.
    pub(crate) fn capture_boundary<T>(&self, read: impl FnOnce() -> T) -> T {
        if self.uses_project_build() {
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(read)
        } else {
            read()
        }
    }

    pub(crate) fn authoritative_listing(&self) -> std::io::Result<SharedWorkspaceFileListing> {
        assert!(
            self.retained.is_none(),
            "a retained listing has no authoritative walk to compare with"
        );
        self.capture_boundary(|| {
            if let Some(full) = self.full {
                // Tree-backed roots are synthetic. Live projects need a fresh walk even
                // while their construction listing is held during scoped setup.
                let listing = if full.project.host_external_context().is_some() {
                    full.project.authoritative_files_with_omissions()?
                } else {
                    let listing = brokk_bifrost_core::analyzer::project::collect_workspace_files_with_owned_paths(
                        full.project.root(),
                        &full.project.analyzer_owned_paths(),
                    )?;
                    SharedWorkspaceFileListing::new(Arc::new(listing.files), Arc::new(listing.omissions))
                };
                if full
                    .inventory
                    .is_some_and(|expected| expected != listing.files().as_ref())
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "live workspace inventory changed since this diff image was selected",
                    ));
                }
                Ok(listing)
            } else {
                // One enumeration: subset projects keep their own omissions,
                // and a filesystem walk's omissions are that walk's.
                self.project.authoritative_files_with_omissions()
            }
        })
    }

    pub(crate) fn invalidate_listing(&self) {
        if let Some(full) = self.full {
            full.project.invalidate_cached_file_listing();
        } else {
            self.project.invalidate_cached_file_listing();
        }
    }
}

impl DiscoveryInputs for LiveDiscoveryInputs<'_> {
    fn files(&self) -> std::io::Result<Arc<BTreeSet<ProjectFile>>> {
        self.files_with_omissions()
            .map(|listing| Arc::clone(listing.files()))
    }

    fn files_with_omissions(&self) -> std::io::Result<SharedWorkspaceFileListing> {
        if let Some(retained) = &self.retained {
            // No project-read receipt is published for this listing, unlike a
            // walk. That is sound because the selection's recorded lookup key
            // re-asks the head's authority at replay and compares the answer
            // digest, which folds every selected coordinate and omission; a
            // selection that cannot be replayed is pinned to this request.
            use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason;
            if retained.omissions().iter().any(|omission| {
                omission.reason == WorkspaceFileOmissionReason::SymlinkToDirectory
                    && omission.directory_entries.is_some()
            }) {
                // Retained listings cannot revalidate directory-link certificates after disk edits.
                let mut omissions = retained.omissions().as_ref().clone();
                for omission in &mut omissions {
                    if omission.reason == WorkspaceFileOmissionReason::SymlinkToDirectory {
                        omission.directory_entries = None;
                    }
                }
                return Ok(SharedWorkspaceFileListing::from_parts(
                    Arc::clone(retained.files()),
                    Arc::new(omissions),
                    Arc::clone(retained.aliases()),
                ));
            }
            return Ok(retained.clone());
        }
        self.capture_boundary(|| match self.full {
            Some(full) => full.project.all_files_with_omissions(),
            None => self.project.all_files_with_omissions(),
        })
    }

    fn bounded_source(&self, file: &ProjectFile, max_bytes: usize) -> Option<String> {
        self.capture_boundary(|| {
            let provider = if self.uses_project_build() {
                brokk_bifrost_analysis::analyzer::store::workspace_inputs::metadata_project(
                    self.project,
                    file.rel_path(),
                )
            } else {
                self.project
            };
            brokk_bifrost_analysis::analyzer::common::read_bounded_source(provider, file, max_bytes)
        })
    }
}

const MAX_TOOL_REPORT_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOOL_OUTPUT_BYTES: usize = 1024 * 1024;

const GRADLE_INIT_SCRIPT: &str = r#"
import groovy.json.JsonOutput
import org.gradle.api.artifacts.component.ModuleComponentIdentifier

gradle.projectsEvaluated {
    def root = gradle.rootProject
    root.tasks.register("bifrostExternalDependencies") {
        doLast {
            def output = new File(System.getProperty("bifrost.output"))
            output.withPrintWriter("UTF-8") { writer ->
                root.allprojects.each { project ->
                    project.configurations.findAll { it.canBeResolved }.each { configuration ->
                        try {
                            configuration.incoming.artifactView { lenient true }.artifacts.artifacts.each { artifact ->
                                def component = artifact.id.componentIdentifier
                                if (component instanceof ModuleComponentIdentifier) {
                                    writer.println(JsonOutput.toJson([
                                        group: component.group,
                                        name: component.module,
                                        version: component.version,
                                        file: artifact.file.absolutePath
                                    ]))
                                }
                            }
                        } catch (Exception ignored) {
                            // One unresolved configuration must not hide the others.
                        }
                    }
                }
            }
        }
    }
}
"#;

/// What a build file said about one coordinate, beyond that it is depended on
/// (#2442).
///
/// Only a declaration carries this. A jar found in a local repository proves
/// the artifact exists, not the scope anything wants it in, so a coordinate
/// reached that way has no entry here and keeps
/// [`DependencyScope::Unknown`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JvmDependencyDeclaration {
    pub(crate) scope: DependencyScope,
    /// The topology target whose build file declares it, where the build file
    /// names one. A Gradle lockfile does not name the project it belongs to in
    /// its own contents, so it declares a scope and no target.
    pub(crate) declared_by: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct DiscoveredJvmDependencies {
    pub(crate) sbt_scala_versions: Vec<String>,
    pub(crate) sbt_version_manifest: Option<ProjectFile>,
    pub(crate) sbt_scala_unknown: bool,
    pub(crate) artifact_paths: Vec<JvmExternalArtifact>,
    pub(crate) coordinates: Vec<JvmMavenCoordinate>,
    /// Declarations keyed by coordinate. A coordinate declared twice with
    /// different scopes keeps the widest one, because that is the scope the
    /// build actually resolves it in.
    pub(crate) declarations: HashMap<JvmMavenCoordinate, JvmDependencyDeclaration>,
    /// Manifests discovery could not read in full: an unreadable, oversized or
    /// undecodable file, a pom that does not parse, or a dependency whose
    /// coordinate does not resolve. Their dependencies are missing from the
    /// result, so a selection built from it is partial.
    pub(crate) partial_manifests: Vec<ProjectFile>,
    /// The poms among `partial_manifests` whose content was not read at all, so
    /// they may also hold a platform override.
    pub(crate) unparsed_poms: Vec<ProjectFile>,
}

impl DiscoveredJvmDependencies {
    pub(crate) fn merge_into(self, dependencies: &mut JvmExternalDependencies) {
        dependencies.artifact_paths.extend(self.artifact_paths);
        dependencies.coordinates.extend(self.coordinates);
        deduplicate_dependencies(dependencies);
    }

    fn declare(
        &mut self,
        coordinate: JvmMavenCoordinate,
        scope: DependencyScope,
        declared_by: Option<String>,
    ) {
        match self.declarations.entry(coordinate) {
            std::collections::hash_map::Entry::Occupied(mut existing) => {
                let existing = existing.get_mut();
                if widest_scope(existing.scope, scope) != existing.scope {
                    existing.scope = scope;
                    existing.declared_by = declared_by;
                }
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(JvmDependencyDeclaration { scope, declared_by });
            }
        }
    }
}

/// The scope a build resolves a coordinate in when two declarations disagree:
/// a dependency on both the compile and the test classpath is compile-scoped.
/// Unknown loses to everything, because it is the absence of an answer rather
/// than a narrow one.
fn widest_scope(left: DependencyScope, right: DependencyScope) -> DependencyScope {
    const ORDER: [DependencyScope; 7] = [
        DependencyScope::Unknown,
        DependencyScope::Optional,
        DependencyScope::FeatureGated,
        DependencyScope::Test,
        DependencyScope::Provided,
        DependencyScope::Runtime,
        DependencyScope::Compile,
    ];
    let rank = |scope: DependencyScope| {
        ORDER
            .iter()
            .position(|candidate| *candidate == scope)
            .expect("every scope is ranked")
    };
    if rank(right) > rank(left) {
        right
    } else {
        left
    }
}

pub(crate) fn discover_metadata(inputs: &dyn DiscoveryInputs) -> DiscoveredJvmDependencies {
    let Ok(shared_listing) = inputs.files_with_omissions() else {
        return DiscoveredJvmDependencies::default();
    };
    let (files, omissions, _) = shared_listing.into_parts();
    let mut discovered = DiscoveredJvmDependencies::default();
    let mut poms = Vec::new();
    let mut first_versioned_sbt = None;
    let mut versioned_sbt_files = Vec::new();
    let mut unresolved_settings_files = Vec::new();
    let mut project_count = 0usize;
    let mut unrecognized_project = false;
    let mut covered_root_project = false;
    let mut has_this_build_version = false;
    for file in files.iter() {
        if is_sbt_build(file) {
            match inputs
                .bounded_source(file, MAX_BUILD_METADATA_BYTES)
                .and_then(|source| super::build_scripts::read_sbt_build(&source))
            {
                Some(build) => {
                    let nested = file
                        .rel_path()
                        .parent()
                        .is_some_and(|parent| !parent.as_os_str().is_empty());
                    if nested {
                        if !build.scala_versions.is_empty()
                            || build.scala_version_unknown
                            || build.cross_scala_versions
                            || build.unrecognized_project
                            || build.unresolved_settings
                            || !build.unread.is_empty()
                        {
                            discovered.sbt_scala_unknown = true;
                            discovered.partial_manifests.push(file.clone());
                        }
                        continue;
                    }
                    let root_version_in_build_sbt = file.rel_path() == Path::new("build.sbt")
                        && build
                            .scala_versions
                            .iter()
                            .any(|(_, scope)| *scope == super::build_scripts::SbtScalaScope::Root);
                    if build.unresolved_settings || !build.unread.is_empty() {
                        unresolved_settings_files.push(file.clone());
                    }
                    if build.scala_version_unknown || build.cross_scala_versions {
                        discovered.sbt_scala_unknown = true;
                        discovered.partial_manifests.push(file.clone());
                    }
                    if !build.scala_versions.is_empty() {
                        if first_versioned_sbt.is_none() {
                            first_versioned_sbt = Some(file.clone());
                        }
                        versioned_sbt_files.push(file.clone());
                    }
                    unrecognized_project |= build.unrecognized_project;
                    project_count += build.projects.len();
                    covered_root_project |= build.projects.iter().any(|project| {
                        project.directory == "."
                            && (project.has_scala_version || root_version_in_build_sbt)
                    });
                    for (version, scope) in build.scala_versions {
                        has_this_build_version |=
                            scope == super::build_scripts::SbtScalaScope::ThisBuild;
                        discovered.sbt_scala_versions.push(version);
                    }
                }
                None => {
                    discovered.sbt_scala_unknown = true;
                    discovered.partial_manifests.push(file.clone());
                }
            }
        } else if is_maven_pom(file) {
            poms.push(file);
        } else if is_gradle_lockfile(file) {
            discover_gradle_lockfile(inputs, file, &mut discovered);
        }
    }
    if !versioned_sbt_files.is_empty() && !manifest_hiding_omissions(&files, &omissions).is_empty()
    {
        discovered.sbt_scala_unknown = true;
        for file in versioned_sbt_files {
            if !discovered.partial_manifests.contains(&file) {
                discovered.partial_manifests.push(file);
            }
        }
    }
    if !unresolved_settings_files.is_empty() {
        discovered.sbt_scala_unknown = true;
        for file in unresolved_settings_files {
            if !discovered.partial_manifests.contains(&file) {
                discovered.partial_manifests.push(file);
            }
        }
    }
    discovered.sbt_version_manifest = first_versioned_sbt.clone();
    let disagree = discovered.sbt_scala_versions.first().is_some_and(|first| {
        discovered
            .sbt_scala_versions
            .iter()
            .any(|version| version != first)
    });
    let uncovered_subproject = !has_this_build_version
        && (unrecognized_project
            || (project_count > 0 && !(project_count == 1 && covered_root_project)))
        && first_versioned_sbt.is_some();
    if uncovered_subproject {
        discovered.sbt_scala_unknown = true;
    }
    if (disagree || uncovered_subproject)
        && let Some(file) = first_versioned_sbt
        && !discovered.partial_manifests.contains(&file)
    {
        discovered.partial_manifests.push(file);
    }
    discover_maven_poms(inputs, &poms, &mut discovered);
    deduplicate_discovered(&mut discovered);
    discovered
}

/// Whether any Maven build file in the workspace configures the compiler with
/// a platform override: `--patch-module` for any JDK module,
/// `--upgrade-module-path`, `-Xbootclasspath/p` or `-Xbootclasspath/a`, or an
/// endorsed-standards directory. Each can put jar classes into a `java.*`
/// package outside the class-loader rule, so a missing patch jar could change
/// what `java.nio.file.Files` means.
///
/// This reads the `maven-compiler-plugin` configuration of the POM as XML,
/// where the plugin is declared in `build/plugins` or `build/pluginManagement`,
/// in its own configuration or in an execution's. Gradle compile options are
/// not read, and an argument built from a property that does not expand is not
/// seen: the plan for modeling overrides in general is #10492.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum MavenPlatformOverride {
    Visible,
    #[default]
    NotVisible,
    Unknown,
}

impl MavenPlatformOverride {
    pub(crate) fn tag(self) -> u8 {
        match self {
            Self::Visible => 0,
            Self::NotVisible => 1,
            Self::Unknown => 2,
        }
    }
}

pub(crate) fn maven_platform_override(inputs: &dyn DiscoveryInputs) -> MavenPlatformOverride {
    let Ok(shared_listing) = inputs.files_with_omissions() else {
        return MavenPlatformOverride::Unknown;
    };
    let (files, omissions, _) = shared_listing.into_parts();
    let mut unread = false;
    let visible = files.iter().filter(|file| is_maven_pom(file)).any(|file| {
        let project = inputs
            .bounded_source(file, MAX_BUILD_METADATA_BYTES)
            .and_then(|source| parse_xml(&source))
            .filter(|node| node.name == "project");
        // A pom that cannot be read may hold an override, and the JDK proof
        // that survives dependency gaps rests on there being none (#11759).
        unread |= project.is_none();
        project.is_some_and(|project| pom_overrides_platform(&project))
    });
    if visible {
        MavenPlatformOverride::Visible
    } else if unread || !manifest_hiding_omissions(&files, &omissions).is_empty() {
        MavenPlatformOverride::Unknown
    } else {
        MavenPlatformOverride::NotVisible
    }
}

fn pom_overrides_platform(project: &XmlNode) -> bool {
    let build = project.child("build");
    let plugin_lists = build.into_iter().flat_map(|build| {
        [
            build.child("plugins"),
            build
                .child("pluginManagement")
                .and_then(|management| management.child("plugins")),
        ]
        .into_iter()
        .flatten()
    });
    plugin_lists
        .flat_map(|plugins| plugins.children_named("plugin"))
        .filter(|plugin| plugin.child_text("artifactId") == Some("maven-compiler-plugin"))
        .flat_map(|plugin| {
            let executions = plugin
                .child("executions")
                .into_iter()
                .flat_map(|executions| executions.children_named("execution"))
                .filter_map(|execution| execution.child("configuration"));
            plugin.child("configuration").into_iter().chain(executions)
        })
        .any(configuration_overrides_platform)
}

/// A compiler argument is a value, so substring tests on it are ordinary value
/// matching once the structure has selected the element.
fn configuration_overrides_platform(configuration: &XmlNode) -> bool {
    const OVERRIDES: [&str; 6] = [
        "--patch-module",
        "--upgrade-module-path",
        "-Xbootclasspath/p",
        "-Xbootclasspath/a",
        "-endorseddirs",
        "-Djava.endorsed.dirs",
    ];
    let mut arguments = Vec::<&XmlNode>::new();
    for container in ["compilerArgs", "compilerArguments"] {
        arguments.extend(
            configuration
                .children_named(container)
                .flat_map(|container| container.children.iter()),
        );
    }
    arguments.extend(configuration.children_named("compilerArgument"));
    arguments.iter().any(|argument| {
        OVERRIDES
            .iter()
            .any(|flag| argument.text.contains(flag) || argument.name.contains(flag))
    })
}

pub(crate) fn discover_build_tools(
    inputs: &dyn DiscoveryInputs,
    config: &JvmDependencyDiscoveryConfig,
    host_root: &Path,
) -> DiscoveredJvmDependencies {
    discover_build_tools_with_executor(inputs, config, host_root, &SystemDependencyCommandExecutor)
}

trait DependencyCommandExecutor {
    fn maven_report(
        &self,
        root: &Path,
        executable: &Path,
        config: &JvmDependencyDiscoveryConfig,
    ) -> Result<Vec<u8>, String>;

    fn gradle_report(
        &self,
        root: &Path,
        executable: &Path,
        config: &JvmDependencyDiscoveryConfig,
    ) -> Result<Vec<u8>, String>;
}

struct SystemDependencyCommandExecutor;

impl DependencyCommandExecutor for SystemDependencyCommandExecutor {
    fn maven_report(
        &self,
        root: &Path,
        executable: &Path,
        config: &JvmDependencyDiscoveryConfig,
    ) -> Result<Vec<u8>, String> {
        let temporary = tempfile::tempdir().map_err(|err| err.to_string())?;
        let report_path = temporary.path().join("maven-dependencies.txt");
        let args = maven_dependency_list_args(&report_path);
        run_dependency_process(
            executable,
            &args,
            root,
            config.timeout,
            "Maven dependency discovery",
        )?;
        let report = File::open(report_path).map_err(|err| err.to_string())?;
        read_limited(report, MAX_TOOL_REPORT_BYTES)
    }

    fn gradle_report(
        &self,
        root: &Path,
        executable: &Path,
        config: &JvmDependencyDiscoveryConfig,
    ) -> Result<Vec<u8>, String> {
        let temporary = tempfile::tempdir().map_err(|err| err.to_string())?;
        let init_path = temporary.path().join("bifrost.init.gradle");
        let report_path = temporary.path().join("gradle-dependencies.jsonl");
        std::fs::write(&init_path, GRADLE_INIT_SCRIPT).map_err(|err| err.to_string())?;
        let args = [
            "--offline".to_string(),
            "--no-daemon".to_string(),
            "--console=plain".to_string(),
            "-q".to_string(),
            "-I".to_string(),
            init_path.display().to_string(),
            format!("-Dbifrost.output={}", report_path.display()),
            "bifrostExternalDependencies".to_string(),
        ];
        run_dependency_process(
            executable,
            &args,
            root,
            config.timeout,
            "Gradle dependency discovery",
        )?;
        let report = File::open(report_path).map_err(|err| err.to_string())?;
        read_limited(report, MAX_TOOL_REPORT_BYTES)
    }
}

fn run_dependency_process(
    executable: &Path,
    args: &[String],
    root: &Path,
    timeout: std::time::Duration,
    description: &str,
) -> Result<(), String> {
    let request = BoundedProcessRequest {
        program: executable.as_os_str().to_os_string(),
        args: args.iter().map(OsString::from).collect(),
        env: Vec::new(),
        clear_env: false,
        cwd: root.to_path_buf(),
        stdin: None,
        timeout,
        stdout_limit: MAX_TOOL_OUTPUT_BYTES,
        stderr_limit: MAX_TOOL_OUTPUT_BYTES,
        description: description.to_string(),
    };
    let output = run_bounded_process(&request, || false)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("{description} exited with {}", output.status))
    }
}

fn discover_build_tools_with_executor(
    inputs: &dyn DiscoveryInputs,
    config: &JvmDependencyDiscoveryConfig,
    host_root: &Path,
    executor: &dyn DependencyCommandExecutor,
) -> DiscoveredJvmDependencies {
    let Ok(files) = inputs.files() else {
        return DiscoveredJvmDependencies::default();
    };
    let files: Vec<_> = files.iter().cloned().collect();
    let mut discovered = DiscoveredJvmDependencies::default();
    let maven_executable = config
        .maven_executable
        .clone()
        .unwrap_or_else(|| PathBuf::from("mvn"));
    for root in maven_build_roots(inputs, &files, host_root) {
        brokk_bifrost_analysis::analyzer::dependency_support::report_external_discovery_read(
            brokk_bifrost_analysis::analyzer::semantic_model::ExternalDiscoveryRead::Unverifiable(
                brokk_bifrost_analysis::analyzer::semantic_model::UnverifiableDiscoveryRead::ProcessOutput,
            ),
        );
        brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
        let Ok(report) = executor.maven_report(&root, &maven_executable, config) else {
            continue;
        };
        add_tool_records(parse_maven_dependency_list(&report), &mut discovered);
    }

    let gradle_executable = config
        .gradle_executable
        .clone()
        .unwrap_or_else(|| PathBuf::from("gradle"));
    for root in gradle_build_roots(&files, host_root) {
        brokk_bifrost_analysis::analyzer::dependency_support::report_external_discovery_read(
            brokk_bifrost_analysis::analyzer::semantic_model::ExternalDiscoveryRead::Unverifiable(
                brokk_bifrost_analysis::analyzer::semantic_model::UnverifiableDiscoveryRead::ProcessOutput,
            ),
        );
        brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
        let Ok(report) = executor.gradle_report(&root, &gradle_executable, config) else {
            continue;
        };
        add_tool_records(parse_gradle_dependency_jsonl(&report), &mut discovered);
    }
    deduplicate_discovered(&mut discovered);
    discovered
}

/// Whether one omission could hide a JVM dependency input. Callers with a
/// complete listing should use `manifest_hiding_omissions` instead.
pub(crate) fn omission_could_hide_manifest(
    omission: &brokk_bifrost_core::analyzer::project::WorkspaceFileOmission,
) -> bool {
    use brokk_bifrost_core::analyzer::project::{
        ListingOmissionMatcher, WorkspaceFileOmissionReason,
    };
    // JVM build discovery requires the whole workspace inventory, including unselected paths.
    omission.reason == WorkspaceFileOmissionReason::NotSelected
        || ListingOmissionMatcher::new(std::slice::from_ref(omission)).omission_may_hide(
            omission,
            |_| true,
            is_jvm_dependency_input_path,
        )
}

/// Classify omissions together so nested directory-link certificates are visible.
pub(crate) fn manifest_hiding_omissions<'a>(
    files: &BTreeSet<ProjectFile>,
    omissions: &'a [brokk_bifrost_core::analyzer::project::WorkspaceFileOmission],
) -> Vec<&'a brokk_bifrost_core::analyzer::project::WorkspaceFileOmission> {
    use brokk_bifrost_core::analyzer::project::{
        ListingOmissionMatcher, WorkspaceFileOmissionReason,
    };
    let mut matcher = ListingOmissionMatcher::new(omissions);
    let mut rows: Vec<_> = omissions.iter().collect();
    if matcher.has_directory_links() {
        rows.sort_unstable();
    }
    rows.retain(|omission| {
        let admitted = omission.reason == WorkspaceFileOmissionReason::Symlink
            && files
                .first()
                .is_some_and(|file| files.contains(&file.with_rel_path(omission.path.clone())));
        // JVM build discovery requires the whole workspace inventory, including unselected paths.
        !admitted
            && (omission.reason == WorkspaceFileOmissionReason::NotSelected
                || matcher.omission_may_hide(omission, |_| true, is_jvm_dependency_input_path))
    });
    rows
}

/// Basenames watched and retained as JVM dependency inputs. Metadata
/// discovery reads only the manifest subset, selected by `is_discovery_manifest`.
pub(crate) const JVM_DEPENDENCY_INPUT_NAMES: &[&str] = &[
    "build.sbt",
    "pom.xml",
    "settings.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "gradle.properties",
    "gradle.lockfile",
    "libs.versions.toml",
    "gradle-wrapper.properties",
];

pub(crate) fn is_jvm_dependency_input(file: &ProjectFile) -> bool {
    is_jvm_dependency_input_path(file.rel_path())
}

pub(crate) fn is_jvm_dependency_input_path(path: &Path) -> bool {
    // sbt treats project/ as a separate meta-build, not this build's settings.
    if path.extension().is_some_and(|ext| ext == "sbt") {
        return !path
            .components()
            .any(|component| matches!(component, Component::Normal(name) if name == "project"));
    }
    // Forward-looking configuration keys: discovery does not read .mvn content yet.
    if [
        ".mvn/maven.config",
        ".mvn/jvm.config",
        ".mvn/extensions.xml",
        ".mvn/wrapper/maven-wrapper.properties",
    ]
    .iter()
    .any(|candidate| path.ends_with(candidate))
    {
        return true;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if JVM_DEPENDENCY_INPUT_NAMES.contains(&file_name) {
        return true;
    }
    let normalized_name = file_name.to_ascii_lowercase();
    if normalized_name.ends_with(".gradle")
        || normalized_name.ends_with(".gradle.kts")
        || normalized_name.ends_with(".lockfile")
    {
        return true;
    }
    path.components()
        .any(|component| matches!(component, Component::Normal(name) if name == "buildSrc"))
}

/// Discover the poms together, because a module's versions usually come from
/// its parent: the properties and `dependencyManagement` of the workspace
/// parent chain (#15484).
fn discover_maven_poms(
    inputs: &dyn DiscoveryInputs,
    poms: &[&ProjectFile],
    discovered: &mut DiscoveredJvmDependencies,
) {
    let mut read = Vec::new();
    for &file in poms {
        match inputs.bounded_source(file, MAX_BUILD_METADATA_BYTES) {
            Some(source) => read.push((file, source)),
            None => {
                discovered.partial_manifests.push(file.clone());
                discovered.unparsed_poms.push(file.clone());
            }
        }
    }
    let evidence_inputs = read
        .iter()
        .map(|(file, source)| super::dependency_evidence::Input {
            path: file.rel_path(),
            source,
            digest: None,
        })
        .collect::<Vec<_>>();
    let parsed = super::dependency_evidence::discovered_maven_poms(&evidence_inputs);
    for ((file, _), pom) in read.iter().zip(parsed) {
        let Some(pom) = pom else {
            discovered.partial_manifests.push((*file).clone());
            discovered.unparsed_poms.push((*file).clone());
            continue;
        };
        if pom.partial {
            discovered.partial_manifests.push((*file).clone());
        }
        for dependency in pom.dependencies {
            let coordinate = JvmMavenCoordinate::new(
                dependency.group_id,
                dependency.artifact_id,
                dependency.version,
            );
            discovered.declare(
                coordinate.clone(),
                dependency.scope.map_or(DependencyScope::Unknown, |scope| {
                    brokk_bifrost_analysis::analyzer::store::maven::maven_scope_edge_kind(Some(
                        &scope,
                    ))
                }),
                pom.declaring_target.clone(),
            );
            discovered.coordinates.push(coordinate);
        }
    }
}

fn discover_gradle_lockfile(
    inputs: &dyn DiscoveryInputs,
    file: &ProjectFile,
    discovered: &mut DiscoveredJvmDependencies,
) {
    let Some(source) = inputs.bounded_source(file, MAX_BUILD_METADATA_BYTES) else {
        discovered.partial_manifests.push(file.clone());
        return;
    };
    let (records, malformed) = parse_gradle_lockfile(&source);
    if malformed {
        discovered.partial_manifests.push(file.clone());
    }
    for (coordinate, configurations) in records {
        // A lockfile states the configurations the coordinate resolves in and
        // nothing about which project declared it, so the declaring entity
        // stays unnamed rather than guessed from the lockfile's directory.
        discovered.declare(
            coordinate.clone(),
            gradle_configuration_scope(&configurations),
            None,
        );
        discovered.coordinates.push(coordinate);
    }
}

/// Each locked coordinate with the configurations Gradle locked it for.
///
/// The lockfile line is `group:artifact:version=configuration[,configuration]`,
/// a format Gradle writes for machines; splitting it is reading a declared
/// record, not parsing a program.
/// The second value reports a record line that is not in that format, whose
/// dependency is therefore missing from the result.
fn parse_gradle_lockfile(source: &str) -> (Vec<(JvmMavenCoordinate, String)>, bool) {
    let mut malformed = false;
    let records = source
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("empty=") {
                return None;
            }
            let record = line
                .split_once('=')
                .and_then(|(coordinate, configurations)| {
                    let mut parts = coordinate.split(':');
                    let group_id = parts.next()?.trim();
                    let artifact_id = parts.next()?.trim();
                    let version = parts.next()?.trim();
                    (parts.next().is_none()
                        && !group_id.is_empty()
                        && !artifact_id.is_empty()
                        && !version.is_empty())
                    .then(|| {
                        (
                            JvmMavenCoordinate::new(group_id, artifact_id, version),
                            configurations.trim().to_owned(),
                        )
                    })
                });
            malformed |= record.is_none();
            record
        })
        .collect();
    (records, malformed)
}

/// The scope a set of locked Gradle configurations resolves to.
///
/// Gradle's configuration names are conventions of the Java plugin, not a
/// closed vocabulary, so this reads the two roles the names actually encode --
/// a `test` prefix and a `runtime`/`compile` role -- and answers `Unknown` for
/// a name that carries neither. A coordinate locked for several configurations
/// takes the widest, because that is the one the build resolves it in.
fn gradle_configuration_scope(configurations: &str) -> DependencyScope {
    configurations
        .split(',')
        .map(|configuration| {
            let configuration = configuration.trim();
            let test = configuration.starts_with("test");
            let role = configuration.to_ascii_lowercase();
            match (test, role.contains("compile"), role.contains("runtime")) {
                (true, _, _) => DependencyScope::Test,
                (false, true, _) => DependencyScope::Compile,
                (false, false, true) => DependencyScope::Runtime,
                (false, false, false) => DependencyScope::Unknown,
            }
        })
        .fold(DependencyScope::Unknown, widest_scope)
}

fn maven_dependency_list_args(report_path: &Path) -> Vec<String> {
    vec![
        "-o".to_string(),
        "-B".to_string(),
        "-ntp".to_string(),
        "dependency:list".to_string(),
        "-DincludeScope=test".to_string(),
        "-DoutputAbsoluteArtifactFilename=true".to_string(),
        "-DappendOutput=true".to_string(),
        format!("-DoutputFile={}", report_path.display()),
    ]
}

#[derive(Debug, PartialEq, Eq)]
struct ToolArtifactRecord {
    coordinate: JvmMavenCoordinate,
    artifact_path: PathBuf,
    origin: brokk_bifrost_core::analyzer::config::JvmExternalArtifactOrigin,
}

fn parse_maven_dependency_list(report: &[u8]) -> Vec<ToolArtifactRecord> {
    String::from_utf8_lossy(report)
        .lines()
        .filter_map(parse_maven_dependency_line)
        .collect()
}

fn parse_maven_dependency_line(line: &str) -> Option<ToolArtifactRecord> {
    let fields: Vec<_> = line.trim().split(':').collect();
    if fields.len() < 6 || fields.get(2)?.trim() != "jar" {
        return None;
    }
    let scope_index = (4..fields.len().min(7)).find(|&index| {
        matches!(
            fields[index].trim(),
            "compile" | "runtime" | "provided" | "test" | "system"
        )
    })?;
    let group_id = fields.first()?.trim();
    let artifact_id = fields.get(1)?.trim();
    let version = fields.get(scope_index.checked_sub(1)?)?.trim();
    let artifact_path = fields.get(scope_index + 1..)?.join(":");
    if group_id.is_empty()
        || artifact_id.is_empty()
        || version.is_empty()
        || artifact_path.trim().is_empty()
    {
        return None;
    }
    Some(ToolArtifactRecord {
        coordinate: JvmMavenCoordinate::new(group_id, artifact_id, version),
        artifact_path: PathBuf::from(artifact_path.trim()),
        origin: brokk_bifrost_core::analyzer::config::JvmExternalArtifactOrigin::MavenReport,
    })
}

#[derive(Deserialize)]
struct GradleArtifactRecord {
    group: String,
    name: String,
    version: String,
    file: String,
}

fn parse_gradle_dependency_jsonl(report: &[u8]) -> Vec<ToolArtifactRecord> {
    String::from_utf8_lossy(report)
        .lines()
        .filter_map(|line| {
            let record = serde_json::from_str::<GradleArtifactRecord>(line).ok()?;
            if record.group.trim().is_empty()
                || record.name.trim().is_empty()
                || record.version.trim().is_empty()
                || record.file.trim().is_empty()
            {
                return None;
            }
            Some(ToolArtifactRecord {
                coordinate: JvmMavenCoordinate::new(
                    record.group.trim(),
                    record.name.trim(),
                    record.version.trim(),
                ),
                artifact_path: PathBuf::from(record.file),
                origin:
                    brokk_bifrost_core::analyzer::config::JvmExternalArtifactOrigin::GradleReport,
            })
        })
        .collect()
}

fn add_tool_records(records: Vec<ToolArtifactRecord>, discovered: &mut DiscoveredJvmDependencies) {
    for record in records {
        if !record.artifact_path.is_absolute()
            || !record.artifact_path.is_file()
            || !record
                .artifact_path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.eq_ignore_ascii_case("jar"))
        {
            continue;
        }
        discovered.coordinates.push(record.coordinate.clone());
        discovered.artifact_paths.push(JvmExternalArtifact {
            artifact_path: record.artifact_path,
            source_artifact_path: None,
            coordinate: Some(record.coordinate),
            origin: record.origin,
        });
    }
}

fn maven_build_roots(
    inputs: &dyn DiscoveryInputs,
    files: &[ProjectFile],
    host_root: &Path,
) -> Vec<PathBuf> {
    let poms: Vec<_> = files.iter().filter(|file| is_maven_pom(file)).collect();
    let mut module_poms = HashSet::default();
    for pom in &poms {
        let Some(source) = inputs.bounded_source(pom, MAX_BUILD_METADATA_BYTES) else {
            continue;
        };
        let Some(project_node) = parse_xml(&source) else {
            continue;
        };
        let Some(modules) = project_node.child("modules") else {
            continue;
        };
        let properties = maven_project_properties(&project_node);
        let pom_path = host_root.join(pom.rel_path());
        let Some(parent) = pom_path.parent() else {
            continue;
        };
        for module in modules.children_named("module") {
            let Some(module) = expand_maven_value(module.text.trim(), &properties) else {
                continue;
            };
            module_poms.insert(stable_path(parent.join(module).join("pom.xml")));
        }
    }
    let mut roots: Vec<_> = poms
        .into_iter()
        .filter_map(|pom| {
            let path = stable_path(host_root.join(pom.rel_path()));
            (!module_poms.contains(&path)).then(|| path.parent().map(Path::to_path_buf))?
        })
        .collect();
    roots.sort();
    roots.dedup();
    roots
}

fn gradle_build_roots(files: &[ProjectFile], host_root: &Path) -> Vec<PathBuf> {
    let mut settings_roots: Vec<_> = files
        .iter()
        .filter(|file| {
            file.rel_path()
                .file_name()
                .is_some_and(|name| name == "settings.gradle" || name == "settings.gradle.kts")
        })
        .filter_map(|file| host_root.join(file.rel_path()).parent().map(stable_path))
        .collect();
    settings_roots.sort();
    settings_roots.dedup();

    let mut roots = settings_roots.clone();
    for file in files.iter().filter(|file| {
        file.rel_path()
            .file_name()
            .is_some_and(|name| name == "build.gradle" || name == "build.gradle.kts")
    }) {
        let Some(root) = host_root.join(file.rel_path()).parent().map(stable_path) else {
            continue;
        };
        if !settings_roots
            .iter()
            .any(|settings_root| root.starts_with(settings_root))
        {
            roots.push(root);
        }
    }
    roots.sort();
    roots.dedup();
    roots
}

fn stable_path(path: impl AsRef<Path>) -> PathBuf {
    path.as_ref()
        .canonicalize()
        .unwrap_or_else(|_| path.as_ref().to_path_buf())
}

pub(crate) fn is_maven_pom(file: &ProjectFile) -> bool {
    file.rel_path()
        .file_name()
        .is_some_and(|name| name == "pom.xml")
}

/// The workspace files metadata discovery reads, each through
/// `DiscoveryInputs::bounded_source` with [`MAX_BUILD_METADATA_BYTES`].
pub(crate) fn is_discovery_manifest(file: &ProjectFile) -> bool {
    is_sbt_build(file) || is_maven_pom(file) || is_gradle_lockfile(file)
}

fn is_sbt_build(file: &ProjectFile) -> bool {
    file.rel_path()
        .extension()
        .is_some_and(|extension| extension == "sbt")
        && is_jvm_dependency_input(file)
}

fn is_gradle_lockfile(file: &ProjectFile) -> bool {
    let path = file.rel_path();
    if path
        .file_name()
        .is_some_and(|name| name == "gradle.lockfile")
    {
        return true;
    }
    path.extension()
        .is_some_and(|extension| extension == "lockfile")
        && path
            .components()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|components| {
                matches!(components, [Component::Normal(left), Component::Normal(right)] if *left == "gradle" && *right == "dependency-locks")
            })
}

fn deduplicate_discovered(discovered: &mut DiscoveredJvmDependencies) {
    let mut coordinates = HashSet::default();
    discovered
        .coordinates
        .retain(|coordinate| coordinates.insert(coordinate.clone()));
    discovered.coordinates.sort_by(|left, right| {
        (&left.group_id, &left.artifact_id, &left.version).cmp(&(
            &right.group_id,
            &right.artifact_id,
            &right.version,
        ))
    });

    discovered.artifact_paths.sort_by(|left, right| {
        (
            &left.artifact_path,
            &left.source_artifact_path,
            left.coordinate.is_none(),
            &left.coordinate,
            left.origin,
        )
            .cmp(&(
                &right.artifact_path,
                &right.source_artifact_path,
                right.coordinate.is_none(),
                &right.coordinate,
                right.origin,
            ))
    });
    let mut artifacts = HashSet::default();
    discovered.artifact_paths.retain(|artifact| {
        artifacts.insert((
            artifact.artifact_path.clone(),
            artifact.source_artifact_path.clone(),
        ))
    });
}

fn deduplicate_dependencies(dependencies: &mut JvmExternalDependencies) {
    let mut discovered = DiscoveredJvmDependencies {
        artifact_paths: std::mem::take(&mut dependencies.artifact_paths),
        coordinates: std::mem::take(&mut dependencies.coordinates),
        declarations: HashMap::default(),
        sbt_scala_versions: Vec::new(),
        sbt_version_manifest: None,
        sbt_scala_unknown: false,
        partial_manifests: Vec::new(),
        unparsed_poms: Vec::new(),
    };
    deduplicate_discovered(&mut discovered);
    dependencies.artifact_paths = discovered.artifact_paths;
    dependencies.coordinates = discovered.coordinates;
}

// Preserve the engine paths while store consumers use the lower owner.
#[allow(unused_imports)]
pub use brokk_bifrost_analysis::analyzer::store::maven_xml::{
    MAX_BUILD_METADATA_BYTES, MAX_MAVEN_EXPANDED_VALUE_BYTES, MAX_MAVEN_PROPERTY_EXPANSION_WORK,
    MAX_MAVEN_XML_DEPTH, MAX_MAVEN_XML_NODES, MavenValueToken, XmlNode, expand_maven_value,
    maven_project_properties, maven_value_tokens, parse_xml,
};

#[cfg(test)]
mod tests {

    use crate::analyzer::jvm::dependency_discovery::*;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::project::TestProject;
    use std::fs;
    use std::sync::Mutex;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20912: JVM discovery must include unselected inventory and manifests below .mvn"
    )]
    fn omission_and_mvn_paths_cover_whole_build_inventory() {
        use brokk_bifrost_core::analyzer::project::{
            WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        for path in [
            "module/.mvn/pom.xml",
            "module/.mvn/gradle.lockfile",
            "module/.mvn/build.gradle",
            ".mvn/jvm.config",
            ".mvn/maven.config",
            "examples/.mvn/sample/.mvn/maven.config",
            "examples/.mvn/sample/.mvn/wrapper/maven-wrapper.properties",
        ] {
            assert!(is_jvm_dependency_input_path(Path::new(path)), "{path}");
        }
        for path in [
            "module/.mvn/unrelated.txt",
            "examples/.mvn/sample/maven.config",
            "module/.mvn/sub/maven.config",
            "foo.mvn/maven.config",
        ] {
            assert!(!is_jvm_dependency_input_path(Path::new(path)), "{path}");
        }
        let omission = WorkspaceFileOmission {
            path: PathBuf::new(),
            reason: WorkspaceFileOmissionReason::NotSelected,
            directory_entries: None,
            link_target: None,
            bounded: None,
        };
        assert!(omission_could_hide_manifest(&omission));
        assert_eq!(
            manifest_hiding_omissions(&BTreeSet::new(), std::slice::from_ref(&omission)),
            vec![&omission]
        );
    }

    #[test]
    fn sbt_version_is_not_inferred_when_listing_could_hide_a_manifest() {
        use brokk_bifrost_core::analyzer::project::{
            WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        struct WithOmission<'a> {
            inner: &'a dyn DiscoveryInputs,
            omission: Option<WorkspaceFileOmission>,
        }
        impl DiscoveryInputs for WithOmission<'_> {
            fn files(&self) -> std::io::Result<Arc<BTreeSet<ProjectFile>>> {
                self.inner.files()
            }
            fn files_with_omissions(&self) -> std::io::Result<SharedWorkspaceFileListing> {
                let listing = self.inner.files_with_omissions()?;
                Ok(SharedWorkspaceFileListing::from_parts(
                    Arc::clone(listing.files()),
                    Arc::new(self.omission.clone().into_iter().collect()),
                    Arc::clone(listing.aliases()),
                ))
            }
            fn bounded_source(&self, file: &ProjectFile, max_bytes: usize) -> Option<String> {
                self.inner.bounded_source(file, max_bytes)
            }
        }
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("build.sbt"), "scalaVersion := \"2.13.16\"").unwrap();
        fs::write(
            root.path().join("version.sbt"),
            "scalaVersion := \"2.13.16\"",
        )
        .unwrap();
        let project = TestProject::new(root.path(), Language::Scala);
        let config = Default::default();
        let scope = manifest_scope(&project, &config);
        let check = |path: Option<&str>, reason| {
            let omission = path.map(|path| WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: path.into(),
                reason,
                bounded: None,
            });
            discover_metadata(&WithOmission {
                inner: &scope,
                omission,
            })
        };
        let complete = check(None, WorkspaceFileOmissionReason::Symlink);
        assert_eq!(complete.sbt_scala_versions.len(), 2);
        assert!(!complete.sbt_scala_unknown);
        assert!(complete.partial_manifests.is_empty());
        let irrelevant = check(Some("src/A.scala"), WorkspaceFileOmissionReason::Symlink);
        assert!(!irrelevant.sbt_scala_unknown);
        assert!(irrelevant.partial_manifests.is_empty());
        for (path, reason) in [
            ("hidden.sbt", WorkspaceFileOmissionReason::Symlink),
            ("hidden", WorkspaceFileOmissionReason::SymlinkToDirectory),
        ] {
            let incomplete = check(Some(path), reason);
            assert_eq!(incomplete.sbt_scala_versions.len(), 2);
            assert!(incomplete.sbt_scala_unknown, "{path}");
            for expected in ["build.sbt", "version.sbt"] {
                assert!(
                    incomplete
                        .partial_manifests
                        .iter()
                        .any(|file| file.rel_path() == Path::new(expected)),
                    "{path}: {incomplete:?}"
                );
            }
        }
        fs::remove_file(root.path().join("build.sbt")).unwrap();
        fs::remove_file(root.path().join("version.sbt")).unwrap();
        let no_sbt = check(Some("hidden.sbt"), WorkspaceFileOmissionReason::Symlink);
        assert!(no_sbt.sbt_scala_versions.is_empty());
        assert!(!no_sbt.sbt_scala_unknown);
        assert!(no_sbt.partial_manifests.is_empty());
    }

    #[test]
    fn java_dependency_discovery_rejects_cyclic_or_unknown_maven_properties() {
        let mut properties = HashMap::default();
        properties.insert("a".to_string(), "${b}".to_string());
        properties.insert("b".to_string(), "${a}".to_string());
        assert_eq!(None, expand_maven_value("${a}", &properties));
        assert_eq!(None, expand_maven_value("${missing}", &properties));
        properties.insert("version".to_string(), "1.2.3".to_string());
        assert_eq!(
            Some("release-1.2.3".to_string()),
            expand_maven_value("release-${version}", &properties)
        );
        assert_eq!(
            Some("1.2.3-1.2.3".to_string()),
            expand_maven_value("${version}-${version}", &properties)
        );
    }

    #[test]
    fn java_dependency_discovery_bounds_maven_property_expansion() {
        let mut chain = HashMap::default();
        for index in 0..=MAX_MAVEN_PROPERTY_EXPANSION_WORK {
            chain.insert(format!("p{index}"), format!("${{p{}}}", index + 1));
        }
        chain.insert(
            format!("p{}", MAX_MAVEN_PROPERTY_EXPANSION_WORK + 1),
            "resolved".to_string(),
        );
        assert_eq!(None, expand_maven_value("${p0}", &chain));

        let mut branching = HashMap::default();
        for index in 0..20 {
            branching.insert(
                format!("p{index}"),
                format!("${{p{}}}${{p{}}}", index + 1, index + 1),
            );
        }
        branching.insert("p20".to_string(), "x".to_string());
        assert_eq!(None, expand_maven_value("${p0}", &branching));
    }

    #[test]
    fn java_dependency_discovery_bounds_maven_xml_shape() {
        let source = format!(
            "{}{}",
            "<node>".repeat(MAX_MAVEN_XML_DEPTH + 1),
            "</node>".repeat(MAX_MAVEN_XML_DEPTH + 1)
        );
        assert!(parse_xml(&source).is_none());
    }

    #[test]
    fn java_dependency_discovery_identifies_refresh_inputs() {
        let root = tempfile::tempdir().unwrap();
        for &name in JVM_DEPENDENCY_INPUT_NAMES {
            let file = ProjectFile::new(root.path(), name);
            assert!(is_jvm_dependency_input(&file), "{name}");
        }
        for name in [
            "build.sbt",
            "scala.sbt",
            "module/version.sbt",
            "pom.xml",
            "gradle.lockfile",
            "gradle/dependency-locks/runtime.lockfile",
        ] {
            let file = ProjectFile::new(root.path(), name);
            assert!(is_discovery_manifest(&file), "{name}");
            assert!(is_jvm_dependency_input(&file), "{name}");
        }
        for (path, expected) in [
            ("build.sbt", true),
            ("scala.sbt", true),
            ("module/version.sbt", true),
            ("project/plugins.sbt", false),
            ("module/project/plugins.sbt", false),
            ("pom.xml", true),
            ("module/build.gradle.kts", true),
            ("gradle/libs.versions.toml", true),
            ("buildSrc/src/main/java/Plugin.java", true),
            ("scripts/unrelated.kts", false),
            ("src/App.java", false),
            ("README.md", false),
        ] {
            let file = ProjectFile::new(root.path().to_path_buf(), PathBuf::from(path));
            assert_eq!(expected, is_jvm_dependency_input(&file), "{path}");
        }
    }

    #[test]
    fn java_dependency_discovery_parses_exact_maven_dependencies_only() {
        let pom = r#"
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <groupId>com.example</groupId>
              <artifactId>app</artifactId>
              <version>1.0</version>
              <properties>
                <dep.version>2.3.4</dep.version>
                <dep.group>org.example</dep.group>
              </properties>
              <dependencyManagement><dependencies><dependency>
                <groupId>ignored</groupId><artifactId>managed</artifactId><version>9</version>
              </dependency></dependencies></dependencyManagement>
              <dependencies>
                <dependency>
                  <groupId>${dep.group}</groupId><artifactId>library</artifactId>
                  <version>${dep.version}</version>
                </dependency>
                <dependency>
                  <groupId>org.example</groupId><artifactId>missing-version</artifactId>
                </dependency>
                <dependency>
                  <groupId>org.example</groupId><artifactId>classified</artifactId>
                  <version>1</version><classifier>tests</classifier>
                </dependency>
              </dependencies>
            </project>
        "#;
        let project = project(&[("pom.xml", pom), ("src/App.java", "class App {}")]);
        let discovered = discover_metadata(&manifest_scope(&project, &Default::default()));
        assert_eq!(
            vec![JvmMavenCoordinate::new("org.example", "library", "2.3.4")],
            discovered.coordinates
        );
    }

    /// A module's versions come from its workspace parent: a property the
    /// root pom defines and a version its `dependencyManagement` supplies. A
    /// module whose property no pom defines is still partial, and so is one
    /// whose own managed entry, which outranks the parent's, does not expand.
    /// Managed versions are keyed by type and classifier, and an imported
    /// BOM's entries use the BOM's own properties. Two imported BOMs that
    /// disagree about a version leave it unknown. A managed scope applies to
    /// a dependency that declares none. A managed version whose property a
    /// profile redefines is not exact, and a cyclic property is unresolved.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15484: discovery read only each pom's own properties, so every spring-batch module was a partial manifest"
    )]
    fn java_dependency_discovery_resolves_versions_through_the_workspace_parent() {
        let project = project(&[
            (
                "pom.xml",
                r#"<project>
                     <groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0</version>
                     <packaging>pom</packaging>
                     <modules><module>core</module><module>broken</module><module>shadowed</module><module>bom</module><module>bom2</module><module>contested</module><module>profiled</module><module>cyclic</module></modules>
                     <properties><spring.version>6.0.5</spring.version><lib.version>1.0</lib.version></properties>
                     <dependencyManagement><dependencies>
                       <dependency><groupId>com.example</groupId><artifactId>shared</artifactId><version>9</version><type>test-jar</type><classifier>tests</classifier></dependency>
                       <dependency><groupId>com.example</groupId><artifactId>shared</artifactId><version>${project.version}</version></dependency>
                       <dependency><groupId>org.junit</groupId><artifactId>junit</artifactId><version>4.13</version><scope>test</scope></dependency>
                     </dependencies></dependencyManagement>
                   </project>"#,
            ),
            (
                "core/pom.xml",
                r#"<project>
                     <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0</version></parent>
                     <artifactId>core</artifactId>
                     <dependencyManagement><dependencies><dependency>
                       <groupId>com.example</groupId><artifactId>bom</artifactId><version>1.0</version><type>pom</type><scope>import</scope>
                     </dependency></dependencies></dependencyManagement>
                     <dependencies>
                       <dependency><groupId>org.lib</groupId><artifactId>lib</artifactId></dependency>
                       <dependency><groupId>org.junit</groupId><artifactId>junit</artifactId></dependency>
                       <dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>${spring.version}</version></dependency>
                       <dependency><groupId>com.example</groupId><artifactId>shared</artifactId></dependency>
                     </dependencies>
                   </project>"#,
            ),
            (
                "broken/pom.xml",
                r#"<project>
                     <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0</version></parent>
                     <artifactId>broken</artifactId>
                     <dependencies>
                       <dependency><groupId>org.springframework</groupId><artifactId>spring-beans</artifactId><version>${spring.version}</version></dependency>
                       <dependency><groupId>org.example</groupId><artifactId>undefined</artifactId><version>${nowhere.version}</version></dependency>
                     </dependencies>
                   </project>"#,
            ),
            (
                "shadowed/pom.xml",
                r#"<project>
                     <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0</version></parent>
                     <artifactId>shadowed</artifactId>
                     <dependencyManagement><dependencies><dependency>
                       <groupId>com.example</groupId><artifactId>shared</artifactId><version>${nowhere.version}</version>
                     </dependency></dependencies></dependencyManagement>
                     <dependencies>
                       <dependency><groupId>com.example</groupId><artifactId>shared</artifactId></dependency>
                     </dependencies>
                   </project>"#,
            ),
            (
                "bom/pom.xml",
                r#"<project>
                     <groupId>com.example</groupId><artifactId>bom</artifactId><version>1.0</version>
                     <packaging>pom</packaging>
                     <properties><lib.version>2.0</lib.version></properties>
                     <dependencyManagement><dependencies><dependency>
                       <groupId>org.lib</groupId><artifactId>lib</artifactId><version>${lib.version}</version>
                     </dependency></dependencies></dependencyManagement>
                   </project>"#,
            ),
            (
                "bom2/pom.xml",
                r#"<project>
                     <groupId>com.example</groupId><artifactId>bom2</artifactId><version>1.0</version>
                     <packaging>pom</packaging>
                     <dependencyManagement><dependencies><dependency>
                       <groupId>org.lib</groupId><artifactId>lib</artifactId><version>3.0</version>
                     </dependency></dependencies></dependencyManagement>
                   </project>"#,
            ),
            (
                "contested/pom.xml",
                r#"<project>
                     <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0</version></parent>
                     <artifactId>contested</artifactId>
                     <dependencyManagement><dependencies>
                       <dependency><groupId>com.example</groupId><artifactId>bom</artifactId><version>1.0</version><type>pom</type><scope>import</scope></dependency>
                       <dependency><groupId>com.example</groupId><artifactId>bom2</artifactId><version>1.0</version><type>pom</type><scope>import</scope></dependency>
                     </dependencies></dependencyManagement>
                     <dependencies>
                       <dependency><groupId>org.lib</groupId><artifactId>lib</artifactId></dependency>
                     </dependencies>
                   </project>"#,
            ),
            (
                "profiled/pom.xml",
                r#"<project>
                     <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0</version></parent>
                     <artifactId>profiled</artifactId>
                     <dependencyManagement><dependencies><dependency>
                       <groupId>org.other</groupId><artifactId>other</artifactId><version>${lib.version}</version>
                     </dependency></dependencies></dependencyManagement>
                     <profiles><profile><id>next</id><activation><activeByDefault>true</activeByDefault></activation>
                       <properties><lib.version>5.0</lib.version></properties>
                     </profile></profiles>
                     <dependencies>
                       <dependency><groupId>org.other</groupId><artifactId>other</artifactId></dependency>
                     </dependencies>
                   </project>"#,
            ),
            (
                "cyclic/pom.xml",
                r#"<project>
                     <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0</version></parent>
                     <artifactId>cyclic</artifactId>
                     <properties><loop.version>${loop.version}</loop.version></properties>
                     <dependencyManagement><dependencies><dependency>
                       <groupId>org.other</groupId><artifactId>looped</artifactId><version>${loop.version}</version><scope>${loop.version}</scope>
                     </dependency></dependencies></dependencyManagement>
                     <profiles><profile><id>p</id><properties><unrelated>1</unrelated></properties></profile></profiles>
                     <dependencies>
                       <dependency><groupId>org.other</groupId><artifactId>looped</artifactId></dependency>
                     </dependencies>
                   </project>"#,
            ),
            ("core/src/main/java/App.java", "class App {}"),
        ]);
        let discovered = discover_metadata(&manifest_scope(&project, &Default::default()));
        assert_eq!(
            vec![
                JvmMavenCoordinate::new("com.example", "shared", "1.0"),
                JvmMavenCoordinate::new("org.junit", "junit", "4.13"),
                JvmMavenCoordinate::new("org.lib", "lib", "2.0"),
                JvmMavenCoordinate::new("org.springframework", "spring-beans", "6.0.5"),
                JvmMavenCoordinate::new("org.springframework", "spring-core", "6.0.5"),
            ],
            discovered.coordinates
        );
        assert_eq!(
            Some(&JvmDependencyDeclaration {
                scope: DependencyScope::Compile,
                declared_by: Some("core".to_owned()),
            }),
            discovered
                .declarations
                .get(&JvmMavenCoordinate::new("com.example", "shared", "1.0"))
        );
        assert_eq!(
            Some(DependencyScope::Test),
            discovered
                .declarations
                .get(&JvmMavenCoordinate::new("org.junit", "junit", "4.13"))
                .map(|declaration| declaration.scope)
        );
        assert_eq!(
            vec![
                Path::new("broken/pom.xml"),
                Path::new("contested/pom.xml"),
                Path::new("cyclic/pom.xml"),
                Path::new("profiled/pom.xml"),
                Path::new("shadowed/pom.xml"),
            ],
            discovered
                .partial_manifests
                .iter()
                .map(ProjectFile::rel_path)
                .collect::<Vec<_>>()
        );
        assert!(discovered.unparsed_poms.is_empty());
    }

    #[test]
    fn java_dependency_discovery_skips_system_scope_dependencies() {
        let project = project(&[(
            "pom.xml",
            "<project><dependencies><dependency><groupId>org.example</groupId><artifactId>local</artifactId><version>1</version><scope>system</scope><systemPath>/outside/workspace.jar</systemPath></dependency></dependencies></project>",
        )]);
        let discovered = discover_metadata(&manifest_scope(&project, &Default::default()));
        assert!(discovered.coordinates.is_empty());
        assert!(discovered.artifact_paths.is_empty());
    }

    #[test]
    fn java_dependency_discovery_parses_modern_and_legacy_gradle_locks() {
        let project = project(&[
            (
                "gradle.lockfile",
                "# generated\norg.example:alpha:1.0=compileClasspath\nempty=testRuntimeClasspath\n",
            ),
            (
                "gradle/dependency-locks/runtime.lockfile",
                "org.example:beta:2.0=runtimeClasspath\nmalformed\n",
            ),
            ("src/App.java", "class App {}"),
        ]);
        let discovered = discover_metadata(&manifest_scope(&project, &Default::default()));
        assert_eq!(
            vec![
                JvmMavenCoordinate::new("org.example", "alpha", "1.0"),
                JvmMavenCoordinate::new("org.example", "beta", "2.0"),
            ],
            discovered.coordinates
        );
        // The malformed record's dependency is missing, so its lockfile is
        // partial; comments and `empty=` lines are not records.
        assert_eq!(
            vec![Path::new("gradle/dependency-locks/runtime.lockfile")],
            discovered
                .partial_manifests
                .iter()
                .map(ProjectFile::rel_path)
                .collect::<Vec<_>>()
        );
    }

    /// A pom declares the scope and the target that wants each dependency, and
    /// both reach the discovery record. A Gradle lockfile declares
    /// configurations and no project, so it answers a scope and no declaring
    /// target.
    #[test]
    fn java_dependency_discovery_records_declared_scope_and_declaring_target() {
        let project = project(&[
            (
                "domain/pom.xml",
                r#"<project>
                     <groupId>com.example</groupId><artifactId>domain</artifactId><version>1.0</version>
                     <dependencies>
                       <dependency><groupId>org.example</groupId><artifactId>library</artifactId><version>1</version></dependency>
                       <dependency><groupId>org.example</groupId><artifactId>harness</artifactId><version>1</version><scope>test</scope></dependency>
                     </dependencies>
                   </project>"#,
            ),
            (
                "gradle.lockfile",
                "org.example:locked:2.0=compileClasspath,testRuntimeClasspath\norg.example:tested:2.0=testCompileClasspath\norg.example:opaque:2.0=bifrostCustom\n",
            ),
            ("src/App.java", "class App {}"),
        ]);
        let discovered = discover_metadata(&manifest_scope(&project, &Default::default()));

        let declaration = |group: &str, name: &str, version: &str| {
            discovered
                .declarations
                .get(&JvmMavenCoordinate::new(group, name, version))
                .cloned()
                .unwrap_or_else(|| panic!("{group}:{name} must carry a declaration"))
        };
        assert_eq!(
            declaration("org.example", "library", "1"),
            JvmDependencyDeclaration {
                scope: DependencyScope::Compile,
                declared_by: Some("domain".to_owned()),
            }
        );
        assert_eq!(
            declaration("org.example", "harness", "1"),
            JvmDependencyDeclaration {
                scope: DependencyScope::Test,
                declared_by: Some("domain".to_owned()),
            }
        );
        // Locked for both a compile and a test configuration: the build
        // resolves it on the compile classpath, and no lockfile names a
        // declaring project.
        assert_eq!(
            declaration("org.example", "locked", "2.0"),
            JvmDependencyDeclaration {
                scope: DependencyScope::Compile,
                declared_by: None,
            }
        );
        assert_eq!(
            declaration("org.example", "tested", "2.0").scope,
            DependencyScope::Test
        );
        // A configuration name carrying neither role is not forced into one.
        assert_eq!(
            declaration("org.example", "opaque", "2.0").scope,
            DependencyScope::Unknown
        );
    }

    #[test]
    fn java_dependency_discovery_parses_maven_tool_records_cross_platform() {
        let report = br#"
            org.example:direct:jar:1.0:compile:/tmp/direct.jar
            org.example:transitive:jar:tests:2.0:runtime:C:\cache\transitive-tests.jar
            org.example:not-a-jar:pom:1.0:compile:/tmp/not-a-jar.pom
            malformed
            org.example:direct:jar:1.0:compile:/tmp/direct.jar
        "#;
        let records = parse_maven_dependency_list(report);
        assert_eq!(3, records.len());
        assert_eq!(
            JvmMavenCoordinate::new("org.example", "direct", "1.0"),
            records[0].coordinate
        );
        assert_eq!(PathBuf::from("/tmp/direct.jar"), records[0].artifact_path);
        assert_eq!(
            JvmMavenCoordinate::new("org.example", "transitive", "2.0"),
            records[1].coordinate
        );
        assert_eq!(
            PathBuf::from(r"C:\cache\transitive-tests.jar"),
            records[1].artifact_path
        );
    }

    #[test]
    fn java_dependency_discovery_parses_gradle_tool_records_cross_platform() {
        let report = br#"
{"group":"org.example","name":"direct","version":"1.0","file":"/tmp/direct.jar"}
{"group":"org.example","name":"classified","version":"2.0","file":"C:\\cache\\classified-tests.jar"}
malformed
{"group":"org.example","name":"direct","version":"1.0","file":"/tmp/direct.jar"}
        "#;
        let records = parse_gradle_dependency_jsonl(report);
        assert_eq!(3, records.len());
        assert_eq!(
            JvmMavenCoordinate::new("org.example", "classified", "2.0"),
            records[1].coordinate
        );
        assert_eq!(
            PathBuf::from(r"C:\cache\classified-tests.jar"),
            records[1].artifact_path
        );
    }

    #[test]
    fn java_dependency_discovery_fake_executor_merges_partial_build_results() {
        let project = project(&[
            (
                "pom.xml",
                "<project><modules><module>child</module></modules></project>",
            ),
            ("child/pom.xml", "<project/>"),
            ("other/pom.xml", "<project/>"),
            ("settings.gradle.kts", "rootProject.name = \"root\""),
            ("module/build.gradle.kts", "plugins { java }"),
            ("standalone/build.gradle", "plugins { id 'java' }"),
            ("src/App.java", "class App {}"),
        ]);
        let maven_jar = project.root().join("maven.jar");
        let gradle_jar = project.root().join("gradle-tests.jar");
        fs::write(&maven_jar, []).unwrap();
        fs::write(&gradle_jar, []).unwrap();
        let root = stable_path(project.root());
        let other_root = stable_path(project.root().join("other"));
        let standalone_root = stable_path(project.root().join("standalone"));
        let executor = FakeExecutor::new(
            PathBuf::from("trusted-mvn"),
            PathBuf::from("trusted-gradle"),
            [(
                root.clone(),
                Ok(format!(
                    "org.example:maven:jar:1.0:compile:{}\norg.example:maven:jar:1.0:runtime:{}\norg.example:absent:jar:9.0:test:{}\n",
                    maven_jar.display(),
                    maven_jar.display(),
                    project.root().join("absent.jar").display()
                )
                .into_bytes()),
            ), (other_root, Err("missing tool".to_string()))],
            [
                (
                    root,
                    Ok(format!(
                        "{{\"group\":\"org.example\",\"name\":\"gradle\",\"version\":\"2.0\",\"file\":{}}}\n",
                        serde_json::to_string(&gradle_jar.display().to_string()).unwrap()
                    )
                    .into_bytes()),
                ),
                (standalone_root, Err("timed out".to_string())),
            ],
        );
        let config = JvmDependencyDiscoveryConfig {
            maven_executable: Some(PathBuf::from("trusted-mvn")),
            gradle_executable: Some(PathBuf::from("trusted-gradle")),
            ..JvmDependencyDiscoveryConfig::default()
        };

        let (discovered, reads) =
            brokk_bifrost_analysis::analyzer::dependency_support::capture_external_discovery_reads(
                || {
                    let discovered = discover_build_tools_with_executor(
                        &manifest_scope(&project, &Default::default()),
                        &config,
                        project.root(),
                        &executor,
                    );
                    // A build tool's output is not replayable: later
                    // completion cannot override the refusal.
                    brokk_bifrost_analysis::analyzer::dependency_support::declare_external_discovery_reads_complete();
                    discovered
                },
            );
        assert!(!reads.complete);
        assert!(
            brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryEvidence::from_outcome(
                &brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome::complete(Vec::new())
            )
            .with_external_reads(reads.keys, reads.complete)
            .carry_eligible_external_reads()
            .is_none()
        );
        assert_eq!(
            vec![
                JvmMavenCoordinate::new("org.example", "gradle", "2.0"),
                JvmMavenCoordinate::new("org.example", "maven", "1.0"),
            ],
            discovered.coordinates
        );
        assert_eq!(2, discovered.artifact_paths.len());
        assert_eq!(3, executor.calls.lock().unwrap().len());
    }

    struct FakeExecutor {
        expected_maven: PathBuf,
        expected_gradle: PathBuf,
        maven: HashMap<PathBuf, Result<Vec<u8>, String>>,
        gradle: HashMap<PathBuf, Result<Vec<u8>, String>>,
        calls: Mutex<Vec<(String, PathBuf)>>,
    }

    impl FakeExecutor {
        fn new(
            expected_maven: PathBuf,
            expected_gradle: PathBuf,
            maven: impl IntoIterator<Item = (PathBuf, Result<Vec<u8>, String>)>,
            gradle: impl IntoIterator<Item = (PathBuf, Result<Vec<u8>, String>)>,
        ) -> Self {
            Self {
                expected_maven,
                expected_gradle,
                maven: maven.into_iter().collect(),
                gradle: gradle.into_iter().collect(),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn report(
            &self,
            tool: &str,
            unexpected_root: &str,
            root: &Path,
            executable: &Path,
            expected_executable: &Path,
            reports: &HashMap<PathBuf, Result<Vec<u8>, String>>,
        ) -> Result<Vec<u8>, String> {
            assert_eq!(expected_executable, executable);
            self.calls
                .lock()
                .unwrap()
                .push((tool.to_owned(), root.to_path_buf()));
            reports
                .get(root)
                .cloned()
                .unwrap_or_else(|| Err(unexpected_root.to_owned()))
        }
    }

    impl DependencyCommandExecutor for FakeExecutor {
        fn maven_report(
            &self,
            root: &Path,
            executable: &Path,
            _config: &JvmDependencyDiscoveryConfig,
        ) -> Result<Vec<u8>, String> {
            self.report(
                "maven",
                "unexpected Maven root",
                root,
                executable,
                &self.expected_maven,
                &self.maven,
            )
        }

        fn gradle_report(
            &self,
            root: &Path,
            executable: &Path,
            _config: &JvmDependencyDiscoveryConfig,
        ) -> Result<Vec<u8>, String> {
            self.report(
                "gradle",
                "unexpected Gradle root",
                root,
                executable,
                &self.expected_gradle,
                &self.gradle,
            )
        }
    }

    fn project(files: &[(&str, &str)]) -> TestProject {
        let root = tempfile::tempdir().unwrap().keep();
        for (path, source) in files {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, source).unwrap();
        }
        TestProject::new(root, Language::Java)
    }
}
