//! Retained workspace configuration capture.
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_store_api::Oid;
pub use brokk_bifrost_store_api::workspace_inputs::metadata_ancestor_directories;

/// Canonical JVM package family languages shared with store nominal package rules.
#[doc(hidden)]
pub const JVM_PACKAGE_LANGUAGES: &[Language] = &[Language::Java, Language::Kotlin, Language::Scala];
/// Exact input bytes retained independently of source extraction or Cargo parsing.
#[derive(Clone)]
#[doc(hidden)]
pub struct WorkspaceConfigurationInput {
    #[doc(hidden)]
    pub relative_path: String,
    content_oid: Oid,
    #[doc(hidden)]
    pub source_bytes: Box<[u8]>,
    #[doc(hidden)]
    pub file_present: bool,
    // Request-only capture metadata; retain() persists local bytes separately.
    // The acquired input set stores typed facts/hashes, never external TOML.
    rust_cargo_external_reads: std::sync::Arc<
        [brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalDiscoveryRead],
    >,
    rust_cargo_acquisition: Option<
        std::sync::Arc<brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
    >,
}

impl WorkspaceConfigurationInput {
    /// Whether a recorder may name this source or native metadata path in a
    /// File read for `language`. Metadata ownership does not make it source
    /// code, so source admission keeps its narrower language classification.
    #[doc(hidden)]
    pub fn may_record_file_read(
        language: brokk_bifrost_core::analyzer::Language,
        file: &brokk_bifrost_core::analyzer::ProjectFile,
    ) -> bool {
        brokk_bifrost_core::analyzer::common::workspace_language_for_file(file) == language
            || Self::is_native_input(language, file.rel_path())
    }

    /// Workspace-contained inputs shared by capture and selected-context guards.
    #[doc(hidden)]
    pub fn is_native_input(
        language: brokk_bifrost_core::analyzer::Language,
        path: &std::path::Path,
    ) -> bool {
        crate::language_support::store_language_support_for_hook(
            language,
            "is_configuration_input_path",
        )
        .is_some_and(|support| support.is_configuration_input_path(path))
    }

    #[doc(hidden)]
    pub fn include_native_metadata_paths(
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        files: &std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
        language: brokk_bifrost_core::analyzer::Language,
        inputs: &mut std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
    ) -> std::io::Result<()> {
        use brokk_bifrost_core::analyzer::{Language, ProjectFile};
        let root = project.root();
        // Explicit source subsets attach build inventory independently. Admit
        // only native configuration from that authority, never sibling source.
        if let brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::Full {
            project: build_project,
            inventory,
        } = project.build_authority()
        {
            let discovered;
            let build_files = match inventory {
                Some(files) => files,
                None => {
                    discovered = build_project.authoritative_files()?;
                    &discovered
                }
            };
            for file in build_files
                .iter()
                .filter(|file| Self::is_native_input(language, file.rel_path()))
            {
                admit_optional_metadata_rel(project, file.rel_path(), inputs)?;
            }
        }
        // Metadata can be readable by path even when ignore rules omit it
        // from enumeration. Membership still belongs to the selected Project.
        if let Some(support) = crate::language_support::store_language_support_for_hook(
            language,
            "include_native_metadata_paths",
        ) {
            support.include_native_metadata_paths(project, files, inputs)?;
        }
        if JVM_PACKAGE_LANGUAGES.contains(&language) {
            // The toolchain selector is read explicitly even when .bifrost is
            // excluded from the project's ordinary source listing.
            let toolchains = ProjectFile::new(
                root,
                std::path::PathBuf::from(".bifrost/jvm-toolchains.json"),
            );
            admit_optional_metadata_rel(project, toolchains.rel_path(), inputs)?;
        }
        if language == Language::Rust {
            let source_directories = metadata_ancestor_directories(files.iter().filter(|file| {
                file.rel_path()
                    .extension()
                    .is_some_and(|extension| extension == "rs")
            }));
            for directory in source_directories {
                let manifest = ProjectFile::new(root, directory.join("Cargo.toml"));
                admit_optional_metadata_rel(project, manifest.rel_path(), inputs)?;
            }
            let crate_directories = inputs
                .iter()
                .filter(|file| {
                    file.rel_path()
                        .file_name()
                        .is_some_and(|name| name == "Cargo.toml")
                })
                .map(|file| {
                    file.rel_path()
                        .parent()
                        .expect("manifest parent")
                        .to_path_buf()
                })
                .collect::<Vec<_>>();
            for directory in crate_directories {
                for kind in brokk_bifrost_core::analyzer::project::RUST_TARGET_LAYOUT_DIRECTORIES {
                    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
                    let target_directory = directory.join(kind);
                    let layout_project = metadata_project(project, &target_directory);
                    match layout_project.observe_directory(&target_directory) {
                        WorkspacePathKind::Absent
                        | WorkspacePathKind::File
                        | WorkspacePathKind::Other => continue,
                        WorkspacePathKind::Directory => {}
                        WorkspacePathKind::Refused => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                brokk_bifrost_core::contained_read::ContainedReadRefusal {
                                    rel_path: target_directory,
                                    cause: brokk_bifrost_core::contained_read::ContainedReadRefusalCause::Containment,
                                },
                            ));
                        }
                        WorkspacePathKind::Indeterminate => {
                            return Err(std::io::Error::other(
                                "indeterminate Rust target directory",
                            ));
                        }
                    }
                    for entry in layout_project.directory_entries(&target_directory)? {
                        match layout_project.observe_directory(entry.rel_path()) {
                            WorkspacePathKind::Absent
                            | WorkspacePathKind::File
                            | WorkspacePathKind::Other => continue,
                            WorkspacePathKind::Directory => {}
                            _ => {
                                return Err(std::io::Error::other("unavailable Rust target entry"));
                            }
                        }
                        let main = entry.rel_path().join("main.rs");
                        let provider = metadata_project(project, &main);
                        if provider.observe_rel_path(&main).kind == WorkspacePathKind::Directory {
                            continue;
                        }
                        admit_optional_metadata_rel(project, &main, inputs)?;
                    }
                }
            }
            let directories = metadata_ancestor_directories(inputs.iter().filter(|file| {
                file.rel_path()
                    .file_name()
                    .is_some_and(|name| name == "Cargo.toml")
            }));
            for directory in directories {
                for name in ["Cargo.lock", ".cargo/config.toml", ".cargo/config"] {
                    let file = ProjectFile::new(root, directory.join(name));
                    admit_optional_metadata_rel(project, file.rel_path(), inputs)?;
                }
            }
        }
        if matches!(language, Language::JavaScript | Language::TypeScript) {
            let directories = metadata_ancestor_directories(inputs.iter().filter(|file| {
                file.rel_path()
                    .file_name()
                    .is_some_and(|name| name == "package.json")
            }));
            for directory in directories {
                for name in [
                    "package.json",
                    "package-lock.json",
                    "npm-shrinkwrap.json",
                    "pnpm-lock.yaml",
                    "yarn.lock",
                ] {
                    let file = ProjectFile::new(root, directory.join(name));
                    admit_optional_metadata_rel(project, file.rel_path(), inputs)?;
                }
            }
        }
        if language == Language::CSharp {
            // MSBuild imports the nearest Directory.Build.props/.targets and
            // Directory.Packages.props above a project whether or not ignore
            // rules list them, and each can change the project's items. Probe
            // them by path so membership records their bytes, or absence.
            let directories = metadata_ancestor_directories(inputs.iter().filter(|file| {
                file.rel_path()
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("csproj"))
            }));
            for directory in directories {
                for name in [
                    "Directory.Build.props",
                    "Directory.Build.targets",
                    "Directory.Packages.props",
                ] {
                    let file = ProjectFile::new(root, directory.join(name));
                    admit_optional_metadata_rel(project, file.rel_path(), inputs)?;
                }
            }
        }
        if language == Language::Go {
            // Go reads metadata beside its module/workspace manifests even
            // when ignore rules omit checksums or vendor metadata from listing.
            for path in brokk_bifrost_store_api::workspace_inputs::go_metadata_paths(
                inputs.iter().map(ProjectFile::rel_path),
            ) {
                admit_optional_metadata_rel(project, &path, inputs)?;
            }
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn new(relative_path: String, source_bytes: Box<[u8]>) -> Self {
        assert!(!relative_path.is_empty());
        assert!(
            std::path::Path::new(&relative_path)
                .components()
                .all(|component| { matches!(component, std::path::Component::Normal(_)) }),
            "configuration path must be workspace relative"
        );
        Self {
            content_oid: Oid::hash_object(brokk_bifrost_store_api::ObjectType::Blob, &source_bytes)
                .expect("hashing configuration input"),
            relative_path,
            source_bytes,
            file_present: true,
            rust_cargo_acquisition: None,
            rust_cargo_external_reads: Default::default(),
        }
    }

    #[doc(hidden)]
    pub fn absent(relative_path: String) -> Self {
        let mut input = Self::new(relative_path, Box::new([]));
        input.file_present = false;
        input
    }

    /// Attach one explicitly acquired input view to this capture. The chosen
    /// anchor is an existing local configuration input, not a synthetic file.
    #[doc(hidden)]
    pub fn attach_rust_cargo_acquisition(
        inputs: &mut [Self],
        view: brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView,
    ) {
        for input in inputs.iter_mut() {
            input.rust_cargo_acquisition = None;
        }
        if let Some(input) = inputs.first_mut() {
            input.rust_cargo_acquisition = Some(std::sync::Arc::new(view));
        }
    }

    /// Existing read keys are ephemeral admission receipts. They are never
    /// written by retain() or included in the persisted acquired input record.
    #[doc(hidden)]
    pub fn attach_rust_cargo_external_reads(
        inputs: &mut [Self],
        reads: Vec<brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalDiscoveryRead>,
    ) {
        for input in inputs.iter_mut() {
            input.rust_cargo_external_reads = Default::default();
        }
        if let Some(input) = inputs.first_mut() {
            input.rust_cargo_external_reads = reads.into();
        }
    }
    #[doc(hidden)]
    pub fn rust_cargo_external_reads(
        inputs: &[Self],
    ) -> std::sync::Arc<
        [brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalDiscoveryRead],
    > {
        inputs
            .iter()
            .find(|input| !input.rust_cargo_external_reads.is_empty())
            .map_or_else(Default::default, |input| {
                std::sync::Arc::clone(&input.rust_cargo_external_reads)
            })
    }

    #[doc(hidden)]
    pub fn rust_cargo_acquisition(
        inputs: &[Self],
    ) -> Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView> {
        let mut views = inputs
            .iter()
            .filter_map(|input| input.rust_cargo_acquisition.as_deref());
        let view = views.next()?;
        views.next().is_none().then_some(view)
    }

    #[doc(hidden)]
    pub fn relative_path(&self) -> &str {
        &self.relative_path
    }
    #[doc(hidden)]
    pub fn content_oid(&self) -> Oid {
        self.content_oid
    }
    #[doc(hidden)]
    pub fn source_bytes(&self) -> &[u8] {
        &self.source_bytes
    }
}

use crate::store_rust_go_types::WorkspaceConfigurationInputView;
impl WorkspaceConfigurationInputView for WorkspaceConfigurationInput {
    fn relative_path(&self) -> &str {
        WorkspaceConfigurationInput::relative_path(self)
    }
    fn source_bytes(&self) -> &[u8] {
        WorkspaceConfigurationInput::source_bytes(self)
    }
    fn file_present(&self) -> bool {
        self.file_present
    }
    fn rust_cargo_external_reads(
        &self,
    ) -> std::sync::Arc<
        [brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalDiscoveryRead],
    > {
        WorkspaceConfigurationInput::rust_cargo_external_reads(std::slice::from_ref(self))
    }
    fn rust_cargo_acquisition(
        &self,
    ) -> Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView> {
        WorkspaceConfigurationInput::rust_cargo_acquisition(std::slice::from_ref(self))
    }
}

/// Admit an optional metadata file through the selected project view.
/// Only a typed absence may be omitted from the configuration inventory.
pub fn admit_optional_metadata_rel(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    rel_path: &std::path::Path,
    inputs: &mut std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
) -> std::io::Result<()> {
    if let Some(file) = lookup_optional_metadata_rel(project, rel_path)? {
        inputs.insert(file);
    }
    Ok(())
}

pub use brokk_bifrost_core::analyzer::project::metadata_project;

/// Return an admitted file or proven absence from one selected-view lookup.
pub fn lookup_optional_metadata_rel(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    rel_path: &std::path::Path,
) -> std::io::Result<Option<brokk_bifrost_core::analyzer::ProjectFile>> {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    use brokk_bifrost_core::contained_read::{ContainedReadRefusal, NonRegularFile};
    let project = metadata_project(project, rel_path);
    let (file, kind) = project.lookup_literal(rel_path);
    match (file, kind) {
        (Some(file), WorkspacePathKind::File) => Ok(Some(file)),
        (None, WorkspacePathKind::Absent) => Ok(None),
        (_, WorkspacePathKind::Refused) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            ContainedReadRefusal {
                rel_path: rel_path.to_path_buf(),
                cause: brokk_bifrost_core::contained_read::ContainedReadRefusalCause::Containment,
            },
        )),
        (_, WorkspacePathKind::Other | WorkspacePathKind::Directory) => {
            Err(NonRegularFile::error())
        }
        _ => Err(std::io::Error::other(format!(
            "unavailable metadata path: {}",
            rel_path.display()
        ))),
    }
}
