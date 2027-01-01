//! Retained workspace configuration capture.
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_store_api::Oid;
pub use brokk_bifrost_store_api::workspace_inputs::metadata_ancestor_directories;

/// Canonical JVM package family languages shared with store nominal package rules.
#[doc(hidden)]
pub const JVM_PACKAGE_LANGUAGES: &[Language] = &[Language::Java, Language::Kotlin, Language::Scala];

/// The result of one configuration read. Keep the original error for
/// strict consumers and the classified cause for unavailable evidence.
#[doc(hidden)]
pub enum ConfigurationInputRead<T> {
    Present(T),
    Absent,
    Oversized(usize),
    Failed(UnavailableConfigurationCause, std::io::Error),
}

impl<T> ConfigurationInputRead<T> {
    /// Capture needs the bytes, while a currentness check needs only the OID.
    /// The caller supplies the authority and reads once under the same limit.
    #[doc(hidden)]
    pub fn classify(
        support: Option<&dyn crate::language_support::StoreLanguageSupport>,
        file: &brokk_bifrost_core::analyzer::ProjectFile,
        read: impl FnOnce(Option<usize>) -> std::io::Result<Option<T>>,
    ) -> Self {
        let path = file.rel_path();
        let max = support.and_then(|s| s.configuration_input_max_bytes(path));
        match read(max) {
            Ok(Some(value)) => Self::Present(value),
            Ok(None) => Self::Oversized(max.expect("only a bounded read can refuse oversize")),
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && support.is_some_and(|s| s.retains_absent_configuration_input(path)) =>
            {
                Self::Absent
            }
            Err(error) => Self::Failed(UnavailableConfigurationCause::from_io_error(&error), error),
        }
    }
}

/// Read a selected configuration snapshot under the capture bound.
/// Keep the length check even for a provider that returns an oversized body.
#[doc(hidden)]
pub fn read_configuration_snapshot(
    provider: &dyn brokk_bifrost_core::analyzer::project::Project,
    file: &brokk_bifrost_core::analyzer::ProjectFile,
    max: Option<usize>,
) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>> {
    match max {
        Some(limit) => Ok(provider
            .read_file_snapshot_limited(file, limit)?
            .filter(|snapshot| snapshot.bytes().len() <= limit)),
        None => provider.read_file_snapshot(file).map(Some),
    }
}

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
        Self::include_native_metadata_paths_impl(project, files, language, inputs, None)
    }

    /// As [`Self::include_native_metadata_paths`], for a language that
    /// captures unavailable configuration inputs: a path the selected view
    /// refuses, holds as a non-regular entry or cannot determine is recorded
    /// in `unavailable` instead of failing discovery.
    #[doc(hidden)]
    pub fn include_native_metadata_paths_capturing_unavailable(
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        files: &std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
        language: brokk_bifrost_core::analyzer::Language,
        inputs: &mut std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
        unavailable: &mut std::collections::BTreeMap<
            brokk_bifrost_core::analyzer::ProjectFile,
            UnavailableConfigurationCause,
        >,
    ) -> std::io::Result<()> {
        Self::include_native_metadata_paths_impl(
            project,
            files,
            language,
            inputs,
            Some(unavailable),
        )?;
        for file in unavailable.keys() {
            inputs.remove(file);
        }
        Ok(())
    }

    fn include_native_metadata_paths_impl(
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        files: &std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
        language: brokk_bifrost_core::analyzer::Language,
        inputs: &mut std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
        mut unavailable: Option<
            &mut std::collections::BTreeMap<
                brokk_bifrost_core::analyzer::ProjectFile,
                UnavailableConfigurationCause,
            >,
        >,
    ) -> std::io::Result<()> {
        use brokk_bifrost_core::analyzer::{Language, ProjectFile};
        let root = project.root();
        // Explicit source subsets attach build inventory independently. Admit
        // only native configuration from that authority, never sibling source.
        let mut already_classified =
            if let brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::Full {
                project: build_project,
                inventory,
            } = project.build_authority()
            {
                let mut already_classified = std::collections::BTreeSet::new();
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
                    match unavailable.as_deref_mut() {
                        Some(unavailable) => {
                            if language == Language::Rust {
                                already_classified.insert(file.rel_path().to_path_buf());
                                if unavailable.contains_key(file) {
                                    inputs.remove(file);
                                    continue;
                                }
                            }
                            match classify_optional_metadata_rel(project, file.rel_path()) {
                                OptionalMetadata::Present(file) => {
                                    inputs.insert(file);
                                }
                                OptionalMetadata::Absent => {
                                    if language == Language::Rust {
                                        inputs.remove(file);
                                    }
                                }
                                OptionalMetadata::Unavailable(cause) => {
                                    if language == Language::Rust {
                                        inputs.remove(file);
                                    }
                                    unavailable.insert(file.clone(), cause);
                                }
                            }
                        }
                        None => admit_optional_metadata_rel(project, file.rel_path(), inputs)?,
                    }
                }
                already_classified
            } else {
                std::collections::BTreeSet::new()
            };
        // Metadata can be readable by path even when ignore rules omit it
        // from enumeration. Membership still belongs to the selected Project.
        if let Some(support) = crate::language_support::store_language_support_for_hook(
            language,
            "include_native_metadata_paths",
        ) {
            match unavailable.as_deref_mut() {
                Some(_) if language == Language::Rust => {}
                Some(unavailable) => support.include_native_metadata_paths_capturing_unavailable(
                    project,
                    files,
                    inputs,
                    unavailable,
                )?,
                None => support.include_native_metadata_paths(project, files, inputs)?,
            }
        }
        if JVM_PACKAGE_LANGUAGES.contains(&language) {
            // The toolchain selector is read explicitly even when .bifrost is
            // excluded from the project's ordinary source listing.
            let toolchains = ProjectFile::new(
                root,
                std::path::PathBuf::from(".bifrost/jvm-toolchains.json"),
            );
            match unavailable.as_deref_mut() {
                Some(unavailable) => match unavailable.entry(toolchains.clone()) {
                    std::collections::btree_map::Entry::Occupied(_) => {
                        inputs.remove(&toolchains);
                    }
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        match classify_optional_metadata_rel(project, toolchains.rel_path()) {
                            OptionalMetadata::Present(file) => {
                                inputs.insert(file);
                            }
                            OptionalMetadata::Absent => {}
                            OptionalMetadata::Unavailable(cause) => {
                                inputs.remove(&toolchains);
                                entry.insert(cause);
                            }
                        }
                    }
                },
                None => admit_optional_metadata_rel(project, toolchains.rel_path(), inputs)?,
            }
        }
        if language == Language::Rust {
            match unavailable {
                Some(unavailable) => include_rust_metadata_paths_with_seen(
                    project,
                    files,
                    inputs,
                    unavailable,
                    &mut already_classified,
                )?,
                None => include_rust_metadata_paths_strict(project, files, inputs)?,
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

fn include_rust_metadata_paths_strict(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    files: &std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
    inputs: &mut std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
) -> std::io::Result<()> {
    use brokk_bifrost_core::analyzer::ProjectFile;
    use brokk_bifrost_core::contained_read::ContainedReadRefusalCause;
    let root = project.root();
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
            use brokk_bifrost_core::analyzer::project::DirectoryEntryKind;
            use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
            let target_directory = directory.join(kind);
            let layout_project = metadata_project(project, &target_directory);
            match layout_project.observe_directory(&target_directory) {
                WorkspacePathKind::Absent | WorkspacePathKind::File | WorkspacePathKind::Other => {
                    continue;
                }
                WorkspacePathKind::Directory => {}
                WorkspacePathKind::Refused => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        brokk_bifrost_core::contained_read::ContainedReadRefusal {
                            rel_path: target_directory,
                            cause: ContainedReadRefusalCause::Containment,
                        },
                    ));
                }
                WorkspacePathKind::Indeterminate => {
                    return Err(std::io::Error::other("indeterminate Rust target directory"));
                }
            }
            for (entry, kind) in layout_project.directory_entries(&target_directory)? {
                match kind {
                    DirectoryEntryKind::File | DirectoryEntryKind::Other => continue,
                    DirectoryEntryKind::Directory => {}
                    // A link is never followed to its `main.rs`, but one that
                    // escapes or cannot be classified is not a certain absence.
                    DirectoryEntryKind::Symlink => {
                        match layout_project.observe_directory(entry.rel_path()) {
                            WorkspacePathKind::Refused | WorkspacePathKind::Indeterminate => {
                                return Err(std::io::Error::other("unavailable Rust target entry"));
                            }
                            WorkspacePathKind::Absent
                            | WorkspacePathKind::File
                            | WorkspacePathKind::Directory
                            | WorkspacePathKind::Other => continue,
                        }
                    }
                    DirectoryEntryKind::Gitlink | DirectoryEntryKind::Unknown => {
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
    Ok(())
}

/// Discover Rust metadata without losing unavailable selected paths.
#[doc(hidden)]
pub fn include_rust_metadata_paths_capturing_unavailable(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    files: &std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
    inputs: &mut std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
    unavailable: &mut std::collections::BTreeMap<
        brokk_bifrost_core::analyzer::ProjectFile,
        UnavailableConfigurationCause,
    >,
) -> std::io::Result<()> {
    include_rust_metadata_paths_with_seen(
        project,
        files,
        inputs,
        unavailable,
        &mut std::collections::BTreeSet::new(),
    )
}

fn include_rust_metadata_paths_with_seen(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    files: &std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
    inputs: &mut std::collections::BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>,
    unavailable: &mut std::collections::BTreeMap<
        brokk_bifrost_core::analyzer::ProjectFile,
        UnavailableConfigurationCause,
    >,
    seen: &mut std::collections::BTreeSet<std::path::PathBuf>,
) -> std::io::Result<()> {
    use brokk_bifrost_core::analyzer::ProjectFile;
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;

    fn probe(
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        path: &std::path::Path,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
        unavailable: &mut std::collections::BTreeMap<ProjectFile, UnavailableConfigurationCause>,
        seen: &mut std::collections::BTreeSet<std::path::PathBuf>,
        skip_directory: bool,
    ) -> std::io::Result<()> {
        let file = ProjectFile::new(project.root(), path);
        if unavailable.contains_key(&file) {
            inputs.remove(&file);
            return Ok(());
        }
        if !seen.insert(path.to_path_buf()) {
            return Ok(());
        }
        let provider = metadata_project(project, path);
        let cause = match provider.selected_unavailable_configuration_cause(path) {
            Ok(cause) => cause,
            Err(error) if is_non_exact_workspace_path_error(&error) => {
                Some(UnavailableConfigurationCause::Refused)
            }
            Err(error) => return Err(error),
        };
        if let Some(cause) = cause {
            inputs.remove(&file);
            unavailable.insert(file, cause);
            return Ok(());
        }
        let observation = provider.lookup_literal(path);
        if skip_directory && observation.1 == WorkspacePathKind::Directory {
            return Ok(());
        }
        match optional_metadata_from_lookup(observation) {
            OptionalMetadata::Present(file) => {
                inputs.insert(file);
            }
            OptionalMetadata::Absent => {}
            OptionalMetadata::Unavailable(cause) => {
                inputs.remove(&file);
                unavailable.insert(file, cause);
            }
        }
        Ok(())
    }

    let source_dirs = metadata_ancestor_directories(
        files
            .iter()
            .filter(|file| file.rel_path().extension().is_some_and(|ext| ext == "rs")),
    );
    for dir in &source_dirs {
        probe(
            project,
            &dir.join("Cargo.toml"),
            inputs,
            unavailable,
            seen,
            false,
        )?;
    }
    let is_manifest = |file: &&ProjectFile| {
        file.rel_path()
            .file_name()
            .is_some_and(|name| name == "Cargo.toml")
    };
    let manifest_dirs =
        metadata_ancestor_directories(inputs.iter().chain(unavailable.keys()).filter(is_manifest));
    let toolchain_dirs: std::collections::BTreeSet<_> =
        source_dirs.iter().chain(manifest_dirs.iter()).collect();
    for dir in toolchain_dirs {
        for name in ["rust-toolchain", "rust-toolchain.toml"] {
            probe(project, &dir.join(name), inputs, unavailable, seen, false)?;
        }
    }
    let crate_dirs: Vec<_> = inputs
        .iter()
        .filter(is_manifest)
        .map(|file| {
            file.rel_path()
                .parent()
                .expect("manifest parent")
                .to_path_buf()
        })
        .collect();
    for dir in crate_dirs {
        for kind in brokk_bifrost_core::analyzer::project::RUST_TARGET_LAYOUT_DIRECTORIES {
            use brokk_bifrost_core::analyzer::project::DirectoryEntryKind;
            let path = dir.join(kind);
            let directory = ProjectFile::new(project.root(), &path);
            if unavailable.contains_key(&directory) {
                inputs.remove(&directory);
                continue;
            }
            let provider = metadata_project(project, &path);
            let selected = match provider.selected_unavailable_configuration_cause(&path) {
                Ok(cause) => cause,
                Err(error) if is_non_exact_workspace_path_error(&error) => {
                    Some(UnavailableConfigurationCause::Refused)
                }
                Err(error) => return Err(error),
            };
            if let Some(cause) = selected {
                inputs.remove(&directory);
                unavailable.entry(directory).or_insert(cause);
                continue;
            }
            let cause = match provider.observe_directory(&path) {
                WorkspacePathKind::Absent | WorkspacePathKind::File | WorkspacePathKind::Other => {
                    continue;
                }
                WorkspacePathKind::Directory => None,
                WorkspacePathKind::Refused => Some(UnavailableConfigurationCause::Refused),
                WorkspacePathKind::Indeterminate => {
                    Some(UnavailableConfigurationCause::Indeterminate)
                }
            };
            if let Some(cause) = cause {
                inputs.remove(&directory);
                unavailable.entry(directory).or_insert(cause);
                continue;
            }
            let entries = match provider.directory_entries(&path) {
                Ok(entries) => entries,
                Err(error) => {
                    inputs.remove(&directory);
                    unavailable
                        .entry(directory)
                        .or_insert_with(|| UnavailableConfigurationCause::from_io_error(&error));
                    continue;
                }
            };
            for (entry, kind) in entries {
                // A link is unavailable whatever its target, matching a revision
                // image, which refuses every Git symlink. It is never followed
                // to its `main.rs`.
                let cause = match kind {
                    DirectoryEntryKind::File | DirectoryEntryKind::Other => continue,
                    DirectoryEntryKind::Directory => None,
                    DirectoryEntryKind::Symlink => Some(UnavailableConfigurationCause::Refused),
                    DirectoryEntryKind::Gitlink | DirectoryEntryKind::Unknown => {
                        Some(UnavailableConfigurationCause::Indeterminate)
                    }
                };
                if let Some(cause) = cause {
                    inputs.remove(&entry);
                    unavailable.entry(entry).or_insert(cause);
                    continue;
                }
                let main = entry.rel_path().join("main.rs");
                probe(project, &main, inputs, unavailable, seen, true)?;
            }
        }
    }
    for dir in manifest_dirs {
        for name in ["Cargo.lock", ".cargo/config.toml", ".cargo/config"] {
            probe(project, &dir.join(name), inputs, unavailable, seen, false)?;
        }
    }
    for file in unavailable.keys() {
        inputs.remove(file);
    }
    Ok(())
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

/// What one selected-view lookup of an optional metadata path proved.
#[doc(hidden)]
pub enum OptionalMetadata {
    Present(brokk_bifrost_core::analyzer::ProjectFile),
    Absent,
    /// The view neither admits the path as a regular file nor proves it absent.
    Unavailable(UnavailableConfigurationCause),
}

/// Classify an optional metadata path, keeping the kind of every unavailable
/// observation instead of folding it into an error.
#[doc(hidden)]
pub fn classify_optional_metadata_rel(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    rel_path: &std::path::Path,
) -> OptionalMetadata {
    let project = metadata_project(project, rel_path);
    match project.selected_unavailable_configuration_cause(rel_path) {
        Ok(Some(cause)) => OptionalMetadata::Unavailable(cause),
        Ok(None) => optional_metadata_from_lookup(project.lookup_literal(rel_path)),
        Err(error) if is_non_exact_workspace_path_error(&error) => {
            OptionalMetadata::Unavailable(UnavailableConfigurationCause::Refused)
        }
        Err(_) => OptionalMetadata::Unavailable(UnavailableConfigurationCause::Indeterminate),
    }
}

/// Whether `error` refuses a spelling that names no workspace path exactly.
fn is_non_exact_workspace_path_error(error: &std::io::Error) -> bool {
    brokk_bifrost_core::contained_read::refusal(error).is_some_and(|refusal| {
        refusal.cause
            == brokk_bifrost_core::contained_read::ContainedReadRefusalCause::NonExactWorkspacePath
    })
}

fn optional_metadata_from_lookup(
    lookup: (
        Option<brokk_bifrost_core::analyzer::ProjectFile>,
        brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
    ),
) -> OptionalMetadata {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    match lookup {
        (Some(file), WorkspacePathKind::File) => OptionalMetadata::Present(file),
        (None, WorkspacePathKind::Absent) => OptionalMetadata::Absent,
        (_, WorkspacePathKind::Refused) => {
            OptionalMetadata::Unavailable(UnavailableConfigurationCause::Refused)
        }
        (_, WorkspacePathKind::Other | WorkspacePathKind::Directory) => {
            OptionalMetadata::Unavailable(UnavailableConfigurationCause::NonRegular)
        }
        _ => OptionalMetadata::Unavailable(UnavailableConfigurationCause::Indeterminate),
    }
}

/// Return an admitted file or proven absence from one selected-view lookup.
pub fn lookup_optional_metadata_rel(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    rel_path: &std::path::Path,
) -> std::io::Result<Option<brokk_bifrost_core::analyzer::ProjectFile>> {
    use brokk_bifrost_core::contained_read::{ContainedReadRefusal, NonRegularFile};
    match classify_optional_metadata_rel(project, rel_path) {
        OptionalMetadata::Present(file) => Ok(Some(file)),
        OptionalMetadata::Absent => Ok(None),
        OptionalMetadata::Unavailable(UnavailableConfigurationCause::Refused) => {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                ContainedReadRefusal {
                    rel_path: rel_path.to_path_buf(),
                    cause:
                        brokk_bifrost_core::contained_read::ContainedReadRefusalCause::Containment,
                },
            ))
        }
        OptionalMetadata::Unavailable(UnavailableConfigurationCause::NonRegular) => {
            Err(NonRegularFile::error())
        }
        OptionalMetadata::Unavailable(_) => Err(std::io::Error::other(format!(
            "unavailable metadata path: {}",
            rel_path.display()
        ))),
    }
}

#[doc(hidden)]
pub use brokk_bifrost_core::analyzer::configuration::{
    SelectedCoordinateStatus, UnavailableConfigurationCause,
};

/// One configuration input path the capture could neither read nor prove
/// absent. Disjoint from the captured inputs at the same path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct UnavailableConfigurationInput {
    pub rel_path: String,
    pub cause: UnavailableConfigurationCause,
}

/// Cargo acquisition belongs to the capture even when no local row exists.
#[derive(Clone)]
#[doc(hidden)]
pub struct RustCargoConfigurationCapture {
    pub view:
        std::sync::Arc<brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
    pub external_reads: std::sync::Arc<
        [brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalDiscoveryRead],
    >,
}

/// Returns sorted unique workspace-relative paths and stable omission reasons.
/// A reason is [`listing_omission_reason_text`] of the listing row, or
/// [`NON_EXACT_LISTING_OMISSION_REASON`] for a path without an exact key,
/// recorded at its nearest exact ancestor ('' is the workspace root).
pub type ConfigurationListingSelector = fn(
    &dyn brokk_bifrost_core::analyzer::project::Project,
    &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
) -> Vec<(String, String)>;

/// The stored reason of an omission whose path has no exact key.
pub const NON_EXACT_LISTING_OMISSION_REASON: &str = "non_exact_path";

/// The stored text of a listing omission reason. The text is the codec of
/// `workspace_configuration_listing_omissions.reason`; [`listing_omission_reason_is_known`]
/// decodes it.
pub fn listing_omission_reason_text(
    reason: brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason,
) -> &'static str {
    use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
    match reason {
        Reason::Unknown => "unknown",
        Reason::NotSupplied => "not_supplied",
        Reason::WalkError => "walk_error",
        Reason::NonUtf8GitPath => "non_utf8_git_path",
        Reason::Symlink => "symlink",
        Reason::SymlinkToDirectory => "symlink_to_directory",
        Reason::DanglingSymlink => "dangling_symlink",
        Reason::UnreadableSymlink => "unreadable_symlink",
        Reason::SymlinkToNonRegular => "symlink_to_non_regular",
        Reason::NonRegular => "non_regular",
        Reason::NonUtf8Name => "non_utf8_name",
        Reason::NonUtf8Directory => "non_utf8_directory",
        Reason::BoundedTree => "bounded_tree",
        Reason::NotSelected => "not_selected",
    }
}

/// Whether `text` is a reason [`listing_omission_reason_text`] or
/// [`NON_EXACT_LISTING_OMISSION_REASON`] can store.
pub fn listing_omission_reason_is_known(text: &str) -> bool {
    matches!(
        text,
        "non_exact_path"
            | "unknown"
            | "not_supplied"
            | "walk_error"
            | "non_utf8_git_path"
            | "symlink"
            | "symlink_to_directory"
            | "dangling_symlink"
            | "unreadable_symlink"
            | "symlink_to_non_regular"
            | "non_regular"
            | "non_utf8_name"
            | "non_utf8_directory"
            | "bounded_tree"
            | "not_selected"
    )
}

/// Configuration capture for one selected revision: the exact retained bytes
/// plus, for a language that opts in, the paths that were unavailable.
#[derive(Clone, Default)]
#[doc(hidden)]
pub struct WorkspaceConfigurationCapture {
    pub rust_cargo: Option<RustCargoConfigurationCapture>,
    pub inputs: Vec<WorkspaceConfigurationInput>,
    /// Sorted by path, deduplicated, and disjoint from `inputs`.
    pub unavailable: Vec<UnavailableConfigurationInput>,
    pub listing_omissions: Vec<(String, String)>,
}

impl WorkspaceConfigurationCapture {
    pub fn rust_cargo_acquisition(
        &self,
    ) -> Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView> {
        self.rust_cargo
            .as_ref()
            .map(|capture| capture.view.as_ref())
            .or_else(|| WorkspaceConfigurationInput::rust_cargo_acquisition(&self.inputs))
    }

    pub fn rust_cargo_external_reads(
        &self,
    ) -> &[brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalDiscoveryRead] {
        match &self.rust_cargo {
            Some(capture) => &capture.external_reads,
            None => self
                .inputs
                .iter()
                .find(|input| !input.rust_cargo_external_reads.is_empty())
                .map_or(&[], |input| input.rust_cargo_external_reads.as_ref()),
        }
    }

    pub fn rust_cargo_external_reads_arc(
        &self,
    ) -> std::sync::Arc<
        [brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalDiscoveryRead],
    > {
        self.rust_cargo.as_ref().map_or_else(
            || WorkspaceConfigurationInput::rust_cargo_external_reads(&self.inputs),
            |capture| std::sync::Arc::clone(&capture.external_reads),
        )
    }
}

/// A selected configuration read together with the unavailable evidence for
/// its path, answered from one pinned revision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedConfigurationLookup<T> {
    Selected(Option<T>),
    Unavailable(UnavailableConfigurationCause),
}

/// A bounded selected configuration read: the bytes when they fit, the stored
/// length when they do not, or the unavailable cause.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedConfigurationBoundedRead {
    Selected(Option<Vec<u8>>),
    TooLarge(u64),
    Unavailable(UnavailableConfigurationCause),
}

#[cfg(test)]
mod oversized_cause_tests {
    use super::UnavailableConfigurationCause as Cause;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: oversized configuration evidence must round-trip and merge deterministically"
    )]
    fn oversized_cause_codec_and_order() {
        assert_eq!(Cause::parse("oversized"), Some(Cause::Oversized));
        assert_eq!(Cause::ALL.len(), 5);
        let order = [
            Cause::Oversized,
            Cause::ReadUnavailable,
            Cause::NonRegular,
            Cause::Refused,
            Cause::Indeterminate,
        ];
        for (i, left) in order.iter().enumerate() {
            assert_eq!(Cause::parse(left.as_str()), Some(*left));
            for (j, right) in order.iter().enumerate() {
                assert_eq!(left.merge(*right), order[i.max(j)]);
                assert_eq!(left.merge(*right), right.merge(*left));
            }
        }
    }
}

#[cfg(test)]
mod rust_unavailable_discovery_tests {
    use super::{
        UnavailableConfigurationCause as Cause, include_rust_metadata_paths_capturing_unavailable,
        include_rust_metadata_paths_strict,
    };
    use brokk_bifrost_core::analyzer::project::{DirectoryEntryKind, Project};
    use brokk_bifrost_core::analyzer::project_reads::{ProjectReadSlot, WorkspacePathKind as Kind};
    use brokk_bifrost_core::analyzer::{Language, ProjectFile};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    struct DiscoveryProject {
        root: PathBuf,
        project_reads: ProjectReadSlot,
        inventory: Option<BTreeSet<ProjectFile>>,
        kinds: BTreeMap<PathBuf, Kind>,
        entries: BTreeMap<PathBuf, Vec<PathBuf>>,
        broken: BTreeSet<PathBuf>,
        probes: Mutex<Vec<PathBuf>>,
    }

    impl Default for DiscoveryProject {
        fn default() -> Self {
            Self {
                root: std::env::temp_dir(),
                project_reads: ProjectReadSlot::default(),
                inventory: None,
                kinds: BTreeMap::new(),
                entries: BTreeMap::new(),
                broken: BTreeSet::new(),
                probes: Mutex::new(Vec::new()),
            }
        }
    }

    impl Project for DiscoveryProject {
        fn build_authority(
            &self,
        ) -> brokk_bifrost_core::analyzer::project::ProjectBuildAuthority<'_> {
            match &self.inventory {
                Some(inventory) => {
                    brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::Full {
                        project: self,
                        inventory: Some(inventory),
                    }
                }
                None => brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::Current,
            }
        }
        fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
            Some(&self.project_reads)
        }
        fn root(&self) -> &Path {
            &self.root
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([Language::Rust])
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            Ok(BTreeSet::new())
        }
        fn analyzable_files(&self, _: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.all_files()
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            (self.kind(path) == Kind::File).then(|| ProjectFile::new(self.root(), path))
        }
        fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, Kind) {
            self.probes.lock().unwrap().push(path.to_path_buf());
            let kind = self.kind(path);
            (
                (kind == Kind::File).then(|| ProjectFile::new(self.root(), path)),
                kind,
            )
        }
        fn observe_rel_path(
            &self,
            path: &Path,
        ) -> brokk_bifrost_core::analyzer::project_reads::PathObservation {
            brokk_bifrost_core::analyzer::project_reads::PathObservation {
                workspace_rel: path.to_path_buf(),
                observed_root: Some(self.root().to_path_buf()),
                kind: self.kind(path),
            }
        }
        fn observe_directory(&self, path: &Path) -> Kind {
            self.probes.lock().unwrap().push(path.to_path_buf());
            self.kind(path)
        }
        fn directory_entries(
            &self,
            path: &Path,
        ) -> std::io::Result<BTreeMap<ProjectFile, DirectoryEntryKind>> {
            if self.broken.contains(path) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied",
                ));
            }
            Ok(self
                .entries
                .get(path)
                .into_iter()
                .flatten()
                .map(|path| {
                    let kind = match self.kind(path) {
                        Kind::File => DirectoryEntryKind::File,
                        Kind::Directory => DirectoryEntryKind::Directory,
                        Kind::Refused => DirectoryEntryKind::Symlink,
                        Kind::Indeterminate => DirectoryEntryKind::Unknown,
                        Kind::Absent | Kind::Other => DirectoryEntryKind::Other,
                    };
                    (ProjectFile::new(self.root(), path), kind)
                })
                .collect())
        }
    }

    impl DiscoveryProject {
        fn kind(&self, path: &Path) -> Kind {
            self.kinds.get(path).copied().unwrap_or(Kind::Absent)
        }
        fn file(&self, path: &str) -> ProjectFile {
            ProjectFile::new(self.root(), path)
        }
        fn set(&mut self, path: &str, kind: Kind) {
            self.kinds.insert(path.into(), kind);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: Rust discovery must retain unavailable metadata rather than abort"
    )]
    fn rust_discovery_preserves_unavailable_and_layout_evidence() {
        let mut project = DiscoveryProject::default();
        for (path, kind) in [
            ("pkg/Cargo.toml", Kind::File),
            ("Cargo.toml", Kind::Refused),
            ("pkg/rust-toolchain", Kind::Refused),
            ("pkg/rust-toolchain.toml", Kind::Indeterminate),
            ("pkg/Cargo.lock", Kind::Other),
            ("pkg/.cargo/config", Kind::Indeterminate),
            ("pkg/.cargo/config.toml", Kind::Refused),
            ("pkg/examples", Kind::Directory),
            ("pkg/examples/a", Kind::Directory),
            ("pkg/examples/a/main.rs", Kind::Refused),
            ("pkg/examples/b", Kind::Directory),
            ("pkg/examples/b/main.rs", Kind::Directory),
            ("pkg/tests", Kind::Refused),
            ("pkg/benches", Kind::Indeterminate),
            ("pkg/src/bin", Kind::Directory),
        ] {
            project.set(path, kind);
        }
        project.entries.insert(
            "pkg/examples".into(),
            vec!["pkg/examples/a".into(), "pkg/examples/b".into()],
        );
        project.broken.insert("pkg/src/bin".into());
        let files = BTreeSet::from([project.file("pkg/src/lib.rs")]);
        let mut inputs = BTreeSet::from([project.file("pkg/rust-toolchain")]);
        let mut gaps = BTreeMap::from([(project.file("pkg/rust-toolchain"), Cause::NonRegular)]);
        include_rust_metadata_paths_capturing_unavailable(&project, &files, &mut inputs, &mut gaps)
            .unwrap();
        for (path, cause) in [
            ("Cargo.toml", Cause::Refused),
            ("pkg/rust-toolchain", Cause::NonRegular),
            ("pkg/rust-toolchain.toml", Cause::Indeterminate),
            ("pkg/Cargo.lock", Cause::NonRegular),
            ("pkg/.cargo/config", Cause::Indeterminate),
            ("pkg/.cargo/config.toml", Cause::Refused),
            ("pkg/examples/a/main.rs", Cause::Refused),
            ("pkg/tests", Cause::Refused),
            ("pkg/benches", Cause::Indeterminate),
            ("pkg/src/bin", Cause::ReadUnavailable),
        ] {
            assert_eq!(gaps.get(&project.file(path)), Some(&cause), "{path}");
        }
        assert!(inputs.contains(&project.file("pkg/Cargo.toml")));
        assert!(!inputs.contains(&project.file("pkg/rust-toolchain")));
        assert!(!gaps.contains_key(&project.file("pkg/examples/b/main.rs")));
        assert!(
            !project
                .probes
                .lock()
                .unwrap()
                .contains(&PathBuf::from("pkg/rust-toolchain"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: strict Rust metadata discovery must not probe ignored toolchains"
    )]
    fn strict_rust_discovery_preserves_legacy_probes_and_errors() {
        let mut project = DiscoveryProject::default();
        project.set("Cargo.toml", Kind::Refused);
        let files = BTreeSet::from([project.file("src/lib.rs")]);
        let mut inputs = BTreeSet::new();
        let error = include_rust_metadata_paths_strict(&project, &files, &mut inputs).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(!project.probes.lock().unwrap().iter().any(|path| {
            path.file_name()
                .is_some_and(|name| name == "rust-toolchain" || name == "rust-toolchain.toml")
        }));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: ignored Rust toolchain files must be discovered beside added sources"
    )]
    fn rust_discovery_finds_ignored_toolchains_once() {
        let mut project = DiscoveryProject::default();
        project.set("pkg/Cargo.toml", Kind::File);
        project.set("pkg/rust-toolchain", Kind::File);
        project.set("pkg/rust-toolchain.toml", Kind::File);
        let files = BTreeSet::from([project.file("pkg/src/lib.rs")]);
        let mut inputs = BTreeSet::new();
        let mut gaps = BTreeMap::new();
        include_rust_metadata_paths_capturing_unavailable(&project, &files, &mut inputs, &mut gaps)
            .unwrap();
        for name in ["pkg/rust-toolchain", "pkg/rust-toolchain.toml"] {
            assert!(inputs.contains(&project.file(name)));
            assert_eq!(
                project
                    .probes
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|p| *p == Path::new(name))
                    .count(),
                1,
            );
        }
        assert!(gaps.is_empty());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable Rust metadata causes must survive every discovery family"
    )]
    fn rust_metadata_causes_cover_every_optional_family() {
        for path in [
            "pkg/Cargo.toml",
            "pkg/rust-toolchain",
            "pkg/rust-toolchain.toml",
            "pkg/Cargo.lock",
            "pkg/.cargo/config",
            "pkg/.cargo/config.toml",
            "pkg/examples/a/main.rs",
        ] {
            for (kind, cause) in [
                (Kind::Refused, Cause::Refused),
                (Kind::Other, Cause::NonRegular),
                (Kind::Indeterminate, Cause::Indeterminate),
            ] {
                let mut project = DiscoveryProject::default();
                project.set("pkg/Cargo.toml", Kind::File);
                project.set("pkg/examples", Kind::Directory);
                project.set("pkg/examples/a", Kind::Directory);
                project
                    .entries
                    .insert("pkg/examples".into(), vec!["pkg/examples/a".into()]);
                project.set(path, kind);
                let files = BTreeSet::from([project.file("pkg/src/lib.rs")]);
                let mut inputs = BTreeSet::new();
                let mut gaps = BTreeMap::new();
                include_rust_metadata_paths_capturing_unavailable(
                    &project,
                    &files,
                    &mut inputs,
                    &mut gaps,
                )
                .unwrap();
                assert_eq!(
                    gaps.get(&project.file(path)),
                    Some(&cause),
                    "{path}: {kind:?}"
                );
                assert!(!inputs.contains(&project.file(path)));
            }
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: full build inventory observations must not be repeated by Rust discovery"
    )]
    fn rust_full_inventory_observations_are_not_reprobed() {
        let mut project = DiscoveryProject::default();
        for (path, kind) in [
            ("pkg/Cargo.toml", Kind::File),
            ("pkg/rust-toolchain", Kind::Absent),
            ("pkg/rust-toolchain.toml", Kind::Refused),
            ("pkg/Cargo.lock", Kind::File),
            ("pkg/examples", Kind::Directory),
            ("pkg/examples/a", Kind::Directory),
            ("pkg/examples/a/main.rs", Kind::File),
        ] {
            project.set(path, kind);
        }
        project
            .entries
            .insert("pkg/examples".into(), vec!["pkg/examples/a".into()]);
        let files = BTreeSet::from([project.file("pkg/src/lib.rs")]);
        let mut inputs = BTreeSet::from([
            project.file("pkg/Cargo.toml"),
            project.file("pkg/Cargo.lock"),
        ]);
        let mut gaps = BTreeMap::from([(project.file("pkg/rust-toolchain.toml"), Cause::Refused)]);
        let mut seen = [
            "pkg/Cargo.toml",
            "pkg/rust-toolchain",
            "pkg/rust-toolchain.toml",
            "pkg/Cargo.lock",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        super::include_rust_metadata_paths_with_seen(
            &project,
            &files,
            &mut inputs,
            &mut gaps,
            &mut seen,
        )
        .unwrap();
        let probes = project.probes.lock().unwrap();
        for path in [
            "pkg/Cargo.toml",
            "pkg/rust-toolchain",
            "pkg/rust-toolchain.toml",
            "pkg/Cargo.lock",
        ] {
            assert_eq!(
                probes.iter().filter(|p| *p == Path::new(path)).count(),
                0,
                "{path}"
            );
        }
        assert_eq!(
            probes
                .iter()
                .filter(|p| *p == Path::new("pkg/examples/a/main.rs"))
                .count(),
            1
        );
        assert!(inputs.contains(&project.file("pkg/examples/a/main.rs")));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: full Rust inventory and ancestor discovery must not probe metadata twice"
    )]
    fn rust_full_build_authority_classifies_every_path_once() {
        use crate::language_support::{StoreLanguageSupport, fixture_overlay};
        struct OptedIn;
        impl StoreLanguageSupport for OptedIn {
            fn precedence_rules(
                &self,
            ) -> &'static dyn crate::resolution::precedence::PrecedenceRules {
                &crate::resolution::precedence::RustPrecedenceRules
            }
            fn is_configuration_input_path(&self, path: &Path) -> bool {
                matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some(
                        "Cargo.toml"
                            | "Cargo.lock"
                            | "rust-toolchain"
                            | "rust-toolchain.toml"
                            | "main.rs"
                    )
                )
            }
            fn captures_unavailable_configuration_inputs(&self) -> bool {
                true
            }
        }
        static SUPPORT: OptedIn = OptedIn;
        static SUPPORT_REF: &dyn StoreLanguageSupport = &SUPPORT;
        let _guard = fixture_overlay::push([None; Language::ANALYZABLE.len()]);
        fixture_overlay::set(Language::Rust, &SUPPORT_REF);
        let mut project = DiscoveryProject::default();
        for (path, kind) in [
            ("a/Cargo.toml", Kind::File),
            ("b/Cargo.toml", Kind::Absent),
            ("c/Cargo.toml", Kind::Refused),
            ("a/rust-toolchain", Kind::File),
            ("a/rust-toolchain.toml", Kind::Absent),
            ("a/Cargo.lock", Kind::Refused),
            ("a/examples", Kind::Directory),
            ("a/examples/x", Kind::Directory),
            ("a/examples/x/main.rs", Kind::File),
        ] {
            project.set(path, kind);
        }
        project
            .entries
            .insert("a/examples".into(), vec!["a/examples/x".into()]);
        let names = [
            "a/Cargo.toml",
            "b/Cargo.toml",
            "c/Cargo.toml",
            "a/rust-toolchain",
            "a/rust-toolchain.toml",
            "a/Cargo.lock",
            "a/examples/x/main.rs",
        ];
        project.inventory = Some(names.iter().map(|path| project.file(path)).collect());
        let files = ["a/src/lib.rs", "b/src/lib.rs", "c/src/lib.rs"]
            .iter()
            .map(|path| project.file(path))
            .collect();
        let mut inputs = BTreeSet::new();
        let mut gaps = BTreeMap::new();
        super::WorkspaceConfigurationInput::include_native_metadata_paths_capturing_unavailable(
            &project,
            &files,
            Language::Rust,
            &mut inputs,
            &mut gaps,
        )
        .unwrap();
        let probes = project.probes.lock().unwrap();
        for path in names {
            assert_eq!(
                probes.iter().filter(|p| *p == Path::new(path)).count(),
                1,
                "{path}"
            );
        }
        assert!(inputs.contains(&project.file("a/examples/x/main.rs")));
        assert_eq!(
            gaps.get(&project.file("c/Cargo.toml")),
            Some(&Cause::Refused)
        );
        assert_eq!(
            gaps.get(&project.file("a/Cargo.lock")),
            Some(&Cause::Refused)
        );
    }

    /// A crate whose `examples` directory holds a link that leaves the
    /// workspace and a link to an in-workspace directory with a `main.rs`.
    #[cfg(unix)]
    struct LinkedLayout {
        base: PathBuf,
        project: brokk_bifrost_core::analyzer::project::FilesystemProject,
    }

    #[cfg(unix)]
    impl LinkedLayout {
        fn new(label: &str, escaping: bool) -> Self {
            let base = std::env::temp_dir()
                .join(format!("bifrost-22544-{label}-{}", std::process::id()))
                .to_path_buf();
            std::fs::create_dir_all(&base).unwrap();
            let base = base.canonicalize().unwrap();
            let root = base.join("workspace");
            std::fs::create_dir_all(root.join("pkg/src")).unwrap();
            std::fs::create_dir_all(root.join("pkg/shared")).unwrap();
            std::fs::create_dir_all(root.join("pkg/examples")).unwrap();
            std::fs::write(root.join("pkg/Cargo.toml"), "[package]\nname = \"pkg\"\n").unwrap();
            std::fs::write(root.join("pkg/src/lib.rs"), "").unwrap();
            std::fs::write(root.join("pkg/shared/main.rs"), "fn main() {}\n").unwrap();
            std::os::unix::fs::symlink("../shared", root.join("pkg/examples/inside")).unwrap();
            if escaping {
                let outside = base.join("outside");
                std::fs::create_dir_all(&outside).unwrap();
                std::fs::write(outside.join("main.rs"), "fn main() {}\n").unwrap();
                std::os::unix::fs::symlink(&outside, root.join("pkg/examples/demo")).unwrap();
            }
            let project =
                brokk_bifrost_core::analyzer::project::FilesystemProject::new(&root).unwrap();
            Self { base, project }
        }

        fn files(&self) -> BTreeSet<ProjectFile> {
            BTreeSet::from([ProjectFile::new(self.project.root(), "pkg/src/lib.rs")])
        }
    }

    #[cfg(unix)]
    impl Drop for LinkedLayout {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.base).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22544: Rust target discovery treated an escaping directory link as an absent entry"
    )]
    fn rust_layout_discovery_refuses_linked_target_entries() {
        let escaping = LinkedLayout::new("escaping", true);
        let files = escaping.files();
        let demo = ProjectFile::new(escaping.project.root(), "pkg/examples/demo");
        let inside = ProjectFile::new(escaping.project.root(), "pkg/examples/inside");

        let error =
            include_rust_metadata_paths_strict(&escaping.project, &files, &mut BTreeSet::new())
                .unwrap_err();
        assert_eq!(error.to_string(), "unavailable Rust target entry");

        let mut inputs = BTreeSet::new();
        let mut gaps = BTreeMap::new();
        include_rust_metadata_paths_capturing_unavailable(
            &escaping.project,
            &files,
            &mut inputs,
            &mut gaps,
        )
        .unwrap();
        assert_eq!(gaps.get(&demo), Some(&Cause::Refused), "{gaps:?}");
        assert_eq!(gaps.get(&inside), Some(&Cause::Refused), "{gaps:?}");
        assert!(
            inputs
                .iter()
                .all(|input| !input.rel_path().ends_with("main.rs")),
            "{inputs:?}"
        );

        // An in-workspace link alone is not an error for the strict path, but
        // it is never followed to its `main.rs`.
        let contained = LinkedLayout::new("contained", false);
        let mut inputs = BTreeSet::new();
        include_rust_metadata_paths_strict(&contained.project, &contained.files(), &mut inputs)
            .unwrap();
        assert!(
            inputs
                .iter()
                .all(|input| !input.rel_path().ends_with("main.rs")),
            "{inputs:?}"
        );
        let mut inputs = BTreeSet::new();
        let mut gaps = BTreeMap::new();
        include_rust_metadata_paths_capturing_unavailable(
            &contained.project,
            &contained.files(),
            &mut inputs,
            &mut gaps,
        )
        .unwrap();
        assert_eq!(
            gaps.get(&ProjectFile::new(
                contained.project.root(),
                "pkg/examples/inside"
            )),
            Some(&Cause::Refused),
            "{gaps:?}"
        );
        assert!(
            inputs
                .iter()
                .all(|input| !input.rel_path().ends_with("main.rs"))
        );
    }
}

#[cfg(test)]
mod rust_capture_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: Cargo metadata survives empty configuration rows"
    )]
    fn cargo_capture_metadata_without_inputs() {
        let view = brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView {
            complete: true,
            ..Default::default()
        };
        let capture = WorkspaceConfigurationCapture {
            rust_cargo: Some(RustCargoConfigurationCapture {
                view: std::sync::Arc::new(view),
                external_reads: Default::default(),
            }),
            ..Default::default()
        };
        assert!(capture.inputs.is_empty());
        assert!(capture.rust_cargo_acquisition().unwrap().complete);
        assert!(capture.rust_cargo_external_reads().is_empty());
        assert!(WorkspaceConfigurationInput::rust_cargo_acquisition(&capture.inputs).is_none());
    }
}
