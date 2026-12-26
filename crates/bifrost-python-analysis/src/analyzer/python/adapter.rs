//! The `LanguageAdapter` forwarding shell for Python.
//!
//! Every answer below comes from [`brokk_bifrost_python`] except
//! `synthesize_hydrated_units`, which mutates `FileState` -- an analysis type
//! with `pub(crate)` fields that cannot leave this crate.

use brokk_bifrost_analysis::analyzer::cognitive_complexity;
use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;

use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_python::adapter::{PYTHON_COGNITIVE_CONFIG, PYTHON_FILE_EXTENSION};
use brokk_bifrost_python::declarations::parse_python_file;
use brokk_bifrost_python::queries::PYTHON_QUERY_DIRECTORY;
use brokk_bifrost_python::test_detection::python_tree_contains_tests;
use tree_sitter::Tree;

#[derive(Clone, Default)]
pub struct PythonAdapter {
    project: Option<std::sync::Arc<dyn brokk_bifrost_core::analyzer::project::Project>>,
}

impl std::fmt::Debug for PythonAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PythonAdapter").finish_non_exhaustive()
    }
}

impl PythonAdapter {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_test_file(file: &ProjectFile) -> Self {
        Self {
            project: Some(std::sync::Arc::new(
                brokk_bifrost_core::analyzer::project::TestProject::new(
                    file.root(),
                    Language::Python,
                ),
            )),
        }
    }

    pub(crate) fn shared_project(
        &self,
    ) -> std::sync::Arc<dyn brokk_bifrost_core::analyzer::project::Project> {
        std::sync::Arc::clone(
            self.project
                .as_ref()
                .expect("Python adapter is project bound"),
        )
    }

    pub(crate) fn project(&self) -> &dyn brokk_bifrost_core::analyzer::project::Project {
        self.project
            .as_deref()
            .expect("Python adapter must be bound to its selected project")
    }
}

/// The package-marker presence one coordinate's selected evidence proves.
///
/// A coordinate the selected evidence classifies as a held file stays present
/// even when its bytes are not retained, so declarations and module naming
/// agree about an oversized `__init__.py` (#21881). A coordinate it proves
/// absent is absent. Any other kind proves neither presence nor absence, and
/// only a coordinate the selected evidence does not decide at all is decided
/// by its bytes. `read` answers `None` when the read failed, which proves
/// nothing.
pub(super) fn selected_marker_presence(
    path_kind: Option<brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind>,
    read: impl FnOnce() -> Option<Option<Vec<u8>>>,
) -> brokk_bifrost_python::declarations::PythonMarkerPresence {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    use brokk_bifrost_python::declarations::PythonMarkerPresence;
    match path_kind {
        Some(WorkspacePathKind::File) => PythonMarkerPresence::Present,
        Some(WorkspacePathKind::Absent) => PythonMarkerPresence::Absent,
        Some(_) => PythonMarkerPresence::Unavailable,
        None => match read() {
            Some(Some(_)) => PythonMarkerPresence::Present,
            Some(None) => PythonMarkerPresence::Absent,
            None => PythonMarkerPresence::Unavailable,
        },
    }
}

/// The one selected-evidence reader behind every Python import-root question.
///
/// The declaration adapter and the strict module-naming scan ask the same
/// question of the same selected inputs, so they share this interpretation
/// instead of each deciding what a failed read means. Only the two fallible
/// reads differ: the adapter passes its pinned connection's, the scan passes
/// connection-free ones.
///
/// A read that fails proves nothing. An unavailable-kind failure is recorded in
/// full, and a byte-read failure is recorded when it carries a store error, so
/// a transient store failure or a cancellation never reads as an ordinary
/// unavailable marker.
pub(super) struct PythonImportRootInputs<'a> {
    /// The kind the selected evidence decides for one coordinate: a held
    /// file, a proven absence, or the kind its unavailable evidence reports.
    /// `None` means the selected evidence does not decide the coordinate and
    /// the bytes must. The declaration adapter passes its pinned connection's
    /// unavailable-kind read, which never reports an absence.
    pub(super) path_kind: &'a dyn Fn(
        &std::path::Path,
    ) -> std::io::Result<
        Option<brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind>,
    >,
    /// The selected configuration bytes, or `None` for a proven absence.
    pub(super) bytes: &'a dyn Fn(&std::path::Path) -> std::io::Result<Option<Vec<u8>>>,
    /// The error an evidence read raised. A recorded error makes the outcome
    /// operational, never `Selected`.
    pub(super) error: std::cell::RefCell<Option<std::io::Error>>,
}

impl PythonImportRootInputs<'_> {
    /// The bytes one coordinate's selected evidence proves: `Some(bytes)`,
    /// `Some(None)` for a proven absence, and `None` when the read failed.
    fn read(&self, path: &std::path::Path) -> Option<Option<Vec<u8>>> {
        match (self.bytes)(path) {
            Ok(bytes) => Some(bytes),
            Err(error) => {
                if error.get_ref().is_some_and(|source| {
                    source.is::<brokk_bifrost_core::analyzer::store_error::StoreError>()
                }) {
                    *self.error.borrow_mut() = Some(error);
                }
                None
            }
        }
    }
}

impl brokk_bifrost_python::declarations::PythonImportRootInputs for PythonImportRootInputs<'_> {
    fn contains(&self, path: &std::path::Path) -> bool {
        matches!(
            self.marker_presence(path),
            brokk_bifrost_python::declarations::PythonMarkerPresence::Present
        )
    }
    fn marker_presence(
        &self,
        path: &std::path::Path,
    ) -> brokk_bifrost_python::declarations::PythonMarkerPresence {
        use brokk_bifrost_python::declarations::PythonMarkerPresence;
        match (self.path_kind)(path) {
            Ok(path_kind) => selected_marker_presence(path_kind, || self.read(path)),
            Err(error) => {
                *self.error.borrow_mut() = Some(error);
                PythonMarkerPresence::Unavailable
            }
        }
    }
    fn configuration_source(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<Option<std::borrow::Cow<'_, str>>> {
        match self.read(path) {
            Some(Some(bytes)) => {
                brokk_bifrost_python::declarations::decode_python_packaging_manifest(path, bytes)
                    .map(|source| Some(std::borrow::Cow::Owned(source)))
            }
            Some(None) => Ok(None),
            None => Err(std::io::Error::other(
                "selected Python configuration unavailable",
            )),
        }
    }
    // The explicit status, not the trait default: the default turns a failed
    // read into `Err`, which the selection treats as a missing manifest.
    fn configuration_source_status(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<brokk_bifrost_python::declarations::PythonImportRootConfigSource<'_>> {
        use brokk_bifrost_python::declarations::PythonImportRootConfigSource;
        Ok(match self.read(path) {
            Some(Some(bytes)) => {
                match brokk_bifrost_python::declarations::decode_python_packaging_manifest(
                    path, bytes,
                ) {
                    Ok(source) => {
                        PythonImportRootConfigSource::Present(std::borrow::Cow::Owned(source))
                    }
                    Err(_) => PythonImportRootConfigSource::Unavailable,
                }
            }
            Some(None) => PythonImportRootConfigSource::Absent,
            None => PythonImportRootConfigSource::Unavailable,
        })
    }
}

/// Run the typed import-root selection over one evidence reader and check the
/// error cell before accepting `Selected`. `Err` is an operational failure: a
/// store error or a cancellation an evidence read raised. A deterministic
/// unknown stays an `Ok(Unknown(..))`.
pub(super) fn python_import_root_outcome(
    file: &ProjectFile,
    inputs: &PythonImportRootInputs<'_>,
) -> Result<brokk_bifrost_python::declarations::PythonImportRootOutcome, std::io::Error> {
    let outcome = brokk_bifrost_python::declarations::python_import_root_selection_typed(
        file.root(),
        file.rel_path(),
        inputs,
    );
    match inputs.error.borrow_mut().take() {
        Some(error) => Err(error),
        None => Ok(outcome),
    }
}

impl PythonAdapter {
    fn module_components(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Vec<String>> {
        use brokk_bifrost_python::declarations::{
            PythonImportRootOutcome, python_module_components_from_name,
            python_module_components_from_root,
        };
        if let Some(name) = self.project().selected_module_name(file)? {
            return python_module_components_from_name(file, &name).ok_or_else(|| {
                brokk_bifrost_analysis::analyzer::store::StoreError::corrupt(format!(
                    "published Python module {name:?} is not a suffix of its mounted path {:?}",
                    file.rel_path()
                ))
            });
        }
        match Self::project_import_root_outcome(self.project(), file)? {
            PythonImportRootOutcome::Selected(selection) => Ok(python_module_components_from_root(
                file,
                &selection.canonical,
            )),
            PythonImportRootOutcome::Unknown(unknown) => Err(
                brokk_bifrost_analysis::analyzer::store::StoreError::unresolved_anchor(format!(
                    "Python import root unavailable: {unknown:?}"
                )),
            ),
        }
    }

    fn selected_read_store_error(
        error: std::io::Error,
    ) -> brokk_bifrost_analysis::analyzer::store::StoreError {
        error
            .get_ref()
            .and_then(|source| {
                source.downcast_ref::<brokk_bifrost_analysis::analyzer::store::StoreError>()
            })
            .cloned()
            .unwrap_or_else(|| error.into())
    }

    fn project_import_root_outcome(
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_python::declarations::PythonImportRootOutcome,
    > {
        let path_kind = |path: &std::path::Path| {
            use brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus;
            project
                .selected_configuration_coordinate_status(path)
                .map(|status| status.map(SelectedCoordinateStatus::path_kind))
        };
        let bytes = |path: &std::path::Path| project.selected_configuration_bytes(path);
        let inputs = PythonImportRootInputs {
            path_kind: &path_kind,
            bytes: &bytes,
            error: Default::default(),
        };
        python_import_root_outcome(file, &inputs).map_err(Self::selected_read_store_error)
    }

    fn module_components_with_conn(
        &self,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Vec<String>> {
        Self::project_module_components_with_conn(self.project(), conn, file)
    }

    pub(super) fn project_module_components_with_conn(
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Vec<String>> {
        if let Some(name) = project.selected_module_name_with_conn(conn, file)? {
            return brokk_bifrost_python::declarations::python_module_components_from_name(
                file, &name,
            )
            .ok_or_else(|| {
                brokk_bifrost_analysis::analyzer::store::StoreError::corrupt(format!(
                    "published Python module {name:?} is not a suffix of its mounted path {:?}",
                    file.rel_path()
                ))
            });
        }
        // Empty package files and unpublished mounts still need the selected
        // packaging inputs. Both paths must use the caller's existing read.
        let path_kind = |path: &std::path::Path| {
            project.selected_configuration_unavailable_kind_with_conn(conn, path)
        };
        let bytes =
            |path: &std::path::Path| project.selected_configuration_bytes_with_conn(conn, path);
        let inputs = PythonImportRootInputs {
            path_kind: &path_kind,
            bytes: &bytes,
            error: Default::default(),
        };
        match python_import_root_outcome(file, &inputs) {
            Err(error) => Err(Self::selected_read_store_error(error)),
            Ok(brokk_bifrost_python::declarations::PythonImportRootOutcome::Selected(
                selection,
            )) => Ok(
                brokk_bifrost_python::declarations::python_module_components_from_root(
                    file,
                    &selection.canonical,
                ),
            ),
            Ok(brokk_bifrost_python::declarations::PythonImportRootOutcome::Unknown(unknown)) => {
                Err(
                    brokk_bifrost_analysis::analyzer::store::StoreError::unresolved_anchor(
                        format!("Python import root unavailable: {unknown:?}"),
                    ),
                )
            }
        }
    }
    fn synthesize_module(
        source: &str,
        state: &mut brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState,
        module: Option<CodeUnit>,
    ) {
        let Some(module) = module else {
            return;
        };
        state.top_level_declarations.insert(0, module.clone());
        state.declarations.insert(module.clone());
        state.ranges.entry(module.clone()).or_default().push(
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::full_source_range(source),
        );
        let module_children: Vec<_> = state
            .top_level_declarations
            .iter()
            .filter(|unit| !unit.is_module() && !unit.is_file_scope())
            .filter(|unit| !unit.short_name().contains(['.', '$']))
            .cloned()
            .collect();
        if !module_children.is_empty() {
            state.children.insert(module, module_children);
        }
    }
}

impl LanguageAdapter for PythonAdapter {
    fn resolve_package_anchor_with_path_module(
        &self,
        anchor: brokk_bifrost_core::analyzer::model::PackageAnchor,
        content_qualifier: &str,
        file: &ProjectFile,
        path_module: Option<&CodeUnit>,
    ) -> Option<brokk_bifrost_core::analyzer::fq_name::FqName> {
        if anchor == (brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 })
            && let Some(unit) = path_module
        {
            return Some(unit.fq().clone());
        }
        self.resolve_package_anchor(anchor, content_qualifier, file)
    }

    fn workspace_file_package_anchor(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::model::PackageAnchor> {
        // The subprocess upgrade test writes a real pre-hook projection.
        #[cfg(test)]
        if std::env::var_os("BIFROST_18986_OLD_ROOT").is_some() {
            return None;
        }
        Some(brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 })
    }
    // #8580: Python lowering reads inputs outside the file, so parse-time publication is unavailable.
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        None
    }

    fn for_project(
        &self,
        project: std::sync::Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
    ) -> Option<Self> {
        Some(Self {
            project: Some(project),
        })
    }

    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        brokk_bifrost_python::adapter::PYTHON_LINE_DATA_KINDS
    }

    /// Relative to `brokk-bifrost-python`'s crate root: the `.scm` assets moved
    /// with the language knowledge and are embedded there.
    fn query_directory(&self) -> &'static str {
        PYTHON_QUERY_DIRECTORY
    }

    fn file_extension(&self) -> &'static str {
        PYTHON_FILE_EXTENSION
    }

    fn persisted_content_qualifier_supports_substring_search(&self) -> bool {
        false
    }

    /// Every Python declaration is packaged by the module its file backs, so
    fn contains_tests(
        &self,
        _file: &ProjectFile,
        source: &str,
        tree: &Tree,
        _parsed: &brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
    ) -> bool {
        python_tree_contains_tests(tree.root_node(), source)
    }

    fn parse_file(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
    ) -> brokk_bifrost_core::analyzer::parsed_file::ParsedFile {
        parse_python_file(self.project(), file, source, tree)
    }

    fn cognitive_complexity_config(&self) -> Option<&'static cognitive_complexity::Config> {
        Some(&PYTHON_COGNITIVE_CONFIG)
    }
}

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter for PythonAdapter {
    fn content_only_declaration(&self, unit: &CodeUnit) -> bool {
        !unit.is_module() && !unit.is_file_scope() && unit.package_segment_count() == 0
    }

    fn content_only_persisted_unit_fq(
        &self,
        unit: &CodeUnit,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::PersistedUnitFq> {
        if unit.is_module() || unit.is_file_scope() || unit.package_segment_count() != 0 {
            return None;
        }
        Some(brokk_bifrost_analysis::analyzer::store::PersistedUnitFq {
            anchor: Some(brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 }),
            package_tail_segments: 0,
            tail: unit.fq().clone(),
        })
    }
    fn source_fact_writer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind> {
        Some(brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind::Python)
    }
    fn python_source_facts_version(&self) -> Option<i64> {
        Some(brokk_bifrost_core::analyzer::python_facts::PYTHON_SOURCE_FACTS_VERSION)
    }
    fn language(&self) -> Language {
        Language::Python
    }
    fn storage_content_qualifier(&self, _code_unit: &CodeUnit, _content_qualifier: &str) -> String {
        String::new()
    }
    fn storage_file_content_qualifier(&self, _package_name: &str) -> String {
        String::new()
    }
    fn hydrate_content_qualifier(
        &self,
        _content_qualifier: &str,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<String> {
        Ok(self.module_components(file)?.join("."))
    }
    fn hydrate_content_qualifier_with_conn(
        &self,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        _content_qualifier: &str,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<String> {
        Ok(self.module_components_with_conn(conn, file)?.join("."))
    }
    fn hydrate_package_anchor(
        &self,
        anchor: brokk_bifrost_core::analyzer::model::PackageAnchor,
        qualifier: &str,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<brokk_bifrost_core::analyzer::fq_name::FqName>,
    > {
        if anchor == (brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 })
            && let Some(name) = self.project().selected_module_name(file)?
        {
            let components =
                brokk_bifrost_python::declarations::python_module_components_from_name(file, &name)
                    .ok_or_else(|| brokk_bifrost_analysis::analyzer::store::StoreError::corrupt(
                        format!("published Python module {name:?} is not a suffix of its mounted path {:?}", file.rel_path()),
                    ))?;
            return Ok(Some(
                brokk_bifrost_core::analyzer::fq_name::FqName::from_package_components(&components),
            ));
        }
        if anchor == (brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 }) {
            return self.module_components(file).map(|components| {
                Some(
                    brokk_bifrost_core::analyzer::fq_name::FqName::from_package_components(
                        &components,
                    ),
                )
            });
        }
        Ok(self.resolve_package_anchor(anchor, qualifier, file))
    }
    fn hydrate_package_anchor_with_conn(
        &self,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        anchor: brokk_bifrost_core::analyzer::model::PackageAnchor,
        qualifier: &str,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<brokk_bifrost_core::analyzer::fq_name::FqName>,
    > {
        if anchor == (brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 }) {
            let components = self.module_components_with_conn(conn, file)?;
            return Ok(Some(
                brokk_bifrost_core::analyzer::fq_name::FqName::from_package_components(&components),
            ));
        }
        Ok(self.resolve_package_anchor(anchor, qualifier, file))
    }
    fn default_package_anchor(&self) -> Option<brokk_bifrost_core::analyzer::model::PackageAnchor> {
        Some(brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 })
    }
    fn resolve_package_anchor(
        &self,
        anchor: brokk_bifrost_core::analyzer::model::PackageAnchor,
        _content_qualifier: &str,
        file: &ProjectFile,
    ) -> Option<brokk_bifrost_core::analyzer::fq_name::FqName> {
        match anchor {
            brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 } => {
                match self.module_components(file) {
                    Ok(components) => Some(
                        brokk_bifrost_core::analyzer::fq_name::FqName::from_package_components(
                            &components,
                        ),
                    ),
                    Err(error) if error.is_unresolved_anchor() => None,
                    Err(error) => {
                        tracing::warn!(file = %file.rel_path().display(), %error, "Python package anchor read failed");
                        None
                    }
                }
            }
            _ => None,
        }
    }
    fn should_persist_code_unit(&self, code_unit: &CodeUnit) -> bool {
        brokk_bifrost_analysis::analyzer::common::should_persist_code_unit(code_unit)
    }
    fn synthesize_hydrated_units(
        &self,
        file: &ProjectFile,
        source: &str,
        state: &mut brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        let module = match self.hydrate_path_synthetic_module_unit(file) {
            Ok(module) => module,
            Err(error) if error.is_unresolved_anchor() => None,
            Err(error) => return Err(error),
        };
        Self::synthesize_module(source, state, module);
        Ok(())
    }
    fn synthesize_hydrated_units_with_conn(
        &self,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        file: &ProjectFile,
        source: &str,
        state: &mut brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        let module = match self.hydrate_path_synthetic_module_unit_with_conn(conn, file) {
            Ok(module) => module,
            Err(error) if error.is_unresolved_anchor() => None,
            Err(error) => return Err(error),
        };
        Self::synthesize_module(source, state, module);
        Ok(())
    }
    fn withheld_module_terminals<'a>(&self, file: &'a ProjectFile) -> [Option<&'a str>; 2] {
        let path = file.rel_path();
        let stem = path.file_stem().and_then(|name| name.to_str());
        let package = (stem == Some("__init__"))
            .then(|| {
                path.parent()
                    .and_then(|dir| dir.file_name())
                    .and_then(|name| name.to_str())
            })
            .flatten();
        [stem, package]
    }

    fn withheld_declaration_identity(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<brokk_bifrost_analysis::analyzer::store::WithheldDeclarationIdentity>,
    > {
        use brokk_bifrost_python::declarations::PythonImportRootOutcome;
        let PythonImportRootOutcome::Unknown(unknown) =
            Self::project_import_root_outcome(self.project(), file)?
        else {
            return Ok(None);
        };
        Ok(Some(
            brokk_bifrost_analysis::analyzer::store::WithheldDeclarationIdentity {
                input_path: Some(
                    brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                        &unknown.manifest,
                    ),
                ),
                detail: Some(format!("{:?}", unknown.cause)),
            },
        ))
    }

    fn withheld_identity_probe<'a>(
        &'a self,
    ) -> brokk_bifrost_analysis::analyzer::store::language_adapter::WithheldIdentityProbe<'a> {
        use brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus;
        use brokk_bifrost_core::hash::HashMap;
        use brokk_bifrost_python::declarations::{
            PythonImportRootConfigSource, PythonImportRootOutcome, PythonImportRootUnknownCause,
            PythonMarkerPresence, decode_python_packaging_manifest, parse_python_packaging_roots,
            python_import_root_selection_typed,
        };
        use std::cell::RefCell;
        use std::path::{Path, PathBuf};

        enum CachedManifest {
            Absent,
            Unavailable,
            Present(Result<Vec<String>, PythonImportRootUnknownCause>),
        }

        struct CachedInputs<'a> {
            project: &'a dyn brokk_bifrost_core::analyzer::project::Project,
            manifests: &'a RefCell<HashMap<PathBuf, CachedManifest>>,
            markers: &'a RefCell<HashMap<PathBuf, PythonMarkerPresence>>,
            error: RefCell<Option<std::io::Error>>,
        }

        impl CachedInputs<'_> {
            fn read_bytes(&self, path: &Path) -> Option<Option<Vec<u8>>> {
                match self.project.selected_configuration_bytes(path) {
                    Ok(bytes) => Some(bytes),
                    Err(error) => {
                        if error.get_ref().is_some_and(|source| {
                            source.is::<brokk_bifrost_analysis::analyzer::store::StoreError>()
                        }) {
                            *self.error.borrow_mut() = Some(error);
                        }
                        None
                    }
                }
            }
        }

        impl brokk_bifrost_python::declarations::PythonImportRootInputs for CachedInputs<'_> {
            fn contains(&self, path: &Path) -> bool {
                matches!(self.marker_presence(path), PythonMarkerPresence::Present)
            }
            fn marker_presence(&self, path: &Path) -> PythonMarkerPresence {
                if let Some(&presence) = self.markers.borrow().get(path) {
                    return presence;
                }
                let presence = match self
                    .project
                    .selected_configuration_coordinate_status(path)
                    .map(|status| status.map(SelectedCoordinateStatus::path_kind))
                {
                    Ok(path_kind) => selected_marker_presence(path_kind, || self.read_bytes(path)),
                    Err(error) => {
                        *self.error.borrow_mut() = Some(error);
                        PythonMarkerPresence::Unavailable
                    }
                };
                if self.error.borrow().is_none() {
                    self.markers
                        .borrow_mut()
                        .insert(path.to_path_buf(), presence);
                }
                presence
            }
            fn configuration_source(
                &self,
                path: &Path,
            ) -> std::io::Result<Option<std::borrow::Cow<'_, str>>> {
                match self.read_bytes(path) {
                    Some(Some(bytes)) => decode_python_packaging_manifest(path, bytes)
                        .map(|source| Some(std::borrow::Cow::Owned(source))),
                    Some(None) => Ok(None),
                    None => Err(std::io::Error::other(
                        "selected Python configuration unavailable",
                    )),
                }
            }
            fn configuration_source_status(
                &self,
                path: &Path,
            ) -> std::io::Result<PythonImportRootConfigSource<'_>> {
                if let Some(entry) = self.manifests.borrow().get(path) {
                    return Ok(match entry {
                        CachedManifest::Absent => PythonImportRootConfigSource::Absent,
                        CachedManifest::Unavailable => PythonImportRootConfigSource::Unavailable,
                        CachedManifest::Present(_) => {
                            PythonImportRootConfigSource::Present(std::borrow::Cow::Borrowed(""))
                        }
                    });
                }
                let entry = match self.read_bytes(path) {
                    Some(Some(bytes)) => match decode_python_packaging_manifest(path, bytes) {
                        Ok(source) => {
                            CachedManifest::Present(parse_python_packaging_roots(path, &source))
                        }
                        Err(_) => CachedManifest::Unavailable,
                    },
                    Some(None) => CachedManifest::Absent,
                    None => CachedManifest::Unavailable,
                };
                let status = match &entry {
                    CachedManifest::Absent => PythonImportRootConfigSource::Absent,
                    CachedManifest::Unavailable => PythonImportRootConfigSource::Unavailable,
                    CachedManifest::Present(_) => {
                        PythonImportRootConfigSource::Present(std::borrow::Cow::Borrowed(""))
                    }
                };
                if self.error.borrow().is_none() {
                    self.manifests
                        .borrow_mut()
                        .insert(path.to_path_buf(), entry);
                }
                Ok(status)
            }
            fn configuration_roots(
                &self,
                path: &Path,
                source: &str,
            ) -> Result<Vec<String>, PythonImportRootUnknownCause> {
                if let Some(CachedManifest::Present(roots)) = self.manifests.borrow().get(path) {
                    return roots.clone();
                }
                parse_python_packaging_roots(path, source)
            }
        }

        let project = self.project();
        let manifests = RefCell::new(HashMap::default());
        let markers = RefCell::new(HashMap::default());
        let mut by_dir: HashMap<
            PathBuf,
            Option<brokk_bifrost_analysis::analyzer::store::WithheldDeclarationIdentity>,
        > = HashMap::default();
        Box::new(move |file| {
            let dir = file.rel_path().parent().unwrap_or_else(|| Path::new(""));
            if dir.as_os_str().is_empty() {
                return Ok(None);
            }
            if let Some(cached) = by_dir.get(dir) {
                return Ok(cached.clone());
            }
            let inputs = CachedInputs {
                project,
                manifests: &manifests,
                markers: &markers,
                error: RefCell::new(None),
            };
            let outcome = python_import_root_selection_typed(file.root(), file.rel_path(), &inputs);
            if let Some(error) = inputs.error.into_inner() {
                return Err(Self::selected_read_store_error(error));
            }
            let withheld = match outcome {
                PythonImportRootOutcome::Selected(_) => None,
                PythonImportRootOutcome::Unknown(unknown) => Some(
                    brokk_bifrost_analysis::analyzer::store::WithheldDeclarationIdentity {
                        input_path: Some(
                            brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                                &unknown.manifest,
                            ),
                        ),
                        detail: Some(format!("{:?}", unknown.cause)),
                    },
                ),
            };
            by_dir.insert(dir.to_path_buf(), withheld.clone());
            Ok(withheld)
        })
    }

    fn missing_path_module_is_unresolved(&self) -> bool {
        true
    }

    fn path_synthetic_module_unit(&self, file: &ProjectFile) -> Option<CodeUnit> {
        match self.module_components(file) {
            Ok(components) => brokk_bifrost_python::declarations::module_code_unit_from_components(
                file,
                &components,
            ),
            Err(error) if error.is_unresolved_anchor() => None,
            Err(error) => {
                tracing::warn!(file = %file.rel_path().display(), %error, "Python path module read failed");
                None
            }
        }
    }
    fn path_synthetic_module_from_published_name(
        &self,
        file: &ProjectFile,
        name: &str,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<CodeUnit>> {
        brokk_bifrost_python::declarations::module_code_unit_from_name(file, name)
            .map(Some)
            .ok_or_else(|| {
                brokk_bifrost_analysis::analyzer::store::StoreError::corrupt(format!(
                    "published Python module {name:?} is not a suffix of its mounted path {:?}",
                    file.rel_path()
                ))
            })
    }
    fn hydrate_path_synthetic_module_unit(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<CodeUnit>> {
        match self.project().selected_module_name(file)? {
            Some(name) => self.path_synthetic_module_from_published_name(file, &name),
            None => match self.module_components(file) {
                Ok(components) => Ok(
                    brokk_bifrost_python::declarations::module_code_unit_from_components(
                        file,
                        &components,
                    ),
                ),
                Err(error) => Err(error),
            },
        }
    }
    fn hydrate_path_synthetic_module_unit_with_conn(
        &self,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<CodeUnit>> {
        match self.module_components_with_conn(conn, file) {
            Ok(components) => Ok(
                brokk_bifrost_python::declarations::module_code_unit_from_components(
                    file,
                    &components,
                ),
            ),
            Err(error) => Err(error),
        }
    }
    fn has_path_synthetic_module_units(&self) -> bool {
        true
    }
    fn requires_source_declaration_metadata_bridges(&self) -> bool {
        true
    }
    fn produces_canonical_source_facts(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod published_module_read_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::QueryScope;
    use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;
    use brokk_bifrost_core::analyzer::model::PackageAnchor;
    use brokk_bifrost_core::analyzer::project::{Project, TestProject};
    use std::collections::BTreeSet;
    use std::path::Path;

    struct PublishedModuleProject {
        inner: TestProject,
        name: Option<&'static str>,
        probes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Project for PublishedModuleProject {
        fn root(&self) -> &Path {
            self.inner.root()
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.inner.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.inner.all_files()
        }
        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.inner.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.probes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.file_by_rel_path(path)
        }
        fn observe_rel_path(
            &self,
            path: &Path,
        ) -> brokk_bifrost_core::analyzer::project_reads::PathObservation {
            self.probes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.observe_rel_path(path)
        }
        fn lookup_literal(
            &self,
            path: &Path,
        ) -> (
            Option<ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            self.probes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.lookup_literal(path)
        }
        fn selected_module_name(&self, _file: &ProjectFile) -> std::io::Result<Option<String>> {
            self.name.map(|name| Some(name.to_owned())).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "selected module read denied",
                )
            })
        }
    }

    #[test]
    fn declaration_free_files_publish_module_anchors() {
        use crate::analyzer::python::PythonAnalyzer;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, WorkspaceAnalyzer, multi_analyzer::resolve_analyzer,
        };
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("pkg/__init__.py", "from .hub import value\n")
            .file("pkg/empty/__init__.py", "")
            .file("pkg/plain.py", "# no declarations\n")
            .file("pkg/broken.py", "from .hub import (\n")
            .file("pkg/hub.py", "value = 1\n")
            .build();
        let probes = Arc::new(AtomicUsize::new(0));
        let project = Arc::new(PublishedModuleProject {
            inner: fixture.project().clone(),
            name: None,
            probes: Arc::clone(&probes),
        });
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, Default::default()).unwrap();
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        probes.store(0, Ordering::Relaxed);
        for (path, name) in [
            ("pkg/__init__.py", "pkg"),
            ("pkg/empty/__init__.py", "pkg.empty"),
            ("pkg/plain.py", "pkg.plain"),
            ("pkg/broken.py", "pkg.broken"),
        ] {
            assert_eq!(
                python
                    .inner
                    .adapter()
                    .project()
                    .selected_module_name(&fixture.file(path))
                    .unwrap()
                    .as_deref(),
                Some(name),
                "{path}"
            );
        }
        let modules = python.inner.path_synthetic_modules_for_test().unwrap();
        assert_eq!(
            probes.load(Ordering::Relaxed),
            0,
            "module hydration must not probe packaging roots"
        );
        assert_eq!(
            python.inner.path_synthetic_module_hydrations_for_test(),
            modules.len()
        );
        assert_eq!(
            brokk_bifrost_python::imports::resolve_python_module_specifier(
                python.inner.adapter().project(),
                &fixture.file("pkg/__init__.py"),
                ".hub"
            ),
            Some("pkg.hub".to_owned())
        );
        assert_eq!(
            probes.load(Ordering::Relaxed),
            0,
            "relative imports must not probe packaging roots"
        );
        for name in ["pkg", "pkg.empty", "pkg.plain", "pkg.broken"] {
            assert_eq!(
                modules.iter().filter(|unit| unit.fq_name() == name).count(),
                1,
                "{name}"
            );
        }
        assert!(scope.store_error().is_none(), "{:?}", scope.store_error());
        assert!(scope.captured_read_incompleteness().is_empty());
    }

    #[test]
    fn declaration_anchor_survives_edits_and_move() {
        use crate::analyzer::python::PythonAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_identity::{HostExternalContext, TreeScope};
        use brokk_bifrost_analysis::analyzer::{
            WorkspaceAnalyzer, multi_analyzer::resolve_analyzer,
        };
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_analysis::revision_input::tree_builder::{
            SyntheticTreeBuilder, TreeChange,
        };
        use std::sync::Arc;
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("pkg/__init__.py", "")
            .file("pkg/item.py", "# empty\n")
            .build();
        let mut workspace = fixture.workspace_analyzer(Default::default());
        let file = fixture.file("pkg/item.py");
        let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let changes = [
            ("pkg/__init__.py", ""),
            ("pkg/item.py", "def item(): pass\n"),
        ]
        .into_iter()
        .map(|(path, source)| TreeChange::UpsertBytes {
            rel_path: path.into(),
            bytes: source.as_bytes().to_vec(),
            mode: 0o100644,
        })
        .collect::<Vec<_>>();
        let tree = SyntheticTreeBuilder::build(&objects, None, &changes).unwrap();
        let image: Arc<dyn Project> = Arc::new(
            RevisionImageProject::from_tree(
                objects,
                tree,
                fixture.root().to_path_buf(),
                TreeScope::Whole,
                HostExternalContext {
                    host_root: Some(fixture.root().to_path_buf()),
                    ..Default::default()
                },
                Vec::new(),
                None,
            )
            .unwrap(),
        );
        let overlay_base = fixture.workspace_analyzer(Default::default());
        file.write("def item(): pass\n").unwrap();
        let overlay = overlay_base.update(&BTreeSet::from([file.clone()]));
        let fresh_image =
            WorkspaceAnalyzer::build_ephemeral_footgun(image, Default::default()).unwrap();
        let modules = |workspace: &WorkspaceAnalyzer| {
            let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
            let mut names = python
                .inner
                .fetch_file_state(&file)
                .unwrap()
                .declarations
                .iter()
                .map(CodeUnit::fq_name)
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        assert_eq!(modules(&overlay), modules(&fresh_image));
        assert!(modules(&overlay).contains(&"pkg.item".to_owned()));
        drop(overlay);
        for source in ["def item(): pass\n", "# empty again\n"] {
            file.write(source).unwrap();
            workspace = workspace.update(&BTreeSet::from([file.clone()]));
            let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
            assert_eq!(
                python
                    .inner
                    .adapter()
                    .project()
                    .selected_module_name(&file)
                    .unwrap()
                    .as_deref(),
                Some("pkg.item")
            );
            let modules = python.inner.path_synthetic_modules_for_test().unwrap();
            assert_eq!(
                modules
                    .iter()
                    .filter(|unit| unit.fq_name() == "pkg.item")
                    .count(),
                1
            );
        }
        let moved = fixture.file("pkg/moved.py");
        std::fs::rename(file.abs_path(), moved.abs_path()).unwrap();
        workspace = workspace.update(&BTreeSet::from([file, moved.clone()]));
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        assert_eq!(
            python
                .inner
                .adapter()
                .project()
                .selected_module_name(&moved)
                .unwrap()
                .as_deref(),
            Some("pkg.moved")
        );
        let modules = python.inner.path_synthetic_modules_for_test().unwrap();
        assert_eq!(
            modules
                .iter()
                .filter(|unit| unit.fq_name() == "pkg.moved")
                .count(),
            1
        );
        assert!(modules.iter().all(|unit| unit.fq_name() != "pkg.item"));
        let fresh = fixture.workspace_analyzer(Default::default());
        let fresh_python = resolve_analyzer::<PythonAnalyzer>(fresh.analyzer()).unwrap();
        let mut current = modules.iter().map(CodeUnit::fq_name).collect::<Vec<_>>();
        let mut expected = fresh_python
            .inner
            .path_synthetic_modules_for_test()
            .unwrap()
            .iter()
            .map(CodeUnit::fq_name)
            .collect::<Vec<_>>();
        current.sort();
        expected.sort();
        assert_eq!(current, expected);
    }

    #[test]
    fn declaration_free_anchor_upgrades_a_warm_store() {
        use crate::analyzer::python::PythonAnalyzer;
        use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        use std::sync::Arc;

        fn open(root: &Path, db: &Path) -> WorkspaceAnalyzer {
            let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Python));
            let store = Arc::new(AnalyzerStore::open_persistent(db).unwrap());
            let context = store_context_from_store(project.as_ref(), store, false);
            WorkspaceAnalyzer::build_with_store_context_for_test(
                project,
                Default::default(),
                context,
            )
            .unwrap()
        }
        fn name(workspace: &WorkspaceAnalyzer, file: &ProjectFile) -> Option<String> {
            let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
            python
                .inner
                .adapter()
                .project()
                .selected_module_name(file)
                .unwrap()
        }
        if let Some(root) = std::env::var_os("BIFROST_18986_OLD_ROOT") {
            let root = std::path::PathBuf::from(root);
            let db = std::path::PathBuf::from(std::env::var_os("BIFROST_18986_OLD_DB").unwrap());
            let workspace = open(&root, &db);
            assert_eq!(
                name(&workspace, &ProjectFile::new(root, "pkg/empty.py")),
                None
            );
            return;
        }
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("pkg/__init__.py", "")
            .file("pkg/empty.py", "from .hub import value\n")
            .file("pkg/hub.py", "value = 1\n")
            .build();
        let dbdir = tempfile::tempdir().unwrap();
        let db = dbdir.path().join("warm.db");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "analyzer::python::adapter::published_module_read_tests::declaration_free_anchor_upgrades_a_warm_store"])
            .env("BIFROST_18986_OLD_ROOT", fixture.root())
            .env("BIFROST_18986_OLD_DB", &db)
            .output().unwrap();
        assert!(
            child.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let warm = open(fixture.root(), &db);
        let fresh = fixture.workspace_analyzer(Default::default());
        for path in ["pkg/__init__.py", "pkg/empty.py", "pkg/hub.py"] {
            let file = fixture.file(path);
            assert_eq!(name(&warm, &file), name(&fresh, &file), "{path}");
            assert!(name(&warm, &file).is_some(), "{path}");
        }
    }

    #[test]
    fn path_module_set_reconstructs_src_layout_packages_and_root_initializer() {
        use crate::analyzer::python::PythonAnalyzer;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, multi_analyzer::resolve_analyzer,
        };
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file(
                "setup.py",
                "from setuptools import setup\nsetup(packages=['pkg'], package_dir={'': 'src'})\n",
            )
            .file("src/__init__.py", "# import-root initializer\n")
            .file("src/pkg/__init__.py", "from .module import Item\n")
            .file("src/pkg/module.py", "class Item: pass\n")
            .build();
        for _ in 0..2 {
            let workspace = fixture.workspace_analyzer(Default::default());
            let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
            let analyzer = &python.inner;
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            let kept = analyzer
                .path_synthetic_modules_named_for_test("module")
                .unwrap();
            assert_eq!(
                kept.iter().map(CodeUnit::fq_name).collect::<Vec<_>>(),
                ["pkg.module"]
            );
            assert_eq!(analyzer.path_synthetic_module_hydrations_for_test(), 1);
            let modules = analyzer.path_synthetic_modules_for_test().unwrap();
            let mut names = modules.iter().map(CodeUnit::fq_name).collect::<Vec<_>>();
            names.sort();
            assert_eq!(names, ["__init__", "pkg", "pkg.module", "setup"]);
            assert!(scope.store_error().is_none(), "{:?}", scope.store_error());
            assert!(scope.captured_read_incompleteness().is_empty());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7347: Python hydration hooks nested a read on the single connection store; #19104: import reads failed on corrupt package identity; #19758: checked imports failed on corrupt package identity"
    )]
    fn python_store_hydration_on_pooled_store() {
        // This regression now runs on the pooled store.
        use super::super::PythonAnalyzer;
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
        use brokk_bifrost_core::hash::HashMap;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;

        let source =
            "from .other import value\nclass Widget:\n    def render(self): return value\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "pyproject.toml",
                "[tool.setuptools.packages.find]\nwhere = ['src']\n",
            )
            .file("src/pkg/__init__.py", "")
            .file("src/pkg/tool.py", source)
            .file("src/pkg/other.py", "value = 1\n")
            .file("src/pkg/empty/__init__.py", "")
            .file("src/__init__.py", "")
            .build();
        let context = store_context_from_store(
            project.project_dyn().as_ref(),
            std::sync::Arc::new(AnalyzerStore::open_ephemeral().unwrap()),
            false,
        );
        let store = context.store.clone();
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            project.project_dyn(),
            Default::default(),
            context,
        )
        .unwrap();
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let adapter = python.inner.adapter();
        let file = project.file("src/pkg/tool.py");
        let oid = python.inner.resolve_live_oid_for_file(&file).unwrap();
        let generation = store.current_generation("python").unwrap();
        let entries = [(file.clone(), oid)];
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python");
        let keyed = [(file.clone(), key.clone())];
        let generations = HashMap::from_iter([("python".to_owned(), generation)]);
        // A corrupt selected module is relevant to package identity, not the
        // import rows of the same parsed blob.
        let corrupt_adapter = PythonAdapter {
            project: Some(std::sync::Arc::new(PublishedModuleProject {
                inner: TestProject::new(project.project_dyn().root(), Language::Python),
                name: Some("other.tool"),
                probes: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            })),
        };
        assert_eq!(
            store
                .hydrate_import_infos_by_key(&keyed, &generations, &corrupt_adapter)
                .unwrap()[&file]
                .len(),
            1
        );
        assert!(
            store
                .hydrate_import_facts_by_key(&keyed, &generations, &corrupt_adapter)
                .unwrap_err()
                .is_corrupt()
        );
        // #19758: checked imports do not consult the corrupt selected module,
        // but package facts must still report the corruption.
        let mut corrupt_inner = python.inner.clone();
        corrupt_inner.adapter = std::sync::Arc::new(corrupt_adapter);
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(python);
        assert_eq!(
            corrupt_inner
                .import_info_of_checked(scope.token(), &file)
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .hydrate_canonical_import_facts_by_key(
                    &keyed,
                    &generations,
                    corrupt_inner.adapter(),
                )
                .unwrap_err()
                .is_corrupt()
        );
        let sources = HashMap::from_iter([(file.clone(), source.to_owned())]);
        let disk_root = tempfile::tempdir().unwrap();
        let disk_context = store_context_from_store(
            project.project_dyn().as_ref(),
            std::sync::Arc::new(
                AnalyzerStore::open_persistent(&disk_root.path().join("control.db")).unwrap(),
            ),
            false,
        );
        let disk_store = disk_context.store.clone();
        let disk_workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            project.project_dyn(),
            Default::default(),
            disk_context,
        )
        .unwrap();
        let disk_python = resolve_analyzer::<PythonAnalyzer>(disk_workspace.analyzer()).unwrap();
        let disk_generation = disk_store.current_generation("python").unwrap();
        let disk_imports = disk_store
            .hydrate_import_facts_by_key(
                &keyed,
                &HashMap::from_iter([("python".to_owned(), disk_generation)]),
                disk_python.inner.adapter(),
            )
            .unwrap();
        for imports in [
            store
                .hydrate_import_facts_by_key(&keyed, &generations, adapter)
                .unwrap(),
            store
                .hydrate_canonical_import_facts_by_key(&keyed, &generations, adapter)
                .unwrap(),
        ] {
            assert_eq!(
                imports[&file].package_name,
                disk_imports[&file].package_name
            );
            assert_eq!(imports[&file].package_name, "pkg.tool");
            assert_eq!(imports[&file].imports.len(), 1);
        }
        let single = store
            .hydrate_file_state_with_source(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                generation,
                adapter,
                &file,
                source,
            )
            .unwrap()
            .unwrap();
        let bulk = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .hydrate_file_states(&entries, &key, adapter, &sources)
            .unwrap();
        let keyed_states = store
            .hydrate_file_states_by_key(&keyed, &generations, adapter, &sources)
            .unwrap();
        for state in [&single, &bulk[&file], &keyed_states[&file]] {
            assert_eq!(state.package_name, "pkg.tool");
            assert!(
                state
                    .declarations
                    .iter()
                    .any(|unit| unit.fq_name() == "pkg.tool.Widget.render")
            );
            assert!(
                state
                    .declarations
                    .iter()
                    .any(|unit| unit.is_module() && unit.fq_name() == "pkg.tool")
            );
        }
        // Point and set queries hydrate both content declarations and path-only
        // module units while their relational read transaction is open.
        use brokk_bifrost_core::analyzer::{
            DefinitionLanguageScope, RelationalDefinitionQuery, RelationalDefinitionRequest,
            RelationalDefinitionValue,
        };
        let targets = [
            single
                .declarations
                .iter()
                .find(|unit| unit.is_module())
                .unwrap(),
            single
                .declarations
                .iter()
                .find(|unit| unit.fq_name() == "pkg.tool.Widget.render")
                .unwrap(),
        ];
        let requests = (0..128)
            .map(|ordinal| RelationalDefinitionRequest {
                ordinal,
                language_scope: DefinitionLanguageScope::Language(Language::Python),
                name: python.inner.relational_name_for_unit(targets[ordinal % 2]),
                query: RelationalDefinitionQuery::ExactName,
            })
            .collect::<Vec<_>>();
        for requests in [&requests[..2], &requests[..]] {
            let outcome = store
                .relational_definition_values(
                    adapter,
                    project.root(),
                    &generations,
                    &["python".to_owned()],
                    python.inner.selected_workspace_snapshots().as_ref(),
                    requests,
                    &brokk_bifrost_core::CancellationToken::default(),
                    &brokk_bifrost_analysis::analyzer::store::CandidateFqMemo::default(),
                    &mut |_| {},
                )
                .unwrap();
            use brokk_bifrost_store::analyzer::store::relational_query::RelationalStoreOutcome;
            let RelationalStoreOutcome::Complete { values, .. } = outcome else {
                panic!("uncancelled definition hydration must complete");
            };
            assert_eq!(values.len(), requests.len());
            for (index, value) in values.iter().enumerate() {
                let RelationalDefinitionValue::Definitions(units) = value else {
                    panic!("exact-name lookup must return definitions");
                };
                assert_eq!(units, &[targets[index % 2].clone()]);
            }
        }
        // Hydrate a mount without a published anchor after the disk config has
        // changed. The selected revision must still name it from retained src.
        project
            .file("pyproject.toml")
            .write("[tool.setuptools.packages.find]\nwhere = ['.']\n")
            .unwrap();
        let unpublished = project.file("src/pkg/unpublished.py");
        let mounted = store
            .hydrate_file_state_with_source(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                generation,
                adapter,
                &unpublished,
                source,
            )
            .unwrap()
            .unwrap();
        assert_eq!(mounted.package_name, "pkg.unpublished");
        assert!(
            mounted
                .declarations
                .iter()
                .any(|unit| unit.fq_name() == "pkg.unpublished.Widget.render")
        );
        for (path, name) in [
            ("src/pkg/empty/__init__.py", "pkg.empty"),
            ("src/__init__.py", "__init__"),
        ] {
            let empty = project.file(path);
            let empty_oid = python.inner.resolve_live_oid_for_file(&empty).unwrap();
            let empty_state = store
                .hydrate_file_state_with_source(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(empty_oid, "python"),
                    generation,
                    adapter,
                    &empty,
                    "",
                )
                .unwrap()
                .unwrap();
            assert_eq!(empty_state.package_name, name);
            assert!(
                empty_state
                    .declarations
                    .iter()
                    .any(|unit| unit.is_module() && unit.fq_name() == name)
            );
        }
        let summary = store
            .summary_file_projection(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                generation,
                adapter,
                &file,
                source,
            )
            .unwrap()
            .unwrap();
        assert!(
            summary
                .declarations
                .iter()
                .any(|unit| unit.fq_name() == "pkg.tool.Widget.render")
        );
        let enclosing = store
            .enclosing_declarations_for_file(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                generation,
                adapter,
                &file,
            )
            .unwrap()
            .unwrap();
        assert!(
            enclosing
                .iter()
                .any(|(unit, _)| unit.fq_name() == "pkg.tool.Widget.render")
        );
        assert!(
            store
                .type_aliases_for_file(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                    generation,
                    adapter,
                    &file
                )
                .unwrap()
                .unwrap()
                .is_empty()
        );
        let units =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .read_source_transaction("python", generation, |conn| {
                    brokk_bifrost_store::analyzer::store::read_source_unit_map(
                        conn,
                        &key,
                        adapter,
                        &file,
                        &|| true,
                    )
                })
                .unwrap()
                .unwrap();
        assert!(
            units
                .values()
                .any(|unit| unit.fq_name() == "pkg.tool.Widget.render")
        );
    }

    #[test]
    fn published_module_hydration_reports_read_failures_and_corrupt_names() {
        let root = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(root.path(), "pkg/tool.py");
        let probes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let adapter = |name| PythonAdapter {
            project: Some(std::sync::Arc::new(PublishedModuleProject {
                inner: TestProject::new(root.path(), Language::Python),
                name,
                probes: probes.clone(),
            })),
        };
        let failed = adapter(None);
        for error in [
            failed.hydrate_content_qualifier("", &file).unwrap_err(),
            failed
                .hydrate_package_anchor(PackageAnchor::OwnModule { pop: 0 }, "", &file)
                .unwrap_err(),
            failed
                .hydrate_path_synthetic_module_unit(&file)
                .unwrap_err(),
        ] {
            assert!(
                error.to_string().contains("selected module read denied"),
                "{error}"
            );
        }
        let corrupt = adapter(Some("other.tool"));
        for error in [
            corrupt
                .hydrate_package_anchor(PackageAnchor::OwnModule { pop: 0 }, "", &file)
                .unwrap_err(),
            corrupt
                .hydrate_path_synthetic_module_unit(&file)
                .unwrap_err(),
        ] {
            assert!(error.is_corrupt(), "{error:?}");
            assert!(error.to_string().contains("other.tool"), "{error}");
        }

        assert_eq!(
            probes.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "fallible store hydration must not fall back to probes"
        );
        let diagnostic = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(std::sync::Mutex::new(diagnostic.reopen().unwrap()))
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let valid = adapter(Some("pkg.tool"));
            for project in [valid.project(), corrupt.project(), failed.project()] {
                assert_eq!(
                    brokk_bifrost_python::imports::resolve_python_module_specifier(
                        project,
                        &file,
                        "external.provider"
                    ),
                    Some("external.provider".to_owned())
                );
                assert_eq!(
                    probes.load(std::sync::atomic::Ordering::Relaxed),
                    0,
                    "absolute imports must not probe the importing package"
                );
            }
            assert_eq!(
                brokk_bifrost_python::imports::resolve_python_module_specifier(
                    valid.project(),
                    &file,
                    ".sibling"
                ),
                Some("pkg.sibling".to_owned())
            );
            assert_eq!(
                probes.load(std::sync::atomic::Ordering::Relaxed),
                0,
                "consistent published identity must not probe"
            );
            for project in [corrupt.project(), failed.project()] {
                probes.store(0, std::sync::atomic::Ordering::Relaxed);
                assert_eq!(
                    brokk_bifrost_python::imports::resolve_python_module_specifier(
                        project, &file, ".sibling"
                    ),
                    Some("pkg.sibling".to_owned())
                );
                assert!(
                    probes.load(std::sync::atomic::Ordering::Relaxed) > 0,
                    "the infallible import boundary must actually run the existing probes"
                );
            }
        });
        let diagnostic = std::fs::read_to_string(diagnostic.path()).unwrap();
        assert_eq!(diagnostic.lines().count(), 2, "{diagnostic}");
        for field in [
            "WARN",
            "file=",
            "tool.py",
            "published_name=other.tool",
            "mounted_path=",
            "selected module read denied",
        ] {
            assert!(
                diagnostic.contains(field),
                "missing {field:?}: {diagnostic}"
            );
        }
    }
}

#[cfg(test)]
mod oversized_held_marker_tests {
    use super::PythonAdapter;
    use crate::analyzer::python::PythonAnalyzer;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::CancellationToken;
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
        SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
    };
    use brokk_bifrost_core::analyzer::Language;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: held Python reads preserve oversized marker presence without accepting oversized manifests"
    )]
    fn oversized_marker_and_manifest_have_distinct_held_read_meanings() {
        for oversized_manifest in [false, true] {
            let fixture = InlineTestProject::with_language(Language::Python)
                .file(
                    "src/pkg/__init__.py",
                    if oversized_manifest {
                        "# marker".to_owned()
                    } else {
                        "#".repeat(4 * 1024 * 1024 + 1)
                    },
                )
                .file("src/pkg/a.py", "class Foo: pass\n")
                .build();
            if oversized_manifest {
                std::fs::write(
                    fixture.root().join("pyproject.toml"),
                    vec![b' '; 4 * 1024 * 1024 + 1],
                )
                .unwrap();
            }
            let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                fixture.certified_project_dyn(),
                Default::default(),
            )
            .unwrap();
            crate::prepare_python_workspace_for_test(&workspace);
            let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
            let selected = workspace.dependency_discovery_project().unwrap();
            let store = workspace.store().unwrap();
            let concrete =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
            let snapshots = python.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
            let SelectedResolutionMountInventoryOutcome::Ready(inventory) = concrete
                .open_selected_resolution_mount_inventory(
                    python.inner.workspace_id(),
                    snapshots.as_ref(),
                    &languages,
                    &[],
                    &CancellationToken::new(),
                )
                .unwrap()
            else {
                panic!("Python selected inventory must be ready");
            };
            let reader = inventory
                .pinned_selection_reads()
                .expect("store inventory has a held reader");
            let overlay = fixture.file("src/pkg/overlay_only.py");
            let result = PythonAdapter::project_module_components_with_conn(
                selected.as_ref(),
                reader,
                &overlay,
            );
            if oversized_manifest {
                assert!(result.unwrap_err().is_unresolved_anchor());
            } else {
                assert_eq!(result.unwrap(), ["pkg", "overlay_only"]);
            }
        }
    }
}
