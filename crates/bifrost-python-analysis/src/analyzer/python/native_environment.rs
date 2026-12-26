//! Explicit native validation assembly. Store derivation stays below language
//! parsing and analyzer publication; production does not call this entry.
#[cfg(any(test, feature = "test-support"))]
use super::PythonAdapter;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::CancellationToken;
use brokk_bifrost_analysis::analyzer::store::Result;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::{
    PythonEnvironmentPublication, PythonSummaryProfile, PythonSummaryReceipt,
};
use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::{
    PythonEnvironmentSnapshotInputs, PythonWorkspaceRoot,
};
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::store_bridge::PythonEnvironmentPublicationEngineExt;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::store_jvm_python_api::AnalyzerStoreJvmPythonApi;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_core::analyzer::Language;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_core::analyzer::model::ProjectFile;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_core::analyzer::project::Project;
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "test-support"))]
use std::sync::Arc;
/// Owns a validation store, never a retained index of Python modules.
#[cfg(any(test, feature = "test-support"))]
pub struct PythonNativeEnvironment {
    pub(crate) publication: PythonEnvironmentPublication,
    workspace_root: PathBuf,
}
#[cfg(any(test, feature = "test-support"))]
impl PythonNativeEnvironment {
    pub fn open(path: &Path, workspace_root: &Path, profile: PythonSummaryProfile) -> Result<Self> {
        let parser = brokk_bifrost_analysis::analyzer::parser_language_for(Language::Python)
            .expect("Python grammar");
        let epoch = brokk_bifrost_analysis::analyzer::store_bridge::epoch::epoch_for(
            Language::Python,
            &parser,
        );
        Ok(Self {
            publication: PythonEnvironmentPublication::open(path, workspace_root, &epoch, profile)?,
            workspace_root: workspace_root.to_owned(),
        })
    }
    /// Partial corpus inventories have a distinct projection from the live root.
    pub fn open_scoped(
        path: &Path,
        workspace_root: &Path,
        profile: PythonSummaryProfile,
    ) -> Result<Self> {
        let mut environment = Self::open(path, workspace_root, profile)?;
        environment.publication.snapshot.workspace_id =
            brokk_bifrost_analysis::analyzer::store::WorkspaceId::for_session();
        Ok(environment)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn route_probe(&self, project: &dyn Project, revision: i64) -> Result<String> {
        brokk_bifrost_analysis::native_resolution_test_support::python_native_route_probe(
            &self.publication,
            project,
            revision,
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn route_probe_in_session(
        &self,
        project: &dyn Project,
        revision: i64,
        session: &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    ) -> Result<String> {
        brokk_bifrost_analysis::native_resolution_test_support::python_native_route_probe_in_session(
            &self.publication,
            project,
            revision,
            session,
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn confirm_usages(
        &self,
        project: &dyn Project,
        revision: i64,
        targets: &[brokk_bifrost_core::analyzer::CodeUnit],
    ) -> Result<brokk_bifrost_analysis::analyzer::store::resolution_operation::python_reverse::PythonNativeReverseResult>{
        brokk_bifrost_analysis::native_resolution_test_support::python_native_reverse_confirmation(
            &self.publication,
            project,
            revision,
            targets,
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn builtin_hierarchy_probe(&self, project: &dyn Project, revision: i64) -> Result<String> {
        brokk_bifrost_analysis::native_resolution_test_support::python_native_builtin_hierarchy_probe(
            &self.publication, project, revision,
        )
    }

    pub fn reconcile(
        &self,
        revision: i64,
        cancellation: &CancellationToken,
    ) -> Result<PythonSummaryReceipt> {
        let mut snapshot = self.publication.snapshot.clone();
        snapshot.revision = revision;
        AnalyzerStoreJvmPythonApi::reconcile_python_environment(
            &self.publication.store,
            &snapshot,
            self.publication.profile.clone(),
            Box::new(python_environment_root(self.workspace_root.clone())),
            cancellation,
        )
    }
    pub fn render(&self, revision: i64) -> Result<String> {
        self.publication.render(revision)
    }
    /// Publish source facts and ordinary revisioned inputs before SQL staging.
    pub fn publish_project(&self, project: Arc<dyn Project>) -> Result<i64> {
        let files = project.analyzable_files(Language::Python)?;
        self.publish_sources(project, &files)
    }
    pub fn publish_sources(
        &self,
        project: Arc<dyn Project>,
        files: &std::collections::BTreeSet<ProjectFile>,
    ) -> Result<i64> {
        assert_eq!(project.root(), self.workspace_root);
        let adapter = PythonAdapter::default()
            .for_project(project.clone())
            .expect("project adapter");
        self.publication.publish_sources(project, files, &adapter)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PythonNativeEnvironment {
    /// Read retained source inputs under this selected native environment.
    pub fn render_binding_inputs(&self, revision: i64) -> Result<String> {
        self.publication.render_binding_inputs(revision)
    }
    /// Exercise source lexical selection without enabling production dispatch.
    pub fn temporal_binding_trace(
        &self,
        revision: i64,
        path: &str,
        point: usize,
        name: &str,
    ) -> Result<String> {
        self.publication
            .temporal_binding_trace(revision, path, point, name)
    }
}

/// Root hook shared by the harness and the production lifecycle caller.
/// Captures only a root path; all membership and bytes come from the snapshot.
pub fn python_environment_root(
    root: PathBuf,
) -> impl Fn(&Path, &PythonEnvironmentSnapshotInputs) -> Result<PythonWorkspaceRoot> + Send + 'static
{
    use sha2::{Digest, Sha256};
    type Parsed = std::result::Result<
        Vec<String>,
        brokk_bifrost_python::declarations::PythonImportRootUnknownCause,
    >;
    let parsed =
        std::cell::RefCell::new(std::collections::HashMap::<(bool, [u8; 32]), Parsed>::new());
    struct Inputs<'a>(
        &'a PythonEnvironmentSnapshotInputs,
        &'a std::cell::RefCell<std::collections::HashMap<(bool, [u8; 32]), Parsed>>,
    );
    impl brokk_bifrost_python::declarations::PythonImportRootInputs for Inputs<'_> {
        fn contains(&self, path: &Path) -> bool {
            self.0.contains(path)
        }
        fn configuration_roots(&self, path: &Path, source: &str) -> Parsed {
            let key = (
                path.file_name()
                    .is_some_and(|name| name == "pyproject.toml"),
                Sha256::digest(source.as_bytes()).into(),
            );
            self.1
                .borrow_mut()
                .entry(key)
                .or_insert_with(|| {
                    brokk_bifrost_python::declarations::parse_python_packaging_roots(path, source)
                })
                .clone()
        }
        fn configuration_source(
            &self,
            path: &Path,
        ) -> std::io::Result<Option<std::borrow::Cow<'_, str>>> {
            Ok(self
                .0
                .configuration_source(path)
                .map(std::borrow::Cow::Borrowed))
        }
        // Selected unavailable evidence (a refused, non-regular or
        // indeterminate manifest or marker) joins undecodable retained bytes
        // here, so it never reads as absent. Parsed declarations and overlay
        // anchors are withheld by PR 2b of #21881, and `setup.cfg` belongs to
        // #22070; this path covers the selected store inputs only.
        fn marker_presence(
            &self,
            path: &Path,
        ) -> brokk_bifrost_python::declarations::PythonMarkerPresence {
            use brokk_bifrost_python::declarations::PythonMarkerPresence;
            if self.0.unavailable_configuration.contains(path) {
                PythonMarkerPresence::Unavailable
            } else if self.0.contains(path) {
                PythonMarkerPresence::Present
            } else {
                PythonMarkerPresence::Absent
            }
        }
        fn configuration_source_status(
            &self,
            path: &Path,
        ) -> std::io::Result<brokk_bifrost_python::declarations::PythonImportRootConfigSource<'_>>
        {
            use brokk_bifrost_python::declarations::PythonImportRootConfigSource;
            Ok(if self.0.unavailable_configuration.contains(path) {
                PythonImportRootConfigSource::Unavailable
            } else if let Some(source) = self.0.configuration_source(path) {
                PythonImportRootConfigSource::Present(std::borrow::Cow::Borrowed(source))
            } else {
                PythonImportRootConfigSource::Absent
            })
        }
    }
    move |path, inputs| {
        use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonWorkspaceRootUnknownCause as Cause;
        use brokk_bifrost_python::declarations::{
            PythonImportRootOutcome, PythonImportRootUnknownCause as SourceCause,
        };
        Ok(
            match brokk_bifrost_python::declarations::python_import_root_selection_typed(
                &root,
                path,
                &Inputs(inputs, &parsed),
            ) {
                PythonImportRootOutcome::Selected(selection) => PythonWorkspaceRoot::Selected {
                    canonical: selection.canonical,
                    declared: selection.declared,
                },
                PythonImportRootOutcome::Unknown(unknown) => PythonWorkspaceRoot::Unknown {
                    manifest: unknown.manifest,
                    cause: match unknown.cause {
                        SourceCause::Unavailable => Cause::Unavailable,
                        SourceCause::InvalidToml => Cause::InvalidToml,
                        SourceCause::InvalidTomlShape => Cause::InvalidTomlShape,
                        SourceCause::InvalidSetupSyntax => Cause::InvalidSetupSyntax,
                        SourceCause::DynamicSetupArguments => Cause::DynamicSetupArguments,
                        SourceCause::UnsupportedPackagingShape => Cause::UnsupportedPackagingShape,
                    },
                },
            },
        )
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod issue_21881_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::{
        PythonSummaryAuthority, PythonSummaryObservation,
    };

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21881: malformed packaging leaves healthy files staged")]
    fn malformed_manifest_does_not_abort_workspace_summary() {
        let source = "import x\nimport y\nimport pkg.sub\nx.xcall()\nx.missing()\ny.ycall()\npkg.sub.subcall()\n";
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "good/pyproject.toml",
                "[tool.setuptools.packages.find]\nwhere=['src']\n",
            )
            .file("good/src/y.py", "def ycall(): pass\n")
            .file("good/src/x.py", "def xcall(): pass\n")
            .file("good/src/probe.py", source)
            .file("good/src/pkg/__init__.py", "")
            .file("good/src/pkg/sub.py", "def subcall(): pass\n")
            .file("bad/src/pkg/__init__.py", "")
            .file("bad/pyproject.toml", "[broken")
            .file("bad/src/x.py", "def xcall(): pass\n")
            .build();
        let profile = PythonSummaryProfile {
            authority: PythonSummaryAuthority::Workspace,
            observation: PythonSummaryObservation::Runtime,
            roots: vec![],
            ordered: false,
            target_digest: [0; 32],
            python_version: None,
        };
        let directory = tempfile::tempdir().unwrap();
        let environment = PythonNativeEnvironment::open(
            &directory.path().join("test.db"),
            fixture.root(),
            profile,
        )
        .unwrap();
        let revision = environment.publish_project(fixture.project_dyn()).unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        let rendered = environment.render(revision).unwrap();
        assert!(rendered.contains("y | module | selected"), "{rendered}");
        assert!(
            !rendered.contains("bad/src/x.py | module | selected"),
            "{rendered}"
        );
        assert!(rendered.contains("python_manifest_unknown"), "{rendered}");
        let output = environment
            .route_probe(fixture.project_dyn().as_ref(), revision)
            .unwrap();
        for (name, complete) in [
            ("xcall", false),
            ("missing", false),
            ("ycall", true),
            ("subcall", false),
        ] {
            let start = source.rfind(name).unwrap();
            let locator = format!("good/src/probe.py:{start}..{} ", start + name.len());
            let answer = output
                .lines()
                .find(|line| line.starts_with(&locator))
                .expect(&output);
            assert!(
                answer.contains(&format!("complete={complete}")),
                "{answer}\n{output}"
            );
        }

        let project = fixture.project_dyn();
        let targets = ["good/src/x.py", "good/src/y.py", "bad/src/x.py"].map(|path| {
            let file = fixture.file(path);
            if path.starts_with("bad/") {
                brokk_bifrost_python::declarations::module_code_unit_from_components(
                    &file,
                    &["x".to_owned()],
                )
                .unwrap()
            } else {
                brokk_bifrost_python::declarations::module_code_unit(project.as_ref(), &file)
                    .unwrap()
            }
        });
        let reverse = environment
            .confirm_usages(project.as_ref(), revision, &targets)
            .unwrap();
        for target in &reverse.targets {
            if target.target.source().rel_path().ends_with("good/src/x.py") {
                assert!(
                    !target.complete,
                    "x must retain the competing unknown module"
                );
            }
            if target.target.source().rel_path().ends_with("good/src/y.py") {
                assert!(
                    target.complete,
                    "unrelated y should remain complete: {:?}",
                    target.obligations
                );
            }
        }
        assert!(
            reverse.targets.iter().any(|target| target
                .target
                .source()
                .rel_path()
                .ends_with("good/src/x.py"))
                || reverse.unavailable.iter().any(|entry| entry
                    .target
                    .source()
                    .rel_path()
                    .ends_with("good/src/x.py"))
        );
        assert!(
            reverse.targets.iter().any(|target| target
                .target
                .source()
                .rel_path()
                .ends_with("good/src/y.py")
                && target.complete),
            "healthy y must have a complete reverse result"
        );
        assert!(
            reverse.unavailable.iter().any(|entry| entry
                .target
                .source()
                .rel_path()
                .ends_with("bad/src/x.py"))
                || reverse.targets.iter().any(|entry| entry
                    .target
                    .source()
                    .rel_path()
                    .ends_with("bad/src/x.py")
                    && !entry.complete),
            "unknown bad module must be unavailable or incomplete"
        );
        let valid = "[tool.setuptools.packages.find]\nwhere=['src']\n";
        let mut previous = rendered;
        for (contents, expect_unknown) in [
            (valid.as_bytes(), false),
            (b"[invalid".as_slice(), true),
            (&[0xff, 0xfe, 0x00, 0x00][..], true),
            (b"# invalid UTF-8: \xff\n".as_slice(), true),
            (valid.as_bytes(), false),
        ] {
            std::fs::write(fixture.root().join("bad/pyproject.toml"), contents).unwrap();
            let revision = environment
                .publish_project(fixture.certified_project_dyn())
                .unwrap();
            let receipt = environment
                .reconcile(revision, &CancellationToken::default())
                .unwrap();
            assert!(receipt.failed.is_empty(), "{receipt:?}");
            let next = environment.render(revision).unwrap();
            assert_eq!(
                next.contains("python_manifest_unknown"),
                expect_unknown,
                "{next}"
            );
            if contents.starts_with(b"# invalid UTF-8:") {
                assert_eq!(
                    next, previous,
                    "equivalent unavailable manifests share placement evidence"
                );
            } else {
                assert_ne!(
                    next, previous,
                    "changed placement evidence must change the summary"
                );
            }
            previous = next;
            if expect_unknown {
                let output = environment
                    .route_probe(fixture.certified_project_dyn().as_ref(), revision)
                    .unwrap();
                for (name, complete) in [
                    ("xcall", false),
                    ("missing", false),
                    ("ycall", true),
                    ("subcall", false),
                ] {
                    let start = source.rfind(name).unwrap();
                    let locator = format!("good/src/probe.py:{start}..{} ", start + name.len());
                    let answer = output
                        .lines()
                        .find(|line| line.starts_with(&locator))
                        .expect(&output);
                    assert!(
                        answer.contains(&format!("complete={complete}")),
                        "{answer}\n{output}"
                    );
                }
            }
            let warm = environment
                .reconcile(revision, &CancellationToken::default())
                .unwrap();
            assert_eq!(warm.unchanged, 1, "{warm:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22070: a dynamic setup.py leaves placement unknown while setuptools roots stay placed"
    )]
    fn dynamic_setup_py_is_unknown_and_siblings_stay_isolated() {
        let probe = |module: &str, call: &str| format!("import {module}\n{module}.{call}()\n");
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "dyn/setup.py",
                "from setuptools import setup\nsetup(**options)\n",
            )
            .file("dyn/src/x.py", "def xcall(): pass\n")
            .file("dyn/src/probe.py", "import x\nx.xcall()\n")
            .file(
                "static/pyproject.toml",
                "[tool.setuptools]\npackage-dir = { '' = 'src' }\n[tool.setuptools.packages.find]\nwhere = ['src']\n",
            )
            .file("static/src/pkg/__init__.py", "")
            .file("static/src/pkg/mod.py", "def pcall(): pass\n")
            .file("static/src/probe.py", probe("pkg.mod", "pcall"))
            .build();
        let profile = PythonSummaryProfile {
            authority: PythonSummaryAuthority::Workspace,
            observation: PythonSummaryObservation::Runtime,
            roots: vec![],
            ordered: false,
            target_digest: [0; 32],
            python_version: None,
        };
        let directory = tempfile::tempdir().unwrap();
        let environment = PythonNativeEnvironment::open(
            &directory.path().join("test.db"),
            fixture.root(),
            profile,
        )
        .unwrap();
        let revision = environment.publish_project(fixture.project_dyn()).unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        let rendered = environment.render(revision).unwrap();
        assert!(rendered.contains("python_manifest_unknown"), "{rendered}");
        assert!(
            rendered.contains("pkg.mod | module | selected"),
            "{rendered}"
        );
        assert!(!rendered.contains("x | module | selected"), "{rendered}");
        let output = environment
            .route_probe(fixture.project_dyn().as_ref(), revision)
            .unwrap();
        for (file, source, name, complete) in [
            ("dyn/src/probe.py", "import x\nx.xcall()\n", "xcall", false),
            (
                "static/src/probe.py",
                "import pkg.mod\npkg.mod.pcall()\n",
                "pcall",
                true,
            ),
        ] {
            let start = source.rfind(name).unwrap();
            let locator = format!("{file}:{start}..{} ", start + name.len());
            let answer = output
                .lines()
                .find(|line| line.starts_with(&locator))
                .expect(&output);
            assert!(
                answer.contains(&format!("complete={complete}")),
                "{answer}\n{output}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21881: all unplaced Python files remain incomplete")]
    fn all_unknown_roots_do_not_report_corruption() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("pyproject.toml", "[broken")
            .file("src/x.py", "def f(): pass\n")
            .file("src/probe.py", "import x\nx.f()\n")
            .build();
        let profile = PythonSummaryProfile {
            authority: PythonSummaryAuthority::Workspace,
            observation: PythonSummaryObservation::Runtime,
            roots: vec![],
            ordered: false,
            target_digest: [0; 32],
            python_version: None,
        };
        let directory = tempfile::tempdir().unwrap();
        let environment = PythonNativeEnvironment::open(
            &directory.path().join("test.db"),
            fixture.root(),
            profile,
        )
        .unwrap();
        let project = fixture.project_dyn();
        let revision = environment.publish_project(project.clone()).unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        let mut selected = environment.publication.snapshot.clone();
        selected.revision = revision;
        let epoch = brokk_bifrost_analysis::analyzer::store::resolution::resolution_bundle_epoch(
            Language::Python,
        );
        assert!(
            environment
                .publication
                .store
                .python_environment_ready(
                    &selected,
                    &environment.publication.profile,
                    epoch,
                    Box::new(python_environment_root(fixture.root().to_owned())),
                    &CancellationToken::default(),
                )
                .unwrap()
        );
        let rendered = environment.render(revision).unwrap();
        assert!(rendered.contains("python_manifest_unknown"), "{rendered}");
        let output = environment.route_probe(project.as_ref(), revision).unwrap();
        assert!(
            output
                .lines()
                .any(|line| line.starts_with("src/probe.py:") && line.contains("complete=false")),
            "{output}"
        );
        let warm = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert_eq!(warm.unchanged, 1, "{warm:?}");
        let target = brokk_bifrost_python::declarations::module_code_unit_from_components(
            &fixture.file("src/x.py"),
            &["x".to_owned()],
        )
        .unwrap();
        let result = environment
            .confirm_usages(project.as_ref(), revision, &[target])
            .unwrap();
        assert!(result.targets.is_empty() || result.targets.iter().all(|target| !target.complete));
        assert!(
            !result.unavailable.is_empty()
                || !result.unprocessed.is_empty()
                || !result.targets.is_empty()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: unplaced importers keep reverse queries incomplete"
    )]
    fn unknown_caller_opens_unrelated_reverse_target() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("bad/pyproject.toml", "[broken")
            .file(
                "bad/src/caller.py",
                "import y\ndef run(): return y.ycall()\n",
            )
            .file(
                "good/pyproject.toml",
                "[tool.setuptools.packages.find]\nwhere=['src']\n",
            )
            .file("good/src/y.py", "def ycall(): pass\n")
            .build();
        let profile = PythonSummaryProfile {
            authority: PythonSummaryAuthority::Workspace,
            observation: PythonSummaryObservation::Runtime,
            roots: vec![],
            ordered: false,
            target_digest: [0; 32],
            python_version: None,
        };
        let directory = tempfile::tempdir().unwrap();
        let environment = PythonNativeEnvironment::open(
            &directory.path().join("test.db"),
            fixture.root(),
            profile,
        )
        .unwrap();
        let project = fixture.project_dyn();
        let revision = environment.publish_project(project.clone()).unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        let source = "def ycall(): pass\n";
        let tree = brokk_bifrost_python::declarations::parse_python_tree(source).unwrap();
        let parsed = brokk_bifrost_python::declarations::parse_python_file(
            project.as_ref(),
            &fixture.file("good/src/y.py"),
            source,
            &tree,
        );
        let target = parsed
            .declarations()
            .iter()
            .find(|unit| unit.short_name() == "ycall")
            .unwrap()
            .clone();
        let result = environment
            .confirm_usages(project.as_ref(), revision, std::slice::from_ref(&target))
            .unwrap();
        assert_eq!(
            result.targets.len(),
            1,
            "unavailable targets: {}",
            result.unavailable.len()
        );
        let answer = &result.targets[0];
        assert!(!answer.complete);
        assert!(
            answer
                .obligations
                .iter()
                .any(|item| item == "python_manifest_unknown:bad/src/caller.py"),
            "{:?}",
            answer.obligations
        );
        fixture
            .file("bad/src/caller.py")
            .write("def run(): pass\n")
            .unwrap();
        let project = fixture.certified_project_dyn();
        let revision = environment.publish_project(project.clone()).unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        let result = environment
            .confirm_usages(project.as_ref(), revision, &[target])
            .unwrap();
        assert_eq!(
            result.targets.len(),
            1,
            "unavailable targets: {}",
            result.unavailable.len()
        );
        assert!(
            result.targets[0].complete,
            "{:?}",
            result.targets[0].obligations
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: packaging root decoding must preserve valid Latin-1 comments"
    )]
    fn setup_root_decoding_and_static_shape() {
        use brokk_bifrost_python::declarations::{
            PythonImportRootUnknownCause, parse_python_packaging_roots,
        };
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "pyproject.toml",
                "[tool.setuptools.packages.find]\nwhere=['bad/src']\n",
            )
            .file("bad/setup.py", "# placeholder\n")
            .file("bad/src/x.py", "x = 1\n")
            .file("good/src/y.py", "y = 1\n")
            .build();
        std::fs::write(fixture.root().join("bad/setup.py"), b"# \xe9\nfrom setuptools import setup\nsetup(packages=['x'], package_dir={'': 'src'})\n").unwrap();
        let profile = PythonSummaryProfile {
            authority: PythonSummaryAuthority::Workspace,
            observation: PythonSummaryObservation::Runtime,
            roots: vec![],
            ordered: false,
            target_digest: [0; 32],
            python_version: None,
        };
        let directory = tempfile::tempdir().unwrap();
        let environment = PythonNativeEnvironment::open(
            &directory.path().join("test.db"),
            fixture.root(),
            profile,
        )
        .unwrap();
        let revision = environment
            .publish_project(fixture.certified_project_dyn())
            .unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        let rendered = environment.render(revision).unwrap();
        assert!(
            !rendered.contains("python_manifest_unknown | bad/src/x.py"),
            "{rendered}"
        );
        assert!(rendered.contains("x | module | selected"), "{rendered}");
        for contents in [
            b"# invalid \xff\0\n".as_slice(),
            b"from setuptools import setup\nsetup(packages=['x'], package_dir={'': 's\xe9'})\n"
                .as_slice(),
            b"from setuptools import setup\nsetup(packages=['x'], package_dir={'': 42})\n"
                .as_slice(),
            b"from setuptools import setup\nsetup(packages=[42])\n".as_slice(),
        ] {
            std::fs::write(fixture.root().join("bad/setup.py"), contents).unwrap();
            let project = fixture.certified_project_dyn();
            let mut files = project.analyzable_files(Language::Python).unwrap();
            files.retain(|file| file.rel_path() != Path::new("bad/setup.py"));
            let revision = environment.publish_sources(project, &files).unwrap();
            let receipt = environment
                .reconcile(revision, &CancellationToken::default())
                .unwrap();
            assert!(receipt.failed.is_empty(), "{receipt:?}");
            let rendered = environment.render(revision).unwrap();
            assert!(
                rendered.contains("python_manifest_unknown | bad/src/x.py"),
                "{rendered}"
            );
        }
        for source in [
            "from setuptools import setup\nsetup(packages=['x'], package_dir={'': 42})\n",
            "from setuptools import setup\nsetup(packages=['x'], package_dir={'': []})\n",
            "from setuptools import setup\nsetup(packages=['x'], package_dir={'': 's\u{fffd}'})\n",
            "from setuptools import setup\nsetup(packages=[42])\n",
            "from setuptools import setup\nsetup(packages=[{}])\n",
        ] {
            assert_eq!(
                parse_python_packaging_roots(Path::new("setup.py"), source),
                Err(PythonImportRootUnknownCause::InvalidSetupSyntax)
            );
        }
        assert_eq!(
            parse_python_packaging_roots(
                Path::new("pyproject.toml"),
                "[tool.setuptools]\npackages=[42]"
            ),
            Err(PythonImportRootUnknownCause::InvalidTomlShape)
        );
        let mut inputs = PythonEnvironmentSnapshotInputs::default();
        inputs
            .unavailable_configuration
            .insert(PathBuf::from("bad/setup.py"));
        assert!(matches!(
            python_environment_root(fixture.root().to_owned())(Path::new("bad/src/x.py"), &inputs)
                .unwrap(),
            PythonWorkspaceRoot::Unknown { .. }
        ));
        assert!(
            brokk_bifrost_core::analyzer::project::decode_source_bytes(b"# \xff\0\n".to_vec())
                .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: reverse contenders must include admitted import spellings"
    )]
    fn reverse_uses_admitted_module_spellings() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("repo/__init__.py", "")
            .file("repo/pkg/__init__.py", "")
            .file("repo/pkg/x.py", "def f(): pass\n")
            .file("repo/pkg/y.py", "def g(): pass\n")
            .file(
                "strict/pyproject.toml",
                "[tool.setuptools.packages.find]\nwhere=['.']\n",
            )
            .file("strict/pkg/__init__.py", "")
            .file("strict/pkg/z.py", "def z(): pass\n")
            .file("bad/pyproject.toml", "[broken")
            .file("bad/pkg/x.py", "def f(): pass\n")
            .file("bad/z.py", "def z(): pass\n")
            .build();
        let profile = PythonSummaryProfile {
            authority: PythonSummaryAuthority::Workspace,
            observation: PythonSummaryObservation::Runtime,
            roots: vec![],
            ordered: false,
            target_digest: [0; 32],
            python_version: None,
        };
        let directory = tempfile::tempdir().unwrap();
        let environment = PythonNativeEnvironment::open(
            &directory.path().join("test.db"),
            fixture.root(),
            profile.clone(),
        )
        .unwrap();
        let project = fixture.project_dyn();
        let revision = environment.publish_project(project.clone()).unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        let file = fixture.file("repo/pkg/x.py");
        let module =
            brokk_bifrost_python::declarations::module_code_unit(project.as_ref(), &file).unwrap();
        let source = "def f(): pass\n";
        let tree = brokk_bifrost_python::declarations::parse_python_tree(source).unwrap();
        let parsed = brokk_bifrost_python::declarations::parse_python_file(
            project.as_ref(),
            &file,
            source,
            &tree,
        );
        let function = parsed
            .declarations()
            .iter()
            .find(|unit| unit.short_name() == "f")
            .unwrap()
            .clone();
        let unrelated = brokk_bifrost_python::declarations::module_code_unit(
            project.as_ref(),
            &fixture.file("repo/pkg/y.py"),
        )
        .unwrap();
        let denied_spelling = brokk_bifrost_python::declarations::module_code_unit(
            project.as_ref(),
            &fixture.file("strict/pkg/z.py"),
        )
        .unwrap();
        let result = environment
            .confirm_usages(
                project.as_ref(),
                revision,
                &[module.clone(), function.clone(), unrelated, denied_spelling],
            )
            .unwrap();
        assert_eq!(
            result.targets.len(),
            4,
            "unavailable {}",
            result.unavailable.len()
        );
        for target in &result.targets[..2] {
            assert!(!target.complete, "{:?}", target.obligations);
            assert!(
                target
                    .obligations
                    .iter()
                    .any(|item| item == "python_manifest_unknown:bad/pkg/x.py"),
                "{:?}",
                target.obligations
            );
        }
        assert!(
            result.targets[2].complete,
            "{:?}",
            result.targets[2].obligations
        );
        assert!(
            result.targets[3].complete,
            "{:?}",
            result.targets[3].obligations
        );

        fixture
            .file("bad/pyproject.toml")
            .write("[tool.setuptools.packages.find]\nwhere=['src']\n")
            .unwrap();
        let project = fixture.certified_project_dyn();
        let revision = environment.publish_project(project.clone()).unwrap();
        assert!(
            environment
                .reconcile(revision, &CancellationToken::default())
                .unwrap()
                .failed
                .is_empty()
        );
        drop(environment);
        let reopened = PythonNativeEnvironment::open(
            &directory.path().join("test.db"),
            fixture.root(),
            profile,
        )
        .unwrap();
        let result = reopened
            .confirm_usages(project.as_ref(), revision, &[module, function])
            .unwrap();
        assert_eq!(result.targets.len(), 2);
        assert!(
            result.targets.iter().all(|target| target.complete),
            "{:?}",
            result
                .targets
                .iter()
                .map(|target| &target.obligations)
                .collect::<Vec<_>>()
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: unknown initializer competes with the root initializer"
    )]
    fn unknown_initializer_opens_forward_and_reverse() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "bad/setup.py",
                "from setuptools import setup\nsetup(packages=42, package_dir={'': 'src'})\n",
            )
            .file("bad/src/__init__.py", "def f(): pass\n")
            .file(
                "good/pyproject.toml",
                "[tool.setuptools.packages.find]\nwhere=['src']\n",
            )
            .file("good/src/__init__.py", "def f(): pass\n")
            .file("good/src/probe.py", "import __init__\n__init__.f()\n")
            .build();
        let profile = PythonSummaryProfile {
            authority: PythonSummaryAuthority::Workspace,
            observation: PythonSummaryObservation::Runtime,
            roots: vec![],
            ordered: false,
            target_digest: [0; 32],
            python_version: None,
        };
        let directory = tempfile::tempdir().unwrap();
        let environment = PythonNativeEnvironment::open(
            &directory.path().join("test.db"),
            fixture.root(),
            profile,
        )
        .unwrap();
        let project = fixture.project_dyn();
        let revision = environment.publish_project(project.clone()).unwrap();
        assert!(
            environment
                .reconcile(revision, &CancellationToken::default())
                .unwrap()
                .failed
                .is_empty()
        );
        let output = environment.route_probe(project.as_ref(), revision).unwrap();
        assert!(
            output
                .lines()
                .any(|line| line.starts_with("good/src/probe.py:")
                    && line.contains("complete=false")),
            "{output}"
        );
        let target = brokk_bifrost_python::declarations::module_code_unit(
            project.as_ref(),
            &fixture.file("good/src/__init__.py"),
        )
        .unwrap();
        let answer = environment
            .confirm_usages(project.as_ref(), revision, &[target])
            .unwrap();
        assert_eq!(answer.targets.len(), 1);
        assert!(
            !answer.targets[0].complete,
            "{:?}",
            answer.targets[0].obligations
        );
        assert!(
            answer.targets[0]
                .obligations
                .iter()
                .any(|item| item == "python_manifest_unknown:bad/src/__init__.py"),
            "{:?}",
            answer.targets[0].obligations
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: scoped reverse cannot skip an unplaced reexport bridge"
    )]
    fn r6_two_hop_scope_probe() {
        use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonSelectedEnvironment;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::python_reverse::PythonReverseLimits;
        use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("y.py", "def ycall(): pass\n")
            .file("client.py", "from bridge import exported\nexported()\n")
            .file(
                "bad/setup.py",
                "from setuptools import setup\nsetup(packages=42, package_dir={'': 'src'})\n",
            )
            .file("bad/src/bridge.py", "from y import ycall as exported\n")
            .build();
        let profile = PythonSummaryProfile {
            authority: PythonSummaryAuthority::Workspace,
            observation: PythonSummaryObservation::Runtime,
            roots: vec![],
            ordered: false,
            target_digest: [0; 32],
            python_version: None,
        };
        let directory = tempfile::tempdir().unwrap();
        let environment = PythonNativeEnvironment::open(
            &directory.path().join("test.db"),
            fixture.root(),
            profile,
        )
        .unwrap();
        let project = fixture.project_dyn();
        let revision = environment.publish_project(project.clone()).unwrap();
        assert!(
            environment
                .reconcile(revision, &CancellationToken::default())
                .unwrap()
                .failed
                .is_empty()
        );
        let source = "def ycall(): pass\n";
        let tree = brokk_bifrost_python::declarations::parse_python_tree(source).unwrap();
        let parsed = brokk_bifrost_python::declarations::parse_python_file(
            project.as_ref(),
            &fixture.file("y.py"),
            source,
            &tree,
        );
        let target = parsed
            .declarations()
            .iter()
            .find(|unit| unit.short_name() == "ycall")
            .unwrap()
            .clone();
        let files = [fixture.file("client.py")].into_iter().collect();
        let scope = UsageScanScope::new(&files);
        let result =
            brokk_bifrost_analysis::native_resolution_test_support::with_python_native_operation(
                &environment.publication,
                project.as_ref(),
                revision,
                |operation, summary, _| {
                    let selected = PythonSelectedEnvironment {
                        summary,
                        python_version: None,
                        coverage: operation.python_summary_coverage(summary)?,
                    };
                    operation.python_reverse_targets_in_scope(
                        &selected,
                        &[target],
                        &scope,
                        PythonReverseLimits {
                            max_sites: usize::MAX,
                        },
                    )
                },
            )
            .unwrap();
        assert_eq!(result.targets.len(), 1);
        assert!(!result.targets[0].complete);
        assert!(
            result.targets[0]
                .obligations
                .iter()
                .any(|item| item == "python_manifest_unknown:bad/src/bridge.py")
        );
    }
}

#[cfg(all(test, unix))]
mod issue_21881_unavailable_manifest_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::{
        PythonSummaryAuthority, PythonSummaryObservation,
    };
    use brokk_bifrost_analysis::analyzer::store::{
        UnavailableConfigurationCause, UnavailableConfigurationInput,
    };
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
    use brokk_bifrost_core::analyzer::project::AsProject;

    const VALID: &str = "[tool.setuptools.packages.find]\nwhere=['src']\n";

    fn profile() -> PythonSummaryProfile {
        PythonSummaryProfile {
            authority: PythonSummaryAuthority::Workspace,
            observation: PythonSummaryObservation::Runtime,
            roots: vec![],
            ordered: false,
            target_digest: [0; 32],
            python_version: None,
        }
    }

    fn gap(path: &str, cause: UnavailableConfigurationCause) -> UnavailableConfigurationInput {
        UnavailableConfigurationInput {
            rel_path: path.to_owned(),
            cause,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: refused and non-regular nested manifests were captured as absent"
    )]
    fn capture_records_refused_and_non_regular_manifests_without_aborting() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("outside.toml"), VALID).unwrap();
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("pyproject.toml", "[project]\nname = 'root'\n")
            .file("healthy/pyproject.toml", VALID)
            .file("healthy/src/a.py", "def a(): pass\n")
            .file("pkg/b.py", "def b(): pass\n")
            .file("other/c.py", "def c(): pass\n")
            .build();
        std::os::unix::fs::symlink(
            outside.path().join("outside.toml"),
            fixture.root().join("pkg/pyproject.toml"),
        )
        .unwrap();
        std::fs::create_dir(fixture.root().join("other/setup.py")).unwrap();
        let project = fixture.certified_project_dyn();
        let adapter = PythonAdapter::default()
            .for_project(project.clone())
            .expect("project adapter");
        let capture = TreeSitterAnalyzer::<PythonAdapter>::workspace_configuration_inputs(
            project.as_ref(),
            &adapter,
            None,
        )
        .unwrap();
        assert_eq!(
            capture.unavailable,
            [
                gap("other/setup.py", UnavailableConfigurationCause::NonRegular),
                gap("pkg/pyproject.toml", UnavailableConfigurationCause::Refused),
            ]
        );
        let captured: Vec<_> = capture
            .inputs
            .iter()
            .map(|input| input.relative_path().to_owned())
            .collect();
        assert!(
            captured.contains(&"pyproject.toml".to_owned()),
            "{captured:?}"
        );
        assert!(
            captured.contains(&"healthy/pyproject.toml".to_owned()),
            "{captured:?}"
        );
        assert!(
            capture
                .unavailable
                .iter()
                .all(|gap| !captured.contains(&gap.rel_path)),
            "an unavailable path is never also a captured input: {captured:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: an escaping nested manifest left the files below it complete in the store summary"
    )]
    fn refused_then_valid_then_absent_manifest_follows_each_revision_and_reopen() {
        let outside = tempfile::tempdir().unwrap();
        let outside_manifest = outside.path().join("outside.toml");
        std::fs::write(&outside_manifest, VALID).unwrap();
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("pyproject.toml", "[project]\nname = 'root'\n")
            .file("healthy/pyproject.toml", VALID)
            .file("healthy/src/a.py", "def a(): pass\n")
            .file("pkg/src/b.py", "def b(): pass\n")
            .build();
        let manifest = fixture.root().join("pkg/pyproject.toml");
        let directory = tempfile::tempdir().unwrap();
        let db = directory.path().join("test.db");
        let environment = PythonNativeEnvironment::open(&db, fixture.root(), profile()).unwrap();
        let render = |environment: &PythonNativeEnvironment| {
            let revision = environment
                .publish_project(fixture.certified_project_dyn())
                .unwrap();
            let receipt = environment
                .reconcile(revision, &CancellationToken::default())
                .unwrap();
            assert!(receipt.failed.is_empty(), "{receipt:?}");
            (revision, environment.render(revision).unwrap())
        };

        let (_, baseline) = render(&environment);
        assert!(!baseline.contains("python_manifest_unknown"), "{baseline}");

        std::os::unix::fs::symlink(&outside_manifest, &manifest).unwrap();
        let (refused_revision, refused) = render(&environment);
        assert!(
            refused.contains("python_manifest_unknown | pkg/src/b.py"),
            "{refused}"
        );
        assert!(
            !refused.contains("python_manifest_unknown | healthy/src/a.py"),
            "a healthy sibling subtree keeps running: {refused}"
        );

        // Reopening the store at the same revision keeps the recorded gap.
        drop(environment);
        let reopened = PythonNativeEnvironment::open(&db, fixture.root(), profile()).unwrap();
        let receipt = reopened
            .reconcile(refused_revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        assert_eq!(reopened.render(refused_revision).unwrap(), refused);

        std::fs::remove_file(&manifest).unwrap();
        std::fs::write(&manifest, VALID).unwrap();
        let (_, valid) = render(&reopened);
        assert!(!valid.contains("python_manifest_unknown"), "{valid}");

        std::fs::remove_file(&manifest).unwrap();
        let (_, absent) = render(&reopened);
        assert!(!absent.contains("python_manifest_unknown"), "{absent}");

        // A directory in the manifest's place is a gap as well.
        std::fs::create_dir(fixture.root().join("pkg/setup.py")).unwrap();
        let (_, directory_gap) = render(&reopened);
        assert!(
            directory_gap.contains("python_manifest_unknown | pkg/src/b.py"),
            "{directory_gap}"
        );
    }

    /// A selected view whose lookup of one path cannot decide between file,
    /// directory and absence, as an aliased spelling does.
    struct IndeterminateLookup {
        inner: brokk_bifrost_core::analyzer::project::FilesystemProject,
        path: &'static str,
        project_reads: brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot,
    }
    impl brokk_bifrost_core::analyzer::project::Project for IndeterminateLookup {
        fn project_read_slot(
            &self,
        ) -> Option<&brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot> {
            Some(&self.project_reads)
        }
        fn install_read_recorder(
            &self,
            capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
        ) -> bool {
            self.inner.install_read_recorder(capability.clone());
            self.project_reads.install(capability);
            true
        }
        fn root(&self) -> &Path {
            self.inner.root()
        }
        fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
            self.project_reads
                .languages(self.as_project(), || self.inner.analyzer_languages())
        }
        fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            let _project_read = self.project_reads.inventory(self.as_project());
            self.inner.all_files()
        }
        fn analyzable_files(
            &self,
            language: Language,
        ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            let _project_read = brokk_bifrost_core::analyzer::project_reads::listing_read(self);
            self.inner.analyzable_files(language)
        }
        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            let _project_read = self.project_reads.path(self.as_project(), rel_path);
            self.inner.file_by_rel_path(rel_path)
        }
        fn lookup_literal(
            &self,
            rel_path: &Path,
        ) -> (
            Option<ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            let _project_read = self.project_reads.path(self.as_project(), rel_path);
            if rel_path == Path::new(self.path) {
                return (
                    None,
                    brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Indeterminate,
                );
            }
            self.inner.lookup_literal(rel_path)
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: a manifest whose path lookup is indeterminate was captured as absent"
    )]
    fn an_indeterminate_manifest_lookup_is_recorded_and_isolated_to_its_subtree() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("healthy/pyproject.toml", VALID)
            .file("healthy/src/a.py", "def a(): pass\n")
            .file("pkg/src/b.py", "def b(): pass\n")
            .build();
        let project: Arc<dyn Project> = Arc::new(IndeterminateLookup {
            inner: brokk_bifrost_core::analyzer::project::FilesystemProject::new(fixture.root())
                .unwrap(),
            path: "pkg/pyproject.toml",
            project_reads: brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot::default(),
        });
        let adapter = PythonAdapter::default()
            .for_project(project.clone())
            .expect("project adapter");
        let capture = TreeSitterAnalyzer::<PythonAdapter>::workspace_configuration_inputs(
            project.as_ref(),
            &adapter,
            None,
        )
        .unwrap();
        assert_eq!(
            capture.unavailable,
            [gap(
                "pkg/pyproject.toml",
                UnavailableConfigurationCause::Indeterminate
            )]
        );
        assert!(
            capture
                .inputs
                .iter()
                .any(|input| input.relative_path() == "healthy/pyproject.toml"),
            "the healthy sibling manifest is still captured"
        );

        let directory = tempfile::tempdir().unwrap();
        let environment = PythonNativeEnvironment::open(
            &directory.path().join("test.db"),
            fixture.root(),
            profile(),
        )
        .unwrap();
        let revision = environment.publish_project(project).unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        let rendered = environment.render(revision).unwrap();
        assert!(
            rendered.contains("python_manifest_unknown | pkg/src/b.py"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("python_manifest_unknown | healthy/src/a.py"),
            "{rendered}"
        );
    }
    fn open_unavailable_rows(db: &Path) -> Vec<(String, String)> {
        rusqlite::Connection::open(db)
            .unwrap()
            .prepare(
                "SELECT rel_path, cause FROM workspace_unavailable_configuration_inputs
                 WHERE valid_until IS NULL ORDER BY rel_path",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<_, rusqlite::Error>>()
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: a literal Unix backslash was folded into a slash in an unavailable manifest path"
    )]
    // This drives the standalone `PythonNativeEnvironment`, which keys unavailable
    // paths by their literal spelling. A workspace publisher folds a Unix
    // backslash to `/` in its stored keys; that collision is tracked in #22411.
    fn a_refused_manifest_under_a_backslash_directory_does_not_poison_the_slash_directory() {
        let outside = tempfile::tempdir().unwrap();
        let outside_manifest = outside.path().join("outside.toml");
        std::fs::write(&outside_manifest, VALID).unwrap();
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a/b/mod.py", "def slash(): pass\n")
            .file("a\\b/mod.py", "def backslash(): pass\n")
            .build();
        std::os::unix::fs::symlink(
            &outside_manifest,
            fixture.root().join("a\\b").join("pyproject.toml"),
        )
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let db = directory.path().join("test.db");
        let environment = PythonNativeEnvironment::open(&db, fixture.root(), profile()).unwrap();
        let revision = environment
            .publish_project(fixture.certified_project_dyn())
            .unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        assert_eq!(
            open_unavailable_rows(&db),
            [("a\\b/pyproject.toml".to_owned(), "refused".to_owned())],
            "the literal spelling is stored"
        );
        let rendered = environment.render(revision).unwrap();
        assert!(
            rendered.contains("python_manifest_unknown | a\\b/mod.py"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("python_manifest_unknown | a/b/mod.py"),
            "the distinct slash directory stays healthy: {rendered}"
        );
    }

    /// A selected view that lists a manifest as a regular file whose read then
    /// fails for a path-local reason. Running as root makes `chmod 000`
    /// unusable for this, so the failure is injected at the read.
    struct UnreadableManifest {
        inner: brokk_bifrost_core::analyzer::project::FilesystemProject,
        path: &'static str,
        project_reads: brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot,
    }
    impl brokk_bifrost_core::analyzer::project::Project for UnreadableManifest {
        fn project_read_slot(
            &self,
        ) -> Option<&brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot> {
            Some(&self.project_reads)
        }
        fn install_read_recorder(
            &self,
            capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
        ) -> bool {
            self.inner.install_read_recorder(capability.clone());
            self.project_reads.install(capability);
            true
        }
        fn root(&self) -> &Path {
            self.inner.root()
        }
        fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
            self.project_reads
                .languages(self.as_project(), || self.inner.analyzer_languages())
        }
        fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            let _project_read = self.project_reads.inventory(self.as_project());
            self.inner.all_files()
        }
        fn analyzable_files(
            &self,
            language: Language,
        ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            let _project_read = brokk_bifrost_core::analyzer::project_reads::listing_read(self);
            self.inner.analyzable_files(language)
        }
        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            let _project_read = self.project_reads.path(self.as_project(), rel_path);
            self.inner.file_by_rel_path(rel_path)
        }
        fn lookup_literal(
            &self,
            rel_path: &Path,
        ) -> (
            Option<ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            let _project_read = self.project_reads.path(self.as_project(), rel_path);
            self.inner.lookup_literal(rel_path)
        }
        fn read_file_snapshot(
            &self,
            file: &ProjectFile,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
            if file.rel_path() == Path::new(self.path) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected unreadable manifest",
                ));
            }
            self.inner.read_file_snapshot(file)
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: a manifest that failed to read aborted the whole native Python publication"
    )]
    fn a_manifest_read_failure_is_recorded_without_aborting_publication() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("healthy/pyproject.toml", VALID)
            .file("healthy/src/a.py", "def a(): pass\n")
            .file("pkg/pyproject.toml", VALID)
            .file("pkg/src/b.py", "def b(): pass\n")
            .build();
        let project: Arc<dyn Project> = Arc::new(UnreadableManifest {
            inner: brokk_bifrost_core::analyzer::project::FilesystemProject::new(fixture.root())
                .unwrap(),
            path: "pkg/pyproject.toml",
            project_reads: brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot::default(),
        });
        let directory = tempfile::tempdir().unwrap();
        let db = directory.path().join("test.db");
        let environment = PythonNativeEnvironment::open(&db, fixture.root(), profile()).unwrap();
        let revision = environment.publish_project(project).unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        assert_eq!(
            open_unavailable_rows(&db),
            [(
                "pkg/pyproject.toml".to_owned(),
                "read_unavailable".to_owned()
            )]
        );
        let rendered = environment.render(revision).unwrap();
        assert!(
            rendered.contains("python_manifest_unknown | pkg/src/b.py"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("python_manifest_unknown | healthy/src/a.py"),
            "{rendered}"
        );
    }
}
