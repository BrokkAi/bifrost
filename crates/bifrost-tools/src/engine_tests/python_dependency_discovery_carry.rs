//! Python dependency-discovery evidence across an incremental update (#19534).
//!
//! The predicates under test are `PythonDependencyResolver::is_discovery_candidate`
//! and `discovery_membership_languages`. These tests exercise the production
//! carry gate (`WorkspaceAnalyzer::carry_verified_dependency_evidence`) through
//! a real `update`, and read the result with the same passive sampler lifecycle
//! and host reporting use.
//!
//! Every fixture keeps discovery carryable: a workspace that declares no
//! `requires-python` resolves the assumed standard library, which reports no
//! diagnostic, so the evidence it publishes can be carried at all.
//!
//! A failed `update` returns a clone of the predecessor with its evidence
//! intact, and it returns before the carry gate runs at all. So every update
//! here proves first that it succeeded and that the generation it returned
//! shows the change in its own membership, and only then reads the evidence.

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::semantic_model::{
    CatalogOptions, DependencyPackLimits, SemanticModelActivationRequest,
    SemanticModelRuntimeLimits, SemanticPackCatalog,
};
use brokk_bifrost_analysis::analyzer::workspace::{
    DependencyPackEcosystem, DependencyPackWorkspaceContext, WorkspaceAnalyzer,
};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_test_macros::hardwon;
use std::collections::BTreeSet;
use std::sync::Arc;

struct Fixture {
    _temp: tempfile::TempDir,
    root: std::path::PathBuf,
}

impl Fixture {
    fn new(files: &[(&str, &str)]) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("source");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        for (path, source) in files {
            ProjectFile::new(root.clone(), *path).write(source).unwrap();
        }
        Self { _temp: temp, root }
    }

    fn workspace(&self) -> WorkspaceAnalyzer {
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&self.root).unwrap());
        WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap()
    }

    fn changes(&self, paths: &[&str]) -> BTreeSet<ProjectFile> {
        paths
            .iter()
            .map(|path| ProjectFile::new(self.root.clone(), *path))
            .collect()
    }

    fn write(&self, path: &str, source: &str) {
        ProjectFile::new(self.root.clone(), path)
            .write(source)
            .unwrap();
    }

    fn remove(&self, path: &str) {
        std::fs::remove_file(self.root.join(path)).unwrap();
    }

    /// Update for one path that the fixture has just created or deleted, and
    /// prove the returned generation is a real successor that shows the change.
    ///
    /// A failed update returns before `carry_verified_dependency_evidence` and
    /// hands back a clone of the predecessor, whose evidence is intact and
    /// whose membership does not show the change. Both are asserted here, so a
    /// positive control cannot pass on a fallback clone.
    fn update_showing(
        &self,
        workspace: &WorkspaceAnalyzer,
        path: &str,
        added: bool,
    ) -> WorkspaceAnalyzer {
        let file = ProjectFile::new(self.root.clone(), path);
        assert_eq!(
            lists(workspace, &file),
            !added,
            "{path}: the predecessor's membership must not already show the change"
        );
        let updated = workspace.update(&self.changes(&[path]));
        assert!(
            !updated.has_update_failure(),
            "{path}: a failed update returns the predecessor, before the carry gate"
        );
        assert_eq!(
            lists(&updated, &file),
            added,
            "{path}: the new generation's membership must show the change"
        );
        updated
    }
}

/// Whether this generation's own membership lists `file`.
fn lists(workspace: &WorkspaceAnalyzer, file: &ProjectFile) -> bool {
    workspace
        .analyzer()
        .generation_membership()
        .listing()
        .expect("a published generation has its listing")
        .files()
        .contains(file)
}

/// Whether this generation's own membership holds a Python file.
fn python_present(workspace: &WorkspaceAnalyzer) -> bool {
    workspace
        .analyzer()
        .generation_membership()
        .language_present(Language::Python)
}

/// Activate the Python ecosystem so the workspace publishes discovery evidence.
fn activate(workspace: &WorkspaceAnalyzer) {
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let cancellation = CancellationToken::default();
    let activation = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        approximate_standard_libraries: Vec::new(),
        evidence: Vec::new(),
        controls: Vec::new(),
        limits: SemanticModelRuntimeLimits::default(),
    };
    workspace.activate_dependency_packs(
        &AnalyzerConfig::default(),
        &[DependencyPackEcosystem::Python],
        DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &activation,
            limits: DependencyPackLimits::default(),
            cancellation: &cancellation,
        },
    );
}

/// Whether the generation still holds Python dependency-discovery evidence.
fn carried(analyzer: &dyn IAnalyzer) -> bool {
    analyzer
        .peek_dependency_discovery_evidence(Language::Python)
        .is_some()
}

const KEEP_PY: &str = "def retained():\n    return 1\n";
/// A manifest discovery reads and parses without an unresolved declaration
/// that would make preparation report a diagnostic.
const PYPROJECT: &str = "[project]\nname = \"demo\"\n";

#[test]
#[hardwon(
    "#19534: adding or removing an ordinary .py file discarded carried Python dependency-discovery evidence"
)]
fn ordinary_python_file_addition_and_removal_keep_discovery_evidence() {
    let fixture = Fixture::new(&[("keep.py", KEEP_PY), ("pyproject.toml", PYPROJECT)]);
    let workspace = fixture.workspace();
    activate(&workspace);
    assert!(
        carried(workspace.analyzer()),
        "activation published evidence"
    );

    fixture.write("added.py", "def added():\n    pass\n");
    let updated = fixture.update_showing(&workspace, "added.py", true);
    assert!(
        carried(updated.analyzer()),
        "an added .py file reads nothing discovery reads"
    );

    fixture.remove("added.py");
    let updated = fixture.update_showing(&updated, "added.py", false);
    assert!(
        carried(updated.analyzer()),
        "a removed .py file reads nothing discovery reads"
    );

    // A nested source file and a package marker are ordinary Python files too.
    // The refusals in the two tests below prove the carry gate itself runs on
    // this update path, so these positive controls read its verdict and not an
    // update that never reached it.
    fixture.write("pkg/__init__.py", "");
    let updated = fixture.update_showing(&updated, "pkg/__init__.py", true);
    assert!(
        carried(updated.analyzer()),
        "an added __init__.py is a language input, not a discovery input"
    );
}

#[test]
fn discovery_input_addition_and_removal_still_invalidate() {
    // `carries_while_present` is false for a declaration that pins a CPython
    // version: preparation then needs an installed standard-library pack, which
    // this ephemeral catalog has none of, so the evidence it publishes is not
    // carryable at all and only the addition direction can be proven. The lock
    // and requirements inputs name the workspace's own project or a range, so
    // they block activation without resolving a dependency of their own.
    for (name, source, carries_while_present) in [
        ("pyproject.toml", PYPROJECT, true),
        (
            "setup.py",
            "from setuptools import setup\nsetup(name=\"demo\")\n",
            true,
        ),
        ("setup.cfg", "[options]\npackages = demo\n", true),
        (".python-version", "3.12.1\n", false),
        (
            "uv.lock",
            "version = 1\nrequires-python = \">=3.11\"\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n",
            true,
        ),
        (
            "poetry.lock",
            "[metadata]\nlock-version = \"2.0\"\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = { type = \"directory\", url = \".\" }\n",
            true,
        ),
        ("requirements.txt", "requests>=2.0\n", true),
        ("nested/pyproject.toml", PYPROJECT, true),
    ] {
        // Adding a real discovery input must discard carried evidence.
        let fixture = Fixture::new(&[("keep.py", KEEP_PY)]);
        let workspace = fixture.workspace();
        activate(&workspace);
        assert!(
            carried(workspace.analyzer()),
            "{name}: activation published evidence"
        );
        fixture.write(name, source);
        let updated = fixture.update_showing(&workspace, name, true);
        assert!(
            !carried(updated.analyzer()),
            "adding {name} must discard carried evidence"
        );

        if !carries_while_present {
            continue;
        }

        // Removing one must too, and the control proves the fixture is
        // carryable with the input present, so the refusal is not vacuous.
        let fixture = Fixture::new(&[("keep.py", KEEP_PY), (name, source)]);
        let workspace = fixture.workspace();
        activate(&workspace);
        assert!(
            carried(workspace.analyzer()),
            "{name}: activation published evidence"
        );
        fixture.write("control.py", "value = 1\n");
        let updated = fixture.update_showing(&workspace, "control.py", true);
        assert!(
            carried(updated.analyzer()),
            "{name}: an ordinary .py addition still carries"
        );
        fixture.remove(name);
        let updated = fixture.update_showing(&updated, name, false);
        assert!(
            !carried(updated.analyzer()),
            "removing {name} must discard carried evidence"
        );
    }
}

#[test]
fn first_and_last_python_file_still_invalidate() {
    // 0 -> 1: the workspace gains the Python language.
    let fixture = Fixture::new(&[
        ("main.rb", "class First\nend\n"),
        ("pyproject.toml", PYPROJECT),
    ]);
    let workspace = fixture.workspace();
    activate(&workspace);
    assert!(
        carried(workspace.analyzer()),
        "activation published evidence"
    );
    assert!(
        !python_present(&workspace),
        "the predecessor's membership holds no Python file"
    );
    fixture.write("first.py", "value = 1\n");
    let updated = fixture.update_showing(&workspace, "first.py", true);
    assert!(
        python_present(&updated),
        "the new generation's membership holds a Python file"
    );
    assert!(
        !carried(updated.analyzer()),
        "the first .py file changes the workspace language set"
    );

    // 1 -> 0: the workspace loses the Python language.
    let fixture = Fixture::new(&[
        ("main.rb", "class First\nend\n"),
        ("only.py", "value = 1\n"),
    ]);
    let workspace = fixture.workspace();
    activate(&workspace);
    assert!(
        carried(workspace.analyzer()),
        "activation published evidence"
    );
    // The control proves this fixture is carryable, so the refusal below is
    // the language transition and not an uncarryable baseline.
    fixture.write("second.py", "value = 2\n");
    let updated = fixture.update_showing(&workspace, "second.py", true);
    assert!(
        carried(updated.analyzer()),
        "an ordinary .py addition still carries"
    );
    fixture.remove("second.py");
    let updated = fixture.update_showing(&updated, "second.py", false);
    assert!(
        carried(updated.analyzer()),
        "an ordinary .py removal still carries"
    );
    assert!(
        python_present(&updated),
        "the workspace still holds a Python file"
    );
    fixture.remove("only.py");
    let updated = fixture.update_showing(&updated, "only.py", false);
    assert!(
        !python_present(&updated),
        "the new generation's membership holds no Python file"
    );
    assert!(
        !carried(updated.analyzer()),
        "removing the last .py file changes the workspace language set"
    );
}
