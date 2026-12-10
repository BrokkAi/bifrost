use super::aliases::php_namespace_to_fq;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, ProjectFile};
use brokk_bifrost_core::hash::HashSet;
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct PhpComposerAutoload {
    psr4_roots: Vec<Psr4Root>,
}

impl PhpComposerAutoload {
    pub fn from_project(project: &dyn Project) -> Self {
        let Some(manifest) = composer_manifest_file(project) else {
            return Self::default();
        };
        let Ok(source) = project.read_source(&manifest) else {
            return Self::default();
        };
        let Ok(json) = serde_json::from_str::<Value>(&source) else {
            return Self::default();
        };

        let mut roots = Vec::new();
        collect_psr4_roots(json.get("autoload"), &mut roots);
        collect_psr4_roots(json.get("autoload-dev"), &mut roots);
        Self { psr4_roots: roots }
    }

    pub fn manifest_changed(file: &ProjectFile) -> bool {
        file.rel_path() == Path::new("composer.json")
    }

    pub fn is_empty(&self) -> bool {
        self.psr4_roots.is_empty()
    }

    pub fn target_is_autoloaded(&self, index: &dyn CodeUnitIndex, target: &CodeUnit) -> bool {
        if self.is_empty() {
            return false;
        }
        if target.is_class() {
            return self.class_is_autoloaded(index.project(), target);
        }
        index
            .parent_of(target)
            .as_ref()
            .is_some_and(|owner| self.class_is_autoloaded(index.project(), owner))
    }

    /// Whether Composer's PSR-4 loader loads `class_unit` from the file that
    /// declares it. `ClassLoader::findFileWithExtension` tries the longest
    /// registered prefix first and each prefix's directories in order, then
    /// the empty-prefix fallback directories, and loads the first candidate
    /// file that exists. A class whose own file comes after an existing
    /// candidate is never loaded from it.
    pub fn class_is_autoloaded(&self, project: &dyn Project, class_unit: &CodeUnit) -> bool {
        if !class_unit.is_class() {
            return false;
        }
        let declared = normalize_rel_path(class_unit.source().rel_path());
        let fq_name = class_unit.fq_name();
        let segments = fq_name.as_str().split('.').collect::<Vec<_>>();
        let prefixed = (1..segments.len()).rev().flat_map(|length| {
            let namespace = segments[..length].join(".");
            let class_path = segments_to_path(&segments[length..]);
            self.psr4_roots
                .iter()
                .filter(move |root| root.namespace == namespace)
                .flat_map(|root| root.paths.iter())
                .map(move |path| path.join(&class_path))
        });
        let fallback = self
            .psr4_roots
            .iter()
            .filter(|root| root.namespace.is_empty())
            .flat_map(|root| root.paths.iter())
            .map(|path| path.join(segments_to_path(&segments)));
        prefixed
            .chain(fallback)
            .map(normalize_rel_path)
            .find(|candidate| *candidate == declared || project_file_exists(project, candidate))
            .is_some_and(|loaded| loaded == declared)
    }
}

fn composer_manifest_file(project: &dyn Project) -> Option<ProjectFile> {
    project.file_by_rel_path(Path::new("composer.json"))
}

fn project_file_exists(project: &dyn Project, rel_path: &Path) -> bool {
    project.file_by_rel_path(rel_path).is_some()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Psr4Root {
    namespace: String,
    paths: Vec<PathBuf>,
}

fn collect_psr4_roots(section: Option<&Value>, roots: &mut Vec<Psr4Root>) {
    let Some(psr4) = section.and_then(|section| section.get("psr-4")) else {
        return;
    };
    let Some(entries) = psr4.as_object() else {
        return;
    };
    for (namespace, paths) in entries {
        // Composer refuses a non-empty PSR-4 prefix without a trailing
        // namespace separator ("psr-4 namespaces must end with a namespace
        // separator"), and its class loader never matches one.
        if !namespace.is_empty() && !namespace.ends_with('\\') {
            continue;
        }
        let paths = composer_paths(paths);
        if paths.is_empty() {
            continue;
        }
        roots.push(Psr4Root {
            namespace: php_namespace_to_fq(namespace),
            paths,
        });
    }
}

fn composer_paths(value: &Value) -> Vec<PathBuf> {
    match value {
        Value::String(path) => normalized_composer_path(path).into_iter().collect(),
        Value::Array(paths) => {
            let mut seen = HashSet::default();
            paths
                .iter()
                .filter_map(Value::as_str)
                .filter_map(normalized_composer_path)
                .filter(|path| seen.insert(path.clone()))
                .collect()
        }
        _ => Vec::new(),
    }
}

fn normalized_composer_path(path: &str) -> Option<PathBuf> {
    let normalized = path.trim().replace('\\', "/");
    if normalized.is_empty() {
        return Some(PathBuf::new());
    }
    normalize_project_relative_path(Path::new(&normalized))
}

fn segments_to_path(segments: &[&str]) -> PathBuf {
    let mut path = segments.iter().collect::<PathBuf>();
    path.set_extension("php");
    path
}

fn normalize_project_relative_path(path: &Path) -> Option<PathBuf> {
    brokk_bifrost_core::path_utils::normalize_relative_path_from(Path::new(""), path)
}

fn normalize_rel_path(path: impl AsRef<Path>) -> PathBuf {
    normalize_project_relative_path(path.as_ref()).unwrap_or_else(|| path.as_ref().to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::model::{CodeUnitType, Language, Range};
    use brokk_bifrost_core::analyzer::project::FilesystemProject;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;

    struct Index {
        project: FilesystemProject,
        owner: CodeUnit,
    }

    impl Project for Index {
        fn root(&self) -> &Path {
            self.project.root()
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.project.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.project.all_files()
        }
        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.project.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.project.file_by_rel_path(path)
        }
        fn read_source(&self, file: &ProjectFile) -> std::io::Result<String> {
            self.project.read_source(file)
        }
        fn read_file_snapshot(
            &self,
            file: &ProjectFile,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
            self.project.read_file_snapshot(file)
        }
        fn read_source_snapshot(
            &self,
            file: &ProjectFile,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot> {
            self.project.read_source_snapshot(file)
        }
    }

    impl CodeUnitIndex for Index {
        fn project(&self) -> &dyn Project {
            &self.project
        }
        fn languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([Language::Php])
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            Box::new(std::iter::once(self.owner.clone()))
        }
        fn parent_of(&self, _: &CodeUnit) -> Option<CodeUnit> {
            Some(self.owner.clone())
        }
        fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit(&self, _: &ProjectFile, _: &Range) -> Option<CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<CodeUnit> {
            unimplemented!()
        }
        fn get_skeleton(&self, _: &CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_skeleton_header(&self, _: &CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_sources(&self, _: &CodeUnit, _: bool) -> BTreeSet<String> {
            unimplemented!()
        }
    }

    #[test]
    #[hardwon(
        "#7233: review of #7228: PSR-4 membership ignored Composer's longest-prefix lookup and accepted prefixes without a trailing separator"
    )]
    fn composer_manifest_format_boundary() {
        // Composer's PSR-4 schema maps namespaces to a string or an array;
        // PSR-4 maps remaining namespace components and the basename to .php.
        // Its class loader tries the longest prefix first and loads the first
        // candidate file that exists, and rejects a non-empty prefix that
        // does not end with a namespace separator.
        let manifest = serde_json::json!({
            "autoload": {"psr-4": {
                "App\\": "src/", "App\\Sub\\": "sub/", "NoSep": "nosep/",
                "Multi\\": ["modern/", "legacy/"], "": "fallback/"
            }},
            "autoload-dev": {"psr-4": {"Tests\\": "tests/"}}
        })
        .to_string();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("composer.json"), &manifest).unwrap();
        std::fs::write(root.join("composer.lock"), "{}").unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub").join("Widget.php"), "<?php\n").unwrap();
        {
            let project = FilesystemProject::new(root.clone()).unwrap();
            let mut index = Index {
                project,
                owner: CodeUnit::new(
                    ProjectFile::new(&root, "src/Service.php"),
                    CodeUnitType::Class,
                    "App",
                    "Service",
                ),
            };
            let autoload = PhpComposerAutoload::from_project(&index);
            let rows = [
                ("App", "Service", "src/Service.php", true),
                ("App.Package", "Service", "src/Package/Service.php", true),
                ("Tests", "Helper", "tests/Helper.php", true),
                ("Multi", "Modern", "modern/Modern.php", true),
                ("Multi", "Legacy", "legacy/Legacy.php", true),
                (
                    "Vendor.Package",
                    "Service",
                    "fallback/Vendor/Package/Service.php",
                    true,
                ),
                ("App", "Service", "Service.php", false),
                ("App", "Service", "src/Other.php", false),
                ("App", "Service", "src/Service.phtml", false),
                ("Vendor", "OffPath", "misc/OffPath.php", false),
                ("Application", "Service", "src/Service.php", false),
                ("App.Sub", "Widget", "src/Sub/Widget.php", false),
                ("App.Sub", "Widget", "sub/Widget.php", true),
                ("App.Sub", "Other", "src/Sub/Other.php", true),
                ("NoSep", "Thing", "nosep/Thing.php", false),
            ];
            for (namespace, class, path, expected) in rows {
                let file = ProjectFile::new(&root, path);
                let owner = CodeUnit::new(file.clone(), CodeUnitType::Class, namespace, class);
                let member = CodeUnit::new(
                    file,
                    CodeUnitType::Function,
                    owner.fq_name().as_str(),
                    "run",
                );
                index.owner = owner.clone();
                assert_eq!(
                    autoload.class_is_autoloaded(&index, &owner),
                    expected,
                    "{owner:?}"
                );
                assert_eq!(
                    autoload.target_is_autoloaded(&index, &owner),
                    expected,
                    "class {owner:?}"
                );
                assert_eq!(
                    autoload.target_is_autoloaded(&index, &member),
                    expected,
                    "member {member:?}"
                );
                assert!(!autoload.class_is_autoloaded(&index, &member));
            }
        }
    }
}
