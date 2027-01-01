//! Go import resolution: how an `import "path"` line binds to workspace files
//! and to a local package name.
//!
//! The `ImportAnalysisProvider` impl itself stays in `brokk-bifrost-analysis`
//! because it is memoized on `GoMemoCaches` (moka, deliberately kept out of
//! this crate and out of core). Everything it memoizes is computed here from a
//! [`CodeUnitIndex`], a [`GoWorkspacePathIndex`], and an explicit file list.

use crate::packages::{GoWorkspacePathIndex, HistoricalGoImportRoute, canonical_go_package_name};
use brokk_bifrost_core::analyzer::model::ImportInfo;
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

static VERSION_SUFFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.v\d+$").expect("valid Go module version suffix regex"));

/// The local name an unaliased import of an unread Go package presumably
/// binds. Only the package's `package` clause is authoritative; this is the
/// path's last element, or the element before it when the last is a module
/// major-version suffix (`/v2`, `/v10`), with a gopkg.in-style `.vN` suffix
/// then stripped once. `v0` and `v1` are never major-version suffixes, so
/// `k8s.io/api/core/v1` (which declares `package v1`) keeps `v1`.
pub fn default_go_import_local_name(import_path: &str) -> String {
    let mut elements = import_path.rsplit('/');
    let last = elements.next().unwrap_or(import_path);
    let tail = match elements.next() {
        Some(parent) if !parent.is_empty() && is_go_major_version_suffix(last) => parent,
        _ => last,
    };
    VERSION_SUFFIX_RE.replace(tail, "").to_string()
}

/// Whether a path element is a Go module major-version suffix: `v` followed by
/// a decimal number of at least 2 with no leading zero. The digits are checked
/// as text, so a long digit run cannot overflow.
fn is_go_major_version_suffix(element: &str) -> bool {
    let Some(digits) = element.strip_prefix('v') else {
        return false;
    };
    match digits.as_bytes() {
        [b'1'] => false,
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// The quoted import path out of a raw `import ...` snippet.
/// The import path a Go `import` binds, from its structured path.
///
/// `parse_go_import_spec` splits the path literal on Go's own '/' separator, so
/// rejoining the segments reproduces the literal's value exactly. This replaced
/// re-scanning `raw_snippet` for its last whitespace-delimited word and
/// trimming quote characters off it.
pub fn go_import_path(import: &ImportInfo) -> Option<String> {
    let path = import.path.as_ref()?;
    let rendered = path.render_segments("/");
    (!rendered.is_empty()).then_some(rendered)
}

/// Legacy directory-suffix import match, used only as a fallback when no
/// declaration's canonical package equals the import path (module-less or
/// vendored layouts).
///
/// Takes the directory key rather than the file so a caller testing one file
/// against many import paths computes [`parent_path_key`] once. The rule
/// itself lives here and nowhere else.
pub fn dir_suffix_matches(parent: &str, path: &str) -> bool {
    parent == path || path.ends_with(&format!("/{parent}")) || parent.ends_with(&format!("/{path}"))
}

pub fn parent_path_key(file: &ProjectFile) -> String {
    file.parent().to_string_lossy().replace('\\', "/")
}

pub fn path_suffixes(path: &str) -> impl Iterator<Item = &str> {
    let mut suffixes = Vec::new();
    suffixes.push(path);
    suffixes.extend(
        path.match_indices('/')
            .map(|(index, _)| &path[index + 1..])
            .filter(|suffix| !suffix.is_empty()),
    );
    suffixes.into_iter()
}

/// The prebuilt import-resolution tables an `ImportAnalysisProvider` memoizes.
///
/// Grouping the three maps keeps the free functions below from taking the same
/// three arguments each; every field is data the caller already owns.
pub struct GoImportTables {
    pub package_files: Arc<HashMap<String, Arc<Vec<ProjectFile>>>>,
    pub declared_package_of_file: Arc<HashMap<ProjectFile, String>>,
    pub external_test_files: Arc<HashSet<ProjectFile>>,
    /// Historical test files whose ordinary package clause is unobserved.
    pub uncertain_test_files: Arc<HashSet<ProjectFile>>,
    pub dir_parent_files: Arc<HashMap<String, Arc<Vec<ProjectFile>>>>,
    pub dir_parent_suffix_files: Arc<HashMap<String, Arc<Vec<ProjectFile>>>>,
}

impl GoImportTables {
    /// A source admitted as an ordinary or internal-test package member.
    pub fn importable(&self, file: &ProjectFile) -> bool {
        !self.external_test_files.contains(file)
    }

    fn same_routed_package(&self, representative: &ProjectFile, target: &ProjectFile) -> bool {
        self.importable(target)
            && representative.parent() == target.parent()
            && self
                .declared_package_of_file
                .get(representative)
                .is_some_and(|package| self.declared_package_of_file.get(target) == Some(package))
    }
}

impl HistoricalGoImportRoute {
    /// Expand established directories without admitting a different clause.
    pub fn files(&self, tables: &GoImportTables, source: &ProjectFile) -> Vec<ProjectFile> {
        let mut files = Vec::new();
        let mut seen = HashSet::default();
        for representative in &self.representatives {
            if let Some(siblings) = tables
                .dir_parent_files
                .get(&parent_path_key(representative))
            {
                for sibling in siblings.iter() {
                    if sibling != source
                        && tables.same_routed_package(representative, sibling)
                        && seen.insert(sibling.clone())
                    {
                        files.push(sibling.clone());
                    }
                }
            }
        }
        files
    }

    /// Compare a target without expanding the representative's directory.
    pub fn membership(
        &self,
        tables: &GoImportTables,
        paths: &GoWorkspacePathIndex,
        source: &ProjectFile,
        target: &ProjectFile,
    ) -> Option<bool> {
        if source == target {
            return Some(false);
        }
        if tables.external_test_files.contains(target)
            && !tables.uncertain_test_files.contains(target)
        {
            return Some(false);
        }
        if self.refusal.is_some() || self.vendor_unconfirmed || self.relative_unconfirmed {
            return None;
        }
        for representative in &self.representatives {
            if representative.parent() != target.parent() {
                continue;
            }
            if self.ambiguous || paths.historical_directory_has_clause_variants(&target.parent()) {
                return None;
            }
            if !tables.declared_package_of_file.contains_key(representative)
                || !tables.declared_package_of_file.contains_key(target)
            {
                return None;
            }
            if tables.same_routed_package(representative, target) {
                return Some(true);
            }
            return None;
        }
        if !self.unavailable.is_empty() {
            return None;
        }
        if self.module_route
            && (paths.historical_directory_is_indeterminate(&target.parent())
                || tables.uncertain_test_files.contains(target))
        {
            return None;
        }
        if self.representatives.is_empty() {
            if let Some(Some(directory)) =
                crate::packages::go_relative_import_directory(source, &self.import_path)
                && directory != target.parent()
                && !self.uncertain
            {
                return Some(false);
            }
            return None;
        }
        Some(false)
    }
}

/// Files that `import_path` resolves to from `source_file`.
///
/// Historical subsets follow the workspace route, including vendor precedence.
/// Other inventories retain the package and directory fallback tables.
pub fn go_matching_import_files(
    tables: &GoImportTables,
    workspace_paths: &GoWorkspacePathIndex,
    source_file: &ProjectFile,
    import_path: &str,
) -> Vec<ProjectFile> {
    if let Some(route) = workspace_paths.historical_import_route(source_file, import_path) {
        return route.files(tables, source_file);
    }
    if crate::packages::go_relative_import_directory(source_file, import_path).is_some() {
        return routed_import_files(tables, workspace_paths, source_file, import_path);
    }
    if let Some(files) = tables.package_files.get(import_path) {
        let exact: Vec<_> = files
            .iter()
            .filter(|candidate| *candidate != source_file && tables.importable(candidate))
            .cloned()
            .collect();
        if !exact.is_empty() {
            return exact;
        }
    }

    let mut seen = HashSet::default();
    let mut matching = Vec::new();
    for suffix in path_suffixes(import_path) {
        if let Some(files) = tables.dir_parent_files.get(suffix) {
            for candidate in files.iter() {
                if candidate != source_file
                    && tables.importable(candidate)
                    && seen.insert(candidate.clone())
                {
                    matching.push(candidate.clone());
                }
            }
        }
    }
    if let Some(files) = tables.dir_parent_suffix_files.get(import_path) {
        for candidate in files.iter() {
            if candidate != source_file
                && tables.importable(candidate)
                && seen.insert(candidate.clone())
            {
                matching.push(candidate.clone());
            }
        }
    }
    matching
}

/// Check membership without expanding a routed directory into its siblings.
pub fn go_import_matches_file(
    tables: &GoImportTables,
    workspace_paths: &GoWorkspacePathIndex,
    source: &ProjectFile,
    import_path: &str,
    target: &ProjectFile,
) -> bool {
    if let Some(route) = workspace_paths.historical_import_route(source, import_path) {
        return route.membership(tables, workspace_paths, source, target) == Some(true);
    }
    if source == target
        || !tables.importable(target)
        || !tables.declared_package_of_file.contains_key(target)
    {
        return false;
    }
    if crate::packages::go_relative_import_directory(source, import_path).is_some() {
        return workspace_paths
            .import_files(source, import_path)
            .iter()
            .any(|representative| tables.same_routed_package(representative, target));
    }
    if let Some(exact) = tables.package_files.get(import_path)
        && exact
            .iter()
            .any(|file| file != source && tables.importable(file))
    {
        return exact.contains(target);
    }
    if legacy_suffix_has_candidates(tables, source, import_path) {
        return dir_suffix_matches(&parent_path_key(target), import_path);
    }
    workspace_paths
        .import_files(source, import_path)
        .iter()
        .any(|representative| tables.same_routed_package(representative, target))
}

fn legacy_suffix_has_candidates(
    tables: &GoImportTables,
    source: &ProjectFile,
    import_path: &str,
) -> bool {
    let has_other = |files: &Arc<Vec<ProjectFile>>| {
        files
            .iter()
            .any(|file| file != source && tables.importable(file))
    };
    path_suffixes(import_path)
        .any(|suffix| tables.dir_parent_files.get(suffix).is_some_and(has_other))
        || tables
            .dir_parent_suffix_files
            .get(import_path)
            .is_some_and(has_other)
}

/// Whether a known import reaches this file. `None` means that the route or
/// a package clause needed to decide membership is unavailable.
pub fn go_import_file_membership(
    tables: &GoImportTables,
    workspace_paths: &GoWorkspacePathIndex,
    source: &ProjectFile,
    import_path: &str,
    target: &ProjectFile,
) -> Option<bool> {
    if let Some(route) = workspace_paths.historical_import_route(source, import_path) {
        return route.membership(tables, workspace_paths, source, target);
    }
    if source == target || !tables.importable(target) {
        return Some(false);
    }
    if workspace_paths
        .unavailable_import_targets(source, import_path)
        .next()
        .is_some()
    {
        return None;
    }
    let relative = crate::packages::go_relative_import_directory(source, import_path);
    if matches!(relative, Some(None)) {
        return None;
    }
    if relative.is_some() {
        let representatives = workspace_paths.import_files(source, import_path);
        if representatives.is_empty() {
            return None;
        }
        let mut unknown = false;
        for representative in representatives {
            if representative.parent() != target.parent() {
                continue;
            }
            if !tables
                .declared_package_of_file
                .contains_key(&representative)
                || !tables.declared_package_of_file.contains_key(target)
            {
                unknown = true;
            } else if tables.same_routed_package(&representative, target) {
                return Some(true);
            }
        }
        return (!unknown).then_some(false);
    }
    if go_import_matches_file(tables, workspace_paths, source, import_path, target) {
        return Some(true);
    }
    let has_other = |files: &Arc<Vec<ProjectFile>>| {
        files
            .iter()
            .any(|file| file != source && tables.importable(file))
    };
    let exact = tables.package_files.get(import_path).is_some_and(has_other);
    let suffix = legacy_suffix_has_candidates(tables, source, import_path);
    if !tables.declared_package_of_file.contains_key(target) {
        let exact_sibling = tables.package_files.get(import_path).is_some_and(|files| {
            files.iter().any(|file| {
                file != source && tables.importable(file) && file.parent() == target.parent()
            })
        });
        let suffix_candidate =
            !exact && suffix && dir_suffix_matches(&parent_path_key(target), import_path);
        let routed_sibling = (exact || suffix)
            && workspace_paths
                .import_files(source, import_path)
                .iter()
                .any(|representative| representative.parent() == target.parent());
        if exact_sibling || suffix_candidate || routed_sibling {
            return None;
        }
    }
    if exact || suffix {
        // The selected route can name another target than the legacy table's
        // first hit. Avoid certifying its absence in a partial inventory.
        if workspace_paths
            .import_files(source, import_path)
            .iter()
            .any(|representative| tables.same_routed_package(representative, target))
        {
            return None;
        }
        return Some(false);
    }
    let representatives = workspace_paths.import_files(source, import_path);
    if representatives.is_empty() {
        return None;
    }
    if representatives.iter().any(|representative| {
        representative.parent() == target.parent()
            && (!tables.declared_package_of_file.contains_key(representative)
                || !tables.declared_package_of_file.contains_key(target))
    }) {
        None
    } else {
        Some(false)
    }
}

/// Expand only files of the routed package, excluding external test packages.
fn routed_import_files(
    tables: &GoImportTables,
    workspace_paths: &GoWorkspacePathIndex,
    source_file: &ProjectFile,
    import_path: &str,
) -> Vec<ProjectFile> {
    let mut files = Vec::new();
    let mut seen = HashSet::default();
    for representative in workspace_paths.import_files(source_file, import_path) {
        if let Some(siblings) = tables
            .dir_parent_files
            .get(&parent_path_key(&representative))
        {
            for sibling in siblings.iter() {
                if sibling != source_file
                    && tables.same_routed_package(&representative, sibling)
                    && seen.insert(sibling.clone())
                {
                    files.push(sibling.clone());
                }
            }
        }
    }
    files
}

/// Expand a workspace route when the legacy import tables found no match.
pub fn go_directory_sibling_import_files(
    tables: &GoImportTables,
    workspace_paths: &GoWorkspacePathIndex,
    source_file: &ProjectFile,
    import_path: &str,
) -> Vec<ProjectFile> {
    if let Some(route) = workspace_paths.historical_import_route(source_file, import_path) {
        return route.files(tables, source_file);
    }
    routed_import_files(tables, workspace_paths, source_file, import_path)
}

/// Every non-module top-level declaration `file`'s imports bring into scope.
pub fn go_imported_code_units_of(
    index: &dyn CodeUnitIndex,
    tables: &GoImportTables,
    workspace_paths: &GoWorkspacePathIndex,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> HashSet<CodeUnit> {
    let mut resolved = HashSet::default();
    for import in imports {
        if import.alias.as_deref() == Some("_") {
            continue;
        }
        let Some(path) = go_import_path(import) else {
            continue;
        };
        for target_file in go_matching_import_files(tables, workspace_paths, file, &path) {
            resolved.extend(
                index
                    .top_level_declarations(&target_file)
                    .into_iter()
                    .filter(|code_unit| !code_unit.is_module()),
            );
        }
    }
    resolved
}

#[derive(Default)]
pub struct GoDefinitionImportNamespaces {
    pub aliases: HashMap<String, Vec<String>>,
    pub dot_imports: Vec<String>,
    /// An import route is unresolved even if it has no specific source witness.
    pub imports_incomplete: bool,
    /// Whether missing package identity leaves the dot-import scope open.
    pub dot_imports_incomplete: bool,
    pub unavailable_targets: BTreeSet<ProjectFile>,
}

/// Resolve only `file`'s namespace from persisted import and package facts.
///
/// This deliberately avoids the whole-workspace package graph used by bulk
/// usage analysis. `package_clause_of` reports a file's declared `package`
/// clause, which only the persisting analyzer can answer, so it arrives as a
/// caller-supplied lookup rather than through a trait.
pub fn go_definition_import_namespaces(
    index: &dyn CodeUnitIndex,
    workspace_paths: &GoWorkspacePathIndex,
    package_clause_of: impl Fn(&ProjectFile) -> Option<String>,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> GoDefinitionImportNamespaces {
    go_definition_import_namespaces_with_project(
        None,
        index,
        workspace_paths,
        package_clause_of,
        file,
        imports,
    )
}

pub fn go_definition_import_namespaces_in_project(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    index: &dyn CodeUnitIndex,
    workspace_paths: &GoWorkspacePathIndex,
    package_clause_of: impl Fn(&ProjectFile) -> Option<String>,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> GoDefinitionImportNamespaces {
    go_definition_import_namespaces_with_project(
        Some(project),
        index,
        workspace_paths,
        package_clause_of,
        file,
        imports,
    )
}

fn go_definition_import_namespaces_with_project(
    project: Option<&dyn brokk_bifrost_core::analyzer::project::Project>,
    index: &dyn CodeUnitIndex,
    workspace_paths: &GoWorkspacePathIndex,
    package_clause_of: impl Fn(&ProjectFile) -> Option<String>,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> GoDefinitionImportNamespaces {
    let available = |file: &ProjectFile| {
        project.map_or_else(
            || crate::packages::go_package_identity_available(file),
            |project| crate::packages::go_package_identity_available_in_project(project, file),
        )
    };
    let mut result = GoDefinitionImportNamespaces::default();
    if !available(file) {
        result.unavailable_targets.insert(file.clone());
        result.dot_imports_incomplete = true;
        return result;
    }
    let by_alias = &mut result.aliases;
    let dot_imports = &mut result.dot_imports;
    for import in imports {
        let alias = import.alias.as_deref();
        if alias == Some("_") {
            continue;
        }
        let Some(path) = go_import_path(import) else {
            continue;
        };
        let targets = if let Some(route) = workspace_paths.historical_import_route(file, &path) {
            result.unavailable_targets.extend(route.unavailable);
            if route.uncertain || route.refusal.is_some() {
                result.imports_incomplete = true;
                result.dot_imports_incomplete |= alias == Some(".");
                continue;
            }
            route.representatives
        } else {
            let unavailable = workspace_paths
                .unavailable_import_targets(file, &path)
                .collect::<Vec<_>>();
            if !unavailable.is_empty() {
                result
                    .unavailable_targets
                    .extend(unavailable.into_iter().cloned());
                result.dot_imports_incomplete |= alias == Some(".");
                continue;
            }
            workspace_paths.import_files(file, &path)
        };
        let mut blocked = false;
        let vendor_suffix = format!("/vendor/{path}");
        let mut packages: Vec<String> = targets
            .iter()
            .filter_map(|target| {
                if !available(target) {
                    result.unavailable_targets.insert(target.clone());
                    blocked = true;
                    return None;
                }
                if !index.is_analyzed(target) {
                    return None;
                }
                let declared = package_clause_of(target)?;
                match project.map_or_else(
                    || canonical_go_package_name(target, &declared),
                    |project| {
                        crate::packages::canonical_go_package_name_in_project(
                            project, target, &declared,
                        )
                    },
                ) {
                    Ok(package) => Some(package),
                    Err(_) => {
                        result.unavailable_targets.insert(target.clone());
                        blocked = true;
                        None
                    }
                }
            })
            .filter(|package| {
                package == &path
                    || package.strip_prefix("vendor/") == Some(path.as_str())
                    || package.ends_with(&vendor_suffix)
            })
            .collect();
        if blocked {
            result.dot_imports_incomplete |= alias == Some(".");
            continue;
        }
        packages.sort();
        packages.dedup();
        if packages.is_empty() {
            // Preserve the source import path for packages outside the
            // indexed workspace so callers can report an import boundary.
            packages.push(path.clone());
        }
        match alias {
            Some(".") => dot_imports.extend(packages),
            Some(explicit) => by_alias
                .entry(explicit.to_string())
                .or_default()
                .extend(packages),
            None => {
                let local = targets
                    .iter()
                    .filter(|candidate| index.is_analyzed(candidate))
                    .find_map(&package_clause_of)
                    .filter(|package| !package.is_empty())
                    .or_else(|| import.identifier.clone())
                    .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(&path).to_string());
                by_alias.entry(local).or_default().extend(packages);
            }
        }
    }
    for packages in by_alias.values_mut() {
        packages.sort();
        packages.dedup();
    }
    dot_imports.sort();
    dot_imports.dedup();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::model::{
        Language, Range, StructuredImportPath, StructuredImportPathKind,
    };
    use brokk_bifrost_core::analyzer::project::{
        FileSetProject, Project, ProjectBuildAuthority, ProjectFileSnapshot,
    };
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    use brokk_bifrost_test_macros::hardwon;
    use std::path::{Path, PathBuf};

    struct HistoricalSources(FileSetProject);
    impl Project for HistoricalSources {
        fn root(&self) -> &Path {
            self.0.root()
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.0.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.0.all_files()
        }
        fn all_files_with_omissions(
            &self,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
        {
            self.0.all_files_with_omissions()
        }
        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.0.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.0.file_by_rel_path(path)
        }
        fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
            self.0.lookup_literal(path)
        }
        fn read_file_snapshot(&self, file: &ProjectFile) -> std::io::Result<ProjectFileSnapshot> {
            std::fs::read(file.abs_path()).map(ProjectFileSnapshot::disk)
        }
        fn build_authority(&self) -> ProjectBuildAuthority<'_> {
            ProjectBuildAuthority::MissingRevision
        }
    }

    struct TestIndex<'a> {
        project: &'a dyn Project,
        files: Vec<ProjectFile>,
    }
    impl CodeUnitIndex for TestIndex<'_> {
        fn project(&self) -> &dyn Project {
            self.project
        }
        fn languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([Language::Go])
        }
        fn analyzed_files(&self) -> Vec<ProjectFile> {
            self.files.clone()
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            Box::new(std::iter::empty())
        }
        fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<CodeUnit> {
            BTreeSet::new()
        }
        fn enclosing_code_unit(&self, _: &ProjectFile, _: &Range) -> Option<CodeUnit> {
            None
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<CodeUnit> {
            None
        }
        fn get_skeleton(&self, _: &CodeUnit) -> Option<String> {
            None
        }
        fn get_skeleton_header(&self, _: &CodeUnit) -> Option<String> {
            None
        }
        fn get_sources(&self, _: &CodeUnit, _: bool) -> BTreeSet<String> {
            BTreeSet::new()
        }
    }

    fn import(alias: Option<&str>) -> ImportInfo {
        ImportInfo {
            raw_snippet: String::new(),
            is_wildcard: false,
            is_global: false,
            identifier: Some("dep".to_owned()),
            alias: alias.map(str::to_owned),
            path: Some(StructuredImportPath {
                segments: ["example.test", "dep"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                kind: Some(StructuredImportPathKind::Namespace),
                lexical_prefixes: Vec::new(),
                lexical_scopes: Vec::new(),
                declaration_start_byte: 0,
            }),
            binder_span: None,
        }
    }

    #[test]
    #[hardwon("#17042: test-only vendor package cannot expose farther candidates")]
    fn historical_internal_test_only_vendor_is_not_a_settled_route() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("cmd/main.go", "package main\n"),
            (
                "cmd/vendor/example.test/dep/near_test.go",
                "package dep\nfunc Near() {}\n",
            ),
            (
                "vendor/example.test/dep/dep.go",
                "package dep\nfunc Far() {}\n",
            ),
            (
                "cmd/vendor/example.test/dep/near.go",
                "package dep\nfunc Normal() {}\n",
            ),
        ] {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let near_test = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/near_test.go");
        let near = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/near.go");
        let far = ProjectFile::new(repo.path(), "vendor/example.test/dep/dep.go");
        let selected = [
            source.rel_path().to_path_buf(),
            near_test.rel_path().to_path_buf(),
            far.rel_path().to_path_buf(),
        ];
        let project = HistoricalSources(
            FileSetProject::new(repo.path(), selected.clone())
                .with_missing_revision_build_authority(),
        );
        let clause =
            |file: &ProjectFile| Some(if file == &source { "main" } else { "dep" }.to_owned());
        let paths = GoWorkspacePathIndex::build(&project, clause, &HashSet::default(), Vec::new);
        let mut declared = HashMap::default();
        declared.insert(source.clone(), "main".to_owned());
        declared.insert(near_test.clone(), "dep".to_owned());
        declared.insert(far.clone(), "dep".to_owned());
        let mut directories = HashMap::default();
        directories.insert(
            "cmd/vendor/example.test/dep".to_owned(),
            Arc::new(vec![near_test.clone()]),
        );
        directories.insert(
            "vendor/example.test/dep".to_owned(),
            Arc::new(vec![far.clone()]),
        );
        let mut tables = GoImportTables {
            package_files: Arc::new(HashMap::default()),
            declared_package_of_file: Arc::new(declared),
            external_test_files: Arc::new(HashSet::default()),
            uncertain_test_files: Arc::new(HashSet::default()),
            dir_parent_files: Arc::new(directories),
            dir_parent_suffix_files: Arc::new(HashMap::default()),
        };
        let route = paths
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain);
        assert!(route.representatives.is_empty());
        assert!(route.unavailable.contains(&near_test));
        assert!(route.files(&tables, &source).is_empty());
        assert_eq!(route.membership(&tables, &paths, &source, &far), None);
        assert!(go_matching_import_files(&tables, &paths, &source, "example.test/dep").is_empty());
        let index = TestIndex {
            project: &project,
            files: vec![source.clone(), near_test.clone(), far.clone()],
        };
        let namespaces = go_definition_import_namespaces_in_project(
            &project,
            &index,
            &paths,
            clause,
            &source,
            &[import(None), import(Some("."))],
        );
        assert!(namespaces.imports_incomplete);
        assert!(namespaces.dot_imports_incomplete);
        assert!(namespaces.aliases.is_empty());
        assert!(namespaces.dot_imports.is_empty());
        assert!(namespaces.unavailable_targets.contains(&near_test));

        let with_ordinary = HistoricalSources(
            FileSetProject::new(
                repo.path(),
                selected.into_iter().chain([near.rel_path().to_path_buf()]),
            )
            .with_missing_revision_build_authority(),
        );
        Arc::make_mut(&mut tables.declared_package_of_file).insert(near.clone(), "dep".to_owned());
        let paths =
            GoWorkspacePathIndex::build(&with_ordinary, clause, &HashSet::default(), Vec::new);
        let route = paths
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert_eq!(route.representatives, vec![near, far]);
    }

    #[test]
    #[hardwon("#17042: established membership survives a competing uncertain module")]
    fn historical_membership_distinguishes_competition_and_external_tests() {
        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("cmd/main.go", "package main\n"),
            ("cmd/go.mod", "module example.test/app\n"),
            (
                "cmd/vendor/modules.txt",
                "# example.test/other v1.0.0\nexample.test/other\n",
            ),
            ("a/dep/go.mod", "module example.test/dep\n"),
            ("a/dep/dep.go", "package dep\n"),
            ("a/dep/dep_windows.go", "package other\n"),
            ("a/dep/dep_test.go", "package dep_test\n"),
            ("a/dep/broken.go", "broken\n"),
            ("b/dep/go.mod", "module example.test/dep\n"),
            ("b/dep/dep_test.go", "package dep\n"),
        ] {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let file = |path| ProjectFile::new(repo.path(), path);
        let source = file("cmd/main.go");
        let target = file("a/dep/dep.go");
        let variant = file("a/dep/dep_windows.go");
        let external = file("a/dep/dep_test.go");
        let broken = file("a/dep/broken.go");
        let competitor = file("b/dep/dep_test.go");
        let selected = [
            "cmd/main.go",
            "cmd/go.mod",
            "cmd/vendor/modules.txt",
            "a/dep/go.mod",
            "a/dep/dep.go",
            "a/dep/dep_windows.go",
            "a/dep/dep_test.go",
            "a/dep/broken.go",
            "b/dep/go.mod",
            "b/dep/dep_test.go",
        ];
        let project = HistoricalSources(
            FileSetProject::new(repo.path(), selected.map(PathBuf::from))
                .with_missing_revision_build_authority(),
        );
        let clauses: HashMap<_, _> = [
            (source.clone(), "main"),
            (target.clone(), "dep"),
            (variant.clone(), "other"),
            (external.clone(), "dep_test"),
            (competitor.clone(), "dep"),
        ]
        .into_iter()
        .map(|(file, clause)| (file, clause.to_owned()))
        .collect();
        let paths = GoWorkspacePathIndex::build(
            &project,
            |file| clauses.get(file).cloned(),
            &HashSet::default(),
            Vec::new,
        );
        let mut directories = HashMap::default();
        directories.insert(
            "a/dep".to_owned(),
            Arc::new(vec![
                target.clone(),
                variant.clone(),
                external.clone(),
                broken.clone(),
            ]),
        );
        let tables = GoImportTables {
            package_files: Arc::new(HashMap::default()),
            declared_package_of_file: Arc::new(clauses),
            external_test_files: Arc::new([external.clone()].into_iter().collect()),
            uncertain_test_files: Arc::new(HashSet::default()),
            dir_parent_files: Arc::new(directories),
            dir_parent_suffix_files: Arc::new(HashMap::default()),
        };
        let route = paths
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain);
        assert!(route.unavailable.contains(&competitor));
        assert_eq!(route.representatives, vec![target.clone(), variant.clone()]);
        assert_eq!(
            route.files(&tables, &source),
            vec![target.clone(), variant.clone()]
        );
        assert_eq!(route.membership(&tables, &paths, &source, &target), None);
        assert_eq!(
            route.membership(&tables, &paths, &source, &external),
            Some(false)
        );
        for uncertain in [&variant, &broken, &competitor] {
            assert_eq!(route.membership(&tables, &paths, &source, uncertain), None);
        }
        let equal_clauses = GoWorkspacePathIndex::build(
            &project,
            |file| {
                if file == &variant {
                    Some("dep".to_owned())
                } else {
                    tables.declared_package_of_file.get(file).cloned()
                }
            },
            &HashSet::default(),
            Vec::new,
        );
        assert_ne!(paths.read_answer(), equal_clauses.read_answer());
        let single_clause = HistoricalSources(
            FileSetProject::new(
                repo.path(),
                selected
                    .into_iter()
                    .filter(|path| *path != "a/dep/dep_windows.go")
                    .map(PathBuf::from),
            )
            .with_missing_revision_build_authority(),
        );
        let paths = GoWorkspacePathIndex::build(
            &single_clause,
            |file| tables.declared_package_of_file.get(file).cloned(),
            &HashSet::default(),
            Vec::new,
        );
        let route = paths
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.unavailable.contains(&competitor));
        assert_eq!(
            route.membership(&tables, &paths, &source, &target),
            Some(true)
        );
    }

    #[test]
    #[hardwon("#17042: incomplete exact-table matches cannot disprove a routed vendor target")]
    fn incomplete_exact_competitor_keeps_vendor_target_unknown() {
        use brokk_bifrost_core::analyzer::project::TestProject;
        let repo = tempfile::tempdir().unwrap();
        for (path, source) in [
            ("go.mod", "module example.test/root\n"),
            ("cmd/main.go", "package main\n"),
            ("cmd/vendor/example.test/dep/dep.go", "package dep\n"),
            ("actual/dep.go", "package dep\n"),
            ("actual/unparsed.go", "invalid\n"),
            ("cmd/vendor/example.test/dep/unparsed.go", "invalid\n"),
            ("missing/unparsed.go", "invalid\n"),
        ] {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let project = TestProject::new(repo.path(), Language::Go);
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let vendor = ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/dep.go");
        let exact = ProjectFile::new(repo.path(), "actual/dep.go");
        let missing = ProjectFile::new(repo.path(), "missing/unparsed.go");
        let exact_unreadable = ProjectFile::new(repo.path(), "actual/unparsed.go");
        let routed_unreadable =
            ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/unparsed.go");
        let paths = GoWorkspacePathIndex::build(
            &project,
            |file| {
                if file == &missing || file == &exact_unreadable || file == &routed_unreadable {
                    None
                } else {
                    Some(if file == &source { "main" } else { "dep" }.to_owned())
                }
            },
            &HashSet::default(),
            Vec::new,
        );
        assert!(!paths.is_complete());
        assert!(!paths.has_missing_revision_build_authority());
        assert_eq!(
            paths.import_files(&source, "example.test/dep"),
            vec![vendor.clone()]
        );
        let mut declared = HashMap::default();
        declared.insert(source.clone(), "main".to_owned());
        declared.insert(vendor.clone(), "dep".to_owned());
        declared.insert(exact.clone(), "dep".to_owned());
        let mut packages = HashMap::default();
        packages.insert("example.test/dep".to_owned(), Arc::new(vec![exact]));
        let mut directories = HashMap::default();
        directories.insert(
            "cmd/vendor/example.test/dep".to_owned(),
            Arc::new(vec![vendor.clone()]),
        );
        let tables = GoImportTables {
            package_files: Arc::new(packages),
            declared_package_of_file: Arc::new(declared),
            external_test_files: Arc::new(HashSet::default()),
            uncertain_test_files: Arc::new(HashSet::default()),
            dir_parent_files: Arc::new(directories),
            dir_parent_suffix_files: Arc::new(HashMap::default()),
        };
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "example.test/dep", &vendor),
            None
        );
        assert_eq!(
            go_import_file_membership(
                &tables,
                &paths,
                &source,
                "example.test/dep",
                &exact_unreadable
            ),
            None
        );
        assert_eq!(
            go_import_file_membership(
                &tables,
                &paths,
                &source,
                "example.test/dep",
                &routed_unreadable
            ),
            None
        );
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "example.test/dep", &missing),
            Some(false)
        );
        assert_eq!(
            go_directory_sibling_import_files(&tables, &paths, &source, "example.test/dep"),
            vec![vendor.clone()]
        );
        let mut suffixes = HashMap::default();
        suffixes.insert("example.test/dep".to_owned(), Arc::new(vec![vendor]));
        let suffix_tables = GoImportTables {
            package_files: Arc::new(HashMap::default()),
            declared_package_of_file: Arc::clone(&tables.declared_package_of_file),
            external_test_files: Arc::clone(&tables.external_test_files),
            uncertain_test_files: Arc::clone(&tables.uncertain_test_files),
            dir_parent_files: Arc::clone(&tables.dir_parent_files),
            dir_parent_suffix_files: Arc::new(suffixes),
        };
        assert_eq!(
            go_import_file_membership(
                &suffix_tables,
                &paths,
                &source,
                "example.test/dep",
                &routed_unreadable
            ),
            None
        );
        assert_eq!(
            go_import_file_membership(
                &suffix_tables,
                &paths,
                &source,
                "example.test/dep",
                &missing
            ),
            Some(false)
        );
    }

    #[test]
    #[hardwon("#17042: historical relative routes remain usable but cannot prove membership")]
    fn historical_relative_candidates_are_partial_while_current_routes_are_exact() {
        let repo = tempfile::tempdir().unwrap();
        for (path, text) in [
            ("cmd/main.go", "package main\n"),
            ("cmd/helper.go", "package main\n"),
            ("cmd/dep/dep.go", "package dep\n"),
            ("dep/outer.go", "package dep\n"),
        ] {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let file = |path| ProjectFile::new(repo.path(), path);
        let source = file("cmd/main.go");
        let helper = file("cmd/helper.go");
        let near = file("cmd/dep/dep.go");
        let outer = file("dep/outer.go");
        let selected = [
            "cmd/main.go",
            "cmd/helper.go",
            "cmd/dep/dep.go",
            "dep/outer.go",
        ];
        let project = HistoricalSources(
            FileSetProject::new(repo.path(), selected.map(PathBuf::from))
                .with_missing_revision_build_authority(),
        );
        let clause = |file: &ProjectFile| {
            Some(
                if file.parent() == Path::new("cmd") {
                    "main"
                } else {
                    "dep"
                }
                .to_owned(),
            )
        };
        let paths = GoWorkspacePathIndex::build(&project, clause, &HashSet::default(), Vec::new);
        let tables = GoImportTables {
            package_files: Arc::new(HashMap::default()),
            declared_package_of_file: Arc::new(
                [
                    (source.clone(), "main".to_owned()),
                    (helper.clone(), "main".to_owned()),
                    (near.clone(), "dep".to_owned()),
                    (outer.clone(), "dep".to_owned()),
                ]
                .into_iter()
                .collect(),
            ),
            external_test_files: Arc::new(HashSet::default()),
            uncertain_test_files: Arc::new(HashSet::default()),
            dir_parent_files: Arc::new(
                [
                    (
                        "cmd".to_owned(),
                        Arc::new(vec![source.clone(), helper.clone()]),
                    ),
                    ("cmd/dep".to_owned(), Arc::new(vec![near.clone()])),
                    ("dep".to_owned(), Arc::new(vec![outer.clone()])),
                ]
                .into_iter()
                .collect(),
            ),
            dir_parent_suffix_files: Arc::new(HashMap::default()),
        };
        for (path, target) in [("./dep", &near), ("../dep", &outer), (".", &helper)] {
            let route = paths.historical_import_route(&source, path).unwrap();
            assert!(route.uncertain && route.relative_unconfirmed);
            assert_eq!(
                go_matching_import_files(&tables, &paths, &source, path),
                vec![target.clone()]
            );
            assert_eq!(
                go_import_file_membership(&tables, &paths, &source, path, target),
                None
            );
        }
        let current =
            brokk_bifrost_core::analyzer::project::TestProject::new(repo.path(), Language::Go);
        let paths = GoWorkspacePathIndex::build(&current, clause, &HashSet::default(), Vec::new);
        assert_eq!(
            go_matching_import_files(&tables, &paths, &source, "./dep"),
            vec![near.clone()]
        );
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "./dep", &near),
            Some(true)
        );
    }

    #[test]
    #[hardwon("#17042: direct import membership must honor a relative directory fallback")]
    fn incomplete_relative_import_membership_matches_routed_fallback() {
        use brokk_bifrost_core::analyzer::project::TestProject;

        let repo = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("cmd/main.go", "package main\n"),
            ("dep/root.go", "package dep\n"),
            ("cmd/dep/a.go", "not a package clause\n"),
            ("cmd/dep/dep.go", "package dep\n"),
            ("cmd/dep/external_test.go", "package dep_test\n"),
            ("other/missing.go", "package other\n"),
        ] {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let project = TestProject::new(repo.path(), Language::Go);
        let source = ProjectFile::new(repo.path(), "cmd/main.go");
        let target = ProjectFile::new(repo.path(), "cmd/dep/dep.go");
        let root_target = ProjectFile::new(repo.path(), "dep/root.go");
        let external = ProjectFile::new(repo.path(), "cmd/dep/external_test.go");
        let missing = ProjectFile::new(repo.path(), "other/missing.go");
        let unreadable_clause = ProjectFile::new(repo.path(), "cmd/dep/a.go");
        let paths = GoWorkspacePathIndex::build(
            &project,
            |file| {
                if file == &missing || file == &unreadable_clause {
                    None
                } else if file == &source {
                    Some("main".to_owned())
                } else if file == &external {
                    Some("dep_test".to_owned())
                } else {
                    Some("dep".to_owned())
                }
            },
            &HashSet::default(),
            Vec::new,
        );
        assert!(!paths.is_complete());
        assert!(!paths.has_missing_revision_build_authority());
        assert_eq!(paths.import_files(&source, "./dep"), vec![target.clone()]);
        let mut declared = HashMap::default();
        declared.insert(source.clone(), "main".to_owned());
        declared.insert(target.clone(), "dep".to_owned());
        declared.insert(root_target.clone(), "dep".to_owned());
        declared.insert(external.clone(), "dep_test".to_owned());
        let mut directories = HashMap::default();
        directories.insert("cmd".to_owned(), Arc::new(vec![source.clone()]));
        directories.insert("dep".to_owned(), Arc::new(vec![root_target.clone()]));
        directories.insert(
            "cmd/dep".to_owned(),
            Arc::new(vec![target.clone(), external.clone()]),
        );
        let tables = GoImportTables {
            package_files: Arc::new(HashMap::default()),
            declared_package_of_file: Arc::new(declared),
            external_test_files: Arc::new([external.clone()].into_iter().collect()),
            uncertain_test_files: Arc::new(HashSet::default()),
            dir_parent_files: Arc::new(directories),
            dir_parent_suffix_files: Arc::new(HashMap::default()),
        };
        assert_eq!(
            go_matching_import_files(&tables, &paths, &source, "./dep"),
            vec![target.clone()]
        );
        assert_eq!(
            go_directory_sibling_import_files(&tables, &paths, &source, "./dep"),
            vec![target.clone()]
        );
        assert!(go_import_matches_file(
            &tables, &paths, &source, "./dep", &target
        ));
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "./dep", &target),
            Some(true)
        );
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "./dep", &external),
            Some(false)
        );
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "./dep", &missing),
            Some(false)
        );
        let unknown = ProjectFile::new(repo.path(), "cmd/dep/unknown.go");
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "./dep", &unknown),
            None
        );
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "./missing", &target),
            None
        );
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "./missing", &source),
            Some(false)
        );
        assert_eq!(
            go_matching_import_files(&tables, &paths, &source, "../dep"),
            vec![root_target.clone()]
        );
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "../dep", &root_target),
            Some(true)
        );
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "../../outside", &root_target),
            None
        );
        assert!(go_matching_import_files(&tables, &paths, &source, "../../outside").is_empty());
    }

    #[test]
    #[hardwon("#17042: historical vendor fallback remains a candidate without an exact binding")]
    fn historical_root_vendor_imports_keep_candidate_and_open_namespace() {
        let repo = tempfile::tempdir().unwrap();
        let files = [
            ("main.go", "package main\n"),
            (
                "vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("vendor/example.test/dep/dep.go", "package dep\n"),
        ];
        for (path, contents) in files {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let source = ProjectFile::new(repo.path(), "main.go");
        let target = ProjectFile::new(repo.path(), "vendor/example.test/dep/dep.go");
        let project = HistoricalSources(
            FileSetProject::new(repo.path(), files.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        );
        let index = TestIndex {
            project: &project,
            files: vec![source.clone(), target.clone()],
        };
        let paths = GoWorkspacePathIndex::build(
            &project,
            |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
            &HashSet::default(),
            Vec::new,
        );
        assert_eq!(
            paths.import_files(&source, "example.test/dep"),
            vec![target.clone()]
        );
        assert!(!paths.is_complete());
        let namespaces = go_definition_import_namespaces_in_project(
            &project,
            &index,
            &paths,
            |_| Some("dep".to_owned()),
            &source,
            &[import(None), import(Some("alias")), import(Some("."))],
        );
        assert!(namespaces.imports_incomplete);
        assert!(namespaces.dot_imports_incomplete);
        assert!(namespaces.aliases.is_empty());
        assert!(namespaces.dot_imports.is_empty());
        let tables = GoImportTables {
            package_files: Arc::new(HashMap::default()),
            declared_package_of_file: Arc::new(
                [
                    (source.clone(), "main".to_owned()),
                    (target.clone(), "dep".to_owned()),
                ]
                .into_iter()
                .collect(),
            ),
            external_test_files: Arc::new(HashSet::default()),
            uncertain_test_files: Arc::new(HashSet::default()),
            dir_parent_files: Arc::new(
                [(
                    "vendor/example.test/dep".to_owned(),
                    Arc::new(vec![target.clone()]),
                )]
                .into_iter()
                .collect(),
            ),
            dir_parent_suffix_files: Arc::new(HashMap::default()),
        };
        assert_eq!(
            go_matching_import_files(&tables, &paths, &source, "example.test/dep"),
            vec![target.clone()]
        );
        assert_eq!(
            go_import_file_membership(&tables, &paths, &source, "example.test/dep", &target),
            None
        );

        let current =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(repo.path()).unwrap();
        let current_index = TestIndex {
            project: &current,
            files: vec![source.clone(), target.clone()],
        };
        let current_paths = GoWorkspacePathIndex::build(
            &current,
            |file| Some(if file == &source { "main" } else { "dep" }.to_owned()),
            &HashSet::default(),
            Vec::new,
        );
        assert!(current_paths.is_complete());
        let current_namespaces = go_definition_import_namespaces_in_project(
            &current,
            &current_index,
            &current_paths,
            |_| Some("dep".to_owned()),
            &source,
            &[import(None), import(Some("alias")), import(Some("."))],
        );
        let expected = vec!["example.test/dep".to_owned()];
        assert!(!current_namespaces.imports_incomplete);
        assert!(!current_namespaces.dot_imports_incomplete);
        assert_eq!(current_namespaces.aliases.get("dep"), Some(&expected));
        assert_eq!(current_namespaces.aliases.get("alias"), Some(&expected));
        assert_eq!(current_namespaces.dot_imports, expected);
        let mut inputs = Vec::new();
        assert_eq!(
            crate::packages::go_vendored_module_in_project(&project, &target, |input| inputs
                .push(input.clone())),
            None
        );
        assert!(
            inputs
                .iter()
                .any(|input| matches!(input, crate::packages::GoModuleInput::Unavailable))
        );
    }

    #[test]
    #[hardwon("#23017: unaliased Go v2+ module imports bound their `/vN` suffix, not the package")]
    fn presumed_import_name_steps_over_major_version_suffixes_only() {
        let cases = [
            ("github.com/Azure/sdk/compute/armcompute/v9", "armcompute"),
            ("example.com/foo/v2", "foo"),
            ("example.com/foo/v10", "foo"),
            ("example.com/api/v0", "v0"),
            ("k8s.io/api/core/v1", "v1"),
            ("example.com/foo/v02", "v02"),
            ("example.com/foo/V2", "V2"),
            ("example.com/foo/v2beta1", "v2beta1"),
            ("example.com/v2", "example.com"),
            ("v2", "v2"),
            ("/v2", "v2"),
            ("foo/v2/sub", "sub"),
            ("example.com/foo.v2/v3", "foo"),
            ("gopkg.in/yaml.v3", "yaml"),
        ];
        let actual: Vec<_> = cases
            .iter()
            .map(|(path, _)| (*path, default_go_import_local_name(path)))
            .collect();
        let expected: Vec<_> = cases
            .iter()
            .map(|(path, name)| (*path, (*name).to_owned()))
            .collect();
        assert_eq!(actual, expected);
    }
}
