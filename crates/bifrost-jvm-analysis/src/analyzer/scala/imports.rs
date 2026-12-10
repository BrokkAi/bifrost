//! `ScalaAnalyzer`'s import resolution: the analyzer-facing half of Scala's
//! import handling.
//!
//! The node-reading half -- structured import/export parsing and the lexical
//! scope path -- is [`brokk_bifrost_jvm::scala::imports`].

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::common::language_for_file as file_language;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BulkFileStateSource;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::model::ImportInfo;

use brokk_bifrost_core::analyzer::capabilities::ImportReachability;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::capabilities::build_reverse_file_index;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::hash::HashSet;
use std::sync::Arc;

use brokk_bifrost_jvm::scala::imports::{
    is_scala_importable_direct_member, is_scala_importable_top_level,
};
use brokk_bifrost_jvm::scala::wildcard_imports::{
    ScalaExplicitImportFacts, ScalaExplicitImportTier, ScalaWildcardImportEnvironment,
    ScalaWildcardImportOwner, ScalaWildcardOwnerFacts, ScalaWildcardOwnerKind,
    resolve_scala_explicit_import_tier, resolve_scala_wildcard_import_environment,
    scala_import_path, scala_import_path_candidates, scala_import_reachability,
};

use crate::analyzer::scala::ScalaAnalyzer;

use brokk_bifrost_jvm::scala::imports::scala_enclosing_template_owner_fq_names;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

fn scala_sorted_package_namespace_exists(sorted_packages: &[String], candidate: &str) -> bool {
    let descendant_prefix = format!("{candidate}.");
    let exact = sorted_packages
        .binary_search_by(|package| package.as_str().cmp(candidate))
        .is_ok();
    let index =
        sorted_packages.partition_point(|package| package.as_str() < descendant_prefix.as_str());
    exact
        || sorted_packages
            .get(index)
            .is_some_and(|package| package.starts_with(&descendant_prefix))
}

fn scala_import_name_candidates(request: &str) -> Vec<String> {
    let normalized = brokk_bifrost_jvm::scala::scala_normalize_full_name(request);
    let mut candidates = vec![
        request.to_string(),
        normalized.clone(),
        format!("{normalized}$"),
    ];
    candidates.sort();
    candidates.dedup();
    candidates
}

fn scala_structured_name_key(name: &brokk_bifrost_core::analyzer::fq_name::FqName) -> String {
    brokk_bifrost_jvm::scala::scala_normalize_fq_name(name).display_native(
        Language::Scala,
        brokk_bifrost_core::analyzer::fq_name::segment_interner(),
    )
}

#[derive(Default)]
pub(crate) struct ScalaFileDependencyIndex {
    package_by_file: HashMap<ProjectFile, String>,
    type_identifiers_by_file: HashMap<ProjectFile, HashSet<String>>,
    same_package_declarations_by_name: HashMap<String, HashMap<String, HashSet<ProjectFile>>>,
    importable_files_by_package: HashMap<String, HashSet<ProjectFile>>,
    declaration_files: HashMap<String, HashSet<ProjectFile>>,
    direct_member_files: HashMap<String, HashSet<ProjectFile>>,
    stable_singletons: HashSet<String>,
    package_namespaces: Vec<String>,
    export_dependencies: HashMap<ProjectFile, HashSet<ProjectFile>>,
}

impl ScalaFileDependencyIndex {
    pub(super) fn retained_bytes(&self) -> usize {
        fn table<K, V>(capacity: usize) -> usize {
            capacity
                .saturating_mul(2)
                .saturating_mul(std::mem::size_of::<(K, V)>() + 1)
        }
        fn string_set(set: &HashSet<String>) -> usize {
            table::<String, ()>(set.capacity()).saturating_add(
                set.iter()
                    .map(String::capacity)
                    .fold(0usize, usize::saturating_add),
            )
        }
        fn files_map(map: &HashMap<String, HashSet<ProjectFile>>) -> usize {
            table::<String, HashSet<ProjectFile>>(map.capacity()).saturating_add(
                map.iter()
                    .map(|(name, files)| {
                        name.capacity().saturating_add(
                            crate::analyzer::jvm::hierarchy::retained_referencing_file_set_bytes(
                                files,
                            ),
                        )
                    })
                    .fold(0usize, usize::saturating_add),
            )
        }
        table::<ProjectFile, String>(self.package_by_file.capacity())
            .saturating_add(
                self.package_by_file
                    .iter()
                    .map(|(file, value)| {
                        crate::analyzer::jvm::hierarchy::retained_referencing_file_bytes(file)
                            .saturating_add(value.capacity())
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(table::<ProjectFile, HashSet<String>>(
                self.type_identifiers_by_file.capacity(),
            ))
            .saturating_add(
                self.type_identifiers_by_file
                    .iter()
                    .map(|(file, set)| {
                        crate::analyzer::jvm::hierarchy::retained_referencing_file_bytes(file)
                            .saturating_add(string_set(set))
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(table::<String, HashMap<String, HashSet<ProjectFile>>>(
                self.same_package_declarations_by_name.capacity(),
            ))
            .saturating_add(
                self.same_package_declarations_by_name
                    .iter()
                    .map(|(name, map)| name.capacity().saturating_add(files_map(map)))
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(files_map(&self.importable_files_by_package))
            .saturating_add(files_map(&self.declaration_files))
            .saturating_add(files_map(&self.direct_member_files))
            .saturating_add(string_set(&self.stable_singletons))
            .saturating_add(
                self.package_namespaces
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>()),
            )
            .saturating_add(
                self.package_namespaces
                    .iter()
                    .map(String::capacity)
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(table::<ProjectFile, HashSet<ProjectFile>>(
                self.export_dependencies.capacity(),
            ))
            .saturating_add(
                self.export_dependencies
                    .iter()
                    .map(|(file, set)| {
                        crate::analyzer::jvm::hierarchy::retained_referencing_file_bytes(file)
                            .saturating_add(
                            crate::analyzer::jvm::hierarchy::retained_referencing_file_set_bytes(
                                set,
                            ),
                        )
                    })
                    .fold(0usize, usize::saturating_add),
            )
    }

    fn build(
        analyzer: &ScalaAnalyzer,
        files: &[ProjectFile],
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<Self> {
        let states = analyzer.bulk_file_states(files.iter().cloned(), BulkFileStateSource::Omit);
        if cancellation.is_cancelled() {
            return None;
        }
        let scala_file_count = files
            .iter()
            .filter(|file| file_language(file) == Language::Scala)
            .count();
        if states.len() != scala_file_count {
            return None;
        }

        let mut index = Self::default();
        let mut export_sources = Vec::new();
        for (file, state) in &states {
            if cancellation.is_cancelled() {
                return None;
            }
            index
                .package_by_file
                .insert(file.clone(), state.package_name.clone());
            index
                .type_identifiers_by_file
                .insert(file.clone(), state.type_identifiers.clone());
            for declaration in &state.declarations {
                index
                    .declaration_files
                    .entry(scala_structured_name_key(declaration.fq()))
                    .or_default()
                    .insert(file.clone());
                if declaration.is_class() && declaration.fq_name().ends_with('$') {
                    index
                        .stable_singletons
                        .insert(scala_structured_name_key(declaration.fq()));
                }
                if is_scala_importable_top_level(declaration) {
                    index
                        .importable_files_by_package
                        .entry(declaration.package_name().to_string())
                        .or_default()
                        .insert(file.clone());
                    index
                        .same_package_declarations_by_name
                        .entry(declaration.package_name().to_string())
                        .or_default()
                        .entry(
                            brokk_bifrost_jvm::scala::scala_short_name_terminal_segment(
                                declaration.short_name(),
                            )
                            .trim_end_matches('$')
                            .to_string(),
                        )
                        .or_default()
                        .insert(file.clone());
                }
            }
            for (owner, children) in state.children.iter() {
                let owner = scala_structured_name_key(owner.fq());
                for child in children
                    .iter()
                    .filter(|child| is_scala_importable_direct_member(child))
                {
                    index
                        .direct_member_files
                        .entry(owner.clone())
                        .or_default()
                        .insert(child.source().clone());
                }
            }
            if !state.scala_exports.is_empty() {
                export_sources.push((
                    file.clone(),
                    state.package_name.clone(),
                    state.imports.clone(),
                    state
                        .scala_exports
                        .values()
                        .flatten()
                        .map(|export| export.owner_path.clone())
                        .collect::<Vec<_>>(),
                ));
            }
        }
        index.package_namespaces = index.importable_files_by_package.keys().cloned().collect();
        index.package_namespaces.sort_unstable();

        for (file, package, imports, export_paths) in export_sources {
            if cancellation.is_cancelled() {
                return None;
            }
            let mut dependencies = resolve_file_imports(&index, analyzer, &file, &imports);
            for owner_path in export_paths {
                let rendered = owner_path.join(".");
                for candidate in
                    scala_import_path_candidates(&rendered, std::slice::from_ref(&package))
                {
                    dependencies.extend(index.declaration_files(&candidate));
                }
            }
            if dependencies.is_empty() {
                dependencies.extend(
                    index
                        .same_package_declarations_by_name
                        .get(&package)
                        .into_iter()
                        .flat_map(HashMap::values)
                        .flatten()
                        .cloned(),
                );
            }
            dependencies.remove(&file);
            if !dependencies.is_empty() {
                index.export_dependencies.insert(file, dependencies);
            }
        }
        Some(index)
    }

    fn package_exists(&self, candidate: &str) -> bool {
        scala_sorted_package_namespace_exists(&self.package_namespaces, candidate)
    }

    fn declaration_files(&self, candidate: &str) -> impl Iterator<Item = ProjectFile> + '_ {
        scala_import_name_candidates(candidate)
            .into_iter()
            .flat_map(|name| {
                self.declaration_files
                    .get(&name)
                    .into_iter()
                    .flatten()
                    .cloned()
            })
    }

    fn packages_in_tree(&self, package: &str) -> Vec<String> {
        let prefix = format!("{package}.");
        let start = self
            .package_namespaces
            .partition_point(|p| p.as_str() < prefix.as_str());
        let mut packages = Vec::new();
        if self.importable_files_by_package.contains_key(package) {
            packages.push(package.to_string());
        }
        packages.extend(
            self.package_namespaces[start..]
                .iter()
                .take_while(|p| p.starts_with(&prefix))
                .cloned(),
        );
        packages
    }
}

trait FileImportLookup {
    fn package_exists(&self, candidate: &str) -> bool;
    fn package_of_file(&self, file: &ProjectFile) -> Option<String>;
    fn packages_in_tree(&self, package: &str) -> Vec<String>;
    fn package_files(&self, package: &str) -> HashSet<ProjectFile>;
    fn files_in_package_tree(&self, package: &str) -> HashSet<ProjectFile> {
        self.packages_in_tree(package)
            .iter()
            .flat_map(|p| self.package_files(p))
            .collect()
    }
    fn declaration_files(&self, candidate: &str) -> HashSet<ProjectFile>;
    fn direct_member_files(&self, candidate: &str) -> HashSet<ProjectFile>;
    fn owner_facts(&self, candidate: &str) -> ScalaWildcardOwnerFacts;
}

impl FileImportLookup for ScalaFileDependencyIndex {
    fn package_exists(&self, candidate: &str) -> bool {
        self.package_exists(candidate)
    }
    fn package_of_file(&self, file: &ProjectFile) -> Option<String> {
        self.package_by_file.get(file).cloned()
    }
    fn packages_in_tree(&self, package: &str) -> Vec<String> {
        self.packages_in_tree(package)
    }
    fn package_files(&self, package: &str) -> HashSet<ProjectFile> {
        self.importable_files_by_package
            .get(package)
            .cloned()
            .unwrap_or_default()
    }
    fn declaration_files(&self, candidate: &str) -> HashSet<ProjectFile> {
        self.declaration_files(candidate).collect()
    }
    fn direct_member_files(&self, candidate: &str) -> HashSet<ProjectFile> {
        scala_import_name_candidates(candidate)
            .iter()
            .flat_map(|name| {
                self.direct_member_files
                    .get(name)
                    .into_iter()
                    .flatten()
                    .cloned()
            })
            .collect()
    }
    fn owner_facts(&self, candidate: &str) -> ScalaWildcardOwnerFacts {
        ScalaWildcardOwnerFacts {
            package: self.importable_files_by_package.contains_key(candidate),
            stable_singleton: scala_import_name_candidates(candidate)
                .iter()
                .any(|name| self.stable_singletons.contains(name)),
        }
    }
}

struct PointFileImportLookup<'a> {
    analyzer: &'a ScalaAnalyzer,
    index: super::ScalaRelationalDefinitionIndex,
}

impl PointFileImportLookup<'_> {
    fn new(analyzer: &ScalaAnalyzer) -> PointFileImportLookup<'_> {
        let (index, _) = super::scala_store_backed_indexes(analyzer.inner.clone());
        PointFileImportLookup {
            analyzer,
            index: Arc::try_unwrap(index).ok().expect("unshared point index"),
        }
    }
    fn package_declarations(&self, package: &str) -> Vec<CodeUnit> {
        use brokk_bifrost_core::analyzer::{RelationalDefinitionQuery, RelationalDefinitionValue};
        match self.index.unfiltered_definition_query(
            brokk_bifrost_core::analyzer::RelationalName::stable(super::scala_package_fq_name(
                package,
            )),
            RelationalDefinitionQuery::StructuralChildren,
        ) {
            RelationalDefinitionValue::Definitions(units) => units
                .into_iter()
                .filter(is_scala_importable_top_level)
                .collect(),
            _ => unreachable!("Scala package children query returned the wrong shape"),
        }
    }
    fn definitions(&self, candidate: &str) -> Vec<CodeUnit> {
        use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
        use brokk_bifrost_core::analyzer::{
            RelationalDefinitionQuery, RelationalDefinitionValue, RelationalName,
        };
        let candidates = scala_import_name_candidates(candidate);
        let mut names = Vec::new();
        for candidate in &candidates {
            names.push((
                self.index.rendered_fq(candidate),
                RelationalDefinitionQuery::NormalizedName,
            ));
            let identifier = self.index.terminal_identifier(candidate);
            if !identifier.is_empty() {
                let mut name = FqName::new();
                name.push(segment_interner().intern(identifier, SegmentKind::Unknown));
                names.push((name, RelationalDefinitionQuery::Identifier { file: None }));
            }
        }
        let mut units = Vec::new();
        for (name, query) in names {
            if name.is_empty() {
                continue;
            }
            match self
                .index
                .unfiltered_definition_query(RelationalName::stable(name), query)
            {
                RelationalDefinitionValue::Definitions(found) => units.extend(found),
                _ => unreachable!("Scala definition query returned the wrong shape"),
            }
        }
        units.retain(|unit| candidates.contains(&scala_structured_name_key(unit.fq())));
        units.sort();
        units.dedup();
        units
    }
    fn packages(&self, package: &str) -> Vec<String> {
        use brokk_bifrost_core::analyzer::{
            PackageRelationKind, PackageRelationValue, RelationalDefinitionQuery,
            RelationalDefinitionValue,
        };
        match self.index.package_query(
            package,
            RelationalDefinitionQuery::PackageRelation(PackageRelationKind::Descendants),
        ) {
            RelationalDefinitionValue::PackageRelation(PackageRelationValue::Packages(
                packages,
            )) => packages,
            _ => unreachable!("Scala package descendants query returned the wrong shape"),
        }
    }
}
impl FileImportLookup for PointFileImportLookup<'_> {
    fn package_exists(&self, candidate: &str) -> bool {
        !self.package_files(candidate).is_empty()
            || self
                .packages(candidate)
                .iter()
                .any(|p| !self.package_files(p).is_empty())
    }
    fn package_of_file(&self, file: &ProjectFile) -> Option<String> {
        self.analyzer.inner.package_name_of(file)
    }
    fn packages_in_tree(&self, package: &str) -> Vec<String> {
        let mut packages = self.packages(package);
        packages.push(package.to_string());
        packages.retain(|p| !self.package_files(p).is_empty());
        packages.sort_unstable();
        packages.dedup();
        packages
    }
    fn package_files(&self, package: &str) -> HashSet<ProjectFile> {
        self.package_declarations(package)
            .into_iter()
            .map(|u| u.source().clone())
            .collect()
    }
    fn declaration_files(&self, candidate: &str) -> HashSet<ProjectFile> {
        self.definitions(candidate)
            .into_iter()
            .map(|u| u.source().clone())
            .collect()
    }
    fn direct_member_files(&self, candidate: &str) -> HashSet<ProjectFile> {
        self.definitions(candidate)
            .iter()
            .flat_map(|owner| self.analyzer.inner.direct_children(owner))
            .filter(is_scala_importable_direct_member)
            .map(|u| u.source().clone())
            .collect()
    }
    fn owner_facts(&self, candidate: &str) -> ScalaWildcardOwnerFacts {
        ScalaWildcardOwnerFacts {
            package: !self.package_files(candidate).is_empty(),
            stable_singleton: self
                .definitions(candidate)
                .iter()
                .any(|u| u.is_class() && u.fq_name().ends_with('$')),
        }
    }
}

fn resolve_file_imports(
    lookup: &impl FileImportLookup,
    analyzer: &ScalaAnalyzer,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> HashSet<ProjectFile> {
    let Some(source_package) = lookup.package_of_file(file) else {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        analyzer.record_unattributed_read();
        analyzer.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                file.clone(),
            ),
        );
        return HashSet::default();
    };
    let wildcard_environment = resolve_scala_wildcard_import_environment(
        imports,
        std::slice::from_ref(&source_package),
        |start| scala_enclosing_template_owner_fq_names(analyzer, analyzer, file, start),
        |candidate| lookup.owner_facts(candidate),
    );
    let mut imported = HashSet::default();
    for (import_index, info) in imports.iter().enumerate() {
        let Some(path) = scala_import_path(info) else {
            continue;
        };
        if info.is_wildcard {
            for owner in wildcard_environment
                .owners
                .iter()
                .filter(|owner| owner.import_index == import_index)
            {
                match owner.kind {
                    ScalaWildcardOwnerKind::Package => {
                        imported.extend(lookup.package_files(&owner.fqn))
                    }
                    ScalaWildcardOwnerKind::StableSingleton => {
                        imported.extend(lookup.declaration_files(&owner.declaration_fqn()));
                        imported.extend(lookup.direct_member_files(&owner.declaration_fqn()));
                    }
                }
            }
            continue;
        }
        let package_prefixes = info
            .path
            .as_ref()
            .map(|path| path.lexical_prefixes.as_slice())
            .filter(|prefixes| !prefixes.is_empty())
            .unwrap_or(std::slice::from_ref(&source_package));
        let Some(tier) = resolve_scala_explicit_import_tier(&path, package_prefixes, |candidate| {
            ScalaExplicitImportFacts {
                declaration: !lookup.declaration_files(candidate).is_empty(),
                package: lookup.package_exists(candidate),
            }
        }) else {
            if let Some(path) = &info.path {
                for prefix_len in (1..path.segments.len()).rev() {
                    let rendered = path.segments[..prefix_len].join(".");
                    let files: HashSet<_> =
                        scala_import_path_candidates(&rendered, package_prefixes)
                            .iter()
                            .flat_map(|candidate| lookup.declaration_files(candidate))
                            .collect();
                    if !files.is_empty() {
                        imported.extend(files);
                        break;
                    }
                }
            }
            continue;
        };
        if tier.declaration {
            imported.extend(lookup.declaration_files(&tier.candidate));
        }
        if tier.package {
            imported.extend(lookup.files_in_package_tree(&tier.candidate));
        }
    }
    imported.remove(file);
    imported
}

impl ScalaAnalyzer {
    pub(super) fn workspace_units_from_infos(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> HashSet<CodeUnit> {
        let environment = self.wildcard_import_environment(file, imports);
        imports
            .iter()
            .enumerate()
            .flat_map(|(index, info)| {
                self.resolve_import_info(token, file, index, info, &environment)
            })
            .collect()
    }

    fn resolve_import_info(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        import_index: usize,
        info: &ImportInfo,
        wildcard_environment: &ScalaWildcardImportEnvironment,
    ) -> Vec<CodeUnit> {
        let Some(path) = scala_import_path(info) else {
            return Vec::new();
        };
        if info.is_wildcard {
            let mut imported = Vec::new();
            for owner in wildcard_environment
                .owners
                .iter()
                .filter(|owner| owner.import_index == import_index)
            {
                imported.extend(self.resolve_wildcard_owner(token, owner));
            }
            imported.sort();
            imported.dedup();
            return imported;
        }
        let lookup = PointFileImportLookup::new(self);
        let Some(source_package) = lookup.package_of_file(file) else {
            return Vec::new();
        };
        let Some(tier) =
            self.explicit_import_tier(&lookup, info, &path, std::slice::from_ref(&source_package))
        else {
            return Vec::new();
        };
        let mut imported = Vec::new();
        if tier.declaration {
            imported.extend(self.inner.definitions(&tier.candidate));
        }
        if tier.package {
            for package in lookup.packages_in_tree(&tier.candidate) {
                if let Some(declarations) = self.importable_declarations_by_package().get(&package)
                {
                    imported.extend(declarations.iter().cloned());
                }
            }
        }
        imported.sort();
        imported.dedup();
        imported
    }

    fn resolve_wildcard_owner(
        &self,
        token: QueryToken<'_>,
        owner: &ScalaWildcardImportOwner,
    ) -> Vec<CodeUnit> {
        match owner.kind {
            ScalaWildcardOwnerKind::Package => self
                .importable_declarations_by_package()
                .get(&owner.fqn)
                .map(|units| units.iter().cloned().collect())
                .unwrap_or_default(),
            ScalaWildcardOwnerKind::StableSingleton => {
                let mut imported = Vec::new();
                for declaration in self
                    .inner
                    .definitions(&owner.declaration_fqn())
                    .filter(CodeUnit::is_class)
                {
                    imported.extend(
                        self.inner
                            .direct_children(&declaration)
                            .into_iter()
                            .filter(is_scala_importable_direct_member),
                    );
                    for (_, target_fqn) in
                        self.project_types()
                            .exported_member_bindings(self, token, &declaration)
                    {
                        imported.extend(
                            self.inner
                                .definitions(&target_fqn)
                                .filter(is_scala_importable_direct_member),
                        );
                    }
                }
                imported.sort();
                imported.dedup();
                imported
            }
        }
    }

    fn wildcard_owner_facts(&self, candidate: &str) -> ScalaWildcardOwnerFacts {
        let singleton_fqn = format!("{}$", candidate.trim_end_matches('$'));
        ScalaWildcardOwnerFacts {
            package: self
                .importable_declarations_by_package()
                .contains_key(candidate),
            stable_singleton: self
                .inner
                .definitions(&singleton_fqn)
                .any(|unit| unit.is_class() && unit.fq_name() == singleton_fqn),
        }
    }

    fn wildcard_import_environment(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> ScalaWildcardImportEnvironment {
        let mut package_prefixes = Vec::new();
        if package_prefixes.is_empty()
            && let Some(package) = PointFileImportLookup::new(self).package_of_file(file)
        {
            package_prefixes.push(package.to_string());
        }
        resolve_scala_wildcard_import_environment(
            imports,
            &package_prefixes,
            |declaration_start_byte| {
                scala_enclosing_template_owner_fq_names(self, self, file, declaration_start_byte)
            },
            |candidate| self.wildcard_owner_facts(candidate),
        )
    }

    fn importable_declarations_by_package(
        &self,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, Arc<Vec<CodeUnit>>>>>
    {
        self.importable_declarations_by_package.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell(
                    self,
                    memo,
                    || {
                        let mut declarations: HashMap<String, Vec<CodeUnit>> = HashMap::default();
                        for unit in self.inner.all_declarations() {
                            if is_scala_importable_top_level(&unit) {
                                declarations
                                    .entry(unit.package_name().to_string())
                                    .or_default()
                                    .push(unit.clone());
                            }
                        }
                        declarations
                            .into_iter()
                            .map(|(package, units)| (package, Arc::new(units)))
                            .collect()
                    },
                )
            },
            |_| {
                brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[
                    Language::Scala,
                ])
            },
        )
    }

    fn package_namespaces(
        &self,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<String>>> {
        self.package_namespaces.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell(
                    self,
                    memo,
                    || {
                        let mut packages = self
                            .importable_declarations_by_package()
                            .keys()
                            .cloned()
                            .collect::<Vec<_>>();
                        packages.sort_unstable();
                        packages
                    },
                )
            },
            |_| {
                brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[
                    Language::Scala,
                ])
            },
        )
    }

    fn package_namespace_exists(&self, candidate: &str) -> bool {
        let packages = self.package_namespaces();
        scala_sorted_package_namespace_exists(&packages, candidate)
    }

    fn explicit_import_tier(
        &self,
        lookup: &impl FileImportLookup,
        info: &ImportInfo,
        path: &str,
        fallback_package_prefixes: &[String],
    ) -> Option<ScalaExplicitImportTier> {
        let lexical_prefixes = info
            .path
            .as_ref()
            .map(|path| path.lexical_prefixes.as_slice())
            .filter(|prefixes| !prefixes.is_empty());
        let package_prefixes = lexical_prefixes.unwrap_or(fallback_package_prefixes);
        resolve_scala_explicit_import_tier(path, package_prefixes, |candidate| {
            ScalaExplicitImportFacts {
                declaration: self.inner.definitions(candidate).next().is_some(),
                package: lookup.package_exists(candidate),
            }
        })
    }

    fn same_package_reference_index(
        &self,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    > {
        self.same_package_reference_index.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool(
                    self,
                    memo,
                    || self.compute_same_package_reference_index(true),
                    || self.compute_same_package_reference_index(false),
                )
            },
            |_| {
                brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[
                    Language::Java,
                    Language::Kotlin,
                    Language::Scala,
                ])
            },
        )
    }

    fn compute_same_package_reference_index(
        &self,
        parallel: bool,
    ) -> HashMap<ProjectFile, Arc<HashSet<ProjectFile>>> {
        let mut files_by_package: HashMap<String, Vec<ProjectFile>> = HashMap::default();
        for file in self.inner.all_files() {
            if file_language(&file) != Language::Scala {
                continue;
            }
            if let Some(package) = self.inner.package_name_of(&file) {
                files_by_package
                    .entry(package.to_string())
                    .or_default()
                    .push(file.clone());
            }
        }

        let files: Vec<_> = self.inner.all_files();
        build_reverse_file_index(
            &files,
            |candidate| {
                if file_language(candidate) != Language::Scala {
                    return Vec::new();
                }
                let Some(package) = self.inner.package_name_of(candidate) else {
                    return Vec::new();
                };
                files_by_package.get(&package).cloned().unwrap_or_default()
            },
            parallel,
        )
    }
}

impl ImportAnalysisProvider for ScalaAnalyzer {
    fn import_packages_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<brokk_bifrost_core::hash::HashMap<ProjectFile, String>> {
        Some(self.inner.bulk_import_packages(files.iter().cloned()))
    }

    fn jvm_import_segment_candidates(
        &self,
        segments: &[Vec<String>],
        inventory: &[ProjectFile],
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<(brokk_bifrost_core::hash::HashSet<ProjectFile>, bool)> {
        self.inner
            .jvm_import_segment_candidates(segments, inventory, cancellation)
    }

    fn file_dependency_facts_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<
        brokk_bifrost_core::hash::HashMap<
            ProjectFile,
            brokk_bifrost_core::analyzer::capabilities::FileDependencyFacts,
        >,
    > {
        Some(self.inner.bulk_file_dependency_facts(files.iter().cloned()))
    }

    fn imported_code_units_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        {
            let scope = AnalyzerQueryScope::new(self);
            let token = scope.token();
            crate::analyzer::jvm::hierarchy::derived_read(
                &self.imported_code_units,
                self,
                file,
                || {
                    if file_language(file) != Language::Scala {
                        return (HashSet::default(), 0);
                    }
                    let imported = {
                        let imports = self.inner.import_info_of(token, file);
                        let wildcard_environment = self.wildcard_import_environment(file, &imports);
                        let mut imported = HashSet::default();
                        for (import_index, info) in imports.iter().enumerate() {
                            for code_unit in self.resolve_import_info(
                                token,
                                file,
                                import_index,
                                info,
                                &wildcard_environment,
                            ) {
                                imported.insert(code_unit);
                            }
                        }
                        imported
                    };
                    let bytes =
                        crate::analyzer::jvm::hierarchy::retained_code_unit_set_bytes(&imported);
                    (imported, bytes)
                },
            )
        }
    }

    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        self.referencing_files.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |cache| {
                if let Some(cached) = cache.get(file) {
                    return (**cached).clone();
                }
                if file_language(file) != Language::Scala {
                    return HashSet::default();
                }
                let cache_fill =
                    brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                let reverse_index = self.reverse_import_index.read(
                    &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
                    |memo| {
                        let parallel = || {
                            brokk_bifrost_core::analyzer::capabilities::build_reverse_import_index(
                                &self.inner.all_files(),
                                |candidate| self.imported_code_units_of(candidate),
                                true,
                            )
                        };
                        let serial = || {
                            brokk_bifrost_core::analyzer::capabilities::build_reverse_import_index(
                                &self.inner.all_files(),
                                |candidate| self.imported_code_units_of(candidate),
                                false,
                            )
                        };
                        brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool(
                            self, memo, parallel, serial,
                        )
                    },
                    |_| {
                        brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::SourceOf(
                            &[Language::Java, Language::Kotlin, Language::Scala],
                        )
                    },
                );
                let mut result = reverse_index
                    .get(file)
                    .map(|files| (**files).clone())
                    .unwrap_or_default();
                if let Some(files) = self.same_package_reference_index().get(file) {
                    result.extend(files.iter().cloned());
                }

                if cache_fill.is_complete() {
                cache.insert(file.clone(), result.clone());
                }
                result
            },
            |_| {
                brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::SourceOf(
                    &[Language::Java, Language::Kotlin, Language::Scala],
                )
            },
        )
    }

    fn package_import_facts_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<
        brokk_bifrost_core::hash::HashMap<
            ProjectFile,
            (String, Vec<brokk_bifrost_core::analyzer::model::ImportInfo>),
        >,
    > {
        Some(
            self.inner
                .bulk_import_facts(files.iter().cloned())
                .into_iter()
                .map(|(file, facts)| (file, (facts.package_name, facts.imports)))
                .collect(),
        )
    }

    fn import_infos_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, Vec<ImportInfo>>> {
        Some(self.inner.bulk_import_infos_for_files(files))
    }

    fn import_info_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Vec<ImportInfo> {
        self.inner.import_info_of(token, file)
    }

    fn import_info_of_checked(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Vec<ImportInfo>> {
        self.inner.import_info_of_checked(token, file)
    }

    fn imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<HashSet<ProjectFile>> {
        let owner = Arc::as_ptr(&self.file_dependency_index) as usize;
        self.file_dependency_index.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |memo| {
                let index = memo.get().or_else(|| {
                    brokk_bifrost_core::analyzer::carried_context::pinned_file_usage_graph_prefetch::<
                        brokk_bifrost_core::retention_budget::Accounted<ScalaFileDependencyIndex>,
                    >(owner)
                });
                Some(match index {
                    Some(index) => resolve_file_imports(&**index, self, file, imports),
                    None => {
                        let (index, _) = super::scala_store_backed_indexes(self.inner.clone());
                        resolve_file_imports(&PointFileImportLookup { analyzer: self, index: Arc::try_unwrap(index).ok().expect("unshared point index") }, self, file, imports)
                    }
                })
            },
            |_| {
                brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[
                    Language::Scala,
                ])
            },
        )
    }

    fn prefetch_file_dependency_targets(
        &self,
        files: &[ProjectFile],
        _import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        let owner = Arc::as_ptr(&self.file_dependency_index) as usize;
        self.file_dependency_index.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |memo| {
                if let Some(index) =
                    brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool_while_for_pin(
                        self,
                        memo,
                        &|| !cancellation.is_cancelled(),
                        || ScalaFileDependencyIndex::build(self, files, cancellation),
                        || ScalaFileDependencyIndex::build(self, files, cancellation),
                    )
                {
                    brokk_bifrost_core::analyzer::carried_context::pin_file_usage_graph_prefetch(
                        owner, index,
                    );
                }
            },
            |_| {
                brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[
                    Language::Scala,
                ])
            },
        );
    }

    fn additional_direct_file_dependencies(
        &self,
        files: &[ProjectFile],
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<brokk_bifrost_core::analyzer::capabilities::AdditionalFileDependencies> {
        let owner = Arc::as_ptr(&self.file_dependency_index) as usize;
        self.file_dependency_index.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |memo| {
                let index = memo.get().or_else(|| {
                    brokk_bifrost_core::analyzer::carried_context::pinned_file_usage_graph_prefetch::<
                        brokk_bifrost_core::retention_budget::Accounted<ScalaFileDependencyIndex>,
                    >(owner)
                })?;
                let selected = files.iter().cloned().collect::<HashSet<_>>();
                let mut dependencies = HashMap::default();
                for file in files {
                    if cancellation.is_cancelled() {
                        return None;
                    }
                    let direct = dependencies
                        .entry(file.clone())
                        .or_insert_with(HashSet::default);
                    if let (Some(package), Some(identifiers)) = (
                        index.package_by_file.get(file),
                        index.type_identifiers_by_file.get(file),
                    ) && let Some(targets_by_name) =
                        index.same_package_declarations_by_name.get(package)
                    {
                        for identifier in identifiers {
                            direct.extend(
                                targets_by_name
                                    .get(identifier)
                                    .into_iter()
                                    .flatten()
                                    .filter(|target| *target != file && selected.contains(*target))
                                    .cloned(),
                            );
                        }
                    }
                    if let Some(exported) = index.export_dependencies.get(file) {
                        direct.extend(
                            exported
                                .iter()
                                .filter(|target| selected.contains(*target))
                                .cloned(),
                        );
                    }
                }
                Some(
                    brokk_bifrost_core::analyzer::capabilities::AdditionalFileDependencies::complete(
                        dependencies,
                    ),
                )
            },
            |_| {
                brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::SourceOf(
                    &[Language::Scala],
                )
            },
        )
    }

    fn could_import_file(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> bool {
        matches!(
            self.import_reachability(source_file, imports, target),
            ImportReachability::Reaches
        )
    }

    fn import_reachability(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> ImportReachability {
        if source_file == target {
            return ImportReachability::DoesNotReach;
        }
        if file_language(source_file) != Language::Scala || file_language(target) != Language::Scala
        {
            return ImportReachability::Unknown;
        }

        let Some(source_package) = self.inner.package_name_of(source_file) else {
            return ImportReachability::Unknown;
        };
        let Some(target_package) = self.inner.package_name_of(target) else {
            return ImportReachability::Unknown;
        };
        let declarations = self.declarations(target);
        scala_import_reachability(
            imports,
            &source_package,
            &target_package,
            &declarations,
            |candidate| ScalaExplicitImportFacts {
                declaration: self.inner.definitions(candidate).next().is_some(),
                package: self.package_namespace_exists(candidate),
            },
        )
    }
}

#[cfg(test)]
mod file_lookup_parity_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18809: Scala point and indexed file lookup primitives disagreed on generated owners and package prefixes"
    )]
    fn scala_file_lookup_primitives_match() {
        let fixture = InlineTestProject::with_language(Language::Scala)
            .file("Item.scala", "package api\ncase class Item(x: Int)\nclass Service$$\nclass Foo$\ncase class Explicit(x: Int)\nobject Explicit { def value = 1 }\nobject Empty {}\nobject Outer { object Nested { def value = 1 } }")
            .file("Package.scala", "package ns.api.impl\nobject Leaf {}")
            .file("Sibling.scala", "package ns.api$other\nobject Sibling {}")
            .file("Nested.scala", "package ns.api.impl.deep\nobject Deep {}")
            .file("PackageObject.scala", "package ns\npackage object api { def value = 1 }")
            .build();
        let analyzer = ScalaAnalyzer::from_project(fixture.project().clone());
        let files: Vec<_> = analyzer.analyzed_files().to_vec();
        let index = ScalaFileDependencyIndex::build(
            &analyzer,
            &files,
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        )
        .unwrap();
        let (point_index, _) = super::super::scala_store_backed_indexes(analyzer.inner.clone());
        let point = PointFileImportLookup {
            analyzer: &analyzer,
            index: Arc::try_unwrap(point_index).ok().unwrap(),
        };
        for file in &files {
            assert_eq!(index.package_of_file(file), point.package_of_file(file));
        }
        for name in ["api.Service", "api.Service$"] {
            assert!(point.declaration_files(name).is_empty(), "{name}");
        }
        assert!(!point.declaration_files("api.Service$$").is_empty());
        for name in [
            "api",
            "api.Item",
            "api.Item$",
            "api.Service$$",
            "api.Service$",
            "api.Service",
            "api.Foo$",
            "api.Foo",
            "api.Explicit",
            "api.Explicit$",
            "api.Empty",
            "api.Empty$",
            "api.Outer",
            "api.Outer.Nested",
            "ns",
            "ns.api",
            "ns.api.impl",
            "ns.api$other",
            "ns.api.package",
            "missing",
        ] {
            assert_eq!(
                FileImportLookup::declaration_files(&index, name),
                point.declaration_files(name),
                "declarations {name}"
            );
            assert_eq!(
                FileImportLookup::package_exists(&index, name),
                point.package_exists(name),
                "package exists {name}"
            );
            assert_eq!(
                index.package_files(name),
                point.package_files(name),
                "package files {name}"
            );
            assert_eq!(
                index.packages_in_tree(name),
                point.packages_in_tree(name),
                "packages {name}"
            );
            assert_eq!(
                FileImportLookup::files_in_package_tree(&index, name),
                point.files_in_package_tree(name),
                "package tree {name}"
            );
            assert_eq!(
                index.direct_member_files(name),
                point.direct_member_files(name),
                "members {name}"
            );
            let indexed = index.owner_facts(name);
            let cold = point.owner_facts(name);
            assert_eq!(
                (indexed.package, indexed.stable_singleton),
                (cold.package, cold.stable_singleton),
                "owner {name}"
            );
        }
    }
}
