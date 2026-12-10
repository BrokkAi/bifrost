use crate::graph::common::language_for_target_filtered;
use crate::graph::source::export_index_from_source_facts;
use crate::imports::{JS_TS_RESOLUTION_LANGUAGES, resolve_js_ts_module_specifier};
pub use crate::parse::tree_sitter_language_for;
use crate::providers::JsTsSource;
use crate::syntax::{JsTsImportBinder, JsTsLexicalBindingIndex, slice};
use crate::tsconfig::AliasResolver;
use brokk_bifrost_core::analyzer::usages::graph_core::{ImportEdge, ImportEdgeKind};
use brokk_bifrost_core::analyzer::usages::model::{
    ExportEntry, ExportIndex, ImportBinding, ImportKind,
};
use brokk_bifrost_core::analyzer::usages::reexport_seeds;
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, Language, ProjectFile};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::{HashMap, HashSet, map_with_capacity, set_with_capacity};
use rayon::prelude::*;
use std::collections::{BTreeSet, VecDeque};
use tree_sitter::Node;

/// The completeness of the source inventory a [`JsTsUsageIndex`] was built
/// under: a copy of the inventory's own fact and typed cause, not a second flag.
///
/// An index over an incomplete inventory resolves what it holds, so its positive
/// answers stand; it can prove no absence, because a source it was not given may
/// hold the missing import target, caller or ancestor.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum IndexInventory {
    #[default]
    Complete,
    Incomplete(Vec<brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason>),
}

impl IndexInventory {
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    fn merge(&mut self, other: &Self) {
        if let Self::Incomplete(more) = other {
            match self {
                Self::Complete => *self = other.clone(),
                Self::Incomplete(reasons) => {
                    reasons.extend(more.iter().cloned());
                    reasons.sort();
                    reasons.dedup();
                }
            }
        }
    }
}

/// JS/TS resolution maps for one language: a re-export + importer index built from the
/// per-file export/import indices plus analyzer-level module resolution
/// (`resolve_js_ts_module_specifier` + tsconfig aliases), so the forward scan resolves
/// seeds + importer edges without a cross-file graph. Plain data (no syntax trees), so it
/// can be cached on the analyzer and reused across queries.
#[derive(Default, Clone)]
pub struct JsTsUsageIndex {
    pub exports_by_file: HashMap<ProjectFile, ExportIndex>,
    pub binders_by_file: HashMap<ProjectFile, JsTsImportBinder>,
    pub reexport_edges: HashMap<(ProjectFile, String), Vec<(ProjectFile, String)>>,
    pub direct_reexport_edges: HashMap<(ProjectFile, String), Vec<(ProjectFile, String)>>,
    pub star_reexports: HashMap<ProjectFile, Vec<ProjectFile>>,
    pub direct_star_reexports: HashMap<ProjectFile, Vec<ProjectFile>>,
    pub importer_reverse: HashMap<ProjectFile, Vec<ImportEdge>>,
    /// The inventory this index was built under.
    pub inventory: IndexInventory,
}

/// Build the cacheable [`JsTsUsageIndex`] for one language from the published
/// per-file source facts, then build the re-export + importer maps. Missing
/// publication aborts the build; the graph never reparses a file to replace an
/// unavailable source fact. An incomplete source inventory does not abort it: the
/// index records the inventory's completion for the consumers that make absence
/// claims, and the usage graph builder refuses it (#2744).
pub fn build_jsts_usage_index(
    analyzer: &dyn JsTsSource,
    aliases: &AliasResolver,
    language: Language,
    parallel: bool,
) -> Option<JsTsUsageIndex> {
    build_jsts_usage_index_with_cancellation(analyzer, aliases, language, parallel, None)
}

/// `aliases` is the analyzer's shared resolver rather than one built here from
/// `analyzer.project().root()`: the specifier resolution below walks every file's
/// ancestor chain, and a resolver scoped to this build would parse each
/// `tsconfig.json` again on every rebuild instead of reusing the config memo the
/// rest of the analyzer has already warmed.
pub fn build_jsts_usage_index_with_cancellation(
    analyzer: &dyn JsTsSource,
    aliases: &AliasResolver,
    language: Language,
    parallel: bool,
    cancellation: Option<&CancellationToken>,
) -> Option<JsTsUsageIndex> {
    let (files, inventory) = collect_jsts_files(analyzer, language);
    if tree_sitter_language_for(language).is_none() {
        return Some(JsTsUsageIndex {
            inventory,
            ..JsTsUsageIndex::default()
        });
    }

    let compute_file = |file: &ProjectFile| {
        if is_cancelled(cancellation) {
            return None;
        }
        let facts = analyzer.source_facts(file)?;
        if is_cancelled(cancellation) {
            return None;
        }
        let exports = export_index_from_source_facts(&facts.facts, &facts.imports);
        let binder =
            JsTsImportBinder::from_source_facts(&facts.facts, &facts.imports, &facts.source);
        if is_cancelled(cancellation) {
            return None;
        }
        Some((file.clone(), exports, binder))
    };
    let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
    let per_file: Vec<(ProjectFile, ExportIndex, JsTsImportBinder)> = if parallel {
        files
            .par_iter()
            .map(|file| context.run(|| compute_file(file)))
            .collect::<Option<Vec<_>>>()?
    } else {
        files.iter().map(compute_file).collect::<Option<Vec<_>>>()?
    };
    if is_cancelled(cancellation) {
        return None;
    }

    let mut exports_by_file: HashMap<ProjectFile, ExportIndex> = map_with_capacity(per_file.len());
    let mut binders_by_file: HashMap<ProjectFile, JsTsImportBinder> =
        map_with_capacity(per_file.len());
    for (file, exports, binder) in per_file {
        if is_cancelled(cancellation) {
            return None;
        }
        exports_by_file.insert(file.clone(), exports);
        binders_by_file.insert(file, binder);
    }

    let resolve = |file: &ProjectFile, module_specifier: &str| {
        resolve_js_ts_module_specifier(
            aliases.project(),
            file,
            module_specifier,
            language,
            Some(aliases),
        )
    };
    let ReexportEdges {
        reexport_edges,
        direct_reexport_edges,
        star_reexports,
        direct_star_reexports,
    } = build_reexport_edges(&exports_by_file, &binders_by_file, &resolve, cancellation)?;
    let importer_reverse = build_importer_reverse(
        &files,
        &binders_by_file,
        &exports_by_file,
        &direct_reexport_edges,
        &direct_star_reexports,
        &resolve,
        cancellation,
    )?;

    Some(JsTsUsageIndex {
        exports_by_file,
        reexport_edges,
        direct_reexport_edges,
        star_reexports,
        direct_star_reexports,
        importer_reverse,
        binders_by_file,
        inventory,
    })
}

fn is_cancelled(cancellation: Option<&CancellationToken>) -> bool {
    brokk_bifrost_core::cancellation::optional_is_cancelled(cancellation)
}

impl JsTsUsageIndex {
    pub fn estimated_retained_bytes(&self) -> usize {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        let file = |f: &ProjectFile| f.retained_bytes() + 64;
        let named = |f: &ProjectFile, s: &String| file(f) + s.capacity() * 2 + 64;
        let mut n = std::mem::size_of::<Self>() + 1024;
        if let IndexInventory::Incomplete(reasons) = &self.inventory {
            use brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason;
            n += reasons.capacity() * std::mem::size_of::<QueryIncompleteReason>();
            for reason in reasons {
                let path = match reason {
                    QueryIncompleteReason::WorkspaceFileOmission(omission) => {
                        // The bounded-tree payload has private, potentially large shared
                        // allocations. Do not retain an index that cannot weigh it.
                        if omission.bounded.is_some() {
                            return usize::MAX;
                        }
                        &omission.path
                    }
                    QueryIncompleteReason::SourceAdmissionRefusal { path } => path,
                };
                n += path.capacity() * 2 + 64;
            }
        }
        n += self.exports_by_file.capacity()
            * (std::mem::size_of::<(ProjectFile, ExportIndex)>() + 32);
        n += self
            .exports_by_file
            .iter()
            .map(|(k, v)| file(k) + v.retained_bytes())
            .sum::<usize>();
        n += self.binders_by_file.capacity()
            * (std::mem::size_of::<(ProjectFile, JsTsImportBinder)>() + 32);
        n += self
            .binders_by_file
            .iter()
            .map(|(k, v)| file(k) + v.retained_bytes())
            .sum::<usize>();
        for map in [&self.reexport_edges, &self.direct_reexport_edges] {
            n += map.capacity()
                * (std::mem::size_of::<((ProjectFile, String), Vec<(ProjectFile, String)>)>() + 32);
            n += map
                .iter()
                .map(|((f, s), values)| {
                    named(f, s)
                        + values.capacity() * std::mem::size_of::<(ProjectFile, String)>()
                        + values.iter().map(|(f, s)| named(f, s)).sum::<usize>()
                })
                .sum::<usize>();
        }
        for map in [&self.star_reexports, &self.direct_star_reexports] {
            n += map.capacity() * (std::mem::size_of::<(ProjectFile, Vec<ProjectFile>)>() + 32);
            n += map
                .iter()
                .map(|(f, values)| {
                    file(f)
                        + values.capacity() * std::mem::size_of::<ProjectFile>()
                        + values.iter().map(file).sum::<usize>()
                })
                .sum::<usize>();
        }
        n += self.importer_reverse.capacity()
            * (std::mem::size_of::<(ProjectFile, Vec<ImportEdge>)>() + 32);
        n += self
            .importer_reverse
            .iter()
            .map(|(f, values)| {
                file(f)
                    + values.capacity() * std::mem::size_of::<ImportEdge>()
                    + values
                        .iter()
                        .map(|e| {
                            file(&e.importer)
                                + file(&e.target_file)
                                + e.local_name.capacity() * 2
                                + match &e.kind {
                                    ImportEdgeKind::Named(s)
                                    | ImportEdgeKind::CommonJsRequire(s) => s.capacity() * 2 + 64,
                                    _ => 0,
                                }
                        })
                        .sum::<usize>()
            })
            .sum::<usize>();
        n
    }

    /// Resolve `exported_name` as exported by `module_files` to concrete local
    /// declarations, following named re-export chains and `export *` barrels.
    pub fn local_bindings_for_exported_name(
        &self,
        module_files: &[ProjectFile],
        exported_name: &str,
    ) -> BTreeSet<(ProjectFile, String)> {
        let mut resolved = BTreeSet::new();
        self.visit_reexport_leaves::<()>(
            module_files,
            exported_name,
            |_, _| None,
            |file, _, entry| {
                if let Some(local_name) = entry.local_binding_name() {
                    resolved.insert((file.clone(), local_name.to_string()));
                }
                None
            },
            |_, _, _| None,
        );

        resolved
    }

    /// Follow workspace re-export edges until an exported name reaches a module
    /// specifier that cannot be resolved inside the index. This distinguishes an
    /// external re-export boundary from a workspace module that simply does not
    /// export the requested name.
    pub fn unresolved_reexport_boundary(
        &self,
        module_files: &[ProjectFile],
        exported_name: &str,
    ) -> Option<(ProjectFile, String)> {
        self.visit_reexport_leaves(
            module_files,
            exported_name,
            |_, _| None,
            |file, _, entry| match entry {
                ExportEntry::ReexportedNamed {
                    module_specifier, ..
                } => Some((file.clone(), module_specifier.clone())),
                // Local/default entries can involve resolved CommonJS module
                // objects whose edge shape intentionally differs. Without a
                // recorded direct named re-export, they are not evidence of
                // an external boundary.
                ExportEntry::Local { .. }
                | ExportEntry::Default { .. }
                | ExportEntry::ReexportedModule { .. } => None,
            },
            |file, _, module_specifier| Some((file.clone(), module_specifier.to_string())),
        )
    }

    /// Check every node in the existing re-export traversal for evidence that
    /// prevents a value binding from being proven.
    pub fn export_route_has_gap(
        &self,
        module_files: &[ProjectFile],
        exported_name: &str,
        mut has_gap: impl FnMut(&ProjectFile, &str) -> bool,
    ) -> bool {
        self.visit_reexport_leaves(
            module_files,
            exported_name,
            |file, name| has_gap(file, name).then_some(()),
            |_, _, _| None,
            |_, _, _| None,
        )
        .is_some()
    }

    /// A re-export reached a source owned by the other language's index.
    pub fn foreign_reexport_target(
        &self,
        module_files: &[ProjectFile],
        exported_name: &str,
        language: Language,
    ) -> Option<ProjectFile> {
        self.visit_reexport_leaves(
            module_files,
            exported_name,
            |file, _| {
                (file.language() != language
                    && matches!(file.language(), Language::JavaScript | Language::TypeScript)
                    && !self.exports_by_file.contains_key(file))
                .then(|| file.clone())
            },
            |_, _, _| None,
            |_, _, _| None,
        )
    }

    fn visit_reexport_leaves<T>(
        &self,
        module_files: &[ProjectFile],
        exported_name: &str,
        mut visit_step: impl FnMut(&ProjectFile, &str) -> Option<T>,
        mut visit_entry: impl FnMut(&ProjectFile, &str, &ExportEntry) -> Option<T>,
        mut visit_external_star: impl FnMut(&ProjectFile, &str, &str) -> Option<T>,
    ) -> Option<T> {
        let mut visited = HashSet::default();
        let mut frontier: VecDeque<(ProjectFile, String)> = module_files
            .iter()
            .cloned()
            .map(|file| (file, exported_name.to_string()))
            .collect();

        while let Some((file, name)) = frontier.pop_front() {
            if !visited.insert((file.clone(), name.clone())) {
                continue;
            }
            if let Some(result) = visit_step(&file, &name) {
                return Some(result);
            }

            if let Some(targets) = self
                .direct_reexport_edges
                .get(&(file.clone(), name.clone()))
            {
                frontier.extend(targets.iter().cloned());
                continue;
            }

            if let Some(entry) = self
                .exports_by_file
                .get(&file)
                .and_then(|exports| exports.exports_by_name.get(&name))
            {
                if let Some(result) = visit_entry(&file, &name, entry) {
                    return Some(result);
                }
                continue;
            }

            // Per ES module semantics, `export * from` does not forward default.
            if name == "default" {
                continue;
            }
            if let Some(target_files) = self.direct_star_reexports.get(&file) {
                frontier.extend(
                    target_files
                        .iter()
                        .cloned()
                        .map(|target_file| (target_file, name.clone())),
                );
                continue;
            }
            if let Some(star) = self
                .exports_by_file
                .get(&file)
                .and_then(|exports| exports.reexport_stars.first())
                && let Some(result) = visit_external_star(&file, &name, &star.module_specifier)
            {
                return Some(result);
            }
        }

        None
    }

    pub fn import_bindings<'a>(
        &'a self,
        importer: &ProjectFile,
        local_name: &'a str,
    ) -> impl Iterator<Item = &'a ImportBinding> {
        self.binders_by_file
            .get(importer)
            .into_iter()
            .flat_map(move |binder| binder.bindings_for(local_name))
    }

    /// Export seeds for `target_short`/`target_name` in `target_file`, following named
    /// and star re-export chains across files. Member targets only match the owner
    /// export when the analyzer reports that owner as the declaration parent.
    pub fn seeds_for_target(
        &self,
        target_file: &ProjectFile,
        target_short: &str,
        target_name: &str,
        owner_seed_allowed: bool,
    ) -> BTreeSet<(ProjectFile, String)> {
        reexport_seeds::seeds_for_target(
            &self.exports_by_file,
            &self.reexport_edges,
            &self.star_reexports,
            target_file,
            target_short,
            target_name,
            owner_seed_allowed,
        )
    }

    /// Files that import one of the `seeds` (plus the seed files themselves) — the
    /// candidate set the forward scan narrows to.
    pub fn importers_of_seeds(
        &self,
        seeds: &BTreeSet<(ProjectFile, String)>,
    ) -> HashSet<ProjectFile> {
        let mut out: HashSet<ProjectFile> = set_with_capacity(self.importer_reverse.len().min(64));
        for (target_file, _) in seeds {
            if let Some(edges) = self.importer_reverse.get(target_file) {
                for edge in edges {
                    out.insert(edge.importer.clone());
                }
            }
            out.insert(target_file.clone());
        }
        out
    }

    /// The import edges in `importer` that bind one of the `seeds`.
    pub fn matching_edges_for_importer(
        &self,
        importer: &ProjectFile,
        seeds: &BTreeSet<(ProjectFile, String)>,
    ) -> Vec<ImportEdge> {
        reexport_seeds::matching_edges_for_importer(&self.importer_reverse, importer, seeds)
    }
}

/// `aliases` is the workspace's shared resolver; see
/// [`build_jsts_usage_index_with_cancellation`].
pub fn combine_jsts_usage_indices<'a>(
    aliases: &AliasResolver,
    indices: impl Iterator<Item = &'a JsTsUsageIndex>,
) -> JsTsUsageIndex {
    let mut exports_by_file = HashMap::default();
    let mut binders_by_file = HashMap::default();
    let mut inventory = IndexInventory::Complete;
    for index in indices {
        exports_by_file.extend(index.exports_by_file.clone());
        binders_by_file.extend(index.binders_by_file.clone());
        inventory.merge(&index.inventory);
    }

    let resolve = |file: &ProjectFile, module_specifier: &str| {
        let mut resolved = Vec::new();
        for language in JS_TS_RESOLUTION_LANGUAGES {
            resolved.extend(resolve_js_ts_module_specifier(
                aliases.project(),
                file,
                module_specifier,
                language,
                Some(aliases),
            ));
        }
        resolved.sort();
        resolved.dedup();
        resolved
    };
    let ReexportEdges {
        reexport_edges,
        direct_reexport_edges,
        star_reexports,
        direct_star_reexports,
    } = build_reexport_edges(&exports_by_file, &binders_by_file, &resolve, None)
        .unwrap_or_default();
    let mut files: Vec<_> = binders_by_file.keys().cloned().collect();
    files.sort();
    let importer_reverse = build_importer_reverse(
        &files,
        &binders_by_file,
        &exports_by_file,
        &direct_reexport_edges,
        &direct_star_reexports,
        &resolve,
        None,
    )
    .unwrap_or_default();

    JsTsUsageIndex {
        exports_by_file,
        binders_by_file,
        reexport_edges,
        direct_reexport_edges,
        star_reexports,
        direct_star_reexports,
        importer_reverse,
        inventory,
    }
}

/// The re-export maps that one pass over the export indices produces. The
/// `direct_` maps point outward, from a re-exporting file to what it re-exports;
/// the other two are the same edges reversed, which is the direction the usage
/// walk follows back to the importers.
#[derive(Default)]
struct ReexportEdges {
    reexport_edges: HashMap<(ProjectFile, String), Vec<(ProjectFile, String)>>,
    direct_reexport_edges: HashMap<(ProjectFile, String), Vec<(ProjectFile, String)>>,
    star_reexports: HashMap<ProjectFile, Vec<ProjectFile>>,
    direct_star_reexports: HashMap<ProjectFile, Vec<ProjectFile>>,
}

fn build_reexport_edges(
    exports_by_file: &HashMap<ProjectFile, ExportIndex>,
    binders_by_file: &HashMap<ProjectFile, JsTsImportBinder>,
    resolve: &impl Fn(&ProjectFile, &str) -> Vec<ProjectFile>,
    cancellation: Option<&CancellationToken>,
) -> Option<ReexportEdges> {
    let mut reexport_edges: HashMap<(ProjectFile, String), Vec<(ProjectFile, String)>> =
        HashMap::default();
    let mut direct_reexport_edges: HashMap<(ProjectFile, String), Vec<(ProjectFile, String)>> =
        HashMap::default();
    let mut star_reexports: HashMap<ProjectFile, Vec<ProjectFile>> = HashMap::default();
    let mut direct_star_reexports: HashMap<ProjectFile, Vec<ProjectFile>> = HashMap::default();
    for (file, exports) in exports_by_file {
        if is_cancelled(cancellation) {
            return None;
        }
        for (exported_name, entry) in &exports.exports_by_name {
            if is_cancelled(cancellation) {
                return None;
            }
            match entry {
                ExportEntry::Local { local_name } => {
                    let Some(binder) = binders_by_file.get(file) else {
                        continue;
                    };
                    let member_targets = imported_member_reexport_targets(local_name, binder);
                    if !member_targets.is_empty() {
                        for (module_specifier, imported_name) in member_targets {
                            for resolved_file in resolve(file, module_specifier) {
                                direct_reexport_edges
                                    .entry((file.clone(), exported_name.clone()))
                                    .or_default()
                                    .push((resolved_file.clone(), imported_name.clone()));
                                reexport_edges
                                    .entry((resolved_file, imported_name.clone()))
                                    .or_default()
                                    .push((file.clone(), exported_name.clone()));
                            }
                        }
                        continue;
                    }
                    for binding in binder.bindings_for(local_name) {
                        if binding.kind == ImportKind::CommonJsRequire
                            && binding.imported_name.is_none()
                        {
                            for resolved_file in resolve(file, &binding.module_specifier) {
                                let Some(target_exports) = exports_by_file.get(&resolved_file)
                                else {
                                    continue;
                                };
                                for nested_export in target_exports.exports_by_name.keys() {
                                    if nested_export == "default" {
                                        continue;
                                    }
                                    let exported_member =
                                        format!("{exported_name}.{nested_export}");
                                    direct_reexport_edges
                                        .entry((file.clone(), exported_member.clone()))
                                        .or_default()
                                        .push((resolved_file.clone(), nested_export.clone()));
                                    reexport_edges
                                        .entry((resolved_file.clone(), nested_export.clone()))
                                        .or_default()
                                        .push((file.clone(), exported_member));
                                }
                            }
                            continue;
                        }
                        let Some(imported_name) = binding.imported_name.as_ref() else {
                            continue;
                        };
                        for resolved_file in resolve(file, &binding.module_specifier) {
                            direct_reexport_edges
                                .entry((file.clone(), exported_name.clone()))
                                .or_default()
                                .push((resolved_file.clone(), imported_name.clone()));
                            reexport_edges
                                .entry((resolved_file, imported_name.clone()))
                                .or_default()
                                .push((file.clone(), exported_name.clone()));
                        }
                    }
                }
                ExportEntry::Default { .. } | ExportEntry::ReexportedModule { .. } => {}
                ExportEntry::ReexportedNamed {
                    module_specifier,
                    imported_name,
                } => {
                    for resolved_file in resolve(file, module_specifier) {
                        direct_reexport_edges
                            .entry((file.clone(), exported_name.clone()))
                            .or_default()
                            .push((resolved_file.clone(), imported_name.clone()));
                        reexport_edges
                            .entry((resolved_file, imported_name.clone()))
                            .or_default()
                            .push((file.clone(), exported_name.clone()));
                    }
                }
            }
        }
        for star in &exports.reexport_stars {
            if is_cancelled(cancellation) {
                return None;
            }
            for resolved_file in resolve(file, &star.module_specifier) {
                direct_star_reexports
                    .entry(file.clone())
                    .or_default()
                    .push(resolved_file.clone());
                star_reexports
                    .entry(resolved_file)
                    .or_default()
                    .push(file.clone());
            }
        }
    }
    Some(ReexportEdges {
        reexport_edges,
        direct_reexport_edges,
        star_reexports,
        direct_star_reexports,
    })
}

fn imported_member_reexport_targets<'a>(
    local_name: &str,
    binder: &'a JsTsImportBinder,
) -> Vec<(&'a str, String)> {
    let Some((object_name, member_name)) = local_name.split_once('.') else {
        return Vec::new();
    };
    binder
        .bindings_for(object_name)
        .filter(|binding| {
            matches!(
                binding.kind,
                ImportKind::CommonJsRequire | ImportKind::Namespace
            )
        })
        .map(|binding| (binding.module_specifier.as_str(), member_name.to_string()))
        .collect()
}

fn build_importer_reverse(
    files: &[ProjectFile],
    binders_by_file: &HashMap<ProjectFile, JsTsImportBinder>,
    exports_by_file: &HashMap<ProjectFile, ExportIndex>,
    direct_reexport_edges: &HashMap<(ProjectFile, String), Vec<(ProjectFile, String)>>,
    direct_star_reexports: &HashMap<ProjectFile, Vec<ProjectFile>>,
    resolve: &impl Fn(&ProjectFile, &str) -> Vec<ProjectFile>,
    cancellation: Option<&CancellationToken>,
) -> Option<HashMap<ProjectFile, Vec<ImportEdge>>> {
    let mut reverse: HashMap<ProjectFile, Vec<ImportEdge>> = HashMap::default();
    for file in files {
        if is_cancelled(cancellation) {
            return None;
        }
        let Some(binder) = binders_by_file.get(file) else {
            continue;
        };
        for (local_name, binding_record) in binder.all_binding_records() {
            if is_cancelled(cancellation) {
                return None;
            }
            let binding = &binding_record.binding;
            for target_file in resolve(file, &binding.module_specifier) {
                if matches!(binding.kind, ImportKind::Glob) {
                    let Some(exports) = exports_by_file.get(&target_file) else {
                        continue;
                    };
                    for export_name in exports.exports_by_name.keys() {
                        reverse
                            .entry(target_file.clone())
                            .or_default()
                            .push(ImportEdge {
                                importer: file.clone(),
                                local_name: export_name.clone(),
                                target_file: target_file.clone(),
                                kind: ImportEdgeKind::Named(export_name.clone()),
                            });
                    }
                    continue;
                }
                if matches!(binding.kind, ImportKind::CommonJsRequire) {
                    let Some(exports) = exports_by_file.get(&target_file) else {
                        continue;
                    };
                    if exports.exports_by_name.contains_key("default") {
                        reverse
                            .entry(target_file.clone())
                            .or_default()
                            .push(ImportEdge {
                                importer: file.clone(),
                                local_name: local_name.to_string(),
                                target_file: target_file.clone(),
                                kind: ImportEdgeKind::Default,
                            });
                    }
                    for export_name in exports.exports_by_name.keys() {
                        reverse
                            .entry(target_file.clone())
                            .or_default()
                            .push(ImportEdge {
                                importer: file.clone(),
                                local_name: local_name.to_string(),
                                target_file: target_file.clone(),
                                kind: ImportEdgeKind::CommonJsRequire(export_name.clone()),
                            });
                    }
                    for (reexport_file, export_name) in direct_reexport_edges.keys() {
                        if reexport_file != &target_file {
                            continue;
                        }
                        reverse
                            .entry(target_file.clone())
                            .or_default()
                            .push(ImportEdge {
                                importer: file.clone(),
                                local_name: local_name.to_string(),
                                target_file: target_file.clone(),
                                kind: ImportEdgeKind::CommonJsRequire(export_name.clone()),
                            });
                    }
                    if let Some(star_targets) = direct_star_reexports.get(&target_file) {
                        for star_target in star_targets {
                            for export_name in export_names_for_file(
                                star_target,
                                exports_by_file,
                                direct_reexport_edges,
                            ) {
                                reverse
                                    .entry(target_file.clone())
                                    .or_default()
                                    .push(ImportEdge {
                                        importer: file.clone(),
                                        local_name: local_name.to_string(),
                                        target_file: target_file.clone(),
                                        kind: ImportEdgeKind::CommonJsRequire(export_name),
                                    });
                            }
                        }
                    }
                    continue;
                }

                let kind = match (binding.kind, binding.imported_name.as_deref()) {
                    (ImportKind::Default, _) => ImportEdgeKind::Default,
                    (ImportKind::Namespace, _) => ImportEdgeKind::Namespace,
                    (ImportKind::CommonJsRequire, _) => {
                        unreachable!("commonjs require handled above")
                    }
                    (ImportKind::Glob, _) => unreachable!("glob handled above"),
                    (ImportKind::Named, Some(name)) => ImportEdgeKind::Named(name.to_string()),
                    (ImportKind::Named, None) => ImportEdgeKind::Named(local_name.to_string()),
                };
                let edge = ImportEdge {
                    importer: file.clone(),
                    local_name: local_name.to_string(),
                    target_file,
                    kind,
                };
                reverse
                    .entry(edge.target_file.clone())
                    .or_default()
                    .push(edge);
            }
        }
    }
    Some(reverse)
}

fn export_names_for_file(
    file: &ProjectFile,
    exports_by_file: &HashMap<ProjectFile, ExportIndex>,
    direct_reexport_edges: &HashMap<(ProjectFile, String), Vec<(ProjectFile, String)>>,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    if let Some(exports) = exports_by_file.get(file) {
        names.extend(exports.exports_by_name.keys().cloned());
    }
    names.extend(
        direct_reexport_edges
            .keys()
            .filter(|(reexport_file, _)| reexport_file == file)
            .map(|(_, export_name)| export_name.clone()),
    );
    names
}

/// The language's source files and the completeness of the inventory they came
/// from. An incomplete inventory still yields the files it lists.
pub fn collect_jsts_files(
    analyzer: &dyn JsTsSource,
    language: Language,
) -> (Vec<ProjectFile>, IndexInventory) {
    let mut inventory = analyzer.source_file_inventory();
    // Delegates and parallel walks can repeat a cause in any order.
    inventory.incomplete_reasons.sort();
    inventory.incomplete_reasons.dedup();
    let completion = if inventory.complete {
        IndexInventory::Complete
    } else {
        IndexInventory::Incomplete(inventory.incomplete_reasons)
    };
    let mut result: Vec<_> = inventory
        .rows
        .into_iter()
        .filter(|file| brokk_bifrost_core::analyzer::common::language_for_file(file) == language)
        .collect();
    result.sort();
    result.dedup();
    (result, completion)
}

/// The default tree-sitter grammar for a JS/TS language, or `None` for anything else.
pub fn target_language(target: &CodeUnit) -> Language {
    language_for_target_filtered(target, |lang| {
        matches!(lang, Language::JavaScript | Language::TypeScript)
    })
}

pub fn member_name(target: &CodeUnit) -> Option<String> {
    // Anything past the first dot is treated as the member chain. We strip TS-specific
    // `$static` suffix to align with the original syntactic name.
    let parts: Vec<&str> = target.short_name().split('.').collect(); // fqname-M4: enumerates the package-less short_name segments; fq segments include the package prefix, changing this JS/TS member walk
    if parts.len() <= 1 {
        return None;
    }
    let last = parts.last().copied()?;
    Some(last.trim_end_matches("$static").to_string())
}

pub fn browser_global_property_shape(target: &CodeUnit) -> Option<(&str, &str)> {
    if !target.is_field() && !target.is_function() {
        return None;
    }
    let (object, property) = target.short_name().split_once('.')?; // fqname-M4: object/property from the package-less short_name; fq.segments() carry the package prefix, changing this split
    (matches!(object, "window" | "globalThis") && !property.is_empty() && !property.contains('.'))
        .then_some((object, property))
}

pub fn unbound_browser_global_property<'a>(
    analyzer: &dyn CodeUnitIndex,
    target: &'a CodeUnit,
    root: Node<'_>,
    source: &str,
    lexical_bindings: &JsTsLexicalBindingIndex,
) -> Option<(&'a str, &'a str)> {
    let (object_name, property_name) = browser_global_property_shape(target)?;
    if analyzer.parent_of(target).is_some() {
        return None;
    }

    let target_ranges = analyzer.ranges(target);
    let mut found = false;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "member_expression"
            && node.parent().is_some_and(|parent| {
                parent.kind() == "assignment_expression"
                    && parent
                        .child_by_field_name("left")
                        .is_some_and(|left| left.id() == node.id())
            })
            && let (Some(object), Some(property)) = (
                node.child_by_field_name("object"),
                node.child_by_field_name("property"),
            )
            && slice(object, source) == object_name
            && slice(property, source) == property_name
            && target_ranges.iter().any(|range| {
                range.start_byte <= property.start_byte() && property.end_byte() <= range.end_byte
            })
        {
            found = true;
            if lexical_bindings.is_bound_at(object_name, object.start_byte()) {
                return None;
            }
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }

    found.then_some((object_name, property_name))
}

pub fn is_static_member(target: &CodeUnit) -> bool {
    target.short_name().ends_with("$static")
}

#[cfg(test)]
mod external_star_boundary_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::usages::model::ReexportStar;
    use brokk_bifrost_test_macros::hardwon;

    // This crosses the export-index/graph boundary. The resolver's oracle maps
    // the workspace specifier and leaves package specifiers external.
    fn star_index(specifiers: &[&str]) -> (JsTsUsageIndex, ProjectFile) {
        let root = std::env::current_dir().expect("absolute root");
        let barrel = ProjectFile::new(root.clone(), "barrel.ts");
        let local = ProjectFile::new(root, "local.ts");
        let mut exports = ExportIndex::empty();
        exports.reexport_stars = specifiers
            .iter()
            .map(|specifier| ReexportStar {
                module_specifier: (*specifier).to_string(),
            })
            .collect();
        let exports_by_file = HashMap::from_iter([
            (barrel.clone(), exports),
            (local.clone(), ExportIndex::empty()),
        ]);
        let edges = build_reexport_edges(
            &exports_by_file,
            &HashMap::default(),
            &|_, specifier| {
                if specifier == "./local" {
                    vec![local.clone()]
                } else {
                    Vec::new()
                }
            },
            None,
        )
        .expect("re-export graph");
        (
            JsTsUsageIndex {
                exports_by_file,
                direct_reexport_edges: edges.direct_reexport_edges,
                direct_star_reexports: edges.direct_star_reexports,
                ..Default::default()
            },
            barrel,
        )
    }

    #[test]
    fn external_star_reports_module_boundary() {
        let (index, barrel) = star_index(&["external-package"]);
        assert_eq!(
            index.unresolved_reexport_boundary(std::slice::from_ref(&barrel), "missing"),
            Some((barrel.clone(), "external-package".into()))
        );
        assert_eq!(
            index.unresolved_reexport_boundary(&[barrel], "default"),
            None
        );
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: local star frontier hid an external star boundary"
    )]
    #[ignore = "finds real bug: local star frontier hides external stars; needs module-resolution identity at the query caller"]
    fn mixed_star_reports_external_boundary() {
        let (index, barrel) = star_index(&["./local", "external-package"]);
        assert_eq!(
            index.unresolved_reexport_boundary(std::slice::from_ref(&barrel), "missing"),
            Some((barrel, "external-package".into()))
        );
    }
}
