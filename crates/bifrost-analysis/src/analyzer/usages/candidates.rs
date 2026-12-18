use crate::analyzer::common::source_identifier_for_target;
use crate::analyzer::languages::language_support_for_hook;
use crate::analyzer::usages::common::{
    analyzed_files_for_language, language_for_file, language_for_target,
};

use crate::analyzer::usages::traits::CandidateFileProvider;
use crate::analyzer::usages::workspace_graph::UsageEcosystem;
use crate::analyzer::{AnalyzerQueryScope, QueryScope};
use crate::analyzer::{
    CodeUnit, DescendantIndexScope, IAnalyzer, ImportAnalysisProvider, ImportReachability,
    Language, ProjectFile,
};

use crate::cancellation::CancellationToken;
use crate::hash::{HashMap, HashSet, set_with_capacity};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use rayon::prelude::*;
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;

const JVM_LANGUAGES: [Language; 3] = [Language::Java, Language::Scala, Language::Kotlin];

pub(super) fn cross_language_jvm_candidate(
    target: &CodeUnit,
    target_language: Language,
    candidate_language: Language,
) -> bool {
    (target.is_class()
        && JVM_LANGUAGES.contains(&target_language)
        && JVM_LANGUAGES.contains(&candidate_language))
        || (target_language == Language::Java
            && (target.is_function() || target.is_field())
            && candidate_language == Language::Scala)
}

/// Candidate provider that walks the import graph and type hierarchy.
///
/// 1. Expand the target by polymorphism (target + descendants of its parent class).
/// 2. Add the defining file of every expanded target plus its directory siblings.
/// 3. Add every direct importer of those files when the analyzer exposes
///    [`crate::analyzer::ImportAnalysisProvider`].
pub struct ImportGraphCandidateProvider;

impl ImportGraphCandidateProvider {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ImportGraphCandidateProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl CandidateFileProvider for ImportGraphCandidateProvider {
    fn find_candidates(&self, target: &CodeUnit, analyzer: &dyn IAnalyzer) -> HashSet<ProjectFile> {
        find_import_graph_candidates(target, analyzer, None)
    }
}

/// `scope` is the request's view of the type hierarchy: the deadline the
/// polymorphic expansion below must respect, and the slice of the workspace its
/// descendant index is allowed to cover. `None` is the no-deadline caller
/// (`CandidateFileProvider::find_candidates`, which takes no request state).
fn find_import_graph_candidates(
    target: &CodeUnit,
    analyzer: &dyn IAnalyzer,
    scope: Option<&DescendantIndexScope<'_>>,
) -> HashSet<ProjectFile> {
    let mut candidates = find_import_graph_candidates_in_language(target, analyzer, scope);
    add_cross_language_jvm_candidates(
        target,
        analyzer,
        &mut candidates,
        scope.map(DescendantIndexScope::cancellation),
    );
    candidates
}

/// [`find_import_graph_candidates`] without the text scan of other JVM
/// languages' files.
fn find_import_graph_candidates_in_language(
    target: &CodeUnit,
    analyzer: &dyn IAnalyzer,
    scope: Option<&DescendantIndexScope<'_>>,
) -> HashSet<ProjectFile> {
    let cancellation = scope.map(DescendantIndexScope::cancellation);
    // The importer walks below read import facts, so this candidate pass owns
    // a request scope for the whole walk (issue #2423).
    let query_scope = AnalyzerQueryScope::new(analyzer);
    let token = query_scope.token();
    let mut candidates: HashSet<ProjectFile> = set_with_capacity(16);

    // (1) Polymorphic expansion: target + descendants of its parent type.
    let mut all_targets: HashSet<CodeUnit> = set_with_capacity(4);
    all_targets.insert(target.clone());

    // A member of a class is also reached through every descendant of the class: a method
    // through an override, a field through an inherited access (`c.f` or a bare `f` inside a
    // subclass), from files that import or neighbor only the descendant (#14640). A top-level
    // function's `parent_of` is its enclosing MODULE (a plain FQN-segment pop, not a
    // type-hierarchy relationship) -- only a class parent means "this member can be reached
    // through a subclass," which is the only case `get_descendants` needs to answer. Skipping the module case avoids triggering `get_descendants`' full workspace-wide
    // class-hierarchy index build (`build_direct_descendant_index`, `OnceLock`-cached but tens of
    // seconds on a large codebase) for a query -- "what are a module's subclasses" -- that would
    // always return nothing anyway.
    if let Some(provider) = analyzer.type_hierarchy_provider()
        && (target.is_function() || (target.is_field() && !is_private_member(target, analyzer)))
        && let Some(parent) = analyzer.parent_of(target)
        && parent.is_class()
        && !is_constructor_target(target, analyzer)
    {
        // The index build behind this call is the one that used to run past
        // the request's whole budget without ever looking at it (#1748). A
        // A failure means it stopped or required evidence was unavailable: everything discovered so far is real, and
        // the finder reports the incompleteness through the completion it
        // already has, so return rather than inventing a second channel.
        let descendants = match scope {
            Some(scope) => match provider.get_descendants_within(&parent, scope) {
                Ok(answer) => answer,
                Err(_) => {
                    analyzer
                        .record_query_incomplete(crate::analyzer::QueryReadIncomplete::Cancelled);
                    analyzer.record_unattributed_read();
                    return candidates;
                }
            },
            None => provider.get_descendants(&parent),
        };
        if !descendants.is_complete() {
            crate::analyzer::record_descendant_query_failure(analyzer);
            return candidates;
        }
        for descendant in descendants.edges {
            if is_cancelled(cancellation) {
                return candidates;
            }
            all_targets.insert(descendant);
        }
    }

    // (2) Defining files + directory siblings.
    let mut source_files: BTreeSet<ProjectFile> =
        all_targets.iter().map(|cu| cu.source().clone()).collect();
    if language_for_target(target) == Language::Java {
        let owner = if target.is_class() {
            Some(target.clone())
        } else {
            analyzer.parent_of(target)
        };
        if let Some(owner) = owner.filter(CodeUnit::is_class) {
            let mut ancestor = Some(owner.clone());
            let mut local_type = false;
            while let Some(current) = ancestor {
                if current.is_function() {
                    local_type = true;
                    break;
                }
                if current.is_module() {
                    break;
                }
                ancestor = analyzer.parent_of(&current);
            }
            if local_type {
                // Local Java classes carry their lexical owner and source
                // position in the structured identity. Mirrored source sets
                // can contain the same declaration identity in another file,
                // outside this file's directory. Admit those exact type peers
                // so each copy is resolved in its own lexical context.
                source_files.extend(
                    analyzer
                        .declarations_sharing_name(&owner)
                        .into_iter()
                        .filter(CodeUnit::is_class)
                        .map(|unit| unit.source().clone()),
                );
            }
        }
    }
    source_files.extend(cpp_related_callable_source_files(
        &all_targets,
        analyzer,
        cancellation,
    ));

    for source_file in &source_files {
        if is_cancelled(cancellation) {
            return candidates;
        }
        candidates.insert(source_file.clone());

        let parent_dir: PathBuf = source_file
            .rel_path()
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        let language = language_for_file(source_file);

        if language == Language::None {
            continue;
        }

        for file in analyzed_files_for_language(analyzer, language) {
            if is_cancelled(cancellation) {
                return candidates;
            }
            let file_parent: PathBuf = file
                .rel_path()
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_default();
            if file_parent == parent_dir {
                candidates.insert(file);
            }
        }
    }

    // (3) Importers — only if the analyzer exposes import analysis. Ruby
    // `require` chains make a transitive walk necessary: a call site can live
    // in a file that requires an intermediary, rather than the declaration
    // file itself. Python is deliberately excluded here: its analyzer-owned
    // usage index below provides the same structured importer relation (with
    // re-export expansion) without re-resolving every workspace import on
    // every query. Keeping both paths made a warm Python query repeatedly pay
    // for a workspace-wide candidate walk before the index could narrow it.
    let target_language = language_for_target(target);
    // A request-scoped default Rust query immediately enters
    // `PreparedRustUsageQuery`, which derives the complete structured importer
    // closure from binding seeds. Running the generic importer prefetch here
    // resolves every Rust file's imports first and then repeats the same walk.
    // The standalone provider has no prepared phase, so it retains this path.
    let rust_prepared_query_owns_importers = target_language == Language::Rust && scope.is_some();
    // Some languages own a structured reverse-reference relation that is both
    // more complete and cheaper than the generic workspace-wide importer walk. Dispatch
    // through the language registry so this framework stays independent of its providers.
    // The answer is target-directed: a language that can prove from structure that a
    // reachable file cannot spell the target returns the narrowed set, which is what
    // keeps a very common member name on a widely included owner inside the file budget
    // instead of admitting the whole include closure (#3093).
    let language_importers_own_candidates =
        language_support_for_hook(target_language, "referencing_candidate_files")
            .and_then(|support| {
                support.referencing_candidate_files(analyzer, target, &source_files, cancellation)
            })
            .is_some_and(|importers| {
                candidates.extend(importers);
                true
            });
    if target_language != Language::Python
        && !rust_prepared_query_owns_importers
        && !language_importers_own_candidates
        && let Some(import_provider) = analyzer.import_analysis_provider()
    {
        // `analyzer.analyzed_files()` fans out and sorts across every
        // language the workspace has, then `usage_ecosystem_files` throws
        // most of that away by ecosystem -- going straight to the languages
        // that actually share this one avoids paying for every other
        // language's files on every candidate query (issue #1738's shape,
        // same as `CodeUnitIndex::analyzed_files_for_language`'s default).
        let target_ecosystem = UsageEcosystem::of(target_language);
        let ecosystem_files: Vec<ProjectFile> = analyzer
            .languages()
            .into_iter()
            .filter(|&language| UsageEcosystem::of(language) == target_ecosystem)
            .flat_map(|language| analyzer.analyzed_files_for_language(language))
            .collect();
        let importer_files = usage_ecosystem_files(ecosystem_files, target_language);
        if let Some(cancellation) = cancellation {
            let importers = if target_language == Language::Ruby {
                find_transitive_importers_with_cancellation(
                    importer_files,
                    import_provider,
                    token,
                    &candidates,
                    cancellation,
                )
            } else {
                find_direct_importers_with_cancellation(
                    importer_files,
                    import_provider,
                    token,
                    &source_files,
                    cancellation,
                )
            };
            candidates.extend(importers);
        } else {
            let snapshot: Vec<ProjectFile> = candidates.iter().cloned().collect();
            for source_file in snapshot {
                if is_cancelled(cancellation) {
                    return candidates;
                }
                candidates.extend(import_provider.referencing_files_of(&source_file));
                candidates
                    .extend(import_provider.extra_possible_referencing_files_of(&source_file));
            }
        }
    }

    candidates
}

#[doc(hidden)]
pub fn is_constructor_target(target: &CodeUnit, analyzer: &dyn IAnalyzer) -> bool {
    crate::analyzer::usages::common::is_constructor_metadata(&analyzer.signature_metadata(target))
}

/// Files that can name declarations in `target_language` through the usage
/// graph's declared language ecosystem.
///
/// Java, Scala, and Kotlin intentionally share one candidate space, as do
/// JavaScript and TypeScript. Every other supported language is isolated. This
/// boundary must be applied before import prefetch: filtering resolved answers
/// afterwards still pays to hydrate every unrelated language in the workspace.
#[doc(hidden)]
pub fn usage_ecosystem_files(
    files: impl IntoIterator<Item = ProjectFile>,
    target_language: Language,
) -> Vec<ProjectFile> {
    let target_ecosystem = UsageEcosystem::of(target_language);
    files
        .into_iter()
        .filter(|file| UsageEcosystem::of(language_for_file(file)) == target_ecosystem)
        .collect()
}

fn cpp_related_callable_source_files(
    targets: &HashSet<CodeUnit>,
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
) -> BTreeSet<ProjectFile> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    if !targets
        .iter()
        .any(|target| language_for_target(target) == Language::Cpp && target.is_callable())
    {
        return BTreeSet::new();
    }

    let mut related = BTreeSet::new();
    let definitions =
        crate::analyzer::AnalyzerDefinitionLookup::new(analyzer, crate::analyzer::Language::None);
    for target in targets {
        if is_cancelled(cancellation) {
            break;
        }
        if language_for_target(target) != Language::Cpp || !target.is_callable() {
            continue;
        }
        let identifier = source_identifier_for_target(target);
        let target_fqn = target.fq_name();
        for candidate in definitions.fqn(&target_fqn) {
            if is_cancelled(cancellation) {
                break;
            }
            if !candidate.is_callable()
                || source_identifier_for_target(&candidate) != identifier
                || candidate.fq_name() != target_fqn
                || candidate.signature() != target.signature()
            {
                continue;
            }
            if language_support_for_hook(
                Language::Cpp,
                "callable_definitions_share_identity_evidence",
            )
            .is_some_and(|support| {
                support.callable_definitions_share_identity_evidence(
                    analyzer, token, target, &candidate,
                )
            }) {
                related.insert(candidate.source().clone());
            }
        }
    }
    related
}

fn find_direct_importers_with_cancellation(
    files: impl IntoIterator<Item = ProjectFile>,
    import_provider: &dyn ImportAnalysisProvider,
    token: QueryToken<'_>,
    source_files: &BTreeSet<ProjectFile>,
    cancellation: &CancellationToken,
) -> HashSet<ProjectFile> {
    let mut files: Vec<_> = files.into_iter().collect();
    // Everything from here to the per-candidate loop is workspace-scale and
    // uninterruptible once entered: sorting every analyzed file, and the
    // provider's bulk import-fact read over all of them. Poll before paying
    // for either, so a scan whose budget is already gone stops here rather
    // than at the first candidate.
    if cancellation.is_cancelled() {
        return HashSet::default();
    }
    // The prefetch and the walk must see the same eligible candidates.
    files.retain(|file| !source_files.contains(file));
    files.sort();
    let import_infos = import_provider.import_infos_for_files(&files);
    // The walk below is about to ask the provider the same shape of question
    // once per candidate. Every key it will ask about is derivable from the
    // import facts already in hand, so give the provider one chance to resolve
    // the whole set in a batch first (#1748). Providers without a shared
    // lookup do nothing here.
    if cancellation.is_cancelled() {
        return HashSet::default();
    }
    if !source_files.is_empty() && !files.is_empty() {
        import_provider.prefetch_import_targets(&files, import_infos.as_ref(), cancellation);
    }
    let walk_contexts = import_provider.import_walk_contexts(&files, cancellation);
    // Each candidate's resolution is independent (own cache entries, own store-reader-pool
    // checkout) and the pool is sized for `num_cpus` concurrent readers -- running this
    // workspace-wide loop on a single thread leaves that capacity idle. `ImportAnalysisProvider:
    // Sync` is what makes sharing `import_provider` across the pool sound.
    let importers: Mutex<HashSet<ProjectFile>> = Mutex::new(HashSet::default());
    // `try_for_each` (not `for_each`): returning `Err` on cancellation lets rayon stop dispatching
    // new work across the pool instead of still visiting every remaining file -- with `for_each` a
    // cancelled scan degrades from an immediate `break` to an O(files) pass that just skips work per
    // item, so cancel latency would scale with workspace size instead of staying near-instant.
    let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
    let _ = files.par_iter().try_for_each(|candidate| {
        context.run(|| {
            brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts(
                &walk_contexts,
                || {
                    if cancellation.is_cancelled() {
                        return Err(());
                    }
                    let imports = import_infos
                        .as_ref()
                        .and_then(|infos| infos.get(candidate))
                        .cloned()
                        .unwrap_or_else(|| import_provider.import_info_of(token, candidate));
                    // A single `DoesNotReach` only rules out one target, so the walk keeps
                    // asking until a target reaches or one answers `Unknown`. The backstop
                    // below is skipped only when EVERY target was proved unreachable
                    // (#1730): one undecided pair is enough to need it.
                    let mut verdict = ImportReachability::DoesNotReach;
                    for target in source_files {
                        match import_provider.import_reachability(candidate, &imports, target) {
                            ImportReachability::Reaches => {
                                verdict = ImportReachability::Reaches;
                                break;
                            }
                            ImportReachability::Unknown => verdict = ImportReachability::Unknown,
                            ImportReachability::DoesNotReach => {}
                        }
                    }
                    if cancellation.is_cancelled() {
                        return Err(());
                    }
                    match verdict {
                        ImportReachability::Reaches => {
                            if let Ok(mut sink) = importers.lock() {
                                sink.insert(candidate.clone());
                            }
                            return Ok(());
                        }
                        ImportReachability::DoesNotReach => return Ok(()),
                        ImportReachability::Unknown => {}
                    }
                    let workspace_imports =
                        import_provider.workspace_imported_units_from_infos(candidate, &imports);
                    if cancellation.is_cancelled() {
                        return Err(());
                    }
                    // An unresolved workspace import may reach the target.
                    if !workspace_imports.gaps.is_empty() {
                        if let Ok(mut sink) = importers.lock() {
                            sink.insert(candidate.clone());
                        }
                        return Ok(());
                    }
                    let imported = &workspace_imports.units;
                    if imported
                        .iter()
                        .any(|unit| source_files.contains(unit.source()))
                        && let Ok(mut sink) = importers.lock()
                    {
                        sink.insert(candidate.clone());
                    }
                    Ok(())
                },
            )
        })
    });
    if cancellation.is_cancelled() {
        return HashSet::default();
    }
    importers.into_inner().expect("importers set poisoned")
}

#[doc(hidden)]
pub fn find_transitive_importers_with_cancellation(
    files: impl IntoIterator<Item = ProjectFile>,
    import_provider: &dyn ImportAnalysisProvider,
    token: QueryToken<'_>,
    seed_files: &HashSet<ProjectFile>,
    cancellation: &CancellationToken,
) -> HashSet<ProjectFile> {
    if seed_files.is_empty() {
        return HashSet::default();
    }
    let mut files: Vec<_> = files.into_iter().collect();
    files.sort();
    let import_infos = import_provider.import_infos_for_files(&files);
    let mut reverse_edges: HashMap<ProjectFile, Vec<ProjectFile>> = HashMap::default();
    let mut unknown_importers = HashSet::default();

    for candidate in files {
        if cancellation.is_cancelled() {
            return HashSet::default();
        }
        let imports = import_infos
            .as_ref()
            .and_then(|infos| infos.get(&candidate))
            .cloned()
            .unwrap_or_else(|| import_provider.import_info_of(token, &candidate));
        let imported = import_provider.workspace_imported_files_from_infos(&candidate, &imports);
        if !imported.gaps.is_empty() {
            unknown_importers.insert(candidate.clone());
        }
        for imported_file in imported.files {
            reverse_edges
                .entry(imported_file)
                .or_default()
                .push(candidate.clone());
        }
    }

    let mut importers = HashSet::default();
    let mut visited = seed_files.clone();
    let mut queue: VecDeque<ProjectFile> = seed_files.iter().cloned().collect();
    for importer in unknown_importers {
        if visited.insert(importer.clone()) {
            importers.insert(importer.clone());
            queue.push_back(importer);
        }
    }
    while let Some(imported_file) = queue.pop_front() {
        if cancellation.is_cancelled() {
            return HashSet::default();
        }
        for importer in reverse_edges.get(&imported_file).into_iter().flatten() {
            if visited.insert(importer.clone()) {
                importers.insert(importer.clone());
                queue.push_back(importer.clone());
            }
        }
    }

    importers
}

/// Add candidate files written in another JVM language when the target's usage
/// strategy can prove references there.
///
/// Java, Scala, and Kotlin share one usage candidate space, so a reference to a
/// type declared in any of them can live in a file of any of the others. This
/// used to be a single pairwise special case (a Java class also collected Scala
/// candidates); expressing it as "for a JVM type target, consider every JVM
/// language" removes the special case rather than adding two more (#1239
/// milestone 4).
///
/// Java static members are also nameable from Scala. The Java strategy proves
/// those member references from an explicit Java type receiver, so Scala files
/// containing the member name must reach that strategy too.
///
/// The membership test is a literal substring scan, and deliberately so: this
/// is candidate *discovery*, whose contract is to over-approximate. Proving that
/// a token in one of these files really names the target is the strategy's job,
/// and it does it from the syntax tree.
fn add_cross_language_jvm_candidates(
    target: &CodeUnit,
    analyzer: &dyn IAnalyzer,
    candidates: &mut HashSet<ProjectFile>,
    cancellation: Option<&CancellationToken>,
) {
    let target_language = language_for_target(target);
    if !JVM_LANGUAGES.contains(&target_language) {
        return;
    }

    let target_name = target.identifier();
    let target_fq_name = target.fq_name();
    for language in JVM_LANGUAGES {
        if !cross_language_jvm_candidate(target, target_language, language) {
            continue;
        }
        if language == target_language {
            continue;
        }
        for file in analyzed_files_for_language(analyzer, language) {
            if is_cancelled(cancellation) {
                return;
            }
            let Some(source) = analyzer.indexed_source(&file) else {
                // Keep unavailable inputs for admission to report incompleteness.
                candidates.insert(file);
                continue;
            };
            if source.contains(target_name) || source.contains(&target_fq_name) {
                candidates.insert(file);
            }
        }
    }
}

/// Cheap fallback: scan every analyzable file for the literal identifier as a substring.
///
/// Used when [`ImportGraphCandidateProvider`] returns an empty set on a non-empty analyzer
/// (e.g. languages where the import graph is incomplete or unsupported).
pub struct TextSearchCandidateProvider;

impl TextSearchCandidateProvider {
    pub fn new() -> Self {
        Self
    }
}

impl Default for TextSearchCandidateProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl CandidateFileProvider for TextSearchCandidateProvider {
    fn find_candidates(&self, target: &CodeUnit, analyzer: &dyn IAnalyzer) -> HashSet<ProjectFile> {
        find_text_candidates(target, analyzer, None)
    }
}

fn find_text_candidates(
    target: &CodeUnit,
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
) -> HashSet<ProjectFile> {
    let carried_context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
    let identifier = source_identifier_for_target(target);
    let companion_identifier = scala_companion_syntax_candidate_identifier(target);
    if identifier.trim().is_empty() && companion_identifier.is_none() {
        return HashSet::default();
    }

    let language = language_for_target(target);

    if language == Language::None {
        return HashSet::default();
    }

    // JS and TS form one runtime module ecosystem: JavaScript tests commonly
    // consume emitted output from TypeScript sources, and the emitted path may
    // not exist in a source-only workspace. Candidate discovery therefore spans
    // both languages; the graph still decides whether each AST hit is proven.
    let files = if matches!(language, Language::JavaScript | Language::TypeScript) {
        let mut files = analyzed_files_for_language(analyzer, Language::JavaScript);
        files.extend(analyzed_files_for_language(analyzer, Language::TypeScript));
        files.sort();
        files
    } else {
        analyzed_files_for_language(analyzer, language)
    };
    if files.is_empty() {
        return HashSet::default();
    }

    let matches: Mutex<HashSet<ProjectFile>> = Mutex::new(HashSet::default());

    files.par_iter().for_each(|file| {
        carried_context.run(|| {
            if is_cancelled(cancellation) {
                return;
            }
            let Some(content) = analyzer.indexed_source(file) else {
                matches
                    .lock()
                    .expect("candidate match set poisoned")
                    .insert(file.clone());
                return;
            };
            if is_cancelled(cancellation) {
                return;
            }
            if (content.contains(identifier)
                || companion_identifier.is_some_and(|owner| content.contains(owner)))
                && let Ok(mut sink) = matches.lock()
            {
                sink.insert(file.clone());
            }
        })
    });

    matches.into_inner().expect("candidate match set poisoned")
}

/// Candidate provider for path-scoped `scan_usages` queries (called with `paths`).
/// The caller has already named the files to search, so enumerating references
/// workspace-wide — the import-graph walk and the substring scan over every file — is pure
/// waste: whatever it finds is immediately filtered back down to `paths`. This provider skips
/// that sweep and hands the pre-resolved path-scoped files straight to the language strategy,
/// making cost O(paths) instead of O(workspace) per symbol regardless of how common the symbol is.
///
/// The set is filtered to the target's language because
/// [`super::finder::graph_find_usages`] dispatches each query to a single
/// language strategy. JVM type targets retain every JVM-language file. Java
/// member targets also retain Scala files because the Java strategy proves
/// explicit static-owner member references there.
pub struct ExplicitCandidateProvider {
    files: Arc<HashSet<ProjectFile>>,
}

impl ExplicitCandidateProvider {
    pub fn new(files: Arc<HashSet<ProjectFile>>) -> Self {
        Self { files }
    }
}

impl CandidateFileProvider for ExplicitCandidateProvider {
    fn explicit_candidate_files(&self) -> Option<&HashSet<ProjectFile>> {
        Some(self.files.as_ref())
    }

    fn find_candidates(
        &self,
        target: &CodeUnit,
        _analyzer: &dyn IAnalyzer,
    ) -> HashSet<ProjectFile> {
        let language = language_for_target(target);
        // Cross-language files must reach the strategy whenever it has a
        // structured scanner for that target shape.
        self.files
            .iter()
            .filter(|file| {
                let file_language = language_for_file(file);
                file_language == language
                    || cross_language_jvm_candidate(target, language, file_language)
            })
            .cloned()
            .collect()
    }

    fn is_complete_scope(&self) -> bool {
        true
    }
}

/// Combinator that returns the graph provider's results, or falls back to the text provider
/// when the graph result is empty (mirrors brokk's `UsageFinder.createFallbackProvider`).
pub struct FallbackCandidateProvider<G, T> {
    graph: G,
    text: T,
}

impl<G, T> FallbackCandidateProvider<G, T> {
    pub fn new(graph: G, text: T) -> Self {
        Self { graph, text }
    }
}

impl<G, T> CandidateFileProvider for FallbackCandidateProvider<G, T>
where
    G: CandidateFileProvider,
    T: CandidateFileProvider,
{
    fn find_candidates(&self, target: &CodeUnit, analyzer: &dyn IAnalyzer) -> HashSet<ProjectFile> {
        apply_fallback_policy(
            target,
            analyzer,
            || self.graph.find_candidates(target, analyzer),
            || self.text.find_candidates(target, analyzer),
            || false,
        )
    }
}

fn apply_fallback_policy(
    target: &CodeUnit,
    analyzer: &dyn IAnalyzer,
    mut find_graph: impl FnMut() -> HashSet<ProjectFile>,
    mut find_text: impl FnMut() -> HashSet<ProjectFile>,
    is_cancelled: impl Fn() -> bool,
) -> HashSet<ProjectFile> {
    let mut candidates = find_graph();
    if is_cancelled() {
        return candidates;
    }
    if candidates.is_empty() && !analyzer.is_empty() {
        return find_text();
    }
    if should_union_text_candidates(target, analyzer) {
        candidates.extend(find_text());
    }
    candidates
}

fn should_union_text_candidates(target: &CodeUnit, analyzer: &dyn IAnalyzer) -> bool {
    let language = language_for_target(target);
    let member = target.short_name().contains('.');
    (language == Language::Python && (target.is_function() || target.is_field()) && member)
        // Dynamic instance receivers can cross unresolved emitted-file import
        // boundaries, so the import graph alone cannot prove candidate absence.
        // A browser-script namespace field (`WLT.Utils = ...`) is read across
        // files with no import edge at all, so fields need the same union
        // (#1777). Text search only selects files that spell the identifier;
        // the JS/TS graph still proves each receiver.
        || (matches!(language, Language::JavaScript | Language::TypeScript)
            && (target.is_function() || target.is_field())
            && member
            && !target.short_name().ends_with("$static"))
        // Symbolic Scala methods such as `-` and `<` are commonly visible through
        // Predef rather than a source import edge. Text candidates only select
        // files; the Scala AST resolver still proves the exact receiver target.
        || (language == Language::Scala
            && (target.is_function() || target.is_field())
            && is_scala_symbolic_method_identifier(target.identifier()))
        // `scala.*` is imported implicitly, so ordinary import-graph
        // candidates contain the declaration file but not its consumers.
        // Text search supplies candidate files only; the structured Scala
        // resolver still enforces lexical/import precedence and exact identity.
        || (language == Language::Scala && target.package_name() == "scala")
        // Calls and extractors can use companion syntax without spelling the
        // callable (`pkg.Factory(...)`, `case pkg.Factory(...)`). Scan the
        // terminal stable owner name to admit those files as candidates; the
        // Scala graph still proves the exact object and callable role.
        || scala_companion_syntax_candidate_identifier(target).is_some()
        || is_java_enum_member(target, analyzer)
}

/// Whether `target` is a member declared in a Java `enum` body.
///
/// JLS 14.11 lets a case label on an enum-typed switch spell a constant as a
/// bare simple name: no import, no qualifier, no other mention of the enum
/// anywhere in the reading file. The import graph therefore has no edge to
/// follow from the enum to that reader, and the graph result is not empty
/// either -- the enum's own package always supplies candidates -- so the
/// empty-result fallback never runs and the label site is never offered to the
/// scanner (#2180).
///
/// Text search only *selects files that spell the constant*. The Java scanner
/// still types the switch selector and proves the label against it before it
/// claims a hit (`java/graph/resolver.rs`), so a local variable, a parameter or
/// an `int` switch that happens to share the spelling stays unclaimed.
///
/// [`IAnalyzer::declaration_syntax_kind`] answers with the *enclosing type
/// declaration*, so this admits an ordinary instance field written in an enum
/// body as well as a constant. Separating the two would cost a second parse to
/// read the declaration node's own kind; the over-inclusion is bounded by one
/// enum's field count, so it is not worth that.
///
/// The rule is Java-only on purpose. A Kotlin `when` branch and a Scala pattern
/// match both spell an enum entry through a name their import graphs already
/// carry, so neither language has this blind spot.
fn is_java_enum_member(target: &CodeUnit, analyzer: &dyn IAnalyzer) -> bool {
    language_for_target(target) == Language::Java
        && target.is_field()
        && analyzer.declaration_syntax_kind(target) == Some("enum_declaration")
}

fn scala_companion_syntax_candidate_identifier(target: &CodeUnit) -> Option<&str> {
    if language_for_target(target) != Language::Scala
        || !target.is_function()
        || !matches!(target.identifier(), "apply" | "unapply" | "unapplySeq")
    {
        return None;
    }
    let (owner, _) = target.short_name().rsplit_once('.')?; // fqname-M4: package-less short_name owner; fq.parent() would add the package prefix, changing the downstream match
    let terminal = owner.rsplit('.').next()?;
    terminal.strip_suffix('$').filter(|name| !name.is_empty())
}

fn is_scala_symbolic_method_identifier(identifier: &str) -> bool {
    if let Some(operator) = identifier.strip_prefix("unary_") {
        return matches!(operator, "+" | "-" | "!" | "~");
    }
    !identifier.is_empty() && identifier.chars().all(is_scala_ascii_operator_char)
}

fn is_scala_ascii_operator_char(ch: char) -> bool {
    matches!(
        ch,
        '!' | '#'
            | '%'
            | '&'
            | '*'
            | '+'
            | '-'
            | '/'
            | ':'
            | '<'
            | '='
            | '>'
            | '?'
            | '@'
            | '\\'
            | '^'
            | '|'
            | '~'
    )
}

/// Convenience constructor for the standard [`ImportGraphCandidateProvider`] +
/// [`TextSearchCandidateProvider`] fallback chain.
pub fn default_provider()
-> FallbackCandidateProvider<ImportGraphCandidateProvider, TextSearchCandidateProvider> {
    FallbackCandidateProvider::new(
        ImportGraphCandidateProvider::new(),
        TextSearchCandidateProvider::new(),
    )
}

#[doc(hidden)]
pub fn find_default_candidates_within(
    target: &CodeUnit,
    analyzer: &dyn IAnalyzer,
    scope: &DescendantIndexScope<'_>,
) -> HashSet<ProjectFile> {
    default_candidates_within(target, analyzer, scope, || {
        find_import_graph_candidates(target, analyzer, Some(scope))
    })
}

/// [`find_default_candidates_within`] without the text scan of other JVM
/// languages' files: for a caller that reads those files once for many
/// targets instead of once per target.
#[doc(hidden)]
pub fn find_default_candidates_in_language_within(
    target: &CodeUnit,
    analyzer: &dyn IAnalyzer,
    scope: &DescendantIndexScope<'_>,
) -> HashSet<ProjectFile> {
    default_candidates_within(target, analyzer, scope, || {
        find_import_graph_candidates_in_language(target, analyzer, Some(scope))
    })
}

/// [`find_default_candidates_in_language_within`] for many Java fields at
/// once: the union of their candidates. The import-graph walk for a Java
/// field reads only its declaring file, its owner class and the owner's
/// descendants (Java has no `referencing_candidate_files` hook), so fields of
/// one owner with the same privacy share one walk. The fallback policy still
/// runs per field over that shared answer, so a field whose discovery adds
/// text candidates for its own name (an empty graph answer, a Java enum
/// member) keeps them.
#[doc(hidden)]
pub fn find_java_field_candidates_in_language_within<'a>(
    fields: impl IntoIterator<Item = &'a CodeUnit>,
    analyzer: &dyn IAnalyzer,
    scope: &DescendantIndexScope<'_>,
) -> HashSet<ProjectFile> {
    let mut graphs: HashMap<_, HashSet<ProjectFile>> = HashMap::default();
    let mut candidates = HashSet::default();
    for field in fields {
        debug_assert!(
            field.is_field() && language_for_target(field) == Language::Java,
            "{field:?}"
        );
        let owner = (
            field.source().clone(),
            analyzer.parent_of(field),
            is_private_member(field, analyzer),
        );
        candidates.extend(default_candidates_within(field, analyzer, scope, || {
            if let Some(graph) = graphs.get(&owner) {
                return graph.clone();
            }
            let (graph, stopped) =
                crate::analyzer::i_analyzer::capture_provider_stop_during(analyzer, || {
                    find_import_graph_candidates_in_language(field, analyzer, Some(scope))
                });
            if !stopped {
                graphs.insert(owner.clone(), graph.clone());
            }
            graph
        }));
    }
    candidates
}

/// A member declared private: no subclass reaches it, and the nested types
/// that may (Java nestmates) are declared in its own file.
fn is_private_member(target: &CodeUnit, analyzer: &dyn IAnalyzer) -> bool {
    let metadata = analyzer.signature_metadata(target);
    !metadata.is_empty()
        && metadata.iter().all(|metadata| {
            metadata.callable_declared_visibility() == Some(DeclaredVisibility::Private)
        })
}

fn default_candidates_within(
    target: &CodeUnit,
    analyzer: &dyn IAnalyzer,
    scope: &DescendantIndexScope<'_>,
    find_graph: impl FnMut() -> HashSet<ProjectFile>,
) -> HashSet<ProjectFile> {
    let cancellation = scope.cancellation();
    let candidates = apply_fallback_policy(
        target,
        analyzer,
        find_graph,
        || find_text_candidates(target, analyzer, Some(cancellation)),
        || cancellation.is_cancelled(),
    );
    if !cpp_free_function_requires_written_identifier(target, analyzer)
        || cancellation.is_cancelled()
    {
        return candidates;
    }

    // A C++ free function can be called, have its address taken, or be
    // redeclared only where its source identifier is written. The reverse
    // include closure remains necessary to establish visibility, but shared
    // headers can otherwise admit hundreds of translation units that cannot
    // possibly contain a use. Use the spelling only to narrow file admission;
    // the C++ AST resolver still proves every occurrence reported as a usage.
    let written_identifier_candidates = find_text_candidates(target, analyzer, Some(cancellation));
    if written_identifier_candidates.is_empty() {
        // Preserve the graph result on read failures and for unusual targets
        // whose source identifier cannot be recovered.
        return candidates;
    }
    candidates
        .intersection(&written_identifier_candidates)
        .cloned()
        .collect()
}

fn cpp_free_function_requires_written_identifier(
    target: &CodeUnit,
    analyzer: &dyn IAnalyzer,
) -> bool {
    if language_for_target(target) != Language::Cpp || !target.is_function() {
        return false;
    }
    let identifier = source_identifier_for_target(target);
    !identifier.trim().is_empty()
        && !identifier.starts_with("operator")
        && analyzer
            .parent_of(target)
            .is_none_or(|owner| !owner.is_class())
}

fn is_cancelled(cancellation: Option<&CancellationToken>) -> bool {
    brokk_bifrost_core::cancellation::optional_is_cancelled(cancellation)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod tests {
    #[cfg(test)]
    use super::*;

    #[cfg(test)]
    use crate::analyzer::CodeUnitType;
    #[cfg(test)]
    use crate::analyzer::workspace::EmptyAnalyzer;

    #[cfg(test)]
    use crate::analyzer::{ImportInfo, Language};

    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;
    #[cfg(test)]
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[cfg(test)]
    /// The importer walks take a `QueryToken`, and these tests drive them with
    /// hand-written providers rather than a real analyzer. The scope is opened
    /// over an analyzer that owns nothing: the token is proof that a request
    /// scope is live, never a handle to the analyzer that minted it.
    fn scope_analyzer() -> EmptyAnalyzer {
        EmptyAnalyzer::new(Arc::new(crate::TestProject::new(
            std::env::temp_dir(),
            Language::Java,
        )))
    }

    #[cfg(test)]
    struct CancellingImportProvider {
        cancellation: CancellationToken,
        calls: Arc<AtomicUsize>,
        imported: CodeUnit,
    }

    #[cfg(test)]
    struct BatchedImportProvider {
        calls: Arc<AtomicUsize>,
        imported: CodeUnit,
    }

    #[cfg(test)]
    struct FileEdgeProvider {
        edges: HashMap<ProjectFile, HashSet<ProjectFile>>,
        edge_lookups: Arc<AtomicUsize>,
    }

    #[cfg(test)]
    impl ImportAnalysisProvider for FileEdgeProvider {
        fn imported_code_units_of(
            &self,
            _file: &ProjectFile,
        ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
            brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(
                || -> HashSet<CodeUnit> { HashSet::default() },
            )
        }

        fn referencing_files_of(&self, _file: &ProjectFile) -> HashSet<ProjectFile> {
            HashSet::default()
        }

        fn imported_files_from_infos(
            &self,
            file: &ProjectFile,
            _imports: &[ImportInfo],
        ) -> Option<HashSet<ProjectFile>> {
            self.edge_lookups.fetch_add(1, Ordering::AcqRel);
            Some(self.edges.get(file).cloned().unwrap_or_default())
        }
    }

    #[cfg(test)]
    impl ImportAnalysisProvider for BatchedImportProvider {
        fn imported_code_units_of(
            &self,
            _file: &ProjectFile,
        ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
            brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(
                || -> HashSet<CodeUnit> {
                    panic!("batched importer discovery must not hydrate individual import states");
                },
            )
        }

        fn referencing_files_of(&self, _file: &ProjectFile) -> HashSet<ProjectFile> {
            panic!("cancellable discovery must not build the global reverse index");
        }

        fn import_infos_for_files(
            &self,
            files: &[ProjectFile],
        ) -> Option<crate::hash::HashMap<ProjectFile, Vec<ImportInfo>>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Some(
                files
                    .iter()
                    .cloned()
                    .map(|file| (file, Vec::new()))
                    .collect(),
            )
        }

        fn import_info_of(&self, _token: QueryToken<'_>, _file: &ProjectFile) -> Vec<ImportInfo> {
            panic!("batched import facts must be used when available");
        }

        fn imported_code_units_from_infos(
            &self,
            _file: &ProjectFile,
            _imports: &[ImportInfo],
        ) -> Option<Arc<HashSet<CodeUnit>>> {
            Some(Arc::new([self.imported.clone()].into_iter().collect()))
        }
    }

    #[cfg(test)]
    impl ImportAnalysisProvider for CancellingImportProvider {
        fn imported_code_units_of(
            &self,
            _file: &ProjectFile,
        ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
            brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(
                || -> HashSet<CodeUnit> {
                    self.calls.fetch_add(1, Ordering::AcqRel);
                    self.cancellation.cancel();
                    [self.imported.clone()].into_iter().collect()
                },
            )
        }

        fn referencing_files_of(&self, _file: &ProjectFile) -> HashSet<ProjectFile> {
            panic!("cancellable discovery must not build the global reverse index");
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#1748: Scala compiler encodings such as `$plus` must not be confused with source operators; no parser-backed usage test can generate these synthetic names as written callees"
    )]
    fn scala_symbolic_candidate_names_exclude_synthetic_dollar_identifiers() {
        for identifier in ["-", "<", "::", "++", "unary_-", "unary_!"] {
            assert!(
                is_scala_symbolic_method_identifier(identifier),
                "expected Scala operator {identifier:?}"
            );
        }
        for identifier in [
            "",
            "apply",
            "foo+",
            "$anonfun",
            "$plus",
            "`named method`",
            "unary_*",
        ] {
            assert!(
                !is_scala_symbolic_method_identifier(identifier),
                "unexpected Scala operator {identifier:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn cancellable_importer_scan_uses_batched_import_facts_when_available() {
        let root = std::env::temp_dir();
        let target_file = ProjectFile::new(root.clone(), "Target.java");
        let importer = ProjectFile::new(root, "Importer.java");
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = BatchedImportProvider {
            calls: Arc::clone(&calls),
            imported: CodeUnit::new(target_file.clone(), CodeUnitType::Class, "pkg", "Target"),
        };

        let scope_analyzer = scope_analyzer();
        let scope = AnalyzerQueryScope::new(&scope_analyzer);
        let token = scope.token();
        let importers = find_direct_importers_with_cancellation(
            [importer.clone()],
            &provider,
            token,
            &[target_file].into_iter().collect(),
            &CancellationToken::default(),
        );

        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert_eq!(importers, [importer].into_iter().collect());
    }

    #[cfg(test)]
    struct PrefetchingImportProvider {
        prefetched_files: Arc<Mutex<Vec<usize>>>,
        per_candidate_calls: Arc<AtomicUsize>,
        prefetches_before_first_candidate: Arc<AtomicUsize>,
    }

    #[cfg(test)]
    impl ImportAnalysisProvider for PrefetchingImportProvider {
        fn imported_code_units_of(
            &self,
            _file: &ProjectFile,
        ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
            brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(
                || -> HashSet<CodeUnit> { HashSet::default() },
            )
        }

        fn referencing_files_of(&self, _file: &ProjectFile) -> HashSet<ProjectFile> {
            panic!("cancellable discovery must not build the global reverse index");
        }

        fn could_import_file(
            &self,
            _source_file: &ProjectFile,
            _imports: &[ImportInfo],
            _target: &ProjectFile,
        ) -> bool {
            if self.per_candidate_calls.fetch_add(1, Ordering::AcqRel) == 0 {
                self.prefetches_before_first_candidate.store(
                    self.prefetched_files
                        .lock()
                        .expect("prefetch record poisoned")
                        .len(),
                    Ordering::Release,
                );
            }
            false
        }

        fn prefetch_import_targets(
            &self,
            files: &[ProjectFile],
            _import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
            _cancellation: &CancellationToken,
        ) {
            self.prefetched_files
                .lock()
                .expect("prefetch record poisoned")
                .push(files.len());
        }
    }

    #[cfg(test)]
    /// #1748: the walk asks the provider the same shape of question once per
    /// workspace file, so a provider whose answer needs a shared lookup must
    /// get one chance to resolve the whole set first. Fails with zero
    /// prefetches before the hook is called.
    #[test]
    #[hardwon(
        "#1748: Operation-count test ensures import targets are prefetched once before candidate-specific resolution"
    )]
    fn importer_scan_prefetches_import_targets_once_before_asking_per_candidate() {
        let root = std::env::temp_dir();
        let target_file = ProjectFile::new(root.clone(), "Target.java");
        let candidates: Vec<ProjectFile> = (0..64)
            .map(|index| ProjectFile::new(root.clone(), format!("Candidate{index}.java")))
            .collect();
        let provider = PrefetchingImportProvider {
            prefetched_files: Arc::new(Mutex::new(Vec::new())),
            per_candidate_calls: Arc::new(AtomicUsize::new(0)),
            prefetches_before_first_candidate: Arc::new(AtomicUsize::new(0)),
        };

        let scope_analyzer = scope_analyzer();
        let scope = AnalyzerQueryScope::new(&scope_analyzer);
        let token = scope.token();
        let importers = find_direct_importers_with_cancellation(
            candidates.clone(),
            &provider,
            token,
            &[target_file].into_iter().collect(),
            &CancellationToken::default(),
        );

        assert!(importers.is_empty());
        assert_eq!(
            vec![candidates.len()],
            *provider
                .prefetched_files
                .lock()
                .expect("prefetch record poisoned"),
            "the whole candidate set must be offered to the provider exactly once"
        );
        assert_eq!(
            1,
            provider
                .prefetches_before_first_candidate
                .load(Ordering::Acquire),
            "the batch must run before the first per-candidate question"
        );
        assert_eq!(
            candidates.len(),
            provider.per_candidate_calls.load(Ordering::Acquire)
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#19238: short-circuited candidate walks must not demand shared import facts")]
    fn short_circuit_walk_does_not_demand_context() {
        use brokk_bifrost_core::analyzer::capabilities::{
            ImportWalkContext, current_import_walk_context,
        };
        struct State {
            visited: AtomicUsize,
            builds: AtomicUsize,
        }
        struct Provider(Arc<State>);
        impl ImportAnalysisProvider for Provider {
            fn import_walk_contexts(
                &self,
                _: &[ProjectFile],
                _: &CancellationToken,
            ) -> Vec<ImportWalkContext> {
                vec![self.0.clone()]
            }
            fn imported_code_units_of(
                &self,
                _: &ProjectFile,
            ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>>
            {
                self.0.builds.fetch_add(1, Ordering::Relaxed);
                brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(
                    HashSet::default,
                )
            }
            fn referencing_files_of(&self, _: &ProjectFile) -> HashSet<ProjectFile> {
                HashSet::default()
            }
            fn import_reachability(
                &self,
                _: &ProjectFile,
                _: &[ImportInfo],
                _: &ProjectFile,
            ) -> ImportReachability {
                let state =
                    current_import_walk_context::<State>().expect("walk context is installed");
                state.visited.fetch_add(1, Ordering::Relaxed);
                ImportReachability::DoesNotReach
            }
        }
        let root = std::env::temp_dir();
        let target = ProjectFile::new(root.clone(), "target.go");
        let candidate = ProjectFile::new(root, "candidate.go");
        let state = Arc::new(State {
            visited: AtomicUsize::new(0),
            builds: AtomicUsize::new(0),
        });
        let provider = Provider(state.clone());
        let analyzer = scope_analyzer();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let result = find_direct_importers_with_cancellation(
            [candidate],
            &provider,
            scope.token(),
            &[target].into_iter().collect(),
            &CancellationToken::default(),
        );
        assert!(result.is_empty());
        assert_eq!(state.visited.load(Ordering::Relaxed), 1);
        assert_eq!(state.builds.load(Ordering::Relaxed), 0);
        assert!(scope.captured_read_incompleteness().is_empty());
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#19174: prefetch included source files skipped by the importer walk")]
    fn importer_prefetch_only_sees_candidates_the_walk_can_evaluate() {
        let root = std::env::temp_dir();
        let target = ProjectFile::new(root.clone(), "Target.java");
        let candidate = ProjectFile::new(root, "Candidate.java");
        let provider = PrefetchingImportProvider {
            prefetched_files: Arc::new(Mutex::new(Vec::new())),
            per_candidate_calls: Arc::new(AtomicUsize::new(0)),
            prefetches_before_first_candidate: Arc::new(AtomicUsize::new(0)),
        };
        let analyzer = scope_analyzer();
        let scope = AnalyzerQueryScope::new(&analyzer);
        find_direct_importers_with_cancellation(
            [target.clone(), candidate],
            &provider,
            scope.token(),
            &[target].into_iter().collect(),
            &CancellationToken::default(),
        );
        assert_eq!(*provider.prefetched_files.lock().unwrap(), vec![1]);
        assert_eq!(provider.per_candidate_calls.load(Ordering::Acquire), 1);
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#689: Checks transitive importer discovery follows the file graph without revisiting shared edges"
    )]
    fn transitive_importer_scan_follows_file_edges_once() {
        let root = std::env::temp_dir();
        let target = ProjectFile::new(root.clone(), "target.rb");
        let loader = ProjectFile::new(root.clone(), "loader.rb");
        let entrypoint = ProjectFile::new(root, "main.rb");
        let edge_lookups = Arc::new(AtomicUsize::new(0));
        let provider = FileEdgeProvider {
            edges: [
                (loader.clone(), [target.clone()].into_iter().collect()),
                (entrypoint.clone(), [loader.clone()].into_iter().collect()),
            ]
            .into_iter()
            .collect(),
            edge_lookups: Arc::clone(&edge_lookups),
        };

        let scope_analyzer = scope_analyzer();
        let scope = AnalyzerQueryScope::new(&scope_analyzer);
        let token = scope.token();
        let importers = find_transitive_importers_with_cancellation(
            [target.clone(), loader.clone(), entrypoint.clone()],
            &provider,
            token,
            &[target].into_iter().collect(),
            &CancellationToken::default(),
        );

        assert_eq!(
            [loader, entrypoint].into_iter().collect::<HashSet<_>>(),
            importers
        );
        assert_eq!(3, edge_lookups.load(Ordering::Acquire));
    }

    #[cfg(test)]
    #[test]
    fn cancellable_importer_scan_stops_after_current_file_without_recording_partial_work() {
        let root = std::env::temp_dir();
        let target_file = ProjectFile::new(root.clone(), "Target.java");
        let importer = ProjectFile::new(root, "Importer.java");
        let cancellation = CancellationToken::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = CancellingImportProvider {
            cancellation: cancellation.clone(),
            calls: Arc::clone(&calls),
            imported: CodeUnit::new(target_file.clone(), CodeUnitType::Class, "pkg", "Target"),
        };

        let scope_analyzer = scope_analyzer();
        let scope = AnalyzerQueryScope::new(&scope_analyzer);
        let token = scope.token();
        let importers = find_direct_importers_with_cancellation(
            [importer],
            &provider,
            token,
            &[target_file].into_iter().collect(),
            &cancellation,
        );

        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert!(importers.is_empty());
    }

    #[cfg(test)]
    #[test]
    fn cancellable_importer_scan_stops_early_without_recording_partial_work_under_concurrency() {
        let root = std::env::temp_dir();
        let target_file = ProjectFile::new(root.clone(), "Target.java");
        let file_count = 200;
        let importers_input: Vec<ProjectFile> = (0..file_count)
            .map(|i| ProjectFile::new(root.clone(), format!("Importer{i}.java")))
            .collect();
        let cancellation = CancellationToken::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = CancellingImportProvider {
            cancellation: cancellation.clone(),
            calls: Arc::clone(&calls),
            imported: CodeUnit::new(target_file.clone(), CodeUnitType::Class, "pkg", "Target"),
        };

        let scope_analyzer = scope_analyzer();
        let scope = AnalyzerQueryScope::new(&scope_analyzer);
        let token = scope.token();
        let importers = find_direct_importers_with_cancellation(
            importers_input,
            &provider,
            token,
            &[target_file].into_iter().collect(),
            &cancellation,
        );

        assert!(
            importers.is_empty(),
            "a cancelled scan must not record partial matches, even with many files racing \
             concurrently on the same cancellation flag and the same shared sink"
        );
        let observed_calls = calls.load(Ordering::Acquire);
        assert!(
            observed_calls >= 1,
            "at least the file that triggered cancellation should have run"
        );
        assert!(
            observed_calls < file_count,
            "cancellation should stop the scan short of visiting every one of the {file_count} \
             files, got {observed_calls}"
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#1748: cancellation failed to skip importer prefetch and candidate walking")]
    fn cancelled_importer_scan_skips_the_prefetch_and_the_walk() {
        let root = std::env::temp_dir();
        let target_file = ProjectFile::new(root.clone(), "Target.java");
        let candidate = ProjectFile::new(root, "Candidate.java");
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let provider = PrefetchingImportProvider {
            prefetched_files: Arc::new(Mutex::new(Vec::new())),
            per_candidate_calls: Arc::new(AtomicUsize::new(0)),
            prefetches_before_first_candidate: Arc::new(AtomicUsize::new(0)),
        };

        let scope_analyzer = scope_analyzer();
        let scope = AnalyzerQueryScope::new(&scope_analyzer);
        let token = scope.token();
        let importers = find_direct_importers_with_cancellation(
            [candidate],
            &provider,
            token,
            &[target_file].into_iter().collect(),
            &cancellation,
        );

        assert!(importers.is_empty());
        assert_eq!(0, provider.per_candidate_calls.load(Ordering::Acquire));
        assert!(
            provider
                .prefetched_files
                .lock()
                .expect("prefetch record poisoned")
                .is_empty(),
            "a pre-cancelled scan must not spend the batch either"
        );
    }
}
