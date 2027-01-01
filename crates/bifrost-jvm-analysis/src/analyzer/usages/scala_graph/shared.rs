use brokk_bifrost_jvm::scala::graph::inverted::ProjectTypes;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::RootedUsageEdges;
use brokk_bifrost_jvm::scala::graph::inverted::parse_scala_query_file;

use brokk_bifrost_jvm::scala::graph::inverted::scan_edge_file;

use brokk_bifrost_jvm::scala::graph::inverted::scan_scala_query_tree;

use brokk_bifrost_analysis::analyzer::relational_frontier::RelationalFrontierSession;

use brokk_bifrost_analysis::analyzer::relational_frontier::RelationalItemFrontierOutcome;

use brokk_bifrost_core::analyzer::capabilities::Cancelled;
use brokk_bifrost_core::analyzer::common::language_for_file;
use brokk_bifrost_core::analyzer::usages::accumulator::UsageAccumulator;

use brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::EdgeNodeDomain;

use brokk_bifrost_core::analyzer::usages::inverted_edges::PerFileEdges;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::UsageEdgeBuildOutput;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::UsageEdgeBuildResult;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::build_edge_output;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::build_edge_output_with_completeness;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::build_file_declarations_from_declaration_ranges_filtered;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::class_range_index_from_declaration_ranges;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::parse_source_and_collect_with_declarations_and_domain;

use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

use brokk_bifrost_core::analyzer::usages::model::UsageHit;

use brokk_bifrost_core::analyzer::usages::outcome::GraphFailureReason;

use brokk_bifrost_core::analyzer::usages::outcome::GraphUsageOutcome;

use brokk_bifrost_core::analyzer::usages::parsed_tree::ParseSpec;

use brokk_bifrost_analysis::analyzer::usages::traits::UsageQueryResolver;

use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BulkFileStateSource;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionFrontier;

use brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome;

use crate::analyzer::ScalaAnalyzer;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::analyzer::definition_lookup::sort_units;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use brokk_bifrost_core::analyzer::BoundedDefinitionLookup;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::tree_walk::ParentIndex;
use brokk_bifrost_jvm::scala::graph::inverted::ScalaProjectTypesSeed;
use brokk_bifrost_jvm::scala::graph::query::{
    ScalaCatalogBuildError, ScalaFileEligibility, ScalaQueryHitSink, ScalaQueryTargetCatalog,
};
use brokk_bifrost_jvm::scala::graph_support::ScalaWorkspaceSource;
use std::collections::BTreeSet;
use std::sync::Arc;

pub(crate) struct ScalaEdgeGraph {
    pub(crate) files: Vec<ProjectFile>,
    pub(crate) types: Arc<ProjectTypes>,
}

/// Drive a whole-workspace inverted Scala edge build over the resolver-owned
/// file set.
///
/// The fan-out stays on this side of the seam, as it does for C++:
/// `build_edge_output` and `parse_source_and_collect_with_declarations` are the
/// shared, language-agnostic driver, and only the per-file Scala walk crossed.
/// Both per-file inputs the driver needs -- the declaration spans and the class
/// ranges -- come out of the same `ScalaFileFacts` the walk reads, so they are
/// built once here and the class-range index is handed on.
fn build_scala_edges<Output, F>(
    analyzer: &dyn IAnalyzer,
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    graph: &ScalaEdgeGraph,
    domain: EdgeNodeDomain<'_>,
    keep_file: F,
) -> Result<Output, Cancelled>
where
    Output: UsageEdgeBuildOutput<String>,
    F: Fn(&ProjectFile) -> bool + Sync,
{
    let language = brokk_bifrost_jvm::scala::language::LANGUAGE.into();
    build_edge_output(
        &graph.files,
        analyzer.active_query_cancellation().as_ref(),
        keep_file,
        |file| collect_scala_file_edges(scala, token, graph, domain, file, &language),
    )
}

fn build_scala_edges_with_completeness<Output, F>(
    analyzer: &dyn IAnalyzer,
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    graph: &ScalaEdgeGraph,
    domain: EdgeNodeDomain<'_>,
    keep_file: F,
) -> Result<UsageEdgeBuildResult<Output>, Cancelled>
where
    Output: UsageEdgeBuildOutput<String>,
    F: Fn(&ProjectFile) -> bool + Sync,
{
    let language = brokk_bifrost_jvm::scala::language::LANGUAGE.into();
    build_edge_output_with_completeness(
        &graph.files,
        analyzer.active_query_cancellation().as_ref(),
        keep_file,
        |file| collect_scala_file_edges(scala, token, graph, domain, file, &language),
    )
}

fn collect_scala_file_edges(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    graph: &ScalaEdgeGraph,
    domain: EdgeNodeDomain<'_>,
    file: &ProjectFile,
    language: &tree_sitter::Language,
) -> Option<PerFileEdges<String>> {
    let state = graph.types.bulk_file_state(file)?;
    let declarations = build_file_declarations_from_declaration_ranges_filtered(
        &state.declarations,
        &state.ranges,
        |unit| !(unit.is_class() && unit.is_synthetic()),
    );
    let class_ranges =
        class_range_index_from_declaration_ranges(&state.declarations, &state.ranges);
    parse_source_and_collect_with_declarations_and_domain(
        graph.types.source_for_file(scala, file)?,
        file,
        domain,
        ParseSpec::whole(language),
        declarations,
        |input| {
            scan_edge_file(
                scala,
                token,
                &graph.types,
                file,
                &state,
                class_ranges,
                input,
            )
        },
    )
}

pub(crate) struct ScalaQueryResolver<'a> {
    scala: &'a ScalaAnalyzer,
}

/// The foreign JVM realm a Scala walk consults for names its own index does
/// not hold (#1859): the workspace's other JVM languages, read through the
/// scan's replayable frontier so the realm questions batch in the frontier's
/// barriers instead of costing one synchronous store read per candidate
/// spelling.
struct ForeignJvmRealm<'a> {
    analyzer: &'a dyn IAnalyzer,
    languages: &'a [Language],
    frontier: Arc<dyn RelationalDefinitionFrontier>,
}

impl ForeignJvmRealm<'_> {
    fn definitions_by_normalized_fqn(&self, normalized: &str) -> Vec<CodeUnit> {
        let mut units = Vec::new();
        for language in self.languages {
            let lookup = brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup::on_frontier(
                self.analyzer,
                *language,
                Arc::clone(&self.frontier),
            );
            units.extend(lookup.by_normalized_fqn(normalized));
        }
        units
    }
}

/// The JVM languages other than Scala that this workspace analyzes: the realm
/// a Java (or Kotlin) target's Scala call sites are typed against.
pub(crate) fn foreign_jvm_languages(analyzer: &dyn IAnalyzer) -> Vec<Language> {
    analyzer
        .languages()
        .into_iter()
        .filter(|language| matches!(language, Language::Java | Language::Kotlin))
        .collect()
}

/// The walk's view of the workspace during one frontier evaluation: the
/// per-item `ProjectTypes`, the file being walked, and (for a foreign
/// target) the realm its untyped names are checked against.
struct ScalaFrontierDispatch<'a> {
    types: &'a ProjectTypes,
    file: &'a ProjectFile,
    file_scope_range: Range,
    realm: Option<ForeignJvmRealm<'a>>,
}

impl ScalaWorkspaceSource for ScalaFrontierDispatch<'_> {
    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
        let state = self.types.bulk_file_state(file)?;
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::enclosing_code_unit_from_declaration_ranges(
            &state.declarations,
            &state.ranges,
            range,
        )
        .or_else(|| {
            (file == self.file
                && range.start_byte < range.end_byte
                && self.file_scope_range.contains(range))
            .then(|| CodeUnit::file_scope(file.clone()))
        })
    }

    fn ranges(&self, code_unit: &CodeUnit) -> Vec<Range> {
        if code_unit.is_file_scope() && code_unit.source() == self.file {
            return vec![self.file_scope_range];
        }
        self.types.declaration_ranges_for(code_unit)
    }

    fn definitions_by_normalized_fqn(&self, normalized: &str) -> Vec<CodeUnit> {
        let mut units = self.types.definitions_by_normalized_fqn(normalized);
        if let Some(realm) = &self.realm {
            units.extend(realm.definitions_by_normalized_fqn(normalized));
            sort_units(&mut units);
            units.dedup();
        }
        units
    }
}

/// One Scala file prepared for a frontier scan: what the per-file walk needs
/// that is built once, outside the replayable evaluation.
pub(crate) struct PreparedScalaFile {
    pub(crate) file: ProjectFile,
    eligibility: ScalaFileEligibility,
    parsed: std::sync::Arc<dyn brokk_bifrost_core::analyzer::usages::parsed_tree::ParsedTreeHandle>,
    class_ranges: ClassRangeIndex,
}

/// Read, parse and index the files one frontier scan walks. `keep_source` is
/// the caller's cheap gate on the file text; a file it rejects is not
/// prepared.
pub(crate) fn prepare_scala_files(
    analyzer: &dyn IAnalyzer,
    scala: &ScalaAnalyzer,
    files: Vec<(ProjectFile, ScalaFileEligibility)>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    keep_source: impl Fn(&str) -> bool,
) -> (
    Vec<PreparedScalaFile>,
    Vec<brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure>,
) {
    let mut prepared = Vec::with_capacity(files.len());
    let mut failures = Vec::new();
    for (file, eligibility) in files {
        if cancellation.is_cancelled() {
            break;
        }
        let Some(source) = analyzer.indexed_source(&file) else {
            failures.push(brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure::operational(file, "indexed source unavailable"));
            continue;
        };
        if source.is_empty() || !keep_source(&source) {
            continue;
        }
        use brokk_bifrost_core::analyzer::usages::parsed_tree::UsageCandidateParse;
        let parsed = match parse_scala_query_file(scala, analyzer, &file, source, cancellation) {
            UsageCandidateParse::Parsed(parsed) => parsed,
            UsageCandidateParse::Omitted(failure) => {
                failures.push(failure);
                continue;
            }
            UsageCandidateParse::Cancelled => break,
        };
        let class_ranges = ClassRangeIndex::build(analyzer, &file);
        prepared.push(PreparedScalaFile {
            file,
            eligibility,
            parsed,
            class_ranges,
        });
    }
    (prepared, failures)
}

/// What one file's walk produced, per target.
pub(crate) struct ScalaFileScan {
    pub(crate) hits: Vec<BTreeSet<UsageHit>>,
    /// The external-surface hits across targets, against the callsite budget.
    pub(crate) observed: UsageAccumulator,
    pub(crate) unproven_hits: BTreeSet<UsageHit>,
    /// Per target, references whose written name is ambiguous between several
    /// declarations one of which is the target (#22063).
    pub(crate) unproven_by_target: Vec<BTreeSet<UsageHit>>,
}

/// One usage query's Scala frontier: the relational session plus the resolved
/// seed every later phase builds its per-item `ProjectTypes` from. The Scala
/// strategy and the Java-target scan of Scala files share it, so a Java
/// target's Scala call sites are resolved by exactly the walk a Scala
/// target's are, on the same batched reads.
pub(crate) struct ScalaFrontierScan<'a> {
    scala: &'a ScalaAnalyzer,
    cancellation: &'a brokk_bifrost_core::cancellation::CancellationToken,
    session: RelationalFrontierSession<'a>,
    resolved_seed: ScalaProjectTypesSeed,
}

pub(crate) enum ScalaFrontierSeedOutcome<'a> {
    Ready(ScalaFrontierScan<'a>),
    Cancelled,
    Failed(&'static str),
}

impl<'a> ScalaFrontierScan<'a> {
    /// The workspace's resolved seed for this query (cached per analyzer
    /// generation, with a fresh per-query facts provider; see
    /// `ScalaAnalyzer::resolved_query_seed`) plus the relational session the
    /// catalog and scan phases run on.
    pub(crate) fn seed(
        scala: &'a ScalaAnalyzer,
        analyzer: &'a dyn IAnalyzer,
        cancellation: &'a brokk_bifrost_core::cancellation::CancellationToken,
    ) -> ScalaFrontierSeedOutcome<'a> {
        let session = RelationalFrontierSession::new(analyzer, cancellation);
        let resolved_seed = match scala.resolved_query_seed(&session) {
            crate::analyzer::scala::ScalaResolvedSeedOutcome::Ready(seed) => seed,
            crate::analyzer::scala::ScalaResolvedSeedOutcome::Cancelled => {
                return ScalaFrontierSeedOutcome::Cancelled;
            }
            crate::analyzer::scala::ScalaResolvedSeedOutcome::Failed(reason) => {
                return ScalaFrontierSeedOutcome::Failed(reason);
            }
        };
        ScalaFrontierSeedOutcome::Ready(Self {
            scala,
            cancellation,
            session,
            resolved_seed,
        })
    }

    /// One frontier pass over the resolved seed's `ProjectTypes`.
    pub(crate) fn resolve_types<T>(
        &self,
        phase: &'static str,
        mut evaluate: impl FnMut(&ProjectTypes) -> T,
    ) -> RelationalFrontierOutcome<T> {
        self.session.resolve_owned(phase, |frontier| {
            let types = self
                .scala
                .build_project_types_from_frontier(frontier, self.resolved_seed.clone());
            evaluate(&types)
        })
    }

    /// Warm the scan set's per-file facts in batched reads ahead of the
    /// parallel walk, so a file's first touch is a memory hit rather than a
    /// store read on the scan's critical path.
    pub(crate) fn prefetch_file_facts(&self, files: &[ProjectFile]) {
        self.resolved_seed.prefetch_file_facts(files);
    }

    /// Walk every prepared file on the frontier. `realm_languages` is the
    /// foreign JVM realm a non-Scala target's untyped names are checked
    /// against (`None` for a Scala target); `keep_unproven` keeps the receiver
    /// references the walk could not type instead of dropping them.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scan(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        prepared: &[PreparedScalaFile],
        catalog: &ScalaQueryTargetCatalog,
        target_count: usize,
        budget: UsageAccumulator,
        realm_languages: Option<&[Language]>,
        keep_unproven: bool,
    ) -> RelationalItemFrontierOutcome<ScalaFileScan> {
        let relevant_names = catalog.relevant_names();
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "scala_query prepared_files={} relevant_names={}",
                prepared.len(),
                relevant_names.len()
            )
        });
        // Parent lookup in tree-sitter re-descends from the root. The Scala
        // walk asks that relation from many per-node resolution helpers and
        // may replay a file after each relational barrier, so build one index
        // per prepared tree and share it across those evaluations.
        let parent_indexes = prepared
            .iter()
            .map(|item| ParentIndex::new(item.parsed.tree().root_node()))
            .collect::<Vec<_>>();
        let parent_index_by_file = prepared
            .iter()
            .enumerate()
            .map(|(index, item)| (item.file.clone(), index))
            .collect::<HashMap<_, _>>();
        self.session
            .resolve_owned_items("scala_semantic_scan", prepared, |item, frontier| {
                let parent_index = parent_index_by_file
                    .get(&item.file)
                    .copied()
                    .map(|index| &parent_indexes[index])
                    .expect("every prepared Scala file has a parent index");
                let types = {
                    let _scope = brokk_bifrost_core::profiling::scope(
                        "relational_item_frontier::build_project_types",
                    );
                    self.scala.build_project_types_from_frontier(
                        Arc::clone(&frontier),
                        self.resolved_seed.clone(),
                    )
                };
                let dispatch = ScalaFrontierDispatch {
                    types: &types,
                    file: &item.file,
                    file_scope_range: Range {
                        start_byte: 0,
                        end_byte: item.parsed.source().len(),
                        start_line: 0,
                        end_line: item.parsed.line_starts().len().saturating_sub(1),
                    },
                    realm: realm_languages.map(|languages| ForeignJvmRealm {
                        analyzer,
                        languages,
                        frontier,
                    }),
                };
                let mut hits = vec![BTreeSet::new(); target_count];
                let mut observed = budget.empty_like();
                let mut unproven_hits = BTreeSet::new();
                let mut unproven_by_target = vec![BTreeSet::new(); target_count];
                let mut sink = ScalaQueryHitSink {
                    tree: item.parsed.tree(),
                    analyzer: &dispatch,
                    scala: self.scala,
                    file: &item.file,
                    source: item.parsed.source(),
                    class_ranges: item.class_ranges.clone(),
                    line_starts: item.parsed.line_starts().to_vec(),
                    catalog,
                    eligibility: &item.eligibility,
                    hits: &mut hits,
                    observed: &mut observed,
                    unproven_hits: keep_unproven.then_some(&mut unproven_hits),
                    unproven_by_target: &mut unproven_by_target,
                    enclosing_cache: HashMap::default(),
                    relevant_names: relevant_names.clone(),
                    allow_all_names: false,
                };
                {
                    let _scope = brokk_bifrost_core::profiling::scope(
                        "relational_item_frontier::scan_scala_query_tree",
                    );
                    scan_scala_query_tree(
                        self.scala,
                        token,
                        &types,
                        &dispatch,
                        &item.file,
                        item.parsed.source(),
                        item.parsed.tree(),
                        item.class_ranges.clone(),
                        &mut sink,
                        Some(self.cancellation),
                        parent_index,
                    );
                }
                drop(sink);
                ScalaFileScan {
                    hits,
                    observed,
                    unproven_hits,
                    unproven_by_target,
                }
            })
    }
}

impl<'a> UsageQueryResolver<'a> for ScalaQueryResolver<'a> {
    fn try_new(analyzer: &'a dyn IAnalyzer) -> Option<Self> {
        Some(Self {
            scala: resolve_analyzer::<ScalaAnalyzer>(analyzer)?,
        })
    }

    fn find_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        if overloads.is_empty() {
            return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
        }

        let candidate_files = scan_scope.candidate_files();
        let scoped_files: HashSet<ProjectFile> = candidate_files
            .iter()
            .filter(|file| language_for_file(file) == Language::Scala)
            .cloned()
            .collect();
        let uncancelled = brokk_bifrost_core::cancellation::CancellationToken::new();
        let cancellation = scan_scope.cancellation().unwrap_or(&uncancelled);
        let scan = match ScalaFrontierScan::seed(self.scala, analyzer, cancellation) {
            ScalaFrontierSeedOutcome::Ready(scan) => scan,
            ScalaFrontierSeedOutcome::Cancelled => {
                return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
            }
            ScalaFrontierSeedOutcome::Failed(reason) => {
                return GraphUsageOutcome::fallback_safe(
                    overloads[0].fq_name(),
                    GraphFailureReason::UnsupportedTargetShape(reason),
                    "ScalaUsageGraphStrategy",
                );
            }
        };
        let catalog = match scan.resolve_types("scala_target_catalog", |types| {
            ScalaQueryTargetCatalog::build(
                self.scala,
                token,
                types,
                overloads,
                scan_scope.cancellation(),
            )
        }) {
            brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Complete(Ok(catalog)) => catalog,
            brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Complete(Err(
                ScalaCatalogBuildError::Cancelled,
            ))
            | brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Cancelled => {
                return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
            }
            brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Complete(Err(
                ScalaCatalogBuildError::UnsupportedTarget(target),
            )) => {
                return GraphUsageOutcome::fallback_safe(
                    target.fq_name(),
                    GraphFailureReason::UnsupportedTargetShape("target shape is unsupported"),
                    "ScalaUsageGraphStrategy",
                );
            }
            brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Failed(_) => {
                return GraphUsageOutcome::fallback_safe(
                    overloads[0].fq_name(),
                    GraphFailureReason::UnsupportedTargetShape("the Scala target frontier failed"),
                    "ScalaUsageGraphStrategy",
                );
            }
        };
        let mut files: HashMap<ProjectFile, ScalaFileEligibility> = scoped_files
            .iter()
            .cloned()
            .map(|file| (file, ScalaFileEligibility::All))
            .collect();
        for (target_id, target) in overloads.iter().enumerate() {
            if scan_scope.allows(target.source()) && !scoped_files.contains(target.source()) {
                match files.entry(target.source().clone()) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(ScalaFileEligibility::Only(HashSet::from_iter([target_id])));
                    }
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        if let ScalaFileEligibility::Only(targets) = entry.get_mut() {
                            targets.insert(target_id);
                        }
                    }
                }
            }
        }
        let mut files = files.into_iter().collect::<Vec<_>>();
        files.sort_by(|(left, _), (right, _)| left.cmp(right));
        let scan_files: Vec<ProjectFile> = files.iter().map(|(file, _)| file.clone()).collect();
        scan.prefetch_file_facts(&scan_files);
        let (prepared_files, mut source_failures) =
            prepare_scala_files(analyzer, self.scala, files, cancellation, |_| true);
        let file_results = match scan.scan(
            analyzer,
            token,
            &prepared_files,
            &catalog,
            overloads.len(),
            UsageAccumulator::bounded(max_usages),
            None,
            false,
        ) {
            RelationalItemFrontierOutcome::Complete(results) => {
                results.into_iter().map(Some).collect()
            }
            RelationalItemFrontierOutcome::Cancelled(results) => results,
            RelationalItemFrontierOutcome::Failed(error) => {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!("Scala file frontier failed: {}", error.message())
                });
                return GraphUsageOutcome::fallback_safe(
                    overloads[0].fq_name(),
                    GraphFailureReason::UnsupportedTargetShape("a Scala file frontier failed"),
                    "ScalaUsageGraphStrategy",
                );
            }
        };
        let mut hits = vec![BTreeSet::new(); overloads.len()];
        let mut unproven = vec![BTreeSet::new(); overloads.len()];
        let mut observed = UsageAccumulator::bounded(max_usages);
        for file_scan in file_results.into_iter().flatten() {
            for (target_hits, file_target_hits) in hits.iter_mut().zip(file_scan.hits) {
                target_hits.extend(file_target_hits);
            }
            for (target_unproven, file_target_unproven) in
                unproven.iter_mut().zip(file_scan.unproven_by_target)
            {
                target_unproven.extend(file_target_unproven);
            }
            observed.absorb(file_scan.observed);
        }
        // A Scala class is equally nameable from Java and Kotlin source, and the
        // three JVM languages share one candidate space, so find-references on a
        // Scala type must see those call sites too (#1239 milestone 4). Each
        // language's own scan resolves the names it reads, so what is added here
        // is the file set.
        if !observed.limit_reached()
            && !scan_scope.is_cancelled()
            && let Some(target) = overloads.first().filter(|target| target.is_class())
        {
            // The cross scans add to the class's own hits, against the budget
            // those hits already spent. Their unproven hits are kept beside the
            // Scala walk's own (`file_scan.unproven_by_target`): a file that
            // names this class only ambiguously (competing on-demand or
            // wildcard imports) is unproven evidence, and dropping it would
            // let the scan prove absence.
            let mut cross = observed.empty_like();
            cross.merge(std::mem::take(&mut hits[0]), [], 0);
            crate::analyzer::usages::java_graph::scan_java_files_for_foreign_type(
                analyzer,
                token,
                candidate_files,
                target,
                &mut cross,
                cancellation,
                &mut source_failures,
            );
            crate::analyzer::usages::kotlin_graph::scan_kotlin_files_for_jvm_type(
                analyzer,
                candidate_files,
                target,
                &mut cross,
                cancellation,
                &mut source_failures,
            );
            hits[0] = cross.hits().clone();
            unproven[0].extend(cross.unproven_hits().iter().cloned());
            observed.absorb(cross);
        }

        if observed.limit_reached() {
            return GraphUsageOutcome::source_incomplete(
                &overloads[0],
                observed.finish(&overloads[0], scan_scope.max_unproven()),
                source_failures,
            );
        }
        let assembled = brokk_bifrost_core::analyzer::usages::outcome::assemble_overload_usages(
            overloads
                .iter()
                .cloned()
                .zip(hits.into_iter().zip(unproven))
                .map(|(target, (hits, mut unproven))| {
                    unproven.retain(|hit| !hits.contains(hit));
                    let result = FuzzyResult::success_with_unproven_limit(
                        target.clone(),
                        hits,
                        unproven,
                        scan_scope.max_unproven(),
                    );
                    (target, GraphUsageOutcome::Resolved(result))
                }),
            max_usages,
        );
        GraphUsageOutcome::source_incomplete(
            &overloads[0],
            assembled.into_fuzzy_result(),
            source_failures,
        )
    }
}

pub(crate) struct ScalaEdgeResolver<'a> {
    scala: &'a ScalaAnalyzer,
    graph: ScalaEdgeGraph,
}

/// The whole-workspace `caller -> callee` scan behind this language's
/// [`LanguageEdgePass`](brokk_bifrost_analysis::analyzer::languages::LanguageEdgePass): borrow the concrete
/// analyzer once, then walk every file once and finalize into either site-bearing edges or
/// reference-kind weights.
impl<'a> ScalaEdgeResolver<'a> {
    pub(crate) fn try_new(analyzer: &'a dyn IAnalyzer) -> Option<Self> {
        let scala = resolve_analyzer::<ScalaAnalyzer>(analyzer)?;
        let files: Vec<ProjectFile> = analyzer
            .project()
            .analyzable_files(Language::Scala)
            .ok()?
            .into_iter()
            .collect();
        let file_states = scala.bulk_file_states(files.clone(), BulkFileStateSource::Include);
        let types = Arc::new(scala.build_project_types_from_file_states(file_states));

        Some(Self {
            scala,
            graph: ScalaEdgeGraph { files, types },
        })
    }

    pub(crate) fn build_edges<Output, F>(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        domain: EdgeNodeDomain<'_>,
        keep_file: F,
    ) -> Result<Output, Cancelled>
    where
        Output: UsageEdgeBuildOutput<String>,
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        build_scala_edges(analyzer, self.scala, token, &self.graph, domain, keep_file)
    }

    pub(crate) fn build_rooted_edges<F>(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        callers: &HashSet<String>,
        keep_file: F,
    ) -> Result<RootedUsageEdges, Cancelled>
    where
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        build_scala_edges(
            analyzer,
            self.scala,
            token,
            &self.graph,
            EdgeNodeDomain::Rooted(callers),
            keep_file,
        )
    }

    pub(crate) fn build_inbound_edges_with_completeness<F>(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        callees: &HashSet<String>,
        keep_file: F,
    ) -> Result<UsageEdgeBuildResult<UsageEdges>, Cancelled>
    where
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        build_scala_edges_with_completeness(
            analyzer,
            self.scala,
            token,
            &self.graph,
            EdgeNodeDomain::Inbound(callees),
            keep_file,
        )
    }
}

#[cfg(test)]
mod cancellation_contract_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::CodeUnitIndex;

    // The oracle is optional cancellation, independent of target selection:
    // absence and a fresh token admit the same known, nonempty invocation.
    #[test]
    fn scala_usage_scan_without_token_runs_the_same_scan_as_an_active_token() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Scala)
            .file(
                "Api.scala",
                "package app\nobject Api { def ping(): Int = 1 }\n",
            )
            .file(
                "Use.scala",
                "package app\nobject Use { def run(): Int = Api.ping() }\n",
            )
            .build();
        let analyzer = ScalaAnalyzer::new(fixture.project_dyn());
        let targets = analyzer.get_definitions("app.Api$.ping");
        assert_eq!(targets.len(), 1, "{targets:?}");
        let files = [fixture.file("Use.scala")].into_iter().collect();
        let resolver = ScalaQueryResolver::try_new(&analyzer).unwrap();
        let active = brokk_bifrost_core::cancellation::CancellationToken::new();
        let cancelled = brokk_bifrost_core::cancellation::CancellationToken::new();
        cancelled.cancel();
        let scopes = [
            UsageScanScope::new(&files),
            UsageScanScope::with_cancellation(&files, &active),
            UsageScanScope::with_cancellation(&files, &cancelled),
        ];
        let results = scopes
            .iter()
            .map(|scope| {
                let GraphUsageOutcome::Resolved(result) =
                    resolver.find_usages(&analyzer, &targets, scope, 100)
                else {
                    panic!("Scala fixture must use its graph scanner");
                };
                result.into_either().expect("successful scan")
            })
            .collect::<Vec<_>>();
        assert!(
            results[0]
                .iter()
                .any(|hit| hit.snippet.contains("Api.ping()")),
            "{results:?}"
        );
        assert_eq!(results[0], results[1]);
        assert!(results[2].is_empty(), "{:?}", results[2]);
    }
}
