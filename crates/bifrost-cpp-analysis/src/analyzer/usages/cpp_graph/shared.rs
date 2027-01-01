use brokk_bifrost_analysis::analyzer::common::BudgetedArcCell;
use brokk_bifrost_analysis::analyzer::read_ledger::WorkspaceFactFamily;
use brokk_bifrost_analysis::analyzer::usages::inverted_edges::RootedUsageEdges;
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    AuthorityInputs, CaptureScopedMemo, WorkspaceAuthorityMemo, memo_attribution,
};
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::analyzer::usages::accumulator::UsageAccumulator;

use brokk_bifrost_cpp::declarations::cpp_sentinel_recovered_classes;

use brokk_bifrost_analysis::analyzer::usages::common::analyzed_files_for_language;

use brokk_bifrost_core::analyzer::common::language_for_file;

use crate::analyzer::usages::cpp_graph::CppDispatch;

use brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::EdgeNodeDomain;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::UsageEdgeBuildOutput;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdgeWeights;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::build_edge_output;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::parse_and_collect_with_domain;

use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

use brokk_bifrost_core::analyzer::usages::outcome::GraphFailureReason;

use brokk_bifrost_core::analyzer::usages::outcome::GraphUsageOutcome;

use brokk_bifrost_core::analyzer::usages::parsed_tree::ParseSpec;

use brokk_bifrost_analysis::analyzer::usages::traits::UsageQueryResolver;

use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryToken;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use crate::analyzer::CppAnalyzer;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_cpp::declarations::CppSentinelRecoveredClass;
use brokk_bifrost_cpp::graph::extractor::{
    TypeFamilyOwner, prepare_file, prewarm_project_using_index, scan_prepared_file,
    scan_prepared_file_for_type_family, type_scan_gate,
};
use brokk_bifrost_cpp::graph::resolver::{
    RecoveredCReferenceRanges, TargetKind, TargetSpec, TypeScanKey, VisibilityIndex,
    same_logical_symbol,
};
use std::sync::Arc;
use std::time::Instant;

struct PreparedCppFile {
    prepared: Arc<PreparedSyntaxTree>,
    recovered_sentinel_classes: Vec<CppSentinelRecoveredClass>,
    class_ranges: WorkspaceAuthorityMemo<BudgetedArcCell<ClassRangeIndex>>,
    prebuilt_class_ranges: Option<Arc<ClassRangeIndex>>,
}

#[cfg(test)]
fn scan_file_major<F, S, P, I, C, Prepare, Scan>(
    files: I,
    specs: &[S],
    mut is_cancelled: C,
    mut prepare: Prepare,
    mut scan: Scan,
) where
    I: IntoIterator<Item = F>,
    C: FnMut() -> bool,
    Prepare: FnMut(&F) -> Option<P>,
    Scan: FnMut(&F, &P, &S) -> bool,
{
    let mut capped = false;
    for file in files {
        if capped || is_cancelled() {
            break;
        }
        let Some(prepared) = prepare(&file) else {
            continue;
        };
        for spec in specs {
            if is_cancelled() {
                break;
            }
            capped = scan(&file, &prepared, spec);
            if capped {
                break;
            }
        }
    }
}

fn retain_scan_spec(seen_type_specs: &mut HashSet<TypeScanKey>, spec: &TargetSpec) -> bool {
    spec.type_scan_key()
        .is_none_or(|key| seen_type_specs.insert(key))
}

/// The precomputed per-owner view of one file for a shared Type-family scan.
struct TypeFamilyMemberData<'a> {
    index: usize,
    spec: &'a TargetSpec,
    target_group: &'a HashSet<CodeUnit>,
    has_proven_visible_type_target: bool,
    target_declaration_ranges: Vec<Range>,
    type_reference_component_names: HashSet<String>,
}

/// Whether a file must keep the per-owner scan because an owner's spec order
/// would otherwise be reordered.
///
/// That happens when one requested declaration carries more than one Type scan
/// key (a dual C/C++ reading or an equivalent declaration), or when it has both
/// a Type and a non-Type reading. Both are rare; scanning per owner there keeps
/// the capped sample and hit order exact.
fn type_specs_require_per_owner_scan(specs: &[(usize, TargetSpec)]) -> bool {
    let mut type_specs_by_index: HashMap<usize, usize> = HashMap::default();
    let mut has_non_type: HashSet<usize> = HashSet::default();
    for (index, spec) in specs {
        if spec.kind == TargetKind::Type {
            *type_specs_by_index.entry(*index).or_default() += 1;
        } else {
            has_non_type.insert(*index);
        }
    }
    type_specs_by_index
        .iter()
        .any(|(index, type_specs)| *type_specs > 1 || has_non_type.contains(index))
}

/// Partition the file's Type specs into `TypeScanKey` families, preserving the
/// first occurrence order of the keys and positions in `specs`.
fn group_type_specs_by_family(specs: &[(usize, TargetSpec)]) -> Vec<Vec<usize>> {
    let mut families: Vec<(TypeScanKey, Vec<usize>)> = Vec::new();
    for (position, (_, spec)) in specs.iter().enumerate() {
        let Some(key) = spec.type_scan_key() else {
            continue;
        };
        if let Some((_, positions)) = families.iter_mut().find(|(existing, _)| *existing == key) {
            positions.push(position);
        } else {
            families.push((key, vec![position]));
        }
    }
    families
        .into_iter()
        .map(|(_, positions)| positions)
        .collect()
}

pub(crate) struct CppQueryResolver<'a> {
    cpp: &'a CppAnalyzer,
    class_ranges: CaptureScopedMemo<HashMap<ProjectFile, Arc<ClassRangeIndex>>>,
}

/// One authoritative inverse batch over a fixed union of caller roots.
///
/// Each query still scans only its own candidate set; the union index merely
/// prepares the per-root include closure and visible declarations once.
/// This seam is intentionally limited to the reference-differential batch,
/// which has no cancellation input. Cancellable `UsageFinder` requests keep
/// using `build_with_cancellation` and never enter this batch.
pub struct CppAuthoritativeUsageBatch<'a> {
    analyzer: &'a dyn IAnalyzer,
    resolver: CppQueryResolver<'a>,
    visibility: VisibilityIndex<'a>,
    /// Proof that the caller's request scope is open for the batch's whole
    /// life (issue #2414 step 3).
    token: QueryToken<'a>,
}

impl<'a> CppAuthoritativeUsageBatch<'a> {
    pub fn new(
        analyzer: &'a dyn IAnalyzer,
        token: QueryToken<'a>,
        roots: &HashSet<ProjectFile>,
    ) -> Option<Self> {
        let mut resolver = CppQueryResolver::try_new(analyzer)?;
        // This listing already validates every live path for the active outer
        // request scope.  Have it seed the request's live-source memo before
        // visibility construction or parallel target scans can begin, so those
        // scans only take read locks and never serialize on first-use inserts.
        let _ = resolver.cpp.analyzed_files();
        // Hydrate the fixed union of authoritative roots once. The concrete
        // analyzer publishes the keyed states into an immutable request
        // snapshot so the visibility build and parallel target scans avoid
        // repeating file-state hydration and range reads.
        resolver
            .cpp
            .bulk_file_states_for_query(roots.iter().cloned());
        resolver
            .class_ranges
            .read_mut(&memo_attribution(analyzer), |cache| {
                *cache = roots
                    .iter()
                    .map(|file| {
                        (
                            file.clone(),
                            Arc::new(ClassRangeIndex::build(analyzer, file)),
                        )
                    })
                    .collect();
            });

        #[cfg(any(test, feature = "test-support"))]
        resolver
            .cpp
            .record_authoritative_visibility_build_for_test();
        let dispatch = CppDispatch::new(analyzer, token);
        let visibility = VisibilityIndex::build(
            resolver.cpp.read_capability(),
            resolver.cpp,
            token,
            &dispatch.source(),
            roots,
        );
        Some(Self {
            analyzer,
            resolver,
            visibility,
            token,
        })
    }

    pub fn find_usages(
        &self,
        overloads: &[CodeUnit],
        candidate_files: &HashSet<ProjectFile>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        let scan_scope = UsageScanScope::new(candidate_files);
        self.resolver.find_usages_with_visibility(
            self.analyzer,
            self.token,
            overloads,
            &scan_scope,
            max_usages,
            &self.visibility,
        )
    }

    pub fn recovered_c_reference_ranges(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> Option<Vec<Range>> {
        let prepared = self.resolver.cpp.prepared_syntax(self.token, file)?;
        match self.visibility.recovered_c_reference_ranges(
            file,
            prepared.tree().root_node(),
            prepared.source(),
            limit,
        ) {
            RecoveredCReferenceRanges::Complete(ranges) => Some(ranges),
            RecoveredCReferenceRanges::LimitExceeded => None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn alias_visible_source_files_for_test(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        self.visibility.visible_source_files_for_test(file)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn alias_source_parse_count_for_test(&self, file: &ProjectFile) -> usize {
        self.visibility.alias_source_parse_count_for_test(file)
    }
}

impl<'a> UsageQueryResolver<'a> for CppQueryResolver<'a> {
    fn try_new(analyzer: &'a dyn IAnalyzer) -> Option<Self> {
        Some(Self {
            cpp: resolve_analyzer::<CppAnalyzer>(analyzer)?,
            class_ranges: CaptureScopedMemo::default(),
        })
    }

    fn find_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        // The scan's request boundary. Nested inside any caller-owned scope,
        // so memoization is shared rather than reset; standing alone it is what
        // keeps this scan's syntax reads memoized (issue #2414 step 3).
        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        let files = self.scan_files(overloads, scan_scope);
        // Seed the request's immutable live-source and file-state snapshots
        // before visibility asks the same declaration questions file by file.
        // The authoritative batch path does this for its fixed roots already;
        // a single-target query has the same fixed root set here.
        let _ = self.cpp.analyzed_files();
        self.cpp.bulk_file_states_for_query(files.iter().cloned());
        #[cfg(any(test, feature = "test-support"))]
        self.cpp.record_authoritative_visibility_build_for_test();
        let dispatch = CppDispatch::new(analyzer, token);
        let visibility = VisibilityIndex::build_with_cancellation(
            self.cpp.read_capability(),
            self.cpp,
            token,
            &dispatch.source(),
            &files,
            scan_scope.cancellation(),
        );
        self.find_usages_with_visibility(
            analyzer,
            token,
            overloads,
            scan_scope,
            max_usages,
            &visibility,
        )
    }
}

impl CppQueryResolver<'_> {
    fn find_usages_with_visibility(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
        visibility: &VisibilityIndex,
    ) -> GraphUsageOutcome {
        let Some(target) = overloads.first() else {
            return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
        };
        // A target group is one resolution frontier. Build every TargetSpec
        // provisionally, batch the structured owner questions that pass
        // discovers, and replay until no new owner or alias hop is asked.
        // Only the final owned specs escape; no scan side effect is published
        // by a provisional pass.
        // Keep each requested declaration and its site-equivalent readings together.
        let target_units: Vec<Vec<CodeUnit>> = overloads
            .iter()
            .map(|overload| {
                let mut units = vec![overload.clone()];
                for equivalent in self.cpp.site_equivalent_units(token, overload) {
                    if !units.contains(&equivalent) {
                        units.push(equivalent);
                    }
                }
                units
            })
            .collect();
        let target_groups: Vec<HashSet<CodeUnit>> = target_units
            .iter()
            .map(|units| units.iter().cloned().collect())
            .collect();
        let uncancelled = brokk_bifrost_core::cancellation::CancellationToken::new();
        let cancellation = scan_scope.cancellation().unwrap_or(&uncancelled);
        let specs = match brokk_bifrost_analysis::analyzer::relational_frontier::resolve_relational_frontier(
            analyzer,
            cancellation,
            |frontier| {
                let dispatch = CppDispatch::with_frontier(analyzer, token, frontier);
                let source = dispatch.source();
                let mut specs = Vec::new();
                for (index, overload) in overloads.iter().enumerate() {
                    let Some(spec) = TargetSpec::from_target(&source, overload) else {
                        return Err(overload.clone());
                    };
                    let mut seen_type_specs = HashSet::default();
                    if retain_scan_spec(&mut seen_type_specs, &spec) {
                        specs.push((index, spec));
                    }
                    for equivalent in target_units[index].iter().skip(1) {
                        if let Some(spec) = TargetSpec::from_target(&source, equivalent)
                            && retain_scan_spec(&mut seen_type_specs, &spec)
                        {
                            specs.push((index, spec));
                        }
                    }
                }
                Ok(specs)
            },
        ) {
            brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Complete(Ok(specs)) => specs,
            brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Complete(Err(overload)) => {
                return GraphUsageOutcome::fallback_safe(
                    overload.fq_name(),
                    GraphFailureReason::UnsupportedTargetShape("target shape is unsupported"),
                    "CppUsageGraphStrategy",
                );
            }
            brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Cancelled => {
                return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
            }
            brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Failed(_) => {
                return GraphUsageOutcome::fallback_safe(
                    target.fq_name(),
                    GraphFailureReason::UnsupportedTargetShape(
                        "the relational target frontier failed",
                    ),
                    "CppUsageGraphStrategy",
                );
            }
        };
        let dispatch = CppDispatch::new(analyzer, token);
        let source = dispatch.source();
        // #1970: the C and C++ readings of a header give one declaration site
        // two identities. A query against either must report every reference
        // found under both, so the site's other identity is scanned alongside
        // the requested overloads and joins the target group its hits are
        // attributed to. Site equivalence is keyed on (source file,
        // declaration byte range); nothing here matches on a name.
        //
        // Leniently: an equivalent whose shape yields no `TargetSpec` is
        // dropped rather than failing the whole query, because the caller
        // asked about the requested overloads, not about it.
        // The scan stops at the `max_usages` cap, so the files it reached
        // decide the sample and total. Walk them in path order, not hash order,
        // so the same inputs give the same answer.
        let mut files: Vec<ProjectFile> =
            self.scan_files(overloads, scan_scope).into_iter().collect();
        files.sort_unstable();

        let mut accumulators: Vec<_> = overloads
            .iter()
            .map(|_| UsageAccumulator::bounded(max_usages))
            .collect();

        'files: for file in files {
            if scan_scope.is_cancelled() || accumulators.iter().all(UsageAccumulator::limit_reached)
            {
                break;
            }
            let report_stats = std::env::var_os("BIFROST_CPP_VISIBILITY_STATS").is_some();
            let prepare_started = Instant::now();
            if report_stats {
                eprintln!(
                    "BIFROST_CPP_INVERSE_PREPARE_STATS status=started file={}",
                    file.rel_path().display(),
                );
            }
            let Some(prepared) = prepare_file(self.cpp, token, &file) else {
                continue;
            };
            if report_stats {
                eprintln!(
                    "BIFROST_CPP_INVERSE_PREPARE_STATS status=syntax_prepared file={} source_bytes={} has_error={} elapsed_ms={}",
                    file.rel_path().display(),
                    prepared.source().len(),
                    prepared.tree().root_node().has_error(),
                    prepare_started.elapsed().as_millis(),
                );
            }
            let sentinel_started = Instant::now();
            if report_stats {
                eprintln!(
                    "BIFROST_CPP_SENTINEL_RECOVERY_STATS status=started file={} source_bytes={} has_error={}",
                    file.rel_path().display(),
                    prepared.source().len(),
                    prepared.tree().root_node().has_error(),
                );
            }
            let recovered_sentinel_classes =
                cpp_sentinel_recovered_classes(prepared.tree().root_node(), prepared.source());
            if report_stats {
                eprintln!(
                    "BIFROST_CPP_SENTINEL_RECOVERY_STATS status=completed file={} source_bytes={} has_error={} recovered={} elapsed_ms={}",
                    file.rel_path().display(),
                    prepared.source().len(),
                    prepared.tree().root_node().has_error(),
                    recovered_sentinel_classes.len(),
                    sentinel_started.elapsed().as_millis(),
                );
            }
            let class_range_cell = BudgetedArcCell::new(
                self.cpp.retention_budget(),
                "cpp.class_ranges",
                ClassRangeIndex::estimated_retained_bytes,
            );
            let prebuilt_class_ranges = self
                .class_ranges
                .read(&memo_attribution(self.cpp), |cache| {
                    cache.get(&file).cloned()
                });
            let prepared_file = PreparedCppFile {
                prepared,
                recovered_sentinel_classes,
                prebuilt_class_ranges,
                class_ranges: WorkspaceAuthorityMemo::new(
                    WorkspaceFactFamily::CppClassRanges,
                    class_range_cell,
                ),
            };
            let effective_specs =
                match brokk_bifrost_analysis::analyzer::relational_frontier::resolve_relational_frontier(
                    analyzer,
                    cancellation,
                    |frontier| {
                        let dispatch = CppDispatch::with_frontier(analyzer, token, frontier);
                        let frontier_source = dispatch.source();
                        specs
                            .iter()
                            .map(|(index, spec)| {
                                (*index, spec.with_visible_callable_arities(
                                    &frontier_source,
                                    self.cpp,
                                    visibility,
                                    &file,
                                    prepared_file.prepared.as_ref(),
                                )
                                .into_owned())
                            })
                            .collect::<Vec<_>>()
                    },
                ) {
                    brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Complete(specs) => specs,
                    brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Cancelled => break,
                    brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Failed(_) => {
                        return GraphUsageOutcome::fallback_safe(
                            target.fq_name(),
                            GraphFailureReason::UnsupportedTargetShape(
                                "the relational file frontier failed",
                            ),
                            "CppUsageGraphStrategy",
                        );
                    }
                };
            let per_owner_scan = type_specs_require_per_owner_scan(&effective_specs);
            let per_owner_specs: Vec<(usize, &TargetSpec)> = effective_specs
                .iter()
                .filter(|(_, spec)| per_owner_scan || spec.kind != TargetKind::Type)
                .map(|(index, spec)| (*index, spec))
                .collect();
            for (index, spec) in per_owner_specs {
                if scan_scope.is_cancelled() {
                    break 'files;
                }
                let usages = &mut accumulators[index];
                if usages.limit_reached() {
                    continue;
                }
                let started = Instant::now();
                if report_stats {
                    eprintln!(
                        "BIFROST_CPP_INVERSE_FILE_STATS status=started file={} source_bytes={} target={}",
                        file.rel_path().display(),
                        prepared_file.prepared.source().len(),
                        spec.target.fq_name(),
                    );
                }
                #[cfg(any(test, feature = "test-support"))]
                self.cpp.record_target_spec_scan_for_test();
                let class_ranges = spec.type_scan_key().and_then(|_| {
                    // The authoritative batch already built this index. Use it
                    // for every type scan, including malformed class bodies
                    // that do not produce a sentinel recovery record.
                    if prepared_file.prebuilt_class_ranges.is_some() {
                        return None;
                    }
                    if prepared_file.recovered_sentinel_classes.is_empty() {
                        return None;
                    }
                    Some(prepared_file.class_ranges.read(
                        &memo_attribution(self.cpp),
                        |memo| {
                            brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell(
                                analyzer,
                                memo,
                                || ClassRangeIndex::build(analyzer, &file),
                            )
                        },
                        |_| AuthorityInputs::SourceOf(&[Language::Cpp]),
                    ))
                });
                scan_prepared_file(
                    &source,
                    visibility,
                    &file,
                    prepared_file.prepared.as_ref(),
                    &prepared_file.recovered_sentinel_classes,
                    spec.type_scan_key().and_then(|_| {
                        prepared_file
                            .prebuilt_class_ranges
                            .as_deref()
                            .or_else(|| class_ranges.as_deref().map(|ranges| &**ranges))
                    }),
                    spec,
                    &target_groups[index],
                    usages,
                );
                if report_stats {
                    eprintln!(
                        "BIFROST_CPP_INVERSE_FILE_STATS status=completed file={} source_bytes={} target={} raw_matches={} hits={} unproven={} elapsed_ms={}",
                        file.rel_path().display(),
                        prepared_file.prepared.source().len(),
                        spec.target.fq_name(),
                        usages.raw_match_count(),
                        usages.hits().len(),
                        usages.unproven_hits().len(),
                        started.elapsed().as_millis(),
                    );
                }
            }
            if per_owner_scan {
                continue;
            }
            let type_families = group_type_specs_by_family(&effective_specs);
            if type_families.is_empty() {
                continue;
            }
            // The authoritative batch already built this index. Use it for
            // every type scan, including malformed class bodies that do not
            // produce a sentinel recovery record.
            let family_class_ranges = if prepared_file.prebuilt_class_ranges.is_some()
                || prepared_file.recovered_sentinel_classes.is_empty()
            {
                None
            } else {
                Some(prepared_file.class_ranges.read(
                    &memo_attribution(self.cpp),
                    |memo| {
                        brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell(
                            analyzer,
                            memo,
                            || ClassRangeIndex::build(analyzer, &file),
                        )
                    },
                    |_| AuthorityInputs::SourceOf(&[Language::Cpp]),
                ))
            };
            let mut usages_by_index: HashMap<usize, &mut UsageAccumulator> =
                accumulators.iter_mut().enumerate().collect();
            for positions in type_families {
                if scan_scope.is_cancelled() {
                    break 'files;
                }
                let mut members = Vec::with_capacity(positions.len());
                for position in positions {
                    let (index, spec) = &effective_specs[position];
                    let some_usages = usages_by_index.get(index);
                    if some_usages.is_none_or(|usages| usages.limit_reached()) {
                        continue;
                    }
                    let target_group = &target_groups[*index];
                    let (applies, has_proven_visible_type_target) =
                        type_scan_gate(&source, visibility, &file, spec, target_group);
                    if !applies {
                        continue;
                    }
                    let target_declaration_ranges = target_group
                        .iter()
                        .filter(|target| {
                            target.source() == &file && same_logical_symbol(target, &spec.target)
                        })
                        .flat_map(|target| source.ranges(target))
                        .collect();
                    let type_reference_component_names = visibility
                        .visible_type_reference_component_names_for_target(
                            &source,
                            &file,
                            &spec.target,
                        );
                    members.push(TypeFamilyMemberData {
                        index: *index,
                        spec,
                        target_group,
                        has_proven_visible_type_target,
                        target_declaration_ranges,
                        type_reference_component_names,
                    });
                }
                if members.is_empty() {
                    continue;
                }
                let started = Instant::now();
                if report_stats {
                    eprintln!(
                        "BIFROST_CPP_INVERSE_FILE_STATS status=started file={} source_bytes={} target={} type_family_members={}",
                        file.rel_path().display(),
                        prepared_file.prepared.source().len(),
                        members[0].spec.target.fq_name(),
                        members.len(),
                    );
                }
                #[cfg(any(test, feature = "test-support"))]
                self.cpp.record_target_spec_scan_for_test();
                let mut owners: Vec<TypeFamilyOwner<'_>> = members
                    .iter()
                    .map(|member| TypeFamilyOwner {
                        spec: member.spec,
                        target_group: member.target_group,
                        has_proven_visible_type_target: member.has_proven_visible_type_target,
                        target_declaration_ranges: &member.target_declaration_ranges,
                        type_reference_component_names: &member.type_reference_component_names,
                        usages: usages_by_index
                            .remove(&member.index)
                            .expect("an active Type-family owner has an accumulator"),
                    })
                    .collect();
                scan_prepared_file_for_type_family(
                    &source,
                    visibility,
                    &file,
                    prepared_file.prepared.as_ref(),
                    &prepared_file.recovered_sentinel_classes,
                    prepared_file
                        .prebuilt_class_ranges
                        .as_deref()
                        .or_else(|| family_class_ranges.as_deref().map(|ranges| &**ranges)),
                    &mut owners,
                );
                if report_stats {
                    let raw_matches = owners
                        .iter()
                        .map(|owner| owner.usages.raw_match_count())
                        .sum::<usize>();
                    let hits = owners
                        .iter()
                        .map(|owner| owner.usages.hits().len())
                        .sum::<usize>();
                    let unproven = owners
                        .iter()
                        .map(|owner| owner.usages.unproven_hits().len())
                        .sum::<usize>();
                    eprintln!(
                        "BIFROST_CPP_INVERSE_FILE_STATS status=completed file={} source_bytes={} type_family_members={} raw_matches={} hits={} unproven={} elapsed_ms={}",
                        file.rel_path().display(),
                        prepared_file.prepared.source().len(),
                        owners.len(),
                        raw_matches,
                        hits,
                        unproven,
                        started.elapsed().as_millis(),
                    );
                }
            }
        }

        brokk_bifrost_core::analyzer::usages::outcome::assemble_overload_usages(
            overloads.iter().zip(accumulators).map(|(target, usages)| {
                (
                    target.clone(),
                    GraphUsageOutcome::Resolved(usages.finish(target, scan_scope.max_unproven())),
                )
            }),
            max_usages,
        )
    }

    fn scan_files(
        &self,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
    ) -> HashSet<ProjectFile> {
        let mut files: HashSet<ProjectFile> = scan_scope
            .candidate_files()
            .iter()
            .filter(|file| language_for_file(file) == Language::Cpp)
            .cloned()
            .collect();
        for overload in overloads {
            if scan_scope.allows(overload.source()) {
                files.insert(overload.source().clone());
            }
        }
        files
    }
}

/// Build the whole C++ `caller -> callee` edge set in a single inverted pass
/// over the resolver-owned file set. `nodes`/`keep_file` mirror the Go builder.
///
/// The fan-out stays on this side of the seam: `build_edge_output` and
/// `parse_and_collect` are the shared, language-agnostic driver, and only the
/// per-file C++ walk crossed.
pub(crate) fn build_cpp_edges<Output, F>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    files: &[ProjectFile],
    visibility: &VisibilityIndex<'_>,
    domain: EdgeNodeDomain<'_>,
    keep_file: F,
) -> Option<Output>
where
    Output: UsageEdgeBuildOutput<String>,
    F: Fn(&ProjectFile) -> bool + Sync,
{
    let language = tree_sitter_cpp::LANGUAGE.into();
    let dispatch = CppDispatch::new(analyzer, token);
    let cancellation = analyzer.active_query_cancellation();
    prewarm_project_using_index(visibility);
    build_edge_output(files, cancellation.as_ref(), keep_file, |file| {
        parse_and_collect_with_domain(
            analyzer,
            file,
            domain,
            ParseSpec::whole(&language),
            |input| {
                brokk_bifrost_cpp::graph::inverted::scan_file(
                    &dispatch.source(),
                    visibility,
                    file,
                    input,
                    cancellation.as_ref(),
                )
            },
        )
    })
    .ok()
}

pub(crate) struct CppEdgeResolver<'a> {
    cpp: &'a CppAnalyzer,
    files: Vec<ProjectFile>,
}

/// The whole-workspace `caller -> callee` scan behind this language's
/// [`LanguageEdgePass`](brokk_bifrost_analysis::analyzer::languages::LanguageEdgePass): borrow the concrete
/// analyzer once, then walk every file once and finalize into either site-bearing edges or
/// reference-kind weights.
impl<'a> CppEdgeResolver<'a> {
    pub(crate) fn try_new(analyzer: &'a dyn IAnalyzer) -> Option<Self> {
        let cpp = resolve_analyzer::<CppAnalyzer>(analyzer)?;
        let files = analyzed_files_for_language(analyzer, Language::Cpp);
        Some(Self { cpp, files })
    }

    fn with_edges_for_domain<Output, F, R>(
        &self,
        analyzer: &dyn IAnalyzer,
        domain: EdgeNodeDomain<'_>,
        keep_file: F,
        finish: impl FnOnce(Output, &CppDispatch<'_>, &VisibilityIndex<'_>) -> R,
    ) -> Option<R>
    where
        Output: UsageEdgeBuildOutput<String>,
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        let roots = self
            .files
            .iter()
            .filter(|file| keep_file(file))
            .cloned()
            .collect();
        let dispatch = CppDispatch::new(analyzer, token);
        let visibility = VisibilityIndex::build(
            self.cpp.read_capability(),
            self.cpp,
            token,
            &dispatch.source(),
            &roots,
        );
        let output = build_cpp_edges(analyzer, token, &self.files, &visibility, domain, keep_file)?;
        Some(finish(output, &dispatch, &visibility))
    }

    fn build_edges_for_domain<Output, F>(
        &self,
        analyzer: &dyn IAnalyzer,
        domain: EdgeNodeDomain<'_>,
        keep_file: F,
    ) -> Option<Output>
    where
        Output: UsageEdgeBuildOutput<String>,
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        self.with_edges_for_domain(analyzer, domain, keep_file, |output, _, _| output)
    }

    pub(crate) fn build_edges<F>(
        &self,
        analyzer: &dyn IAnalyzer,
        nodes: &HashSet<String>,
        keep_file: F,
    ) -> Option<UsageEdges>
    where
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        self.build_edges_for_domain(analyzer, EdgeNodeDomain::Closed(nodes), keep_file)
    }

    pub(crate) fn build_rooted_edges<F, R>(
        &self,
        analyzer: &dyn IAnalyzer,
        callers: &HashSet<String>,
        keep_file: F,
        finish: impl FnOnce(RootedUsageEdges, &CppDispatch<'_>, &VisibilityIndex<'_>) -> R,
    ) -> Option<R>
    where
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        self.with_edges_for_domain(analyzer, EdgeNodeDomain::Rooted(callers), keep_file, finish)
    }

    pub(crate) fn build_edge_weights<F>(
        &self,
        analyzer: &dyn IAnalyzer,
        nodes: &HashSet<String>,
        keep_file: F,
    ) -> Option<UsageEdgeWeights>
    where
        F: Fn(&ProjectFile) -> bool + Sync,
    {
        self.build_edges_for_domain(analyzer, EdgeNodeDomain::Graph(nodes), keep_file)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use crate::analyzer::usages::cpp_graph::shared::retain_scan_spec;

    use crate::analyzer::usages::cpp_graph::shared::scan_file_major;

    use brokk_bifrost_core::analyzer::model::CallableArity;

    use brokk_bifrost_core::analyzer::model::CodeUnit;

    use brokk_bifrost_core::analyzer::model::CodeUnitType;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_core::hash::HashSet;
    use brokk_bifrost_cpp::graph::resolver::{TargetKind, TargetSpec};

    #[test]
    fn identical_method_redeclarations_remain_physically_distinct_scan_specs() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let method_spec = |path: &str| {
            let source = ProjectFile::new(root.clone(), path);
            let owner = CodeUnit::new(source.clone(), CodeUnitType::Class, "demo", "Owner");
            let method = CodeUnit::with_signature(
                source,
                CodeUnitType::Function,
                "demo",
                "Owner.call",
                Some("void call(int)".to_string()),
                false,
            );
            TargetSpec::new(
                method,
                TargetKind::Method,
                Some(owner),
                "call".to_string(),
                Some(CallableArity::exact(1)),
                Some(vec!["int".to_string()]),
            )
        };
        let specs = [method_spec("first.h"), method_spec("second.h")];
        let mut seen = HashSet::default();

        assert_eq!(
            specs
                .iter()
                .filter(|spec| retain_scan_spec(&mut seen, spec))
                .count(),
            2,
            "non-Type specs retain source-sensitive declaration and owner behavior"
        );
    }

    #[test]
    fn file_major_scan_prepares_once_and_visits_every_spec_in_order() {
        let files = ["first.cpp", "unreadable.cpp", "second.cpp"];
        let specs = ["arity-0", "arity-1", "arity-2"];
        let mut prepared = Vec::new();
        let mut scanned = Vec::new();

        scan_file_major(
            files,
            &specs,
            || false,
            |file| {
                prepared.push(*file);
                (*file != "unreadable.cpp").then_some(file.len())
            },
            |file, preparation, spec| {
                scanned.push((*file, *preparation, *spec));
                false
            },
        );

        assert_eq!(prepared, files);
        assert_eq!(
            scanned,
            vec![
                ("first.cpp", "first.cpp".len(), "arity-0"),
                ("first.cpp", "first.cpp".len(), "arity-1"),
                ("first.cpp", "first.cpp".len(), "arity-2"),
                ("second.cpp", "second.cpp".len(), "arity-0"),
                ("second.cpp", "second.cpp".len(), "arity-1"),
                ("second.cpp", "second.cpp".len(), "arity-2"),
            ]
        );
    }

    #[test]
    fn file_major_scan_stops_before_preparing_a_later_file_after_cap() {
        let mut prepared = Vec::new();
        let mut scanned = Vec::new();

        scan_file_major(
            ["first.cpp", "must-not-prepare.cpp"],
            &["first-spec", "capping-spec", "must-not-scan"],
            || false,
            |file| {
                prepared.push(*file);
                Some(())
            },
            |file, (), spec| {
                scanned.push((*file, *spec));
                *spec == "capping-spec"
            },
        );

        assert_eq!(prepared, vec!["first.cpp"]);
        assert_eq!(
            scanned,
            vec![("first.cpp", "first-spec"), ("first.cpp", "capping-spec")]
        );
    }

    #[test]
    fn file_major_scan_checks_cancellation_before_each_spec_and_later_file() {
        let cancelled = Cell::new(false);
        let mut prepared = Vec::new();
        let mut scanned = Vec::new();

        scan_file_major(
            ["first.cpp", "must-not-prepare.cpp"],
            &["first-spec", "must-not-scan"],
            || cancelled.get(),
            |file| {
                prepared.push(*file);
                Some(())
            },
            |file, (), spec| {
                scanned.push((*file, *spec));
                cancelled.set(true);
                false
            },
        );

        assert_eq!(prepared, vec!["first.cpp"]);
        assert_eq!(scanned, vec![("first.cpp", "first-spec")]);
    }

    #[test]
    fn file_major_scan_rechecks_cancellation_after_preparing() {
        let cancelled = Cell::new(false);
        let mut prepared = 0;
        let mut scanned = 0;

        scan_file_major(
            ["prepared.cpp"],
            &["must-not-scan"],
            || cancelled.get(),
            |_| {
                prepared += 1;
                cancelled.set(true);
                Some(())
            },
            |_, (), _| {
                scanned += 1;
                false
            },
        );

        assert_eq!(prepared, 1);
        assert_eq!(scanned, 0);
    }
}
