//! The analysis-side half of the JS/TS export-usage reference graph.
//!
//! The scan itself -- the per-file forward walk, the resolution index, the
//! receiver-facts index and the per-file inverted walks -- moved to
//! [`brokk_bifrost_js_ts::graph`]. What stays here is everything that needs an
//! analyzer handle:
//!
//! - the analyzer downcasts behind [`cached_jsts_index`] and the `JsTsHosts`
//!   view the whole-workspace builders are handed;
//! - the inverted pass's fan-out -- `build_edge_output`, `build_edge_weights`,
//!   `parse_and_collect` and `collect_file_edges`, which are analysis-owned --
//!   driving the crate's per-file scans;
//! - the SPI surface: `UsageQueryResolver`, `GraphUsageAnalyzer` and
//!   `UsageAnalyzer` on [`JsTsExportUsageGraphStrategy`].
//!
//! Both dialects run through one strategy and one `EdgePassId`: the builders
//! below walk TypeScript and JavaScript in one pass and merge, which is why they
//! take the host view rather than a single host.

#[doc = " The receiver-facts factory the registry hands the receiver query, and the"]
#[doc = " resolution/receiver indices, re-exported at the paths their framework callers"]
#[doc = " already use."]
pub(crate) use crate::analyzer::js_ts::receiver_facts::JsTsReceiverFacts;

use brokk_bifrost_core::analyzer::usages::parsed_tree::ParseSpec;

use brokk_bifrost_core::analyzer::usages::parsed_tree::ParsedTreeFile;
use brokk_bifrost_js_ts::graph::js_ts_target_candidate_files;
pub(crate) use brokk_bifrost_js_ts::graph::resolver::JsTsUsageIndex;

use crate::analyzer::js_ts::providers::jsts_usage_index_for_parallel_scan;

use crate::analyzer::js_ts::providers::resolve_js_ts_source;

use brokk_bifrost_analysis::analyzer::usages::common::analyzed_files_for_language;

use brokk_bifrost_core::analyzer::usages::inverted_edges::CallSite;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::EdgeNodeDomain;

use brokk_bifrost_core::analyzer::usages::inverted_edges::JsTsScopedNodeStatus;

use brokk_bifrost_core::analyzer::usages::inverted_edges::JsTsScopedUsageEdges;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdgeWeights;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageNodeKey;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::build_edge_output;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::build_edge_weights;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::build_file_declarations;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::collect_file_edges;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::collect_file_edges_with_domain;

use brokk_bifrost_core::analyzer::usages::outcome::CandidateUsageHits;

use brokk_bifrost_core::analyzer::usages::outcome::GraphFailureReason;

use brokk_bifrost_core::analyzer::usages::outcome::GraphUsageOutcome;

use brokk_bifrost_core::analyzer::usages::outcome::union_candidate_usages_with_limit;

use brokk_bifrost_core::analyzer::usages::parsed_tree::parse_tree_sitter_source;

use brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer;

use brokk_bifrost_analysis::analyzer::usages::traits::PreparedUsageQuery;

use brokk_bifrost_analysis::analyzer::usages::traits::UsageQueryResolver;

use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryToken;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::usages::model::UsageAnalysisDiagnostic;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_js_ts::graph::resolver::{
    IndexInventory, combine_jsts_usage_indices, target_language,
};
use brokk_bifrost_js_ts::graph::{JsTsHosts, inverted, scan_js_ts_target_usages};
use brokk_bifrost_js_ts::parse::{js_ts_tree_sitter_language_for_file, tree_sitter_language_for};
use brokk_bifrost_js_ts::providers::JsTsSource;
use std::collections::BTreeMap;
use std::sync::Arc;

/// The two dialects, in the order every whole-workspace pass walks them.
const JS_TS_LANGUAGES: [Language; 2] = [Language::TypeScript, Language::JavaScript];

/// The strategy name every JS/TS usage diagnostic reports.
const JS_TS_STRATEGY: &str = "JsTsExportUsageGraphStrategy";

/// Resolve both dialects' analyzers once for a whole-workspace pass.
///
/// The crate cannot name `JavascriptAnalyzer` or `TypescriptAnalyzer`, so the
/// downcasts happen here and the resulting view crosses -- the `JvmSourceRealm`
/// shape.
fn js_ts_hosts(analyzer: &dyn IAnalyzer) -> JsTsHosts<'_> {
    JsTsHosts::new(
        JS_TS_LANGUAGES
            .into_iter()
            .filter_map(|language| {
                resolve_js_ts_source(analyzer, language)
                    .map(|host| (language, host as &dyn JsTsSource))
            })
            .collect(),
    )
}

fn rooted_jsts_usage_index(
    analyzer: &dyn IAnalyzer,
    hosts: &JsTsHosts<'_>,
) -> Option<JsTsUsageIndex> {
    let indices = JS_TS_LANGUAGES
        .into_iter()
        .filter_map(|language| {
            resolve_js_ts_source(analyzer, language).and_then(jsts_usage_index_for_parallel_scan)
        })
        .collect::<Vec<_>>();
    let aliases = hosts.alias_resolver()?;
    Some(combine_jsts_usage_indices(
        aliases,
        indices.iter().map(|index| &***index),
    ))
}

fn combined_jsts_usage_index(
    analyzer: &dyn IAnalyzer,
    hosts: &JsTsHosts<'_>,
) -> Option<JsTsUsageIndex> {
    let mut cached_indices = Vec::new();
    for language in JS_TS_LANGUAGES {
        let Some(host) = resolve_js_ts_source(analyzer, language) else {
            continue;
        };
        let Some(index) =
            jsts_usage_index_for_parallel_scan(host).filter(|index| index.inventory.is_complete())
        else {
            host.record_read_gap(
                brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "JS/TS usage index unavailable".into(),
                ),
            );
            return None;
        };
        cached_indices.push(index);
    }
    let aliases = hosts.alias_resolver()?;
    Some(combine_jsts_usage_indices(
        aliases,
        cached_indices.iter().map(|index| &***index),
    ))
}

/// Build rooted JS/TS usage sites without discarding module identity. The
/// cross-dialect declaration/import preparation is shared with the ranking
/// pass; only the common finalizer differs (locations here, kind counts there).
pub(crate) fn build_rooted_jsts_scoped_usage_edges<F>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    callers: &HashSet<UsageNodeKey>,
    keep_file: F,
) -> Option<UsageEdges<UsageNodeKey>>
where
    F: Fn(&ProjectFile) -> bool + Sync + Copy,
{
    let hosts = js_ts_hosts(analyzer);
    let combined_index = rooted_jsts_usage_index(analyzer, &hosts)?;
    let prep = inverted::prepare_scoped_scan(analyzer, &combined_index, callers);
    let mut edges: BTreeMap<(UsageNodeKey, UsageNodeKey), Vec<CallSite>> = BTreeMap::new();
    let mut truncated: BTreeMap<UsageNodeKey, usize> = BTreeMap::new();
    let mut unproven_inbound: BTreeMap<UsageNodeKey, usize> = BTreeMap::new();
    let mut unproven_sites: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut unresolved_relative_imports: BTreeMap<
        String,
        Vec<brokk_bifrost_core::analyzer::usages::inverted_edges::RelativeImportGap>,
    > = BTreeMap::new();
    let mut unproven_sites_complete = true;
    let mut any = false;

    for language in JS_TS_LANGUAGES {
        let files = analyzed_files_for_language(analyzer, language);
        if files.is_empty() {
            continue;
        }
        any = true;
        let Some(host) = hosts.get(language) else {
            continue;
        };
        let result: UsageEdges<UsageNodeKey> = build_edge_output(&files, keep_file, |file| {
            prepare_and_scan_jsts_scoped_file(
                analyzer,
                file,
                language,
                &prep,
                |parsed, file_prep| {
                    let declarations = build_file_declarations(analyzer, file);
                    collect_file_edges_with_domain(
                        file,
                        EdgeNodeDomain::Rooted(callers),
                        parsed,
                        declarations,
                        |input| {
                            inverted::scan_scoped_file(
                                host,
                                token,
                                &combined_index,
                                &prep,
                                file_prep,
                                language,
                                file,
                                input,
                            )
                        },
                    )
                },
            )
        });
        unproven_sites_complete &= result.unproven_sites_complete;
        for (path, targets) in result.unresolved_relative_imports {
            unresolved_relative_imports
                .entry(path)
                .or_default()
                .extend(targets);
        }
        for (key, sites) in result.unproven_sites {
            unproven_sites.entry(key).or_default().extend(sites);
        }
        for (key, sites) in result.edges {
            edges.entry(key).or_default().extend(sites);
        }
        for (callee, total) in result.truncated {
            *truncated.entry(callee).or_insert(0) += total;
        }
        for (callee, total) in result.unproven_inbound {
            *unproven_inbound.entry(callee).or_insert(0) += total;
        }
    }
    for sites in edges.values_mut() {
        sites.sort();
        sites.dedup();
    }
    any.then_some(UsageEdges {
        edges,
        truncated,
        unproven_inbound,
        unproven_sites,
        unproven_sites_complete,
        unresolved_relative_imports,
        // The edges resolve over what the index was given. Name the inventory it
        // was built under, so the graph reports what it cannot rule out.
        incomplete_inventory: match &combined_index.inventory {
            brokk_bifrost_js_ts::graph::resolver::IndexInventory::Complete => None,
            brokk_bifrost_js_ts::graph::resolver::IndexInventory::Incomplete(reasons) => {
                Some(reasons.clone())
            }
        },
        retention_charge: Default::default(),
    })
}

fn prepare_and_scan_jsts_scoped_file<T>(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    language: Language,
    prep: &inverted::ScopedScanPrep,
    scan: impl FnOnce(&ParsedTreeFile, brokk_bifrost_js_ts::graph::inverted::ScopedFilePrep) -> T,
) -> Option<T> {
    let parser_language = js_ts_tree_sitter_language_for_file(file, language)?;
    let parsed = parse_tree_sitter_source(
        analyzer.indexed_source(file)?,
        ParseSpec::whole(&parser_language),
    )?;
    let file_prep = inverted::prepare_scoped_file(
        prep,
        analyzer,
        file,
        language,
        parsed.tree.root_node(),
        parsed.source.as_str(),
    );
    Some(scan(&parsed, file_prep))
}

/// Borrow the analyzer-cached [`JsTsUsageIndex`] for `language` off the concrete TS/JS
/// analyzer behind `analyzer`, building it on first use. `None` when the analyzer does
/// not expose the matching JS/TS analyzer, when a cancellation token fires mid-build,
/// or when the index was built over an incomplete source inventory: its callers make
/// absence claims (see `JsTsSource::complete_usage_index`).
///
/// The downcasting half of the pair: framework callers that hold only a
/// `&dyn IAnalyzer` (the definition trace, the dead-code pass, the edge builders)
/// come through here. Everything already holding a `JsTsSource` calls
/// `JsTsSource::usage_index` directly.
pub(crate) fn cached_jsts_index(
    analyzer: &dyn IAnalyzer,
    language: Language,
    cancellation: Option<&CancellationToken>,
) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>> {
    resolve_js_ts_source(analyzer, language)?.complete_usage_index(cancellation)
}

/// The incomplete-inventory causes in plain terms: each omitted path and why.
/// A project that lists only a subset of its workspace states the single row
/// `"" Unknown`.
fn describe_incomplete_inventory(
    reasons: &[brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason],
) -> String {
    if reasons.is_empty() {
        return "no cause was recorded".to_string();
    }
    reasons
        .iter()
        .map(|reason| {
            use brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason;
            match reason {
                QueryIncompleteReason::WorkspaceFileOmission(omission) => format!(
                    "{:?} {:?}",
                    brokk_bifrost_core::path_utils::workspace_relative_slash_path(&omission.path),
                    omission.reason
                ),
                QueryIncompleteReason::SourceAdmissionRefusal { path } => format!(
                    "{:?} SourceAdmissionRefusal",
                    brokk_bifrost_core::path_utils::workspace_relative_slash_path(path)
                ),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// JS/TS resolves usages off the project file set rather than a single concrete
/// analyzer — it spans the TypeScript and JavaScript analyzers — so these resolvers
/// hold no borrowed analyzer in this form.
pub(crate) struct JsTsQueryResolver;

struct PreparedJsTsUsageQuery {
    candidate_files: HashSet<ProjectFile>,
}

impl PreparedUsageQuery for PreparedJsTsUsageQuery {
    fn candidate_files(&self) -> &HashSet<ProjectFile> {
        &self.candidate_files
    }

    fn find_graph_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        JsTsQueryResolver.find_usages(analyzer, overloads, scan_scope, max_usages)
    }
}

fn plan_js_ts_usage_candidates(
    analyzer: &dyn IAnalyzer,
    overloads: &[CodeUnit],
    supplied_candidates: &HashSet<ProjectFile>,
    cancellation: &CancellationToken,
) -> Option<PreparedJsTsUsageQuery> {
    let mut candidate_files = supplied_candidates.clone();
    for target in overloads {
        if cancellation.is_cancelled() {
            return None;
        }
        let language = target_language(target);
        let host = resolve_js_ts_source(analyzer, language)?;
        let index = host.complete_usage_index(Some(cancellation))?;
        candidate_files.extend(js_ts_target_candidate_files(
            host, analyzer, &index, target, language,
        ));
    }
    Some(PreparedJsTsUsageQuery { candidate_files })
}

impl<'a> UsageQueryResolver<'a> for JsTsQueryResolver {
    fn try_new(_analyzer: &'a dyn IAnalyzer) -> Option<Self> {
        Some(Self)
    }

    #[allow(clippy::result_large_err)]
    fn find_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        let cancellation = scan_scope.cancellation();
        // The trait method's signature is fixed, so this query boundary opens
        // the scope every JS/TS usage-graph read below is proved against.
        let scope = AnalyzerQueryScope::new(analyzer);
        // One host and resolution index per dialect, resolved the first time a
        // candidate needs it: a target group can hold a TypeScript and a
        // JavaScript declaration of the same name, and each is scanned against
        // its own dialect's index. The index itself is analyzer-cached, so the
        // repeat lookups a multi-candidate group makes are map hits.
        let mut hosts: Vec<(
            Language,
            &dyn JsTsSource,
            Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>,
        )> = Vec::new();
        let mut global_coverage_gap = false;
        let outcome = union_candidate_usages_with_limit(
            overloads,
            max_usages,
            scan_scope.max_unproven(),
            |target| {
                let language = target_language(target);
                if language == Language::None {
                    return Err(GraphFailureReason::UnsupportedTargetLanguage(
                        "target is not JS/TS",
                    )
                    .diagnostic(target.fq_name(), JS_TS_STRATEGY));
                }
                if !hosts.iter().any(|(dialect, _, _)| *dialect == language) {
                    let Some(host) = resolve_js_ts_source(analyzer, language) else {
                        return Err(GraphFailureReason::MissingAnalyzerCapability(
                            "analyzer does not expose a JS/TS analyzer",
                        )
                        .diagnostic(target.fq_name(), JS_TS_STRATEGY));
                    };
                    // The usage graph is where #2744's defect lives: a graph over an
                    // incomplete inventory proves no absence, so graph construction
                    // refuses it. The index itself builds and resolves positively.
                    let Some(index) = host.usage_index(cancellation) else {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            // The scan stopped mid-flight; the group keeps whatever
                            // the candidates scanned before the token tripped.
                            return Ok(CandidateUsageHits::default());
                        }
                        return Err(GraphFailureReason::UnavailableCanonicalFacts(
                            "JS/TS usage index requires complete canonical source publications",
                        )
                        .diagnostic(target.fq_name(), JS_TS_STRATEGY));
                    };
                    if let IndexInventory::Incomplete(reasons) = &index.inventory {
                        return Err(UsageAnalysisDiagnostic::source_inventory_incomplete(
                            target.fq_name(),
                            JS_TS_STRATEGY,
                            &describe_incomplete_inventory(reasons),
                        ));
                    }
                    hosts.push((language, host, index));
                }
                let (_, host, index) = hosts
                    .iter()
                    .find(|(dialect, _, _)| *dialect == language)
                    .expect("host for this dialect was just resolved");
                let (contribution, target_global_gap) = scan_js_ts_target_usages(
                    *host,
                    scope.token(),
                    analyzer,
                    index.as_ref(),
                    target,
                    scan_scope,
                    language,
                );
                global_coverage_gap |= target_global_gap;
                // A scan file whose selected source could not be acquired is a
                // post-admission failure: it stays an `Ok` contribution so the
                // union reports it as incomplete coverage even with no hits,
                // and the enclosing request learns which file was unavailable.
                for failure in &contribution.source_failures {
                    analyzer.record_query_incomplete(
                        brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::StructureUnavailable(
                            failure.file.clone(),
                        ),
                    );
                }
                Ok(contribution)
            },
        );
        if global_coverage_gap {
            let target = &overloads[0];
            outcome.with_incomplete_diagnostic(
                target,
                UsageAnalysisDiagnostic {
                    fq_name: target.fq_name().to_string(),
                    strategy: JS_TS_STRATEGY.to_string(),
                    reason_kind: "global_usage_coverage_incomplete".into(),
                    reason: "JS/TS global declaration usages may be missing".into(),
                    callsite_cap: None,
                    execution_cause: Some(
                        brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Provider,
                    ),
                },
            )
        } else {
            outcome
        }
    }
}

/// Build the whole JS/TS `caller -> callee` edge set using file-scoped node
/// identity, so same-name exports in different files do not cross-match.
pub(crate) fn build_jsts_scoped_usage_edges<F>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    nodes: &HashSet<UsageNodeKey>,
    keep_file: F,
) -> Option<JsTsScopedUsageEdges>
where
    F: Fn(&ProjectFile) -> bool + Sync + Copy,
{
    let hosts = js_ts_hosts(analyzer);
    let mut edges = BTreeMap::new();
    let mut truncated: BTreeMap<UsageNodeKey, usize> = BTreeMap::new();
    let mut unproven_inbound: BTreeMap<UsageNodeKey, usize> = BTreeMap::new();
    let mut node_status: BTreeMap<UsageNodeKey, JsTsScopedNodeStatus> = BTreeMap::new();
    let mut any = false;

    // No JS/TS analyzer means no analyzed files for either dialect either, so
    // `any` would stay false and this would return `None` regardless.
    let combined_index = combined_jsts_usage_index(analyzer, &hosts)?;

    for language in JS_TS_LANGUAGES {
        if analyzed_files_for_language(analyzer, language).is_empty() {
            continue;
        }
        any = true;
        if nodes.is_empty() {
            continue;
        }
        let result = build_jsts_scoped_edges(
            analyzer,
            token,
            &hosts,
            &combined_index,
            language,
            nodes,
            keep_file,
        );
        for (key, weight) in result.edges.edges {
            *edges.entry(key).or_default() += weight;
        }
        for (callee, total) in result.edges.truncated {
            *truncated.entry(callee).or_insert(0) += total;
        }
        for (callee, total) in result.edges.unproven_inbound {
            *unproven_inbound.entry(callee).or_insert(0) += total;
        }
        node_status.extend(result.node_status);
    }

    any.then_some(JsTsScopedUsageEdges {
        edges: UsageEdgeWeights {
            edges,
            truncated,
            unproven_inbound,
        },
        node_status,
    })
}

/// The scoped inverted pass for one dialect, with the fan-out on this side.
fn build_jsts_scoped_edges<F>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    hosts: &JsTsHosts<'_>,
    index: &JsTsUsageIndex,
    language: Language,
    nodes: &HashSet<UsageNodeKey>,
    keep_file: F,
) -> JsTsScopedUsageEdges
where
    F: Fn(&ProjectFile) -> bool + Sync,
{
    let empty = || JsTsScopedUsageEdges {
        edges: UsageEdgeWeights::default(),
        node_status: BTreeMap::new(),
    };
    if tree_sitter_language_for(language).is_none() {
        return empty();
    }
    // Resolved once for the whole scan; see `build_jsts_edges` above.
    let Some(host) = hosts.get(language) else {
        return empty();
    };
    let files = analyzed_files_for_language(analyzer, language);
    // The declaration map spans both dialects: a scoped edge set merges TypeScript
    // and JavaScript, and a JS file can import a name a TS file declares.
    let prep = inverted::prepare_scoped_scan(analyzer, index, nodes);
    let edges = build_edge_weights(&files, keep_file, |file| {
        prepare_and_scan_jsts_scoped_file(analyzer, file, language, &prep, |parsed, file_prep| {
            collect_file_edges(analyzer, file, nodes, parsed, |input| {
                inverted::scan_scoped_file(
                    host, token, index, &prep, file_prep, language, file, input,
                )
            })
        })
    });
    JsTsScopedUsageEdges {
        edges,
        node_status: prep.node_status,
    }
}

/// JS/TS export-graph usage analyzer. Resolves usages of a JavaScript or TypeScript
/// `CodeUnit` by walking the export/import graph rather than scanning text.
///
/// Stateless: rebuilds its project graph per query.
#[derive(Default)]
pub struct JsTsExportUsageGraphStrategy;

impl JsTsExportUsageGraphStrategy {
    pub const fn new() -> Self {
        Self
    }

    /// Returns true when the target is a JavaScript or TypeScript code unit and lives in
    /// a file the graph can analyze.
    pub fn can_handle(target: &CodeUnit) -> bool {
        target_language(target) != Language::None
    }
}

impl GraphUsageAnalyzer for JsTsExportUsageGraphStrategy {
    fn prepare_usage_query(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        candidate_files: &HashSet<ProjectFile>,
        cancellation: &CancellationToken,
    ) -> Option<Box<dyn PreparedUsageQuery>> {
        plan_js_ts_usage_candidates(analyzer, overloads, candidate_files, cancellation)
            .map(|prepared| Box::new(prepared) as Box<dyn PreparedUsageQuery>)
    }

    fn find_graph_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        JsTsQueryResolver.find_usages(analyzer, overloads, scan_scope, max_usages)
    }
}
