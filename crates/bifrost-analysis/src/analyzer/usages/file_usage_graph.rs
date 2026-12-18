//! Coarse file-level usage graph for interactive relevance ranking.

use super::inverted_edges::UsageReferenceCounts;
use super::workspace_graph::{
    UsageEcosystem, WorkspaceUsageEdge, WorkspaceUsageRankingGraph, WorkspaceUsageRankingNode,
};
use crate::analyzer::{IAnalyzer, ProjectFile};
use crate::cancellation::CancellationToken;
use crate::hash::HashMap;
use crate::profiling;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use rayon::prelude::*;
use std::collections::BTreeSet;

#[doc(hidden)]
pub enum WorkspaceFileUsageGraphBuildOutcome {
    Complete(WorkspaceUsageRankingGraph),
    Incomplete(
        WorkspaceUsageRankingGraph,
        HashMap<brokk_bifrost_core::analyzer::capabilities::WorkspaceImportGapCause, usize>,
    ),
    Cancelled,
}

/// Build one coarse edge for each structured direct file dependency.
///
/// This graph deliberately stops at file identity. It does not run exact symbol
/// authorization, receiver inference, or macro token-tree recovery. Those
/// relations remain available through `usage_graph_exact` ranking and the
/// public `usage_graph` tool. Besides ordinary imports, providers may contribute
/// dependencies such as Rust's structured external-module declarations.
#[doc(hidden)]
pub fn build_workspace_file_usage_graph_with_cancellation(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    selected_ecosystems: &BTreeSet<UsageEcosystem>,
    cancellation: &CancellationToken,
) -> WorkspaceFileUsageGraphBuildOutcome {
    let (files, inventory_complete) = {
        let _scope = profiling::scope("file_usage_graph.files");
        let inventory = crate::analyzer::i_analyzer::SourceInventoryPreflight::acquire(analyzer);
        let mut files = inventory
            .rows
            .into_iter()
            .filter(|file| {
                selected_ecosystems.contains(&UsageEcosystem::of(
                    crate::analyzer::common::declaration_language_for_file(file),
                ))
            })
            .collect::<Vec<_>>();
        files.sort();
        files.dedup();
        (files, inventory.completion)
    };
    if cancellation.is_cancelled() {
        return WorkspaceFileUsageGraphBuildOutcome::Cancelled;
    }

    let Some(provider) = analyzer.import_analysis_provider() else {
        let contains_tests = files
            .iter()
            .map(|file| (file.clone(), analyzer.contains_tests(file)))
            .collect();
        let indices = files
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, file)| (file, index))
            .collect();
        let adjacency = vec![Vec::new(); files.len()];
        let graph = file_graph(files, indices, adjacency, contains_tests);
        return if inventory_complete.is_complete() {
            WorkspaceFileUsageGraphBuildOutcome::Complete(graph)
        } else {
            WorkspaceFileUsageGraphBuildOutcome::Incomplete(graph, HashMap::default())
        };
    };
    let dependency_facts = {
        let _scope = profiling::scope("file_usage_graph.import_facts");
        provider.file_dependency_facts_for_files(&files)
    };
    let import_infos = dependency_facts.as_ref().map(|facts_by_file| {
        facts_by_file
            .iter()
            .map(|(file, facts)| (file.clone(), facts.imports.clone()))
            .collect()
    });
    let import_facts_complete = dependency_facts
        .as_ref()
        .is_none_or(|facts| files.iter().all(|file| facts.contains_key(file)));
    let contains_tests = files
        .iter()
        .filter_map(|file| {
            let contains_tests = match dependency_facts.as_ref() {
                Some(facts) => facts.get(file)?.contains_tests,
                None => None,
            }
            .unwrap_or_else(|| analyzer.contains_tests(file));
            Some((file.clone(), contains_tests))
        })
        .collect();
    if cancellation.is_cancelled() {
        return WorkspaceFileUsageGraphBuildOutcome::Cancelled;
    }

    // Optional prefetch implementations may hydrate their whole input set.
    // A partial authoritative batch must not invite catch-up for missing files.
    let graph_outcome =
        brokk_bifrost_core::analyzer::carried_context::with_file_usage_graph_prefetch_scope(|| {
            if inventory_complete.is_complete() && import_facts_complete {
                let _scope = profiling::scope("file_usage_graph.prefetch_targets");
                provider.prefetch_file_dependency_targets(
                    &files,
                    import_infos.as_ref(),
                    cancellation,
                );
            }
            if cancellation.is_cancelled() {
                return None;
            }

            let additional_dependencies = {
                let _scope = profiling::scope("file_usage_graph.additional_dependencies");
                provider.additional_direct_file_dependencies(&files, cancellation)
            };
            let additional_dependencies = match additional_dependencies {
                Some(dependencies) => dependencies,
                None if cancellation.is_cancelled() => {
                    return None;
                }
                None => crate::analyzer::AdditionalFileDependencies::incomplete(HashMap::default()),
            };
            let additional_dependencies_complete = additional_dependencies.complete;
            if cancellation.is_cancelled() {
                return None;
            }

            let indices: HashMap<_, _> = files
                .iter()
                .cloned()
                .enumerate()
                .map(|(index, file)| (file, index))
                .collect();
            // Capture after opening the probe so Rayon workers share its read
            // completion and ledger through their carried context.
            let probe = crate::analyzer::common::QueryCacheFill::new(analyzer);
            let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
            let adjacency = {
                let _scope = profiling::scope("file_usage_graph.resolve_relations");
                files
                    .par_iter()
                    .enumerate()
                    .map(|(from, file)| {
                        context.run(|| {
                            if cancellation.is_cancelled() {
                                return None;
                            }
                            let mut imported = import_infos.as_ref().map_or_else(
                                || {
                                    let imports = provider.import_info_of(token, file);
                                    provider.workspace_imported_files_from_infos(file, &imports)
                                },
                                |infos_by_file| {
                                    infos_by_file
                                        .get(file)
                                        .map(|imports| {
                                            provider
                                                .workspace_imported_files_from_infos(file, imports)
                                        })
                                        .unwrap_or_default()
                                },
                            );
                            if let Some(additional) = additional_dependencies.dependencies.get(file)
                            {
                                imported.files.extend(additional.iter().cloned());
                            }
                            let mut targets = imported
                                .files
                                .into_iter()
                                .filter_map(|target| indices.get(&target).copied())
                                .filter(|target| *target != from)
                                .collect::<Vec<_>>();
                            targets.sort_unstable();
                            targets.dedup();
                            Some((targets, imported.gaps))
                        })
                    })
                    .collect::<Option<Vec<_>>>()
            };
            adjacency.map(|rows| {
                let (adjacency, gaps): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
                (
                    indices,
                    adjacency,
                    additional_dependencies_complete,
                    gaps.into_iter().flatten().collect::<Vec<_>>(),
                    probe.is_read_complete(),
                )
            })
        });
    let Some((indices, adjacency, additional_dependencies_complete, gaps, resolution_complete)) =
        graph_outcome
    else {
        return WorkspaceFileUsageGraphBuildOutcome::Cancelled;
    };

    let graph = {
        let _scope = profiling::scope("file_usage_graph.compact");
        file_graph(files, indices, adjacency, contains_tests)
    };
    if inventory_complete.is_complete()
        && import_facts_complete
        && additional_dependencies_complete
        && resolution_complete
        && gaps.is_empty()
    {
        WorkspaceFileUsageGraphBuildOutcome::Complete(graph)
    } else {
        let mut counts = HashMap::default();
        for gap in gaps {
            *counts.entry(gap.cause).or_insert(0) += 1;
        }
        WorkspaceFileUsageGraphBuildOutcome::Incomplete(graph, counts)
    }
}

fn file_graph(
    files: Vec<ProjectFile>,
    indices: HashMap<ProjectFile, usize>,
    adjacency: Vec<Vec<usize>>,
    contains_tests: HashMap<ProjectFile, bool>,
) -> WorkspaceUsageRankingGraph {
    debug_assert_eq!(files.len(), adjacency.len());
    let nodes = files
        .iter()
        .cloned()
        .map(|file| {
            let contains_tests = contains_tests.get(&file).copied();
            WorkspaceUsageRankingNode {
                contains_tests,
                primary_file: file.clone(),
                seed_files: vec![file],
                incomplete: contains_tests.is_none(),
            }
        })
        .collect();
    let node_indices_by_file = indices
        .iter()
        .map(|(file, index)| (file.clone(), vec![*index]))
        .collect();
    let edge_count = adjacency.iter().map(Vec::len).sum();
    let mut edges = Vec::with_capacity(edge_count);
    for (from, targets) in adjacency.into_iter().enumerate() {
        edges.extend(targets.into_iter().map(|to| WorkspaceUsageEdge {
            from,
            to,
            counts: UsageReferenceCounts {
                other: 1,
                ..UsageReferenceCounts::default()
            },
        }));
    }
    WorkspaceUsageRankingGraph {
        completeness: crate::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
        completion: None,
        nodes,
        edges,
        node_indices_by_file,
        #[cfg(any(test, feature = "test-support"))]
        resolved_ecosystems: Vec::new(),
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_edge(graph: &WorkspaceUsageRankingGraph, source: &ProjectFile, target: &ProjectFile) {
    let source_index = graph
        .nodes
        .iter()
        .position(|node| node.primary_file == *source)
        .unwrap();
    let target_index = graph
        .nodes
        .iter()
        .position(|node| node.primary_file == *target)
        .unwrap();
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| edge.from == source_index && edge.to == target_index)
    );
}

#[cfg(test)]
mod tests {
    use super::{ProjectFile, file_graph};

    fn file(path: &str) -> ProjectFile {
        let root = std::env::current_dir().expect("test working directory must be available");
        crate::analyzer::common::project_file_for_test(&root, path)
    }

    #[test]
    fn coarse_graph_is_deterministic_and_deduplicates_file_edges() {
        let a = file("a.rs");
        let b = file("b.rs");
        let c = file("c.rs");
        let files = vec![a.clone(), b.clone(), c.clone()];
        let indices = files
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, file)| (file, index))
            .collect();
        let contains_tests = [(c.clone(), true)].into_iter().collect();
        let graph = file_graph(
            files,
            indices,
            vec![vec![1], vec![2], Vec::new()],
            contains_tests,
        );

        assert_eq!(3, graph.nodes.len());
        assert_eq!(2, graph.edges.len());
        assert_eq!((0, 1), (graph.edges[0].from, graph.edges[0].to));
        assert_eq!((1, 2), (graph.edges[1].from, graph.edges[1].to));
        assert!(graph.edges.iter().all(|edge| edge.counts.other == 1));
        assert_eq!(Some(true), graph.nodes[2].contains_tests);
    }
}
