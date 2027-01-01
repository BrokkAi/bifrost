//! Native Go workspace graph projection.

use brokk_bifrost_analysis::analyzer::operation::SelectedOperationExt;
use brokk_bifrost_analysis::analyzer::operation::go::GoSelectedOperation;

use crate::analyzer::go::GoAnalyzer;
use brokk_bifrost_analysis::analyzer::store_bridge::{SelectedStop, open_selected};

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::languages::EdgePassId;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgeFailure;

use brokk_bifrost_analysis::analyzer::languages::NativeWorkspaceGraphProvider;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;

use brokk_bifrost_analysis::analyzer::store::Result;

use brokk_bifrost_analysis::analyzer::store::StoreError;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjectionOutcome;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_analysis::analyzer::store_bridge::go_graph::GoGraphStageExt;
use brokk_bifrost_core::hash::HashSet;
use std::collections::BTreeSet;

#[doc(hidden)]
pub struct GoNativeWorkspaceGraphProvider;

impl NativeWorkspaceGraphProvider for GoNativeWorkspaceGraphProvider {
    fn id(&self) -> EdgePassId {
        EdgePassId::Go
    }

    fn project(
        &self,
        analyzer: &dyn IAnalyzer,
        admitted_callers: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<SelectedWorkspaceUsageGraphProjectionOutcome> {
        let Some(go) = resolve_analyzer::<GoAnalyzer>(analyzer) else {
            return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(
                "selected Go analyzer is unavailable".into(),
            ));
        };
        build_go_native_workspace_graph_for_files(go, admitted_callers, cancellation)
    }

    fn selected_line_call_edges(
        &self,
        analyzer: &dyn IAnalyzer,
        selected: &BTreeMap<ProjectFile, BTreeSet<usize>>,
        cancellation: &CancellationToken,
    ) -> Option<Result<SelectedLineCallEdgesOutcome>> {
        let Some(go) = resolve_analyzer::<GoAnalyzer>(analyzer) else {
            return Some(Ok(SelectedLineCallEdgesOutcome::Unavailable(
                "selected Go analyzer is unavailable".into(),
            )));
        };
        Some(build_go_native_selected_lines_graph(
            go,
            selected,
            cancellation,
        ))
    }

    fn ensure_selected_lines(
        &self,
        analyzer: &dyn IAnalyzer,
        build: &CancellationToken,
        wait: &CancellationToken,
    ) -> Option<Result<brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome>> {
        // Without a Go delegate there is nothing to publish, and the projection
        // reports the missing analyzer itself.
        let go = resolve_analyzer::<GoAnalyzer>(analyzer)?;
        Some(super::native_points::GoNativePointRequest::ensure_forward(
            go, build, wait,
        ))
    }

    fn excluded_sources(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Vec<(ProjectFile, String)>> {
        resolve_analyzer::<GoAnalyzer>(analyzer).map_or_else(
            || Ok(Vec::new()),
            |go| go.inner.selected_graph_source_exclusions(),
        )
    }

    fn input_failure(
        &self,
        analyzer: &dyn IAnalyzer,
        request_files: &[ProjectFile],
    ) -> Option<LanguageEdgeFailure> {
        let go = resolve_analyzer::<GoAnalyzer>(analyzer)?;
        let request_files = request_files
            .iter()
            .filter(|file| go.inner.is_analyzed(file))
            .cloned()
            .collect::<Vec<_>>();
        if request_files.is_empty() {
            return None;
        }
        if !go.graph_inventory_complete_with_named_refusals() {
            return Some(LanguageEdgeFailure {
                reason: "Go canonical package identities are unavailable",
                files: request_files,
            });
        }
        let Some(_snapshot) = go.inner.selected_workspace_snapshots().get("go").cloned() else {
            return Some(LanguageEdgeFailure {
                reason: "selected Go source publication is unavailable",
                files: request_files.to_vec(),
            });
        };
        if go.native_context_base_profile().is_none() {
            Some(LanguageEdgeFailure {
                reason: "selected Go package/import base profile is unavailable",
                files: request_files,
            })
        } else {
            None
        }
    }
}

use crate::analyzer::go::native_outgoing::GoSelectedLineCalls;
use brokk_bifrost_analysis::analyzer::languages::{
    SelectedLineCallEdges, SelectedLineCallEdgesOutcome,
};
use brokk_bifrost_analysis::analyzer::store_bridge::go_graph::GoSelectedStarts;
use std::collections::BTreeMap;

/// Classify requested Go callers, then project admitted files' outgoing edges
/// through one selected operation. Rust and other languages are outside this pass.
#[doc(hidden)]
pub fn build_go_native_workspace_graph_for_files(
    go: &GoAnalyzer,
    caller_files: &[ProjectFile],
    cancellation: &CancellationToken,
) -> Result<SelectedWorkspaceUsageGraphProjectionOutcome> {
    project_go_native_graph(go, caller_files, None, cancellation)
}

/// Project only the references that start on the selected one-based lines, and
/// check every call that starts there. Owner classification reads no type
/// hierarchy, so the cost follows the selected files, not the workspace.
#[doc(hidden)]
pub fn build_go_native_selected_lines_graph(
    go: &GoAnalyzer,
    selected: &BTreeMap<ProjectFile, BTreeSet<usize>>,
    cancellation: &CancellationToken,
) -> Result<SelectedLineCallEdgesOutcome> {
    // The external call proofs read models after the graph is staged, so both
    // must see one publication (#9163).
    let Ok(_model_scope) =
        brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::pin_selected_model_snapshot(go)
    else {
        return Ok(SelectedLineCallEdgesOutcome::Stale);
    };
    let (starts, mut calls) = GoSelectedLineCalls::collect(go, selected)?;
    let files = selected.keys().cloned().collect::<Vec<_>>();
    let graph =
        match project_go_native_graph(go, &files, Some((&starts, &mut calls)), cancellation)? {
            SelectedWorkspaceUsageGraphProjectionOutcome::Complete(graph)
            | SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph) => graph,
            SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled => {
                return Ok(SelectedLineCallEdgesOutcome::Cancelled);
            }
            SelectedWorkspaceUsageGraphProjectionOutcome::Stale => {
                return Ok(SelectedLineCallEdgesOutcome::Stale);
            }
            SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(reason) => {
                return Ok(SelectedLineCallEdgesOutcome::Unavailable(reason));
            }
        };
    let (rows, open_sites) = calls.into_rows_and_open_sites();
    Ok(SelectedLineCallEdgesOutcome::Projected(Box::new(
        SelectedLineCallEdges {
            graph,
            rows,
            open_sites,
            source_listing_complete: !go.workspace_path_index().has_unlisted_inputs(),
        },
    )))
}

/// The projection that both public scopes share. `selected` restricts the
/// staged references to its ranges and records what they prove.
fn project_go_native_graph(
    go: &GoAnalyzer,
    caller_files: &[ProjectFile],
    selected: Option<(&GoSelectedStarts, &mut GoSelectedLineCalls)>,
    cancellation: &CancellationToken,
) -> Result<SelectedWorkspaceUsageGraphProjectionOutcome> {
    if cancellation.is_cancelled() {
        return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled);
    }
    let generation = go.inner.project().analysis_generation();
    let snapshots = go.inner.selected_workspace_snapshots();
    let Some(_snapshot) = snapshots.get("go") else {
        return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(
            "selected Go workspace snapshot is unavailable".into(),
        ));
    };
    let Some(base_profile) = go.native_context_base_profile() else {
        return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(
            "selected Go package/import base profile is unavailable".into(),
        ));
    };
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let mut operation = match open_selected(
        &go.inner,
        snapshots.as_ref(),
        &languages,
        cancellation,
        |input| {
            input.with_model_authority(super::selected_go_model_overlay(go).map(|overlay| overlay as std::sync::Arc<dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedModelAuthority + Send + Sync>))
        },
    )? {
        Ok(operation) => operation,
        Err(SelectedStop::Cancelled) => {
            return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled);
        }
        Err(SelectedStop::Stale(_)) => {
            return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Stale);
        }
        Err(SelectedStop::Unavailable(reason)) => {
            return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(
                format!("{reason:?}"),
            ));
        }
    };
    let operation: &mut dyn GoSelectedOperation<'_> = &mut *operation;

    let mut admitted_callers = HashSet::default();
    for file in caller_files {
        if cancellation.is_cancelled() {
            return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled);
        }
        // Admission, including a missing selected mount, is classified by the
        // stage. Filtering here would lose the requested caller's evidence.
        admitted_callers.insert(file.clone());
    }
    let (selected_starts, mut selected_calls) = selected.unzip();
    let mut receiver_type_file = None::<(ProjectFile, Box<[(usize, usize)]>)>;

    let mut completion = brokk_bifrost_resolution::resolution::ResolutionCompletion::Complete;
    let projection = brokk_bifrost_analysis::analyzer::store_bridge::native_graph::project_native_workspace_graph_with_operation(
        go, operation, &admitted_callers, UsageEcosystem::Go, cancellation,
        |operation, builder| {
    let staged = operation.stage_go_graph_reference_edge_batches_in_files(
        go,
        base_profile,
        &admitted_callers,
        selected_starts,
        brokk_bifrost_resolution::resolution::batch::MAX_REFERENCE_SEEDS_PER_BATCH,
        go.inner.analyzer_config().parallelism(),
        cancellation,
        &mut SelectedResolutionContextMetrics,
        &mut |file, source_batch, edge_batch, projections| {
            assert_eq!(edge_batch.generation(), generation);
            if receiver_type_file
                .as_ref()
                .is_none_or(|(cached_file, _)| cached_file != file)
            {
                let source = go.indexed_source(file).ok_or_else(|| {
                    StoreError::new(format!(
                        "selected Go graph file has no indexed source: {file}"
                    ))
                })?;
                if !go
                    .inner
                    .source_matches_selected_native_content(file, &source)
                {
                    return Err(StoreError::new(format!(
                        "selected Go graph source changed before projection: {file}"
                    )));
                }
                receiver_type_file = Some((
                    file.clone(),
                    crate::analyzer::go::selected_reverse::go_receiver_type_reference_ranges(
                        go, &source,
                    ),
                ));
            }
            let receiver_ranges = &receiver_type_file
                .as_ref()
                .expect("selected Go graph source was indexed")
                .1;
            let mut rows = Vec::with_capacity(edge_batch.edges().len());
            for row in edge_batch.edges() {
                let mut row = row.clone();
                if receiver_ranges
                    .binary_search(&(row.site.range.start_byte, row.site.range.end_byte))
                    .is_ok()
                {
                    row.usage_kind =
                        brokk_bifrost_core::analyzer::usages::model::UsageHitKind::SelfReceiver;
                }
                rows.push(row);
            }
            if let Some(calls) = selected_calls.as_deref_mut() {
                calls.record_batch(go, operation, file, source_batch, edge_batch, projections, &rows, cancellation);
            }
            if !builder.stage_batch(go, source_batch, edge_batch, rows, cancellation) {
                return Ok(());
            }
            Ok(())
        },
    )?;
            if let SelectedResolutionOperationOutcome::Native(result) = &staged {
                completion = result.summary.completion().combine(result.summary.reference_enumeration_completion());
            }
            Ok(staged)
        },
    )?;
    if let Some(calls) = selected_calls
        && let SelectedWorkspaceUsageGraphProjectionOutcome::Complete(graph)
        | SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph) = &projection
    {
        match calls.check_calls(go, operation, &graph.skipped_callers, cancellation) {
            Ok(()) => {}
            Err(error) if error.is_cancelled() => {
                return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled);
            }
            Err(error) => return Err(error),
        }
    }
    let mut domain_failures = BTreeSet::new();
    let mut import_failures = BTreeSet::new();
    for publication in operation.bound_go_context_publications() {
        if let Some(failure) = operation.go_domain_discovery_failure(publication.context_id)? {
            domain_failures.insert(failure);
        }
        import_failures
            .extend(operation.go_import_discovery_failures(publication.context_id, caller_files)?);
    }
    let unknown_domain_inventory = !domain_failures.is_empty();
    domain_failures.extend(import_failures);
    let projection = if !domain_failures.is_empty() {
        match projection {
            SelectedWorkspaceUsageGraphProjectionOutcome::Complete(mut graph)
            | SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(mut graph) => {
                graph.domain_discovery_failures = domain_failures.into_iter().collect();
                // A failed import has known withheld sites; only a failed
                // whole-domain listing leaves the inbound name domain open.
                if unknown_domain_inventory {
                    graph.unresolved_names = None;
                }
                SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph)
            }
            other => other,
        }
    } else {
        projection
    };
    let projection = if let Some(discovery_error) = go.build_selection_error() {
        match projection {
            SelectedWorkspaceUsageGraphProjectionOutcome::Complete(mut graph)
            | SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(mut graph) => {
                if graph.domain_discovery_failures.is_empty() {
                    graph.build_selection_unavailable = Some(brokk_bifrost_analysis::analyzer::store::resolution_operation::graph_stage::GraphBuildSelectionUnavailable { discovery_error });
                }
                // Unknown directive selection cannot certify absent inbound references.
                graph.unresolved_names = None;
                SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph)
            }
            other => other,
        }
    } else {
        projection
    };
    // Listing omissions may hide Go sources, so inbound references from
    // unlisted files cannot be ruled out: the projection stays incomplete and
    // names no closed inbound domain. Rooted callers skip the source-inventory
    // preflight, so this is where they learn of the omission.
    let index = go.workspace_path_index();
    let projection = if index.has_unlisted_inputs() {
        match projection {
            SelectedWorkspaceUsageGraphProjectionOutcome::Complete(mut graph)
            | SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(mut graph) => {
                graph.unresolved_names = None;
                let mut reasons = index.opaque_listing_omissions().iter().map(|(path, reason)| {
                    brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason::WorkspaceFileOmission(
                        brokk_bifrost_core::analyzer::project::WorkspaceFileOmission {
                            path: path.clone(), reason: *reason, link_target: None,
                            bounded: None, directory_entries: None,
                        },
                    )
                }).collect::<Vec<_>>();
                if !index.listing_omissions_certified() {
                    // The project did not certify its listing omissions, so
                    // an omitted input may be unnamed beside any known rows.
                    reasons.push(
                        brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason::unknown_inventory(),
                    );
                }
                if !reasons.is_empty() {
                    graph
                        .incomplete_inventory
                        .get_or_insert_default()
                        .extend(reasons);
                }
                SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph)
            }
            other => other,
        }
    } else {
        projection
    };
    if cancellation.is_cancelled() {
        return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled);
    }
    if go.inner.project().analysis_generation() != generation {
        return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Stale);
    }
    Ok(finished_projection_outcome(operation.finish_native(
        projection,
        &completion,
        cancellation,
    )?))
}

/// The operation's final authority check settles the projection: a changed
/// selection is `Stale`, the same outcome the open path reports.
fn finished_projection_outcome(
    outcome: SelectedResolutionOperationOutcome<SelectedWorkspaceUsageGraphProjectionOutcome>,
) -> SelectedWorkspaceUsageGraphProjectionOutcome {
    match outcome {
        SelectedResolutionOperationOutcome::Native(projection) => projection,
        SelectedResolutionOperationOutcome::Cancelled(_) => {
            SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled
        }
        SelectedResolutionOperationOutcome::Stale(_) => {
            SelectedWorkspaceUsageGraphProjectionOutcome::Stale
        }
        SelectedResolutionOperationOutcome::Unavailable(reason) => {
            SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(format!("{reason:?}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionStale;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20283: a final-authority Stale was reported as Unavailable, unlike the open path"
    )]
    fn finish_native_stale_projects_as_stale() {
        assert!(matches!(
            finished_projection_outcome(SelectedResolutionOperationOutcome::Stale(
                SelectedResolutionStale::MountInventoryChanged
            )),
            SelectedWorkspaceUsageGraphProjectionOutcome::Stale
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20283: the Go graph operation was opened without the published model authority"
    )]
    fn go_graph_resolves_model_declared_imports_with_published_models() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/lifecycle\n\ngo 1.22\n")
            .file(
                "app.go",
                "package lifecycle\nimport \"example.com/resfs\"\nfunc inspectFile(f *resfs.File) { _ = f }\nfunc Read(path string) {\n f, err := resfs.Open(path)\n if err != nil { return }\n inspectFile(f)\n}\n",
            )
            .build();
        let go = GoAnalyzer::new(project.project_dyn());
        crate::analyzer::go::persist_live_go_sources_for_test(&go);
        let files = [project.file("app.go")];
        let open_names = |go: &GoAnalyzer| {
            match build_go_native_workspace_graph_for_files(
            go,
            &files,
            &CancellationToken::new(),
        )
        .unwrap()
        {
            SelectedWorkspaceUsageGraphProjectionOutcome::Complete(graph)
            | SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph) => graph
                .withheld_references
                .iter()
                .filter_map(|withheld| match &withheld.callee {
                    brokk_bifrost_resolution::resolution::reference_vocabulary::WithheldCallee::Named(name) => {
                        Some(name.clone())
                    }
                    _ => None,
                })
                .collect::<std::collections::BTreeSet<_>>(),
            other => panic!("the Go graph must project: {}", outcome_label(&other)),
        }
        };
        let expected = ["File", "Open", "resfs"].map(String::from);
        let without_models = open_names(&go);
        assert!(
            expected.iter().all(|name| without_models.contains(name)),
            "without models the import is an open binding: {without_models:?}"
        );
        crate::analyzer::go::resfs_model_fixture::activate_resfs_model_packs(&go);
        let with_models = open_names(&go);
        assert!(
            expected.iter().all(|name| !with_models.contains(name)),
            "the published model declares the import: {with_models:?}"
        );
    }

    fn outcome_label(outcome: &SelectedWorkspaceUsageGraphProjectionOutcome) -> String {
        match outcome {
            SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(reason) => {
                format!("unavailable: {reason}")
            }
            SelectedWorkspaceUsageGraphProjectionOutcome::Stale => "stale".into(),
            SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled => "cancelled".into(),
            _ => "projected".into(),
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21069: rooted Go native usage graph reported Complete when a workspace listing omission hid Go sources"
    )]
    fn rooted_go_graph_is_incomplete_when_a_listing_omission_hides_go_sources() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        let build = |linked_file: (&str, &str)| {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().to_path_buf();
            std::fs::create_dir(root.join("real")).unwrap();
            std::fs::write(root.join("go.mod"), "module example.com/app\n\ngo 1.22\n").unwrap();
            std::fs::write(
                root.join("main.go"),
                "package app\nfunc Main() { Helper() }\n",
            )
            .unwrap();
            std::fs::write(root.join("helper.go"), "package app\nfunc Helper() {}\n").unwrap();
            std::fs::write(root.join("real").join(linked_file.0), linked_file.1).unwrap();
            std::os::unix::fs::symlink("real", root.join("linked")).unwrap();
            let git = std::process::Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(&root)
                .status()
                .unwrap();
            assert!(git.success());
            let project: std::sync::Arc<dyn brokk_bifrost_core::analyzer::project::Project> =
                std::sync::Arc::new(FilesystemProject::new(&root).unwrap());
            let go = GoAnalyzer::new(std::sync::Arc::clone(&project));
            crate::analyzer::go::persist_live_go_sources_for_test(&go);
            // Record a successful build selection, so the only open signal is
            // the listing omission itself.
            let discovery = crate::analyzer::go::dependency_discovery::discover_go_packages(
                &brokk_bifrost_core::analyzer::config::AnalyzerConfig::default().go,
                project.as_ref(),
                &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
                None,
            );
            go.record_build_selection(&discovery).unwrap();
            let main = ProjectFile::new(&root, "main.go");
            let outcome =
                build_go_native_workspace_graph_for_files(&go, &[main], &CancellationToken::new())
                    .unwrap();
            (temp, outcome)
        };

        let (_hiding_dir, hiding) = build(("hidden.go", "package hidden\n"));
        match hiding {
            SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph) => {
                assert!(graph.unresolved_names.is_none());
                assert!(!graph.edges.is_empty(), "the projected edge is retained");
                assert!(graph.incomplete_inventory.as_ref().unwrap().iter().any(|reason| matches!(reason,
                    brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason::WorkspaceFileOmission(omission)
                    if omission.path == std::path::Path::new("linked")
                )));
            }
            other => panic!(
                "a hiding omission must be incomplete: {}",
                outcome_label(&other)
            ),
        }

        let (_docs_dir, docs_only) = build(("README.md", "docs\n"));
        match docs_only {
            SelectedWorkspaceUsageGraphProjectionOutcome::Complete(graph) => {
                assert!(graph.incomplete_inventory.is_none());
                assert!(!graph.edges.is_empty());
            }
            other => panic!(
                "a docs-only link must stay complete: {}",
                outcome_label(&other)
            ),
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22312: bounded and live omissions retain separate native graph reasons"
    )]
    fn bounded_and_live_omissions_are_distinct_in_go_projection() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as Reason,
        };
        for mixed in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            std::fs::write(root.join("go.mod"), "module example.com/app\n\ngo 1.22\n").unwrap();
            std::fs::write(
                root.join("main.go"),
                "package app\nfunc Main() { Helper() }\nfunc Helper() {}\n",
            )
            .unwrap();
            let omission = |path: &str, reason| WorkspaceFileOmission {
                path: path.into(),
                reason,
                link_target: None,
                bounded: None,
                directory_entries: None,
            };
            let mut omissions = vec![omission("", Reason::BoundedTree)];
            if mixed {
                omissions.push(omission("lost", Reason::WalkError));
            }
            let project: std::sync::Arc<dyn Project> = std::sync::Arc::new(
                // These rows are the whole omission truth of the fixture.
                FileSetProject::from_listing(root, ["go.mod".into(), "main.go".into()], omissions)
                    .with_listing_certified(true),
            );
            let go = GoAnalyzer::new(std::sync::Arc::clone(&project));
            crate::analyzer::go::persist_live_go_sources_for_test(&go);
            let discovery = crate::analyzer::go::dependency_discovery::discover_go_packages(
                &brokk_bifrost_core::analyzer::config::AnalyzerConfig::default().go,
                project.as_ref(),
                &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
                None,
            );
            go.record_build_selection(&discovery).unwrap();
            let outcome = build_go_native_workspace_graph_for_files(
                &go,
                &[ProjectFile::new(root, "main.go")],
                &CancellationToken::new(),
            )
            .unwrap();
            match outcome {
                SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph) => {
                    assert!(graph.unresolved_names.is_none());
                    if mixed {
                        let reasons = graph.incomplete_inventory.as_ref().unwrap();
                        assert_eq!(reasons.len(), 1);
                        assert!(
                            matches!(&reasons[0], brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason::WorkspaceFileOmission(o) if o.path == std::path::Path::new("lost") && o.reason == Reason::WalkError)
                        );
                    } else {
                        assert!(graph.incomplete_inventory.is_none());
                    }
                }
                other => panic!("bounded projection: {}", outcome_label(&other)),
            }
        }
    }
}
