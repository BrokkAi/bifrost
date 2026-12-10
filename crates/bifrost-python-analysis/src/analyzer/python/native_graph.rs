//! Native usage graph over one selected Python environment.
use super::{
    PythonAnalyzer,
    native_request::{PythonNativeOpen, open_python_native_request},
};
use brokk_bifrost_analysis::analyzer::languages::{
    EdgePassId, LanguageEdgeFailure, NativeMethodOverride, NativeOverrideChain,
    NativeWorkspaceGraphProvider,
};
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::store::Result;
use brokk_bifrost_analysis::analyzer::store_bridge::{
    native_graph::project_native_workspace_graph, python_graph::stage_python_graph_units,
};
use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeIncompleteReason;
use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;
use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjectionOutcome as Outcome;
use brokk_bifrost_analysis::analyzer::{CodeUnit, IAnalyzer, ProjectFile};
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::{cancellation::CancellationToken, hash::HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use brokk_bifrost_analysis::analyzer::store::resolution_operation::PythonSelectedOperation;
static REQUESTS: AtomicUsize = AtomicUsize::new(0);
/// Constant-size proof that the selected native provider executed.
#[doc(hidden)]
pub fn python_native_graph_requests_for_test() -> usize {
    REQUESTS.load(Ordering::Relaxed)
}

pub(super) struct PythonNativeWorkspaceGraphProvider;
#[cfg(test)]
thread_local! {
    static OVERRIDE_HIERARCHY_REQUESTS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn take_override_hierarchy_requests() -> usize {
    OVERRIDE_HIERARCHY_REQUESTS.with(|count| count.replace(0))
}

#[cfg(test)]
thread_local! {
    static CANCEL_AFTER_HIERARCHY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn cancel_after_next_hierarchy() {
    CANCEL_AFTER_HIERARCHY.with(|flag| flag.set(true));
}

impl NativeWorkspaceGraphProvider for PythonNativeWorkspaceGraphProvider {
    fn id(&self) -> EdgePassId {
        EdgePassId::Python
    }
    fn excluded_sources(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Vec<(ProjectFile, String)>> {
        resolve_analyzer::<PythonAnalyzer>(analyzer).map_or_else(
            || Ok(Vec::new()),
            |python| python.inner.selected_graph_source_exclusions(),
        )
    }
    fn input_failure(
        &self,
        analyzer: &dyn IAnalyzer,
        files: &[ProjectFile],
    ) -> Option<LanguageEdgeFailure> {
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer)?;
        // A refused source is never analyzed, but it is an explained
        // exclusion that `excluded_sources` names, not missing facts: counting
        // it here made the whole Python pass unavailable (#13870), as Go's
        // `graph_inventory_complete_with_named_refusals` avoids.
        let refused =
            match python.inner.selected_graph_source_exclusions() {
                Ok(exclusions) => exclusions
                    .into_iter()
                    .map(|(file, _)| file)
                    .collect::<HashSet<_>>(),
                Err(error) => {
                    python.inner.record_store_error(error.context(
                        "reading Python source admission refusals before graph projection",
                    ));
                    return Some(LanguageEdgeFailure {
                        reason: "Python source admission refusals could not be read",
                        files: Vec::new(),
                    });
                }
            };
        let missing = files
            .iter()
            .filter(|file| {
                brokk_bifrost_core::analyzer::common::language_for_file(file)
                    == brokk_bifrost_core::analyzer::Language::Python
                    && !refused.contains(*file)
                    && !python.inner.is_analyzed(file)
            })
            .cloned()
            .collect::<Vec<_>>();
        (!missing.is_empty()).then_some(LanguageEdgeFailure {
            reason: "selected Python source publication is unavailable",
            files: missing,
        })
    }
    fn method_override(
        &self,
        analyzer: &dyn IAnalyzer,
        method: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> NativeMethodOverride {
        use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
            PythonHierarchyReason, PythonOverrideOutcome,
        };
        let Some(provider) = analyzer.python_class_hierarchy_provider_for(method) else {
            return NativeMethodOverride::Incomplete {
                reason_kind: "method_override_incomplete",
                reason: "selected Python class hierarchy provider unavailable".into(),
            };
        };
        let answer = provider.method_override(method, Some(cancellation));
        match answer.outcome {
            PythonOverrideOutcome::Overrides => NativeMethodOverride::Overrides(
                answer
                    .target
                    .expect("complete override names its base method"),
            ),
            PythonOverrideOutcome::NoOverride => NativeMethodOverride::NoOverride,
            PythonOverrideOutcome::Unsupported
                if matches!(
                    answer.reason,
                    Some(
                        PythonHierarchyReason::NotClass | PythonHierarchyReason::NotEffectiveMember
                    )
                ) =>
            {
                NativeMethodOverride::NoOverride
            }
            _ => NativeMethodOverride::Incomplete {
                reason_kind: if answer.reason == Some(PythonHierarchyReason::VisitLimit) {
                    "method_override_limit"
                } else {
                    "method_override_incomplete"
                },
                reason: format!(
                    "Python upward override relation: {:?}, {:?}",
                    answer.outcome, answer.reason
                ),
            },
        }
    }

    fn overridden_methods(
        &self,
        analyzer: &dyn IAnalyzer,
        method: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Option<NativeOverrideChain> {
        use brokk_bifrost_analysis::analyzer::semantic::type_flow::ClassIdentity;
        use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
            PythonHierarchyOutcome, PythonHierarchyReason,
        };
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer)?;
        let owner = python.parent_of(method).filter(CodeUnit::is_class)?;
        #[cfg(test)]
        OVERRIDE_HIERARCHY_REQUESTS.with(|count| count.set(count.get() + 1));
        let (hierarchy, replaced_bases) =
            super::hierarchy::class_hierarchy_with_ownership(python, &owner, Some(cancellation));
        // A class whose own decorator is unsupported may have been replaced by
        // an unrelated object. Its authored bases are not proven, so the chain
        // knows nothing past the class even if base facts were read. An MRO
        // Python rejects (duplicate/cyclic/inconsistent bases) is likewise not
        // a usable partial order: queue no bases at all.
        if hierarchy.outcome != PythonHierarchyOutcome::Complete
            && matches!(
                hierarchy.reason,
                Some(
                    PythonHierarchyReason::UnsupportedBaseExpression
                        | PythonHierarchyReason::DuplicateBase
                        | PythonHierarchyReason::CyclicBases
                        | PythonHierarchyReason::InconsistentLinearization
                )
            )
        {
            return Some((
                Vec::new(),
                Some((
                    "method_override_incomplete",
                    format!(
                        "Python overridden-method walk: {:?} leaves no proven bases",
                        hierarchy.reason
                    ),
                )),
            ));
        }
        if replaced_bases.contains(&owner) {
            return Some((
                Vec::new(),
                Some((
                    "method_override_incomplete",
                    "Python overridden-method walk: queried class may be replaced".into(),
                )),
            ));
        }
        let mut resolved_direct = std::collections::HashSet::new();
        for base in &hierarchy.bases {
            if let Some(identity) = base.target.as_ref()
                && !resolved_direct.insert(identity)
            {
                return Some((
                    Vec::new(),
                    Some((
                        "method_override_incomplete",
                        "Python overridden-method walk: duplicate resolved direct base".into(),
                    )),
                ));
            }
        }
        #[cfg(test)]
        if CANCEL_AFTER_HIERARCHY.with(|flag| flag.replace(false)) {
            cancellation.cancel();
        }
        let name = method.terminal_name();
        let mut members = Vec::new();
        let mut unresolved = Vec::new();
        let mut visits = 0usize;
        let mut seen = std::collections::HashSet::new();
        let mut queue = std::collections::VecDeque::new();
        if hierarchy.outcome != PythonHierarchyOutcome::Complete {
            unresolved.push(format!("{:?}", hierarchy.reason));
            for base in &hierarchy.bases {
                match base.target.as_ref() {
                    Some(ClassIdentity::Workspace(unit)) if replaced_bases.contains(unit) => {
                        unresolved.push(format!("decorated base {}", unit.fq_name()));
                    }
                    Some(ClassIdentity::Workspace(unit)) => {
                        queue.push_back(ClassIdentity::Workspace(unit.clone()));
                    }
                    Some(ClassIdentity::External { qualified_name, .. }) => {
                        unresolved.push(qualified_name.to_string());
                    }
                    Some(ClassIdentity::Intrinsic { .. }) => {}
                    None => unresolved.push(base.spelling.clone()),
                }
            }
        } else {
            queue.extend(hierarchy.mro.iter().skip(1).cloned());
        }
        while let Some(identity) = queue.pop_front() {
            if cancellation.is_cancelled() {
                return Some((
                    members,
                    Some((
                        "method_override_incomplete",
                        "Python overridden-method walk: cancelled".into(),
                    )),
                ));
            }
            let base = match identity {
                ClassIdentity::Workspace(base) => base,
                ClassIdentity::External { qualified_name, .. } => {
                    unresolved.push(qualified_name.to_string());
                    continue;
                }
                ClassIdentity::Intrinsic { .. } => continue,
            };
            if replaced_bases.contains(&base) {
                unresolved.push(format!("decorated base {}", base.fq_name()));
                continue;
            }
            if !seen.insert(base.clone()) {
                continue;
            }
            let declarations = python.direct_children(&base);
            if !super::hierarchy::charge_python_member_visits(&mut visits, declarations.len()) {
                return Some((
                    members,
                    Some((
                        "method_override_limit",
                        "Python overridden-method walk: visit limit".into(),
                    )),
                ));
            }
            for member in declarations {
                if member.is_function() && member != *method && member.terminal_name() == name {
                    let signatures = python.signature_metadata(&member);
                    if !signatures.is_empty()
                        && signatures.iter().all(|signature| {
                            signature.dispatch_extensibility()
                            == Some(
                                brokk_bifrost_core::analyzer::model::DispatchExtensibility::Closed,
                            )
                        })
                    {
                        continue;
                    }
                    members.push(member);
                }
            }
        }
        members.sort();
        members.dedup();
        unresolved.sort();
        unresolved.dedup();
        if unresolved.is_empty() {
            Some((members, None))
        } else {
            Some((
                members,
                Some((
                    "method_override_incomplete",
                    format!("unresolved bases: {}", unresolved.join(", ")),
                )),
            ))
        }
    }

    fn project(
        &self,
        analyzer: &dyn IAnalyzer,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<Outcome> {
        self.project_graph(analyzer, files, cancellation, |_| {})
    }

    fn project_dead_code(
        &self,
        analyzer: &dyn IAnalyzer,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<Outcome> {
        self.project_graph(analyzer, files, cancellation, |builder| {
            builder.nominate_overrides(analyzer, self, cancellation);
        })
    }
}

impl PythonNativeWorkspaceGraphProvider {
    fn project_graph(
        &self,
        analyzer: &dyn IAnalyzer,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
        finish: impl FnOnce(&mut brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::NativeWorkspaceGraphBuilder),
    ) -> Result<Outcome> {
        REQUESTS.fetch_add(1, Ordering::Relaxed);
        let Some(python) = resolve_analyzer::<PythonAnalyzer>(analyzer) else {
            return Ok(Outcome::Unavailable(
                "selected Python analyzer is unavailable".into(),
            ));
        };
        let generation = analyzer.project().analysis_generation();
        let mut request = match open_python_native_request(python, cancellation)? {
            PythonNativeOpen::Ready(request) => request,
            PythonNativeOpen::Cancelled => return Ok(Outcome::Cancelled),
            PythonNativeOpen::Unavailable { kind, message } => {
                return Ok(Outcome::Unavailable(format!("{kind}: {message}")));
            }
        };
        let Some((obligations, mut unplaced)) = (&*request.operation
            as &dyn PythonSelectedOperation<'_>)
            .python_graph_input_evidence(&request.environment, cancellation)?
        else {
            return Ok(Outcome::Unavailable(
                "python_environment_unavailable: the selected environment no longer matches the selected files"
                    .into(),
            ));
        };
        unplaced.sort();
        unplaced.dedup();
        let callers = HashSet::from_iter(files.iter().cloned());
        let mut relative_import_routes = Vec::new();
        let outcome = project_native_workspace_graph(
            analyzer,
            &mut *request.operation,
            &callers,
            UsageEcosystem::Python,
            cancellation,
            |operation, builder| {
                if !unplaced.is_empty() {
                    builder.note_scope_obligation(brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::WorkspaceUsageGraphScopeObligation {
                        code: "python_unknown_placement".into(),
                        message: format!("python_unknown_placement:{unplaced:?}"),
                    });
                }
                let staged = stage_python_graph_units(
                    operation,
                    analyzer,
                    request.environment.clone(),
                    files,
                    python.inner.analyzer_config().parallelism(),
                    cancellation,
                    &mut |source, edges| {
                        relative_import_routes.extend(
                            (operation as &dyn PythonSelectedOperation<'_>)
                                .python_graph_relative_import_routes(
                                    &request.environment,
                                    source.answers(),
                                )?,
                        );
                        builder.stage_batch(
                            analyzer,
                            source,
                            edges,
                            edges.edges().iter().cloned(),
                            cancellation,
                        );
                        Ok(())
                    },
                )?;
                for label in obligations {
                    let kind = label
                        .split_once(':')
                        .map_or(label.as_str(), |(kind, _)| kind)
                        .to_owned();
                    if kind == "python_unknown_placement"
                        || relative_import_routes
                            .iter()
                            .any(|(_, _, gap_label)| gap_label == &label)
                    {
                        continue;
                    }
                    if super::query_reason_is_scope(&kind) {
                        builder.note_scope_obligation(brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::WorkspaceUsageGraphScopeObligation {
                            code: kind,
                            message: label,
                        });
                        continue;
                    }
                    builder.note_incomplete_reason(EdgeIncompleteReason::UsageAnalysisFailed {
                        reason_kind: kind,
                        reason: label,
                    });
                }
                finish(builder);
                Ok(staged)
            },
        )?;
        if cancellation.is_cancelled() {
            return Ok(Outcome::Cancelled);
        }
        if analyzer.project().analysis_generation() != generation {
            return Ok(Outcome::Stale);
        }
        Ok(match outcome {
            Outcome::Complete(mut projection) => {
                relative_import_routes.sort();
                relative_import_routes.dedup();
                projection.relative_import_routes = relative_import_routes;
                if projection
                    .relative_import_routes
                    .iter()
                    .all(|(_, gap, _)| gap.is_none())
                {
                    Outcome::Complete(projection)
                } else {
                    Outcome::Incomplete(projection)
                }
            }
            Outcome::Incomplete(mut projection) => {
                relative_import_routes.sort();
                relative_import_routes.dedup();
                projection.relative_import_routes = relative_import_routes;
                Outcome::Incomplete(projection)
            }
            other => other,
        })
    }
}
