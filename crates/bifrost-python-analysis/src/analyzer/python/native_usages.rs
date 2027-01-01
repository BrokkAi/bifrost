//! Native Python usage discovery through the selected reverse operation.
//!
//! Preparation returns every nominated site's file, independent of proof tier.
//! M1 then applies its file/source budgets; truncation is explicit in
//! UsageQueryCompletion and CandidateFilesSample::omitted_count. Execution uses
//! the owned prepared result once, without another reverse confirmation.

use super::selected_reverse::project_reverse;
use super::{
    PythonAnalyzer,
    native_request::{PythonNativeOpen, PythonNativeRequest, open_python_native_request},
};
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::PythonSelectedOperation;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::python_reverse::{
    PythonNativeReverseResult, PythonReverseLimits,
};
use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;
use brokk_bifrost_analysis::analyzer::usages::native_result::{
    NativeUsageDiagnostics, NativeUsageFile, NativeUsagePending, NativeUsageProjection,
    NativeUsageSite, project_pending_files, unique_targets,
};
use brokk_bifrost_analysis::analyzer::usages::traits::{
    GraphUsageAnalyzer, GraphUsageBatchQuery, PreparedUsageQuery,
};
use brokk_bifrost_analysis::analyzer::{CodeUnit, IAnalyzer, ProjectFile};
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::analyzer::usages::model::{
    FuzzyResult, UsageAnalysisDiagnostic, UsageProofAuthority,
};
use brokk_bifrost_core::analyzer::usages::outcome::GraphUsageOutcome;
use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;

use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::HashSet;
use std::sync::Mutex;

const DIAGNOSTICS: NativeUsageDiagnostics = NativeUsageDiagnostics {
    strategy: "python_native",
    cancelled_reason: "native Python usage query was cancelled",
};

pub(super) fn exclude_open_candidate_sites(
    python: &PythonAnalyzer,
    targets: &[CodeUnit],
    open_sites: &[(std::path::PathBuf, usize, usize, Box<str>)],
    cancellation: &CancellationToken,
) -> Option<std::collections::HashSet<CodeUnit>> {
    if targets.is_empty() || open_sites.is_empty() {
        return Some(std::collections::HashSet::new());
    }
    let proof_cancel = cancellation.child_stopping_at_soft_deadline();
    if proof_cancel.is_cancelled() {
        return None;
    }
    match open_python_native_request(python, &proof_cancel) {
        Ok(PythonNativeOpen::Ready(request)) => (&*request.operation
            as &dyn PythonSelectedOperation<'_>)
            .python_reverse_exclude_open_sites(
                &request.environment,
                targets,
                open_sites,
                &proof_cancel,
            )
            .unwrap_or(None),
        _ => None,
    }
}

pub(super) struct PythonNativeUsageStrategy;
impl GraphUsageAnalyzer for PythonNativeUsageStrategy {
    fn proof_authority(&self) -> UsageProofAuthority {
        UsageProofAuthority::Native
    }
    fn prepare_target_usage_query(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        cancellation: &CancellationToken,
    ) -> Option<Box<dyn PreparedUsageQuery>> {
        let primary = overloads.first()?;
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer)?;
        let generation = python.inner.project().analysis_generation();
        let targets = unique_targets(overloads);
        let (result, reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                match open_python_native_request(python, cancellation) {
                    Ok(PythonNativeOpen::Ready(request)) => {
                        let files = python.analyzed_files().into_iter().collect();
                        let scope = UsageScanScope::with_cancellation(&files, cancellation);
                        (&*request.operation as &dyn PythonSelectedOperation<'_>)
                            .python_reverse_targets_in_scope(
                                &request.environment,
                                &targets,
                                &scope,
                                PythonReverseLimits::default(),
                            )
                            .map_err(|error| {
                                use brokk_bifrost_analysis::analyzer::structural;
                                use structural::selected_inverse::{
                                    SelectedReverseStoreFailure::{Cancelled, StoreError},
                                    record_selected_reverse_store_error as record,
                                };
                                let outcome = match record(&error, cancellation) {
                                    Cancelled => DIAGNOSTICS.cancelled(primary),
                                    StoreError(detail) => {
                                        DIAGNOSTICS.failure(primary, "native_store_error", detail)
                                    }
                                };
                                Box::new(outcome)
                            })
                    }
                    Ok(PythonNativeOpen::Cancelled) => {
                        Err(Box::new(DIAGNOSTICS.cancelled(primary)))
                    }
                    Ok(PythonNativeOpen::Unavailable { kind, message }) => {
                        Err(Box::new(DIAGNOSTICS.failure(primary, kind, message)))
                    }
                    Err(error) => {
                        use brokk_bifrost_analysis::analyzer::structural;
                        use structural::selected_inverse::{
                            SelectedReverseStoreFailure::{Cancelled, StoreError},
                            record_selected_reverse_store_error as record,
                        };
                        let outcome = match record(&error, cancellation) {
                            Cancelled => DIAGNOSTICS.cancelled(primary),
                            StoreError(detail) => {
                                DIAGNOSTICS.failure(primary, "native_store_error", detail)
                            }
                        };
                        Err(Box::new(outcome))
                    }
                }
            });
        let files = result
            .as_ref()
            .ok()
            .into_iter()
            .flat_map(|result| {
                result.nominated_paths.iter().map(String::as_str).chain(
                    result
                        .targets
                        .iter()
                        .flat_map(|target| &target.sites)
                        .map(|site| site.path.as_str()),
                )
            })
            .map(|path| ProjectFile::new(python.inner.project().root(), path))
            .collect();
        Some(Box::new(PreparedPythonUsageQuery {
            generation,
            targets,
            files,
            result: Mutex::new(Some(result)),
            reads,
        }))
    }

    fn prepare_usage_query(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        _candidate_files: &HashSet<ProjectFile>,
        _include_tests: bool,
        cancellation: &CancellationToken,
    ) -> Option<Box<dyn PreparedUsageQuery>> {
        self.prepare_target_usage_query(analyzer, overloads, cancellation)
    }

    fn find_graph_usages_batch(
        &self,
        analyzer: &dyn IAnalyzer,
        queries: &[GraphUsageBatchQuery<'_>],
        max_usages: usize,
    ) -> Vec<GraphUsageOutcome> {
        let Some(first) = queries.iter().find(|query| query.prepared.is_none()) else {
            return queries
                .iter()
                .map(|query| {
                    query
                        .prepared
                        .expect("every query was prepared")
                        .find_graph_usages(analyzer, query.overloads, &query.scope, max_usages)
                })
                .collect();
        };
        let failures = |kind: &str, reason: String| {
            queries
                .iter()
                .map(|query| match query.prepared {
                    Some(prepared) => prepared.find_graph_usages(
                        analyzer,
                        query.overloads,
                        &query.scope,
                        max_usages,
                    ),
                    None => match query.overloads.first() {
                        Some(primary) => DIAGNOSTICS.failure(primary, kind, reason.clone()),
                        None => GraphUsageOutcome::Resolved(FuzzyResult::empty_success()),
                    },
                })
                .collect()
        };
        let Some(python) = resolve_analyzer::<PythonAnalyzer>(analyzer) else {
            return failures(
                "native_unavailable",
                "selected Python analyzer unavailable".into(),
            );
        };
        let cancellation = first.scope.cancellation().cloned().unwrap_or_default();
        let request = match open_python_native_request(python, &cancellation) {
            Ok(PythonNativeOpen::Ready(request)) => request,
            Ok(PythonNativeOpen::Cancelled) => {
                return failures("cancelled", DIAGNOSTICS.cancelled_reason.into());
            }
            Ok(PythonNativeOpen::Unavailable { kind, message }) => return failures(kind, message),
            Err(error) => {
                use brokk_bifrost_analysis::analyzer::structural;
                use structural::selected_inverse::{
                    SelectedReverseStoreFailure::{Cancelled, StoreError},
                    record_selected_reverse_store_error as record,
                };
                return match record(&error, &cancellation) {
                    Cancelled => failures("cancelled", DIAGNOSTICS.cancelled_reason.into()),
                    StoreError(detail) => failures("native_store_error", detail),
                };
            }
        };
        queries
            .iter()
            .map(|query| match query.prepared {
                Some(prepared) => {
                    prepared.find_graph_usages(analyzer, query.overloads, &query.scope, max_usages)
                }
                None => find_usages_in_request(
                    python,
                    &request,
                    query.overloads,
                    &query.scope,
                    max_usages,
                ),
            })
            .collect()
    }

    fn find_graph_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        let Some(primary) = overloads.first() else {
            return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
        };
        let Some(python) = resolve_analyzer::<PythonAnalyzer>(analyzer) else {
            return DIAGNOSTICS.failure(
                primary,
                "native_unavailable",
                "selected Python analyzer unavailable".into(),
            );
        };
        let cancellation = scope.cancellation().cloned().unwrap_or_default();
        let request = match open_python_native_request(python, &cancellation) {
            Ok(PythonNativeOpen::Ready(request)) => request,
            Ok(PythonNativeOpen::Cancelled) => return DIAGNOSTICS.cancelled(primary),
            Ok(PythonNativeOpen::Unavailable { kind, message }) => {
                return DIAGNOSTICS.failure(primary, kind, message);
            }
            Err(error) => {
                use brokk_bifrost_analysis::analyzer::structural;
                use structural::selected_inverse::{
                    SelectedReverseStoreFailure::{Cancelled, StoreError},
                    record_selected_reverse_store_error as record,
                };
                return match record(&error, &cancellation) {
                    Cancelled => DIAGNOSTICS.cancelled(primary),
                    StoreError(detail) => {
                        DIAGNOSTICS.failure(primary, "native_store_error", detail)
                    }
                };
            }
        };
        find_usages_in_request(python, &request, overloads, scope, max_usages)
    }
}

struct PreparedPythonUsageQuery {
    generation: u64,
    targets: Vec<CodeUnit>,
    files: HashSet<ProjectFile>,
    /// The failed outcome is boxed: it is far larger than the success value.
    result: Mutex<Option<Result<PythonNativeReverseResult, Box<GraphUsageOutcome>>>>,
    reads: std::sync::Arc<brokk_bifrost_analysis::analyzer::read_ledger::ReadLedger>,
}

impl PreparedUsageQuery for PreparedPythonUsageQuery {
    fn candidate_files(&self) -> &HashSet<ProjectFile> {
        &self.files
    }

    fn find_graph_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer)
            .expect("prepared Python query retains its analyzer");
        assert_eq!(
            unique_targets(overloads),
            self.targets,
            "the find phase answers the overloads the prepare phase enumerated"
        );
        assert_eq!(
            python.inner.project().analysis_generation(),
            self.generation,
            "the selected Python generation changed between prepare and find"
        );
        debug_assert_eq!(
            self.reads.digest(),
            brokk_bifrost_analysis::analyzer::read_ledger::read_set_digest(&self.reads.keys())
        );
        brokk_bifrost_analysis::analyzer::i_analyzer::replay_query_reads(analyzer, &self.reads);
        let result = self
            .result
            .lock()
            .expect("prepared Python result lock poisoned")
            .take()
            .expect("a prepared Python reverse result is consumed once");
        match result {
            Ok(result) => {
                project_usage_result(python, overloads, &self.targets, result, scope, max_usages)
            }
            Err(outcome) => *outcome,
        }
    }
}

fn find_usages_in_request(
    python: &PythonAnalyzer,
    request: &PythonNativeRequest<'_>,
    overloads: &[CodeUnit],
    scope: &UsageScanScope<'_>,
    max_usages: usize,
) -> GraphUsageOutcome {
    let Some(primary) = overloads.first() else {
        return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
    };
    let targets = unique_targets(overloads);
    let result = match (&*request.operation as &dyn PythonSelectedOperation<'_>)
        .python_reverse_targets_in_scope(
            &request.environment,
            &targets,
            scope,
            PythonReverseLimits::default(),
        ) {
        Ok(result) => result,
        Err(error) => {
            let fallback = CancellationToken::default();
            let cancellation = scope.cancellation().unwrap_or(&fallback);
            use brokk_bifrost_analysis::analyzer::structural;
            use structural::selected_inverse::{
                SelectedReverseStoreFailure::{Cancelled, StoreError},
                record_selected_reverse_store_error as record,
            };
            return match record(&error, cancellation) {
                Cancelled => DIAGNOSTICS.cancelled(primary),
                StoreError(detail) => DIAGNOSTICS.failure(primary, "native_store_error", detail),
            };
        }
    };
    project_usage_result(python, overloads, &targets, result, scope, max_usages)
}

fn project_usage_result(
    python: &PythonAnalyzer,
    overloads: &[CodeUnit],
    targets: &[CodeUnit],
    result: PythonNativeReverseResult,
    scope: &UsageScanScope<'_>,
    max_usages: usize,
) -> GraphUsageOutcome {
    let primary = overloads.first().expect("reverse projection has a target");
    let cancellation = scope.cancellation().cloned().unwrap_or_default();
    if cancellation.is_cancelled() {
        return DIAGNOSTICS.cancelled(primary);
    }
    let projected = match project_reverse(python, result, &cancellation) {
        Ok(answers) => answers,
        Err(error) => {
            use brokk_bifrost_analysis::analyzer::structural;
            use structural::selected_inverse::{
                SelectedReverseStoreFailure::{Cancelled, StoreError},
                record_selected_reverse_store_error as record,
            };
            return match record(&error, &cancellation) {
                Cancelled => DIAGNOSTICS.cancelled(primary),
                StoreError(detail) => DIAGNOSTICS.failure(primary, "native_store_error", detail),
            };
        }
    };
    let mut pending = NativeUsagePending::new(targets);
    for obligation in &projected.query_obligations {
        let kind = obligation
            .split_once(':')
            .map_or(obligation.as_str(), |(kind, _)| kind);
        if !super::query_reason_is_scope(kind) {
            pending
                .diagnostics
                .push(DIAGNOSTICS.diagnostic(primary, kind, obligation.clone()));
        }
    }
    for (target, answer) in projected.targets {
        let index = targets
            .iter()
            .position(|candidate| candidate == &target)
            .expect("reverse result target belongs to request");
        if let EdgeCompleteness::Incomplete { reasons } = answer.completeness {
            pending.diagnostics.push(DIAGNOSTICS.diagnostic(
                &target,
                "native_reference_inventory_incomplete",
                format!("{reasons:?}"),
            ));
        }
        if pending
            .queue_target_edges::<PythonUsageProjection<'_>>(
                index,
                answer.edges,
                scope,
                &cancellation,
            )
            .is_break()
        {
            return DIAGNOSTICS.cancelled(primary);
        }
    }
    match project_pending_files(
        &mut PythonUsageProjection { python, primary },
        pending,
        scope,
        max_usages,
        &cancellation,
    ) {
        Ok(Some(result)) => GraphUsageOutcome::Resolved(result),
        Ok(None) => DIAGNOSTICS.cancelled(primary),
        Err(diagnostic) => GraphUsageOutcome::TerminalFailure(diagnostic),
    }
}

struct PythonUsageProjection<'a> {
    python: &'a PythonAnalyzer,
    primary: &'a CodeUnit,
}
impl NativeUsageProjection for PythonUsageProjection<'_> {
    type Context = ();
    type Error = UsageAnalysisDiagnostic;
    fn load_file(
        &mut self,
        file: &ProjectFile,
        _pending: &[NativeUsageSite],
    ) -> Result<NativeUsageFile<()>, Self::Error> {
        let source = self.python.indexed_source(file).ok_or_else(|| {
            DIAGNOSTICS.diagnostic(
                self.primary,
                "native_source_unavailable",
                format!("selected Python source unavailable: {file}"),
            )
        })?;
        if !self
            .python
            .inner
            .source_matches_selected_native_content(file, &source)
        {
            return Err(DIAGNOSTICS.diagnostic(
                self.primary,
                "stale_selected_source",
                format!("selected Python source changed: {file}"),
            ));
        }
        Ok(NativeUsageFile::new(source, ()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::usages::UsageFinder;
    use brokk_bifrost_analysis::analyzer::usages::finder::UsageQueryCompletion;
    use brokk_bifrost_analysis::analyzer::{Language, WorkspaceAnalyzer};
    use brokk_bifrost_core::cache_db::sql_profile;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: optional Python field proof stops at soft deadline without cancelling parent"
    )]
    fn exclude_open_candidate_soft_deadline_preserves_parent() {
        let source = "class Cursor:\n    def f(self):\n        self.cells = []\n";
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("target.py", "class Router:\n    routes = []\n")
            .file("site.py", source)
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let target = analyzer
            .all_declarations()
            .find(|unit| unit.fq_name_str().ends_with("Router.routes"))
            .unwrap();
        let start = source.find("cells").unwrap();
        let sites = [(
            std::path::PathBuf::from("site.py"),
            start,
            start + 5,
            "cells".into(),
        )];
        assert!(
            analyzer
                .exclude_open_candidate_sites(
                    std::slice::from_ref(&target),
                    &sites,
                    &CancellationToken::new()
                )
                .unwrap()
                .contains(&target)
        );
        let parent = CancellationToken::new().with_soft_deadline(std::time::Instant::now());
        assert!(
            analyzer
                .exclude_open_candidate_sites(&[target], &sites, &parent)
                .is_none()
        );
        assert!(!parent.is_cancelled());
        assert!(parent.deadline_phase().is_none());
        assert!(parent.soft_deadline_passed());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: exclude only targets disjoint from every open candidate"
    )]
    fn exclude_open_candidate_sites_certifies_direct_class_fields() {
        let app = "orphan = []\nclass Router:\n    routes = []\nclass Probe:\n    def f(self):\n        self.rows = []\nclass Collector:\n    rows = []\n    cells = []\n    def restore(self, state):\n        self.__dict__.update(state)\n";
        let sheet = "from missing import *\nclass SameFileOther:\n    items = []\nclass Sheet:\n    cells = []\nclass Cursor:\n    def setup(self, obj, name):\n        setattr(obj, name, 1)\n        self.cells = []\n        self.excludes = []\n";
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("app.py", app)
            .file("sheet.py", sheet)
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let target = |name: &str| {
            declarations
                .iter()
                .find(|d| d.fq_name_str().ends_with(name))
                .unwrap_or_else(|| panic!("missing {name}: {declarations:?}"))
                .clone()
        };
        let router = target("Router.routes");
        let items = target("SameFileOther.items");
        let cells = target("Sheet.cells");
        let rows = target("Collector.rows");
        let collector_cells = target("Collector.cells");
        let instance_only = target("Probe.rows");
        let module_field = target("app.orphan");
        let class = target("app.Router");
        let pos = sheet.rfind("cells").unwrap();
        let sites = [(
            std::path::PathBuf::from("sheet.py"),
            pos,
            pos + 5,
            "cells".into(),
        )];
        let excluded = analyzer
            .exclude_open_candidate_sites(
                &[
                    router.clone(),
                    items.clone(),
                    cells.clone(),
                    rows.clone(),
                    collector_cells.clone(),
                    instance_only.clone(),
                    module_field.clone(),
                    class.clone(),
                ],
                &sites,
                &CancellationToken::new(),
            )
            .expect("budget permits proof");
        let excludes_site = sheet.find("excludes").unwrap();
        assert!(
            analyzer
                .exclude_open_candidate_sites(
                    std::slice::from_ref(&router),
                    &[(
                        std::path::PathBuf::from("sheet.py"),
                        excludes_site,
                        excludes_site + 8,
                        "excludes".into()
                    )],
                    &CancellationToken::new(),
                )
                .expect("budget permits proof")
                .contains(&router)
        );
        assert!(excluded.contains(&router), "{excluded:?}");
        assert!(excluded.contains(&items), "{excluded:?}");
        assert!(!excluded.contains(&cells), "{excluded:?}");
        assert!(excluded.contains(&rows), "{excluded:?}");
        assert!(!excluded.contains(&collector_cells), "{excluded:?}");
        assert!(!excluded.contains(&instance_only), "{excluded:?}");
        assert!(!excluded.contains(&module_field), "{excluded:?}");
        assert!(!excluded.contains(&class), "{excluded:?}");
        let rows_site = app.find("self.rows").unwrap() + "self.".len();
        let combined = analyzer
            .exclude_open_candidate_sites(
                &[rows.clone(), router.clone()],
                &[
                    sites[0].clone(),
                    (
                        std::path::PathBuf::from("app.py"),
                        rows_site,
                        rows_site + 4,
                        "rows".into(),
                    ),
                ],
                &CancellationToken::new(),
            )
            .expect("budget permits proof");
        assert!(!combined.contains(&rows), "{combined:?}");
        assert!(combined.contains(&router), "{combined:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: aliases and multiple open sites remain candidates"
    )]
    fn exclude_open_candidate_alias_and_site_union() {
        let source = "import m
m.cells()
m.other()
m.alias()
";
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("other.py", "def real_name(): pass\ndef other(): pass\n")
            .file(
                "m.py",
                "from other import real_name as cells, real_name as alias, other\n",
            )
            .file("app.py", source)
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let target = |name: &str| {
            declarations
                .iter()
                .find(|d| d.fq_name_str().ends_with(name))
                .unwrap()
                .clone()
        };
        let real = target("other.real_name");
        let other = target("other.other");
        let site = |name: &str| {
            let pos = source.find(name).unwrap();
            (
                std::path::PathBuf::from("app.py"),
                pos,
                pos + name.len(),
                name.into(),
            )
        };
        let cancel = CancellationToken::new();
        let excluded = analyzer
            .exclude_open_candidate_sites(&[real.clone(), other.clone()], &[site("cells")], &cancel)
            .expect("budget permits proof");
        assert!(!excluded.contains(&real), "{excluded:?}");
        let alias = analyzer
            .exclude_open_candidate_sites(std::slice::from_ref(&real), &[site("alias")], &cancel)
            .expect("budget permits proof");
        assert!(!alias.contains(&real), "{alias:?}");
        let both = analyzer
            .exclude_open_candidate_sites(
                &[real.clone(), other.clone()],
                &[site("cells"), site("other")],
                &cancel,
            )
            .expect("budget permits proof");
        assert!(!both.contains(&real) && !both.contains(&other), "{both:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22034: normalization hazards cannot certify exclusions")]
    fn exclude_open_candidate_nfkc_and_private_mangling_fail_closed() {
        let source = "class C:\n    def f(self):\n        self.cells = []\n        self.\u{1d4b8}\u{1d452}\u{1d4c1}\u{1d4c1}\u{1d4c8}\nclass \u{1d49e}:\n    def f(self, obj):\n        obj.__x\n        obj.__y\n        getattr(obj, key)\nclass C2:\n    def f(self):\n        self.__x\n";
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .file("other.py", "class Router:\n    routes = []\n")
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let target = analyzer
            .all_declarations()
            .find(|d| d.fq_name_str().ends_with("Router.routes"))
            .unwrap();
        let weird = "\u{1d4b8}\u{1d452}\u{1d4c1}\u{1d4c1}\u{1d4c8}";
        for (name, start) in [
            (weird, source.find(weird).unwrap()),
            ("__x", source.find("__x").unwrap()),
            ("__x", source.rfind("__x").unwrap()),
            ("__y", source.find("__y").unwrap()),
            ("key", source.find("key").unwrap()),
        ] {
            let sites = [(
                std::path::PathBuf::from("app.py"),
                start,
                start + name.len(),
                name.into(),
            )];
            assert!(
                analyzer
                    .exclude_open_candidate_sites(
                        std::slice::from_ref(&target),
                        &sites,
                        &CancellationToken::new()
                    )
                    .expect("budget permits proof")
                    .is_empty()
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: nonfield targets remain open beside dynamic and wildcard paths"
    )]
    fn exclude_open_candidate_nonfield_with_dynamic_and_wildcard() {
        for hazard in ["setattr(obj, name, 1)", "from missing import *"] {
            let source = format!("import other\nother.target()\n{hazard}\n");
            let fixture = InlineTestProject::with_language(Language::Python)
                .file("other.py", "def target(): pass\ndef unrelated(): pass\n")
                .file("app.py", &source)
                .build();
            let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                fixture.project_dyn(),
                Default::default(),
            )
            .unwrap();
            crate::prepare_python_workspace_for_test(&workspace);
            let analyzer = workspace.analyzer();
            let targets = analyzer
                .all_declarations()
                .filter(|d| d.fq_name_str().ends_with("other.unrelated"))
                .collect::<Vec<_>>();
            assert_eq!(targets.len(), 1);
            let start = source.find("target").unwrap();
            let sites = [(
                std::path::PathBuf::from("app.py"),
                start,
                start + 6,
                "target".into(),
            )];
            let excluded = analyzer
                .exclude_open_candidate_sites(&targets, &sites, &CancellationToken::new())
                .expect("budget permits proof");
            assert!(excluded.is_empty(), "{hazard}: {excluded:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: proof reads one site snapshot and no target snapshots"
    )]
    fn exclude_open_candidate_interleaved_mounts_read_only_the_site() {
        use brokk_bifrost_core::analyzer::project::{
            Project, ProjectFileSnapshot, ProjectSourceSnapshot,
        };
        use std::collections::BTreeSet;
        use std::path::Path;
        use std::sync::{Arc, Mutex};
        struct CountProject {
            inner: Arc<dyn Project>,
            reads: Mutex<Vec<(String, bool)>>,
        }
        impl Project for CountProject {
            fn root(&self) -> &Path {
                self.inner.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.inner.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.inner.file_by_rel_path(path)
            }
            fn read_source(&self, file: &ProjectFile) -> std::io::Result<String> {
                self.reads
                    .lock()
                    .unwrap()
                    .push((file.rel_path().to_string_lossy().into_owned(), false));
                self.inner.read_source(file)
            }
            fn read_source_limited(
                &self,
                file: &ProjectFile,
                max: usize,
            ) -> std::io::Result<Option<String>> {
                self.reads
                    .lock()
                    .unwrap()
                    .push((file.rel_path().to_string_lossy().into_owned(), false));
                self.inner.read_source_limited(file, max)
            }
            fn read_source_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<ProjectSourceSnapshot> {
                self.reads
                    .lock()
                    .unwrap()
                    .push((file.rel_path().to_string_lossy().into_owned(), false));
                self.inner.read_source_snapshot(file)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<ProjectFileSnapshot> {
                self.reads
                    .lock()
                    .unwrap()
                    .push((file.rel_path().to_string_lossy().into_owned(), false));
                self.inner.read_file_snapshot(file)
            }
            fn read_source_snapshot_limited(
                &self,
                file: &ProjectFile,
                max: usize,
            ) -> std::io::Result<Option<ProjectSourceSnapshot>> {
                self.reads
                    .lock()
                    .unwrap()
                    .push((file.rel_path().to_string_lossy().into_owned(), true));
                self.inner.read_source_snapshot_limited(file, max)
            }
        }
        let site =
            "class Cursor:\n    def f(self):\n        self.cells = []\n        self.cells = []\n";
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "class A:\n    rows = []\n")
            .file("b.py", "class B:\n    cells = []\n")
            .file("c.py", "class C:\n    items = []\n")
            .file("site.py", site)
            .build();
        let project = Arc::new(CountProject {
            inner: fixture.certified_project_dyn(),
            reads: Mutex::new(Vec::new()),
        });
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project.clone(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let get = |name: &str| {
            declarations
                .iter()
                .find(|unit| unit.fq_name_str().ends_with(name))
                .unwrap()
                .clone()
        };
        let a = get("A.rows");
        let b = get("B.cells");
        let c = get("C.items");
        project.reads.lock().unwrap().clear();
        let sites = site
            .match_indices("cells")
            .map(|(start, _)| {
                (
                    std::path::PathBuf::from("site.py"),
                    start,
                    start + 5,
                    "cells".into(),
                )
            })
            .collect::<Vec<_>>();
        let result = analyzer
            .exclude_open_candidate_sites(
                &[c.clone(), b.clone(), a.clone()],
                &sites,
                &CancellationToken::new(),
            )
            .unwrap();
        assert!(
            result.contains(&a) && result.contains(&c) && !result.contains(&b),
            "{result:?}"
        );
        assert_eq!(*project.reads.lock().unwrap(), Vec::<(String, bool)>::new());
        let mut sites = sites;
        sites[0].3 = "wrong".into();
        assert!(
            analyzer
                .exclude_open_candidate_sites(&[a], &sites, &CancellationToken::new())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: invalid UTF-8 before a member cannot shift certified offsets"
    )]
    fn exclude_open_candidate_invalid_utf8_prefix_fails_closed() {
        let body = "class Cursor:\n    def f(self):\n        self.cells = []\n";
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("target.py", "class Router:\n    routes = []\n")
            .file("good.py", body)
            .file("bad.py", body)
            .build();
        let mut invalid = b"# \xff\n".to_vec();
        invalid.extend_from_slice(body.as_bytes());
        std::fs::write(fixture.root().join("bad.py"), &invalid).unwrap();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            fixture.certified_project_dyn(),
            Default::default(),
        )
        .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let target = analyzer
            .all_declarations()
            .find(|unit| unit.fq_name_str().ends_with("Router.routes"))
            .unwrap();
        let start = body.find("cells").unwrap();
        let good = [(
            std::path::PathBuf::from("good.py"),
            start,
            start + 5,
            "cells".into(),
        )];
        let bad = [(
            std::path::PathBuf::from("bad.py"),
            start + 4,
            start + 9,
            "cells".into(),
        )];
        assert!(
            analyzer
                .exclude_open_candidate_sites(
                    std::slice::from_ref(&target),
                    &good,
                    &CancellationToken::new()
                )
                .unwrap()
                .contains(&target)
        );
        assert!(
            analyzer
                .exclude_open_candidate_sites(&[target], &bad, &CancellationToken::new())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn prepared_reverse_is_consumed_once_and_file_truncation_is_explicit() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("model.py", "def pick(): pass\n")
            .file("a.py", "from model import pick\nx = pick()\n")
            .file("b.py", "from model import pick\ny = pick()\n")
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .top_level_declarations(&ProjectFile::new(fixture.root(), "model.py"))
            .into_iter()
            .find(|target| target.identifier() == "pick")
            .unwrap();
        let targets = [target];
        let cancellation = CancellationToken::new();
        let prepared = {
            let _profile = sql_profile::request_scope("python_reverse_prepare_once");
            PythonNativeUsageStrategy
                .prepare_usage_query(python, &targets, &HashSet::default(), true, &cancellation)
                .unwrap()
        };
        let files = prepared.candidate_files().clone();
        assert!(files.contains(&ProjectFile::new(fixture.root(), "a.py")));
        assert!(files.contains(&ProjectFile::new(fixture.root(), "b.py")));
        let outcome = {
            let _profile = sql_profile::request_scope("python_reverse_execute_prepared");
            prepared.find_graph_usages(
                python,
                &targets,
                &UsageScanScope::with_cancellation(&files, &cancellation),
                100,
            )
        };
        let GraphUsageOutcome::Resolved(result) = outcome else {
            panic!("prepared sites must run within the selected environment: {outcome:?}");
        };
        assert!(result.all_hits_including_imports().len() >= 2);
        if let FuzzyResult::Incomplete { diagnostics, .. } = &result {
            assert!(
                diagnostics
                    .iter()
                    .all(|diagnostic| !super::super::query_reason_is_scope(
                        &diagnostic.reason_kind
                    )),
                "scope obligations are not reference losses: {diagnostics:?}"
            );
        }
        let query = {
            let _profile = sql_profile::request_scope("python_reverse_file_budget");
            UsageFinder::new().query(python, &targets, 1, 100)
        };
        assert_eq!(
            query.completion,
            UsageQueryCompletion::CandidateFilesBudgetExhausted
        );
        assert!(query.candidate_files_truncated);
        assert_eq!(query.candidate_files.len(), 1);
        let sample = query.candidate_files_sample.unwrap();
        assert!(sample.omitted_count > 0);
        assert_eq!(sample.omitted_count, sample.omitted.len());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: named proof avoids unrelated definitions and checks every same-name writer"
    )]
    fn exclude_open_candidate_large_mount_and_instance_writer() {
        let mut source = String::new();
        for n in 0..2000 {
            source.push_str(&format!("def unrelated_{n}(): pass\n"));
        }
        source.push_str("class Owner:\n    safe = []\n    def __init__(self):\n        self.inst = []\n        self.mixed = []\n    mixed = []\n");
        let site_source = "class Cursor:\n    def f(self):\n        self.cells = []\n";
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("target.py", &source)
            .file("site.py", site_source)
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let target = |name: &str| {
            declarations
                .iter()
                .find(|unit| unit.fq_name_str().ends_with(name))
                .unwrap()
                .clone()
        };
        let safe = target("Owner.safe");
        let mixed = target("Owner.mixed");
        let inst = target("Owner.inst");
        let start = site_source.find("cells").unwrap();
        let sites = [(
            std::path::PathBuf::from("site.py"),
            start,
            start + 5,
            "cells".into(),
        )];
        let excluded = analyzer
            .exclude_open_candidate_sites(
                &[safe.clone(), inst.clone(), mixed.clone()],
                &sites,
                &CancellationToken::new(),
            )
            .unwrap();
        assert!(excluded.contains(&safe), "{excluded:?}");
        assert!(!excluded.contains(&inst), "{excluded:?}");
        assert!(!excluded.contains(&mixed), "{excluded:?}");
    }
}
