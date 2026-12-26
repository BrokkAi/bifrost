//! Request-local native reverse projection shared by usages and selected inverse.
//!
//! Inverse queries use all selected Python files with the reverse scan-site and
//! per-caller confirmation budgets. They impose no separate file-count budget;
//! usages admission applies M1's file/source budgets before consuming its prepared result.

use super::{
    PythonAnalyzer,
    native_request::{PythonNativeOpen, open_python_native_request},
};
use brokk_bifrost_analysis::analyzer::declaration_range::DeclarationNameRangeContext;
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::PythonSelectedOperation;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::python_reverse::{
    PythonNativeReverseResult, PythonReverseLimits,
};
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::store::resolution_operation::python_reverse::{
    PythonNativeReverseSite, PythonNativeReverseTarget,
};
use brokk_bifrost_analysis::analyzer::store::{Result, StoreError};
use brokk_bifrost_analysis::analyzer::store_bridge::fact_reference_edges::fact_reference_receiver_channels;
use brokk_bifrost_analysis::analyzer::structural::reference_edges::{
    EdgeCompleteness, EdgeDerivationResult, EdgeIncompleteReason, EdgeSite, ReferenceEdgeRow,
    SelectedInverseIndexOutcome, SelectedInverseReferenceProvider, SelectedReferenceFileProjection,
    classify_owner_relation,
};
use brokk_bifrost_analysis::analyzer::structural::selected_inverse::{
    LazySelectedInverse, SelectedInverseAdapter, SelectedInverseFailure,
};
use brokk_bifrost_analysis::analyzer::usages::get_definition::MAX_NAVIGATION_TARGETS_PER_RESULT;
use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::target_override_chain;
use brokk_bifrost_analysis::analyzer::{CodeUnit, IAnalyzer, ProjectFile};
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::analyzer::structural::edges::{EdgeProvenance, SiteClass};
use brokk_bifrost_core::analyzer::usages::model::UsageHitKind;
#[cfg(test)]
use brokk_bifrost_core::analyzer::usages::model::UsageProof;
use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::HashSet;
use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(test)]
thread_local! {
    /// Declaration-range lookups performed by the reverse projection. The
    /// memoized cost is one lookup per distinct relevant definition, not one
    /// per candidate site.
    static DECLARATION_RANGE_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_declaration_range_lookup() {
    DECLARATION_RANGE_LOOKUPS.with(|count| count.set(count.get() + 1));
}

#[cfg(test)]
thread_local! {
    static CANCEL_BEFORE_PUBLISH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(super) fn cancel_before_publish() {
    CANCEL_BEFORE_PUBLISH.with(|flag| flag.set(true));
}

#[cfg(test)]
thread_local! {
    static CANCEL_AFTER_PROJECTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(super) fn cancel_after_projection() {
    CANCEL_AFTER_PROJECTION.with(|flag| flag.set(true));
}

#[cfg(test)]
fn take_declaration_range_lookups() -> usize {
    DECLARATION_RANGE_LOOKUPS.with(|count| count.replace(0))
}

pub(super) struct PythonReverseProjection {
    pub targets: Vec<(CodeUnit, EdgeDerivationResult)>,
    pub query_obligations: Vec<String>,
}

/// One conversion for both consumers. Site proof is independent of target completeness.
pub(super) fn project_reverse(
    python: &PythonAnalyzer,
    result: PythonNativeReverseResult,
    cancellation: &CancellationToken,
) -> Result<PythonReverseProjection> {
    let generation = python.inner.project().analysis_generation();
    let site_limit = result.site_limit;
    let mut retained_sites = result
        .targets
        .iter()
        .map(|target| target.sites.iter().filter(|site| !site.excluded).count())
        .sum::<usize>();
    let mut answers = Vec::new();
    // "Cannot answer this target" and "did not reach it because the batch
    // stopped" are different facts for a consumer, so they keep distinct kinds.
    let missing = result
        .unavailable
        .into_iter()
        .map(|target| (target, "python_reverse_target_unavailable"))
        .chain(
            result
                .unprocessed
                .into_iter()
                .map(|target| (target, "python_reverse_target_unprocessed")),
        );
    for (missing, reason_kind) in missing {
        answers.push((
            missing.target,
            EdgeDerivationResult::incomplete(
                vec![EdgeIncompleteReason::UsageAnalysisFailed {
                    reason_kind: reason_kind.into(),
                    reason: missing.reason,
                }],
                EdgeProvenance::Inverse,
                generation,
            ),
        ));
    }
    for target in result.targets {
        let mut reasons = Vec::new();
        if !target.complete {
            reasons.push(EdgeIncompleteReason::UsageAnalysisFailed {
                reason_kind: "python_reverse_inventory_incomplete".into(),
                reason: format!("{:?}", target.obligations),
            });
        }
        let mut sites = target.sites;
        // A statically bound call to a base method can still run an override on
        // a subclass instance. Nominate exactly the excluded sites whose
        // forward binding is in the queried target's upward override chain, as
        // the shared dead-code nomination does, and keep them unproven. The
        // walk is target-scoped: one ancestry query per queried member.
        // The ancestry walk is target-scoped and is only materialized when the
        // store returned an excluded site that could be rescued. A target with
        // no excluded site is answered exactly as before this nomination was
        // added, including targets whose own ancestry is incomplete.
        let has_excluded_sites = sites.iter().any(|site| site.excluded);
        if cancellation.is_cancelled() {
            reasons.push(EdgeIncompleteReason::Cancelled);
        }
        let (override_bases, override_failure) =
            if !cancellation.is_cancelled() && target.target.is_function() && has_excluded_sites {
                target_override_chain(
                    python,
                    &super::native_graph::PythonNativeWorkspaceGraphProvider,
                    &target.target,
                    cancellation,
                )
            } else {
                #[cfg(test)]
                if CANCEL_BEFORE_PUBLISH.with(|flag| flag.replace(false)) {
                    cancellation.cancel();
                }
                (Vec::new(), None)
            };
        // A known-chain binding is decided by the chain and is rescued
        // below. Every other excluded site is undecided whenever the walk
        // stopped for any reason, so the target stays incomplete. The reason
        // carries the walk's typed stop and names the site and binding.
        if let Some((reason_kind, reason)) = &override_failure {
            if cancellation.is_cancelled() {
                if !reasons
                    .iter()
                    .any(|reason| matches!(reason, EdgeIncompleteReason::Cancelled))
                {
                    reasons.push(EdgeIncompleteReason::Cancelled);
                }
            } else {
                let last_known = override_bases
                    .last()
                    .map(|unit| format!("; known chain ends at {}", unit.fq_name()))
                    .unwrap_or_default();
                let mut sample = std::collections::BinaryHeap::new();
                let mut total = 0;
                for site in &sites {
                    if site.excluded
                        && !site
                            .bound_targets
                            .iter()
                            .any(|bound| override_bases.contains(bound))
                    {
                        total += 1;
                        let location = (&site.path, site.start, site.end);
                        if sample.len() < MAX_NAVIGATION_TARGETS_PER_RESULT {
                            sample.push(location);
                        } else if sample.peek().is_some_and(|largest| location < *largest) {
                            sample.pop();
                            sample.push(location);
                        }
                    }
                }
                if total > 0 {
                    let undecided = sample.into_sorted_vec();
                    let shown = undecided.len();
                    let locations = undecided
                        .iter()
                        .map(|(path, start, end)| format!("{path}:{start}..{end}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    reasons.push(EdgeIncompleteReason::UsageAnalysisFailed {
                        reason_kind: (*reason_kind).into(),
                        reason: format!(
                            "count={total} excluded sites not decided by the known chain{last_known}; locations=[{locations}]; elided={}: {reason}",
                            total - shown
                        ),
                    });
                }
            }
        }
        if cancellation.is_cancelled()
            && !reasons
                .iter()
                .any(|reason| matches!(reason, EdgeIncompleteReason::Cancelled))
        {
            reasons.push(EdgeIncompleteReason::Cancelled);
        }
        let mut definition_ranges = BTreeMap::<String, HashSet<(usize, usize)>>::new();
        if !override_bases.is_empty() {
            let root = python.inner.project().root();
            let mut units_by_path = BTreeMap::<String, Vec<CodeUnit>>::new();
            for site in &sites {
                if !site.excluded {
                    continue;
                }
                let file = ProjectFile::new(root, site.path.clone());
                for unit in &site.bound_targets {
                    if !override_bases.contains(unit) || unit.source() != &file {
                        continue;
                    }
                    let units = units_by_path.entry(site.path.clone()).or_default();
                    if !units.contains(unit) {
                        units.push(unit.clone());
                    }
                }
            }
            for (path, units) in units_by_path {
                let file = ProjectFile::new(root, path.clone());
                let Some(source) = python.indexed_source(&file) else {
                    continue;
                };
                let context = DeclarationNameRangeContext::new(&file, source);
                let ranges = definition_ranges.entry(path).or_default();
                for unit in units {
                    #[cfg(test)]
                    note_declaration_range_lookup();
                    for range in context.name_ranges(python, &unit) {
                        ranges.insert((range.start_byte, range.end_byte));
                    }
                }
            }
        }
        if !override_bases.is_empty() {
            let mut truncated = false;
            for site in &mut sites {
                if !site.excluded
                    || definition_ranges
                        .get(&site.path)
                        .is_some_and(|ranges| ranges.contains(&(site.start, site.end)))
                    || !site
                        .bound_targets
                        .iter()
                        .any(|bound| override_bases.contains(bound))
                {
                    continue;
                }
                if retained_sites >= site_limit {
                    truncated = true;
                    continue;
                }
                retained_sites += 1;
                site.excluded = false;
                site.certain = false;
                site.potential = true;
                site.undecided = false;
            }
            if truncated {
                // The store counts retained (not excluded) sites against the
                // request cap. Rescued sites are retained here, so they charge
                // the same cap and report the same truncation reason.
                reasons.push(EdgeIncompleteReason::UsageAnalysisFailed {
                    reason_kind: "python_reverse_scan_limit".into(),
                    reason: format!(
                        "rescued override candidates exceeded the site limit {site_limit}"
                    ),
                });
            }
        }
        let mut files = BTreeMap::<_, Vec<_>>::new();
        for site in sites.into_iter().filter(|site| !site.excluded) {
            if definition_ranges
                .get(&site.path)
                .is_some_and(|ranges| ranges.contains(&(site.start, site.end)))
            {
                continue;
            }
            files.entry(site.path.clone()).or_default().push(site);
        }
        let definition_spans = python
            .ranges(&target.target)
            .into_iter()
            .map(|range| (target.target.source().clone(), range))
            .collect::<Vec<_>>();
        let declaration_sites = definition_spans
            .iter()
            .map(|(_, range)| (range.start_byte, range.end_byte))
            .collect::<HashSet<_>>();
        let mut edges = Vec::new();
        for (path, sites) in files {
            let file = ProjectFile::new(python.inner.project().root(), path);
            let projected =
                SelectedReferenceFileProjection::new(python, python, &file, |source| {
                    python
                        .inner
                        .source_matches_selected_native_content(&file, source)
                })?;
            let Some(classifier) = projected.state.classifier.as_ref() else {
                return Err(StoreError::new(format!(
                    "selected Python reference facts unavailable: {file}"
                )));
            };
            for site in sites {
                // A receiver assignment's admitted field declaration is the
                // attribute token itself. Its RHS read has a distinct range.
                if target.target.is_field()
                    && file == *target.target.source()
                    && declaration_sites.contains(&(site.start, site.end))
                {
                    continue;
                }
                // Query-wide environment assumptions stay in diagnostics; only
                // obligations attached to this site can block its edge proof.
                let obligations_outstanding = !site.obligations.is_empty();
                let (proof, obligations_block_proof) = brokk_bifrost_analysis::analyzer::store::resolution_operation::reverse::selected_reverse_proof(
                    site.certain && !site.potential && !site.undecided,
                    obligations_outstanding,
                );
                if obligations_block_proof
                    && !reasons
                        .contains(&EdgeIncompleteReason::InverseIndexQueryObligationsOutstanding)
                {
                    reasons.push(EdgeIncompleteReason::InverseIndexQueryObligationsOutstanding);
                }
                let range = projected.state.range(site.start, site.end);
                let owner = python.enclosing_code_unit(&file, &range);
                let owner_relation =
                    classify_owner_relation(python, owner.as_ref(), &target.target);
                let mut edge = ReferenceEdgeRow {
                    dispatch_extensibility: None,
                    site: EdgeSite {
                        site_kind: None,
                        file: file.clone(),
                        range,
                        ast_id: classifier.ast_id(site.start, site.end),
                        enclosing: owner,
                    },
                    target: target.target.clone(),
                    reference_kind: classifier.classify_reference_facets(
                        site.start,
                        site.end,
                        &target.target,
                    ),
                    proof,
                    ambiguous_candidate: false,
                    usage_kind: if classifier
                        .is_import_binding_reference(&file, site.start, site.end)
                    {
                        UsageHitKind::Import
                    } else if site.receiver_origins.iter().any(|origin| {
                        fact_reference_receiver_channels(Some(*origin)).includes_self_receiver()
                    }) {
                        UsageHitKind::SelfReceiver
                    } else {
                        UsageHitKind::Reference
                    },
                    site_class: SiteClass::UseSite,
                    owner_relation,
                    provenance: EdgeProvenance::Inverse,
                    generation,
                };
                edge.classify_target_self_reference(&definition_spans);
                edges.push(edge);
            }
        }
        #[cfg(test)]
        if CANCEL_AFTER_PROJECTION.with(|flag| flag.replace(false)) {
            cancellation.cancel();
        }
        if cancellation.is_cancelled()
            && !reasons
                .iter()
                .any(|reason| matches!(reason, EdgeIncompleteReason::Cancelled))
        {
            reasons.push(EdgeIncompleteReason::Cancelled);
        }
        answers.push((
            target.target,
            EdgeDerivationResult {
                edges,
                completeness: if reasons.is_empty() {
                    EdgeCompleteness::Complete
                } else {
                    EdgeCompleteness::Incomplete { reasons }
                },
                advisory_inactive_cfg_sites: Vec::new(),
                provenance: EdgeProvenance::Inverse,
                generation,
            },
        ));
    }
    Ok(PythonReverseProjection {
        targets: answers,
        query_obligations: result.query_obligations,
    })
}

pub(super) fn open_failure(open: PythonNativeOpen<'_>) -> SelectedInverseFailure {
    match open {
        PythonNativeOpen::Unavailable {
            kind: "native_stale",
            message,
        } => SelectedInverseFailure::Stale(format!("native_stale: {message}")),
        PythonNativeOpen::Unavailable { kind, message } => {
            SelectedInverseFailure::Unavailable(format!("{kind}: {message}"))
        }
        PythonNativeOpen::Cancelled => SelectedInverseFailure::Cancelled,
        PythonNativeOpen::Ready(_) => unreachable!("ready request is not a failure"),
    }
}

struct PythonInverseAdapter {
    python: Box<PythonAnalyzer>,
}
impl SelectedInverseAdapter for PythonInverseAdapter {
    fn admit(
        analyzer: &dyn IAnalyzer,
        cancellation: &CancellationToken,
    ) -> std::result::Result<(u64, Self), SelectedInverseFailure> {
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).ok_or_else(|| {
            SelectedInverseFailure::Unavailable("selected Python analyzer unavailable".into())
        })?;
        match open_python_native_request(python, cancellation)
            .map_err(|error| SelectedInverseFailure::from_store_error(&error, cancellation))?
        {
            PythonNativeOpen::Ready(_) => {}
            other => return Err(open_failure(other)),
        }
        Ok((
            python.inner.project().analysis_generation(),
            Self {
                python: Box::new(python.clone()),
            },
        ))
    }
    fn current_generation(&self) -> u64 {
        self.python.inner.project().analysis_generation()
    }
    fn query(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<EdgeDerivationResult>, SelectedInverseFailure> {
        let python = &self.python;
        let request = match open_python_native_request(python, cancellation)
            .map_err(|error| SelectedInverseFailure::from_store_error(&error, cancellation))?
        {
            PythonNativeOpen::Ready(request) => request,
            other => return Err(open_failure(other)),
        };
        let files = python.analyzed_files().into_iter().collect();
        let scope = UsageScanScope::with_cancellation(&files, cancellation);
        let result = (&*request.operation as &dyn PythonSelectedOperation<'_>)
            .python_reverse_targets_in_scope(
                &request.environment,
                std::slice::from_ref(target),
                &scope,
                PythonReverseLimits::default(),
            )
            .map_err(|error| SelectedInverseFailure::from_store_error(&error, cancellation))?;
        if cancellation.is_cancelled() {
            return Err(SelectedInverseFailure::Cancelled);
        }
        if !result.unavailable.is_empty() {
            return Ok(None);
        }
        let projected = project_reverse(python, result, cancellation)
            .map_err(|error| SelectedInverseFailure::from_store_error(&error, cancellation))?;
        Ok(projected.targets.into_iter().next().map(|(_, mut answer)| {
            for obligation in &projected.query_obligations {
                let kind = obligation
                    .split_once(':')
                    .map_or(obligation.as_str(), |(kind, _)| kind);
                if super::query_reason_is_scope(kind) {
                    continue;
                }
                let reason = EdgeIncompleteReason::UsageAnalysisFailed {
                    reason_kind: kind.into(),
                    reason: obligation.clone(),
                };
                match &mut answer.completeness {
                    EdgeCompleteness::Complete => {
                        answer.completeness = EdgeCompleteness::Incomplete {
                            reasons: vec![reason],
                        };
                    }
                    EdgeCompleteness::Incomplete { reasons } => reasons.push(reason),
                }
            }
            answer
        }))
    }
}

pub(super) struct PythonNativeSelectedInverseProvider;
impl SelectedInverseReferenceProvider for PythonNativeSelectedInverseProvider {
    fn build_selected_inverse_index(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&CancellationToken>,
    ) -> SelectedInverseIndexOutcome {
        let cancellation = cancellation.cloned().unwrap_or_default();
        match LazySelectedInverse::<PythonInverseAdapter>::build(analyzer, &cancellation) {
            Ok(index) => SelectedInverseIndexOutcome::Ready(Arc::new(index)),
            Err(failure) => failure.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::Language;
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::{
        PythonSummaryCoverage, PythonUncoveredCause,
    };
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18729: Python reverse wrapped an operational stop as UnsupportedSemantic"
    )]
    fn bounded_reverse_confirmation_reports_budget_reason() {
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("model.py", "def pick(): pass\n")
            .file(
                "client.py",
                "from model import pick\ndef caller():\n    pick()\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        crate::prepare_python_analyzer_for_test(python);
        let file = ProjectFile::new(fixture.root(), "model.py");
        let target = python
            .top_level_declarations(&file)
            .into_iter()
            .find(|unit| unit.short_name() == "pick")
            .unwrap();
        let cancellation = CancellationToken::new();
        let files = python.analyzed_files().into_iter().collect();
        let scope = UsageScanScope::with_cancellation(&files, &cancellation);
        let mut found = None;
        for limit in [8, 16, 32, 64, 128, 256, 512, 1024] {
            let PythonNativeOpen::Ready(request) =
                open_python_native_request(python, &cancellation).unwrap()
            else {
                panic!("native fixture must open")
            };
            let session = ResolutionSession::bounded_with_total_work(
                ReceiverAnalysisBudget::default(),
                limit,
                None,
            );
            let result = request
                .operation
                .python_reverse_targets(
                    &request.environment,
                    std::slice::from_ref(&target),
                    &scope,
                    PythonReverseLimits::default(),
                    &session,
                )
                .unwrap();
            if result.targets.iter().any(|answer| {
                answer
                    .obligations
                    .iter()
                    .any(|label| label.starts_with("python_reverse_resolution_budget_exceeded:"))
            }) {
                found = Some(result);
                break;
            }
        }
        let result = found.expect("a caller confirmation must reach its bounded stop");
        let answer = &result.targets[0];
        let evidence = format!("{:?}", answer.obligations);
        assert!(
            evidence.contains("ReceiverBudgetExhausted"),
            "{}",
            result.render()
        );
        assert!(
            !evidence.contains("UnsupportedSemantic"),
            "{}",
            result.render()
        );
    }

    #[test]
    fn override_chain_skips_closed_base_and_keeps_open_base() {
        use brokk_bifrost_analysis::analyzer::languages::NativeWorkspaceGraphProvider;
        use brokk_bifrost_core::analyzer::model::DispatchExtensibility;

        let fixture = InlineTestProject::with_language(Language::Python)
            .file("model.py", "from typing import final\nclass Closed:\n @final\n def ping(self): pass\nclass Open:\n def ping(self): pass\nclass Child(Closed, Open):\n def ping(self): pass\n")
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let closed = python.definitions("model.Closed.ping").next().unwrap();
        let open = python.definitions("model.Open.ping").next().unwrap();
        let child = python.definitions("model.Child.ping").next().unwrap();
        let metadata = python.signature_metadata(&closed);
        assert!(!metadata.is_empty());
        assert!(
            metadata
                .iter()
                .all(|row| row.dispatch_extensibility() == Some(DispatchExtensibility::Closed))
        );
        let (members, failure) = super::super::native_graph::PythonNativeWorkspaceGraphProvider
            .overridden_methods(python, &child, &CancellationToken::new())
            .unwrap();
        assert!(failure.is_none(), "{failure:?}");
        assert!(!members.contains(&closed), "{members:?}");
        assert!(members.contains(&open), "{members:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: Lane R review found that an undecided candidate demoted a certain site of the same target"
    )]
    fn certain_site_stays_proven_when_another_candidate_is_undecided() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("model.py", "def pick(): pass\n")
            .file(
                "client.py",
                "from model import pick\npick()\ndef candidate(obj, name):\n    return getattr(obj, \"pi\" + name)\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let file = ProjectFile::new(fixture.root(), "model.py");
        let target = python
            .top_level_declarations(&file)
            .into_iter()
            .find(|target| target.short_name() == "pick")
            .unwrap();
        let cancellation = CancellationToken::new();
        let PythonNativeOpen::Ready(request) =
            open_python_native_request(python, &cancellation).unwrap()
        else {
            panic!("native fixture must open");
        };
        let files = python.analyzed_files().into_iter().collect();
        let scope = UsageScanScope::with_cancellation(&files, &cancellation);
        let result = request
            .operation
            .python_reverse_targets(
                &request.environment,
                std::slice::from_ref(&target),
                &scope,
                PythonReverseLimits::default(),
                &ResolutionSession::unbounded(),
            )
            .unwrap();
        assert_eq!(result.targets.len(), 1);
        let answer = &result.targets[0];
        assert!(!answer.complete);
        assert!(answer.sites.iter().any(|site| site.undecided));
        assert!(
            answer.sites.iter().any(|site| {
                site.certain && !site.potential && !site.undecided && !site.excluded
            }),
            "{}",
            result.render()
        );
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(!answer.completeness.is_complete());
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.proof == UsageProof::Proven)
        );
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.proof == UsageProof::Unproven)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: Lane R review found that every unknown-name member operation nominated every target"
    )]
    fn unknown_member_names_do_not_nominate_but_matching_prefixes_do() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "sample.py",
                "def matching(): pass\ndef unrelated(): pass\ndef probe(obj, name):\n    getattr(obj, name)\n    getattr(obj, \"mat\" + name)\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let file = ProjectFile::new(fixture.root(), "sample.py");
        let declarations = python.top_level_declarations(&file);
        let targets = ["matching", "unrelated"].map(|name| {
            declarations
                .iter()
                .find(|target| target.short_name() == name)
                .unwrap()
                .clone()
        });
        let cancellation = CancellationToken::new();
        let PythonNativeOpen::Ready(request) =
            open_python_native_request(python, &cancellation).unwrap()
        else {
            panic!("native fixture must open");
        };
        let files = python.analyzed_files().into_iter().collect();
        let scope = UsageScanScope::with_cancellation(&files, &cancellation);
        let result = request
            .operation
            .python_reverse_targets(
                &request.environment,
                &targets,
                &scope,
                PythonReverseLimits::default(),
                &ResolutionSession::unbounded(),
            )
            .unwrap();
        assert_eq!(result.targets.len(), 2, "both target queries must run");
        let matching = result
            .targets
            .iter()
            .find(|answer| answer.target == targets[0])
            .unwrap();
        assert_eq!(
            matching.sites.len(),
            1,
            "only the matching prefix nominates a site"
        );
        assert!(matching.sites[0].undecided);
        assert!(!matching.sites[0].certain);
        let unrelated = result
            .targets
            .iter()
            .find(|answer| answer.target == targets[1])
            .unwrap();
        assert!(
            unrelated.sites.is_empty(),
            "an unknown name does not reference an unrelated target"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "b3230a984acc: #5658 reverse budget exhaustion lost its named cause"
    )]
    fn scan_stop_retains_unprocessed_targets_and_sites() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("model.py", "class Widget: pass\nclass Other: pass\n")
            .file("a.py", "from model import Widget\nx = Widget()\n")
            .file("b.py", "from model import Widget\ny = Widget()\n")
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let file = ProjectFile::new(fixture.root(), "model.py");
        let declarations = python.top_level_declarations(&file);
        let targets = ["Widget", "Other"].map(|name| {
            declarations
                .iter()
                .find(|target| target.short_name() == name)
                .unwrap()
                .clone()
        });
        let cancellation = CancellationToken::new();
        let PythonNativeOpen::Ready(request) =
            open_python_native_request(python, &cancellation).unwrap()
        else {
            panic!("native fixture must open");
        };
        let files = python.analyzed_files().into_iter().collect();
        let scope = UsageScanScope::with_cancellation(&files, &cancellation);
        let bounded = ResolutionSession::bounded_with_total_work(
            brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget::default(),
            0,
            Some(&cancellation),
        );
        let stopped = request
            .operation
            .python_reverse_targets(
                &request.environment,
                &targets,
                &scope,
                PythonReverseLimits::default(),
                &bounded,
            )
            .unwrap();
        assert!(!stopped.targets[0].complete);
        assert!(
            stopped.targets[0]
                .obligations
                .iter()
                .any(|reason| { reason == "python_reverse_resolution_budget_exceeded:total_work" })
        );
        let session = ResolutionSession::unbounded();
        let result = request
            .operation
            .python_reverse_targets(
                &request.environment,
                &targets,
                &scope,
                PythonReverseLimits { max_sites: 1 },
                &session,
            )
            .unwrap();
        assert_eq!(result.targets.len(), 1, "first target must actually run");
        assert_eq!(
            result.targets[0]
                .sites
                .iter()
                .filter(|site| !site.excluded)
                .count(),
            1
        );
        assert!(!result.targets[0].complete);
        assert!(result.nominated_paths.iter().any(|path| path == "a.py"));
        assert!(result.nominated_paths.iter().any(|path| path == "b.py"));
        assert_eq!(result.unprocessed.len(), 1);
        assert_eq!(result.unprocessed[0].target, targets[1]);
        assert_eq!(result.unprocessed[0].reason, "python_reverse_scan_limit");
        let projected = project_reverse(python, result, &cancellation).unwrap();
        assert_eq!(projected.query_obligations.len(), 1);
        let answers = projected.targets;
        assert_eq!(answers.len(), 2);
        assert!(
            answers
                .iter()
                .all(|(_, answer)| !answer.completeness.is_complete())
        );
        let (_, answer) = answers
            .iter()
            .find(|(target, _)| target == &targets[0])
            .unwrap();
        assert!(!answer.edges.is_empty());
        assert_eq!(answer.edges.len(), 1);
        let (_, unprocessed) = answers
            .iter()
            .find(|(target, _)| target == &targets[1])
            .unwrap();
        assert!(unprocessed.edges.is_empty());
        let EdgeCompleteness::Incomplete { reasons } = &unprocessed.completeness else {
            panic!("an unprocessed target must be incomplete");
        };
        assert!(
            matches!(
                reasons.as_slice(),
                [EdgeIncompleteReason::UsageAnalysisFailed { reason_kind, reason }]
                    if reason_kind == "python_reverse_target_unprocessed"
                        && reason == "python_reverse_scan_limit"
            ),
            "{reasons:?}"
        );
    }

    /// What a reverse query for `model.pick` reports after unsaved edits.
    struct EditedReverse {
        coverage: PythonSummaryCoverage,
        obligations: Vec<String>,
        /// Paths of every retained (not excluded) site, sorted.
        sites: Vec<String>,
    }

    fn pick_fixture() -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::with_language(Language::Python)
            .file("model.py", "def pick(): pass\n")
            .file(
                "client.py",
                "from model import pick\ndef run():\n    pick()\n",
            )
            .file(
                "other.py",
                "from model import pick\ndef run():\n    pick()\n",
            )
            .build()
    }

    fn reverse_pick(workspace: &WorkspaceAnalyzer, root: &std::path::Path) -> EditedReverse {
        crate::prepare_python_workspace_for_test(workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .top_level_declarations(&ProjectFile::new(root, "model.py"))
            .into_iter()
            .find(|target| target.short_name() == "pick")
            .unwrap();
        let cancellation = CancellationToken::new();
        let PythonNativeOpen::Ready(request) =
            open_python_native_request(python, &cancellation).unwrap()
        else {
            panic!("native fixture must open");
        };
        let files = python.analyzed_files().into_iter().collect();
        let scope = UsageScanScope::with_cancellation(&files, &cancellation);
        let result = request
            .operation
            .python_reverse_targets(
                &request.environment,
                std::slice::from_ref(&target),
                &scope,
                PythonReverseLimits::default(),
                &ResolutionSession::unbounded(),
            )
            .unwrap();
        let answer = &result.targets[0];
        let mut sites = answer
            .sites
            .iter()
            .filter(|site| !site.excluded)
            .map(|site| site.path.clone())
            .collect::<Vec<_>>();
        sites.sort();
        sites.dedup();
        EditedReverse {
            coverage: request.environment.coverage.clone(),
            obligations: answer.obligations.clone(),
            sites,
        }
    }

    fn mentions(answer: &EditedReverse, label: &str) -> bool {
        answer
            .obligations
            .iter()
            .any(|obligation| obligation.contains(label))
    }

    #[test]
    fn removed_path_keeps_the_mask_obligation() {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationInput;
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionOverlayMask,
        };
        let fixture = pick_fixture();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::new();
        let mut environment = {
            let PythonNativeOpen::Ready(request) =
                open_python_native_request(python, &cancellation).unwrap()
            else {
                panic!("native fixture must open")
            };
            request.environment
        };
        let snapshots = python.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let masks = [SelectedResolutionOverlayMask::removal(
            "python",
            "client.py",
        )];
        let input = SelectedResolutionOperationInput::new(
            python.inner.project(),
            python.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &masks,
        )
        .with_analyzer(python)
        .with_python_summaries_ready();
        let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                python.inner.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("removal selection must open")
        };
        environment.coverage = operation
            .python_summary_coverage(environment.summary)
            .unwrap();
        assert_eq!(
            environment.coverage.uncovered(),
            [("client.py".to_owned(), PythonUncoveredCause::Removed)]
        );
        assert_eq!(environment.coverage.unusable(), [("client.py", "removed")]);
        let target = python
            .top_level_declarations(&fixture.file("model.py"))
            .into_iter()
            .find(|target| target.short_name() == "pick")
            .unwrap();
        let files = python.analyzed_files().into_iter().collect();
        let scope = UsageScanScope::with_cancellation(&files, &cancellation);
        let result = operation
            .python_reverse_targets(
                &environment,
                &[target],
                &scope,
                PythonReverseLimits::default(),
                &ResolutionSession::unbounded(),
            )
            .unwrap();
        assert!(!result.targets[0].complete);
        assert!(
            result.targets[0]
                .obligations
                .iter()
                .any(|reason| reason.contains("python_summary_uncovered:client.py:removed")),
            "{:?}",
            result.targets[0].obligations
        );
    }

    /// Definition of the `pick()` call in `client.py` after unsaved edits:
    /// (targets, binding is complete, named reason details).
    /// The product definition entry for the `pick()` call in `client.py`.
    /// The store-level definition answer for the last `needle` in `client.py` after
    /// unsaved edits of other files: (binding complete, keyword outcome,
    /// selected external imports, definitions).
    // Another file's new surface leaves the summary stale for every consumer.

    #[test]
    fn refreshing_the_edited_file_recovers_summary_coverage() {
        let fixture = pick_fixture();
        let base =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&base);
        let before = reverse_pick(&base, fixture.root());
        assert!(before.coverage.unusable().is_empty());
        let edited = "from model import pick\ndef run():\n    pick()\ndef added(): pass\n";
        std::fs::write(fixture.file("client.py").abs_path(), edited).unwrap();
        let refreshed = base.update(&std::collections::BTreeSet::from([
            fixture.file("client.py")
        ]));
        let after = reverse_pick(&refreshed, fixture.root());
        assert!(after.coverage.unusable().is_empty());
        assert!(!mentions(&after, "python_summary_uncovered"));
        assert_eq!(after.sites, before.sites);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: rescued override sites exceeded the reverse site cap without truncation"
    )]
    fn rescued_override_sites_charge_the_site_limit() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Base:\n    def run(self):\n        self.ping()\n        self.ping()\n\n    def ping(self):\n        pass\n\n\nclass Derived(Base):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Derived.ping")
            .next()
            .expect("Derived.ping is indexed");
        let cancellation = CancellationToken::new();
        let PythonNativeOpen::Ready(request) =
            open_python_native_request(python, &cancellation).unwrap()
        else {
            panic!("native fixture must open");
        };
        let files = python.analyzed_files().into_iter().collect();
        let scope = UsageScanScope::with_cancellation(&files, &cancellation);
        let result = request
            .operation
            .python_reverse_targets(
                &request.environment,
                std::slice::from_ref(&target),
                &scope,
                PythonReverseLimits { max_sites: 1 },
                &ResolutionSession::unbounded(),
            )
            .unwrap();
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
            panic!("a truncated rescue must stay incomplete");
        };
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                EdgeIncompleteReason::UsageAnalysisFailed { reason_kind, .. }
                    if reason_kind == "python_reverse_scan_limit"
            )),
            "{reasons:?}"
        );

        // A declaration token of the bound base method must not consume the
        // only slot. With the definition filter applied before charging, the
        // real self call keeps the slot and the answer stays complete.
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Base:\n    def run(self):\n        self.ping()\n\n    def ping(self):\n        pass\n\n\nclass Derived(Base):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Derived.ping")
            .next()
            .expect("Derived.ping is indexed");
        let cancellation = CancellationToken::new();
        let PythonNativeOpen::Ready(request) =
            open_python_native_request(python, &cancellation).unwrap()
        else {
            panic!("native fixture must open");
        };
        let files = python.analyzed_files().into_iter().collect();
        let scope = UsageScanScope::with_cancellation(&files, &cancellation);
        let result = request
            .operation
            .python_reverse_targets(
                &request.environment,
                std::slice::from_ref(&target),
                &scope,
                PythonReverseLimits { max_sites: 1 },
                &ResolutionSession::unbounded(),
            )
            .unwrap();
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(
            answer.completeness.is_complete(),
            "a definition token must not truncate the real candidate: {answer:?}"
        );
        assert_eq!(answer.edges.len(), 1, "the real self call is retained");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: declaration-range lookup ran once per call site instead of once per definition"
    )]
    fn declaration_ranges_are_memoized_per_relevant_definition() {
        let mut source =
            String::from("class Base:\n    def ping(self):\n        pass\n\n    def run(self):\n");
        for _ in 0..100 {
            source.push_str("        self.ping()\n");
        }
        for index in 0..200 {
            source.push_str(&format!("    def filler_{index}(self):\n        pass\n"));
        }
        source.push_str("\n\nclass Derived(Base):\n    def ping(self):\n        pass\n");
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("model.py", &source)
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let derived = python
            .definitions("model.Derived.ping")
            .next()
            .expect("Derived.ping is indexed");
        let base = python
            .definitions("model.Base.ping")
            .next()
            .expect("Base.ping is indexed");
        let cancellation = CancellationToken::new();
        let PythonNativeOpen::Ready(request) =
            open_python_native_request(python, &cancellation).unwrap()
        else {
            panic!("native fixture must open");
        };
        let files = python.analyzed_files().into_iter().collect();
        let scope = UsageScanScope::with_cancellation(&files, &cancellation);

        take_declaration_range_lookups();
        let result = request
            .operation
            .python_reverse_targets(
                &request.environment,
                std::slice::from_ref(&derived),
                &scope,
                PythonReverseLimits::default(),
                &ResolutionSession::unbounded(),
            )
            .unwrap();
        let projected = project_reverse(python, result, &cancellation).unwrap();
        assert_eq!(
            take_declaration_range_lookups(),
            1,
            "one declaration-range lookup for the one distinct relevant definition"
        );
        let (_, answer) = &projected.targets[0];
        assert_eq!(answer.edges.len(), 100, "every call site is retained");

        let result = request
            .operation
            .python_reverse_targets(
                &request.environment,
                std::slice::from_ref(&base),
                &scope,
                PythonReverseLimits::default(),
                &ResolutionSession::unbounded(),
            )
            .unwrap();
        let _projected = project_reverse(python, result, &cancellation).unwrap();
        assert_eq!(
            take_declaration_range_lookups(),
            0,
            "a target with no override chain parses no file for ranges"
        );
    }

    fn synthetic_reverse_result(
        target: CodeUnit,
        bound_targets: Vec<CodeUnit>,
    ) -> PythonNativeReverseResult {
        PythonNativeReverseResult {
            site_limit: 100,
            nominated_paths: Vec::new(),
            query_obligations: Vec::new(),
            targets: vec![PythonNativeReverseTarget {
                target,
                authored_definitions: 1,
                sites: vec![PythonNativeReverseSite {
                    path: "model.py".to_owned(),
                    start: 10,
                    end: 20,
                    certain: false,
                    potential: false,
                    excluded: true,
                    undecided: false,
                    receiver_origins: Vec::new(),
                    obligations: Vec::new(),
                    bound_targets,
                }],
                complete: true,
                obligations: Vec::new(),
                confirmation_sql: None,
                confirmation_elapsed: std::time::Duration::default(),
                receipt: String::new(),
                required_context_count: 0,
            }],
            unavailable: Vec::new(),
            unprocessed: Vec::new(),
            inventory: String::new(),
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: an undecidable excluded site under an unresolved base must stay incomplete"
    )]
    fn unresolved_base_undecided_excluded_site_stays_incomplete() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Known:\n    def ping(self):\n        pass\n\n\nclass Child(MissingBase):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, Vec::new());
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(!answer.completeness.is_complete(), "{answer:?}");
        let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
            unreachable!("checked incomplete");
        };
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                EdgeIncompleteReason::UsageAnalysisFailed { reason, .. }
                    if reason.contains("model.py:10..20") && reason.contains("MissingBase")
            )),
            "{reasons:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: a workspace base after an external base must still rescue its binding"
    )]
    fn partial_chain_rescues_workspace_base_after_external_stop() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "import somepkg\n\n\nclass Local:\n    def ping(self):\n        pass\n\n\nclass Child(somepkg.Base, Local):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let local = python
            .definitions("model.Local.ping")
            .next()
            .expect("Local.ping is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, vec![local]);
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(answer.completeness.is_complete(), "{answer:?}");
        assert_eq!(answer.edges.len(), 1, "{answer:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: a workspace base before an external base must still rescue its binding"
    )]
    fn partial_chain_rescues_workspace_base_before_external_stop() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "import somepkg\n\n\nclass Local:\n    def ping(self):\n        pass\n\n\nclass Child(Local, somepkg.Base):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let local = python
            .definitions("model.Local.ping")
            .next()
            .expect("Local.ping is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, vec![local]);
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(answer.completeness.is_complete(), "{answer:?}");
        assert_eq!(answer.edges.len(), 1, "{answer:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: the partial walk issued one hierarchy request and shared one visit budget"
    )]
    fn partial_walk_uses_one_hierarchy_request() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "import somepkg\n\n\nclass Left:\n    def ping(self):\n        pass\n\n\nclass Right:\n    def ping(self):\n        pass\n    def other(self):\n        pass\n\n\nclass Child(somepkg.Base, Left, Right):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let right = python
            .definitions("model.Right.ping")
            .next()
            .expect("Right.ping is indexed");
        let cancellation = CancellationToken::new();
        let _ = super::super::native_graph::take_override_hierarchy_requests();
        let result = synthetic_reverse_result(target, vec![right]);
        let projected = project_reverse(python, result, &cancellation).unwrap();
        assert_eq!(
            super::super::native_graph::take_override_hierarchy_requests(),
            1,
            "the partial walk must not issue a fresh hierarchy request per base"
        );
        let (_, answer) = &projected.targets[0];
        assert!(answer.completeness.is_complete(), "{answer:?}");
        assert_eq!(answer.edges.len(), 1, "{answer:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: cancellation during classification must keep the target and its reason"
    )]
    fn cancelled_mid_classification_keeps_the_target() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Child:\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let cancellation = CancellationToken::new();
        super::super::native_graph::cancel_after_next_hierarchy();
        let result = synthetic_reverse_result(target, Vec::new());
        let projected = project_reverse(python, result, &cancellation).unwrap();
        assert_eq!(projected.targets.len(), 1, "the target must not be dropped");
        let (_, answer) = &projected.targets[0];
        let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
            panic!("cancelled classification must stay incomplete: {answer:?}");
        };
        assert!(
            reasons
                .iter()
                .any(|reason| matches!(reason, EdgeIncompleteReason::Cancelled)),
            "{reasons:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: an MRO Python rejects contributes no partial chain"
    )]
    fn rejected_mro_queues_no_bases() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Base:\n    def ping(self):\n        pass\n\n\nclass Child(Base, Base):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let base = python
            .definitions("model.Base.ping")
            .next()
            .expect("Base.ping is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, vec![base]);
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(!answer.completeness.is_complete(), "{answer:?}");
        assert!(answer.edges.is_empty(), "{answer:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: a decorated base past an unresolved base is a stop, not a chain member"
    )]
    fn decorated_base_is_not_rescued() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class MissingBase:\n    pass\n\n\n@unknown_deco\nclass Decorated:\n    def method(self):\n        pass\n\n\nclass Child(Missing, Decorated):\n    def method(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.method")
            .next()
            .expect("Child.method is indexed");
        let decorated = python
            .definitions("model.Decorated.method")
            .next()
            .expect("Decorated.method is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, vec![decorated]);
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(!answer.completeness.is_complete(), "{answer:?}");
        assert!(answer.edges.is_empty(), "{answer:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: duplicate resolved direct bases are rejected before any rescue"
    )]
    fn duplicate_resolved_direct_base_queues_no_bases() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Base:\n    def ping(self):\n        pass\n\n\nclass Child(MissingBase, Base, Base):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let base = python
            .definitions("model.Base.ping")
            .next()
            .expect("Base.ping is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, vec![base]);
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(!answer.completeness.is_complete(), "{answer:?}");
        assert!(answer.edges.is_empty(), "{answer:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16882: intrinsic duplicate bases after an unresolved operand prevent reverse rescue"
    )]
    fn duplicate_intrinsic_base_queues_no_bases() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("model.py", "class Local:\n    def ping(self): pass\nclass Child(Missing, Local, object, object):\n    def ping(self): pass\n")
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python.definitions("model.Child.ping").next().unwrap();
        let base = python.definitions("model.Local.ping").next().unwrap();
        let result = synthetic_reverse_result(target, vec![base]);
        let projected = project_reverse(python, result, &CancellationToken::new()).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(!answer.completeness.is_complete(), "{answer:?}");
        assert!(answer.edges.is_empty(), "{answer:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: cancellation after the walk branch must still cancel the target"
    )]
    fn cancellation_after_override_read_still_cancels() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Child:\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let cancellation = CancellationToken::new();
        cancel_before_publish();
        let mut result = synthetic_reverse_result(target, Vec::new());
        result.targets[0].sites.clear();
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
            panic!("cancelled target must stay incomplete: {answer:?}");
        };
        assert!(
            reasons
                .iter()
                .any(|reason| matches!(reason, EdgeIncompleteReason::Cancelled)),
            "{reasons:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: a target emits one bounded, sorted undecided-site diagnostic"
    )]
    fn undecided_sites_are_one_bounded_reason() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Child(Missing):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let cancellation = CancellationToken::new();
        let mut result = synthetic_reverse_result(target, Vec::new());
        result.targets[0].sites = (0..300)
            .map(|index| (index * 137) % 300)
            .map(|index| PythonNativeReverseSite {
                path: "model.py".to_owned(),
                start: index * 2,
                end: index * 2 + 1,
                certain: false,
                potential: false,
                excluded: true,
                undecided: false,
                receiver_origins: Vec::new(),
                obligations: Vec::new(),
                bound_targets: Vec::new(),
            })
            .collect();
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
            panic!("many undecided sites must stay incomplete: {answer:?}");
        };
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        let EdgeIncompleteReason::UsageAnalysisFailed { reason, .. } = &reasons[0] else {
            panic!("unexpected reason: {reasons:?}");
        };
        assert!(reason.contains("count=300"), "{reason}");
        assert!(reason.contains("elided=44"), "{reason}");
        assert_eq!(
            reason.matches("model.py:").count(),
            MAX_NAVIGATION_TARGETS_PER_RESULT,
            "{reason}"
        );
        let first = reason.find("model.py:0..1").expect("first sorted location");
        let last = reason
            .find("model.py:510..511")
            .expect("last shown sorted location");
        assert!(first < last, "{reason}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#16647: a replaced generic class must queue no bases")]
    fn replaced_generic_owner_queues_no_bases() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Base:\n    def method(self):\n        pass\n\n\n@unknown_deco\nclass Child[T](Base):\n    def method(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.method")
            .next()
            .expect("Child.method is indexed");
        let base = python
            .definitions("model.Base.method")
            .next()
            .expect("Base.method is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, vec![base]);
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(!answer.completeness.is_complete(), "{answer:?}");
        assert!(answer.edges.is_empty(), "{answer:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: cancellation after edge projection must not publish complete"
    )]
    fn cancellation_after_projection_still_cancels() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Child:\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let cancellation = CancellationToken::new();
        cancel_after_projection();
        let result = synthetic_reverse_result(target, Vec::new());
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
            panic!("cancelled after projection must stay incomplete: {answer:?}");
        };
        assert!(
            reasons
                .iter()
                .any(|reason| matches!(reason, EdgeIncompleteReason::Cancelled)),
            "{reasons:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: an unsupported class decorator leaves its authored bases unproven"
    )]
    fn unsupported_class_decorator_does_not_prove_bases() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Base:\n    def ping(self):\n        pass\n\n\n@unknown_deco\nclass Child(Base):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let base = python
            .definitions("model.Base.ping")
            .next()
            .expect("Base.ping is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, vec![base]);
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(!answer.completeness.is_complete(), "{answer:?}");
        assert!(answer.edges.is_empty(), "{answer:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: cancellation is checked even without an excluded site"
    )]
    fn cancelled_complete_target_stays_cancelled() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Child:\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut result = synthetic_reverse_result(target, Vec::new());
        result.targets[0].sites.clear();
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
            panic!("a cancelled target must stay incomplete: {answer:?}");
        };
        assert!(
            reasons
                .iter()
                .any(|reason| matches!(reason, EdgeIncompleteReason::Cancelled)),
            "{reasons:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: an unsupported base expression keeps a workspace binding incomplete"
    )]
    fn unsupported_base_expression_taints_workspace_binding() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Known:\n    def ping(self):\n        pass\n\n\ndef make_base():\n    pass\n\n\nclass Child(make_base()):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let known = python
            .definitions("model.Known.ping")
            .next()
            .expect("Known.ping is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, vec![known]);
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(!answer.completeness.is_complete(), "{answer:?}");
        let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
            unreachable!("checked incomplete");
        };
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                EdgeIncompleteReason::UsageAnalysisFailed { reason, .. }
                    if reason.contains("locations=[model.py:10..20]")
                        && reason.contains("leaves no proven bases")
            )),
            "{reasons:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: an unresolved local base keeps a workspace binding incomplete"
    )]
    fn unresolved_base_taints_workspace_binding() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Known:\n    def ping(self):\n        pass\n\n\nclass Child(Known, MissingBase):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let known = python
            .definitions("model.Known.ping")
            .next()
            .expect("Known.ping is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, vec![known]);
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(answer.completeness.is_complete(), "{answer:?}");
        assert_eq!(answer.edges.len(), 1, "{answer:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: an external binding through an unresolved external base stays incomplete"
    )]
    fn external_binding_through_external_base_stays_incomplete() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "import somepkg\n\n\nclass Child(somepkg.Cls):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let cancellation = CancellationToken::new();
        let result = synthetic_reverse_result(target, Vec::new());
        let projected = project_reverse(python, result, &cancellation).unwrap();
        let (_, answer) = &projected.targets[0];
        assert!(!answer.completeness.is_complete(), "{answer:?}");
        let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
            unreachable!("checked incomplete");
        };
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                EdgeIncompleteReason::UsageAnalysisFailed { reason, .. }
                    if reason.contains("somepkg.Cls") && reason.contains("elided=0")
            )),
            "{reasons:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16647: a stopped MRO walk must keep the target incomplete"
    )]
    fn override_walk_propagates_visit_limit() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Base1:\n    def ping(self):\n        pass\n    def a(self):\n        pass\n    def b(self):\n        pass\n    def c(self):\n        pass\n    def d(self):\n        pass\n\n\nclass Base2:\n    def ping(self):\n        pass\n    def e(self):\n        pass\n\n\nclass Child(Base1, Base2):\n    def ping(self):\n        pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let target = python
            .definitions("model.Child.ping")
            .next()
            .expect("Child.ping is indexed");
        let cancellation = CancellationToken::new();
        // Child has 1 declaration and Base1 has 5, so the single-parent walk
        // (which stops at Base1) fits the limit; the full-MRO walk charges
        // Base1 + Base2 (7) and stops. The excluded site binds Base2, which is
        // outside the known chain, so the stopped walk keeps the answer
        // incomplete.
        let base2 = python
            .definitions("model.Base2.ping")
            .next()
            .expect("Base2.ping is indexed");
        let result = synthetic_reverse_result(target, vec![base2]);
        super::super::hierarchy::set_python_member_visit_limit_for_test(Some(6));
        let projected = project_reverse(python, result, &cancellation).unwrap();
        super::super::hierarchy::set_python_member_visit_limit_for_test(None);
        let (_, answer) = &projected.targets[0];
        let EdgeCompleteness::Incomplete { reasons } = &answer.completeness else {
            panic!("a stopped override walk must keep the target incomplete");
        };
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                EdgeIncompleteReason::UsageAnalysisFailed { reason_kind, reason }
                    if reason_kind == "method_override_limit"
                        && reason.contains("visit limit")
                        && reason.contains("known chain ends at model.Base1.ping")
            )),
            "{reasons:?}"
        );
    }
}
