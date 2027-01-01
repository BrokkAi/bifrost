//! Trial-only selected Go hierarchy adapter.
use brokk_bifrost_analysis::analyzer::operation::go::GoSelectedOperation;
use brokk_bifrost_analysis::analyzer::operation::go::GoSelectedOperationExt;

use super::GoAnalyzer;
use brokk_bifrost_analysis::CodeUnitIndex;
use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
use brokk_bifrost_analysis::analyzer::i_analyzer::{
    QueryReadReceipt, scope_filter_descendant_answer,
};
use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_hierarchy::{
    GoForwardEmptyInterfaceScan, go_hierarchy_reasons_have_terminal_stop,
};
use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::{
    GoHierarchyDefinitionMatch, GoHierarchyHydration, SelectedNativeDefinition,
};
use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
    FullSelectedOperation, SelectedOperationOpenOutcome, SelectedResolutionOperationInput,
};
use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
    SelectedResolutionLanguage, SelectedResolutionStale, SelectedResolutionUnavailable,
};
use brokk_bifrost_analysis::analyzer::store::{Result, StoreError};
use brokk_bifrost_analysis::analyzer::usages::member_family::{
    MemberFamilyAnswer, MemberFamilyCompleteness,
};
use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_core::analyzer::capabilities::{
    Cancelled, DescendantIndexScope, HierarchyAnswer, HierarchyOpenReason, HierarchyQuery,
    MemberFamilyAncestors,
};
use brokk_bifrost_core::analyzer::model::{CodeUnit, Language};
use brokk_bifrost_core::analyzer::structural::resolution::{
    MemberFamilyCapability, MemberFamilyOutcome, MemberFamilyReason,
};
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_core::analyzer::usages::resolution_session::{
    BoundedResolution, ResolutionSession,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use std::collections::HashMap;

#[cfg(test)]
mod publication_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::TypeHierarchyProvider;
    use brokk_bifrost_core::analyzer::model::Language;

    #[test]
    fn publication_after_reused_summary_and_disabled_route() {
        const CHILD: &str = "BIFROST_G4_PUBLICATION_CHILD";
        if let Some(mode) = std::env::var_os(CHILD) {
            let trial = mode == "on";
            let fixture = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/g4\n\ngo 1.22\n")
                .file(
                    "types.go",
                    "package g4\ntype T struct{}\nfunc (T) M() {}\ntype I interface { M() }\n",
                )
                .build();
            let go = GoAnalyzer::new(fixture.project_dyn());
            super::super::persist_live_go_sources_for_test(&go);
            let snapshot = go.selected_snapshot_for_test().expect("snapshot");
            let base = go.native_context_base_profile().expect("base profile");
            let store_api = go.inner.analyzer_store();
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                store_api.as_ref(),
            );
            let contexts = store_api
                .go_contexts_for_file(&snapshot, &base, "types.go")
                .expect("contexts");
            assert!(!contexts.is_empty());
            let token = CancellationToken::new();
            let mut reused = 0;
            for (context, profile) in contexts {
                let report = store
                .reconcile_unit_summaries_batch(
                    &snapshot,
                    brokk_bifrost_analysis::analyzer::store::go_unit_summaries::GoUnitSummaries {
                        context_id: context.context_id,
                        profile,
                    },
                    &token,
                )
                .expect("repeat reconciliation");
                assert_eq!(report.derived, 0, "repeat must not derive a summary");
                assert_eq!(
                    report.certificate_checks, 0,
                    "reuse must go through the batch lookup"
                );
                reused += report.unchanged;
            }
            assert!(reused > 0, "the repeated summary must be reused");
            let root = go
                .declarations(&fixture.file("types.go"))
                .into_iter()
                .find(|unit| unit.identifier() == "T")
                .expect("type T");
            let before = store.go_hierarchy_writer_jobs_for_test();
            let mut ran = false;
            go.with_hierarchy_query(&mut |query| {
                ran = true;
                let _answer = query.direct_ancestors(&root);
            });
            assert!(ran);
            let after = store.go_hierarchy_writer_jobs_for_test();
            assert_eq!(after - before, usize::from(trial));
            go.with_hierarchy_query(&mut |query| {
                let _answer = query.direct_ancestors(&root);
            });
            assert_eq!(store.go_hierarchy_writer_jobs_for_test(), after);
        } else {
            for trial in [true, false] {
                let mut child =
                    std::process::Command::new(std::env::current_exe().expect("test executable"));
                child.args(["--exact", "analyzer::go::native_hierarchy::publication_tests::publication_after_reused_summary_and_disabled_route", "--nocapture"]);
                if trial {
                    child
                        .env(CHILD, "on")
                        .env("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1");
                } else {
                    child
                        .env(CHILD, "off")
                        .env_remove("BIFROST_TRIAL_NATIVE_GO_HIERARCHY");
                }
                let status = child.status().expect("selector child");
                assert!(
                    status.success(),
                    "selector child trial={trial} failed: {status}"
                );
            }
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (assertions about published surface rows); must not produce answers"
    )]
    fn cancellation_after_publication_returns_stopped() {
        const CHILD: &str = "BIFROST_G4_CANCEL_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "analyzer::go::native_hierarchy::publication_tests::cancellation_after_publication_returns_stopped", "--nocapture"])
                .env(CHILD, "1")
                .env("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1")
                .status().unwrap();
            assert!(status.success());
        } else {
            let fixture = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/cancel\n\ngo 1.22\n")
                .file("a.go", "package cancel\ntype A struct{}\n")
                .file("b.go", "package cancel\ntype B struct{}\n")
                .build();
            let go = GoAnalyzer::new(fixture.project_dyn());
            super::super::persist_live_go_sources_for_test(&go);
            let root = go
                .declarations(&fixture.file("a.go"))
                .into_iter()
                .find(|unit| unit.identifier() == "A")
                .unwrap();
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                go.inner.analyzer_store().as_ref(),
            );
            brokk_bifrost_analysis::analyzer::store::surface_relations::cancel_go_hierarchy_after_first_commit_for_test();
            let mut answer = None;
            go.with_hierarchy_query(&mut |query| answer = Some(query.direct_ancestors(&root)));
            assert!(answer.unwrap().open.iter().any(|reason| matches!(
                reason,
                HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
            )));
            let conn = store.read_conn().unwrap();
            let digest = brokk_bifrost_analysis::analyzer::store::surface_relations::list_digest(
                brokk_bifrost_analysis::analyzer::store::surface_relations::GO_HIERARCHY_RELATIONS,
            );
            let count: i64 = conn
                .query_row(
                    "SELECT count(*) FROM surface_sets WHERE list_digest=?1",
                    [digest.as_slice()],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "the first blob commits before cancellation");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: post-scan soft deadline in read_member_family must truncate both directions and exit the context loop"
    )]
    fn member_family_post_scan_soft_deadline_truncates_both_directions_and_stops_contexts() {
        use brokk_bifrost_analysis::analyzer::store::go_package_context::{
            GoInputObservationOutcome, profile_digest,
        };

        let fixture = InlineTestProject::with_language(Language::Go)
            .file("owner/go.mod", "module example.test/owner\n\ngo 1.22\n")
            .file(
                "owner/lib.go",
                "package owner\ntype T struct{}\nfunc (T) M() {}\ntype I interface { M() }\n",
            )
            .file(
                "consumer/go.mod",
                "module example.test/consumer\n\ngo 1.22\n\nrequire example.test/owner v0.0.0\nreplace example.test/owner => ../owner\n",
            )
            .file(
                "consumer/use.go",
                "package consumer\nimport \"example.test/owner\"\nfunc Use(i owner.I) { i.M() }\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        super::super::persist_live_go_sources_for_test(&analyzer);
        let token = CancellationToken::new();
        let snapshot = analyzer.selected_snapshot_for_test().expect("snapshot");
        let store = analyzer.inner.analyzer_store();
        let concrete_store =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let inputs = [
            ("owner/go.mod", "module example.test/owner\n\ngo 1.22\n"),
            (
                "consumer/go.mod",
                "module example.test/consumer\n\ngo 1.22\n\nrequire example.test/owner v0.0.0\nreplace example.test/owner => ../owner\n",
            ),
        ]
        .into_iter()
        .map(|(path, source)| (std::path::PathBuf::from(path), source.to_owned()))
        .collect::<Vec<_>>();
        let domains =
            brokk_bifrost_go::package_discovery::go_discovery_domains(fixture.root(), &inputs)
                .expect("domains");
        assert_eq!(domains.len(), 2, "{domains:?}");
        for domain in domains {
            let GoInputObservationOutcome::Ready(before) = concrete_store
                .observe_go_context_inputs(&snapshot, analyzer.project(), &token)
                .expect("observe inputs")
            else {
                panic!("inputs unavailable");
            };
            let config = &analyzer.inner.analyzer_config().go;
            let env = super::super::dependency_discovery::domain_environment(
                config,
                analyzer.project(),
                &domain,
                &token,
            )
            .expect("Go environment");
            let discovery = super::super::dependency_discovery::discover_domain(
                config,
                analyzer.project(),
                &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
                &token,
                &domain,
                env,
                None,
                None,
            )
            .canonical
            .expect("Go discovery");
            let profile = profile_digest(&discovery);
            let context = crate::test_support::publish_go_discovery_tail_for_test(
                &analyzer,
                concrete_store,
                analyzer.project(),
                fixture.root(),
                &snapshot,
                &before,
                profile,
                discovery,
                &token,
                "inputs unavailable",
                "publication unavailable",
            );
            let report = crate::test_support::reconcile_go_summaries_for_test(
                concrete_store,
                &snapshot,
                profile,
                context,
                &token,
            )
            .expect("summary reconciliation");
            assert!(report.failed.is_empty(), "{:?}", report.failed);
        }
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("go").expect("Go snapshot");
        let base = analyzer
            .native_context_base_profile()
            .expect("base profile");
        let contexts = analyzer
            .inner
            .analyzer_store()
            .go_contexts_for_file(snapshot, &base, "owner/lib.go")
            .expect("contexts");
        assert!(
            contexts.len() >= 2,
            "expected owner and consumer contexts: {contexts:?}"
        );
        let method = analyzer
            .declarations(&fixture.file("owner/lib.go"))
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "M")
            .expect("T.M");
        let probe = family_deadline_probe::Guard::arm();
        let answer = member_family(&analyzer, &method, Some(&token));
        assert!(probe.expired(), "soft deadline probe must fire after scan");
        assert_eq!(
            probe.contexts_entered(),
            1,
            "post-scan soft deadline must stop before entering later contexts"
        );
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert_eq!(
            answer.reason,
            Some(MemberFamilyReason::HierarchyTruncated),
            "{answer:?}"
        );
        assert_eq!(
            answer.ancestors.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert_eq!(
            answer.ancestors.reason,
            Some(MemberFamilyReason::HierarchyTruncated),
            "{answer:?}"
        );
        assert_eq!(
            answer.descendants.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert_eq!(
            answer.descendants.reason,
            Some(MemberFamilyReason::HierarchyTruncated),
            "{answer:?}"
        );
    }
}

#[cfg(test)]
mod family_deadline_probe {
    use brokk_bifrost_core::cancellation::CancellationToken;
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    thread_local! {
        static ACTIVE: Cell<bool> = const { Cell::new(false) };
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static EXPIRED: Cell<bool> = const { Cell::new(false) };
        static CONTEXTS: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) struct Guard(std::marker::PhantomData<std::rc::Rc<()>>);

    impl Guard {
        pub(super) fn arm() -> Self {
            assert!(
                !ACTIVE.replace(true),
                "family deadline probe already active"
            );
            ARMED.set(true);
            EXPIRED.set(false);
            CONTEXTS.set(0);
            Self(std::marker::PhantomData)
        }

        pub(super) fn expired(&self) -> bool {
            EXPIRED.get()
        }

        pub(super) fn contexts_entered(&self) -> usize {
            CONTEXTS.get()
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            ARMED.set(false);
            EXPIRED.set(false);
            CONTEXTS.set(0);
            ACTIVE.set(false);
        }
    }

    pub(super) fn entered_context() {
        if ACTIVE.get() {
            CONTEXTS.set(CONTEXTS.get() + 1);
        }
    }

    pub(super) fn expire_after_scan(token: &mut CancellationToken) {
        if ARMED.replace(false) {
            *token = token
                .clone()
                .with_soft_deadline(Instant::now() - Duration::from_secs(1));
            EXPIRED.set(true);
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
mod forward_scan_probe {
    use std::cell::Cell;

    thread_local! {
        static SCANS: Cell<usize> = const { Cell::new(0) };
        static INSERTS: Cell<usize> = const { Cell::new(0) };
        static STOP_NEXT: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn scanned(
        session: &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    ) {
        SCANS.set(SCANS.get() + 1);
        if STOP_NEXT.replace(false) {
            session.mark_exceeded(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork,
            );
        }
    }

    pub(super) fn inserted() {
        INSERTS.set(INSERTS.get() + 1);
    }

    pub(super) fn take() -> (usize, usize) {
        (SCANS.replace(0), INSERTS.replace(0))
    }

    pub(super) fn stop_next() {
        STOP_NEXT.set(true);
    }
}

#[cfg(any(test, feature = "test-support"))]
mod family_positive_stop_probe {
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    use brokk_bifrost_core::analyzer::usages::resolution_session::{
        BoundedResolution, ResolutionSession,
    };
    use std::cell::Cell;

    thread_local! {
        static ACTIVE: Cell<bool> = const { Cell::new(false) };
        static ARMED: Cell<Option<bool>> = const { Cell::new(None) };
        static FIRED: Cell<Option<ReceiverBudgetLimit>> = const { Cell::new(None) };
    }

    pub(super) fn arm(inverse: bool) {
        assert!(
            !ACTIVE.replace(true),
            "family positive probe already active"
        );
        assert!(ARMED.replace(Some(inverse)).is_none());
        FIRED.set(None);
    }

    pub(super) fn after_positive(inverse: bool, session: &ResolutionSession) {
        if ARMED.get() == Some(inverse) {
            ARMED.set(None);
            session.mark_exceeded(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork,
            );
            let BoundedResolution::Exceeded { limit, .. } = session.finish(()) else {
                panic!("family positive probe did not latch a budget stop");
            };
            FIRED.set(Some(limit));
        }
    }

    pub(super) fn fired_limit() -> Option<ReceiverBudgetLimit> {
        FIRED.get()
    }

    pub(super) fn clear() -> bool {
        let consumed = ARMED.replace(None).is_none();
        ACTIVE.set(false);
        FIRED.set(None);
        consumed
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct GoFamilyPositiveStopProbe(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(any(test, feature = "test-support"))]
impl GoFamilyPositiveStopProbe {
    pub fn arm_inverse() -> Self {
        family_positive_stop_probe::arm(true);
        Self(std::marker::PhantomData)
    }

    pub fn fired_limit(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit> {
        family_positive_stop_probe::fired_limit()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for GoFamilyPositiveStopProbe {
    fn drop(&mut self) {
        let consumed = family_positive_stop_probe::clear();
        if !std::thread::panicking() {
            assert!(consumed, "family positive stop probe was not consumed");
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_go_forward_scan_probe_for_test() -> (usize, usize) {
    forward_scan_probe::take()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn stop_next_go_forward_scan_for_test() {
    forward_scan_probe::stop_next();
}

fn open() -> HierarchyAnswer {
    HierarchyAnswer {
        open: vec![HierarchyOpenReason::DescendantIndexUnavailable],
        ..HierarchyAnswer::complete(Vec::new())
    }
}
fn stopped() -> HierarchyAnswer {
    HierarchyAnswer {
        open: vec![HierarchyOpenReason::MemberFamily(
            MemberFamilyReason::HierarchyTruncated,
        )],
        ..HierarchyAnswer::complete(Vec::new())
    }
}
fn copy_answer(a: &HierarchyAnswer) -> HierarchyAnswer {
    HierarchyAnswer {
        edges: a.edges.clone(),
        ambiguous: a.ambiguous.clone(),
        open: a.open.clone(),
    }
}
fn token_stopped(token: &CancellationToken) -> bool {
    token.is_cancelled() || token.soft_deadline_passed()
}

fn session_or_token_stopped(session: &ResolutionSession, token: &CancellationToken) -> bool {
    !session.observe_cancellation() || token_stopped(token)
}

fn classified(session: &ResolutionSession, token: &CancellationToken) -> HierarchyAnswer {
    match session.finish(()) {
        BoundedResolution::Exceeded { .. } | BoundedResolution::Cancelled { .. } => stopped(),
        BoundedResolution::Complete { .. } if token_stopped(token) => stopped(),
        BoundedResolution::Complete { .. } | BoundedResolution::Unavailable { .. } => open(),
    }
}

struct NativeQuery<'a, 'input> {
    go: &'a GoAnalyzer,
    operation: Box<dyn FullSelectedOperation<'input> + 'input>,
    base: [u8; 32],
    token: CancellationToken,
    sessions: HashMap<i64, ResolutionSession>,
    ancestors: HashMap<CodeUnit, (HierarchyAnswer, QueryReadReceipt)>,
    forward_scans: HashMap<(i64, String), (GoForwardEmptyInterfaceScan, QueryReadReceipt)>,
}
impl NativeQuery<'_, '_> {
    fn read(&mut self, unit: &CodeUnit, reverse: bool) -> Result<HierarchyAnswer> {
        if token_stopped(&self.token) {
            return Ok(stopped());
        }
        if reverse {
            self.go
                .inner
                .record_read(self.go.inner.workspace_scope_read_key(&[Language::Go]));
        }
        let path = brokk_bifrost_core::path_utils::rel_path_string(unit.source());
        let contexts = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_contexts_for_file(&self.base, &path)?;
        if token_stopped(&self.token) {
            return Ok(stopped());
        }
        if contexts.is_empty() {
            return Ok(open());
        }
        let Some(mount) = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .mount_table()
            .mount_for_path("go", &path)?
        else {
            if token_stopped(&self.token) {
                return Ok(stopped());
            }
            return Ok(open());
        };
        let mut answer = HierarchyAnswer::complete(Vec::new());
        for (context, _) in contexts {
            if token_stopped(&self.token) {
                answer.merge(stopped());
                break;
            }
            let session = self.sessions.entry(context.context_id).or_insert_with(|| {
                ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&self.token))
            });
            if session_or_token_stopped(session, &self.token) {
                answer.merge(stopped());
                break;
            }
            let role = match (&*self.operation as &dyn GoSelectedOperation<'_>)
                .go_source_role_for_mount(context.context_id, mount.ordinal(), &self.token)
            {
                Ok(role) => role,
                Err(error) if error.is_cancelled() => {
                    self.go
                        .inner
                        .record_query_incomplete(QueryReadIncomplete::Cancelled);
                    answer.merge(stopped());
                    break;
                }
                Err(error) => return Err(error),
            };
            let Some(role) = role else {
                if session_or_token_stopped(session, &self.token) {
                    answer.merge(stopped());
                    break;
                }
                answer.merge(classified(session, &self.token));
                continue;
            };
            if session_or_token_stopped(session, &self.token) {
                answer.merge(stopped());
                break;
            }
            let definition = match (&*self.operation as &dyn GoSelectedOperation<'_>)
                .go_hierarchy_definition_match(unit, &self.token, session)?
            {
                GoHierarchyDefinitionMatch::Found(id) => id,
                GoHierarchyDefinitionMatch::Stopped { .. } => {
                    answer.merge(stopped());
                    break;
                }
                GoHierarchyDefinitionMatch::Missing
                | GoHierarchyDefinitionMatch::Ambiguous(_)
                | GoHierarchyDefinitionMatch::Unavailable => {
                    if session_or_token_stopped(session, &self.token) {
                        answer.merge(stopped());
                        break;
                    }
                    answer.merge(open());
                    continue;
                }
            };
            if reverse {
                let raw = (&*self.operation as &dyn GoSelectedOperation<'_>).go_direct_subtypes(
                    context.context_id,
                    &role,
                    definition,
                    &self.token,
                    session,
                )?;
                if go_hierarchy_reasons_have_terminal_stop(&raw.open_reasons)
                    || session_or_token_stopped(session, &self.token)
                {
                    answer.merge(stopped());
                    break;
                }
                if !raw.is_complete() {
                    answer.merge(classified(session, &self.token));
                }
                let mut ids = raw.edges.clone();
                ids.extend(raw.ambiguous.iter().copied());
                let (units, hydrated_stopped) = Self::hydrate(
                    &*self.operation as &dyn GoSelectedOperation<'_>,
                    &self.token,
                    &ids,
                    session,
                    &mut answer,
                )?;
                for id in raw.edges {
                    if let Some(unit) = units.get(&id) {
                        answer.edges.push(unit.clone());
                    } else {
                        answer.merge(open());
                    }
                }
                for id in raw.ambiguous {
                    if let Some(unit) = units.get(&id) {
                        answer.ambiguous.push(vec![unit.clone()]);
                    } else {
                        answer.merge(open());
                    }
                }
                if !raw.open.is_empty() {
                    answer.merge(open());
                }
                if hydrated_stopped || session_or_token_stopped(session, &self.token) {
                    answer.merge(stopped());
                    break;
                }
            } else {
                let scan_key = (context.context_id, role.clone());
                if let Some((_, receipt)) = self.forward_scans.get(&scan_key) {
                    receipt.replay(self.go);
                    if session_or_token_stopped(session, &self.token) {
                        answer.merge(stopped());
                        break;
                    }
                } else {
                    #[cfg(any(test, feature = "test-support"))]
                    forward_scan_probe::scanned(session);
                    let (scan, receipt) = QueryReadReceipt::capture(self.go, || {
                        // The selected universe and its absence/coverage, placement,
                        // publication, version, recovery, and inventory predicates
                        // have no replayable read key. Keep the walk receipt honest.
                        self.go.inner.record_unattributed_read();
                        (&*self.operation as &dyn GoSelectedOperation<'_>)
                            .go_forward_empty_interface_scan(
                                context.context_id,
                                &role,
                                &self.token,
                                session,
                            )
                    });
                    let scan = scan?;
                    if go_hierarchy_reasons_have_terminal_stop(&scan.open_reasons)
                        || session_or_token_stopped(session, &self.token)
                    {
                        answer.merge(stopped());
                        break;
                    }
                    if scan.is_complete() {
                        self.forward_scans.insert(scan_key.clone(), (scan, receipt));
                        #[cfg(any(test, feature = "test-support"))]
                        forward_scan_probe::inserted();
                    } else {
                        // A partial scan cannot be reused as a negative. It is
                        // still valid evidence for this root's open answer.
                        let raw = (&*self.operation as &dyn GoSelectedOperation<'_>)
                            .go_direct_supertypes_with_scan(
                                context.context_id,
                                &role,
                                definition,
                                &scan,
                                &self.token,
                                session,
                            )?;
                        let terminal = Self::merge_supertype_answer(
                            &*self.operation as &dyn GoSelectedOperation<'_>,
                            &self.token,
                            &mut answer,
                            raw,
                            session,
                        )?;
                        if terminal || session_or_token_stopped(session, &self.token) {
                            answer.merge(stopped());
                            break;
                        }
                        continue;
                    }
                }
                let scan = &self
                    .forward_scans
                    .get(&scan_key)
                    .expect("completed scan was inserted")
                    .0;
                let raw = (&*self.operation as &dyn GoSelectedOperation<'_>)
                    .go_direct_supertypes_with_scan(
                        context.context_id,
                        &role,
                        definition,
                        scan,
                        &self.token,
                        session,
                    )?;
                let terminal = Self::merge_supertype_answer(
                    &*self.operation as &dyn GoSelectedOperation<'_>,
                    &self.token,
                    &mut answer,
                    raw,
                    session,
                )?;
                if terminal || session_or_token_stopped(session, &self.token) {
                    answer.merge(stopped());
                    break;
                }
            }
        }
        answer.edges.sort();
        answer.edges.dedup();
        Ok(answer)
    }
    fn merge_supertype_answer(
        operation: &dyn GoSelectedOperation<'_>,
        token: &CancellationToken,
        answer: &mut HierarchyAnswer,
        raw: brokk_bifrost_analysis::analyzer::store::resolution_operation::go_hierarchy::GoDirectSupertypeAnswer,
        session: &ResolutionSession,
    ) -> Result<bool> {
        if go_hierarchy_reasons_have_terminal_stop(&raw.open_reasons)
            || go_hierarchy_reasons_have_terminal_stop(&raw.forward_open_reasons)
            || session_or_token_stopped(session, token)
        {
            answer.merge(stopped());
            return Ok(true);
        }
        if !raw.embeddings_complete() {
            answer.merge(classified(session, token));
        }
        if !raw.forward_satisfaction_enumerated {
            let classification = classified(session, token);
            if classification.open.iter().any(|reason| {
                matches!(
                    reason,
                    HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
                )
            }) {
                if !answer.open.iter().any(|reason| {
                    matches!(
                        reason,
                        HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
                    )
                }) {
                    answer.merge(classification);
                }
            } else {
                answer
                    .open
                    .push(HierarchyOpenReason::ForwardSatisfactionIncomplete);
            }
        }
        for parent in raw.parents {
            if session_or_token_stopped(session, token) {
                answer.merge(stopped());
                return Ok(true);
            }
            if parent.completion
                != brokk_bifrost_resolution::resolution::ResolutionCompletion::Complete
                || parent.open_reason.is_some()
            {
                answer.merge(open());
            }
            let (units, hydrated_stopped) =
                Self::hydrate(operation, token, &parent.targets, session, answer)?;
            let mut group = Vec::new();
            for id in &parent.targets {
                if let Some(unit) = units.get(id) {
                    group.push(unit.clone());
                } else {
                    answer.merge(open());
                }
            }
            if parent.targets.len() == 1
                && group.len() == 1
                && parent.completion
                    == brokk_bifrost_resolution::resolution::ResolutionCompletion::Complete
                && parent.open_reason.is_none()
            {
                answer.edges.extend(group);
            } else if !group.is_empty() {
                answer.ambiguous.push(group);
            }
            if hydrated_stopped || session_or_token_stopped(session, token) {
                answer.merge(stopped());
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn hydrate(
        operation: &dyn GoSelectedOperation<'_>,
        token: &CancellationToken,
        ids: &[brokk_bifrost_resolution::resolution::SemanticId],
        session: &ResolutionSession,
        answer: &mut HierarchyAnswer,
    ) -> Result<(
        HashMap<brokk_bifrost_resolution::resolution::SemanticId, CodeUnit>,
        bool,
    )> {
        let mut units = HashMap::new();
        let mut stopped_any = false;
        for id in ids {
            if session_or_token_stopped(session, token) {
                answer.merge(stopped());
                stopped_any = true;
                break;
            }
            let result = operation.go_hierarchy_definition_units(&[*id], token, session)?;
            let (rows, was_stopped) = match result {
                GoHierarchyHydration::Complete(rows) => (rows, false),
                GoHierarchyHydration::Stopped(rows) => {
                    answer.merge(stopped());
                    (rows, true)
                }
                GoHierarchyHydration::Unavailable(rows) => {
                    answer.merge(open());
                    (rows, false)
                }
            };
            for (id, value) in rows {
                if let SelectedNativeDefinition::Unit(unit) = value {
                    units.insert(id, unit);
                } else {
                    answer.merge(open());
                }
            }
            if was_stopped || session_or_token_stopped(session, token) {
                answer.merge(stopped());
                stopped_any = true;
                break;
            }
        }
        Ok((units, stopped_any))
    }
}
// The trial path returns every satisfied interface as a direct ancestor: the
// transitive reduction to direct-only edges is deferred to the summary work, so
// transitive interface ancestors are currently unpruned.
// Struct-embedding edges likewise remain published until the summary: an
// embedded struct is still reported as a supertype or subtype on this path.
impl HierarchyQuery for NativeQuery<'_, '_> {
    fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        if token_stopped(&self.token) {
            return stopped();
        }
        if let Some((answer, receipt)) = self.ancestors.get(unit) {
            receipt.replay(self.go);
            if token_stopped(&self.token) {
                return stopped();
            }
            return copy_answer(answer);
        }
        let (answer, receipt) = QueryReadReceipt::capture(self.go, || {
            self.read(unit, false).unwrap_or_else(|error| {
                if error.is_cancelled() {
                    self.go
                        .inner
                        .record_query_incomplete(QueryReadIncomplete::Cancelled);
                } else {
                    self.go.inner.record_query_failure(error);
                }
                stopped()
            })
        });
        if !token_stopped(&self.token)
            && self.sessions.values().all(|session| !session.is_stopped())
            && !answer.open.contains(&HierarchyOpenReason::MemberFamily(
                MemberFamilyReason::HierarchyTruncated,
            ))
        {
            self.ancestors
                .insert(unit.clone(), (copy_answer(&answer), receipt));
        }
        answer
    }
    fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        if token_stopped(&self.token) {
            return stopped();
        }
        self.read(unit, true).unwrap_or_else(|error| {
            if error.is_cancelled() {
                self.go
                    .inner
                    .record_query_incomplete(QueryReadIncomplete::Cancelled);
                stopped()
            } else {
                self.go.inner.record_query_failure(error);
                open()
            }
        })
    }
    fn direct_descendants_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> std::result::Result<HierarchyAnswer, Cancelled> {
        scope_filter_descendant_answer(self.direct_descendants(unit), scope)
    }
    fn member_family_ancestors(&mut self, unit: &CodeUnit) -> MemberFamilyAncestors {
        let answer = self.direct_ancestors(unit);
        MemberFamilyAncestors {
            resolved: answer.edges,
            ambiguous: answer.ambiguous,
            unread: Vec::new(),
        }
    }
}

enum OpenFailure {
    Store(StoreError),
    Cancelled,
    Stale(SelectedResolutionStale),
    /// The selected model snapshot could not be pinned: stale like
    /// [`Self::Stale`], and execution dependent as well.
    UnpinnedModel(SelectedResolutionStale),
    Unavailable(SelectedResolutionUnavailable),
}

// The hierarchy answers that consume an open failure cannot carry a verdict
// (they are core capability types), so `record` joins it into the current
// captures, where the ambient mark at the pin went.
impl brokk_bifrost_analysis::analyzer::reuse_verdict::CarriesReuseVerdict for OpenFailure {
    fn reuse_verdict(&self) -> brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict {
        use brokk_bifrost_analysis::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        match self {
            Self::UnpinnedModel(_) => ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
            Self::Store(_) | Self::Cancelled | Self::Stale(_) | Self::Unavailable(_) => {
                ReuseVerdict::Content
            }
        }
    }
}

impl From<StoreError> for OpenFailure {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl OpenFailure {
    fn record(self, go: &GoAnalyzer) {
        go.inner.join_reuse_verdict(
            brokk_bifrost_analysis::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
                &self,
            ),
        );
        let error = match self {
            Self::Store(error) => error,
            Self::Cancelled => {
                go.inner
                    .record_query_incomplete(QueryReadIncomplete::Cancelled);
                return;
            }
            Self::Stale(reason) | Self::UnpinnedModel(reason) => {
                StoreError::new(format!("Go hierarchy operation stale: {reason:?}"))
            }
            Self::Unavailable(reason) => {
                StoreError::new(format!("Go hierarchy operation unavailable: {reason:?}"))
            }
        };
        go.inner.record_query_failure(error);
    }

    fn family_reason(&self) -> MemberFamilyReason {
        match self {
            Self::Cancelled => MemberFamilyReason::HierarchyTruncated,
            Self::Store(_) => MemberFamilyReason::ProviderUnavailable,
            Self::Stale(_) | Self::UnpinnedModel(_) | Self::Unavailable(_) => {
                MemberFamilyReason::CoverageIncomplete
            }
        }
    }

    fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }
}

fn with_open_query<T>(
    go: &GoAnalyzer,
    cancellation: Option<&CancellationToken>,
    run: impl FnOnce(&mut NativeQuery<'_, '_>) -> T,
) -> std::result::Result<T, OpenFailure> {
    let _model_scope = match AnalyzerQueryScope::pin_selected_model_snapshot(go) {
        Ok(scope) => scope,
        Err(_) => {
            go.inner.mark_execution_dependent();
            return Err(OpenFailure::UnpinnedModel(
                SelectedResolutionStale::NativeContextPublication {
                    storage_language: "go".into(),
                },
            ));
        }
    };
    let token = cancellation
        .cloned()
        .or_else(|| go.inner.active_query_cancellation())
        .unwrap_or_default();
    (|| -> std::result::Result<T, OpenFailure> {
        let snapshots = go.inner.selected_workspace_snapshots();
        if !snapshots.contains_key("go") {
            return Err(StoreError::new("Go snapshot unavailable").into());
        }
        let Some(base) = go.native_context_base_profile() else {
            return Err(StoreError::new("Go base profile unavailable").into());
        };
        let (masks, content_mounts) = match go
            .inner
            .selected_resolution_overlay_inputs(snapshots.as_ref(), &token)?
        {
            SelectedResolutionOverlayInputsOutcome::Ready {
                masks,
                content_mounts,
            } => (masks, content_mounts),
            SelectedResolutionOverlayInputsOutcome::Cancelled => {
                return Err(OpenFailure::Cancelled);
            }
            SelectedResolutionOverlayInputsOutcome::Stale(reason) => {
                return Err(OpenFailure::Stale(reason));
            }
            SelectedResolutionOverlayInputsOutcome::Unavailable(reason) => {
                return Err(OpenFailure::Unavailable(reason));
            }
        };
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("BIFROST_TRIAL_NATIVE_GO_HIERARCHY").is_some()
            && let Some(store) = go.inner.analyzer_store().as_store_any().and_then(|store| {
                store
                    .downcast_ref::<brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore>(
                    )
            })
        {
            let publication = store.ensure_go_hierarchy_sets(&snapshots["go"], &token)?;
            if publication.cancelled {
                return Err(OpenFailure::Cancelled);
            }
        }
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let services =
            brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(go);
        let input = SelectedResolutionOperationInput::new(
            go.inner.project(),
            go.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &masks,
        )
        .with_content_mounts(content_mounts)
        .with_analyzer(&services)
        .with_model_authority(super::selected_go_model_overlay(go).map(|overlay| overlay as std::sync::Arc<dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedModelAuthority + Send + Sync>));
        let operation = match go
            .inner
            .analyzer_store()
            .open_selected_operation(input, &token)?
        {
            SelectedOperationOpenOutcome::Ready(operation) => operation,
            SelectedOperationOpenOutcome::Cancelled => {
                return Err(OpenFailure::Cancelled);
            }
            SelectedOperationOpenOutcome::Stale(reason) => {
                return Err(OpenFailure::Stale(reason));
            }
            SelectedOperationOpenOutcome::Unavailable(reason) => {
                return Err(OpenFailure::Unavailable(reason));
            }
        };
        let token = token.combined_with(&operation.inventory().selected_read_cancellation());
        let mut query = NativeQuery {
            go,
            operation,
            base,
            token,
            sessions: HashMap::new(),
            ancestors: HashMap::new(),
            forward_scans: HashMap::new(),
        };
        (&*query.operation as &dyn GoSelectedOperation<'_>).initialize_go_base_profile(&base);
        Ok(run(&mut query))
    })()
}

pub(super) fn with_native_query(
    go: &GoAnalyzer,
    _root: Option<&CodeUnit>,
    run: &mut dyn FnMut(&mut dyn HierarchyQuery),
) {
    let result = with_open_query(go, None, |query| run(query));
    if let Err(error) = result {
        let mut fallback = Fallback {
            cancelled: error.is_cancelled(),
        };
        error.record(go);
        run(&mut fallback);
    }
}
struct Fallback {
    cancelled: bool,
}
impl HierarchyQuery for Fallback {
    fn direct_ancestors(&mut self, _: &CodeUnit) -> HierarchyAnswer {
        if self.cancelled { stopped() } else { open() }
    }
    fn direct_descendants(&mut self, _: &CodeUnit) -> HierarchyAnswer {
        if self.cancelled { stopped() } else { open() }
    }
    fn member_family_ancestors(&mut self, _: &CodeUnit) -> MemberFamilyAncestors {
        MemberFamilyAncestors::default()
    }
}
pub(super) fn supports(go: &GoAnalyzer, unit: &CodeUnit) -> bool {
    let result = with_open_query(go, None, |query| -> Result<bool> {
        let stopped = || {
            let stopped = token_stopped(&query.token);
            if stopped && query.token.is_cancelled() {
                go.inner
                    .record_query_incomplete(QueryReadIncomplete::Cancelled);
            }
            stopped
        };
        if stopped() {
            return Ok(true);
        }
        let path = brokk_bifrost_core::path_utils::rel_path_string(unit.source());
        let Some(mount) = (&*query.operation as &dyn GoSelectedOperation<'_>)
            .mount_table()
            .mount_for_path("go", &path)?
        else {
            #[cfg(test)]
            super::cancel_at("supports_mount");
            stopped();
            return Ok(true);
        };
        if stopped() {
            return Ok(true);
        }
        let contexts = (&*query.operation as &dyn GoSelectedOperation<'_>)
            .go_contexts_for_file(&query.base, &path)?;
        if contexts.is_empty() {
            stopped();
            return Ok(true);
        }
        for (context, _) in contexts {
            if stopped() {
                return Ok(true);
            }
            let session = query.sessions.entry(context.context_id).or_insert_with(|| {
                ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&query.token))
            });
            if session_or_token_stopped(session, &query.token) {
                if query.token.is_cancelled() {
                    go.inner
                        .record_query_incomplete(QueryReadIncomplete::Cancelled);
                }
                return Ok(true);
            }
            let role = match (&*query.operation as &dyn GoSelectedOperation<'_>)
                .go_source_role_for_mount(context.context_id, mount.ordinal(), &query.token)
            {
                Ok(role) => role,
                Err(error) if error.is_cancelled() => {
                    go.inner
                        .record_query_incomplete(QueryReadIncomplete::Cancelled);
                    return Ok(true);
                }
                Err(error) => return Err(error),
            };
            let Some(role) = role else {
                stopped();
                return Ok(true);
            };
            let GoHierarchyDefinitionMatch::Found(id) = (&*query.operation
                as &dyn GoSelectedOperation<'_>)
                .go_hierarchy_definition_match(unit, &query.token, session)?
            else {
                if query.token.is_cancelled() {
                    go.inner
                        .record_query_incomplete(QueryReadIncomplete::Cancelled);
                }
                return Ok(true);
            };
            if (&*query.operation as &dyn GoSelectedOperation<'_>).go_type_supports(context.context_id, &role, id, &query.token)? != brokk_bifrost_analysis::analyzer::store::resolution_operation::go_hierarchy::GoTypeSupport::Unsupported { return Ok(true); }
        }
        Ok(stopped())
    });
    match result {
        Ok(Ok(value)) => value,
        Ok(Err(error)) if error.is_cancelled() => {
            go.inner
                .record_query_incomplete(QueryReadIncomplete::Cancelled);
            true
        }
        Ok(Err(error)) => {
            go.inner.record_query_failure(error);
            true
        }
        Err(error) => {
            error.record(go);
            true
        }
    }
}

#[derive(Default)]
struct FamilyDirection {
    edges: Vec<(CodeUnit, CodeUnit)>,
    reason: Option<MemberFamilyReason>,
}

impl FamilyDirection {
    fn mark(&mut self, reason: MemberFamilyReason) {
        fn priority(reason: MemberFamilyReason) -> u8 {
            match reason {
                MemberFamilyReason::HierarchyTruncated => 3,
                MemberFamilyReason::HierarchyAmbiguous => 2,
                MemberFamilyReason::ProviderUnavailable => 1,
                _ => 0,
            }
        }
        if self
            .reason
            .is_none_or(|old| priority(reason) > priority(old))
        {
            self.reason = Some(reason);
        }
    }

    fn completeness(&self) -> MemberFamilyCompleteness {
        MemberFamilyCompleteness {
            outcome: if self.reason.is_some() {
                MemberFamilyOutcome::Incomplete
            } else {
                MemberFamilyOutcome::Proven
            },
            reason: self.reason,
        }
    }
}

fn family_gap(session: &ResolutionSession, token: &CancellationToken) -> MemberFamilyReason {
    match session.finish(()) {
        BoundedResolution::Exceeded { .. } | BoundedResolution::Cancelled { .. } => {
            MemberFamilyReason::HierarchyTruncated
        }
        BoundedResolution::Complete { .. } if token_stopped(token) => {
            MemberFamilyReason::HierarchyTruncated
        }
        BoundedResolution::Complete { .. } | BoundedResolution::Unavailable { .. } => {
            MemberFamilyReason::CoverageIncomplete
        }
    }
}

fn family_provider_gap(
    session: &ResolutionSession,
    token: &CancellationToken,
) -> MemberFamilyReason {
    match family_gap(session, token) {
        MemberFamilyReason::HierarchyTruncated => MemberFamilyReason::HierarchyTruncated,
        _ => MemberFamilyReason::ProviderUnavailable,
    }
}

fn hydrate_family_direction(
    operation: &dyn GoSelectedOperation<'_>,
    go: &GoAnalyzer,
    token: &CancellationToken,
    ids: &[brokk_bifrost_resolution::resolution::SemanticId],
    session: &ResolutionSession,
    direction: &mut FamilyDirection,
    #[cfg(any(test, feature = "test-support"))] inverse: bool,
) -> Result<bool> {
    let mut stopped_any = false;
    for id in ids {
        if session_or_token_stopped(session, token) {
            direction.mark(MemberFamilyReason::HierarchyTruncated);
            stopped_any = true;
            break;
        }
        let (rows, stopped) =
            match operation.go_hierarchy_definition_units(&[*id], token, session)? {
                GoHierarchyHydration::Complete(rows) => (rows, false),
                GoHierarchyHydration::Stopped(rows) => {
                    direction.mark(MemberFamilyReason::HierarchyTruncated);
                    (rows, true)
                }
                GoHierarchyHydration::Unavailable(rows) => {
                    go.inner.record_query_incomplete(
                        QueryReadIncomplete::SemanticEvidenceUnavailable(
                            "Go hierarchy method hydration unavailable".into(),
                        ),
                    );
                    direction.mark(family_provider_gap(session, token));
                    (rows, false)
                }
            };
        let mut units = rows.into_iter().filter_map(|(found, value)| {
            (found == *id)
                .then_some(value)
                .and_then(|value| match value {
                    SelectedNativeDefinition::Unit(unit) => Some(unit),
                    _ => None,
                })
        });
        let Some(unit) = units.next() else {
            direction.mark(family_gap(session, token));
            if stopped || session_or_token_stopped(session, token) {
                direction.mark(MemberFamilyReason::HierarchyTruncated);
                stopped_any = true;
                break;
            }
            continue;
        };
        if units.next().is_some() {
            direction.mark(MemberFamilyReason::HierarchyAmbiguous);
            if stopped || session_or_token_stopped(session, token) {
                direction.mark(MemberFamilyReason::HierarchyTruncated);
                stopped_any = true;
                break;
            }
            continue;
        }
        let Some(owner) = go.inner.parent_of(&unit).filter(CodeUnit::is_class) else {
            direction.mark(MemberFamilyReason::CoverageIncomplete);
            if stopped || session_or_token_stopped(session, token) {
                direction.mark(MemberFamilyReason::HierarchyTruncated);
                stopped_any = true;
                break;
            }
            continue;
        };
        direction.edges.push((unit, owner));
        #[cfg(any(test, feature = "test-support"))]
        family_positive_stop_probe::after_positive(inverse, session);
        if stopped || session_or_token_stopped(session, token) {
            direction.mark(MemberFamilyReason::HierarchyTruncated);
            stopped_any = true;
            break;
        }
    }
    if matches!(
        session.finish(()),
        BoundedResolution::Exceeded { .. } | BoundedResolution::Cancelled { .. }
    ) || token_stopped(token)
    {
        direction.mark(MemberFamilyReason::HierarchyTruncated);
        stopped_any = true;
    }
    Ok(stopped_any)
}

fn read_member_family(
    query: &mut NativeQuery<'_, '_>,
    member: &CodeUnit,
) -> Result<MemberFamilyAnswer> {
    let capability = super::go_member_family_capability(member);
    // The selected coverage key does not certify role or outcome, including
    // an empty context discovery. Capture this crossing with the call.
    query.go.inner.record_unattributed_read();
    if token_stopped(&query.token) {
        return Ok(MemberFamilyAnswer::incomplete(
            capability,
            MemberFamilyReason::HierarchyTruncated,
        ));
    }
    let path = brokk_bifrost_core::path_utils::rel_path_string(member.source());
    let contexts = (&*query.operation as &dyn GoSelectedOperation<'_>)
        .go_contexts_for_file(&query.base, &path)?;
    if token_stopped(&query.token) {
        return Ok(MemberFamilyAnswer::incomplete(
            capability,
            MemberFamilyReason::HierarchyTruncated,
        ));
    }
    let mount = (&*query.operation as &dyn GoSelectedOperation<'_>)
        .mount_table()
        .mount_for_path("go", &path)?;
    #[cfg(test)]
    super::cancel_at("family_mount");
    if token_stopped(&query.token) {
        return Ok(MemberFamilyAnswer::incomplete(
            capability,
            MemberFamilyReason::HierarchyTruncated,
        ));
    }
    let Some(mount) = mount else {
        return Ok(MemberFamilyAnswer::incomplete(
            capability,
            MemberFamilyReason::CoverageIncomplete,
        ));
    };
    let mut forward = FamilyDirection::default();
    let mut inverse = FamilyDirection::default();
    if contexts.is_empty() {
        forward.mark(MemberFamilyReason::CoverageIncomplete);
        inverse.mark(MemberFamilyReason::CoverageIncomplete);
    }
    for (context, _) in contexts {
        if token_stopped(&query.token) {
            forward.mark(MemberFamilyReason::HierarchyTruncated);
            inverse.mark(MemberFamilyReason::HierarchyTruncated);
            break;
        }
        let session = query.sessions.entry(context.context_id).or_insert_with(|| {
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&query.token))
        });
        if session_or_token_stopped(session, &query.token) {
            forward.mark(MemberFamilyReason::HierarchyTruncated);
            inverse.mark(MemberFamilyReason::HierarchyTruncated);
            break;
        }
        #[cfg(test)]
        family_deadline_probe::entered_context();
        let role = match (&*query.operation as &dyn GoSelectedOperation<'_>)
            .go_source_role_for_mount(context.context_id, mount.ordinal(), &query.token)
        {
            Ok(role) => role,
            Err(error) if error.is_cancelled() => {
                query
                    .go
                    .inner
                    .record_query_incomplete(QueryReadIncomplete::Cancelled);
                forward.mark(MemberFamilyReason::HierarchyTruncated);
                inverse.mark(MemberFamilyReason::HierarchyTruncated);
                break;
            }
            Err(error) => {
                record_family_store_failure(query.go, error);
                let reason = family_provider_gap(session, &query.token);
                forward.mark(reason);
                inverse.mark(reason);
                if reason == MemberFamilyReason::HierarchyTruncated {
                    break;
                }
                continue;
            }
        };
        let Some(role) = role else {
            let reason = family_gap(session, &query.token);
            forward.mark(reason);
            inverse.mark(reason);
            if reason == MemberFamilyReason::HierarchyTruncated {
                break;
            }
            continue;
        };
        if session_or_token_stopped(session, &query.token) {
            forward.mark(MemberFamilyReason::HierarchyTruncated);
            inverse.mark(MemberFamilyReason::HierarchyTruncated);
            break;
        }
        let id = match (&*query.operation as &dyn GoSelectedOperation<'_>)
            .go_hierarchy_definition_match(member, &query.token, session)
        {
            Ok(result) => match result {
                GoHierarchyDefinitionMatch::Found(id) => id,
                GoHierarchyDefinitionMatch::Ambiguous(_) => {
                    forward.mark(MemberFamilyReason::HierarchyAmbiguous);
                    inverse.mark(MemberFamilyReason::HierarchyAmbiguous);
                    if session_or_token_stopped(session, &query.token) {
                        forward.mark(MemberFamilyReason::HierarchyTruncated);
                        inverse.mark(MemberFamilyReason::HierarchyTruncated);
                        break;
                    }
                    continue;
                }
                GoHierarchyDefinitionMatch::Stopped { .. } => {
                    forward.mark(MemberFamilyReason::HierarchyTruncated);
                    inverse.mark(MemberFamilyReason::HierarchyTruncated);
                    break;
                }
                GoHierarchyDefinitionMatch::Missing => {
                    let reason = family_gap(session, &query.token);
                    forward.mark(reason);
                    inverse.mark(reason);
                    if reason == MemberFamilyReason::HierarchyTruncated {
                        break;
                    }
                    continue;
                }
                GoHierarchyDefinitionMatch::Unavailable => {
                    query.go.inner.record_query_incomplete(
                        QueryReadIncomplete::SemanticEvidenceUnavailable(
                            "Go hierarchy method crosswalk unavailable".into(),
                        ),
                    );
                    let reason = family_provider_gap(session, &query.token);
                    forward.mark(reason);
                    inverse.mark(reason);
                    if reason == MemberFamilyReason::HierarchyTruncated {
                        break;
                    }
                    continue;
                }
            },
            Err(error) if error.is_cancelled() => {
                query
                    .go
                    .inner
                    .record_query_incomplete(QueryReadIncomplete::Cancelled);
                forward.mark(MemberFamilyReason::HierarchyTruncated);
                inverse.mark(MemberFamilyReason::HierarchyTruncated);
                break;
            }
            Err(error) => {
                record_family_store_failure(query.go, error);
                let reason = family_provider_gap(session, &query.token);
                forward.mark(reason);
                inverse.mark(reason);
                if reason == MemberFamilyReason::HierarchyTruncated {
                    break;
                }
                continue;
            }
        };
        // The coverage key names selection and context, but not the role or
        // outcome whose completeness this family call uses.
        let raw = match (&*query.operation as &dyn GoSelectedOperation<'_>)
            .visit_go_native_method_family(
                context.context_id,
                &role,
                id,
                &query.token,
                session,
                |operation, methods| {
                    hydrate_family_direction(
                        operation,
                        query.go,
                        &query.token,
                        methods,
                        session,
                        &mut inverse,
                        #[cfg(any(test, feature = "test-support"))]
                        true,
                    )
                    .map(|_| ())
                },
            ) {
            Ok(raw) => raw,
            Err(error) if error.is_cancelled() => {
                query
                    .go
                    .inner
                    .record_query_incomplete(QueryReadIncomplete::Cancelled);
                forward.mark(MemberFamilyReason::HierarchyTruncated);
                inverse.mark(MemberFamilyReason::HierarchyTruncated);
                break;
            }
            Err(error) => {
                record_family_store_failure(query.go, error);
                let reason = family_provider_gap(session, &query.token);
                forward.mark(reason);
                inverse.mark(reason);
                if reason == MemberFamilyReason::HierarchyTruncated {
                    break;
                }
                continue;
            }
        };
        if go_hierarchy_reasons_have_terminal_stop(&raw.implements.open_reasons)
            || go_hierarchy_reasons_have_terminal_stop(&raw.implemented_by.open_reasons)
            || inverse.reason == Some(MemberFamilyReason::HierarchyTruncated)
            || session_or_token_stopped(session, &query.token)
        {
            forward.mark(MemberFamilyReason::HierarchyTruncated);
            inverse.mark(MemberFamilyReason::HierarchyTruncated);
            break;
        }
        if !raw.implements.is_complete() {
            forward.mark(family_gap(session, &query.token));
        }
        if !raw.implemented_by.is_complete() {
            inverse.mark(family_gap(session, &query.token));
        }
        let forward_stopped = match hydrate_family_direction(
            &*query.operation as &dyn GoSelectedOperation<'_>,
            query.go,
            &query.token,
            &raw.implements.methods,
            session,
            &mut forward,
            #[cfg(any(test, feature = "test-support"))]
            false,
        ) {
            Ok(stopped) => stopped,
            Err(error) if error.is_cancelled() => {
                query
                    .go
                    .inner
                    .record_query_incomplete(QueryReadIncomplete::Cancelled);
                forward.mark(MemberFamilyReason::HierarchyTruncated);
                inverse.mark(MemberFamilyReason::HierarchyTruncated);
                break;
            }
            Err(error) => {
                record_family_store_failure(query.go, error);
                forward.mark(family_provider_gap(session, &query.token));
                false
            }
        };
        if forward_stopped || session_or_token_stopped(session, &query.token) {
            forward.mark(MemberFamilyReason::HierarchyTruncated);
            inverse.mark(MemberFamilyReason::HierarchyTruncated);
            break;
        }
        let scan_key = (context.context_id, role.clone());
        if let Some((scan, receipt)) = query.forward_scans.get(&scan_key) {
            receipt.replay(query.go);
            if go_hierarchy_reasons_have_terminal_stop(&scan.open_reasons) {
                forward.mark(MemberFamilyReason::HierarchyTruncated);
                inverse.mark(MemberFamilyReason::HierarchyTruncated);
                break;
            }
            if scan.has_open_reasons() {
                forward.mark(family_gap(session, &query.token));
            }
        } else {
            let (scan, receipt) = QueryReadReceipt::capture(query.go, || {
                query.go.inner.record_unattributed_read();
                (&*query.operation as &dyn GoSelectedOperation<'_>).go_forward_empty_interface_scan(
                    context.context_id,
                    &role,
                    &query.token,
                    session,
                )
            });
            match scan {
                Ok(scan) => {
                    if go_hierarchy_reasons_have_terminal_stop(&scan.open_reasons) {
                        forward.mark(MemberFamilyReason::HierarchyTruncated);
                        inverse.mark(MemberFamilyReason::HierarchyTruncated);
                        break;
                    }
                    if scan.has_open_reasons() {
                        forward.mark(family_gap(session, &query.token));
                    }
                    if scan.is_complete() && !session_or_token_stopped(session, &query.token) {
                        query.forward_scans.insert(scan_key, (scan, receipt));
                    }
                }
                Err(error) if error.is_cancelled() => {
                    query
                        .go
                        .inner
                        .record_query_incomplete(QueryReadIncomplete::Cancelled);
                    forward.mark(MemberFamilyReason::HierarchyTruncated);
                    inverse.mark(MemberFamilyReason::HierarchyTruncated);
                    break;
                }
                Err(error) => {
                    record_family_store_failure(query.go, error);
                    forward.mark(family_provider_gap(session, &query.token));
                }
            }
        }
        #[cfg(test)]
        family_deadline_probe::expire_after_scan(&mut query.token);
        if session_or_token_stopped(session, &query.token) {
            forward.mark(MemberFamilyReason::HierarchyTruncated);
            inverse.mark(MemberFamilyReason::HierarchyTruncated);
            break;
        }
    }
    Ok(assemble_member_family(capability, member, forward, inverse))
}

fn assemble_member_family(
    capability: MemberFamilyCapability,
    member: &CodeUnit,
    mut forward: FamilyDirection,
    mut inverse: FamilyDirection,
) -> MemberFamilyAnswer {
    forward.edges.sort();
    forward.edges.dedup();
    inverse.edges.sort();
    inverse.edges.dedup();
    let forward_quality = forward.completeness();
    let inverse_quality = inverse.completeness();
    let forward_closed = forward.reason.is_none();
    let mut answer =
        brokk_bifrost_analysis::analyzer::usages::member_family::proven_member_family_answer(
            capability,
            member,
            forward.edges,
            inverse.edges,
        );
    answer.ancestors = forward_quality;
    answer.descendants = inverse_quality;
    answer.reason = match (forward.reason, inverse.reason) {
        (Some(MemberFamilyReason::HierarchyTruncated), _)
        | (_, Some(MemberFamilyReason::HierarchyTruncated)) => {
            Some(MemberFamilyReason::HierarchyTruncated)
        }
        (Some(MemberFamilyReason::HierarchyAmbiguous), _)
        | (_, Some(MemberFamilyReason::HierarchyAmbiguous)) => {
            Some(MemberFamilyReason::HierarchyAmbiguous)
        }
        (Some(reason), _) | (_, Some(reason)) => Some(reason),
        (None, None) => None,
    };
    if answer.reason.is_some() {
        answer.outcome = MemberFamilyOutcome::Incomplete;
        if !forward_closed {
            answer.roots.clear();
        }
    }
    answer
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assemble_go_member_family_for_test(
    capability: MemberFamilyCapability,
    member: &CodeUnit,
    forward_edges: Vec<(CodeUnit, CodeUnit)>,
    forward_reason: Option<MemberFamilyReason>,
    inverse_edges: Vec<(CodeUnit, CodeUnit)>,
    inverse_reason: Option<MemberFamilyReason>,
) -> MemberFamilyAnswer {
    assemble_member_family(
        capability,
        member,
        FamilyDirection {
            edges: forward_edges,
            reason: forward_reason,
        },
        FamilyDirection {
            edges: inverse_edges,
            reason: inverse_reason,
        },
    )
}

fn record_family_store_failure(go: &GoAnalyzer, error: StoreError) {
    go.inner
        .record_query_incomplete(QueryReadIncomplete::StoreFailure(error.clone()));
    go.inner.record_query_failure(error);
}

pub(super) fn member_family(
    go: &GoAnalyzer,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
) -> MemberFamilyAnswer {
    if std::env::var_os("G2_WITNESS_TRACE").is_some() {
        eprintln!("G2_WITNESS_ROUTE member_family {}", member.fq_name());
    }
    let capability = super::go_member_family_capability(member);
    let token = cancellation
        .cloned()
        .or_else(|| go.inner.active_query_cancellation())
        .unwrap_or_default();
    if capability == MemberFamilyCapability::Unsupported {
        return MemberFamilyAnswer::unsupported_answer();
    }
    if token_stopped(&token) {
        return MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::HierarchyTruncated);
    }
    if !member.is_function() {
        return MemberFamilyAnswer::no_family(capability, MemberFamilyReason::NotAMethod);
    }
    // A package-level function has no receiver family. Other function-shaped
    // projections still need the selected store's authority to decide Open.
    if member.declaration_segment_count() == 1 {
        return MemberFamilyAnswer::no_family(capability, MemberFamilyReason::NotAMethod);
    }
    let (answer, _receipt) = QueryReadReceipt::capture(go, || {
        match with_open_query(go, Some(&token), |query| read_member_family(query, member)) {
            Ok(Ok(answer)) => answer,
            Ok(Err(error)) if error.is_cancelled() => {
                go.inner
                    .record_query_incomplete(QueryReadIncomplete::Cancelled);
                MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::HierarchyTruncated)
            }
            Ok(Err(error)) => {
                go.inner
                    .record_query_incomplete(QueryReadIncomplete::StoreFailure(error.clone()));
                go.inner.record_query_failure(error);
                MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::ProviderUnavailable)
            }
            Err(error) => {
                let reason = error.family_reason();
                error.record(go);
                MemberFamilyAnswer::incomplete(capability, reason)
            }
        }
    });
    answer
}

#[cfg(test)]
mod late_stop_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::model::{CodeUnitType, Language};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: Go member family reported missing mount coverage after cancellation"
    )]
    fn go_late_stop_hierarchy_missing_mount() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/native\n\ngo 1.22\n")
            .file("main.go", "package app\n")
            .build();
        let go = GoAnalyzer::new(project.project_dyn());
        super::super::prepare_go_for_test(&go);
        use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
        let mut fq = FqName::new();
        fq.push(segment_interner().intern("app", SegmentKind::Package));
        fq.push(segment_interner().intern("Worker", SegmentKind::Type));
        fq.push(segment_interner().intern("Run", SegmentKind::Member));
        let member = CodeUnit::from_fq(
            project.file("missing.go"),
            CodeUnitType::Function,
            fq,
            1,
            None,
            false,
        );
        let token = CancellationToken::new();
        let family = || member_family(&go, &member, Some(&token)).reason;
        assert_eq!(family(), Some(MemberFamilyReason::CoverageIncomplete));
        let guard = super::super::arm_cancel_at("family_mount", &token);
        let reason = family();
        guard.assert_fired();
        assert_eq!(reason, Some(MemberFamilyReason::HierarchyTruncated));

        let token = CancellationToken::new();
        let scope =
            AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(&go, &token);
        let cancelled = || {
            scope
                .captured_read_incompleteness()
                .iter()
                .any(|reason| matches!(reason, QueryReadIncomplete::Cancelled))
        };
        assert!(supports(&go, &member));
        assert!(!cancelled());
        let guard = super::super::arm_cancel_at("supports_mount", &token);
        assert!(supports(&go, &member));
        guard.assert_fired();
        assert!(cancelled());
    }
}
