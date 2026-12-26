//! A dirty or overlay generation whose parser could not read a file must make
//! a name possible (#21856). Failed publication and overlay provenance exercise
//! the witness until an update selects the restored content.

use super::{JavaAdapter, JavaAnalyzer};
use crate::inline_project::InlineTestProject;
use brokk_bifrost_analysis::analyzer::name_coverage::{
    MalformedNameOutcome, MalformedNameQuery, record_anchored_name_coverage, record_name_coverage,
};
use brokk_bifrost_analysis::analyzer::structural::StructuralFactProvider;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
    DirtyFileStateStatus, FileState, FileStateCacheKey, MalformedWitnessStage, TreeSitterAnalyzer,
    with_malformed_witness_hook_for_test,
};
use brokk_bifrost_analysis::analyzer::{
    AnalyzerQueryScope, IAnalyzer, ProjectFile, QueryReadIncomplete, capture_query_reads,
};
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_store::analyzer::store::liveness::LivePathEntry;
use brokk_bifrost_test_macros::hardwon;
use std::sync::Arc;

const HEALTHY: &str = "package q; class User { void present() {} }\n";
const BROKEN: &str = "package q; class User { void lostByRecovery(int a,\n";

fn coverage_of(java: &JavaAnalyzer, name: &str) -> Result<(), QueryReadIncomplete> {
    let scope = AnalyzerQueryScope::new(java);
    record_name_coverage(java, name, None);
    scope.read_completion()
}

/// Leave the generation's own content in a real failed-publication state.
fn install_unsaved_edit(java: &JavaAnalyzer, user: &ProjectFile, content: &str) {
    install_dirty_state(
        java,
        user,
        content,
        DirtyFileStateStatus::TerminalResourceBound,
        |_| {},
    );
}

/// [`install_unsaved_edit`] with the status of the dirty entry. A `Retryable`
/// one that is forced due publishes its blob, and removes the entry, when a
/// reader retries it.
fn install_dirty_state(
    java: &JavaAnalyzer,
    user: &ProjectFile,
    content: &str,
    status: DirtyFileStateStatus,
    edit: impl FnOnce(&mut FileState),
) -> FileStateCacheKey {
    let oid = git2::Oid::hash_object(git2::ObjectType::Blob, content.as_bytes()).unwrap();
    assert_eq!(
        java.inner.indexed_live_snapshot.oid_for_path(user),
        Some(oid)
    );
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        java.inner.store_context.store.as_ref(),
    );
    // Mark the prior publication incomplete so re-publication reaches the
    // writer, then reject that write. The analyzer retains the failed parse.
    let oid_text = oid.to_string();
    store.conn.execute(move |conn| {
        conn.execute("UPDATE blob_meta SET is_complete = 0 WHERE blob_id IN (SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = 'java')", [&oid_text]).unwrap();
        conn.execute_batch("CREATE TRIGGER reject_dirty_test BEFORE INSERT ON blobs BEGIN SELECT RAISE(ABORT, 'test publication failure'); END;").unwrap();
    });
    java.inner
        .parse_and_store_transient_for_test(user, oid, content.to_owned())
        .expect("parse generation content");
    store.conn.execute(|conn| {
        conn.execute_batch("DROP TRIGGER reject_dirty_test")
            .unwrap()
    });
    let key = TreeSitterAnalyzer::<JavaAdapter>::transient_cache_key(oid, user);
    let captured = java
        .inner
        .state
        .dirty_snapshot()
        .get(&key)
        .cloned()
        .expect("failed write retained the generation content");
    let mut state = (*captured.state).clone();
    edit(&mut state);
    let dirty = TreeSitterAnalyzer::<JavaAdapter>::dirty_file_state(
        Arc::new(state),
        Arc::clone(&java.inner.store_context.generations),
        Vec::new(),
        captured.attempts,
        "failed generation publication".into(),
        status,
    );
    java.inner
        .state
        .insert_dirty_file_state_for_test(key.clone(), dirty);
    if status == DirtyFileStateStatus::Retryable {
        java.inner.state.force_dirty_retry_for_test(&key);
    }
    key
}

#[test]
#[hardwon("#21856: an unsaved malformed Java edit was reported as complete absence of a name")]
fn unsaved_malformed_edit_makes_every_java_name_possible_until_reverted() {
    let project = InlineTestProject::with_language(Language::Java)
        .file("q/User.java", HEALTHY)
        .build();
    let java = JavaAnalyzer::new(project.project_arc());
    let user = project.file("q/User.java");
    assert!(coverage_of(&java, "lostByRecovery").is_ok());

    std::fs::write(user.abs_path(), BROKEN).unwrap();
    let java = java.update(&std::collections::BTreeSet::from([user.clone()]));
    install_unsaved_edit(&java, &user, BROKEN);

    for name in ["lostByRecovery", "neverWritten"] {
        let incomplete = coverage_of(&java, name).expect_err("an unsaved malformed file");
        let QueryReadIncomplete::SemanticEvidenceGap(detail) = &incomplete else {
            panic!("{name}: unexpected reason {incomplete:?}");
        };
        assert!(detail.contains("q/User.java"), "{name}: {detail}");
    }

    std::fs::write(user.abs_path(), HEALTHY).unwrap();
    let reverted = java.update(&std::collections::BTreeSet::from([user]));
    assert!(coverage_of(&reverted, "lostByRecovery").is_ok());
}

/// An unsaved edit whose state carries no canonical facts (its source went away
/// after the parse) is not proven complete, so it could hold any name: it is a
/// witness although it recovered no region. An overlong line refuses the file
/// instead, and that refusal already makes every name of the language
/// incomplete. Restoring the saved bytes makes the answer complete again.
#[test]
#[hardwon("#21856: a dirty file without structural facts was not a witness for a name")]
fn unsaved_edit_without_structural_facts_makes_every_java_name_possible_until_reverted() {
    let project = InlineTestProject::with_language(Language::Java)
        .file("q/User.java", HEALTHY)
        .build();
    let java = JavaAnalyzer::new(project.project_arc());
    let user = project.file("q/User.java");
    assert!(coverage_of(&java, "neverWritten").is_ok());

    std::fs::write(
        user.abs_path(),
        "package q; class User { void other() {} }\n",
    )
    .unwrap();
    let java = java.update(&std::collections::BTreeSet::from([user.clone()]));
    install_dirty_state(
        &java,
        &user,
        "package q; class User { void other() {} }\n",
        DirtyFileStateStatus::TerminalResourceBound,
        |state| state.source_facts = None,
    );
    std::fs::remove_file(user.abs_path()).unwrap();
    assert!(
        java.inner.structural_facts(&user).is_none(),
        "the instrument needs a file without structural facts"
    );
    let incomplete = coverage_of(&java, "neverWritten").expect_err("an unsaved file without facts");
    assert!(
        matches!(&incomplete, QueryReadIncomplete::SemanticEvidenceGap(detail)
            if detail.contains("q/User.java")),
        "{incomplete:?}"
    );

    std::fs::write(user.abs_path(), HEALTHY).unwrap();
    let reverted = java.update(&std::collections::BTreeSet::from([user]));
    assert!(coverage_of(&reverted, "neverWritten").is_ok());
}

fn witness_of(
    java: &JavaAnalyzer,
    name: &str,
    anchor: Option<&ProjectFile>,
) -> MalformedNameOutcome {
    java.inner.malformed_name_witness(
        &MalformedNameQuery::Terminals(&[name.to_owned()]),
        anchor,
        &CancellationToken::new(),
    )
}

fn install_overlay(java: &JavaAnalyzer, user: &ProjectFile, content: &str) {
    std::fs::write(user.abs_path(), content).unwrap();
    assert_eq!(
        java.inner.indexed_live_snapshot.oid_for_path(user),
        Some(git2::Oid::hash_object(git2::ObjectType::Blob, content.as_bytes()).unwrap())
    );
    let oid = java.inner.content_oid_of(user, content).unwrap();
    java.inner
        .store_context
        .live_paths
        .refresh([LivePathEntry::overlay(user.clone(), oid)]);
    assert!(java.inner.live_snapshot().overlay_files().contains(user));
    assert!(java.inner.state.dirty_snapshot().is_empty());
}

/// Every live witness refuses reuse. `explicit` is the joined verdict: a dirty
/// witness is also an unpersisted read, whose `Other` outranks the refusal.
fn assert_witness_refuses_reuse(java: &JavaAnalyzer, user: &ProjectFile, explicit: ExecutionCause) {
    let (outcome, reads) = capture_query_reads(java, || witness_of(java, "lostByRecovery", None));
    assert_eq!(outcome, MalformedNameOutcome::Witness(user.clone()));
    assert!(
        reads.refused_dependences() > 0
            && reads
                .channels()
                .has_verdict_cause(ExecutionCause::ReuseRefused),
        "the live witness must refuse reuse: {:?}",
        reads.channels()
    );
    assert_eq!(
        reads.explicit_verdict(),
        ReuseVerdict::ExecutionDependent(explicit)
    );
}

#[test]
#[hardwon("#21856: a live malformed-file witness left its name-coverage capture reusable")]
fn a_malformed_dirty_witness_refuses_capture_reuse() {
    let project = InlineTestProject::with_language(Language::Java)
        .file("q/User.java", HEALTHY)
        .build();
    let java = JavaAnalyzer::new(project.project_arc());
    let user = project.file("q/User.java");
    std::fs::write(user.abs_path(), BROKEN).unwrap();
    let java = java.update(&std::collections::BTreeSet::from([user.clone()]));
    install_unsaved_edit(&java, &user, BROKEN);

    assert_witness_refuses_reuse(&java, &user, ExecutionCause::Other);
}

#[test]
#[hardwon("#21856: a live malformed-file witness left its name-coverage capture reusable")]
fn a_malformed_overlay_witness_refuses_capture_reuse() {
    let project = InlineTestProject::with_language(Language::Java)
        .file("q/User.java", HEALTHY)
        .build();
    let java = JavaAnalyzer::new(project.project_arc());
    let user = project.file("q/User.java");
    std::fs::write(user.abs_path(), BROKEN).unwrap();
    let java = java.update(&std::collections::BTreeSet::from([user.clone()]));
    install_overlay(&java, &user, BROKEN);

    assert_witness_refuses_reuse(&java, &user, ExecutionCause::ReuseRefused);
}

#[test]
#[hardwon(
    "#21856: a healthy dirty read marked only the ambient channel; the explicit verdict stayed Content"
)]
fn healthy_coverage_finds_no_witness_and_is_still_refused() {
    let project = InlineTestProject::with_language(Language::Java)
        .file("q/User.java", HEALTHY)
        .build();
    let java = JavaAnalyzer::new(project.project_arc());
    let user = project.file("q/User.java");

    let (outcome, reads) = capture_query_reads(&java, || witness_of(&java, "neverWritten", None));
    assert_eq!(outcome, MalformedNameOutcome::NoWitness);
    assert!(reads.refused_dependences() > 0);
    assert_eq!(
        reads.explicit_verdict(),
        ReuseVerdict::ExecutionDependent(ExecutionCause::ReuseRefused)
    );

    install_dirty_state(
        &java,
        &user,
        HEALTHY,
        DirtyFileStateStatus::TerminalResourceBound,
        |_| {},
    );
    let (outcome, reads) = capture_query_reads(&java, || witness_of(&java, "neverWritten", None));
    assert_eq!(outcome, MalformedNameOutcome::NoWitness);
    assert!(
        reads.execution_dependences() > 0,
        "a healthy dirty entry is still unpersisted input"
    );
    assert_eq!(
        reads.explicit_verdict(),
        ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
        "the explicit verdict must agree with the ambient mark"
    );
    assert!(
        reads
            .channels()
            .has_verdict_cause(ExecutionCause::ReuseRefused)
    );
}

/// Coverage reads dirty entries as captured: it never retries or publishes
/// another file's due retry, so an anchored request over a healthy file leaves
/// every other dirty entry as it was.
#[test]
#[hardwon(
    "#21856: name coverage retried and republished every due dirty file before its filters applied"
)]
fn an_anchored_request_leaves_the_retries_of_other_dirty_files_alone() {
    let mut builder = InlineTestProject::with_language(Language::Java).file("q/User.java", HEALTHY);
    for index in 0..4 {
        builder = builder.file(
            format!("q/Other{index}.java"),
            format!("package q; class Other{index} {{ void lost{index}(int a,\n"),
        );
    }
    let project = builder.build();
    let java = JavaAnalyzer::new(project.project_arc());
    let _user = project.file("q/User.java");
    for index in 0..4 {
        install_dirty_state(
            &java,
            &project.file(format!("q/Other{index}.java")),
            &format!("package q; class Other{index} {{ void lost{index}(int a,\n"),
            DirtyFileStateStatus::Retryable,
            |_| {},
        );
    }
    let attempts = |java: &JavaAnalyzer| -> Vec<_> {
        let mut entries: Vec<_> = java
            .inner
            .state
            .dirty_snapshot()
            .into_iter()
            .map(|(key, dirty)| (key.rel_path, dirty.attempts, format!("{:?}", dirty.status)))
            .collect();
        entries.sort();
        entries
    };
    let before = attempts(&java);
    assert_eq!(before.len(), 4, "the instrument: four due dirty entries");

    let scope = AnalyzerQueryScope::new(&java);
    record_anchored_name_coverage(&java, "present", "q/User.java");
    assert!(
        scope.read_completion().is_ok(),
        "the anchor is healthy, so the answer is complete"
    );
    assert_eq!(attempts(&java), before, "no dirty entry was retried");
}

/// A stop during the dirty walk is reported as a stop, at every poll, and an
/// uncancelled retry names the file.
#[test]
#[hardwon("#21856: the dirty walk of name coverage did not poll cancellation")]
fn cancellation_during_the_dirty_walk_is_a_stop() {
    let mut builder = InlineTestProject::with_language(Language::Java).file("q/User.java", HEALTHY);
    for index in 0..6 {
        builder = builder.file(
            format!("q/Other{index}.java"),
            format!("package q; class Other{index} {{ void lost{index}(int a,\n"),
        );
    }
    let project = builder.build();
    let java = JavaAnalyzer::new(project.project_arc());
    let polls = |java: &JavaAnalyzer| {
        let probe = CancellationToken::cancel_after_checks_for_test(1_000_000);
        java.inner.malformed_name_witness(
            &MalformedNameQuery::Terminals(&["neverWritten".to_owned()]),
            None,
            &probe,
        );
        1_000_000 - probe.cancel_after_checks_remaining_for_test().unwrap()
    };
    let without_dirty_files = polls(&java);
    for index in 0..6 {
        install_unsaved_edit(
            &java,
            &project.file(format!("q/Other{index}.java")),
            &format!("package q; class Other{index} {{ void lost{index}(int a,\n"),
        );
    }
    let consumed = polls(&java);
    assert!(
        consumed >= without_dirty_files + 6,
        "each dirty entry polls: {consumed} vs {without_dirty_files}"
    );
    for checks in 0..=consumed {
        let token = CancellationToken::cancel_after_checks_for_test(checks);
        let outcome = java.inner.malformed_name_witness(
            &MalformedNameQuery::Terminals(&["neverWritten".to_owned()]),
            None,
            &token,
        );
        assert_eq!(
            token.cancel_after_checks_tripped_for_test(),
            outcome == MalformedNameOutcome::Cancelled,
            "a stop after {checks} polls: {outcome:?}"
        );
    }
    assert_eq!(
        witness_of(&java, "neverWritten", None),
        MalformedNameOutcome::Witness(project.file("q/Other0.java"))
    );
}

/// A completed recovered parse that a concurrent retry publishes names the same
/// file whether the publication lands before the dirty entries are captured,
/// between the capture and the persisted read, or after the persisted read:
/// the file is in the store, in the captured entries, or both. The words of the
/// file are withdrawn from the store first, so only the publication restores
/// them, and a fresh analyzer over the same files reads the published words.
#[test]
#[hardwon(
    "#21856: a dirty retry that published between the persisted read and the dirty walk hid the file from name coverage"
)]
fn a_retry_publishing_at_any_moment_still_names_the_file() {
    // A name the malformed file holds, so its stored words matter.
    const NAME: &str = "lostByRecovery";
    let run = |stage: Option<MalformedWitnessStage>| {
        let project = InlineTestProject::with_language(Language::Java)
            .file("q/User.java", BROKEN)
            .build();
        let java = JavaAnalyzer::new(project.project_arc());
        let user = project.file("q/User.java");
        let store_handle = Arc::clone(&java.inner.store_context.store);
        let store =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_handle.as_ref());
        // The state a failed write left: the entry is due, the words are not stored.
        let key = install_dirty_state(
            &java,
            &user,
            BROKEN,
            DirtyFileStateStatus::Retryable,
            |_| {},
        );
        let withdrawn = store.withdraw_recovered_words_for_test();
        assert!(
            !withdrawn.is_empty(),
            "the instrument: the malformed file stored its words"
        );
        let publish = {
            let store = Arc::clone(&store_handle);
            let withdrawn = withdrawn.clone();
            let inner = java.inner.clone();
            let key = key.clone();
            move || {
                // The retry's publication stores the words of its blob.
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                    .publish_recovered_words_for_test(&withdrawn);
                inner
                    .retry_dirty_file_state(&key, "java")
                    .expect("the retained state");
                assert!(
                    !inner.state.dirty_snapshot().contains_key(&key),
                    "the retry published and removed its entry"
                );
            }
        };
        let outcome = match stage {
            None => witness_of(&java, NAME, None),
            Some(stage) => {
                let mut publish = Some(publish);
                with_malformed_witness_hook_for_test(
                    project.root(),
                    move |reached| {
                        if reached == stage {
                            (publish.take().expect("one publication"))();
                        }
                    },
                    || witness_of(&java, NAME, None),
                )
            }
        };
        assert_eq!(
            outcome,
            MalformedNameOutcome::Witness(user.clone()),
            "{stage:?}"
        );
        if stage.is_some() {
            assert!(
                !java.inner.state.dirty_snapshot().contains_key(&key),
                "{stage:?}: the publication happened during the request"
            );
            let fresh = JavaAnalyzer::new(project.project_arc());
            assert_eq!(
                witness_of(&fresh, NAME, None),
                MalformedNameOutcome::Witness(user)
            );
        }
    };
    // No publication: the captured entry alone names the file.
    run(None);
    run(Some(MalformedWitnessStage::AfterDirtyCapture));
    run(Some(MalformedWitnessStage::AfterStoreRead));
}
