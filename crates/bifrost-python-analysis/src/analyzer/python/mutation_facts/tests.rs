use super::*;
use crate::analyzer::python::PythonAnalyzer;
use crate::inline_project::InlineTestProject;
use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::read_verification::{NoSummaryAnswers, replay_lookup};
use brokk_bifrost_analysis::analyzer::{
    LookupKind, LookupQuestion, ReadKey, WorkspaceAnalyzer, capture_query_reads, resolve_analyzer,
};
use std::cell::Cell;

fn module_read(analyzer: &dyn IAnalyzer) -> bool {
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.cached_module_member_mutation_free("pkg", "value", || {
        module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true)
    })
}

fn class_read(analyzer: &dyn IAnalyzer) -> bool {
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.cached_class_member_mutation_free(&[vec!["pkg.C"]], "run", || class_scan(analyzer))
}

fn fact(
    source: &str,
    read: fn(&dyn IAnalyzer) -> bool,
    family: WorkspaceFactFamily,
) -> StableDigest {
    let project = InlineTestProject::with_language(Language::Python)
        .file("caller.py", "from pkg import value, C\n")
        .file("unimported.py", source)
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    // Exercise the memo's warm read after filling outside the outer capture.
    read(workspace.analyzer());
    let (_, reads) = capture_query_reads(workspace.analyzer(), || read(workspace.analyzer()));
    assert_eq!(reads.unattributed_reads(), 0);
    let facts = reads
        .keys()
        .into_iter()
        .filter_map(|key| match key {
            ReadKey::Lookup {
                kind: LookupKind::WorkspaceFact,
                question:
                    LookupQuestion::WorkspaceFact {
                        family: recorded,
                        language,
                        subject,
                    },
                digest,
            } if recorded == family => Some((language, subject, digest)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(facts.len(), 1, "{facts:?}");
    let (language, subject, digest) = &facts[0];
    assert_eq!(
        replay_lookup(
            &workspace,
            LookupKind::WorkspaceFact,
            &LookupQuestion::WorkspaceFact {
                family,
                language: *language,
                subject: subject.clone()
            },
            Default::default(),
            &NoSummaryAnswers
        ),
        Some(*digest)
    );
    *digest
}

#[test]
fn request_mutation_key_matches_original_scope_epoch_generation_and_charge() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("caller.py", "import pkg\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let key = MutationKey {
        scope: analyzer.workspace_scope_read_key(&[Language::Python]),
        epoch: 7,
        generation: 11,
    };
    let same = MutationKey {
        scope: key.scope.clone(),
        epoch: 7,
        generation: 11,
    };
    assert_eq!(key, same);
    assert_ne!(
        key,
        MutationKey {
            epoch: 8,
            ..same.clone()
        }
    );
    assert_ne!(
        key,
        MutationKey {
            generation: 12,
            ..same
        }
    );
    assert_eq!(key.retained_bytes(), std::mem::size_of::<MutationKey>());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18136: function-local imports were invisible to the module-member mutation proof"
)]
fn local_import_write_invalidates_module_mutation_authority() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "a.py",
            "def f():\n    import os\n    os.chmod = replacement\n",
        )
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    assert_eq!(
        brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::python_workspace_module_member_mutation_free(
            workspace.analyzer(), "os", "chmod", 200_000, &|| true
        ),
        Some(false)
    );
}

#[test]
fn module_mutation_unimported_write_changes_the_fact() {
    assert_ne!(
        fact(
            "marker = 0\n",
            module_read,
            WorkspaceFactFamily::PythonModuleMemberMutation
        ),
        fact(
            "import pkg\npkg.value = None\n",
            module_read,
            WorkspaceFactFamily::PythonModuleMemberMutation
        )
    );
}
#[test]
fn module_mutation_same_snapshot_repeats_the_fact() {
    assert_eq!(
        fact(
            "marker = 0\n",
            module_read,
            WorkspaceFactFamily::PythonModuleMemberMutation
        ),
        fact(
            "marker = 0\n",
            module_read,
            WorkspaceFactFamily::PythonModuleMemberMutation
        )
    );
}
#[test]
fn module_mutation_leading_comment_preserves_the_fact() {
    assert_eq!(
        fact(
            "import pkg\npkg.value = None\n",
            module_read,
            WorkspaceFactFamily::PythonModuleMemberMutation
        ),
        fact(
            "# unchanged mutation\nimport pkg\npkg.value = None\n",
            module_read,
            WorkspaceFactFamily::PythonModuleMemberMutation
        )
    );
}
#[test]
fn class_mutation_unimported_write_rejects_its_fact() {
    use brokk_bifrost_analysis::analyzer::read_verification::{
        ChangedFacts, LookupMemo, ReadVerdict, verify_read_set,
    };
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("caller.py", "from pkg import C\n")
        .file("unimported.py", "marker = 0\n")
        .build();
    let base = project.workspace_analyzer(Default::default());
    class_read(base.analyzer());
    let (_, capture) = capture_query_reads(base.analyzer(), || class_read(base.analyzer()));
    assert_eq!(capture.unattributed_reads(), 0);
    let reads = capture.keys();
    assert_eq!(
        reads.len(),
        1,
        "only the class-mutation Fact is needed: {reads:?}"
    );
    assert!(matches!(
        &reads[0],
        ReadKey::Lookup {
            question: LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::PythonClassMemberMutation,
                ..
            },
            ..
        }
    ));
    project
        .file("unimported.py")
        .write("from pkg import C\nC.run = None\n")
        .unwrap();
    let head = project.workspace_analyzer(Default::default());
    let changed = ChangedFacts::between(&base, &head);
    let verdict = verify_read_set(
        &head,
        &changed,
        &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
        &reads,
        Default::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    assert_ne!(
        verdict,
        ReadVerdict::Unchanged,
        "own Fact must reject without field-slot coverage"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#2445: delegate-owned mutation captures rejected Facts recorded through the workspace facade"
)]
fn class_mutation_same_snapshot_repeats_the_fact() {
    assert_eq!(
        fact(
            "marker = 0\n",
            class_read,
            WorkspaceFactFamily::PythonClassMemberMutation
        ),
        fact(
            "marker = 0\n",
            class_read,
            WorkspaceFactFamily::PythonClassMemberMutation
        )
    );
}
#[test]
fn class_mutation_leading_comment_preserves_the_fact() {
    assert_eq!(
        fact(
            "from pkg import C\nC.run = None\n",
            class_read,
            WorkspaceFactFamily::PythonClassMemberMutation
        ),
        fact(
            "# unchanged mutation\nfrom pkg import C\nC.run = None\n",
            class_read,
            WorkspaceFactFamily::PythonClassMemberMutation
        )
    );
}

const WITNESS: &str = "import pkg\npkg.value = None\n";

/// The workspace-fact certificates `read` records for `family`.
fn recorded_facts(
    analyzer: &dyn IAnalyzer,
    family: WorkspaceFactFamily,
    read: impl FnOnce(),
) -> Vec<(FactSubject, StableDigest)> {
    let (_, reads) = capture_query_reads(analyzer, read);
    reads
        .keys()
        .into_iter()
        .filter_map(|key| match key {
            ReadKey::Lookup {
                kind: LookupKind::WorkspaceFact,
                question:
                    LookupQuestion::WorkspaceFact {
                        family: recorded,
                        subject,
                        ..
                    },
                digest,
            } if recorded == family => Some((subject, digest)),
            _ => None,
        })
        .collect()
}

fn module_scan(analyzer: &dyn IAnalyzer, max_nodes: usize) -> Option<bool> {
    module_member_mutation_free(analyzer, "pkg", "value", max_nodes, &|| true)
}

fn class_scan(analyzer: &dyn IAnalyzer) -> Option<bool> {
    class_groups_mutation_free(analyzer, &[vec!["pkg.C"]], "run")
}

fn module_replay(workspace: &WorkspaceAnalyzer) -> Option<StableDigest> {
    replay_lookup(
        workspace,
        LookupKind::WorkspaceFact,
        &LookupQuestion::WorkspaceFact {
            family: WorkspaceFactFamily::PythonModuleMemberMutation,
            language: Language::Python,
            subject: FactSubject::NamedMember {
                owner: "pkg".into(),
                member: "value".into(),
            },
        },
        Default::default(),
        &NoSummaryAnswers,
    )
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14869: an unreadable Python source was a completed mutation negative, memoized and replayed"
)]
fn unreadable_source_has_no_completed_answer_memo_or_digest() {
    let (_fixture, project, workspace) = crate::refusing_project::refusing_workspace(
        &[
            ("caller.py", "from pkg import value, C\n"),
            ("unimported.py", "marker = 0\n"),
        ],
        &["unimported.py"],
    );
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    let groups = [vec!["pkg.C"]];

    // Control: with every file readable the same scans complete.
    assert_eq!(module_scan(analyzer, 200_000), Some(true));
    assert!(module_replay(&workspace).is_some());

    project.arm(true);
    SCAN_REFUSAL.with_borrow_mut(|slot| {
        *slot = Some(("unimported.py".into(), |_| {
            std::io::Error::other("unavailable generation source")
        }))
    });
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    assert_eq!(module_scan(analyzer, 200_000), None);
    assert_eq!(class_groups_mutation_free(analyzer, &groups, "run"), None);
    // The injected refusal now fails inside the captured generation read, so
    // it records what a real failed read records: a store failure.
    assert!(
        scope
            .captured_read_incompleteness()
            .iter()
            .any(|cause| matches!(cause, QueryReadIncomplete::StoreFailure(_))),
        "{:?}",
        scope.captured_read_incompleteness()
    );
    drop(scope);
    assert_eq!(module_replay(&workspace), None, "no digest to replay");
    assert!(
        recorded_facts(
            analyzer,
            WorkspaceFactFamily::PythonClassMemberMutation,
            || {
                class_groups_mutation_free(analyzer, &groups, "run");
            }
        )
        .is_empty(),
        "an unavailable scan emits no group negative"
    );
    assert!(
        recorded_facts(
            analyzer,
            WorkspaceFactFamily::PythonModuleMemberMutation,
            || {
                module_scan(analyzer, 200_000);
            }
        )
        .is_empty()
    );

    // Neither memo published the conservative false as a completed answer.
    assert!(
        !python.cached_module_member_mutation_free("pkg", "value", || {
            module_scan(analyzer, 200_000)
        })
    );
    assert!(
        !python.cached_class_member_mutation_free(&groups, "run", || {
            class_groups_mutation_free(analyzer, &groups, "run")
        })
    );
    project.arm(false);
    SCAN_REFUSAL.with_borrow_mut(|slot| *slot = None);
    let rescanned = Cell::new(0);
    assert!(
        python.cached_module_member_mutation_free("pkg", "value", || {
            rescanned.set(rescanned.get() + 1);
            module_scan(analyzer, 200_000)
        })
    );
    assert!(
        python.cached_class_member_mutation_free(&groups, "run", || {
            rescanned.set(rescanned.get() + 1);
            class_groups_mutation_free(analyzer, &groups, "run")
        })
    );
    assert_eq!(rescanned.get(), 2, "the failed fills left nothing to reuse");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14869: a malformed Python file before a witness was a completed negative"
)]
fn malformed_source_before_a_witness_has_no_completed_answer() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("a_malformed.py", "def broken(:\n")
        .file("z_witness.py", WITNESS)
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    assert_eq!(module_scan(analyzer, 200_000), None);
    assert!(
        recorded_facts(
            analyzer,
            WorkspaceFactFamily::PythonModuleMemberMutation,
            || {
                module_scan(analyzer, 200_000);
            }
        )
        .is_empty()
    );
    assert_eq!(
        class_groups_mutation_free(analyzer, &[vec!["pkg.C"]], "run"),
        None
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14869: an exhausted Python mutation node budget was a completed negative"
)]
fn exhausted_node_budget_has_no_completed_answer() {
    use brokk_bifrost_python::runtime_values::PythonModuleMemberMutation;
    assert_eq!(
        witness_verdict(Some(PythonModuleMemberMutation::Budget)),
        None
    );
    assert_eq!(witness_verdict(None), Some(true));
    for (source, completed) in [(WITNESS, false), ("marker = 0\n", true)] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("unimported.py", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        assert_eq!(module_scan(analyzer, 1), None, "{source}");
        assert_eq!(module_scan(analyzer, 200_000), Some(completed), "{source}");
    }
}

#[test]
fn witness_emits_one_group_negative_and_a_clean_scan_emits_every_group() {
    let groups = [vec!["pkg.Other"], vec!["pkg.C"]];
    let negative = |source: &str| {
        let project = InlineTestProject::with_language(Language::Python)
            .file("unimported.py", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let mut answer = None;
        let facts = recorded_facts(
            analyzer,
            WorkspaceFactFamily::PythonClassMemberMutation,
            || answer = class_groups_mutation_free(analyzer, &groups, "run"),
        );
        (answer, facts)
    };
    let (answer, facts) = negative("from pkg import C\nC.run = None\n");
    assert_eq!(answer, Some(false));
    assert_eq!(
        facts,
        vec![(
            FactSubject::name_group_member(vec!["pkg.C".into()], "run".into()),
            answer_digest(false)
        )]
    );
    let (answer, facts) = negative("marker = 0\n");
    assert_eq!(answer, Some(true));
    assert_eq!(facts.len(), 2, "{facts:?}");
    assert!(
        facts
            .iter()
            .all(|(_, digest)| *digest == answer_digest(true))
    );
}

// ---------------------------------------------------------------------------
// The request-scoped index must be indistinguishable from one scan per pair
// (#16276).
// ---------------------------------------------------------------------------

/// Everything a caller can observe of one question.
struct Observed<T = Option<bool>> {
    answer: T,
    causes: Vec<QueryReadIncomplete>,
    reads: std::collections::BTreeSet<ReadKey>,
    /// Funnel crossings the question could not attribute to a key.
    unattributed: usize,
    /// Execution dependences the question marked on the caller's ledger: a
    /// fresh record of an execution-dependent cause marks one, so a failure
    /// reported twice marks two.
    dependences: usize,
}

fn observe<T>(analyzer: &dyn IAnalyzer, question: impl FnOnce() -> T) -> Observed<T> {
    let causes = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let (answer, reads) = capture_query_reads(analyzer, question);
    Observed {
        answer,
        causes: causes.captured_read_incompleteness(),
        unattributed: reads.unattributed_reads(),
        dependences: reads.execution_dependences(),
        reads: reads.keys().into_iter().collect(),
    }
}

const PARITY_MODULES: [&str; 5] = ["os", "subprocess", "pkg", "sys", "missing"];
const PARITY_MEMBERS: [&str; 7] = [
    "system", "run", "value", "extra", "getcwd", "__dict__", "modules",
];

/// Whether `extra` is a project read a replayed pass may add to a scan's reads.
fn is_project_path_read(extra: &ReadKey) -> bool {
    matches!(extra, ReadKey::PathAbsent { .. } | ReadKey::File { .. })
}

/// Ask every (module, member, budget) pair through requests in several orders,
/// so each pair is sometimes the one that fills its module's index and
/// sometimes a hit of an index another member filled, and require:
///
/// - each answer, incomplete cause and read set matches a scan of that pair; a
///   hit may read more than a scan (it replays the whole pass's path probes,
///   where a scan reads only up to its deciding file) but never less;
/// - a hit records exactly what the miss of the same pair recorded;
/// - answers, causes and read sets of a pair do not depend on the order the
///   pairs were asked in, nor on which member triggered the fill.
fn assert_index_matches_scans(label: &str, workspace: &WorkspaceAnalyzer, budgets: &[usize]) {
    assert_index_matches_scans_keeping(label, workspace, budgets, true);
}

/// `kept` is false when a pass may end on a transient failure, which no later
/// question may reuse: then every such question builds its own pass.
fn assert_index_matches_scans_keeping(
    label: &str,
    workspace: &WorkspaceAnalyzer,
    budgets: &[usize],
    kept: bool,
) {
    type Pair = (&'static str, &'static str, usize);
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    let pairs: Vec<Pair> = PARITY_MODULES
        .into_iter()
        .flat_map(|module| {
            PARITY_MEMBERS
                .into_iter()
                .flat_map(move |member| budgets.iter().map(move |&budget| (module, member, budget)))
        })
        .collect();
    let scanned: Vec<Observed> = pairs
        .iter()
        .map(|&(module, member, budget)| {
            observe(analyzer, || {
                record_module_answer(analyzer, module, member, &|| true, |stop| {
                    direct_member_mutation_free(analyzer, module, member, budget, stop)
                })
            })
        })
        .collect();
    let distinct = pairs
        .iter()
        .map(|&(module, _, budget)| (module, budget))
        .collect::<std::collections::BTreeSet<_>>();
    let mut rotated = pairs.clone();
    rotated.rotate_left(pairs.len() / 3 + 1);
    let mut reversed = pairs.clone();
    reversed.reverse();
    let mut first_asked: Option<std::collections::BTreeMap<Pair, Observed>> = None;
    for (order, asked) in [
        ("forward", &pairs),
        ("reversed", &reversed),
        ("rotated", &rotated),
    ] {
        python.advance_isolated_input_epoch_for_test();
        let _request = AnalyzerQueryScope::new(analyzer);
        let memo = python
            .active_query_request_memo::<PythonMutationRequestMemo>()
            .expect("a query scope has request memos");
        let mut this_order = std::collections::BTreeMap::new();
        for &pair in asked {
            let (module, member, budget) = pair;
            let scan = &scanned[pairs
                .iter()
                .position(|candidate| *candidate == pair)
                .unwrap()];
            let mut askings = Vec::new();
            for asking in ["first", "again"] {
                let indexed = observe(analyzer, || {
                    module_member_mutation_free(analyzer, module, member, budget, &|| true)
                });
                let what =
                    format!("{label} [{order}]: {module}.{member} budget {budget} ({asking})");
                assert_eq!(indexed.answer, scan.answer, "{what}");
                assert_eq!(indexed.causes, scan.causes, "{what}");
                let missing = scan.reads.difference(&indexed.reads).collect::<Vec<_>>();
                assert!(missing.is_empty(), "{what}: reads dropped: {missing:?}");
                for extra in indexed.reads.difference(&scan.reads) {
                    assert!(
                        is_project_path_read(extra),
                        "{what}: only project path reads may be added: {extra:?}"
                    );
                }
                askings.push(indexed);
            }
            let [first, again] = <[Observed; 2]>::try_from(askings).ok().unwrap();
            assert_eq!(
                first.reads, again.reads,
                "{label} [{order}]: {module}.{member} {budget}: a hit must record what the miss recorded"
            );
            assert_eq!(first.causes, again.causes);
            this_order.insert(pair, first);
        }
        let fills = (
            memo.file_fills.load(std::sync::atomic::Ordering::Relaxed),
            memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
        );
        if kept {
            assert_eq!(
                fills,
                (1, distinct.len()),
                "{label} [{order}]: one listing per request and one pass per (module, budget)"
            );
        } else {
            assert!(
                fills.1 >= distinct.len(),
                "{label} [{order}]: {fills:?} {}",
                distinct.len()
            );
        }
        match &first_asked {
            None => first_asked = Some(this_order),
            Some(reference) => {
                for (pair, observed) in &this_order {
                    let expected = &reference[pair];
                    let what = format!("{label} [{order}]: {pair:?}");
                    assert_eq!(observed.answer, expected.answer, "{what}");
                    assert_eq!(observed.causes, expected.causes, "{what}");
                    assert_eq!(
                        observed.reads, expected.reads,
                        "{what}: reads depend on query order"
                    );
                }
            }
        }
    }
}

/// Writes that name one member, and uses that do not: some modules end clean,
/// some are written, and no file hands a module to code the walk cannot follow.
const PARITY_FILES: [(&str, &str); 5] = [
    (
        "a_clean.py",
        "import os\nimport subprocess\nos.getcwd()\nsubprocess.run\n",
    ),
    ("b_write.py", "import os\nos.system = None\n"),
    (
        "c_patch.py",
        "from unittest import mock\nmock.patch(\"subprocess.run\")\nmock.patch(\"pkg.value\")\n",
    ),
    (
        "d_table_write.py",
        "import sys\nsys.modules[\"pkg\"].extra = 1\n",
    ),
    (
        "e_table_read.py",
        "import sys\nvalue = sys.modules[\"pkg\"].value\n",
    ),
];

/// `PARITY_FILES` plus one more file, sorting before every base file, between
/// `b_write.py` and `c_patch.py`, and after every base file: the scan order
/// really varies, so a stopping event is met before and after named writes.
fn parity_files_with(
    stem: &'static str,
    source: &'static str,
) -> [(&'static str, Vec<(String, &'static str)>); 3] {
    let base = || {
        PARITY_FILES
            .iter()
            .map(|(path, source)| ((*path).to_owned(), *source))
    };
    let with = |position: &'static str, name: String| {
        let mut files = base().collect::<Vec<_>>();
        files.push((name, source));
        files.sort();
        (position, files)
    };
    [
        with("first", format!("0_{stem}.py")),
        with("middle", format!("bb_{stem}.py")),
        with("last", format!("z_{stem}.py")),
    ]
}

#[test]
fn index_matches_scans_across_witnesses_and_escapes() {
    let mut fixtures = vec![(
        "witnesses".to_owned(),
        PARITY_FILES
            .iter()
            .map(|(path, source)| ((*path).to_owned(), *source))
            .collect::<Vec<_>>(),
    )];
    for (what, stem, source) in [
        (
            "module reflection",
            "reflection0",
            "import os\nos.__dict__.update(system=f)",
        ),
        (
            "module reflection",
            "reflection1",
            "import os\nos.__setattr__('path', f)",
        ),
        (
            "module reflection",
            "reflection2",
            "import os\ngetattr(os,name)",
        ),
        (
            "module reflection",
            "reflection3",
            "import sys\ngetattr(sys.modules['os'],'__dict__')['system']=f",
        ),
        (
            "module reflection",
            "reflection4",
            "import sys\nsys.modules['os'].__setattr__('system', f)",
        ),
        (
            "module reflection",
            "reflection5",
            "from unittest import mock\nmock.patch('os.__class__')",
        ),
        (
            "module reflection",
            "reflection6",
            "import sys\nimport os.sub as m\nm=sys.modules['os']\nm.system=f",
        ),
        (
            "module reflection",
            "reflection7",
            "import os\nos.ｓystem=f",
        ),
        (
            "module reflection",
            "reflection8",
            "import sys\n(sys.modules['os']).getcwd()",
        ),
        (
            "module reflection",
            "reflection9",
            "import os\n[getattr(os, 'x') for getattr in [leak]]",
        ),
        (
            "module reflection",
            "reflection10",
            "from unittest import mock\nmock.patch('os.__class__', C)",
        ),
        // An unresolved `x.modules` may be `sys.modules`: it refuses every module.
        (
            "unresolved x.modules",
            "unresolved",
            "def f(x):\n    return x.modules\n",
        ),
        // `pkg.__dict__` hands out every member of pkg and no other module.
        ("pkg.__dict__", "dict", "import pkg\nprint(pkg.__dict__)\n"),
        // Storing a module in `sys.modules` makes an alias of it.
        (
            "module stored in sys.modules",
            "store",
            "import sys\nimport os\nsys.modules[\"alias\"] = os\n",
        ),
        (
            "dynamic sys.modules key",
            "dynamic",
            "import sys\ndef f(name):\n    return sys.modules[name]\n",
        ),
        (
            "mock.patch.dict(sys.modules)",
            "patch_dict",
            "from unittest import mock\nimport os\nmock.patch.dict(\"sys.modules\", {\"os\": os})\n",
        ),
        (
            "mock.patch.dict(in_dict=sys.modules)",
            "patch_in_dict",
            "from unittest.mock import patch\nimport os\npatch.dict(in_dict=\"sys.modules\", os=os)\n",
        ),
        ("malformed", "malformed", "def broken(:\n"),
    ] {
        for (position, files) in parity_files_with(stem, source) {
            fixtures.push((format!("{what}, {position}"), files));
        }
    }
    check_parity_fixtures(fixtures);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#23090: from-import of a ModuleType member (from os import __dict__) replaced module members without refusing them"
)]
fn namespace_imports_escape() {
    let mut fixtures = Vec::new();
    for (stem, source, expected) in [
        (
            "alias",
            "from os import __dict__ as d\nd['getenv'] = f",
            [false, false],
        ),
        (
            "group",
            "from os import (getenv, __setattr__ as s)",
            [false, false],
        ),
        ("child", "from os.path import __dict__", [true, false]),
        ("relative", "from .pkg import __class__", [false, false]),
        ("ordinary", "from os import getenv", [true, true]),
    ] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("target.py", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        resolve_analyzer::<PythonAnalyzer>(analyzer)
            .unwrap()
            .isolate_input_epoch_for_test();
        let _request = AnalyzerQueryScope::new(analyzer);
        for (module, free) in [
            ("other", stem != "relative"),
            ("os", expected[0]),
            ("os.path", expected[1]),
        ] {
            let direct = record_module_answer(analyzer, module, "getenv", &|| true, |stop| {
                direct_member_mutation_free(analyzer, module, "getenv", usize::MAX, stop)
            });
            assert_eq!(direct, Some(free), "{stem}: {module}");
            assert_eq!(
                module_member_mutation_free(analyzer, module, "getenv", usize::MAX, &|| true),
                direct,
                "{stem}: {module}"
            );
        }
        for (position, files) in parity_files_with(stem, source) {
            fixtures.push((format!("{stem}, {position}"), files));
        }
    }
    check_parity_fixtures(fixtures);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22765: writes through importlib.import_module/__import__ call results replaced module members while the proof stayed certified"
)]
fn importer_result_writer_survives_reach_indexing() {
    for writer in [true, false] {
        let mut project = InlineTestProject::with_language(Language::Python)
            .file("caller.py", "import os\nos.chmod(path, mode)\n");
        if writer {
            project = project.file(
                "writer.py",
                "import importlib\nimportlib.import_module('os').chmod = f\n",
            );
        }
        let project = project.build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        resolve_analyzer::<PythonAnalyzer>(analyzer)
            .unwrap()
            .isolate_input_epoch_for_test();
        let _request = AnalyzerQueryScope::new(analyzer);
        let ask = |module, member| {
            module_member_mutation_free(analyzer, module, member, usize::MAX, &|| true)
        };
        assert_eq!(ask("json", "dumps"), Some(true));
        let indexed = ask("os", "chmod");
        let direct = record_module_answer(analyzer, "os", "chmod", &|| true, |stop| {
            direct_member_mutation_free(analyzer, "os", "chmod", usize::MAX, stop)
        });
        assert_eq!(indexed, direct);
        assert_eq!(direct, Some(!writer));
    }
}

fn check_parity_fixtures(fixtures: Vec<(String, Vec<(String, &str)>)>) {
    for (label, files) in fixtures {
        let mut project = InlineTestProject::with_language(Language::Python);
        for (path, source) in &files {
            project = project.file(path, *source);
        }
        let project = project.build();
        let workspace = project.workspace_analyzer(Default::default());
        assert_index_matches_scans(&label, &workspace, &[usize::MAX, 200_000]);
    }
}

/// A module's index reads the files that can replace its members, not the
/// files an earlier module's walk proved have nothing to say about it.
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#19476: every queried module read, parsed and walked every Python file again"
)]
fn a_later_module_reads_only_the_files_that_can_reach_it() {
    let mut project = InlineTestProject::with_language(Language::Python);
    for (path, source) in PARITY_FILES {
        project = project.file(path, source);
    }
    let project = project.file("pkg/__init__.py", "value = 1\n").build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    let _request = AnalyzerQueryScope::new(analyzer);
    let loaded = |module: &str| {
        LOADED_FILES.take();
        let answer = module_member_mutation_free(analyzer, module, "absent", usize::MAX, &|| true);
        assert_eq!(answer, Some(true), "{module}");
        let mut files = LOADED_FILES.take();
        files.sort();
        files
            .iter()
            .map(|file| file.to_string_lossy().replace('\\', "/"))
            .collect::<Vec<_>>()
    };
    let tables = ["d_table_write.py", "e_table_read.py"];
    assert_eq!(loaded("missing").len(), 6);
    assert_eq!(loaded("other"), tables);
    assert_eq!(
        loaded("os"),
        [&["a_clean.py", "b_write.py"][..], &tables].concat()
    );
    assert_eq!(
        loaded("subprocess"),
        [&["a_clean.py", "c_patch.py"][..], &tables].concat()
    );
}

#[test]
fn index_matches_scans_across_node_budgets() {
    let mut project = InlineTestProject::with_language(Language::Python);
    for (path, source) in PARITY_FILES {
        project = project.file(path, source);
    }
    // A file after the writers that only a generous budget can finish.
    let long = "import os\n".to_owned() + &"os.getcwd()\n".repeat(200);
    let project = project.file("f_long.py", &long).build();
    let workspace = project.workspace_analyzer(Default::default());
    assert_index_matches_scans(
        "budgets",
        &workspace,
        &[1, 8, 24, 40, 64, 200, 400, 5_000, usize::MAX],
    );
}

/// The error kinds an unreadable source can fail with, each of which the scan
/// reports differently: the others leave the cause to admission.
type RefusalError = fn(&std::path::Path) -> std::io::Error;

fn unreadable_kinds() -> [(&'static str, RefusalError); 5] {
    [
        ("other io error", |_| std::io::Error::other("refused")),
        ("invalid data", |_| {
            std::io::Error::from(std::io::ErrorKind::InvalidData)
        }),
        ("permission denied", |_| {
            std::io::Error::from(std::io::ErrorKind::PermissionDenied)
        }),
        ("contained read refusal", |path| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                brokk_bifrost_core::contained_read::ContainedReadRefusal {
                    rel_path: path.to_path_buf(),
                    cause:
                        brokk_bifrost_core::contained_read::ContainedReadRefusalCause::Containment,
                },
            )
        }),
        ("not a regular file", |_| {
            brokk_bifrost_core::contained_read::NonRegularFile::error()
        }),
    ]
}

#[test]
fn index_matches_scans_across_unreadable_sources() {
    for (kind, error) in unreadable_kinds() {
        // Before the writers, between them, and after every writer.
        for refused in ["0_refused.py", "bc_refused.py", "z_refused.py"] {
            let mut files = PARITY_FILES.to_vec();
            files.push((refused, "import os\n"));
            files.sort();
            let (_fixture, project, workspace) =
                crate::refusing_project::refusing_workspace(&files, &[refused]);
            project.fail_with(error);
            project.arm(true);
            SCAN_REFUSAL.with_borrow_mut(|slot| *slot = Some((refused.into(), error)));
            assert_index_matches_scans_keeping(
                &format!("{kind}, {refused}"),
                &workspace,
                &[usize::MAX],
                // Content and refusals are kept; I/O failures may recover.
                !matches!(kind, "other io error" | "permission denied"),
            );
            SCAN_REFUSAL.with_borrow_mut(|slot| *slot = None);
        }
    }
}

#[test]
fn cancelled_fill_publishes_nothing() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "import os\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    let _request = AnalyzerQueryScope::new(analyzer);
    let memo = python
        .active_query_request_memo::<PythonMutationRequestMemo>()
        .unwrap();
    let fills = || {
        (
            memo.file_fills.load(std::sync::atomic::Ordering::Relaxed),
            memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
        )
    };
    assert_eq!(
        module_member_mutation_free(analyzer, "os", "system", 200_000, &|| false),
        None
    );
    assert_eq!(fills().1, 0, "a caller that stopped never started the pass");
    {
        let token = brokk_bifrost_core::cancellation::CancellationToken::new();
        token.cancel();
        let _cancelled = AnalyzerQueryScope::with_cancellation(analyzer, &token);
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        assert_eq!(
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
            None
        );
        assert!(
            scope
                .captured_read_incompleteness()
                .contains(&QueryReadIncomplete::Cancelled)
        );
    }
    let cancelled = fills();
    assert_eq!(
        module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
        Some(true)
    );
    let after = fills();
    assert_eq!(
        after.1,
        cancelled.1 + 1,
        "the cancelled pass left nothing to reuse"
    );
}

#[test]
fn a_transient_failure_answers_one_question_and_is_not_kept() {
    let files = [("a_ok.py", "import os\n"), ("b_refused.py", "import os\n")];
    let transient_kinds: [(&str, RefusalError); 2] = [
        ("other io error", |_| std::io::Error::other("refused")),
        ("permission denied", |_| {
            std::io::Error::from(std::io::ErrorKind::PermissionDenied)
        }),
    ];
    for (kind, error) in transient_kinds {
        let (_fixture, project, workspace) =
            crate::refusing_project::refusing_workspace(&files, &["b_refused.py"]);
        project.fail_with(error);
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        python.isolate_input_epoch_for_test();
        let _request = AnalyzerQueryScope::new(analyzer);
        let memo = python
            .active_query_request_memo::<PythonMutationRequestMemo>()
            .unwrap();
        let fills = || memo.index_fills.load(std::sync::atomic::Ordering::Relaxed);
        project.arm(true);
        SCAN_REFUSAL.with_borrow_mut(|slot| *slot = Some(("b_refused.py".into(), error)));
        assert_eq!(
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
            None,
            "{kind}"
        );
        // The failure recovered: the next question reads the file again.
        project.arm(false);
        SCAN_REFUSAL.with_borrow_mut(|slot| *slot = None);
        assert_eq!(
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
            Some(true),
            "{kind}: a transient failure must not be kept for the request"
        );
        assert_eq!(fills(), 2, "{kind}");
    }
    // A failure the file's content decides is kept: the same file answers the
    // same way for the rest of the request.
    let (_fixture, project, workspace) =
        crate::refusing_project::refusing_workspace(&files, &["b_refused.py"]);
    project.fail_with(|_| std::io::Error::from(std::io::ErrorKind::InvalidData));
    project.arm(true);
    SCAN_REFUSAL.with_borrow_mut(|slot| {
        *slot = Some(("b_refused.py".into(), |_| {
            std::io::Error::from(std::io::ErrorKind::InvalidData)
        }))
    });
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    let _request = AnalyzerQueryScope::new(analyzer);
    let memo = python
        .active_query_request_memo::<PythonMutationRequestMemo>()
        .unwrap();
    for _ in 0..2 {
        let refused = observe(analyzer, || {
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true)
        });
        assert_eq!(refused.answer, None);
        assert_one_cause(
            &refused.causes,
            OneFailure::SourceContent,
            "a content-refused file",
        );
    }
    assert_eq!(
        memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the pass that met a content refusal is kept"
    );
}

#[test]
fn a_failed_listing_is_reported_and_retried() {
    let (_fixture, project, workspace) =
        crate::refusing_project::refusing_workspace(&[("a.py", "import os\n")], &[]);
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    let _request = AnalyzerQueryScope::new(analyzer);
    let memo = python
        .active_query_request_memo::<PythonMutationRequestMemo>()
        .unwrap();
    project.fail_listing(true);
    SCAN_LISTING_UNAVAILABLE.set(true);
    let failed = observe(analyzer, || {
        module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true)
    });
    assert_eq!(failed.answer, None);
    // The inventory is its own reporter: its cause and its unattributed read,
    // and nothing the scan adds on top.
    assert!(
        matches!(
            failed.causes.as_slice(),
            [QueryReadIncomplete::SemanticEvidenceUnavailable(_)]
        ),
        "exactly one cause, the inventory's own: {:?}",
        failed.causes
    );
    assert_eq!(
        failed.unattributed, 1,
        "the inventory's own unattributed read"
    );
    project.fail_listing(false);
    SCAN_LISTING_UNAVAILABLE.set(false);
    assert_eq!(
        module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
        Some(true),
        "the failed inventory must not be kept"
    );
    assert_eq!(
        memo.file_fills.load(std::sync::atomic::Ordering::Relaxed),
        2
    );
}

#[test]
fn a_request_cancelled_after_the_fill_gets_no_answer_from_the_kept_index() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "import os\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let _request = AnalyzerQueryScope::new(analyzer);
    assert_eq!(
        module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
        Some(true)
    );
    let token = brokk_bifrost_core::cancellation::CancellationToken::new();
    token.cancel();
    let _cancelled = AnalyzerQueryScope::with_cancellation(analyzer, &token);
    let causes = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let (answer, reads) = capture_query_reads(analyzer, || {
        module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true)
    });
    assert_eq!(answer, None, "a hit must not certify after cancellation");
    assert!(
        causes
            .captured_read_incompleteness()
            .contains(&QueryReadIncomplete::Cancelled)
    );
    assert!(
        recorded_facts_of(&reads).is_empty(),
        "no fact digest for an answer that was not given"
    );
}

/// The workspace-fact keys of one family a capture recorded.
fn fact_keys_of(
    reads: &brokk_bifrost_analysis::analyzer::ReadLedger,
    family: WorkspaceFactFamily,
) -> Vec<ReadKey> {
    reads
        .keys()
        .into_iter()
        .filter(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::WorkspaceFact,
                    question: LookupQuestion::WorkspaceFact {
                        family: recorded,
                        ..
                    },
                    ..
                } if *recorded == family
            )
        })
        .collect()
}

fn recorded_facts_of(reads: &brokk_bifrost_analysis::analyzer::ReadLedger) -> Vec<ReadKey> {
    fact_keys_of(reads, WorkspaceFactFamily::PythonModuleMemberMutation)
}

#[test]
fn an_index_built_from_an_inventory_that_was_not_kept_is_not_kept() {
    // A transient manifest read leaves module names path-derived and publishes
    // an unattributed read, so the inventory is not kept. The index built from
    // those names must not be kept either: once the manifest recovers, the
    // inventory has the right names and the index would still answer from the
    // wrong ones.
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "import pkg\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    let _request = AnalyzerQueryScope::new(analyzer);
    let memo = python
        .active_query_request_memo::<PythonMutationRequestMemo>()
        .unwrap();
    let fills = || {
        (
            memo.file_fills.load(std::sync::atomic::Ordering::Relaxed),
            memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
        )
    };
    let ask = || module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true);
    UNREUSABLE_INVENTORY.set(true);
    assert_eq!(ask(), Some(true));
    UNREUSABLE_INVENTORY.set(false);
    assert_eq!(ask(), Some(true));
    assert_eq!(
        fills(),
        (2, 2),
        "the unkept inventory is rebuilt and the index with it"
    );
    assert_eq!(ask(), Some(true));
    assert_eq!(fills(), (2, 2), "the recovered pair is kept");
}

#[test]
fn concurrent_questions_of_one_request_share_one_fill() {
    use brokk_bifrost_core::analyzer::carried_context::CarriedContext;
    let mut project = InlineTestProject::with_language(Language::Python);
    for (path, source) in PARITY_FILES {
        project = project.file(path, source);
    }
    let project = project.build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    let _request = AnalyzerQueryScope::new(analyzer);
    let memo = python
        .active_query_request_memo::<PythonMutationRequestMemo>()
        .unwrap();
    let carried = CarriedContext::current();
    let start = std::sync::Barrier::new(6);
    let answers = std::thread::scope(|scope| {
        let handles = PARITY_MEMBERS
            .into_iter()
            .take(6)
            .map(|member| {
                let (carried, start) = (&carried, &start);
                scope.spawn(move || {
                    carried.run(|| {
                        start.wait();
                        (
                            member,
                            module_member_mutation_free(analyzer, "pkg", member, 200_000, &|| true),
                        )
                    })
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    for (member, answer) in answers {
        assert_eq!(
            answer,
            direct_member_mutation_free(
                analyzer,
                "pkg",
                member,
                200_000,
                &QuestionStop::new(analyzer, &|| true),
            ),
            "{member}"
        );
    }
    assert_eq!(
        (
            memo.file_fills.load(std::sync::atomic::Ordering::Relaxed),
            memo.index_fills.load(std::sync::atomic::Ordering::Relaxed)
        ),
        (1, 1),
        "concurrent callers must not each list and reparse the workspace"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18462: malformed Python caused a workspace scan on every warm request"
)]
fn malformed_refusal_replays_across_requests() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/a.py", "import os\n")
        .file("pkg/z.py", "def broken(:\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    let ask = || {
        let _request = AnalyzerQueryScope::new(analyzer);
        let memo = python
            .active_query_request_memo::<PythonMutationRequestMemo>()
            .unwrap();
        let result = observe(analyzer, || {
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true)
        });
        let fills = (
            memo.file_fills.load(std::sync::atomic::Ordering::Relaxed),
            memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
        );
        (result, fills)
    };
    let (cold, fills) = ask();
    assert_eq!(fills, (1, 1));
    assert_eq!(cold.answer, None);
    assert!(!cold.causes.is_empty());
    let (warm, fills) = ask();
    assert_eq!(fills, (0, 0));
    assert_eq!(warm.answer, cold.answer);
    assert_eq!(warm.causes, cold.causes);
    assert_eq!(warm.reads, cold.reads);
    // An in-place fix advances the input epoch, which retires the refusal.
    project.file("pkg/z.py").write("value = 1\n").unwrap();
    python.advance_isolated_input_epoch_for_test();
    let updated = workspace.update(&std::collections::BTreeSet::from(
        [project.file("pkg/z.py")],
    ));
    let analyzer = updated.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    let _request = AnalyzerQueryScope::new(analyzer);
    let memo = python
        .active_query_request_memo::<PythonMutationRequestMemo>()
        .unwrap();
    assert_eq!(
        module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
        Some(true)
    );
    assert_eq!(
        memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[test]
fn node_budget_refusal_replays_across_requests() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/a.py", "import os\nx = 1\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    let ask = || {
        let _request = AnalyzerQueryScope::new(analyzer);
        let memo = python
            .active_query_request_memo::<PythonMutationRequestMemo>()
            .unwrap();
        let result = observe(analyzer, || {
            module_member_mutation_free(analyzer, "os", "system", 1, &|| true)
        });
        let fills = memo.index_fills.load(std::sync::atomic::Ordering::Relaxed);
        (result, fills)
    };
    let (cold, fills) = ask();
    assert_eq!(fills, 1);
    assert_eq!(cold.answer, None);
    assert!(!cold.causes.is_empty());
    let (warm, fills) = ask();
    assert_eq!(fills, 0);
    assert_eq!(warm.answer, cold.answer);
    assert_eq!(warm.causes, cold.causes);
    assert_eq!(warm.reads, cold.reads);
}

#[test]
fn operational_stops_do_not_survive_requests() {
    let files = [("a.py", "import os\n"), ("b.py", "import os\n")];
    for (_, error) in unreadable_kinds() {
        let (_fixture, project, workspace) =
            crate::refusing_project::refusing_workspace(&files, &["b.py"]);
        project.fail_with(error);
        project.arm(true);
        SCAN_REFUSAL.with_borrow_mut(|slot| *slot = Some(("b.py".into(), error)));
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        python.isolate_input_epoch_for_test();
        for _ in 0..2 {
            let _request = AnalyzerQueryScope::new(analyzer);
            let memo = python
                .active_query_request_memo::<PythonMutationRequestMemo>()
                .unwrap();
            assert_eq!(
                module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
                None
            );
            assert_eq!(
                memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
                1
            );
        }
        SCAN_REFUSAL.with_borrow_mut(|slot| *slot = None);
    }
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "import os\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    {
        let token = brokk_bifrost_core::cancellation::CancellationToken::new();
        token.cancel();
        let _request = AnalyzerQueryScope::with_cancellation(analyzer, &token);
        assert_eq!(
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
            None
        );
    }
    {
        let _request = AnalyzerQueryScope::new(analyzer);
        assert_eq!(
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| false),
            None
        );
    }
    {
        let _request = AnalyzerQueryScope::new(analyzer);
        let memo = python
            .active_query_request_memo::<PythonMutationRequestMemo>()
            .unwrap();
        assert_eq!(
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
            Some(true)
        );
        assert_eq!(
            memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }
}

#[test]
fn mutation_scans_keep_generation_across_disk_drift() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("caller.py", "import pkg\n")
        .file("writer.py", "import pkg\npkg.value = 1\n")
        .build();
    let workspace = project.certified_workspace_analyzer(Default::default());
    let writer = project.file("writer.py");
    let added = ProjectFile::new(writer.root(), "added.py");
    let ask = |analyzer: &dyn IAnalyzer| {
        module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true)
    };
    assert_eq!(ask(workspace.analyzer()), Some(false));
    writer.write("marker = 0\n").unwrap();
    added.write("import pkg\npkg.other = 1\n").unwrap();
    workspace
        .analyzer()
        .project()
        .invalidate_cached_file_listing();
    assert_eq!(ask(workspace.analyzer()), Some(false));
    let updated = workspace.update(&std::collections::BTreeSet::from([writer, added]));
    assert_eq!(ask(updated.analyzer()), Some(true));
}

#[test]
fn selected_module_name_keeps_packaging_generation_until_update() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("setup.py", "# no package root\n")
        .file("src/pkg/item.py", "value = 1\n")
        .build();
    let workspace = project.certified_workspace_analyzer(Default::default());
    let source = project.file("src/pkg/item.py");
    let setup = project.file("setup.py");
    let before = selected_module_name(workspace.analyzer(), &source);
    assert_eq!(before.as_deref(), Some("src.pkg.item"));
    setup
        .write("from setuptools import setup\nsetup(packages=['pkg'], package_dir={'': 'src'})\n")
        .unwrap();
    assert_eq!(selected_module_name(workspace.analyzer(), &source), before);
    let updated = workspace.update(&std::collections::BTreeSet::from([setup]));
    let python = resolve_analyzer::<PythonAnalyzer>(updated.analyzer()).unwrap();
    let selected = python
        .inner
        .adapter()
        .project()
        .selected_configuration_bytes(std::path::Path::new("setup.py"))
        .unwrap();
    assert_eq!(
        selected.as_deref(),
        Some(
            b"from setuptools import setup\nsetup(packages=['pkg'], package_dir={'': 'src'})\n"
                .as_slice()
        ),
        "selected generation must own the updated manifest bytes"
    );
    assert_eq!(
        selected_module_name(updated.analyzer(), &source).as_deref(),
        Some("pkg.item")
    );
}

#[test]
fn selected_module_name_fact_replays_packaging_and_ignores_unrelated_edits() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("pyproject.toml", "[project]\nname = 'example'\n")
        .file("src/pkg/item.py", "value = 1\n")
        .file("other.py", "x = 1\n")
        .file("writer.py", "import pkg.item\npkg.item.value = None\n")
        .build();
    let base = project.certified_workspace_analyzer(Default::default());
    let source = project.file("src/pkg/item.py");
    let (_, capture) = capture_query_reads(base.analyzer(), || {
        assert_eq!(
            selected_module_name(base.analyzer(), &source).as_deref(),
            Some("src.pkg.item")
        );
        module_member_mutation_free(base.analyzer(), "src.pkg.item", "value", 200_000, &|| true)
    });
    let reads = capture.keys();
    assert_eq!(capture.unattributed_reads(), 0);
    assert_eq!(
        reads
            .iter()
            .filter(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::PythonModuleSpellings,
                        subject: FactSubject::File { .. },
                        ..
                    },
                    ..
                }
            ))
            .count(),
        1,
        "{reads:?}"
    );
    assert!(
        !reads.iter().any(|key| matches!(key, ReadKey::Scope { .. })),
        "{reads:?}"
    );
    let facts = recorded_facts(
        base.analyzer(),
        WorkspaceFactFamily::PythonModuleSpellings,
        || {
            assert_eq!(
                selected_module_name(base.analyzer(), &source).as_deref(),
                Some("src.pkg.item")
            );
        },
    );
    assert_eq!(facts.len(), 1);
    let (subject, digest) = &facts[0];
    assert!(
        matches!(subject, FactSubject::File { rel_path } if rel_path.as_ref() == "src/pkg/item.py")
    );
    let replay = |workspace: &WorkspaceAnalyzer| {
        replay_lookup(
            workspace,
            LookupKind::WorkspaceFact,
            &LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::PythonModuleSpellings,
                language: Language::Python,
                subject: subject.clone(),
            },
            Default::default(),
            &NoSummaryAnswers,
        )
    };
    assert_eq!(replay(&base), Some(*digest));
    assert_eq!(
        module_member_mutation_free(base.analyzer(), "src.pkg.item", "value", 200_000, &|| true),
        Some(true)
    );
    let other = project.file("other.py");
    other.write("x = 2\n").unwrap();
    let unchanged = base.update(&std::collections::BTreeSet::from([other]));
    assert_eq!(replay(&unchanged), Some(*digest));
    let marker = ProjectFile::new(source.root(), "src/__init__.py");
    marker.write("# marker\n").unwrap();
    let unchanged = unchanged.update(&std::collections::BTreeSet::from([marker]));
    assert_eq!(replay(&unchanged), Some(*digest));
    let manifest = project.file("pyproject.toml");
    manifest
        .write("[project]\nname = 'example'\n[tool.setuptools.package-dir]\n'' = 'src'\n")
        .unwrap();
    let changed = unchanged.update(&std::collections::BTreeSet::from([manifest]));
    assert_ne!(replay(&changed), Some(*digest));
    assert_eq!(
        module_member_mutation_free(
            changed.analyzer(),
            "src.pkg.item",
            "value",
            200_000,
            &|| true
        ),
        Some(true)
    );
    assert_eq!(
        module_member_mutation_free(changed.analyzer(), "pkg.item", "value", 200_000, &|| true),
        Some(false)
    );
    assert_eq!(
        selected_module_name(changed.analyzer(), &source).as_deref(),
        Some("pkg.item")
    );
    let fresh = project.certified_workspace_analyzer(Default::default());
    assert_eq!(replay(&changed), replay(&fresh));
}

#[test]
fn selected_module_name_fact_refuses_dynamic_manifest() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("setup.py", "# no package root\n")
        .file("src/pkg/item.py", "value = 1\n")
        .build();
    let base = project.certified_workspace_analyzer(Default::default());
    let source = project.file("src/pkg/item.py");
    let facts = recorded_facts(
        base.analyzer(),
        WorkspaceFactFamily::PythonModuleSpellings,
        || {
            assert_eq!(
                selected_module_name(base.analyzer(), &source).as_deref(),
                Some("src.pkg.item")
            );
        },
    );
    let (subject, digest) = &facts[0];
    let setup = project.file("setup.py");
    setup
        .write("from setuptools import setup\nsetup(package_dir=compute())\n")
        .unwrap();
    let head = base.update(&std::collections::BTreeSet::from([setup]));
    assert_eq!(
        replay_lookup(
            &head,
            LookupKind::WorkspaceFact,
            &LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::PythonModuleSpellings,
                language: Language::Python,
                subject: subject.clone()
            },
            Default::default(),
            &NoSummaryAnswers
        ),
        None
    );
    assert!(selected_module_name(head.analyzer(), &source).is_none());
    assert_ne!(
        selected_module_name_answer(head.analyzer(), "src/pkg/item.py"),
        Some(*digest)
    );
}

/// A selected package marker above the configuration capture limit is still a
/// known file in the selected generation, so naming must resolve the package
/// root exactly as the declarations do instead of giving up on the byte read.
#[test]
fn oversized_package_marker_names_the_module_as_declarations_do() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("src/pkg/__init__.py", "#".repeat(4 * 1024 * 1024 + 1))
        .file("src/pkg/a.py", "class Foo: pass\n")
        .build();
    let workspace = project.certified_workspace_analyzer(Default::default());
    let source = project.file("src/pkg/a.py");
    let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
    let declared = python
        .inner
        .adapter()
        .project()
        .selected_module_name(&source)
        .expect("the declaration side reads its published anchor")
        .expect("the declaration side publishes the module anchor");
    assert_eq!(declared, "pkg.a");
    assert_eq!(
        selected_module_name(workspace.analyzer(), &source).as_deref(),
        Some(declared.as_str())
    );
    assert_eq!(
        survey_module_name(workspace.analyzer(), &source)
            .ok()
            .as_deref(),
        Some(declared.as_str())
    );
}

// ---------------------------------------------------------------------------
// One capture of the whole scan decides every reuse of its answer.
// ---------------------------------------------------------------------------

/// A real inventory whose reads cannot be certified: project reads are
/// suppressed, so the inventory returns its rows and replays an unattributed
/// read instead of a certificate.
fn assert_uncertified_inventory(analyzer: &dyn IAnalyzer) {
    let (inventory, reads) = capture_query_reads(analyzer, || {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            brokk_bifrost_analysis::analyzer::i_analyzer::selected_generation_inventory(
                analyzer,
                &[Language::Python],
            )
        })
    });
    let inventory = inventory.expect("an uncertified inventory still has rows");
    assert!(!inventory.reusable, "no certificate, so no reuse");
    assert!(!inventory.files.is_empty(), "the rows are still there");
    assert!(
        reads.unattributed_reads() > 0,
        "the inventory replays an unattributed read"
    );
}

#[test]
fn an_uncertified_scan_answers_but_certifies_nothing() {
    for (source, answer) in [(WITNESS, false), ("marker = 0\n", true)] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("caller.py", "from pkg import value, C\n")
            .file("unimported.py", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        assert_uncertified_inventory(analyzer);
        let class_answer = Some(true);

        // The certified control: one Fact per question and no unattributed read.
        let (answers, clean) = capture_query_reads(analyzer, || {
            (module_scan(analyzer, 200_000), class_scan(analyzer))
        });
        assert_eq!(answers, (Some(answer), class_answer), "{source}");
        assert_eq!(clean.unattributed_reads(), 0, "{source}");
        assert_eq!(
            fact_keys_of(&clean, WorkspaceFactFamily::PythonModuleMemberMutation).len(),
            1,
            "{source}"
        );
        assert_eq!(
            fact_keys_of(&clean, WorkspaceFactFamily::PythonClassMemberMutation).len(),
            1,
            "{source}"
        );
        let (verified, verified_reads) = capture_query_reads(analyzer, || {
            (
                verified_module_member_mutation_free(analyzer, "pkg", "value", 200_000),
                verified_class_member_mutation_free(analyzer, &["pkg.C".into()], "run"),
            )
        });
        assert_eq!(verified, (Some(answer), class_answer), "{source}");
        assert!(
            verified_reads.keys().is_empty(),
            "{source}: a verifier records nothing: {:?}",
            verified_reads.keys()
        );

        // The uncertified state: the caller still gets the answer, and the
        // unattributed read with it, but nothing is certified.
        let (answers, reads) = capture_query_reads(analyzer, || {
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                (module_scan(analyzer, 200_000), class_scan(analyzer))
            })
        });
        assert_eq!(
            answers,
            (Some(answer), class_answer),
            "{source}: an unclean but complete scan still answers"
        );
        assert!(
            reads.unattributed_reads() > 0,
            "{source}: the unattributed read reaches the caller"
        );
        assert!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonModuleMemberMutation).is_empty(),
            "{source}: no module Fact key"
        );
        assert!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonClassMemberMutation).is_empty(),
            "{source}: no class Fact key"
        );

        // Both verifier arms refuse an uncertified scan, recording nothing.
        let (verified, verified_reads) = capture_query_reads(analyzer, || {
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                (
                    verified_module_member_mutation_free(analyzer, "pkg", "value", 200_000),
                    verified_class_member_mutation_free(analyzer, &["pkg.C".into()], "run"),
                )
            })
        });
        assert_eq!(verified, (None, None), "{source}");
        assert!(
            verified_reads.keys().is_empty(),
            "{source}: a verifier records nothing: {:?}",
            verified_reads.keys()
        );

        // The persisted unit's own verification asks the same question.
        assert!(
            module_replay(&workspace).is_some(),
            "{source}: a certified scan still answers a raw replay"
        );
        assert_eq!(
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                module_replay(&workspace)
            }),
            None,
            "{source}: an uncertified scan answers no raw replay"
        );
    }
}

/// A persisted unit that consumed a mutation Fact is verified only while the
/// verifier's own scan can be certified: the same read set verifies on a
/// certified workspace and is refused when the scan cannot be certified.
#[test]
fn an_uncertified_scan_never_verifies_a_mutation_fact() {
    use brokk_bifrost_analysis::analyzer::read_verification::{
        ChangedFacts, LookupMemo, ReadVerdict, verify_read_set,
    };
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("caller.py", "from pkg import value, C\n")
        .file("unimported.py", "marker = 0\n")
        .build();
    let base = project.workspace_analyzer(Default::default());
    module_read(base.analyzer());
    class_read(base.analyzer());
    let (_, capture) = capture_query_reads(base.analyzer(), || {
        module_read(base.analyzer());
        class_read(base.analyzer());
    });
    assert_eq!(capture.unattributed_reads(), 0);
    assert_eq!(
        fact_keys_of(&capture, WorkspaceFactFamily::PythonModuleMemberMutation).len(),
        1
    );
    assert_eq!(
        fact_keys_of(&capture, WorkspaceFactFamily::PythonClassMemberMutation).len(),
        1
    );
    let keys = capture.keys();
    let head = project.workspace_analyzer(Default::default());
    let changed = ChangedFacts::between(&base, &head);
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let verdict = verify_read_set(
        &head,
        &changed,
        &inputs,
        &keys,
        Default::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    assert_eq!(
        verdict,
        ReadVerdict::Unchanged,
        "a certified workspace still verifies the unit"
    );
    let verdict = brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        verify_read_set(
            &head,
            &changed,
            &inputs,
            &keys,
            Default::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        )
    });
    assert_ne!(
        verdict,
        ReadVerdict::Unchanged,
        "an uncertified scan verifies no mutation Fact"
    );
}

/// The member cache keeps only a clean miss. An uncertified scan answers and is
/// kept nowhere, so the next question in the same epoch scans again and still
/// carries its unattributed read; a clean scan is kept, so the next question is
/// a hit that records exactly one Fact and no unattributed read.
#[test]
fn the_member_cache_keeps_only_a_clean_miss() {
    for (source, answer) in [(WITNESS, false), ("marker = 0\n", true)] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("caller.py", "from pkg import value\n")
            .file("unimported.py", source)
            .build();

        // The uncertified state, unblocked: two questions, two scans, no Fact.
        UNCERTIFIED_INVENTORY.set(true);
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        let scans = Cell::new(0);
        let ask = || {
            python.cached_module_member_mutation_free("pkg", "value", || {
                scans.set(scans.get() + 1);
                module_scan(analyzer, 200_000)
            })
        };
        let (first, reads) = capture_query_reads(analyzer, ask);
        assert_eq!(first, answer, "{source}");
        assert!(
            reads.unattributed_reads() > 0,
            "{source}: the unattributed read reaches the caller"
        );
        assert!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonModuleMemberMutation).is_empty(),
            "{source}: no module Fact key"
        );
        let (second, reads) = capture_query_reads(analyzer, ask);
        assert_eq!(second, answer, "{source}");
        assert_eq!(
            scans.get(),
            2,
            "{source}: an uncertified scan is kept nowhere"
        );
        assert!(
            reads.unattributed_reads() > 0,
            "{source}: the rescan carries the same evidence"
        );
        assert!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonModuleMemberMutation).is_empty(),
            "{source}: the rescan records no module Fact key"
        );

        UNCERTIFIED_INVENTORY.set(false);
        // The clean control: one scan, kept, and one Fact per question.
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        let scans = Cell::new(0);
        let ask = || {
            python.cached_module_member_mutation_free("pkg", "value", || {
                scans.set(scans.get() + 1);
                module_scan(analyzer, 200_000)
            })
        };
        let (first, reads) = capture_query_reads(analyzer, ask);
        assert_eq!(first, answer, "{source}");
        assert_eq!(scans.get(), 1, "{source}");
        assert_eq!(reads.unattributed_reads(), 0, "{source}");
        assert_eq!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonModuleMemberMutation).len(),
            1,
            "{source}"
        );
        let (second, reads) = capture_query_reads(analyzer, ask);
        assert_eq!(second, answer, "{source}");
        assert_eq!(scans.get(), 1, "{source}: a clean answer is kept");
        assert_eq!(reads.unattributed_reads(), 0, "{source}");
        assert_eq!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonModuleMemberMutation).len(),
            1,
            "{source}: a hit records exactly its own Fact"
        );
    }
}

/// The class cache keeps only a clean fill. An uncertified fill answers and is
/// kept nowhere, so the next question refills instead of becoming a hit that
/// would carry neither the unattributed read nor a class Fact key.
#[test]
fn the_class_cache_keeps_only_a_clean_fill() {
    for (source, answer) in [
        ("from pkg import C\nC.run = None\n", false),
        ("marker = 0\n", true),
    ] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("caller.py", "from pkg import C\n")
            .file("unimported.py", source)
            .build();

        // The uncertified state, unblocked: two questions, two fills, no Fact.
        UNCERTIFIED_INVENTORY.set(true);
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        let fills = Cell::new(0);
        let ask = || {
            python.cached_class_member_mutation_free(&[vec!["pkg.C"]], "run", || {
                fills.set(fills.get() + 1);
                class_scan(analyzer)
            })
        };
        let (first, reads) = capture_query_reads(analyzer, ask);
        assert_eq!(first, answer, "{source}");
        assert!(
            reads.unattributed_reads() > 0,
            "{source}: the unattributed read reaches the caller"
        );
        assert!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonClassMemberMutation).is_empty(),
            "{source}: no class Fact key"
        );
        let (second, reads) = capture_query_reads(analyzer, ask);
        assert_eq!(second, answer, "{source}");
        assert_eq!(
            fills.get(),
            2,
            "{source}: an uncertified fill is kept nowhere"
        );
        assert!(
            reads.unattributed_reads() > 0,
            "{source}: the refill carries the same evidence"
        );
        assert!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonClassMemberMutation).is_empty(),
            "{source}: the refill records no class Fact key"
        );

        UNCERTIFIED_INVENTORY.set(false);
        // The clean control: one fill, kept, and one class Fact per question.
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        let fills = Cell::new(0);
        let ask = || {
            python.cached_class_member_mutation_free(&[vec!["pkg.C"]], "run", || {
                fills.set(fills.get() + 1);
                class_scan(analyzer)
            })
        };
        let (first, reads) = capture_query_reads(analyzer, ask);
        assert_eq!(first, answer, "{source}");
        assert_eq!(fills.get(), 1, "{source}");
        assert_eq!(reads.unattributed_reads(), 0, "{source}");
        assert_eq!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonClassMemberMutation).len(),
            1,
            "{source}"
        );
        let (second, reads) = capture_query_reads(analyzer, ask);
        assert_eq!(second, answer, "{source}");
        assert_eq!(fills.get(), 1, "{source}: a clean fill is kept");
        assert_eq!(reads.unattributed_reads(), 0, "{source}");
        assert_eq!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonClassMemberMutation).len(),
            1,
            "{source}: a hit replays exactly its own Fact"
        );
    }
}

/// The index must stop where the per-question scan stops: at the first file,
/// in walk order, whose name or source it cannot use. Naming a later file must
/// never change an answer an earlier file already decided, and a fill that
/// could not name one of its files is never kept.
#[test]
fn index_stops_at_the_first_unusable_file_in_walk_order() {
    // A dynamic manifest cannot spell the package root of a file under it, so
    // that file's name is a deterministic unknown.
    let dynamic_setup = "from setuptools import setup\nsetup(package_dir=compute())\n";
    for (witness, unnameable, expected) in [
        ("a_witness.py", "z/pkg/item.py", Some(false)),
        ("z_witness.py", "a/pkg/item.py", None),
    ] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("setup.py", dynamic_setup)
            .file(witness, "import pkg\npkg.value = None\n")
            .file(unnameable, "value = 1\n")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        python.isolate_input_epoch_for_test();
        let ask = || {
            observe(analyzer, || {
                module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true)
            })
        };
        // The per-question scan, explicitly, so it cannot take the index route
        // a query scope would give it.
        let direct = observe(analyzer, || {
            record_module_answer(analyzer, "pkg", "value", &|| true, |stop| {
                direct_member_mutation_free(analyzer, "pkg", "value", 200_000, stop)
            })
        });
        assert_eq!(direct.answer, expected, "{witness} before {unnameable}");
        let _request = AnalyzerQueryScope::new(analyzer);
        let memo = python
            .active_query_request_memo::<PythonMutationRequestMemo>()
            .expect("a query scope has request memos");
        let first = ask();
        let second = ask();
        let what = format!("{witness} before {unnameable}");
        assert_eq!(first.answer, direct.answer, "{what}");
        assert_eq!(first.causes, direct.causes, "{what}");
        assert_eq!(second.answer, direct.answer, "{what}: the memoized answer");
        assert_eq!(second.causes, direct.causes, "{what}");
        let missing = direct.reads.difference(&first.reads).collect::<Vec<_>>();
        assert!(missing.is_empty(), "{what}: reads dropped: {missing:?}");
        for extra in first.reads.difference(&direct.reads) {
            assert!(
                is_project_path_read(extra),
                "{what}: only project path reads may be added: {extra:?}"
            );
        }
        assert_eq!(
            memo.file_fills.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "{what}: a fill that could not name a file is never kept"
        );
    }

    // The same order with a real generation-source failure after the witness:
    // the injected refusal stands in for the reader, so naming still works.
    for (witness, refused, expected) in [
        ("a_witness.py", "z_refused.py", Some(false)),
        ("z_witness.py", "a_refused.py", None),
    ] {
        let (_fixture, project, workspace) = crate::refusing_project::refusing_workspace(
            &[
                (witness, "import pkg\npkg.value = None\n"),
                (refused, "import pkg\n"),
            ],
            &[refused],
        );
        project.fail_with(|_| std::io::Error::other("unavailable generation source"));
        project.arm(true);
        SCAN_REFUSAL.with_borrow_mut(|slot| {
            *slot = Some((refused.into(), |_| {
                std::io::Error::other("unavailable generation source")
            }))
        });
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        python.isolate_input_epoch_for_test();
        let ask = || {
            observe(analyzer, || {
                module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true)
            })
        };
        let direct = observe(analyzer, || {
            record_module_answer(analyzer, "pkg", "value", &|| true, |stop| {
                direct_member_mutation_free(analyzer, "pkg", "value", 200_000, stop)
            })
        });
        let what = format!("{witness} before {refused}");
        assert_eq!(direct.answer, expected, "{what}");
        let _request = AnalyzerQueryScope::new(analyzer);
        let first = ask();
        let second = ask();
        assert_eq!(first.answer, direct.answer, "{what}");
        assert_eq!(first.causes, direct.causes, "{what}");
        assert_eq!(second.answer, direct.answer, "{what}");
        assert_eq!(second.causes, direct.causes, "{what}");
        let missing = direct.reads.difference(&first.reads).collect::<Vec<_>>();
        assert!(missing.is_empty(), "{what}: reads dropped: {missing:?}");
        SCAN_REFUSAL.with_borrow_mut(|slot| *slot = None);
    }
}

/// A deterministic unknown spelling withholds the saved-default survey
/// silently, as it always has; an operational naming failure reports itself,
/// so it never becomes a clean warm hit.
#[test]
fn survey_withholds_an_unknown_spelling_and_reports_an_unavailable_one() {
    // The unknown case: a dynamic manifest cannot spell the package root.
    let unknown = InlineTestProject::with_language(Language::Python)
        .file(
            "writer.py",
            "def writer(obj, name, value):\n    setattr(obj, name, value)\n",
        )
        .file(
            "setup.py",
            "from setuptools import setup\nsetup(package_dir=compute())\n",
        )
        .file("src/pkg/item.py", "value = 1\n")
        .build();
    let workspace = unknown.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    assert!(matches!(
        survey_module_name(analyzer, &unknown.file("src/pkg/item.py")),
        Err(NamingStop::Unknown)
    ));
    let first = python.saved_default_argument_safety();
    let (_, reads) = capture_query_reads(python, || python.saved_default_argument_safety());
    assert_eq!(
        reads.unattributed_reads(),
        0,
        "a deterministic unknown spelling withholds silently: {:?}",
        reads.keys()
    );
    assert_eq!(
        reads.keys().len(),
        1,
        "the warm survey records only its Fact: {:?}",
        reads.keys()
    );
    assert_eq!(
        python.saved_default_argument_safety().fact_fingerprint(),
        first.fact_fingerprint()
    );

    // The unavailable case: no test project can fail a configuration read the
    // way an unavailable selected revision does, so the seam below stands in
    // for one, exactly as the scan's own injected refusals do.
    let unavailable = InlineTestProject::with_language(Language::Python)
        .file(
            "writer.py",
            "def writer(obj, name, value):\n    setattr(obj, name, value)\n",
        )
        .file("src/pkg/item.py", "value = 1\n")
        .build();
    let workspace = unavailable.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    NAMING_EVIDENCE_FAILURE.with_borrow_mut(|slot| {
        *slot = Some((
            "src/pkg/item.py".into(),
            "src/pkg/__init__.py".into(),
            InjectedEvidenceFailure::Store,
        ));
    });
    assert!(
        matches!(
            survey_module_name(analyzer, &unavailable.file("src/pkg/item.py")),
            Err(NamingStop::Unavailable)
        ),
        "an unavailable selected revision is an operational naming failure"
    );
    let _first = python.saved_default_argument_safety();
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let (_, reads) = capture_query_reads(python, || python.saved_default_argument_safety());
    NAMING_EVIDENCE_FAILURE.with_borrow_mut(|slot| *slot = None);
    // The evidence read is the reporter: its own store failure, once, and no
    // unattributed read for a failure the reader explained.
    assert_eq!(
        scope.captured_read_incompleteness().len(),
        1,
        "exactly one reporter: {:?}",
        scope.captured_read_incompleteness()
    );
    assert!(matches!(
        scope.captured_read_incompleteness().as_slice(),
        [QueryReadIncomplete::StoreFailure(_)]
    ));
    assert_eq!(
        reads.unattributed_reads(),
        0,
        "a naming failure the reader explained adds no unattributed read: {:?}",
        reads.keys()
    );
}

/// An earlier file's witness settles its own member, and a later file's failed
/// read is that later file's business: the member decided before the failure
/// is certified through both arms, while the member that needed the failed
/// file gets no answer, no digest, and the original cause.
#[test]
fn an_earlier_written_member_is_certified_through_a_later_failed_read() {
    let files = [
        ("a_write.py", "import pkg\npkg.x = None\n"),
        ("z_refused.py", "import pkg\n"),
    ];
    for (order, members) in [("x then y", ["x", "y"]), ("y then x", ["y", "x"])] {
        let (_fixture, project, workspace) =
            crate::refusing_project::refusing_workspace(&files, &["z_refused.py"]);
        project.fail_with(|_| std::io::Error::other("unavailable generation source"));
        project.arm(true);
        SCAN_REFUSAL.with_borrow_mut(|slot| {
            *slot = Some(("z_refused.py".into(), |_| {
                std::io::Error::other("unavailable generation source")
            }));
        });
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        python.isolate_input_epoch_for_test();
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            for member in members {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
                let (answer, reads) = capture_query_reads(analyzer, || {
                    module_member_mutation_free(analyzer, "pkg", member, 200_000, &|| true)
                });
                if member == "x" {
                    assert_eq!(answer, Some(false), "{order}");
                    assert_eq!(reads.unattributed_reads(), 0, "{order}");
                    assert_eq!(
                        recorded_facts_of(&reads).len(),
                        1,
                        "{order}: x's own witness certifies its Fact"
                    );
                    assert!(
                        scope.captured_read_incompleteness().is_empty(),
                        "{order}: {:?}",
                        scope.captured_read_incompleteness()
                    );
                    assert_eq!(
                        verified_module_member_mutation_free(analyzer, "pkg", "x", 200_000),
                        Some(false),
                        "{order}: the verifier arm gives a digest"
                    );
                } else {
                    assert_eq!(answer, None, "{order}");
                    assert!(recorded_facts_of(&reads).is_empty(), "{order}");
                    assert!(
                        scope
                            .captured_read_incompleteness()
                            .iter()
                            .any(|cause| matches!(cause, QueryReadIncomplete::StoreFailure(_))),
                        "{order}: the original failure reaches the caller: {:?}",
                        scope.captured_read_incompleteness()
                    );
                    assert_eq!(
                        verified_module_member_mutation_free(analyzer, "pkg", "y", 200_000),
                        None,
                        "{order}: no digest for an unanswered member"
                    );
                }
            }
        }
        // Clearing the fault: the next request retries and is clean.
        project.arm(false);
        SCAN_REFUSAL.with_borrow_mut(|slot| *slot = None);
        {
            let _retry = AnalyzerQueryScope::new(analyzer);
            assert_eq!(
                module_member_mutation_free(analyzer, "pkg", "y", 200_000, &|| true),
                Some(true),
                "{order}: the failed pass was not kept"
            );
            assert_eq!(
                module_member_mutation_free(analyzer, "pkg", "x", 200_000, &|| true),
                Some(false),
                "{order}"
            );
            assert_eq!(
                verified_module_member_mutation_free(analyzer, "pkg", "y", 200_000),
                Some(true),
                "{order}"
            );
        }
    }
}

/// A later file whose source read succeeds but cannot be certified, and a
/// later file whose name cannot be certified, are each that file's evidence:
/// the earlier witness still certifies, and the member that needed the later
/// file answers with the unclean evidence and certifies nothing.
#[test]
fn an_earlier_written_member_is_certified_through_a_later_uncertified_step() {
    for kind in ["source read", "name"] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("a_write.py", "import pkg\npkg.x = None\n")
            .file("z_dirty.py", "import pkg\n")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        python.isolate_input_epoch_for_test();
        if kind == "source read" {
            UNCERTIFIED_SOURCE_READ.with_borrow_mut(|slot| *slot = Some("z_dirty.py".into()));
        } else {
            UNCERTIFIED_NAMING.with_borrow_mut(|slot| *slot = Some("z_dirty.py".into()));
        }
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let (x, x_reads) = capture_query_reads(analyzer, || {
                module_member_mutation_free(analyzer, "pkg", "x", 200_000, &|| true)
            });
            assert_eq!(x, Some(false), "{kind}");
            assert_eq!(x_reads.unattributed_reads(), 0, "{kind}");
            assert_eq!(recorded_facts_of(&x_reads).len(), 1, "{kind}");
            assert_eq!(
                verified_module_member_mutation_free(analyzer, "pkg", "x", 200_000),
                Some(false),
                "{kind}: the earlier witness still verifies"
            );
            let (y, y_reads) = capture_query_reads(analyzer, || {
                module_member_mutation_free(analyzer, "pkg", "y", 200_000, &|| true)
            });
            assert_eq!(y, Some(true), "{kind}: the later file was read and named");
            assert!(
                y_reads.unattributed_reads() > 0,
                "{kind}: the unclean evidence reaches the caller"
            );
            assert!(
                recorded_facts_of(&y_reads).is_empty(),
                "{kind}: an uncertified pass certifies nothing"
            );
            assert_eq!(
                verified_module_member_mutation_free(analyzer, "pkg", "y", 200_000),
                None,
                "{kind}"
            );
        }
        UNCERTIFIED_SOURCE_READ.with_borrow_mut(|slot| *slot = None);
        UNCERTIFIED_NAMING.with_borrow_mut(|slot| *slot = None);
    }
}

/// The single cause a failed naming evidence read leaves on its caller: the
/// reader's own, or the step's fallback when the reader recorded nothing.
fn assert_one_naming_cause(
    causes: &[QueryReadIncomplete],
    kind: InjectedEvidenceFailure,
    what: &str,
) {
    assert_eq!(
        causes.len(),
        1,
        "{what} {kind:?}: exactly one reporter: {causes:?}"
    );
    match kind {
        InjectedEvidenceFailure::Cancelled => {
            assert_eq!(causes[0], QueryReadIncomplete::Cancelled, "{what}");
            assert!(
                !causes
                    .iter()
                    .any(|cause| matches!(cause, QueryReadIncomplete::StoreFailure(_))),
                "{what}: a cancelled read is not a store outage: {causes:?}"
            );
        }
        // A silent failure keeps its typed error: the fallback is the only
        // reporter, and it reports the store failure the error carries.
        InjectedEvidenceFailure::Store | InjectedEvidenceFailure::Silent => assert!(
            matches!(causes[0], QueryReadIncomplete::StoreFailure(_)),
            "{what} {kind:?}: {causes:?}"
        ),
    }
}

/// A failed evidence read is operational, never an ordinary unavailable
/// marker, and it has exactly one reporter: the reader where it happened. The
/// typed selector tolerates an unavailable marker that cannot change the root,
/// so a transient store failure or a cancellation must not become a clean
/// module spelling or a clean mutation certificate, and a cancellation must
/// not become a store outage.
#[test]
fn a_failed_marker_evidence_read_refuses_the_module_name() {
    for kind in [
        InjectedEvidenceFailure::Store,
        InjectedEvidenceFailure::Cancelled,
        InjectedEvidenceFailure::Silent,
    ] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("pkg/__init__.py", "")
            .file("pkg/item.py", "value = 1\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let file = project.file("pkg/item.py");
        // Control: this marker cannot change the import root, so the name is
        // selected whether or not the marker is seen.
        assert_eq!(
            selected_module_name(analyzer, &file).as_deref(),
            Some("pkg.item"),
            "{kind:?}"
        );
        NAMING_EVIDENCE_FAILURE.with_borrow_mut(|slot| {
            *slot = Some(("pkg/item.py".into(), "pkg/__init__.py".into(), kind));
        });
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        assert_eq!(selected_module_name(analyzer, &file), None, "{kind:?}");
        assert_one_naming_cause(
            &scope.captured_read_incompleteness(),
            kind,
            "the spelling query",
        );
        drop(scope);
        assert_eq!(
            selected_module_name_answer(analyzer, "pkg/item.py"),
            None,
            "{kind:?}: no spelling digest"
        );
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        assert!(
            matches!(
                survey_module_name(analyzer, &file),
                Err(NamingStop::Unavailable)
            ),
            "{kind:?}: an operational failure, not a deterministic unknown"
        );
        assert_one_naming_cause(&scope.captured_read_incompleteness(), kind, "the survey");
        drop(scope);
        assert!(
            recorded_facts(analyzer, WorkspaceFactFamily::PythonModuleSpellings, || {
                selected_module_name(analyzer, &file);
            })
            .is_empty(),
            "{kind:?}: no spelling Fact"
        );
        let scan = observe(analyzer, || {
            module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true)
        });
        assert_eq!(scan.answer, None, "{kind:?}");
        assert_one_naming_cause(&scan.causes, kind, "the scan");
        assert!(
            module_fact_count(&scan.reads) == 0,
            "{kind:?}: no mutation Fact from an unprovable name"
        );
        NAMING_EVIDENCE_FAILURE.with_borrow_mut(|slot| *slot = None);
        assert_eq!(
            selected_module_name(analyzer, &file).as_deref(),
            Some("pkg.item"),
            "{kind:?}: the retry succeeds"
        );
    }
}

/// A request whose project reads are suppressed must not answer from an index
/// a clean question warmed earlier in the same request: the suppressed scan
/// could not have certified itself.
#[test]
fn a_suppressed_request_does_not_answer_from_a_warm_index() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "import os\n")
        .file("b.py", "import pkg\npkg.value = None\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    let suppressed = |member: &str, module: &str| {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            verified_module_member_mutation_free(analyzer, module, member, 200_000)
        })
    };
    assert_eq!(
        suppressed("system", "os"),
        None,
        "a cold suppressed verifier refuses"
    );
    {
        let _request = AnalyzerQueryScope::new(analyzer);
        assert_eq!(
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
            Some(true)
        );
        assert_eq!(
            suppressed("getcwd", "os"),
            None,
            "another member of the warmed module"
        );
        assert_eq!(suppressed("value", "pkg"), None, "another module");
    }
    // The outer completed-member cache must not certify a suppressed request
    // from a warm entry either.
    {
        let _request = AnalyzerQueryScope::new(analyzer);
        assert!(
            python.cached_module_member_mutation_free("os", "system", || {
                module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true)
            })
        );
        let (_, reads) = capture_query_reads(analyzer, || {
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                python.cached_module_member_mutation_free("os", "system", || {
                    module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true)
                })
            })
        });
        assert!(
            fact_keys_of(&reads, WorkspaceFactFamily::PythonModuleMemberMutation).is_empty(),
            "a suppressed request certifies no mutation Fact: {:?}",
            reads.keys()
        );
    }
}

/// A pass that kept unclean evidence must not seed the epoch refusal a later
/// request reuses: the refusal replays only the fill's own receipt, so the
/// walk's unattributed read would never reach that later caller.
#[test]
fn an_unclean_pass_does_not_seed_a_refusal_a_later_request_reuses() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/a.py", "import os\n")
        .file("pkg/z.py", "def broken(:\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    // The early file's read succeeds but cannot be certified, so the pass keeps
    // its evidence; the later file is malformed, a deterministic stop.
    UNCERTIFIED_SOURCE_READ.with_borrow_mut(|slot| *slot = Some("pkg/a.py".into()));
    let ask = || {
        let _request = AnalyzerQueryScope::new(analyzer);
        let memo = python
            .active_query_request_memo::<PythonMutationRequestMemo>()
            .unwrap();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let (answer, reads) = capture_query_reads(analyzer, || {
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true)
        });
        (
            answer,
            scope.captured_read_incompleteness(),
            reads.unattributed_reads(),
            memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
        )
    };
    let malformed = |causes: &[QueryReadIncomplete]| {
        causes
            .iter()
            .any(|cause| matches!(cause, QueryReadIncomplete::StructureUnavailable(_)))
    };
    // Request 1: no file writes `system`, so the pass decides it with the
    // malformed stop, and the uncertified read's evidence reaches the caller.
    let (cold_answer, cold_causes, cold_unattributed, cold_fills) = ask();
    assert_eq!(cold_answer, None);
    assert_eq!(cold_fills, 1);
    assert!(
        cold_unattributed > 0,
        "the uncertified read reaches the first caller: {cold_causes:?}"
    );
    assert!(
        malformed(&cold_causes),
        "the malformed stop is the reported cause: {cold_causes:?}"
    );
    // Request 2, same input epoch: the refusal shortcut would replay only the
    // fill's receipt, so the evidence must still be walked and replayed.
    let (warm_answer, warm_causes, warm_unattributed, warm_fills) = ask();
    assert_eq!(warm_answer, None);
    assert!(
        warm_unattributed > 0,
        "an unclean pass must not answer a later request from a seeded refusal: {warm_causes:?}"
    );
    assert_eq!(
        warm_fills, 1,
        "the later request scans again instead of replaying a refusal"
    );
    assert_eq!(warm_causes, cold_causes);
    UNCERTIFIED_SOURCE_READ.with_borrow_mut(|slot| *slot = None);
}

// ---------------------------------------------------------------------------
// A failure has one reporter: the reader where it happened.
// ---------------------------------------------------------------------------

/// The failures a Python mutation question can meet. Each has exactly one
/// reporter: the reader where it happened, or the scan's own fallback when no
/// reader reported the stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OneFailure {
    /// The naming evidence read failed and recorded its store failure.
    NamingStore,
    /// The naming evidence read was cancelled and recorded the cancellation.
    NamingCancelled,
    /// The naming evidence read failed and recorded nothing.
    NamingSilent,
    /// The source read failed and recorded a store failure.
    SourceStore,
    /// The source read refused the file's content and admission recorded it.
    SourceContent,
    /// The source read failed and recorded nothing.
    SourceSilent,
    /// The generation's source inventory was unavailable and recorded itself.
    Inventory,
}

impl OneFailure {
    /// Whether this failure stops a question that only names a module.
    fn stops_naming(self) -> bool {
        matches!(
            self,
            Self::NamingStore | Self::NamingCancelled | Self::NamingSilent
        )
    }

    /// Stand in for this failure on `bad`, exactly as the reader it replaces
    /// would report it.
    fn arm(self, bad: &str) {
        match self {
            Self::NamingStore | Self::NamingCancelled | Self::NamingSilent => {
                let kind = match self {
                    Self::NamingStore => InjectedEvidenceFailure::Store,
                    Self::NamingCancelled => InjectedEvidenceFailure::Cancelled,
                    _ => InjectedEvidenceFailure::Silent,
                };
                NAMING_EVIDENCE_FAILURE.with_borrow_mut(|slot| {
                    *slot = Some((bad.into(), "pkg/__init__.py".into(), kind));
                });
            }
            Self::SourceStore | Self::SourceContent | Self::SourceSilent => {
                let error: RefusalError = match self {
                    Self::SourceContent => {
                        |_| std::io::Error::from(std::io::ErrorKind::InvalidData)
                    }
                    _ => |_| std::io::Error::other("unavailable generation source"),
                };
                SCAN_REFUSAL.with_borrow_mut(|slot| *slot = Some((bad.into(), error)));
                SCAN_REFUSAL_SILENT.set(self == Self::SourceSilent);
            }
            Self::Inventory => SCAN_LISTING_UNAVAILABLE.set(true),
        }
    }

    /// Whether this failure's cause is execution-dependent, so each report of
    /// it marks one execution dependence on the caller's ledger.
    fn marks_dependence(self) -> bool {
        matches!(
            self,
            Self::NamingStore
                | Self::NamingCancelled
                | Self::NamingSilent
                | Self::SourceStore
                | Self::Inventory
        )
    }

    /// Whether `cause` is the one cause this failure must leave on a caller.
    fn reports(self, cause: &QueryReadIncomplete) -> bool {
        match self {
            Self::NamingStore | Self::NamingSilent | Self::SourceStore => {
                matches!(cause, QueryReadIncomplete::StoreFailure(_))
            }
            Self::NamingCancelled => matches!(cause, QueryReadIncomplete::Cancelled),
            Self::SourceContent | Self::SourceSilent => {
                matches!(cause, QueryReadIncomplete::StructureUnavailable(_))
            }
            Self::Inventory => {
                matches!(cause, QueryReadIncomplete::SemanticEvidenceUnavailable(_))
            }
        }
    }
}

fn disarm_failures() {
    NAMING_EVIDENCE_FAILURE.with_borrow_mut(|slot| *slot = None);
    SCAN_REFUSAL.with_borrow_mut(|slot| *slot = None);
    SCAN_REFUSAL_SILENT.set(false);
    SCAN_LISTING_UNAVAILABLE.set(false);
    UNCERTIFIED_INVENTORY.set(false);
}

/// The single cause and the single mark one failure leaves on its caller.
fn assert_one_report(observed: &Observed<impl Sized>, failure: OneFailure, what: &str) {
    let causes = &observed.causes;
    assert_eq!(
        causes.len(),
        1,
        "{what} {failure:?}: exactly one reporter: {causes:?}"
    );
    assert_eq!(
        observed.dependences,
        usize::from(failure.marks_dependence()),
        "{what} {failure:?}: the failure is marked once: {causes:?}"
    );
    assert!(
        failure.reports(&causes[0]),
        "{what} {failure:?}: unexpected cause: {causes:?}"
    );
    if failure == OneFailure::NamingCancelled {
        assert!(
            !causes
                .iter()
                .any(|cause| matches!(cause, QueryReadIncomplete::StoreFailure(_))),
            "{what}: a cancelled read is not a store outage: {causes:?}"
        );
    }
}

fn assert_one_cause(causes: &[QueryReadIncomplete], failure: OneFailure, what: &str) {
    assert_eq!(
        causes.len(),
        1,
        "{what} {failure:?}: exactly one reporter: {causes:?}"
    );
    assert!(
        failure.reports(&causes[0]),
        "{what} {failure:?}: unexpected cause: {causes:?}"
    );
    if failure == OneFailure::NamingCancelled {
        assert!(
            !causes
                .iter()
                .any(|cause| matches!(cause, QueryReadIncomplete::StoreFailure(_))),
            "{what}: a cancelled read is not a store outage: {causes:?}"
        );
    }
}

/// The workspace-fact keys of one family one observation recorded.
fn fact_count(reads: &std::collections::BTreeSet<ReadKey>, family: WorkspaceFactFamily) -> usize {
    reads
        .iter()
        .filter(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::WorkspaceFact,
                    question: LookupQuestion::WorkspaceFact {
                        family: recorded,
                        ..
                    },
                    ..
                } if *recorded == family
            )
        })
        .count()
}

/// The module-mutation Fact keys one observation recorded.
fn module_fact_count(reads: &std::collections::BTreeSet<ReadKey>) -> usize {
    fact_count(reads, WorkspaceFactFamily::PythonModuleMemberMutation)
}

/// The module-spelling Fact keys one observation recorded.
fn spelling_fact_count(reads: &std::collections::BTreeSet<ReadKey>) -> usize {
    fact_count(reads, WorkspaceFactFamily::PythonModuleSpellings)
}

/// One failure has one reporter on every route that can meet it: the direct
/// scan, the request index, the spelling query and the saved-default survey.
/// The bad file sorts both before and after an earlier writer, whose own
/// answer stays clean when the failure comes later.
#[test]
fn one_failure_has_one_reporter_on_every_route() {
    for failure in [
        OneFailure::NamingStore,
        OneFailure::NamingCancelled,
        OneFailure::NamingSilent,
        OneFailure::SourceStore,
        OneFailure::SourceContent,
        OneFailure::SourceSilent,
        OneFailure::Inventory,
    ] {
        for (position, bad) in [("before", "pkg/0_bad.py"), ("after", "pkg/z_bad.py")] {
            let project = InlineTestProject::with_language(Language::Python)
                .file("pkg/__init__.py", "")
                .file("pkg/a_write.py", "import pkg\npkg.x = None\n")
                .file(bad, "import pkg\n")
                .build();
            for consumer in ["direct", "indexed", "spelling", "survey"] {
                if !failure.stops_naming() && matches!(consumer, "spelling" | "survey") {
                    continue;
                }
                let workspace = project.workspace_analyzer(Default::default());
                let analyzer = workspace.analyzer();
                let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
                python.isolate_input_epoch_for_test();
                let file = project.file(bad);
                let what = format!("{failure:?} {position} {consumer}");
                failure.arm(bad);
                match consumer {
                    "direct" | "indexed" => {
                        let (asked, earlier) = if consumer == "direct" {
                            (
                                observe(analyzer, || {
                                    record_module_answer(
                                        analyzer,
                                        "pkg",
                                        "value",
                                        &|| true,
                                        |stop| {
                                            direct_member_mutation_free(
                                                analyzer, "pkg", "value", 200_000, stop,
                                            )
                                        },
                                    )
                                }),
                                observe(analyzer, || {
                                    record_module_answer(analyzer, "pkg", "x", &|| true, |stop| {
                                        direct_member_mutation_free(
                                            analyzer, "pkg", "x", 200_000, stop,
                                        )
                                    })
                                }),
                            )
                        } else {
                            let _request = AnalyzerQueryScope::new(analyzer);
                            (
                                observe(analyzer, || {
                                    module_member_mutation_free(
                                        analyzer,
                                        "pkg",
                                        "value",
                                        200_000,
                                        &|| true,
                                    )
                                }),
                                observe(analyzer, || {
                                    module_member_mutation_free(
                                        analyzer,
                                        "pkg",
                                        "x",
                                        200_000,
                                        &|| true,
                                    )
                                }),
                            )
                        };
                        assert_eq!(asked.answer, None, "{what}");
                        assert_one_report(&asked, failure, &what);
                        // An unavailable inventory stops the walk before any
                        // file, so no earlier writer can decide a member.
                        if position == "after" && failure != OneFailure::Inventory {
                            // The member the earlier file wrote is that file's
                            // own business: the later failure never reaches it.
                            assert_eq!(earlier.answer, Some(false), "{what}");
                            assert!(earlier.causes.is_empty(), "{what}: {:?}", earlier.causes);
                            assert_eq!(earlier.unattributed, 0, "{what}");
                            assert_eq!(module_fact_count(&earlier.reads), 1, "{what}");
                        } else {
                            assert_eq!(earlier.answer, None, "{what}");
                            assert_one_report(&earlier, failure, &what);
                        }
                    }
                    "spelling" => {
                        let observed = observe(analyzer, || selected_module_name(analyzer, &file));
                        assert_eq!(observed.answer, None, "{what}");
                        assert_one_report(&observed, failure, &what);
                        assert_eq!(spelling_fact_count(&observed.reads), 0, "{what}");
                    }
                    _ => {
                        let observed = observe(analyzer, || survey_module_name(analyzer, &file));
                        assert!(
                            matches!(observed.answer, Err(NamingStop::Unavailable)),
                            "{what}"
                        );
                        assert_one_report(&observed, failure, &what);
                    }
                }
                disarm_failures();
            }
        }
    }
}

/// A spelled name whose capture is not a clean closed component still serves
/// the caller that asked, and certifies nothing: no Fact, no digest.
#[test]
fn an_uncertified_spelling_serves_the_caller_and_certifies_nothing() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/item.py", "value = 1\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let file = project.file("pkg/item.py");
    UNCERTIFIED_NAMING.with_borrow_mut(|slot| *slot = Some("pkg/item.py".into()));
    let observed = observe(analyzer, || selected_module_name(analyzer, &file));
    assert_eq!(
        observed.answer.as_deref(),
        Some("pkg.item"),
        "an unclean spelling still serves this caller"
    );
    assert_eq!(
        observed.unattributed, 1,
        "its own evidence reaches the caller"
    );
    assert!(observed.causes.is_empty(), "{:?}", observed.causes);
    assert_eq!(
        spelling_fact_count(&observed.reads),
        0,
        "an uncertified spelling records no Fact"
    );
    assert_eq!(
        selected_module_name_answer(analyzer, "pkg/item.py"),
        None,
        "an uncertified spelling has no digest"
    );
    UNCERTIFIED_NAMING.with_borrow_mut(|slot| *slot = None);
    // The clean control: the same question certifies.
    let clean = observe(analyzer, || selected_module_name(analyzer, &file));
    assert_eq!(clean.answer.as_deref(), Some("pkg.item"));
    assert_eq!(clean.unattributed, 0);
    assert_eq!(spelling_fact_count(&clean.reads), 1);
    assert!(selected_module_name_answer(analyzer, "pkg/item.py").is_some());
}

/// A dirty class-cache miss reports once: the cache build already forwards its
/// live completion and channels into the caller, so a second replay would mark
/// the same failure twice.
#[test]
fn a_dirty_class_cache_miss_reports_once() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("caller.py", "from pkg import C\n")
        .file("unimported.py", "marker = 0\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    // The answered fill whose read cannot be certified: the dirty `Ok` miss,
    // beside the per-question scan of the same uncertified state.
    UNCERTIFIED_SOURCE_READ.with_borrow_mut(|slot| *slot = Some("unimported.py".into()));
    let scanned = observe(analyzer, || class_scan(analyzer));
    let answered = observe(analyzer, || {
        python.cached_class_member_mutation_free(&[vec!["pkg.C"]], "run", || class_scan(analyzer))
    });
    UNCERTIFIED_SOURCE_READ.with_borrow_mut(|slot| *slot = None);
    assert_eq!(scanned.answer, Some(true));
    assert!(answered.answer);
    let dropped = scanned
        .reads
        .difference(&answered.reads)
        .collect::<Vec<_>>();
    assert!(
        dropped.is_empty(),
        "a dirty miss still records every read its scan recorded: {dropped:?}"
    );
    assert!(answered.causes.is_empty(), "{:?}", answered.causes);
    assert_eq!(
        fact_count(
            &answered.reads,
            WorkspaceFactFamily::PythonClassMemberMutation
        ),
        0,
        "an uncertified fill certifies nothing"
    );
    assert_eq!(
        answered.unattributed, 1,
        "one uncertified read, reported once"
    );
    // The declined fill: an operational stop the build already forwarded.
    SCAN_REFUSAL.with_borrow_mut(|slot| {
        *slot = Some(("unimported.py".into(), |_| {
            std::io::Error::other("unavailable generation source")
        }))
    });
    let declined_scan = observe(analyzer, || class_scan(analyzer));
    let declined = observe(analyzer, || {
        python.cached_class_member_mutation_free(&[vec!["pkg.C"]], "run", || class_scan(analyzer))
    });
    SCAN_REFUSAL.with_borrow_mut(|slot| *slot = None);
    assert_eq!(declined_scan.answer, None);
    assert!(!declined.answer);
    let dropped = declined_scan
        .reads
        .difference(&declined.reads)
        .collect::<Vec<_>>();
    assert!(
        dropped.is_empty(),
        "a declined fill still records every read its scan recorded: {dropped:?}"
    );
    assert_one_cause(
        &declined.causes,
        OneFailure::SourceStore,
        "a declined class fill",
    );
    assert_eq!(
        declined.dependences, 1,
        "the store failure is marked once, not twice"
    );
}

/// One status read decides a marker the selected evidence holds or proves
/// absent: the scan asks that coordinate for its status once and never reads
/// its bytes. Only a coordinate the selected evidence does not decide is read.
#[test]
fn a_decided_marker_coordinate_is_never_read_as_bytes() {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    let project = InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/item.py", "value = 1\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let file = project.file("pkg/item.py");
    let marker = std::path::Path::new("pkg/__init__.py");
    let reads_of =
        |reads: &[std::path::PathBuf]| reads.iter().filter(|read| read.as_path() == marker).count();

    // The production path: this project's selected evidence holds the marker,
    // so one status read decides it and its bytes are never read.
    disarm_selected_path_kind();
    assert_eq!(
        selected_module_name(analyzer, &file).as_deref(),
        Some("pkg.item")
    );
    let (status, bytes) = selected_evidence_reads();
    assert_eq!(reads_of(&status), 1, "one status read: {status:?}");
    assert_eq!(
        reads_of(&bytes),
        0,
        "a held marker is never read as bytes: {bytes:?}"
    );

    // The control: a coordinate no selected evidence decides is decided by its
    // bytes, once.
    arm_selected_path_kind("pkg/item.py", "pkg/__init__.py", None);
    assert_eq!(
        selected_module_name(analyzer, &file).as_deref(),
        Some("pkg.item")
    );
    let (status, bytes) = selected_evidence_reads();
    assert_eq!(reads_of(&status), 1, "one status read: {status:?}");
    assert_eq!(reads_of(&bytes), 1, "the bytes decide it: {bytes:?}");

    // A held marker and a proven absence are each decided by the status read
    // alone, on the scan path.
    for kind in [WorkspacePathKind::File, WorkspacePathKind::Absent] {
        arm_selected_path_kind("pkg/item.py", "pkg/__init__.py", Some(kind));
        let answer = module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true);
        let (status, bytes) = selected_evidence_reads();
        assert!(
            reads_of(&status) >= 1,
            "{kind:?}: the status decides the marker: {status:?}"
        );
        assert_eq!(
            reads_of(&bytes),
            0,
            "{kind:?}: a decided marker is never read as bytes: {bytes:?}"
        );
        if kind == WorkspacePathKind::File {
            assert_eq!(answer, Some(true), "a held marker still spells the module");
        }
    }
    disarm_selected_path_kind();
}

/// A cancelled request gets no answer from a warm memo. Both the
/// completed-member memo and the class cache poll cancellation before serving
/// a hit: no answer, no Fact of that family, and exactly one Cancelled.
#[test]
fn a_cancelled_request_gets_no_answer_from_a_warm_memo() {
    for (read, family) in [
        (
            module_read as fn(&dyn IAnalyzer) -> bool,
            WorkspaceFactFamily::PythonModuleMemberMutation,
        ),
        (
            class_read as fn(&dyn IAnalyzer) -> bool,
            WorkspaceFactFamily::PythonClassMemberMutation,
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("caller.py", "from pkg import value, C\n")
            .file("unimported.py", "marker = 0\n")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        // Warm the memo outside any capture.
        assert!(read(analyzer), "the warm fill answers");
        {
            let token = brokk_bifrost_core::cancellation::CancellationToken::new();
            token.cancel();
            let _cancelled = AnalyzerQueryScope::with_cancellation(analyzer, &token);
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let (answer, reads) = capture_query_reads(analyzer, || read(analyzer));
            let causes = scope.captured_read_incompleteness();
            assert!(!answer, "a warm hit must not answer a cancelled request");
            assert_eq!(
                fact_keys_of(&reads, family).len(),
                0,
                "a cancelled request certifies no Fact"
            );
            assert_eq!(
                causes
                    .iter()
                    .filter(|cause| matches!(cause, QueryReadIncomplete::Cancelled))
                    .count(),
                1,
                "exactly one cancellation: {causes:?}"
            );
        }
        // The kept entry still answers an ordinary question.
        assert!(
            read(analyzer),
            "the kept entry survived the cancelled request"
        );
    }
}

// ---------------------------------------------------------------------------
// One gate for every Python mutation memo.
// ---------------------------------------------------------------------------

/// One question asked while it could not replay a retained answer's
/// evidence: its answer, the keys it recorded and its unattributed reads.
struct BlockedAsk {
    answer: bool,
    keys: std::collections::BTreeSet<ReadKey>,
    unattributed: usize,
}

fn captured_ask(analyzer: &dyn IAnalyzer, ask: impl FnOnce() -> bool) -> BlockedAsk {
    let (answer, reads) = capture_query_reads(analyzer, ask);
    BlockedAsk {
        answer,
        keys: reads.keys().into_iter().collect(),
        unattributed: reads.unattributed_reads(),
    }
}

/// The same question with the request's project reads suppressed.
fn blocked_ask(analyzer: &dyn IAnalyzer, ask: impl FnOnce() -> bool) -> BlockedAsk {
    captured_ask(analyzer, || {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(ask)
    })
}

/// A question that cannot replay a retained answer's evidence still answers,
/// certifies no Fact of either mutation family, and carries the unattributed
/// read of the inventory it could not certify.
fn assert_blocked(ask: &BlockedAsk, answer: bool, what: &str) {
    assert_eq!(
        ask.answer, answer,
        "{what}: the blocked question still answers"
    );
    assert!(
        ask.unattributed > 0,
        "{what}: the uncertified inventory's read reaches the caller"
    );
    for family in [
        WorkspaceFactFamily::PythonModuleMemberMutation,
        WorkspaceFactFamily::PythonClassMemberMutation,
    ] {
        assert_eq!(
            fact_count(&ask.keys, family),
            0,
            "{what}: no {family:?} Fact"
        );
    }
}

/// A warm analyzer and a fresh one answer the same blocked question the same
/// way.
fn assert_blocked_parity(warm: &BlockedAsk, fresh: &BlockedAsk, answer: bool, what: &str) {
    assert_blocked(warm, answer, &format!("{what}, warm"));
    assert_blocked(fresh, answer, &format!("{what}, fresh"));
    assert_eq!(warm.keys, fresh.keys, "{what}: the same keys");
    assert_eq!(
        warm.unattributed, fresh.unattributed,
        "{what}: the same unattributed reads"
    );
}

/// One gate decides every Python mutation memo: the completed-member memo,
/// the request index and the class cache. A question whose project reads are
/// suppressed can get, publish, revive and replay no entry, so a warm
/// analyzer answers it exactly as a fresh one does.
#[test]
fn a_blocked_question_reads_no_python_mutation_memo() {
    let groups = [vec!["pkg.C"], vec!["pkg.D"]];
    for (source, module_answer, class_answer) in [
        ("marker = 0\n", true, true),
        (
            "import pkg\npkg.value = None\nfrom pkg import C\nC.run = None\n",
            false,
            false,
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("caller.py", "from pkg import value, C, D\n")
            .file("unimported.py", source)
            .build();
        let what = format!("{source:?}");

        // The completed-member memo.
        {
            let workspace = project.workspace_analyzer(Default::default());
            let analyzer = workspace.analyzer();
            let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
            let asked = Cell::new(0);
            let ask = || {
                python.cached_module_member_mutation_free("pkg", "value", || {
                    asked.set(asked.get() + 1);
                    module_scan(analyzer, 200_000)
                })
            };
            assert_eq!(ask(), module_answer, "{what}: the warm fill answers");
            assert_eq!(asked.get(), 1, "{what}");
            let warm = blocked_ask(analyzer, ask);
            assert_eq!(
                asked.get(),
                2,
                "{what}: a blocked question scans for itself"
            );
            let fresh_workspace = project.workspace_analyzer(Default::default());
            let fresh_analyzer = fresh_workspace.analyzer();
            let fresh_python = resolve_analyzer::<PythonAnalyzer>(fresh_analyzer).unwrap();
            let fresh = blocked_ask(fresh_analyzer, || {
                fresh_python.cached_module_member_mutation_free("pkg", "value", || {
                    module_scan(fresh_analyzer, 200_000)
                })
            });
            assert_blocked_parity(&warm, &fresh, module_answer, &format!("{what} member memo"));
        }

        // The request index of one open request.
        {
            let workspace = project.workspace_analyzer(Default::default());
            let analyzer = workspace.analyzer();
            let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
            python.isolate_input_epoch_for_test();
            let _request = AnalyzerQueryScope::new(analyzer);
            let memo = python
                .active_query_request_memo::<PythonMutationRequestMemo>()
                .expect("a query scope has request memos");
            let fills = || {
                (
                    memo.file_fills.load(std::sync::atomic::Ordering::Relaxed),
                    memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
                )
            };
            let ask = || module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true);
            assert_eq!(
                ask(),
                Some(module_answer),
                "{what}: the unblocked question fills the index"
            );
            let warmed = fills();
            assert_eq!(warmed.1, 1, "{what}: one index fill");
            let warm = blocked_ask(analyzer, || ask().unwrap_or(false));
            assert_eq!(fills(), warmed, "{what}: a blocked question fills no entry");
            let fresh_workspace = project.workspace_analyzer(Default::default());
            let fresh_analyzer = fresh_workspace.analyzer();
            let fresh_python = resolve_analyzer::<PythonAnalyzer>(fresh_analyzer).unwrap();
            fresh_python.isolate_input_epoch_for_test();
            let _fresh_request = AnalyzerQueryScope::new(fresh_analyzer);
            let fresh = blocked_ask(fresh_analyzer, || {
                module_member_mutation_free(fresh_analyzer, "pkg", "value", 200_000, &|| true)
                    .unwrap_or(false)
            });
            assert_blocked_parity(
                &warm,
                &fresh,
                module_answer,
                &format!("{what} request index"),
            );
        }

        // The class cache, over more than one identity group.
        {
            let workspace = project.workspace_analyzer(Default::default());
            let analyzer = workspace.analyzer();
            let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
            let asked = Cell::new(0);
            let ask = || {
                python.cached_class_member_mutation_free(&groups, "run", || {
                    asked.set(asked.get() + 1);
                    class_groups_mutation_free(analyzer, &groups, "run")
                })
            };
            assert_eq!(ask(), class_answer, "{what}: the warm fill answers");
            assert_eq!(asked.get(), 1, "{what}");
            let warm = blocked_ask(analyzer, ask);
            assert_eq!(
                asked.get(),
                2,
                "{what}: a blocked question refills instead of hitting the class cache"
            );
            let fresh_workspace = project.workspace_analyzer(Default::default());
            let fresh_analyzer = fresh_workspace.analyzer();
            let fresh_python = resolve_analyzer::<PythonAnalyzer>(fresh_analyzer).unwrap();
            let fresh = blocked_ask(fresh_analyzer, || {
                fresh_python.cached_class_member_mutation_free(&groups, "run", || {
                    class_groups_mutation_free(fresh_analyzer, &groups, "run")
                })
            });
            assert_blocked_parity(&warm, &fresh, class_answer, &format!("{what} class cache"));
        }

        // The reverse order: a blocked question publishes nothing, so the
        // next ordinary question still fills every memo and is kept.
        {
            let workspace = project.workspace_analyzer(Default::default());
            let analyzer = workspace.analyzer();
            let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
            python.isolate_input_epoch_for_test();
            let _request = AnalyzerQueryScope::new(analyzer);
            let memo = python
                .active_query_request_memo::<PythonMutationRequestMemo>()
                .expect("a query scope has request memos");
            let index_fills = || memo.index_fills.load(std::sync::atomic::Ordering::Relaxed);
            let member_asked = Cell::new(0);
            let class_asked = Cell::new(0);
            let member_ask = || {
                python.cached_module_member_mutation_free("pkg", "value", || {
                    member_asked.set(member_asked.get() + 1);
                    module_scan(analyzer, 200_000)
                })
            };
            let class_ask = || {
                python.cached_class_member_mutation_free(&groups, "run", || {
                    class_asked.set(class_asked.get() + 1);
                    class_groups_mutation_free(analyzer, &groups, "run")
                })
            };
            let index_ask =
                || module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true);
            assert_blocked(
                &blocked_ask(analyzer, member_ask),
                module_answer,
                &format!("{what} member memo, blocked first"),
            );
            assert_blocked(
                &blocked_ask(analyzer, class_ask),
                class_answer,
                &format!("{what} class cache, blocked first"),
            );
            assert_blocked(
                &blocked_ask(analyzer, || index_ask().unwrap_or(false)),
                module_answer,
                &format!("{what} request index, blocked first"),
            );
            assert_eq!((member_asked.get(), class_asked.get()), (1, 1), "{what}");
            assert_eq!(
                index_fills(),
                0,
                "{what}: a blocked question fills no index"
            );

            assert_eq!(member_ask(), module_answer, "{what}");
            assert_eq!(class_ask(), class_answer, "{what}");
            assert_eq!(index_ask(), Some(module_answer), "{what}");
            assert_eq!((member_asked.get(), class_asked.get()), (2, 2), "{what}");
            assert_eq!(
                index_fills(),
                1,
                "{what}: the ordinary question filled the index"
            );
            assert_eq!(
                member_ask(),
                module_answer,
                "{what}: the ordinary fill is kept"
            );
            assert_eq!(
                class_ask(),
                class_answer,
                "{what}: the ordinary fill is kept"
            );
            assert_eq!(index_ask(), Some(module_answer), "{what}");
            assert_eq!(
                (member_asked.get(), class_asked.get()),
                (2, 2),
                "{what}: a hit reuses the ordinary fill"
            );
            assert_eq!(
                index_fills(),
                1,
                "{what}: the index answers the later question"
            );
        }
    }
}

/// An enclosing project getter blocks the gate as well: a question asked
/// inside one cannot replay a retained answer's evidence, so it scans for
/// itself even when every memo is warm.
#[test]
fn an_enclosing_project_getter_blocks_the_python_mutation_memos() {
    let groups = [vec!["pkg.C"], vec!["pkg.D"]];
    let project = InlineTestProject::with_language(Language::Python)
        .file("caller.py", "from pkg import value, C, D\n")
        .file("unimported.py", "marker = 0\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    let member_asked = Cell::new(0);
    let class_asked = Cell::new(0);
    let member_ask = || {
        python.cached_module_member_mutation_free("pkg", "value", || {
            member_asked.set(member_asked.get() + 1);
            module_scan(analyzer, 200_000)
        })
    };
    let class_ask = || {
        python.cached_class_member_mutation_free(&groups, "run", || {
            class_asked.set(class_asked.get() + 1);
            class_groups_mutation_free(analyzer, &groups, "run")
        })
    };
    assert!(member_ask(), "the warm fill answers");
    assert!(class_ask(), "the warm fill answers");
    assert_eq!((member_asked.get(), class_asked.get()), (1, 1));

    // A real getter scope from the project-read machinery, entered around the
    // questions: its read depth is what the gate refuses, with no suppression.
    let slot = brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot::default();
    let inside = std::cell::RefCell::new(None);
    slot.languages(analyzer.project(), || {
        *inside.borrow_mut() = Some((
            captured_ask(analyzer, member_ask),
            captured_ask(analyzer, class_ask),
        ));
        Default::default()
    });
    let (member_inside, class_inside) = inside.into_inner().expect("the getter ran both questions");
    assert_eq!(
        (member_asked.get(), class_asked.get()),
        (2, 2),
        "a question inside a getter scans instead of hitting a warm memo"
    );
    assert_blocked(&member_inside, true, "member memo inside a project getter");
    assert_blocked(&class_inside, true, "class cache inside a project getter");

    // The kept entries still answer an ordinary question.
    assert!(member_ask());
    assert!(class_ask());
    assert_eq!(
        (member_asked.get(), class_asked.get()),
        (2, 2),
        "the entries survived the getter's questions"
    );
}

// ---------------------------------------------------------------------------
// The class cache keeps only a clean closed component.
// ---------------------------------------------------------------------------

/// A fill whose ledger refused to persist an answer is not a closed component:
/// the class cache keeps nothing, so the next question refills instead of
/// hitting an entry that no later request could verify.
#[test]
fn a_persistence_refusal_keeps_nothing_in_the_class_cache() {
    let groups = [vec!["pkg.C"], vec!["pkg.D"]];
    for (source, answer) in [
        ("from pkg import C\nC.run = None\n", false),
        ("marker = 0\n", true),
    ] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("caller.py", "from pkg import C\n")
            .file("unimported.py", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        let fills = Cell::new(0);
        let ask = || {
            python.cached_class_member_mutation_free(&groups, "run", || {
                fills.set(fills.get() + 1);
                brokk_bifrost_analysis::analyzer::i_analyzer::record_persistence_refusals(
                    analyzer, 1,
                );
                class_groups_mutation_free(analyzer, &groups, "run")
            })
        };
        let (first, reads) = capture_query_reads(analyzer, ask);
        assert_eq!(first, answer, "{source}");
        assert_eq!(fills.get(), 1, "{source}");
        assert!(
            reads.persistence_refusals() > 0,
            "{source}: the refusal reaches the caller"
        );
        let (second, _) = capture_query_reads(analyzer, ask);
        assert_eq!(second, answer, "{source}");
        assert_eq!(fills.get(), 2, "{source}: a refused fill is kept nowhere");
    }

    // The clean control: no refusal, so the fill is kept and the next question
    // is a hit.
    let project = InlineTestProject::with_language(Language::Python)
        .file("caller.py", "from pkg import C\n")
        .file("unimported.py", "marker = 0\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    let fills = Cell::new(0);
    let ask = || {
        python.cached_class_member_mutation_free(&groups, "run", || {
            fills.set(fills.get() + 1);
            class_groups_mutation_free(analyzer, &groups, "run")
        })
    };
    assert!(capture_query_reads(analyzer, ask).0);
    assert!(capture_query_reads(analyzer, ask).0);
    assert_eq!(fills.get(), 1, "a clean fill is kept");
}

// ---------------------------------------------------------------------------
// One question-level stop rule for every Python mutation scan.
// ---------------------------------------------------------------------------

/// A blocked module question takes the direct scan. Like every other route it
/// must poll the request's cancellation token: no answer, exactly one
/// `Cancelled`, no Fact.
#[test]
fn a_cancelled_request_gets_no_answer_from_the_blocked_direct_route() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "import os\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let token = brokk_bifrost_core::cancellation::CancellationToken::new();
    token.cancel();
    let _cancelled = AnalyzerQueryScope::with_cancellation(analyzer, &token);
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let (answer, reads) = capture_query_reads(analyzer, || {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true)
        })
    });
    assert_eq!(
        answer, None,
        "a cancelled request gets no answer from the direct route"
    );
    let causes = scope.captured_read_incompleteness();
    assert_eq!(
        causes
            .iter()
            .filter(|cause| matches!(cause, QueryReadIncomplete::Cancelled))
            .count(),
        1,
        "exactly one cancellation: {causes:?}"
    );
    assert!(
        fact_keys_of(&reads, WorkspaceFactFamily::PythonModuleMemberMutation).is_empty(),
        "a cancelled request certifies no module Fact"
    );
}

/// The cancellations one question recorded.
fn cancelled_count(causes: &[QueryReadIncomplete]) -> usize {
    causes
        .iter()
        .filter(|cause| matches!(cause, QueryReadIncomplete::Cancelled))
        .count()
}

/// The five routes one Python mutation question can take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// The module question with memo replay blocked, inside a query scope.
    DirectModule,
    /// The module question through the request index.
    IndexedModule,
    /// The class producer.
    ClassProducer,
    /// The module verifier.
    ModuleVerifier,
    /// The class verifier.
    ClassVerifier,
}

impl Route {
    const ALL: [Self; 5] = [
        Self::DirectModule,
        Self::IndexedModule,
        Self::ClassProducer,
        Self::ModuleVerifier,
        Self::ClassVerifier,
    ];

    /// A verifier records nothing at all, so it reports no cause either.
    fn reports(self) -> bool {
        matches!(
            self,
            Self::DirectModule | Self::IndexedModule | Self::ClassProducer
        )
    }

    fn ask(
        self,
        analyzer: &dyn IAnalyzer,
        module: &str,
        member: &str,
        groups: &[Vec<&str>],
    ) -> Option<bool> {
        match self {
            Self::DirectModule => {
                brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                    module_member_mutation_free(analyzer, module, member, 200_000, &|| true)
                })
            }
            Self::IndexedModule => {
                module_member_mutation_free(analyzer, module, member, 200_000, &|| true)
            }
            Self::ClassProducer => class_groups_mutation_free(analyzer, groups, "run"),
            Self::ModuleVerifier => {
                verified_module_member_mutation_free(analyzer, module, member, 200_000)
            }
            Self::ClassVerifier => {
                let names = groups[0]
                    .iter()
                    .map(|name| Box::<str>::from(*name))
                    .collect::<Vec<_>>();
                verified_class_member_mutation_free(analyzer, &names, "run")
            }
        }
    }
}

/// Where the request's token flips.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopAt {
    /// Before the question started.
    Before,
    /// While the walk was at the last file.
    MidWalk,
    /// After the walk read the last file.
    AfterLast,
}

/// Assert one stopped question: no answer, no Fact, and exactly the cause its
/// route owns.
fn assert_stopped(
    what: &str,
    route: Route,
    answer: Option<bool>,
    causes: &[QueryReadIncomplete],
    reads: &brokk_bifrost_analysis::analyzer::ReadLedger,
) {
    assert_eq!(answer, None, "{what}: a stopped question has no answer");
    if route.reports() {
        assert_eq!(
            cancelled_count(causes),
            1,
            "{what}: exactly one cancellation: {causes:?}"
        );
    } else {
        assert!(
            causes.is_empty(),
            "{what}: a verifier records nothing: {causes:?}"
        );
    }
    for family in [
        WorkspaceFactFamily::PythonModuleMemberMutation,
        WorkspaceFactFamily::PythonClassMemberMutation,
    ] {
        assert_eq!(
            fact_keys_of(reads, family).len(),
            0,
            "{what}: no {family:?} Fact"
        );
    }
}

/// One stop rule answers no question on any route. A request cancelled before
/// the scan, while the walk is at a file, or after the walk read its last file
/// gets no answer, no Fact and no digest; a fresh request then answers
/// normally.
#[test]
fn one_stop_rule_answers_no_question_on_any_route() {
    let groups = [vec!["pkg.C"], vec!["pkg.D"]];
    let project = InlineTestProject::with_language(Language::Python)
        .file("a_first.py", "import os\n")
        .file("z_last.py", "marker = 0\n")
        .build();
    for stop_at in [StopAt::Before, StopAt::MidWalk, StopAt::AfterLast] {
        for route in Route::ALL {
            let workspace = project.workspace_analyzer(Default::default());
            let analyzer = workspace.analyzer();
            let token = brokk_bifrost_core::cancellation::CancellationToken::new();
            match stop_at {
                StopAt::Before => token.cancel(),
                StopAt::MidWalk => arm_cancel_at_file("z_last.py", CancelWhen::Before, &token),
                StopAt::AfterLast => arm_cancel_at_file("z_last.py", CancelWhen::After, &token),
            }
            let what = format!("{route:?}, {stop_at:?}");
            {
                let _request = AnalyzerQueryScope::new(analyzer);
                let _cancelled = AnalyzerQueryScope::with_cancellation(analyzer, &token);
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
                let (answer, reads) =
                    capture_query_reads(analyzer, || route.ask(analyzer, "os", "system", &groups));
                assert_stopped(
                    &what,
                    route,
                    answer,
                    &scope.captured_read_incompleteness(),
                    &reads,
                );
            }
            disarm_cancel_at_file();
            let (fresh, _) =
                capture_query_reads(analyzer, || route.ask(analyzer, "os", "system", &groups));
            assert_eq!(
                fresh,
                Some(true),
                "{what}: a fresh request answers normally"
            );
        }
    }
}

/// A stopped question has no answer from an empty inventory, and none from a
/// witness in the walk's last file: the owner polls at its exit too.
#[test]
fn a_stopped_question_answers_nothing_from_an_empty_inventory_or_a_last_file_witness() {
    let groups = [vec!["pkg.C"], vec!["pkg.D"]];

    // An empty inventory: the walk has no position at all.
    let empty = InlineTestProject::with_language(Language::Python).build();
    for route in Route::ALL {
        let workspace = empty.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let token = brokk_bifrost_core::cancellation::CancellationToken::new();
        token.cancel();
        let what = format!("{route:?}, empty inventory");
        let _request = AnalyzerQueryScope::new(analyzer);
        let _cancelled = AnalyzerQueryScope::with_cancellation(analyzer, &token);
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let (answer, reads) =
            capture_query_reads(analyzer, || route.ask(analyzer, "os", "system", &groups));
        assert_stopped(
            &what,
            route,
            answer,
            &scope.captured_read_incompleteness(),
            &reads,
        );
    }

    // A witness in the walk's only file, cancelled after the walk read it.
    let witness = InlineTestProject::with_language(Language::Python)
        .file(
            "z_witness.py",
            "import pkg\npkg.value = None\nfrom pkg import C\nC.run = None\n",
        )
        .build();
    for route in Route::ALL {
        let workspace = witness.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let token = brokk_bifrost_core::cancellation::CancellationToken::new();
        arm_cancel_at_file("z_witness.py", CancelWhen::After, &token);
        let what = format!("{route:?}, last-file witness");
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let _cancelled = AnalyzerQueryScope::with_cancellation(analyzer, &token);
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let (answer, reads) =
                capture_query_reads(analyzer, || route.ask(analyzer, "pkg", "value", &groups));
            assert_stopped(
                &what,
                route,
                answer,
                &scope.captured_read_incompleteness(),
                &reads,
            );
        }
        disarm_cancel_at_file();
        let (fresh, _) =
            capture_query_reads(analyzer, || route.ask(analyzer, "pkg", "value", &groups));
        assert_eq!(
            fresh,
            Some(false),
            "{what}: the witness still answers a fresh request"
        );
    }
}

/// Only the caller stops: no answer and no cause at all.
#[test]
fn a_caller_stop_is_silent() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("a_first.py", "import os\n")
        .file("z_last.py", "import os\n")
        .build();
    for blocked in [false, true] {
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let what = if blocked {
            "direct route"
        } else {
            "indexed route"
        };
        let _request = AnalyzerQueryScope::new(analyzer);
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let ask = || module_member_mutation_free(analyzer, "os", "system", 200_000, &|| false);
        let answer = if blocked {
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(ask)
        } else {
            ask()
        };
        assert_eq!(answer, None, "{what}: a stopped question has no answer");
        let causes = scope.captured_read_incompleteness();
        assert!(
            causes.is_empty(),
            "{what}: the caller's own stop is silent: {causes:?}"
        );
    }
}

/// A reader that already records `Cancelled` on the deciding read reports it
/// once: the owner adds nothing of its own. Captured causes intern one
/// `Cancelled`, so the marks on the caller's ledger count the reporters.
#[test]
fn a_reader_owned_cancellation_reports_once() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/item.py", "value = 1\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    NAMING_EVIDENCE_FAILURE.with_borrow_mut(|slot| {
        *slot = Some((
            "pkg/item.py".into(),
            "pkg/__init__.py".into(),
            InjectedEvidenceFailure::Cancelled,
        ));
    });
    let _request = AnalyzerQueryScope::new(analyzer);
    let asked = observe(analyzer, || {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true)
        })
    });
    NAMING_EVIDENCE_FAILURE.with_borrow_mut(|slot| *slot = None);
    assert_eq!(
        asked.answer, None,
        "a reader-owned cancellation has no answer"
    );
    assert_eq!(
        cancelled_count(&asked.causes),
        1,
        "the reader's cancellation is reported once: {:?}",
        asked.causes
    );
    assert_eq!(
        asked.dependences, 1,
        "the owner adds no second reporter: {:?}",
        asked.causes
    );
}

/// The workspace analyzer and the Python delegate read one request token, in
/// the blocked and the unblocked path alike.
#[test]
fn the_workspace_analyzer_and_the_python_delegate_read_one_request_token() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "import os\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    let token = brokk_bifrost_core::cancellation::CancellationToken::new();
    let _request = AnalyzerQueryScope::new(analyzer);
    let _cancelled = AnalyzerQueryScope::with_cancellation(analyzer, &token);
    let cancelled = |analyzer: &dyn IAnalyzer| {
        analyzer
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
    };
    let delegate_cancelled = || {
        python
            .inner
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
    };
    let check = |what: &str| {
        assert_eq!(
            (cancelled(analyzer), delegate_cancelled()),
            (false, false),
            "{what}: both read the same live token"
        );
    };
    check("unblocked");
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| check("blocked"));
    token.cancel();
    assert_eq!(
        (cancelled(analyzer), delegate_cancelled()),
        (true, true),
        "cancelled, unblocked: both read the same cancelled token"
    );
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        assert_eq!(
            (cancelled(analyzer), delegate_cancelled()),
            (true, true),
            "cancelled, blocked: both read the same cancelled token"
        );
    });
}

/// The cached bool APIs answer the conservative `false` for a stopped
/// question, report the cancellation once, and keep nothing: the next
/// ordinary question fills again.
#[test]
fn a_stopped_question_keeps_nothing_in_the_member_memo_or_the_class_cache() {
    let groups = [vec!["pkg.C"], vec!["pkg.D"]];
    let project = InlineTestProject::with_language(Language::Python)
        .file("a_first.py", "import pkg\n")
        .file("z_last.py", "marker = 0\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    let member_scans = Cell::new(0usize);
    let class_scans = Cell::new(0usize);
    let member_ask = || {
        python.cached_module_member_mutation_free("pkg", "value", || {
            member_scans.set(member_scans.get() + 1);
            module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true)
        })
    };
    let class_ask = || {
        python.cached_class_member_mutation_free(&groups, "run", || {
            class_scans.set(class_scans.get() + 1);
            class_groups_mutation_free(analyzer, &groups, "run")
        })
    };
    for (name, ask, scans) in [
        (
            "member memo",
            &member_ask as &dyn Fn() -> bool,
            &member_scans,
        ),
        ("class cache", &class_ask as &dyn Fn() -> bool, &class_scans),
    ] {
        let token = brokk_bifrost_core::cancellation::CancellationToken::new();
        arm_cancel_at_file("z_last.py", CancelWhen::Before, &token);
        let before = scans.get();
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let _cancelled = AnalyzerQueryScope::with_cancellation(analyzer, &token);
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            assert!(
                !ask(),
                "{name}: a stopped question gets the conservative false"
            );
            let causes = scope.captured_read_incompleteness();
            assert_eq!(
                cancelled_count(&causes),
                1,
                "{name}: exactly one cancellation: {causes:?}"
            );
        }
        disarm_cancel_at_file();
        assert!(ask(), "{name}: an ordinary question answers");
        assert!(ask(), "{name}: the ordinary fill is kept");
        assert_eq!(
            scans.get(),
            before + 2,
            "{name}: nothing the stopped question built was kept"
        );
    }
}

/// A project whose analysis generation moves when the walk reaches one file.
struct MovingGenerationProject {
    delegate: brokk_bifrost_core::analyzer::project::TestProject,
    generation: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl brokk_bifrost_core::analyzer::project::Project for MovingGenerationProject {
    fn project_read_slot(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot> {
        self.delegate.project_read_slot()
    }
    fn install_read_recorder(
        &self,
        capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
    ) -> bool {
        self.delegate.install_read_recorder(capability)
    }
    fn invalidate_cached_file_listing(&self) {
        self.delegate.invalidate_cached_file_listing();
    }
    fn file_listing_stamp(
        &self,
    ) -> Option<Vec<brokk_bifrost_core::analyzer::project::ProjectViewStamp>> {
        self.delegate.file_listing_stamp()
    }
    fn root(&self) -> &std::path::Path {
        self.delegate.root()
    }
    fn ignore_rules_digest(&self) -> std::io::Result<[u8; 32]> {
        self.delegate.ignore_rules_digest()
    }
    fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
        self.delegate.analyzer_languages()
    }
    fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
        self.delegate.all_files()
    }
    fn all_files_with_omissions(
        &self,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing> {
        self.delegate.all_files_with_omissions()
    }
    fn analyzable_files(
        &self,
        language: Language,
    ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
        self.delegate.analyzable_files(language)
    }
    fn file_by_rel_path(&self, rel_path: &std::path::Path) -> Option<ProjectFile> {
        self.delegate.file_by_rel_path(rel_path)
    }
    fn workspace_file_listing_count(&self) -> usize {
        self.delegate.workspace_file_listing_count()
    }
    fn read_source(&self, file: &ProjectFile) -> std::io::Result<String> {
        self.delegate.read_source(file)
    }
    fn read_source_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot> {
        self.delegate.read_source_snapshot(file)
    }
    fn analysis_generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A generation that moved during the scan answers nothing and marks an
/// execution dependence, on the direct route as well.
#[test]
fn a_generation_move_during_the_scan_answers_nothing() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("a_first.py", "import pkg\n")
        .file("z_last.py", "marker = 0\n")
        .build();
    let generation = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(7));
    let project = std::sync::Arc::new(MovingGenerationProject {
        delegate: fixture.project().clone(),
        generation: std::sync::Arc::clone(&generation),
    });
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        std::sync::Arc::clone(&project)
            as std::sync::Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .expect("ephemeral Python workspace builds");
    let analyzer = workspace.analyzer();
    arm_generation_move_at("z_last.py", CancelWhen::Before, &generation);
    let (answer, reads) = capture_query_reads(analyzer, || {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            module_member_mutation_free(analyzer, "pkg", "value", 200_000, &|| true)
        })
    });
    disarm_generation_move_at();
    assert_eq!(answer, None, "a generation that moved proves nothing");
    assert!(
        reads.execution_dependences() > 0,
        "the move is an execution dependence"
    );
}

/// A caller that stops once the walk has read its last file gets no answer,
/// no cause and no Fact, and nothing it built is kept. Only the request's own
/// cancellation is ever reported; a caller's stop is silent.
#[test]
fn a_caller_stop_after_the_last_file_answers_nothing() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("a_first.py", "import os\n")
        .file("z_last.py", "marker = 0\n")
        .build();
    for blocked in [true, false] {
        let what = if blocked {
            "direct route"
        } else {
            "indexed route"
        };
        let question = |analyzer: &dyn IAnalyzer, keep_going: &dyn Fn() -> bool| {
            if blocked {
                brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                    module_member_mutation_free(analyzer, "os", "system", 200_000, keep_going)
                })
            } else {
                module_member_mutation_free(analyzer, "os", "system", 200_000, keep_going)
            }
        };
        // How many stop checks a question that reads every file makes: measured
        // on a fresh workspace, so this pins when the stop arrives and not a
        // count.
        let checks = {
            let workspace = project.workspace_analyzer(Default::default());
            let analyzer = workspace.analyzer();
            let seen = Cell::new(0usize);
            let keep_going = || {
                seen.set(seen.get() + 1);
                true
            };
            let _request = AnalyzerQueryScope::new(analyzer);
            assert_eq!(
                question(analyzer, &keep_going),
                Some(true),
                "{what}: a clean question answers"
            );
            seen.get()
        };
        assert!(checks > 1, "{what}: the question checks more than once");

        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        // The stop arrives at the last check of a complete question, so the
        // walk has already read its last file. Every ask gets its own count.
        let stop_after_last_file = || {
            let seen = Cell::new(0usize);
            move || {
                seen.set(seen.get() + 1);
                seen.get() < checks
            }
        };
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let stop = stop_after_last_file();
            let (answer, reads) = capture_query_reads(analyzer, || question(analyzer, &stop));
            assert_eq!(answer, None, "{what}: a stopped question has no answer");
            let causes = scope.captured_read_incompleteness();
            assert!(
                causes.is_empty(),
                "{what}: a caller's stop is silent: {causes:?}"
            );
            assert_eq!(
                fact_keys_of(&reads, WorkspaceFactFamily::PythonModuleMemberMutation).len(),
                0,
                "{what}: a stopped question certifies no module Fact"
            );
        }

        // Nothing the stopped question built was kept: an ordinary question
        // fills again, and that fill is kept.
        let scans = Cell::new(0usize);
        let cached = |keep_going: &dyn Fn() -> bool| {
            python.cached_module_member_mutation_free("os", "system", || {
                scans.set(scans.get() + 1);
                question(analyzer, keep_going)
            })
        };
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let stop = stop_after_last_file();
            assert!(
                !cached(&stop),
                "{what}: a stopped question gets the conservative false"
            );
        }
        let after_stopped = scans.get();
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            assert!(cached(&|| true), "{what}: an ordinary question answers");
        }
        assert!(
            scans.get() > after_stopped,
            "{what}: the stopped question kept nothing"
        );
        if !blocked {
            let after_fill = scans.get();
            {
                let _request = AnalyzerQueryScope::new(analyzer);
                assert!(cached(&|| true), "{what}: the ordinary fill answers");
            }
            assert_eq!(scans.get(), after_fill, "{what}: the ordinary fill is kept");
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22591: the saved-default memo and workspace oracle certified a survey with an unattributed read"
)]
fn saved_default_survey_requires_certified_reads_even_on_retained_hits() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        IcfgProviderBehaviorIdentity, WorkspaceIcfgProvider,
    };

    // An unknown receiver forces escape analysis to survey the file's module name.
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "dirty.py",
            "def mutate(obj):\n    obj.__kwdefaults__ = {}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
    python.isolate_input_epoch_for_test();
    let question = LookupQuestion::WorkspaceFact {
        family: WorkspaceFactFamily::PythonSavedDefaults,
        language: Language::Python,
        subject: FactSubject::Whole,
    };
    for armed in [true, false] {
        UNCERTIFIED_NAMING.with_borrow_mut(|s| *s = armed.then(|| "dirty.py".into()));
        python.advance_isolated_input_epoch_for_test();
        let survey = || capture_query_reads(python, || python.saved_default_argument_safety());
        let (built, building) = survey();
        let (hit, cached) = survey();
        assert!(std::sync::Arc::ptr_eq(&built, &hit));
        let expected = (!armed).then(|| built.fact_fingerprint());

        // Construction retains the survey outside this capture. Recomputing the
        // identity consults the oracle's retained survey directly.
        let provider = WorkspaceIcfgProvider::new(&workspace);
        let (_, oracle) = capture_query_reads(python, || {
            IcfgProviderBehaviorIdentity::for_test_workspace_with_domains(
                &provider,
                (b"behavior", b"reads"),
            )
        });
        for (path, reads) in [("build", building), ("hit", cached), ("oracle", oracle)] {
            let facts = reads
                .keys()
                .into_iter()
                .filter_map(|key| match key {
                    ReadKey::Lookup {
                        kind: LookupKind::WorkspaceFact,
                        question:
                            recorded @ LookupQuestion::WorkspaceFact {
                                family: WorkspaceFactFamily::PythonSavedDefaults,
                                ..
                            },
                        digest,
                    } => {
                        assert_eq!(recorded, question);
                        Some(digest)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(facts, expected.as_slice(), "{path}");
            assert_eq!(reads.unattributed_reads() > 0, armed, "{path}");
        }
        assert_eq!(
            replay_lookup(
                &workspace,
                LookupKind::WorkspaceFact,
                &question,
                Default::default(),
                &NoSummaryAnswers
            ),
            expected
        );
    }
}
