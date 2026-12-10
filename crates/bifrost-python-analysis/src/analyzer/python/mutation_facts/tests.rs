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
    python.cached_class_member_mutation_free(&[vec!["pkg.C"]], "run", || {
        class_member_mutation_free(analyzer, &["pkg.C".into()], "run")
    })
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
    let (fixture, project, workspace) = crate::refusing_project::refusing_workspace(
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
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    assert_eq!(module_scan(analyzer, 200_000), None);
    assert_eq!(class_groups_mutation_free(analyzer, &groups, "run"), None);
    assert!(scope.captured_read_incompleteness().contains(
        &QueryReadIncomplete::StructureUnavailable(fixture.file("unimported.py"))
    ));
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
struct Observed {
    answer: Option<bool>,
    causes: Vec<QueryReadIncomplete>,
    reads: std::collections::BTreeSet<ReadKey>,
}

fn observe(analyzer: &dyn IAnalyzer, question: impl FnOnce() -> Option<bool>) -> Observed {
    let causes = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let (answer, reads) = capture_query_reads(analyzer, question);
    Observed {
        answer,
        causes: causes.captured_read_incompleteness(),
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
                record_module_answer(
                    analyzer,
                    module,
                    member,
                    direct_member_mutation_free(analyzer, module, member, budget, &|| true),
                )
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
        ("malformed", "malformed", "def broken(:\n"),
    ] {
        for (position, files) in parity_files_with(stem, source) {
            fixtures.push((format!("{what}, {position}"), files));
        }
    }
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
            assert_index_matches_scans_keeping(
                &format!("{kind}, {refused}"),
                &workspace,
                &[usize::MAX],
                // Content and refusals are kept; I/O failures may recover.
                !matches!(kind, "other io error" | "permission denied"),
            );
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
        assert_eq!(
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
            None,
            "{kind}"
        );
        // The failure recovered: the next question reads the file again.
        project.arm(false);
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
    let analyzer = workspace.analyzer();
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
    python.isolate_input_epoch_for_test();
    let _request = AnalyzerQueryScope::new(analyzer);
    let memo = python
        .active_query_request_memo::<PythonMutationRequestMemo>()
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true),
            None
        );
    }
    assert_eq!(
        memo.index_fills.load(std::sync::atomic::Ordering::Relaxed),
        1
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
    let failed = observe(analyzer, || {
        module_member_mutation_free(analyzer, "os", "system", 200_000, &|| true)
    });
    assert_eq!(failed.answer, None);
    assert!(
        matches!(
            failed.causes.as_slice(),
            [QueryReadIncomplete::StoreFailure(_)]
        ),
        "{:?}",
        failed.causes
    );
    project.fail_listing(false);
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

fn recorded_facts_of(reads: &brokk_bifrost_analysis::analyzer::ReadLedger) -> Vec<ReadKey> {
    reads
        .keys()
        .into_iter()
        .filter(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::WorkspaceFact,
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::PythonModuleMemberMutation,
                        ..
                    },
                    ..
                }
            )
        })
        .collect()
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
            direct_member_mutation_free(analyzer, "pkg", member, 200_000, &|| true),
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
